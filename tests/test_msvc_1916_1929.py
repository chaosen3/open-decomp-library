"""Unit tests for MSVC 19.16 (VS 2017) & 19.29 (VS 2019) matching, PDB inference, and modern toolchain discovery."""
from __future__ import annotations

import pathlib
import tempfile
import unittest
from unittest import mock

from odl import matching, pdb_reader, profiles, toolchains


class Msvc1916MatchingTests(unittest.TestCase):
    def test_commons_registers_1916_and_preserves_1929_without_duplicates(self):
        prof = profiles.load_profile("commons")
        slugs = [s["slug"] for s in prof.sections]
        self.assertEqual(slugs.count("x64/msvc-19.16"), 1)
        self.assertEqual(slugs.count("x64/msvc-19.29"), 1)
        sec16 = next(s for s in prof.sections if s["slug"] == "x64/msvc-19.16")
        self.assertEqual(sec16["version"], "19.16")
        self.assertEqual(sec16["isa_pack"], "x64-msvc")
        self.assertEqual(sec16["parent_slug"], "x64/msvc")

    def test_parse_toolchain_1916_and_1929_distinct(self):
        want16 = matching.ToolchainId("x64", "msvc", "19.16")
        for text in (
            "x64/msvc-19.16",
            "msvc 19.16 x64",
            "cl 19.16.27054 amd64",
            "VS2017 x64",
            "VS 2017 x64",
            "MSVC 2017 x64",
            "vc15 x64",
            "cl 15.9 x64",
            "msvc 19.14.26430 x64",
        ):
            self.assertEqual(matching.parse_toolchain(text), want16, text)

        want29 = matching.ToolchainId("x64", "msvc", "19.29")
        for text in ("x64/msvc-19.29", "VS2019 x64", "vc16 x64", "cl 19.29.30159 amd64"):
            self.assertEqual(matching.parse_toolchain(text), want29, text)

        self.assertEqual(matching.toolchain_tier(want16, ["x64/msvc-19.16", "x64/msvc"]), 3)
        self.assertEqual(matching.toolchain_tier(want16, ["x64/msvc"]), 2)
        self.assertEqual(matching.toolchain_tier(want16, ["x64/msvc-19.29"]), 1)
        self.assertEqual(matching.toolchain_tier(want29, ["x64/msvc-19.16"]), 1)


class PdbMsvc1916InferenceTests(unittest.TestCase):
    def test_infer_msvc_toolchain_distinguishes_1900_1916_1929(self):
        self.assertEqual(
            pdb_reader._infer_msvc_toolchain("x64", {"frontend": (19, 0, 24247, 0)}, "x64/msvc"),
            "x64/msvc-19.00",
        )
        for minor in (10, 14, 16, 19):
            self.assertEqual(
                pdb_reader._infer_msvc_toolchain("x64", {"frontend": (19, minor, 27054, 0)}, "x64/msvc"),
                "x64/msvc-19.16",
                f"minor={minor}",
            )
        for minor in (20, 28, 29):
            self.assertEqual(
                pdb_reader._infer_msvc_toolchain("x64", {"frontend": (19, minor, 30159, 0)}, "x64/msvc"),
                "x64/msvc-19.29",
                f"minor={minor}",
            )
        # Backend fallback when frontend is zero
        self.assertEqual(
            pdb_reader._infer_msvc_toolchain("x64", {"frontend": (0, 0, 0, 0), "backend": (19, 16, 27054, 0)}, "x64/msvc"),
            "x64/msvc-19.16",
        )


class ModernMsvcDiscoveryTests(unittest.TestCase):
    @staticmethod
    def _touch(path: pathlib.Path) -> pathlib.Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
        return path

    def test_discovers_modern_hostx64_and_hostx86_x64_layouts_with_include_and_aliases(self):
        with tempfile.TemporaryDirectory() as td:
            root16 = pathlib.Path(td) / "vs2017"
            root29 = pathlib.Path(td) / "vs2019"

            # 19.16 has both Hostx64/x64 and Hostx86/x64 -> Hostx64/x64 should win for x64/msvc-19.16
            ts16 = root16 / "VC" / "Tools" / "MSVC" / "14.16.27023"
            cl16_h64 = self._touch(ts16 / "bin" / "Hostx64" / "x64" / "cl.exe")
            self._touch(ts16 / "bin" / "Hostx86" / "x64" / "cl.exe")
            (ts16 / "include").mkdir(parents=True, exist_ok=True)

            # 19.29 has ONLY Hostx86/x64 -> must still be discovered cleanly
            ts29 = root29 / "VC" / "Tools" / "MSVC" / "14.29.30133"
            cl29_h86 = self._touch(ts29 / "bin" / "Hostx86" / "x64" / "cl.exe")
            (ts29 / "include").mkdir(parents=True, exist_ok=True)

            def fake_probe(cl_path: pathlib.Path) -> tuple[str, str]:
                s = str(cl_path)
                if "14.16.27023" in s:
                    return ("19.16.27054", "x64")
                if "14.29.30133" in s:
                    return ("19.29.30159", "x64")
                return ("", "")

            out: dict[str, toolchains.Toolchain] = {}
            with mock.patch("odl.toolchains._probe_msvc_version", side_effect=fake_probe):
                toolchains._discover_msvc_root(root16, out)
                toolchains._discover_msvc_root(root29, out)

            self.assertIn("x64/msvc-19.16", out)
            self.assertIn("x64/msvc-19.29", out)

            tc16 = out["x64/msvc-19.16"]
            self.assertEqual(pathlib.Path(tc16.compiler), cl16_h64)
            self.assertIn(str(ts16 / "include"), tc16.include_dirs)
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-19.16", out), tc16)
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-2017", out), tc16)
            self.assertIs(toolchains.resolve_toolchain("msvc-2017", out), tc16)

            tc29 = out["x64/msvc-19.29"]
            self.assertEqual(pathlib.Path(tc29.compiler), cl29_h86)
            self.assertIn(str(ts29 / "include"), tc29.include_dirs)
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-19.29", out), tc29)
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-2019", out), tc29)
            self.assertIs(toolchains.resolve_toolchain("msvc-2019", out), tc29)

    def test_preserves_legacy_vs2012_and_vs2005_discovery(self):
        with tempfile.TemporaryDirectory() as td:
            vs12 = pathlib.Path(td) / "vs2012"
            vs05 = pathlib.Path(td) / "vs2005"

            cl12 = self._touch(vs12 / "Program Files (x86)" / "Microsoft Visual Studio 11.0" / "VC" / "bin" / "x86_amd64" / "cl.exe")
            (vs12 / "Program Files (x86)" / "Microsoft Visual Studio 11.0" / "VC" / "include").mkdir(parents=True, exist_ok=True)
            cl05 = self._touch(vs05 / "Program Files" / "Microsoft Visual Studio 8" / "VC" / "bin" / "cl.exe")
            (vs05 / "Program Files" / "Microsoft Visual Studio 8" / "VC" / "include").mkdir(parents=True, exist_ok=True)

            def fake_probe(cl_path: pathlib.Path) -> tuple[str, str]:
                if cl_path == cl12:
                    return ("17.00.61030", "x64")
                if cl_path == cl05:
                    return ("14.00.50727.762", "80x86")
                return ("", "")

            out: dict[str, toolchains.Toolchain] = {}
            with mock.patch("odl.toolchains._probe_msvc_version", side_effect=fake_probe):
                toolchains._discover_msvc_root(vs12, out)
                toolchains._discover_msvc_root(vs05, out)

            self.assertIn("x64/msvc-17.00", out)
            self.assertIn("x86/msvc-14.00", out)
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-2012", out), out["x64/msvc-17.00"])
            self.assertIs(toolchains.resolve_toolchain("x86/msvc-2005", out), out["x86/msvc-14.00"])


if __name__ == "__main__":
    unittest.main()
