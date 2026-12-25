"""Unit tests for MSVC 19.16 (VS 2017) & 19.29 (VS 2019) matching, PDB inference,
modern toolchain discovery, and 1:1 Python/JS x64-msvc diff detectors."""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from odl import diff, isa, matching, pdb_reader, profiles, server, toolchains

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _ab(a: str, b: str) -> str:
    side = lambda mark, text: [f"{mark} {ln.strip()}" for ln in text.strip().splitlines()]
    return "\n".join(["--- side_a", "+++ side_b", *side("-", a), *side("+", b)])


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

    def test_multi_toolset_sorting_patch_selection_and_hostx86_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            vs = pathlib.Path(td) / "vs_multi"
            msvc = vs / "VC" / "Tools" / "MSVC"

            # Multiple side-by-side toolsets including two 14.29 patches + 14.16 + 14.44
            ts16 = msvc / "14.16.27023"
            ts28 = msvc / "14.28.29910"
            ts29_old = msvc / "14.29.9999"
            ts29_new = msvc / "14.29.30133"
            ts44 = msvc / "14.44.35207"

            cl16_h64 = self._touch(ts16 / "bin" / "Hostx64" / "x64" / "cl.exe")
            cl16_h86 = self._touch(ts16 / "bin" / "Hostx86" / "x64" / "cl.exe")
            cl28_h64 = self._touch(ts28 / "bin" / "Hostx64" / "x64" / "cl.exe")
            self._touch(ts29_old / "bin" / "Hostx64" / "x64" / "cl.exe")
            cl29_new = self._touch(ts29_new / "bin" / "Hostx64" / "x64" / "cl.exe")
            cl44_h64 = self._touch(ts44 / "bin" / "Hostx64" / "x64" / "cl.exe")
            for ts in (ts16, ts28, ts29_old, ts29_new, ts44):
                (ts / "include").mkdir(parents=True, exist_ok=True)

            # Simulate Hostx64/x64 failing to start for 14.16 -> must fall back cleanly to Hostx86/x64
            def fake_probe(cl_path: pathlib.Path) -> tuple[str, str]:
                if cl_path == cl16_h64:
                    return ("", "")
                if cl_path == cl16_h86:
                    return ("19.16.27054", "x64")
                if cl_path == cl28_h64:
                    return ("19.28.29914", "x64")
                if "14.29.9999" in str(cl_path):
                    return ("19.29.30037", "x64")
                if cl_path == cl29_new:
                    return ("19.29.30159", "x64")
                if cl_path == cl44_h64:
                    return ("19.44.35229", "x64")
                return ("", "")

            out: dict[str, toolchains.Toolchain] = {}
            with mock.patch("odl.toolchains._probe_msvc_version", side_effect=fake_probe):
                toolchains._discover_msvc_root(vs, out)

            self.assertEqual(pathlib.Path(out["x64/msvc-19.16"].compiler), cl16_h86)
            self.assertEqual(pathlib.Path(out["x64/msvc-19.29"].compiler), cl29_new)
            self.assertEqual(out["x64/msvc-19.29"].version, "19.29.30159")
            self.assertEqual(pathlib.Path(out["x64/msvc-19.44"].compiler), cl44_h64)

            # Each toolset must keep its own include dir only (no cross-toolset include pollution)
            self.assertIn(str(ts16 / "include"), out["x64/msvc-19.16"].include_dirs)
            self.assertNotIn(str(ts29_new / "include"), out["x64/msvc-19.16"].include_dirs)

            # Exact ID must beat alias even if an older minor (19.28) is inserted first in the registry
            reordered = {
                "x64/msvc-19.28": out["x64/msvc-19.28"],
                "x64/msvc-19.29": out["x64/msvc-19.29"],
            }
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-19.29", reordered), out["x64/msvc-19.29"])
            self.assertIs(toolchains.resolve_toolchain("x64/msvc-2019", reordered), out["x64/msvc-19.29"])
            self.assertIs(toolchains.resolve_toolchain("msvc-2019", reordered), out["x64/msvc-19.29"])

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


class Msvc1916And1929DetectorParityTests(unittest.TestCase):
    """Verify new AVX/VEX, minss/comiss, speculative devirt, sub-1/dec, and cmov detectors in Python & JS 1:1."""

    # name -> (diff_text, required_symptoms, required_patterns, forbidden_tags)
    CASES: dict[str, tuple[str, set[str], set[str], set[str]]] = {
        "avx2_vex_vs_sse2": (
            _ab(
                "movaps xmm4, xmm0\nmulss xmm0, xmm2\naddss xmm4, xmm2\nret 0",
                "vmulss xmm4, xmm0, xmm1\nvaddss xmm5, xmm4, xmm2\nret 0",
            ),
            {"flags"},
            {"simd-move"},
            set(),
        ),
        "fma_vfmadd_vs_sse2": (
            _ab(
                "mulss xmm0, xmm1\naddss xmm0, xmm2\nret 0",
                "vfmadd213ss xmm0, xmm1, xmm2\nret 0",
            ),
            {"flags"},
            {"simd-move"},
            set(),
        ),
        "fma_contraction_within_avx2": (
            _ab(
                "vmulss xmm0, xmm0, xmm1\nvaddss xmm0, xmm0, xmm2\nret 0",
                "vfmadd231ss xmm2, xmm0, xmm1\nvmovaps xmm0, xmm2\nret 0",
            ),
            {"flags"},
            {"simd-move"},
            set(),
        ),
        "negative_imm_not_eh_frame": (
            _ab(
                "xor r8d, -2128831035\nadd r8d, -86135020\nret 0",
                "xor r9d, -2128831035\nadd r9d, -86135020\nret 0",
            ),
            {"register-swap"},
            set(),
            {"eh-frame"},
        ),
        "genuine_eh_state_minus_two": (
            _ab(
                "mov qword ptr [rsp+32], -2\nret 0",
                "xor eax, eax\nret 0",
            ),
            {"eh-frame"},
            set(),
            set(),
        ),
        "vex_3op_commutative_swap": (
            _ab(
                "vmulss xmm0, xmm1, xmm2\nret 0",
                "vmulss xmm0, xmm2, xmm1\nret 0",
            ),
            {"operand-order"},
            {"sse-operand-swap"},
            set(),
        ),
        "vex_3op_dst_rename_not_swap": (
            _ab(
                "vmulss xmm0, xmm1, xmm2\nret 0",
                "vmulss xmm2, xmm0, xmm1\nret 0",
            ),
            {"register-swap"},
            set(),
            {"operand-order", "sse-operand-swap"},
        ),
        "vmov_store_reordering": (
            _ab(
                "vmovaps xmmword ptr [rcx], xmm0\nvmovaps xmmword ptr [rcx+16], xmm1\nret 0",
                "vmovaps xmmword ptr [rcx+16], xmm1\nvmovaps xmmword ptr [rcx], xmm0\nret 0",
            ),
            {"store-order"},
            set(),
            {"dead-store"},
        ),
        "branchless_minss_vs_comiss_branch": (
            _ab(
                "comiss xmm1, xmm0\nja short $ln4@f\nmovaps xmm0, xmm1\nret 0",
                "minss xmm0, xmm1\nret 0",
            ),
            {"branch-layout"},
            {"cmov-vs-branch", "compare-form"},
            set(),
        ),
        "swapped_comiss_operands": (
            _ab(
                "comiss xmm0, xmm1\njb short $ln4@f\nret 0",
                "comiss xmm1, xmm0\nja short $ln4@f\nret 0",
            ),
            {"branch-layout"},
            {"compare-form"},
            set(),
        ),
        "speculative_devirt_guard": (
            _ab(
                "call qword ptr [rax+8]\nret 0",
                "cmp rdx, rsi\njne short $ln15@f\ncall ?update@spring@@ueaammi@z\njmp short $ln14@f\ncall rdx\nret 0",
            ),
            {"branch-layout"},
            {"call-target"},
            set(),
        ),
        "indirect_mem_vs_indirect_reg_call": (
            _ab(
                "call qword ptr [rax+8]\nret 0",
                "call rdx\nret 0",
            ),
            set(),
            {"call-target"},
            set(),
        ),
        "sub_1_vs_dec_loop_counter": (
            _ab(
                "dec rdx\njne short $ll4@f\nret 0",
                "sub rdx, 1\njne short $ll4@f\nret 0",
            ),
            set(),
            {"lea-arith"},
            set(),
        ),
        "add_1_vs_inc_counter": (
            _ab(
                "inc eax\nret 0",
                "add eax, 1\nret 0",
            ),
            set(),
            {"lea-arith"},
            set(),
        ),
        "cmov_condition_code_flip": (
            _ab(
                "cmove eax, ecx\nret 0",
                "cmovne eax, ecx\nret 0",
            ),
            set(),
            {"cmov-vs-branch"},
            set(),
        ),
    }

    def test_python_detectors(self):
        pack = isa.load_pack("x64-msvc")
        for name, (listing, want_s, want_p, forbid) in self.CASES.items():
            with self.subTest(case=name):
                res = diff.analyse_diff(listing, pack)
                got_s, got_p = set(res["symptoms"]), set(res["patterns"])
                self.assertTrue(want_s <= got_s, f"missing symptoms {want_s - got_s}; got {sorted(got_s)}")
                self.assertTrue(want_p <= got_p, f"missing patterns {want_p - got_p}; got {sorted(got_p)}")
                self.assertEqual(forbid & (got_s | got_p), set(), f"forbidden fired: {forbid & (got_s | got_p)}")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_browser_js_1to1_parity(self):
        app_packs = server.LibraryApp.build_isa_packs_json(None)
        packs = app_packs.get("packs", app_packs)
        x64_raw = packs["x64-msvc"] if isinstance(packs, dict) else next(p for p in packs if p["id"] == "x64-msvc")
        js = (
            "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
            "const p=m.hydratePack(i.pack);"
            "console.log(JSON.stringify(i.diffs.map(d=>{const r=m.analyseDiff(d,p);return {s:r.symptoms,p:r.patterns};})));"
        )
        names = list(self.CASES)
        run = subprocess.run(
            ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
            input=json.dumps({"pack": x64_raw, "diffs": [self.CASES[n][0] for n in names]}),
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        pack = isa.load_pack("x64-msvc")
        for name, got in zip(names, json.loads(run.stdout)):
            with self.subTest(case=name):
                py = diff.analyse_diff(self.CASES[name][0], pack)
                self.assertEqual(sorted(got["s"]), sorted(py["symptoms"]), f"symptom mismatch on {name}")
                self.assertEqual(sorted(got["p"]), sorted(py["patterns"]), f"pattern mismatch on {name}")


if __name__ == "__main__":
    unittest.main()
