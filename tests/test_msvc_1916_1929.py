"""Unit tests for MSVC 19.16 (VS 2017) & 19.29 (VS 2019) matching, PDB inference,
modern toolchain discovery, and 1:1 Python/JS x64-msvc diff detectors."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from odl import (
    bisect as bisectm,
    c2_passes,
    companion,
    diff,
    fingerprint,
    importers,
    isa,
    matching,
    mcp,
    passes,
    pdb_reader,
    playground,
    profiles,
    server,
    store,
    toolchains,
)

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


class ModernMsvcEngineWiringTests(unittest.TestCase):
    def test_playground_supports_1916_and_1929_presets_and_aliases(self):
        self.assertEqual(playground.TOOLCHAIN_ISA_MAP.get("x64/msvc-19.16"), "x64-msvc")
        self.assertEqual(playground.TOOLCHAIN_ISA_MAP.get("x64/msvc-19.29"), "x64-msvc")
        for alias, want in (
            ("x64/msvc-2017", "x64/msvc-19.16"),
            ("x64/vc15", "x64/msvc-19.16"),
            ("x64/msvc-2019", "x64/msvc-19.29"),
            ("x64/vc16", "x64/msvc-19.29"),
        ):
            req = playground.validate_playground_request({
                "toolchain": alias,
                "symbol": "probe_fn",
                "flags": "/O2 /GS-",
                "source_a": 'extern "C" int probe_fn(int x) { return x + 1; }\n',
            })
            self.assertEqual(req["toolchain"], want, alias)
            self.assertEqual(req["isa_pack"], "x64-msvc")

        preset_tcs = {p["toolchain"] for p in playground.PLAYGROUND_PRESETS}
        self.assertIn("x64/msvc-19.16", preset_tcs)
        self.assertIn("x64/msvc-19.29", preset_tcs)

    def test_fingerprint_modern_suite_covers_1700_1916_1929(self):
        self.assertIn("x64-msvc-modern", fingerprint.FINGERPRINT_SUITES)
        suite = fingerprint.FINGERPRINT_SUITES["x64-msvc-modern"]
        self.assertEqual(suite["isa"], "x64-msvc")
        tcs = {c["toolchain"] for c in suite["cells"]}
        self.assertEqual(tcs, {"x64/msvc-17.00", "x64/msvc-19.16", "x64/msvc-19.29"})
        for cell in suite["cells"]:
            norm = playground.validate_playground_request({
                "toolchain": cell["toolchain"],
                "symbol": "probe_fn",
                "flags": cell["flags"],
                "flags_b": cell["flags"],
                "source_a": 'extern "C" int probe_fn(int x) { return x; }\n',
            })
            self.assertEqual(norm["isa_pack"], "x64-msvc")

    def test_companion_and_bisect_route_1916_1929_and_preserve_1700(self):
        self.assertEqual(companion.map_decompme_target("win64", "msvc_19.16"), ("x64-msvc", "x64/msvc-19.16"))
        self.assertEqual(companion.map_decompme_target("win64", "vs2017"), ("x64-msvc", "x64/msvc-19.16"))
        self.assertEqual(companion.map_decompme_target("win64", "vc15"), ("x64-msvc", "x64/msvc-19.16"))
        self.assertEqual(companion.map_decompme_target("win64", "msvc_19.29"), ("x64-msvc", "x64/msvc-19.29"))
        self.assertEqual(companion.map_decompme_target("win64", "vs2019"), ("x64-msvc", "x64/msvc-19.29"))
        self.assertEqual(companion.map_decompme_target("win64", "vc16"), ("x64-msvc", "x64/msvc-19.29"))
        self.assertEqual(companion.map_decompme_target("win64", "msvc"), ("x64-msvc", "x64/msvc-17.00"))
        self.assertEqual(companion.map_decompme_target("win64", "msvc17.00"), ("x64-msvc", "x64/msvc-17.00"))

        p17 = bisectm.resolve_bisect_profile("x64/msvc-17.00")
        p16 = bisectm.resolve_bisect_profile("x64/msvc-19.16")
        p29 = bisectm.resolve_bisect_profile("x64/msvc-19.29")
        g17 = dict(p17["groups"])
        g16 = dict(p16["groups"])
        g29 = dict(p29["groups"])
        self.assertNotIn("/Ob3", g17["inline"])
        self.assertNotIn("/arch:AVX2", g17["arch"])
        self.assertIn("/arch:AVX2", g16["arch"])
        self.assertNotIn("/Ob3", g16["inline"])
        self.assertIn("/Ob3", g29["inline"])
        self.assertIn("/arch:AVX2", g29["arch"])

    def test_c2_passes_and_unified_atlas_cover_modern_1916_1929_idioms(self):
        by_id = {p.id: p for p in passes.ALL_PASSES if p.family == "msvc"}
        self.assertIn("/Ob3", by_id["inline-ltcg"].flags)
        self.assertIn("/arch:AVX2", by_id["float-simd"].flags)

        for claim, want_pass in (
            ({"isa_pack": "x64-msvc", "sections": ["x64/msvc-19.29"], "symptoms": ["eh-frame"],
              "title": "MSVC 19.29 /EHsc emits __CxxFrameHandler4 (FH4) without -2 state slot"}, "eh-unwind"),
            ({"isa_pack": "x64-msvc", "sections": ["x64/msvc-19.29"], "symptoms": ["inlining"],
              "title": "MSVC 19.29 /Ob3 inlines helper and emits speculative devirtualization"}, "inline-ltcg"),
            ({"isa_pack": "x64-msvc", "sections": ["x64/msvc-19.29"], "patterns": ["simd-move"],
              "title": "MSVC 19.29 /arch:AVX2 emits vfmadd231ss on ymm/xmm"}, "float-simd"),
            ({"isa_pack": "x64-msvc", "sections": ["x64/msvc-19.29"], "symptoms": ["loop-rotation"],
              "title": "MSVC 19.29 LurUnroll unrolls 6-plane SSE2 loop"}, "loop-strength"),
            ({"isa_pack": "x64-msvc", "sections": ["x64/msvc-19.16"], "symptoms": ["dead-store"],
              "title": "LateGlobalOptimizePostColor reassociates distributive multiply and RVO"}, "ssa-peeps-dse"),
        ):
            self.assertTrue(c2_passes.is_msvc_claim(claim))
            hits = c2_passes.match_claim_passes(claim)
            self.assertTrue(hits, claim["title"])
            self.assertEqual(hits[0]["id"], want_pass, claim["title"])


class McpJsonRpcMsvc1916And1929Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.prof = profiles.load_profile("commons")
        cls.app = server.LibraryApp(pathlib.Path(cls.td.name) / "odl.sqlite3", cls.prof)
        cls.conn = store.connect(str(cls.app.db_path))
        m = store.ensure_member(cls.conn, "seed", trusted=True, is_admin=True)
        actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
        importers.seed_synthetic_probes(cls.conn, cls.prof, REPO_ROOT / "probes" / "x64-msvc-19.16", actor)
        importers.seed_synthetic_probes(cls.conn, cls.prof, REPO_ROOT / "probes" / "x64-msvc-19.29", actor)
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.td.cleanup()

    def _call(self, tool: str, **args) -> dict:
        resp = mcp.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
            profile_id="commons",
            profile_title="ODL",
            forbidden_note="",
            read_tools=server.READ_TOOLS,
            executor=lambda t, a: self.app.execute_tool(t, a, None),
        )["result"]
        text = resp["content"][0]["text"]
        self.assertFalse(resp["isError"], f"{tool} failed: {text}")
        return json.loads(text)

    def test_mcp_tools_end_to_end_for_1916_and_1929(self):
        secs = self._call("list_sections", detail="full")
        slugs = {s["slug"] for s in secs["sections"]}
        self.assertIn("x64/msvc-19.16", slugs)
        self.assertIn("x64/msvc-19.29", slugs)

        c16 = self._call("list_claims", section="x64/msvc-19.16", limit=50)
        c29 = self._call("list_claims", section="x64/msvc-19.29", limit=50)
        n16 = len(list((REPO_ROOT / "probes" / "x64-msvc-19.16").glob("*.json")))
        n29 = len(list((REPO_ROOT / "probes" / "x64-msvc-19.29").glob("*.json")))
        self.assertGreaterEqual(n16, 22)
        self.assertGreaterEqual(n29, 22)
        self.assertEqual(len(c16["claims"]), n16)
        self.assertEqual(len(c29["claims"]), n29)

        ff16 = self._call("find_fix", symptoms=["branch-layout"], patterns=["cmov-vs-branch"], toolchain="x64/msvc-19.16")
        ff29 = self._call("find_fix", symptoms=["flags"], patterns=["simd-move"], toolchain="x64/msvc-19.29")
        self.assertTrue(ff16["results"])
        self.assertTrue(ff29["results"])

        s16 = self._call("search_library", q="minss fp:fast", toolchain="VS2017 x64")
        s29 = self._call("search_library", q="speculative devirtualization", toolchain="VS2019 x64")
        self.assertTrue(s16["hits"])
        self.assertTrue(s29["hits"])

        c2p = self._call("list_c2_passes", detail="full")
        self.assertEqual(len(c2p["passes"]), 12)
        eh = next(p for p in c2p["passes"] if p["id"] == "eh-unwind")
        self.assertIn("__CxxFrameHandler4", eh["summary"])
        self.assertGreater(eh["claim_count"], 0)

        allp = self._call("list_compiler_passes", family="msvc", detail="full")
        self.assertTrue(allp["passes"])
        self.assertTrue(any("/Ob3" in p.get("flags", []) for p in allp["passes"]))
        self.assertTrue(any("/arch:AVX2" in p.get("flags", []) for p in allp["passes"]))

    def test_wave11a_ui_templates_pass_card_and_importer_slugs(self):
        # 1. Importer compiler slug mappings for modern MSVC
        for slug, want in (
            ("vs2015", "x64/msvc-19.00"),
            ("vc14", "x64/msvc-19.00"),
            ("vs2017", "x64/msvc-19.16"),
            ("vc15", "x64/msvc-19.16"),
            ("vc141", "x64/msvc-19.16"),
            ("vs2019", "x64/msvc-19.29"),
            ("vc16", "x64/msvc-19.29"),
            ("vc142", "x64/msvc-19.29"),
        ):
            self.assertEqual(importers._COMPILER_SLUG_MAP.get(slug), want)

        # 2. Modern MSVC matrix preset validates cleanly
        m_ids = {m["id"]: m for m in playground.MATRIX_PRESETS}
        self.assertIn("msvc-x64-modern-timeline", m_ids)
        mp = m_ids["msvc-x64-modern-timeline"]
        for cell in mp["cells"]:
            norm = playground.validate_playground_request({
                "toolchain": cell["toolchain"],
                "flags": cell["flags"],
                "symbol": mp["symbol"],
                "lang": mp["lang"],
                "source_a": mp["source"],
            })
            self.assertEqual(norm["isa_pack"], "x64-msvc")

        # 3. /new page & odl.js expose 19.16 & 19.29 starter probe templates
        user = {"id": 1, "login": "seed", "trusted": True, "is_admin": True, "csrf": "tok"}
        new_html = self.app.render_new_claim("default", "cozy", user=user).decode("utf-8")
        self.assertIn('data-probe-tpl="x64/msvc-19.16"', new_html)
        self.assertIn('data-probe-tpl="x64/msvc-19.29"', new_html)
        odl_js = (REPO_ROOT / "odl" / "static" / "odl.js").read_text(encoding="utf-8")
        self.assertIn('"x64/msvc-19.16":', odl_js)
        self.assertIn('"x64/msvc-19.29":', odl_js)

        # 4. /c2-passes says that it lists c2.dll 17.00.61030; the pass card of a 19.29 claim shows 19.29's own functions
        c2_html = self.app.render_c2_passes("default", "cozy", user=user).decode("utf-8")
        self.assertIn("17.00.61030", c2_html)

        c29_claims = self._call("list_claims", section="x64/msvc-19.29", limit=50)["claims"]
        avx_claim = next(c for c in c29_claims if "avx2" in c["title"].lower() or "vex" in c["title"].lower())
        st_claim, claim_bytes = self.app.render_claim(avx_claim["id"], "default", "cozy", user=user)
        self.assertEqual(st_claim, 200)
        claim_html = claim_bytes.decode("utf-8")
        self.assertIn("Why Did MSVC Do That?", claim_html)
        self.assertIn("those of Visual C++ 2019 x64 (c2.dll 19.29.", claim_html)
        self.assertNotIn("17.00.61030", claim_html)
        self.assertIn("x64/msvc-19.29", claim_html)
        self.assertIn("matched by tag · not measured", claim_html)

    def test_closed_loop_blind_provenance_bisect_diff_and_mcp_find_fix(self):
        """End-to-end offline CI-safe loop: Fingerprint -> Bisect -> Diff -> MCP find_fix."""
        src = (
            'extern "C" float probe_fn(float a, float b, float c, float d) {\n'
            "    float x = a * b + c;\n"
            "    float y = a * c - d;\n"
            "    return x * y + b * d;\n"
            "}\n"
        )
        # Clean-room synthetic target ASM: MSVC 19.29 /O2 /GS- /GR- /fp:precise /arch:AVX2 (VEX, zero movaps)
        vex_1929 = [
            "vmulss xmm4, xmm0, xmm1",
            "vmulss xmm0, xmm0, xmm2",
            "vaddss xmm4, xmm4, xmm2",
            "vsubss xmm0, xmm0, xmm3",
            "vmulss xmm1, xmm1, xmm3",
            "vmulss xmm0, xmm4, xmm0",
            "vaddss xmm0, xmm0, xmm1",
            "ret 0",
        ]
        # Distinct SSE2 baseline (19.29 without /arch:AVX2: destructive movaps copies)
        sse2_1929 = [
            "movaps xmm4, xmm0",
            "mulss xmm4, xmm1",
            "mulss xmm0, xmm2",
            "addss xmm4, xmm2",
            "subss xmm0, xmm3",
            "mulss xmm1, xmm3",
            "mulss xmm0, xmm4",
            "addss xmm0, xmm1",
            "ret 0",
        ]
        # Distinct 19.16 /arch:AVX2 (extra vmovaps) and 17.00 legacy SSE2 (different reg order)
        vex_1916 = ["vmovaps xmm5, xmm0"] + vex_1929
        sse2_1700 = [
            "movaps xmm5, xmm0",
            "movaps xmm4, xmm1",
            "mulss xmm5, xmm1",
            "mulss xmm0, xmm2",
            "addss xmm5, xmm2",
            "subss xmm0, xmm3",
            "mulss xmm4, xmm3",
            "mulss xmm0, xmm5",
            "addss xmm0, xmm4",
            "ret 0",
        ]

        def fake_offline_compile(source, symbol, lang, cells, *, toolchains_path=None):
            out = []
            for c in cells:
                tc = c["toolchain"]
                fl = c["flags"]
                has_avx2 = "/arch:AVX2" in fl
                if tc == "x64/msvc-19.29":
                    insns = vex_1929 if has_avx2 else sse2_1929
                elif tc == "x64/msvc-19.16":
                    insns = vex_1916 if has_avx2 else sse2_1929
                else:
                    insns = sse2_1700
                out.append({
                    "label": c["label"],
                    "toolchain": tc,
                    "flags": fl,
                    "status": "done",
                    "result": {
                        "ok": True,
                        "toolchain": tc,
                        "compiler_version": "synthetic-mock",
                        "a_instructions": list(insns),
                    },
                })
            return out

        target_asm = "\n".join(vex_1929)
        with mock.patch.object(fingerprint, "_compile_cells_offline", side_effect=fake_offline_compile):
            # Step 1: Blind compiler provenance via x64-msvc-modern suite (strictly zero-leak offline)
            fp = fingerprint.run_fingerprint(
                src,
                target_asm,
                symbol="probe_fn",
                lang="cpp",
                suite_id="x64-msvc-modern",
                offline=True,
            )
            self.assertTrue(fp["zero_leak"])
            self.assertEqual(fp["mode"], "offline")
            self.assertEqual(fp["best"]["toolchain"], "x64/msvc-19.29")
            self.assertEqual(fp["best"]["verdict"], "EXACT MATCH")
            self.assertEqual(fp["best"]["score"], 100.0)

            # Step 2: Flag bisection on the identified 19.29 toolchain from SSE2 baseline -> /arch:AVX2
            bs = bisectm.run_bisect(
                src,
                target_asm,
                toolchain=fp["best"]["toolchain"],
                symbol="probe_fn",
                lang="cpp",
                base_flags="/O2 /GS- /GR- /fp:precise",
                offline=True,
            )
            self.assertEqual(bs["best"]["verdict"], "EXACT MATCH")
            self.assertEqual(bs["best"]["score"], 100.0)
            self.assertIn("/arch:AVX2", bs["best"]["flags"])

        # Step 3: Diff analysis between baseline SSE2 and target AVX2 VEX
        da = diff.analyse_diff(_ab("\n".join(sse2_1929), "\n".join(vex_1929)), isa.load_pack("x64-msvc"))
        self.assertIn("flags", da["symptoms"])
        self.assertIn("simd-move", da["patterns"])

        # Step 4: MCP JSON-RPC find_fix using detected symptoms/patterns & identified toolchain
        ff = self._call(
            "find_fix",
            symptoms=da["symptoms"],
            patterns=da["patterns"],
            toolchain=fp["best"]["toolchain"],
            limit=10,
        )
        self.assertTrue(ff["results"])
        self.assertTrue(
            any("avx2" in r["title"].lower() or "vex" in r["title"].lower() for r in ff["results"]),
            f"Expected AVX2/VEX 19.29 fix in top results, got {[r['title'] for r in ff['results']]}",
        )


class ReviewTests(unittest.TestCase):
    """What the review of the pull request found."""

    def test_a_result_is_stored_under_the_compiler_that_ran(self):
        for name, version, want in (("x64/msvc-19.15", "19.15.26732", "x64/msvc-19.15"), ("x64/msvc-2017", "19.10.25017", "x64/msvc-19.10"),
                                    ("x64/msvc-2017", "19.16.27054", "x64/msvc-19.16"), ("x64/msvc-19.28", "19.28.29914", "x64/msvc-19.28")):
            with self.subTest(name=name, version=version):
                self.assertEqual(matching.recorded_id(name, version), want)
        self.assertFalse(matching.own_compiler("x64/msvc-19.16", "x64/msvc-19.15", "19.15.26732"))

    def test_another_release_does_not_answer_for_19_16_or_19_29(self):
        for version, asked, year in (("19.28.29914", "x64/msvc-19.29", "x64/msvc-2019"), ("19.14.26430", "x64/msvc-19.16", "x64/msvc-2017")):
            out: dict = {}
            with mock.patch.object(toolchains, "_probe_msvc_version", return_value=(version, "x64")):
                toolchains._register_msvc_cl(pathlib.Path("cl.exe"), "x64", "x64-msvc", out, modern=True)
            with self.subTest(version=version):
                self.assertIsNone(toolchains.resolve_toolchain(asked, out))
                self.assertEqual(toolchains.resolve_toolchain(year, out).version, version)      # by its year it is found

    def test_two_cmov_conditions_are_no_branch(self):
        got = diff.analyse_diff(_ab("cmove eax, ecx\nret 0", "cmovne eax, ecx\nret 0"), isa.load_pack("x64-msvc"))
        self.assertNotIn("cmov-vs-branch", json.dumps(got))

    def test_decompme_compiler_names_are_read_whole(self):
        for name, want in (("msvc14.16", "x64/msvc-19.16"), ("msvc14.00", "x64/msvc-19.00"), ("msvc_19.34", "x64/msvc-19.34"), ("vs2022", "x64/msvc-19.34"),
                           ("vs2015", "x64/msvc-19.00"), ("msvc_17.00", "x64/msvc-17.00"), ("msvc", "x64/msvc-17.00")):
            with self.subTest(name=name):
                self.assertEqual(companion.map_decompme_target("win64", name), ("x64-msvc", want))
        self.assertEqual(companion.map_decompme_target("win64", "clang-19.1.0"), ("x64-msvc", "x64/clang-msvc-19.1.0"))      # Clang, not cl 19.10

    def test_the_installed_windows_sdk_is_found_and_only_one_is_taken(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cl = root / "Program Files" / "Microsoft Visual Studio" / "2022" / "Community" / "VC" / "Tools" / "MSVC" / "14.29.30133" / "bin" / "Hostx64" / "x64" / "cl.exe"
            cl.parent.mkdir(parents=True)
            installed = root / "Program Files (x86)" / "Windows Kits" / "10" / "Include"
            for v in ("10.0.9.0", "10.0.19041.0"):
                (installed / v / "ucrt").mkdir(parents=True)
            with mock.patch.dict(os.environ, {"WINSDK_ROOT": "", "WindowsSdkDir": ""}):
                self.assertEqual(toolchains._vc_include_dirs(cl, include_ucrt=True), (str(installed / "10.0.19041.0" / "ucrt"),))
                self.assertEqual(toolchains._vc_include_dirs(cl), ())      # an old compiler does not get it
                named = root / "sdk"
                (named / "Include" / "10.0.1.0" / "ucrt").mkdir(parents=True)
                with mock.patch.dict(os.environ, {"WINSDK_ROOT": str(named)}):
                    self.assertEqual(toolchains._vc_include_dirs(cl, include_ucrt=True), (str(named / "Include" / "10.0.1.0" / "ucrt"),))


if __name__ == "__main__":
    unittest.main()
