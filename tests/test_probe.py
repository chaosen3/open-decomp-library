"""Tests for synthetic compiler probe validation, ASM extraction, and live MSVC verification."""
import json
import pathlib
import unittest

from odl import diff, isa, probe, toolchains

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROBES_DIR = REPO_ROOT / "probes"


class ProbeValidationTests(unittest.TestCase):
    def test_refuses_identical_a_and_b(self):
        bad = {
            "schema": probe.SCHEMA_ID,
            "mode": "synthetic",
            "id": "bad-same",
            "title": "Identical A and B",
            "isa": "x64-msvc",
            "probe": {
                "toolchain": "x64/msvc-17.00",
                "flags": "/O2",
                "symbol": "f",
                "source_a": "extern \"C\" int f(int x) { return x; }",
                "source_b": "extern \"C\" int f(int x) { return x; }",
                "expect": {"asm_differs": True},
            },
        }
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_doc(bad)

    def test_refuses_a_condition_nobody_evaluates(self):
        doc = {
            "schema": probe.SCHEMA_ID, "mode": "synthetic", "id": "unknown-key", "title": "An invented rule", "isa": "x64-msvc",
            "probe": {"toolchain": "x64/msvc-17.00", "flags": "/O2", "symbol": "f", "source_a": "int f(int x) { return x; }",
                      "source_b": "int f(int x) { return x + 1; }", "expect": {"asm_differs": True, "a_contians": ["ret"]}},
        }
        with self.assertRaisesRegex(probe.ProbeError, "no condition 'a_contians'"):
            probe.validate_probe_doc(doc)
        doc["probe"]["expect"] = {"asm_differs": True, "b_insns_gt_a": True}
        probe.validate_probe_doc(doc)

    def test_refuses_unknown_symptom_for_isa(self):
        bad = {
            "schema": probe.SCHEMA_ID,
            "mode": "synthetic",
            "id": "bad-sym",
            "title": "Wrong ISA symptom",
            "isa": "x64-msvc",
            "symptoms": ["x87-fpu-stack"],
            "probe": {
                "toolchain": "x64/msvc-17.00",
                "flags": "/O2",
                "flags_b": "/O1",
                "symbol": "f",
                "source_a": "extern \"C\" int f(int x) { return x; }",
                "expect": {"asm_differs": True},
            },
        }
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_doc(bad)

    def test_every_shipped_test_says_how_the_sides_differ(self):
        root = pathlib.Path(__file__).resolve().parent.parent / "probes"
        weak = [p.name for p in sorted(root.rglob("*.json")) if not probe.says_how(json.loads(p.read_text(encoding="utf-8"))["probe"]["expect"])]
        self.assertEqual(weak, [])      # such a test passes also when the title is wrong

    def test_all_shipped_probes_validate_cleanly(self):
        files = probe.load_probe_files(PROBES_DIR)
        self.assertGreaterEqual(len(files), 10)
        for p in files:
            doc = json.loads(p.read_text(encoding="utf-8"))
            probe.validate_probe_doc(doc)

    def test_objdump_and_mwcc_parsers_handle_mips_and_ppc_probes(self):
        mips_a = """
00000000 <read_counter>:
   0: 8f820000  lw v0,0($gp)
      0: R_MIPS_GPREL16 g_counter
   4: 03e00008  jr ra
   8: 24420001  addiu v0,v0,1
"""
        mips_b = """
00000000 <read_counter>:
   0: 3c020000  lui v0,0x0
      0: R_MIPS_HI16 g_counter
   4: 8c420000  lw v0,0(v0)
      4: R_MIPS_LO16 g_counter
   8: 03e00008  jr ra
   c: 24420001  addiu v0,v0,1
"""
        pa = probe.extract_objdump_proc(mips_a, "read_counter")
        pb = probe.extract_objdump_proc(mips_b, "read_counter")
        doc_mips = json.loads((PROBES_DIR / "mips-ido-5.3" / "mips_gp_rel.json").read_text(encoding="utf-8"))
        ok, checks = probe._eval_expect(doc_mips["probe"]["expect"], pa, pb)
        self.assertTrue(ok, checks)

        ppc_a = """
00000000 <scale_f32>:
   0: c0020000  lfs f0,0(r2)
      0: R_PPC_EMB_SDA21 .sdata2
   4: ec210072  fmuls f1,f1,f0
   8: 4e800020  blr
"""
        ppc_b = """
00000000 <scale_f32>:
   0: 3c600000  lis r3,0
   4: c0030000  lfs f0,0(r3)
   8: ec210072  fmuls f1,f1,f0
   c: 4e800020  blr
"""
        qa = probe.extract_objdump_proc(ppc_a, "scale_f32")
        qb = probe.extract_objdump_proc(ppc_b, "scale_f32")
        doc_ppc = json.loads((PROBES_DIR / "ppc-mwcc-2.4.7" / "ppc_sdata2_float.json").read_text(encoding="utf-8"))
        ok2, checks2 = probe._eval_expect(doc_ppc["probe"]["expect"], qa, qb)
        self.assertTrue(ok2, checks2)

        mwcc_dis = """
Hunk: Kind=HUNK_GLOBAL_CODE Name="mask_low"
00000000: 5463063E clrlwi r3,r3,24
00000004: 4E800020 blr
"""
        mw = probe.extract_mwcc_proc(mwcc_dis, "mask_low")
        self.assertEqual(mw.instructions, ["clrlwi r3, r3, 24", "blr"])


class LiveCompilerProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = toolchains.discover_toolchains()

    def test_verify_all_shipped_probes_against_available_toolchains(self):
        files = probe.load_probe_files(PROBES_DIR)
        verified = 0
        for p in files:
            doc = json.loads(p.read_text(encoding="utf-8"))
            tc = toolchains.resolve_toolchain(doc["probe"]["toolchain"], self.registry)
            if tc is None:
                continue
            with self.subTest(probe=doc["id"], toolchain=tc.id):
                run = probe.verify_probe(doc, self.registry)
                self.assertTrue(run.ok, f"{doc['id']} failed: error={run.error} checks={run.checks}")
                self.assertTrue(run.tells_apart, f"{doc['id']}: the test also passes with A and B swapped")
                verified += 1
        if self.registry:
            self.assertGreater(verified, 0)

    def test_closed_loop_probe_diff_feeds_local_diff_analyzer(self):
        """End-to-end proof: live x86/x64 compiled probe A-vs-B ASM triggers the expected ISA symptoms."""
        cases = [
            ("probes/x86-msvc-2012/x86_x87_vs_sse2_float.json", "x87-fpu-stack"),
            ("probes/x86-msvc-2012/x86_calling_conv_thiscall.json", "calling-conv"),
            ("probes/x86-msvc-2012/x86_fpo_ebp_frame.json", "ebp-frame"),
            ("probes/x86-msvc-2012/x86_ehsc_fs0_chain.json", "eh-frame"),
            ("probes/x64-msvc-2012/x64_ehsc_unwind_frame.json", "eh-frame"),
            ("probes/x64-msvc-2012/x64_volatile_member_store_order.json", "dead-store"),
            ("probes/x64-msvc-2012/x64_float_literal_vs_extern.json", "constant-load"),
        ]
        for rel, expected_sym in cases:
            doc = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            if toolchains.resolve_toolchain(doc["probe"]["toolchain"], self.registry) is None:
                continue
            with self.subTest(probe=doc["id"], expected=expected_sym):
                run = probe.verify_probe(doc, self.registry)
                self.assertTrue(run.ok)
                unified = "\n".join(["- " + ln for ln in run.a_instructions] + ["+ " + ln for ln in run.b_instructions])
                pack = isa.load_pack(doc["isa"])
                res = diff.analyse_diff(unified, pack)
                self.assertIn(expected_sym, res["symptoms"],
                              f"expected {expected_sym!r} in {res['symptoms']} for {doc['id']}")



class WineLimitTests(unittest.TestCase):
    """Resource caps set on a compile must never reach a wineserver: it serves the whole prefix and outlives the compile."""

    def _tc(self, wrapper=(), compiler="/opt/vs2012/bin/cl.exe"):
        from odl import toolchains as tcm
        return tcm.Toolchain(id="x64/msvc-17.00", driver="msvc", arch="x64", isa_pack="x64-msvc", compiler=compiler, wrapper=tuple(wrapper))

    def test_wine_and_proton_are_known_by_the_name_of_the_wrapper_or_compiler(self):
        from odl import probe
        for wrapper in (["wine"], ["wine64"], ["/usr/bin/wine-stable"], ["env", "WINEDEBUG=-all", "/opt/wine/bin/wine"], ["C:\\tools\\Wine.exe"], ["proton", "run"]):
            self.assertTrue(probe._starts_shared_server(self._tc(wrapper)), wrapper)
        self.assertTrue(probe._starts_shared_server(self._tc((), "/usr/bin/wine")))
        for wrapper in ([], ["wibo"], ["qemu-i386", "-L", "/usr/i686-linux-gnu", "/usr/local/bin/wibo"], ["wsl", "--"], ["/home/u/swine/run.sh"]):
            self.assertFalse(probe._starts_shared_server(self._tc(wrapper)), wrapper)
        self.assertFalse(probe._starts_shared_server(None))

    def test_no_resource_caps_under_wine(self):
        import os
        from odl import probe
        self.assertIsNone(probe._posix_rlimit_preexec(self._tc(["wine"])))
        if os.name == "posix":      # elsewhere there are no caps at all
            self.assertTrue(callable(probe._posix_rlimit_preexec(self._tc(["wibo"]))))
            self.assertTrue(callable(probe._posix_rlimit_preexec()))
        else:
            self.assertIsNone(probe._posix_rlimit_preexec(self._tc(["wibo"])))

    def test_flags_that_projects_use(self):
        """GameCube, Wii, Nintendo 64 and GBA projects build with these. None of them names a file."""
        for tc, flags in (
            ("ppc/mwcc-2.4.7", "-O4,p -fp hardware -inline auto,deferred -common off -char signed -func_align 32"),
            ("ppc/mwcc-2.4.7", "-O4,p -fp hard -inline deferred,auto -common on -char unsigned -func_align 4"),
            ("ppc/mwcc-wii-1.7", "-O4,p -fp software -inline noauto -str reuse,pool,readonly"),
            ("ppc/mwcc-1.2.5n", "-O4,p -inline deferred -str reuse,readonly -str nopool"),
            ("mips/ido-5.3", "-O2 -g3 -mips2 -32 -non_shared -G 0 -Xfullwarn -Wab,-r4300_mul -Olimit 3000"),
            ("mips/ido-7.1", "-O1 -g -mips2"),
            ("arm/agbcc", "-O2 -mthumb-interwork -fprologue-bugfix"),
        ):
            self.assertEqual(probe.validate_probe_flags(flags, tc), flags.split())
        for tc, flags in (
            ("ppc/mwcc-2.4.7", "-O4,p -inline auto,all"), ("ppc/mwcc-2.4.7", "-O4,p -inline auto,deferred,auto,deferred"),
            ("ppc/mwcc-2.4.7", "-O4,p -char x.h"), ("ppc/mwcc-2.4.7", "-O4,p -func_align 4096"), ("ppc/mwcc-2.4.7", "-prefix signed"),
            ("mips/ido-5.3", "-O2 -Wab,-r4300_mul,-o,x"), ("mips/ido-5.3", "-O2 -Wab,-t,x"), ("mips/ido-5.3", "-O2 -Olimit x"),
            ("mips/ido-5.3", "-O2 3000"), ("arm/agbcc", "-O2 -fprologue-bugfix=x"),
        ):
            with self.assertRaises(probe.ProbeError, msg=flags):
                probe.validate_probe_flags(flags, tc)

    def test_qifist_is_an_accepted_flag_of_msvc_alone(self):
        self.assertEqual(probe.validate_probe_flags("/O2 /QIfist /G6", "x86/msvc-2003"), ["/O2", "/QIfist", "/G6"])
        for flags, tc in (("/QIfist-", "x86/msvc-2003"), ("/QIfistx", "x86/msvc-2003"), ("/QIfist", "x86/mingw-gcc")):
            with self.subTest(flags=flags, tc=tc), self.assertRaises(probe.ProbeError):
                probe.validate_probe_flags(flags, tc)

    def test_gy_and_gw_are_accepted_flags(self):
        from odl import probe
        self.assertEqual(probe.validate_probe_flags("/O2 /Gy /Gw /Gy- /GS-", "x64/msvc-17.00", "flags"), ["/O2", "/Gy", "/Gw", "/Gy-", "/GS-"])
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_flags("/Gz1 /Fo..\\x.obj", "x64/msvc-17.00", "flags")


if __name__ == "__main__":
    unittest.main()
