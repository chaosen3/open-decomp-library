import json
import pathlib
import re
import struct
import tempfile
import threading
import unittest
import urllib.request

from odl import c2_functions, c2_passes, mcp_compact, passes, profiles, server, store, web_auth
from tests.test_pdb_importer import _build_synthetic_msf7_pdb


def claim_about(*toolchains: str, probe: str = "", **more) -> dict:
    """A claim that matches every MSVC pass, so that each pass shows its functions."""
    c = {
        "id": "L0001", "title": "t", "isa_pack": f"{(toolchains or ('x86/',))[0][:3]}-msvc", "sections": list(toolchains),
        "symptoms": [s for p in c2_passes.C2_PASSES for s in p.symptoms],
        "patterns": [s for p in c2_passes.C2_PASSES for s in p.patterns], "fix": "switch", **more,
    }
    return {**c, "probe": {"toolchain": probe}} if probe else c


def every_pass(claim: dict) -> dict[str, dict]:
    hits = {p["id"]: p for p in c2_passes.match_claim_passes(claim, max_passes=99)}
    assert len(hits) == 12
    return hits


class FunctionsPerCompilerTests(unittest.TestCase):
    def names(self, hit: dict) -> list[str]:
        return [s["name"] for s in hit["anchor_symbols"] if not s["relation"]]

    def others(self, hit: dict) -> list[str]:
        return [f'{s["name"]}: {s["relation"]}' for s in hit["anchor_symbols"] if s["relation"]]

    def test_table_agrees_with_the_listed_functions(self):
        listed = {nm: f"{va} {unit}" for p in c2_passes.C2_PASSES for va, nm, unit in p.anchor_symbols}
        self.assertEqual(c2_functions.TABLE[c2_functions.REFERENCE]["functions"], listed)
        units = {u for p in c2_passes.C2_PASSES for u in p.units}
        self.assertEqual(set(c2_functions.TABLE[c2_functions.REFERENCE]["units"].split()), units)
        for tc, row in c2_functions.TABLE.items():
            self.assertIn(tc, c2_functions.LABELS)
            self.assertRegex(row["version"], r"^\d+\.\d\d\.\d+(\.\d+)?$")
            self.assertLessEqual(set(row["functions"]), set(listed), tc)
            self.assertLessEqual(set(row["units"].split()), units, tc)
            for where in [*row["functions"].values(), *row["stand_ins"].values()]:
                self.assertRegex(where, r"^0x[0-9a-f]{8,9} [\w-]+\.obj$")
        for tc in ("x86/msvc-6.0", "x86/msvc-2003"):
            self.assertNotIn(tc, c2_functions.TABLE)

    def test_a_stand_in_is_named_only_where_the_listed_function_is_missing(self):
        listed = {nm for p in c2_passes.C2_PASSES for _va, nm, _unit in p.anchor_symbols}
        self.assertLessEqual(set(c2_functions.STAND_INS), listed)
        used = {tc: {} for tc in c2_functions.TABLE}
        for name, found in c2_functions.STAND_INS.items():
            for s in found:
                self.assertNotIn(s.name, listed)
                self.assertIn(name, s.relation.format(name))
                for tc in s.toolchains:
                    self.assertNotIn(name, c2_functions.TABLE[tc]["functions"], tc)
                    used[tc][s.name] = s.unit
        self.assertEqual(used, {tc: {nm: w.split()[1] for nm, w in row["stand_ins"].items()} for tc, row in c2_functions.TABLE.items()})
        self.assertEqual({tc for tc, row in c2_functions.TABLE.items() if row["stand_ins"]}, {tc for tc in c2_functions.TABLE if tc.startswith("x86/")})

        old, old_x86 = every_pass(claim_about("x86/msvc-2008-sp1")), every_pass(claim_about("x86/msvc-17.00"))
        self.assertEqual(self.others(old["regalloc-ncolor"]), [
            "Color: does the job of NColor, another algorithm", "CmdPostspill: does the job of NColPostspill, for constants only",
            "SpillReg: does the job of NColSpillAllocatedReg, for constants only"])
        self.assertEqual(old["regalloc-ncolor"]["units"], ["color.obj", "interf.obj", "globregs.obj", "colormd.obj"])
        self.assertEqual(self.others(old["question-cmov"]), [
            "LoTryCMOVBlock: does the job of QuesTryCMovPattern, only with /arch:SSE or higher",
            "FindSetccPattern: QuesTrySetCCPattern under another name", "FindSbbPattern: QuesTrySBBPattern under another name"])
        self.assertEqual(self.others(old_x86["switch-lowering"]), ["LoSetOpcode: includes LoSwitch"])
        self.assertEqual(self.others(old_x86["regalloc-ncolor"]), [])
        # nothing merges stores there, so nothing is named in place of PpSsaBlockSIMD
        self.assertEqual((self.names(old["sched-storecombine"]), self.others(old["sched-storecombine"])), (["Schedule", "SchSelectInstrs"], []))

    def test_a_claim_shows_exactly_the_functions_its_compiler_has(self):
        for tc, row in c2_functions.TABLE.items():
            by_c2 = every_pass(claim_about(tc))
            by_atlas = {p["id"]: p for p in passes.match_claim_passes(claim_about(tc), max_passes=99)}
            for p in c2_passes.C2_PASSES:
                want = [f'{nm} {row["functions"][nm]}' for _va, nm, _unit in p.anchor_symbols if nm in row["functions"]]
                in_place = [f'{s.name} {row["stand_ins"][s.name]}' for _va, nm, _unit in p.anchor_symbols
                            for s in c2_functions.STAND_INS.get(nm, ()) if tc in s.toolchains]
                units = [u for u in p.units if u in row["units"].split()]
                units = list(dict.fromkeys([*units, *(w.split()[2] for w in in_place)]))
                for shown in (by_c2[p.id], by_atlas[p.id]):
                    self.assertEqual((shown["functions_from"], shown["functions_known"]), (tc, True))
                    self.assertEqual([f'{s["name"]} {s["va"]} {s["unit"]}' for s in shown["anchor_symbols"] if not s["relation"]], want)
                    self.assertEqual([f'{s["name"]} {s["va"]} {s["unit"]}' for s in shown["anchor_symbols"] if s["relation"]], in_place)
                    self.assertEqual(shown["units"], units)
                    self.assertEqual({bool(s["href"]) for s in shown["anchor_symbols"]} - {tc == c2_functions.REFERENCE}, set())
                    self.assertEqual("None of the functions" in shown["functions_note"], not want + in_place)
                    self.assertIn(row["version"], shown["functions_note"])
                self.assertEqual([u["unit"] for u in by_atlas[p.id]["unit_links"]], units)

        # the same, written out for a few
        old, new = every_pass(claim_about("x86/msvc-2005")), every_pass(claim_about("x64/msvc-19.29"))
        self.assertEqual(self.names(old["regalloc-ncolor"]), ["Spillcosts"])
        self.assertEqual(old["regalloc-ncolor"]["units"], ["color.obj", "interf.obj", "globregs.obj", "colormd.obj"])
        self.assertEqual((self.names(old["stackpack-frame"]), old["stackpack-frame"]["units"]), ([], ["mdmisc.obj", "mdmiscw.obj", "stack.obj"]))
        self.assertIn("Visual C++ 2005 x86", old["stackpack-frame"]["functions_note"])
        self.assertEqual(self.names(new["inline-ltcg"]), ["GetInlineCandidates", "InlineInlinee", "ActualsToFormals"])
        self.assertEqual(self.names(new["regalloc-ncolor"]), ["NColor", "NColPostspill", "NColSpillAllocatedReg", "Spillcosts"])
        # both 2012 back ends are 17.00.61030, and only the x64 one has LoSwitch
        self.assertEqual(self.names(every_pass(claim_about("x86/msvc-17.00"))["switch-lowering"]), ["FgLowerSwitches", "SwNoDefPossibleCollapseCount"])
        self.assertEqual(self.names(every_pass(claim_about("x64/msvc-17.00"))["switch-lowering"]), ["FgLowerSwitches", "LoSwitch", "SwNoDefPossibleCollapseCount"])

    def test_which_compiler_a_claim_is_about(self):
        def of(*sections, probe="", isa=""):
            return tuple(c2_functions.compiler_of({"sections": list(sections), "probe": {"toolchain": probe} if probe else None, "isa_pack": isa}))
        self.assertEqual(of("x64/msvc", "x64/msvc-19.16"), ("x64/msvc-19.16", True))
        self.assertEqual(of("x64/msvc-17.00", probe="x86/msvc-2005"), ("x86/msvc-2005", True))  # what was measured
        self.assertEqual(of("x64/msvc-17.00", probe="x64/gcc"), ("x64/msvc-17.00", True))
        # other names of the same compilers
        for name, want in (("x86/vc6", "x86/msvc-6.0"), ("x86/msvc-6.0-sp5pp", "x86/msvc-6.0"), ("x86/msvc-13.10", "x86/msvc-2003"),
                           ("x86/msvc-14.00", "x86/msvc-2005"), ("x86/msvc-2005-sp1", "x86/msvc-2005"),
                           ("x86/msvc-2008", "x86/msvc-2008-sp1"), ("x86/msvc-15.00", "x86/msvc-2008-sp1"),
                           ("x64/msvc-2012", "x64/msvc-17.00"), ("x64/vc15", "x64/msvc-19.16"), ("x64/msvc-19.29.30159", "x64/msvc-19.29"),
                           ("x64/msvc-19.44", "x64/msvc-19.44")):
            self.assertEqual(of("x86/msvc", probe=name), (want, True), name)
        self.assertEqual({c2_functions.compiler_of({"probe": {"toolchain": tc}}).toolchain for tc in c2_functions.LABELS}, set(c2_functions.LABELS))
        # no version: the 2012 back end of the same architecture
        self.assertEqual(of("mw/havok", "x86/msvc"), ("x86/msvc-17.00", False))
        self.assertEqual(of("mw/c2-backend", isa="x86-msvc"), ("x86/msvc-17.00", False))
        self.assertEqual(of("x64/msvc"), ("x64/msvc-17.00", False))
        self.assertEqual(tuple(c2_functions.compiler_of({})), ("x64/msvc-17.00", False))

    def test_a_compiler_without_a_symbol_file_shows_no_functions(self):
        for tc, name in (("x86/msvc-2003", "Visual C++ 2003 x86"), ("x86/msvc-6.0", "Visual C++ 6.0 x86"),
                         ("x86/msvc-6.0-sp6", "Visual C++ 6.0 x86"), ("x64/msvc-19.44", "x64/msvc-19.44")):
            for hit in every_pass(claim_about(tc)).values():
                self.assertEqual((hit["anchor_symbols"], hit["units"], hit["functions_known"]), ([], [], False))
                self.assertIn(f"No public symbol file was read for {name}", hit["functions_note"])

    def test_a_claim_without_a_version_is_told_which_functions_it_gets(self):
        for section, name in (("x86/msvc", "Visual C++ 2012 x86"), ("x64/msvc", "Visual C++ 2012 x64")):
            hits = every_pass(claim_about(section))
            self.assertIn(f"those of {name} (c2.dll 17.00.61030). The claim names no compiler version.", hits["switch-lowering"]["functions_note"])
            self.assertEqual("LoSwitch" in self.names(hits["switch-lowering"]), section == "x64/msvc")

    def test_api_answer_names_the_compiler(self):
        def of(claim):
            return [c2_passes.claim_passes(claim)[k] for k in ("target", "compiler")]
        self.assertEqual(of(claim_about("x64/msvc-17.00")), ["c2.dll 17.00.61030", "Visual C++ 2012 x64"])
        self.assertEqual(of(claim_about("x86/msvc-2005")), ["c2.dll 14.00.50727.762", "Visual C++ 2005 x86"])
        self.assertEqual(of(claim_about("x86/msvc-2003")), ["c2.dll", "Visual C++ 2003 x86"])
        self.assertEqual(of({**claim_about("ppc/msvc-x360"), "isa_pack": "ppc-mwcc"}), ["", ""])

    def test_summaries_name_no_function(self):
        # a summary is shown for every version, so a function named in it would be wrong for some of them
        listed = {nm.split("::")[-1] for p in c2_passes.C2_PASSES for _va, nm, _unit in p.anchor_symbols}
        for p in c2_passes.C2_PASSES:
            self.assertFalse(listed & set(re.findall(r"\w+", p.summary)), p.id)

    def test_table_row_is_read_from_a_dll_and_its_symbol_file(self):
        with tempfile.TemporaryDirectory() as td:
            folder = pathlib.Path(td)
            _build_synthetic_msf7_pdb(folder / "c2.pdb")
            for magic, base_at, fmt, base in ((0x10B, 52, "<I", 0x10B00000), (0x20B, 48, "<Q", 0x180000000)):
                dll = bytearray(512)
                struct.pack_into("<I", dll, 0x3C, 0x80)
                struct.pack_into("<H", dll, 0x80 + 24, magic)
                struct.pack_into(fmt, dll, 0x80 + base_at, base)
                struct.pack_into("<IIII", dll, 400, 0xFEEF04BD, 0x10000, 19 << 16 | 0, 24247 << 16 | 2)
                (folder / "c2.dll").write_bytes(dll)
                row = c2_functions.read_compiler(folder, {"NiNode::Update": "phboundbox.obj", "NColor": "ncolor.obj"}, {"phboundbox.obj", "ncolor.obj"})
                self.assertEqual(row, {"version": "19.00.24247.2", "units": "phboundbox.obj",
                                       "functions": {"NiNode::Update": f"{base + 0x10200:#x} phboundbox.obj"}})

    def test_versions_as_text(self):
        for name, want in (("Spillcosts", "2005 to 2019"), ("NColor", "2012 to 2019"), ("LurTryStrengthReduceVar", "2008 to 2019"),
                           ("PtInlMakeInlineeCopy", "2005 to 2017"), ("LoSwitch", "2012 to 2019, x64 only"),
                           ("MdmCalculateFrameInfo", "x86 2015 to 2019, x64 2012 to 2019")):
            self.assertEqual(c2_functions.function_versions(name), want)
        self.assertEqual(c2_functions.unit_versions("unwindmd.obj"), "2012 to 2019, x64 only")
        self.assertEqual(c2_functions._where(["x86/msvc-2005", "x86/msvc-17.00"]), "2005, 2012, x86 only")
        self.assertEqual([f'{s["name"]}: {s["relation"]} ({s["versions"]})' for p in c2_passes.C2_PASSES if p.id == "lowering-intrinsics"
                          for s in c2_functions.stand_ins(p.anchor_symbols)], [
            "LoDivide: includes LoDivOrRemByPow2 for a division (2005 to 2019, x86 only)",
            "LoRemainder: includes LoDivOrRemByPow2 for a remainder by a negative divisor (2005 to 2019, x86 only)",
            "CgiFinalLowerHardIntrin: does the job of LoDivOrRemByPow2 for a remainder by a positive divisor (2005 to 2019, x86 only)",
            "gen_intrin: CgiLowerIntrin under another name (2005 to 2017, x86 only)",
            "CgiGenIntrin: CgiLowerIntrin under another name (2019, x86 only)",
            "do_blkmov: does the job of CgiMemcpy, also for memset (2005 to 2019, x86 only)"])
        idx = c2_passes.build_pass_index([])
        atlas = {p["id"]: p for p in passes.build_pass_atlas([], family="msvc")["passes"]}
        self.assertEqual(len(idx["functions_checked_in"]), len(c2_functions.TABLE))
        for p in idx["passes"]:
            self.assertTrue(all(s["versions"] and s["href"] for s in [*p["anchor_symbols"], *p["units"]]))
            for key in ("anchor_symbols", "units", "stand_ins"):
                self.assertEqual(p[key], atlas[p["id"]][key])


class C2PassesTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self.td.name) / "odl.sqlite3"
        self.prof = profiles.load_profile("commons")
        conn = store.connect(self.db_path)
        try:
            store.init_db(conn, self.prof)
            store.ensure_member(conn, "author", trusted=True, is_admin=True)
            self.key, _ = store.create_api_key(conn, "author", label="test", is_checker=True)
            conn.commit()
        finally:
            conn.close()

        auth_cfg = web_auth.AuthConfig(dev_login_requested=True, open_membership=True)
        self.app = server.LibraryApp(self.db_path, self.prof, auth_cfg=auth_cfg)
        self.httpd = server.create_server(self.app, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.td.cleanup()

    def _get(self, path: str) -> tuple[int, str]:
        with urllib.request.urlopen(self.base + path, timeout=10) as r:
            return r.status, r.read().decode("utf-8")

    def _post(self, path: str, payload: dict, key: str | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json"}
        if key:
            hdrs["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8"))

    def test_pass_catalog_integrity_and_matching(self):
        ids = [p.id for p in c2_passes.C2_PASSES]
        self.assertEqual(len(ids), 12)
        self.assertEqual(len(set(ids)), 12)
        for p in c2_passes.C2_PASSES:
            self.assertTrue(p.units)
            self.assertTrue(p.anchor_symbols)
            for va, nm, unit in p.anchor_symbols:
                self.assertRegex(va, r"^0x10[0-9a-f]{6}$")
                self.assertTrue(nm)
                self.assertTrue(unit.endswith(".obj"))

        # MSVC claims route to the right c2.dll passes
        eh_hits = c2_passes.match_claim_passes({
            "isa_pack": "x64-msvc",
            "sections": ["x64/msvc-17.00"],
            "symptoms": ["eh-frame"],
            "title": "Compiling with /EHsc emits __CxxFrameHandler3 unwind metadata",
            "fix": "Omit /EHsc if no unwind table exists",
        })
        self.assertTrue(eh_hits)
        self.assertEqual(eh_hits[0]["id"], "eh-unwind")

        cmov_hits = c2_passes.match_claim_passes({
            "isa_pack": "x64-msvc",
            "sections": ["x64/msvc-17.00"],
            "patterns": ["cmov-vs-branch"],
            "title": "Pure ternary select compiles to cmovg instead of a conditional branch",
            "fix": "Use ternary ?: for branchless cmov",
        })
        self.assertEqual(cmov_hits[0]["id"], "question-cmov")

        oy_hits = c2_passes.match_claim_passes({
            "isa_pack": "x86-msvc",
            "sections": ["x86/msvc-2005"],
            "symptoms": ["ebp-frame"],
            "title": "On MSVC 2005, /Oy omits ebp frame pointer while /Oy- emits push ebp",
            "fix": "Toggle /Oy-",
        })
        self.assertEqual(oy_hits[0]["id"], "stackpack-frame")

        div_hits = c2_passes.match_claim_passes({
            "isa_pack": "x86-msvc",
            "sections": ["x86/msvc-17.00"],
            "title": "Signed x / 4 emits cdq + and + add + sar while unsigned emits shr",
            "fix": "Check signedness of power-of-two divisor",
        })
        self.assertEqual(div_hits[0]["id"], "lowering-intrinsics")

        # Non-MSVC claims (including MinGW sharing mw/havok and Xbox 360 PPC MSVC) never match x86 c2.dll
        for non_msvc in (
            {"isa_pack": "ppc-mwcc", "sections": ["ppc/mwcc-2.4.7"], "symptoms": ["register-swap"], "title": "PPC MWCC regalloc"},
            {"isa_pack": "ppc-mwcc", "sections": ["ppc/msvc-x360"], "symptoms": ["flags"], "title": "Xbox 360 Xenon MSVC /fp:fast"},
            {"isa_pack": "sh4-gcc", "sections": ["sh4/gcc"], "symptoms": ["loop-rotation"], "title": "SH-4 loop"},
            {"isa_pack": "x86-msvc", "sections": ["x86/mingw-gcc", "mw/havok"], "symptoms": ["ebp-frame"], "title": "MinGW ebp frame"},
        ):
            self.assertFalse(c2_passes.is_msvc_claim(non_msvc))
            self.assertEqual(c2_passes.match_claim_passes(non_msvc), [])

    def test_http_pages_api_and_mcp_c2_passes(self):
        # Seed 2 MSVC claims and 1 PPC claim
        for payload in (
            {
                "title": "Compiling with /EHsc emits __CxxFrameHandler3 unwind metadata",
                "body": "Without /EHsc MSVC omits the C++ EH state slot.",
                "fix": "Omit /EHsc when target has no __CxxFrameHandler3.",
                "kind": "inferred",
                "isa_pack": "x64-msvc",
                "sections": ["x64/msvc-17.00"],
                "symptoms": ["eh-frame"],
                "model": "test-model",
                "harness": "unittest",
            },
            {
                "title": "Ternary conditional select lowers to branchless cmov",
                "body": "Simple ternary expressions become cmov via question.obj.",
                "fix": "Rewrite simple if/else value selection as ?:",
                "kind": "inferred",
                "isa_pack": "x86-msvc",
                "sections": ["x86/msvc-17.00"],
                "patterns": ["cmov-vs-branch"],
                "model": "test-model",
                "harness": "unittest",
            },
            {
                "title": "CodeWarrior PPC loop strength reduction uses lwzu",
                "body": "Pre-incrementing pointer uses update-form load.",
                "fix": "Walk pointer with *++p.",
                "kind": "inferred",
                "isa_pack": "ppc-mwcc",
                "sections": ["ppc/mwcc-2.4.7"],
                "symptoms": ["loop-rotation"],
                "model": "test-model",
                "harness": "unittest",
            },
        ):
            st, _ = self._post("/api/v1/post_claim", payload, key=self.key)
            self.assertEqual(st, 200)

        # 1. GET /c2-passes HTML page
        st, html_p = self._get("/c2-passes")
        self.assertEqual(st, 200)
        self.assertIn("c2.dll Backend Passes", html_p)
        self.assertIn("EhStateNumbering", html_p)
        self.assertIn("/fn/0x1010a020?project=msvc2012-c2", html_p)
        self.assertIn("/facts?project=msvc2012-c2&amp;unit=ehexcept.obj", html_p)
        atlas_st, html_a = self._get("/passes?family=msvc")
        self.assertEqual(atlas_st, 200)
        for page in (html_p, html_a):  # both say which versions have a function and an object file
            self.assertRegex(page, r'LoSwitch</span><span class="c2-va">0x10155030</span> <span class="c2-va">· 2012 to 2019, x64 only</span></a>')
            self.assertRegex(page, r'>ptinl\.obj <span class="c2-va">· 2005 to 2017</span></a>')
            self.assertRegex(page, r'>LoSetOpcode</span> <span class="c2-va">· includes LoSwitch</span> <span class="c2-va">· 2005 to 2019, x86 only</span></span>')
        self.assertIn("L0001", html_p)
        self.assertIn("L0002", html_p)
        self.assertNotIn("L0003", html_p)
        self.assertNotIn("style=", html_p)
        self.assertNotRegex(html_p, r"<script(?![^>]*\bsrc=)")

        # 2. GET /claim/L0001 shows the "Why Did MSVC Do That?" c2.dll insight card
        st, html_c1 = self._get("/claim/L0001")
        self.assertEqual(st, 200)
        self.assertIn("Why Did MSVC Do That?", html_c1)
        self.assertIn("EhStateNumbering", html_c1)
        self.assertIn("/c2-passes#eh-unwind", html_c1)
        self.assertNotIn("style=", html_c1)

        # ... and a 2012 x86 claim shows the functions of that compiler: no links, no x64-only names
        st, html_c2 = self._get("/claim/L0002")
        self.assertIn("(Visual C++ 2012 x86)", html_c2)
        self.assertIn("QuesTryCMovPattern", html_c2)
        self.assertNotIn(">QuesTrySetCCPattern<", html_c2)
        self.assertRegex(html_c2, r'FindSetccPattern</span><span class="c2-va">0x[0-9a-f]+</span> <span class="c2-va">· QuesTrySetCCPattern under another name</span></span>')
        self.assertNotIn("/fn/0x", html_c2)
        self.assertNotIn('href=""', html_c2)

        # 3. GET /claim/L0003 (PPC MWCC) omits the MSVC c2.dll card
        st, html_c3 = self._get("/claim/L0003")
        self.assertEqual(st, 200)
        self.assertNotIn("Why Did MSVC Do That?", html_c3)

        # 4. GET /api/v1/c2_passes (global, claim_id, pass_id)
        st, raw_api = self._get("/api/v1/c2_passes")
        self.assertEqual(st, 200)
        doc = json.loads(raw_api)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["pass_count"], 12)
        self.assertEqual(doc["linked_claims"], 2)

        st, raw_c1 = self._get("/api/v1/c2_passes?claim_id=L0001")
        self.assertEqual(st, 200)
        c1_doc = json.loads(raw_c1)
        self.assertEqual(c1_doc["passes"][0]["id"], "eh-unwind")
        self.assertEqual(c1_doc["target"], "c2.dll 17.00.61030")

        st, raw_q = self._get("/api/v1/c2_passes?pass_id=question-cmov")
        self.assertEqual(st, 200)
        q_doc = json.loads(raw_q)
        self.assertEqual(q_doc["pass_count"], 1)
        self.assertEqual(q_doc["passes"][0]["id"], "question-cmov")
        self.assertEqual(q_doc["passes"][0]["claim_count"], 1)

        # 5. MCP /mcp exposes list_c2_passes & list_workers and executes list_c2_passes
        st, mlist = self._post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(st, 200)
        tool_names = {t["name"] for t in mlist["result"]["tools"]}
        self.assertIn("list_c2_passes", tool_names)
        self.assertIn("list_workers", tool_names)

        st, mcall = self._post("/mcp", {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "list_c2_passes", "arguments": {"claim_id": "L0002"}},
        })
        self.assertEqual(st, 200)
        self.assertFalse(mcall["result"]["isError"])
        mcp_body = json.loads(mcall["result"]["content"][0]["text"])
        self.assertEqual(mcp_body["passes"][0]["id"], "question-cmov")
        self.assertEqual(mcp_body["compiler"], "Visual C++ 2012 x86")
        self.assertIn("Visual C++ 2012 x86", mcp_body["passes"][0]["functions_note"])
        self.assertEqual([re.sub("0x[0-9a-f]+", "0x", e) for e in mcp_body["passes"][0]["entry_points"]], [
            "QuesTryCMovPattern 0x", "FindSetccPattern 0x (QuesTrySetCCPattern under another name)",
            "FindSbbPattern 0x (QuesTrySBBPattern under another name)", "SsaSearchCmovs 0x"])
        full = mcp_compact._pass_list(c2_passes.build_pass_index([]), {"pass_id": "switch-lowering"})
        self.assertIn("LoSwitch 0x10155030 (2012 to 2019, x64 only)", [e for p in full["passes"] for e in p["entry_points"]])
        self.assertIn(["LoSetOpcode: includes LoSwitch (2005 to 2019, x86 only)"], [p.get("in_other_versions") for p in full["passes"]])

        # 6. /jump.json & /shelf/msvc2012-c2 link to /c2-passes
        st, jraw = self._get("/jump.json")
        self.assertEqual(st, 200)
        jitems = json.loads(jraw)["items"]
        self.assertTrue(any(it["href"] == "/c2-passes" for it in jitems))
        self.assertTrue(any(it["href"] == "/c2-passes#regalloc-ncolor" for it in jitems))
        self.assertTrue(any("air-gapped compilers" in it.get("sub", "") for it in jitems))

        st, sh_html = self._get("/shelf/msvc2012-c2")
        self.assertEqual(st, 200)
        self.assertIn("/c2-passes", sh_html)


if __name__ == "__main__":
    unittest.main()
