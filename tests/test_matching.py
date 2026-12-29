"""First-use questions: natural search phrasing, toolchain-aware find_fix, short MCP replies, and operand-order probes."""
import json
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest

from odl import diff, importers, isa, matching, mcp, probe, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL_SYMPTOMS = ["operand order swapped", "lea base and index swapped", "temporary numbering shifts after inlining"]


class ToolchainParsingTests(unittest.TestCase):
    def test_slugs_and_free_text_name_the_same_compiler(self):
        want = matching.ToolchainId("x64", "msvc", "17.00")
        for text in ("x64/msvc-17.00", "msvc 17.00 x64", "VS2012 x64", "cl 17.00.61030 amd64", "Visual C++ 2012 x64"):
            self.assertEqual(matching.parse_toolchain(text), want, text)
        self.assertEqual(matching.parse_toolchain("x86/msvc-2003"), matching.parse_toolchain("x86/msvc-13.10"))
        self.assertEqual(matching.parse_toolchain("ppc/msvc-x360-14.00").family, "xenon")
        self.assertEqual(matching.parse_toolchain("arm/old-agbcc").family, "old-agbcc")
        for text in ("", "banana", "mw/havok"):
            self.assertFalse(matching.parse_toolchain(text), text)

    def test_tiers(self):
        asked = matching.parse_toolchain("x64/msvc-17.00")
        self.assertEqual(matching.toolchain_tier(asked, ["mw/havok", "x64/msvc", "x64/msvc-17.00"]), 3)
        self.assertEqual(matching.toolchain_tier(asked, ["x64/msvc"]), 2)
        self.assertEqual(matching.toolchain_tier(asked, ["x64/msvc-2022"]), 1)
        for other in ("x86/msvc-17.00", "x64/gcc", "ppc/msvc-x360"):
            self.assertEqual(matching.toolchain_tier(asked, [other]), 0, other)


class SeededLibraryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.prof = profiles.load_profile("commons")
        cls.app = server.LibraryApp(pathlib.Path(cls.td.name) / "odl.sqlite3", cls.prof)
        cls.conn = store.connect(str(cls.app.db_path))
        m = store.ensure_member(cls.conn, "seed", trusted=True, is_admin=True)
        actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
        importers.seed_synthetic_probes(cls.conn, cls.prof, REPO_ROOT / "probes", actor)

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.td.cleanup()

    def mcp(self, tool, **args):
        r = mcp.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
            profile_id="commons", profile_title="ODL", forbidden_note="", read_tools=server.READ_TOOLS,
            executor=lambda t, a: self.app.execute_tool(t, a, None),
        )["result"]
        text = r["content"][0]["text"]
        self.assertFalse(r["isError"], text)
        return json.loads(text), len(text)

    # ---- search

    def test_natural_questions_find_the_operand_order_claims(self):
        for q in ("commutative operand order symbol key", "lea base index order"):
            hits = store.search_library(self.conn, q)
            self.assertTrue(hits, q)
            self.assertIn("operand-order", store.get_claim(self.conn, hits[0]["ref_id"])["symptoms"], q)
        rep = store.search_report(self.conn, "why are my stack slots in a different order")
        self.assertEqual(rep["mode"], "main words")
        self.assertIn("stack slot layout", rep["hits"][0]["title"])

    def test_symptom_question_falls_back_and_unknown_topic_says_nothing_recorded(self):
        rep = store.search_report(self.conn, "register swap after inlining", toolchain="VS2012 x64")
        self.assertEqual(rep["mode"], "by symptom")
        self.assertTrue(rep["hits"])
        rep = store.search_report(self.conn, "zzzqqq frobnicate")
        self.assertEqual((rep["mode"], rep["hits"]), ("none", []))
        self.assertIn("Nothing is recorded", rep["note"])

    def test_search_toolchain_filter(self):
        every = store.search_report(self.conn, "tail call", 100)["hits"]
        only = store.search_report(self.conn, "tail call", 100, toolchain="x64/msvc-17.00")["hits"]
        self.assertTrue(0 < len(only) < len(every))

    # ---- find_fix

    def test_find_fix_stays_on_the_asked_toolchain_and_ranks_the_topic_first(self):
        rep = store.find_fix_report(self.conn, {"symptoms": REAL_SYMPTOMS, "toolchain": "msvc 17.00 x64", "limit": 12})
        self.assertTrue(rep["results"])
        for c in rep["results"]:
            self.assertIn("x64/msvc", " ".join(c["sections"]), c["title"])
            self.assertTrue(set(c["symptoms"]) & {"operand-order", "inlining"} or c["match"] == "text", c["title"])
        for c in rep["results"][:3]:
            self.assertTrue(set(c["symptoms"]) & {"operand-order", "inlining"}, c["title"])
        self.assertIn("operand-order", rep["results"][0]["symptoms"])
        self.assertNotIn("null-result", rep["results"][0]["tags"])
        self.assertEqual(rep["understood"]["operand order swapped"], ["operand-order"])

    def test_generic_words_never_match_and_the_answer_is_plain(self):
        rep = store.find_fix_report(self.conn, {
            "symptoms": ["wrong order after changes", "values moved later"], "toolchain": "x64/msvc-17.00"})
        self.assertEqual(rep["results"], [])
        self.assertIn("Nothing relevant is recorded for x64/msvc-17.00", rep["note"])
        self.assertIn("register-swap", rep["note"])  # offers the vocabulary

    def test_other_compilers_are_counted_not_listed(self):
        rep = store.find_fix_report(self.conn, {"symptoms": ["x87-fpu-stack"], "toolchain": "x64/msvc-17.00"})
        self.assertEqual(rep["results"], [])
        self.assertGreater(rep["other_toolchains"], 0)
        self.assertIn("other compilers", rep["note"])

    def test_unknown_toolchain_is_reported(self):
        rep = store.find_fix_report(self.conn, {"symptoms": ["register-swap"], "toolchain": "banana"})
        self.assertIn("not recognised", rep["note"])
        self.assertTrue(rep["results"])

    def test_pass_ids_and_plain_register_wording_are_understood(self):
        self.assertEqual(matching.understand("eh-unwind", "x64-msvc").symptoms, ("eh-frame",))
        self.assertEqual(matching.understand("registers are different", "x64-msvc").symptoms, ("register-swap",))

    # ---- MCP replies

    def test_default_replies_are_short_and_detail_full_is_complete(self):
        for tool, args, cap in (
            ("list_c2_passes", {}, 4_000), ("list_compiler_passes", {}, 10_000), ("list_claims", {}, 10_000),
            ("pending_checks", {}, 5_000), ("search_terms", {}, 4_000), ("whoami", {}, 1_000),
            ("find_fix", {"symptoms": REAL_SYMPTOMS, "toolchain": "msvc 17.00 x64"}, 4_500),
        ):
            _obj, size = self.mcp(tool, **args)
            self.assertLess(size, cap, tool)
            _full, full_size = self.mcp(tool, detail="full", **args)
            self.assertGreater(full_size, size, tool)

    def test_short_rows_carry_what_an_agent_acts_on(self):
        obj, _ = self.mcp("find_fix", symptoms=["operand-order"], toolchain="x64/msvc-17.00")
        self.assertLessEqual(len(obj["results"]), 5)
        for k in ("id", "title", "fix", "status", "confidence"):
            self.assertTrue(obj["results"][0][k], k)
        claim, _ = self.mcp("get_claim", id=obj["results"][0]["id"])
        self.assertIn("source_a", claim["claim"]["probe"])
        self.assertGreater(len(claim["claim"]["body"]), 100)
        one, _ = self.mcp("list_c2_passes", pass_id="regalloc-ncolor")
        self.assertTrue(one["passes"][0]["entry_points"])

    def test_http_api_keeps_full_rows(self):
        st, obj = self.app.execute_tool("find_fix", {"symptoms": ["operand-order"]}, None)
        self.assertEqual(st, 200)
        self.assertIn("latest_machine_check", obj["results"][0])

    def test_import_keeps_probe_body_and_tags(self):
        c = store.get_claim(self.conn, "seed:msvc17_first_init_order_lea_operands")
        self.assertIn("symbol-numbering", c["tags"])
        self.assertIn("numbers a local", c["body"])


class OperandOrderTests(unittest.TestCase):
    CASES = (
        ("lea ecx, dword ptr [rbx+rdi]", "lea ecx, dword ptr [rdi+rbx]", True),
        ("mov eax, dword ptr [rbx+rdi]", "mov eax, dword ptr [rdi+rbx]", True),
        ("mulss xmm0, xmm1", "mulss xmm1, xmm0", True),
        ("sub eax, ecx", "sub ecx, eax", False),
        ("mov eax, ecx", "mov ecx, eax", False),
        ("add eax, ecx", "add eax, edx", False),
    )

    @staticmethod
    def _diff(a, b):
        return json.dumps({"instructions": [{"left": "push rbx", "right": "push rbx", "diff_kind": "none"},
                                            {"left": a, "right": b, "diff_kind": "arg_mismatch"}]})

    def test_cli_detector(self):
        pack = isa.load_pack("x64-msvc")
        for a, b, want in self.CASES:
            got = "operand-order" in diff.analyse_diff(self._diff(a, b), pack)["symptoms"]
            self.assertEqual(got, want, f"{a} | {b}")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_browser_detector_agrees(self):
        app_packs = server.LibraryApp.build_isa_packs_json(None)
        js = (
            "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
            "const p=m.hydratePack(i.pack);"
            "console.log(JSON.stringify(i.diffs.map(d=>[...m.analyseDiff(d,p).symptoms].includes('operand-order'))));"
        )
        packs = app_packs.get("packs", app_packs)
        pack = packs["x64-msvc"] if isinstance(packs, dict) else next(p for p in packs if p["id"] == "x64-msvc")
        run = subprocess.run(
            ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
            input=json.dumps({"pack": pack, "diffs": [self._diff(a, b) for a, b, _w in self.CASES]}),
            capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), [w for _a, _b, w in self.CASES])


class NullResultProbeTests(unittest.TestCase):
    def _asm(self, *ins):
        return probe.extract_msvc_proc("\n".join(["f PROC", *("\t" + i for i in ins), "$LN6@f:", "$LN90@f:", "f ENDP"]), "f")

    def test_lengths_are_evaluated(self):
        def asm(n):
            return probe.extract_msvc_proc("f PROC\n" + "\tnop\n" * n + "\tret\t0\nf ENDP\n", "f")

        for key, passes in (("a_insns_lt_b", True), ("b_insns_gt_a", True), ("a_insns_gt_b", False), ("b_insns_lt_a", False)):
            with self.subTest(key=key):
                ok, checks = probe._eval_expect({"asm_differs": True, key: True}, asm(1), asm(2))
                self.assertEqual((ok, [c.name for c in checks], checks[1].detail), (passes, ["asm_differs", key], "A=2 insns, B=3 insns"))
                self.assertFalse(probe._eval_expect({"asm_differs": False, key: True}, asm(1), asm(1))[0])      # equal is neither
                self.assertEqual(len(probe._eval_expect({"asm_differs": True, key: False}, asm(1), asm(2))[1]), 1)

    def test_whether_a_test_says_how_the_sides_differ(self):
        for expect in ({"a_contains": ["^cmov"]}, {"a_contains": ["x"], "b_contains": ["y"]}, {"b_absent": ["x"]}, {"a_insns_lt_b": True}, {"asm_same": True, "asm_differs": False},
                       {"a_order": ["x", "y"], "b_order": ["y", "x"]}, {"a_min_count": {"x": 2}}, {"b_file_contains": ["x"]}):
            with self.subTest(expect=expect):
                self.assertTrue(probe.says_how(expect))
        for expect in ({}, {"asm_differs": True, "summary": "They differ."}, {"a_contains": ["^fmul"], "b_contains": ["^fmul"]}, {"a_contains": []}, {"a_insns_lt_b": False},
                       {"a_order": ["x", "y"], "b_order": ["x", "y"]}, {"allow_metadata_diff": True}):
            with self.subTest(expect=expect):
                self.assertFalse(probe.says_how(expect))

    def test_a_byte_constant_with_another_sign_is_the_same_code(self):
        def asm(row):
            return probe.extract_msvc_proc(f"f PROC\n\t{row}\n\tsete\tal\n\tret\t0\nf ENDP\n", "f")

        def verdicts(a, b):
            a, b = asm(a), asm(b)
            return (probe.same_code(a, b), probe._eval_expect({"asm_differs": True}, a, b)[1][0].passed, probe._eval_expect({"asm_same": True}, a, b)[1][0].passed)

        for a, b in (("cmp\tBYTE PTR _x$[esp-4], -1", "cmp\tBYTE PTR _x$[esp-4], 255"), ("and\tcl, -2", "and\tcl, 254"), ("mov\tr8b, -128", "mov\tr8b, 128")):
            with self.subTest(a=a):
                self.assertNotEqual(asm(a).instructions, asm(b).instructions)      # printed as the compiler printed it
                self.assertEqual(verdicts(a, b), (True, False, True))
        for a, b in (("cmp\tBYTE PTR _x$[esp-4], -1", "cmp\tBYTE PTR _x$[esp-4], 254"), ("cmp\tDWORD PTR _x$[esp-4], -1", "cmp\tDWORD PTR _x$[esp-4], 255"),
                     ("and\tecx, -2", "and\tecx, 254"), ("cmp\tBYTE PTR _x$[esp-4], -1", "cmp\tWORD PTR _x$[esp-4], 255")):
            with self.subTest(a=a, b=b):
                self.assertEqual(verdicts(a, b), (False, True, False))

    def test_asm_same_fails_on_any_real_difference_but_ignores_label_numbers(self):
        exp = {"asm_differs": False, "asm_same": True}
        a = self._asm("jle short $LN6@f", "add eax, ecx")
        self.assertTrue(probe._eval_expect(exp, a, self._asm("jle short $LN90@f", "add eax, ecx"))[0])
        self.assertFalse(probe._eval_expect(exp, a, self._asm("jle short $LN6@f", "add ecx, eax"))[0])

    def _same(self, extract, a, b):
        return probe._same_code(extract(a, "f"), extract(b, "f"))

    def test_msvc_names_become_offsets_and_labels_become_places(self):
        def listing(equates, body):
            return "\n".join(["g PROC", "a$ = 96", "g ENDP", *equates, "f PROC", *body, "f ENDP", ""])

        use = ["\tlea\trcx, QWORD PTR a$[rsp]", "\tcall\ttake"]
        base = listing(["a$ = 32\t; size = 8"], use)
        same, differ = self.assertTrue, self.assertFalse
        x = probe.extract_msvc_proc
        for check, other in (
            (same, listing(["b$1 = 32"], [use[0].replace("a$", "b$1"), use[1]])),
            (same, listing(["b$ = 24"], [use[0].replace("a$[rsp]", "b$[rsp+8]"), use[1]])),
            (differ, listing(["a$ = 40"], use)),
            (differ, listing(["a$ = 32"], [use[0], "\tcall\tTake"])),
            (differ, listing(["a$ = 32"], [use[0], "\tnpad\t2", use[1]])),
            (differ, listing(["a$ = 32", "a$ = 48"], use)),
            (same, listing(["a$ = 32"], [use[0].replace("a$[rsp]", "32[rsp]"), use[1]])),
        ):
            with self.subTest(other):
                check(self._same(x, base, other))
        twice = listing(["a$ = 32", "a$ = 48"], use)     # which offset the row means is not known
        self.assertIn("a$", x(twice, "f").uncompared)
        differ(self._same(x, twice, twice))
        ebp = [f"\tlea\teax, DWORD PTR _a$[ebp+{n}]" for n in (0, 4)]
        differ(self._same(x, listing(["_a$ = -8"], ebp), listing(["_a$ = 8"], ebp)))
        same(self._same(x, listing(["_a$ = -8"], ebp[1:]), listing(["_b$ = -4"], [ebp[0].replace("_a$", "_b$")])))
        differ(self._same(x, *(listing([], [f"\tlea\teax, DWORD PTR [{r}+rcx*4+8]"]) for r in ("rax", "rdx"))))
        # The printed instructions stay as they were.
        self.assertEqual(x(base, "f").instructions, ["lea rcx, qword ptr a$[rsp]", "call take"])

        def table(first, second, extra=()):
            return listing([], ["\tjmp\tDWORD PTR $LN9@f[eax*4]", "$LN1@f:", *extra, "\tinc\teax", "$LN2@f:", "\tret\t0",
                                "$LN9@f:", f"\tDD\t{first}", f"\tDD\t{second}"])
        same(self._same(x, table("$LN1@f", "$LN2@f"), table("$LN1@f", "$LN2@f").replace("$LN1", "$LN71")))
        same(self._same(x, table("$LN1@f", "$LN2@f"), table("$L5", "$LN2@f", ["$L5:"])))
        differ(self._same(x, table("$LN1@f", "$LN2@f"), table("$LN2@f", "$LN1@f")))

    # What cl writes for `int f(int x) { try { get(x); } catch (int) { r = 0; } }` on x64, shortened.
    HANDLER = """
pdata\tSEGMENT
$pdata$?f@@YAHH@Z DD imagerel $LN9
\tDD\timagerel $LN9+20
\tDD\timagerel $unwind$?f@@YAHH@Z
pdata\tENDS
xdata\tSEGMENT
$handlerMap$0$?f@@YAHH@Z DD 00H
\tDD\tFLAT:??_R0H@8
\tDD\timagerel ?catch$0@?0??f@@YAHH@Z@4HA
$tryMap$?f@@YAHH@Z DD 01H
\tDD\timagerel $handlerMap$0$?f@@YAHH@Z
$unwind$?f@@YAHH@Z DD 020f19H
\tDD\timagerel $tryMap$?f@@YAHH@Z
xdata\tENDS
_TEXT\tSEGMENT
r$ = 64
?f@@YAHH@Z PROC\t\t\t; f, COMDAT
$LN9:
\tcall\t?get@@YAHH@Z
$LN5@f:
\tmov\teax, DWORD PTR r$[rsp]
$LN4@f:
\tret\t0
?f@@YAHH@Z ENDP
_TEXT\tENDS
text$x\tSEGMENT
r$ = 64
?catch$0@?0??f@@YAHH@Z@4HA PROC\t; `f'::`1'::catch$0
\tmov\tDWORD PTR r$[rbp], 0
\tlea\trax, $LN5@catch$0
\tret\t0
?catch$0@?0??f@@YAHH@Z@4HA ENDP
text$x\tENDS
"""

    def test_msvc_handlers_and_their_tables_belong_to_the_function(self):
        x, base = probe.extract_msvc_proc, self.HANDLER
        self.assertEqual(x(base, "f").instructions, ["call ?get@@yahh@z", "mov eax, dword ptr r$[rsp]", "ret 0"])
        plain_c = (base.replace("?catch$0@?0??f@@YAHH@Z@4HA", "f$catch$0").replace("?f@@YAHH@Z", "f"))
        for name, listing in (("C++", base), ("extern C", plain_c)):
            self.assertTrue(self._same(x, listing, listing.replace("r$", "other$").replace("$LN5", "$LN75")), name)
            for what, old, new in (
                ("catch block", "[rbp], 0", "[rbp], -1"), ("catch type", "??_R0H@8", "??_R0J@8"),
                ("where it goes on", "$LN5@catch$0", "$LN4@catch$0"), ("try map", "DD 01H", "DD 02H"),
                ("unwind data", "020f19H", "020f1aH"), ("length", "$LN9+20", "$LN9+24"),
            ):
                with self.subTest(what, name=name):
                    self.assertIn(old, listing)
                    self.assertFalse(self._same(x, listing, listing.replace(old, new)))
        self.assertFalse(self._same(x, base, base.replace("catch$", "dtor$")))      # a cleanup with the same rows
        twice = base.replace("r$[rbp], 0\n", "r$[rbp], 0\n$LN5@x:\n")     # which $LN5 the handler means is not known
        self.assertNotEqual(twice, base)
        self.assertFalse(self._same(x, twice, twice))
        # Another function's handler does not count, and a listing without the handler shows nothing.
        other = base + base.replace("f@@", "g@@").replace("[rbp], 0", "[rbp], 7")
        self.assertTrue(self._same(x, base, other))
        cut = base[:base.index("text$x\tSEGMENT")]
        self.assertIn("catch$0", x(cut, "f").uncompared)
        self.assertFalse(self._same(x, cut, cut))
        self.assertTrue(self._same(x, base, base + base[base.index("text$x\tSEGMENT"):]))     # cl 19 lists it twice

    def test_msvc_handlers_inside_or_after_the_function(self):
        x = probe.extract_msvc_proc
        x86 = ("xdata$x\tSEGMENT\n__ehfuncinfo$f DD 01H\n\tDD\tFLAT:__catch$f$0\n\tDD\tFLAT:??_R0H@8\nxdata$x\tENDS\n"
               "_TEXT\tSEGMENT\nf PROC\n\tret\t0\n__catch$f$0:\n\tmov\teax, 1\n_TEXT\tENDS\ntext$x\tSEGMENT\n"
               "__ehhandler$f:\n\tmov\teax, OFFSET __ehfuncinfo$f\n\tjmp\thandler\ntext$x\tENDS\nf ENDP\n")
        x360 = (".xdata\tSEGMENT\n$T25\tDD\t02H\n\tDD\t$LN6@f\n\t.code\nf PROC NEAR\n\t DCD |$T25|\n\t blr\nf ENDP\n"
                "\t\t; f\n$LN6@f:\n\t li           r3,5\n\t blr\nPUBLIC\tg\n")
        for text, edits in ((x86, (("eax, 1", "eax, 2"), ("??_R0H@8", "??_R0J@8"), ("jmp\thandler", "jmp\tother"))),
                            (x360, (("r3,5", "r3,6"), ("DD\t02H", "DD\t03H")))):
            self.assertTrue(self._same(x, text, text.replace("$T25", "$T99").replace("$LN6", "$LN8")))
            for old, new in edits:
                with self.subTest(old):
                    self.assertIn(old, text)
                    self.assertFalse(self._same(x, text, text.replace(old, new)))

    def test_msvc_made_up_names_do_not_count(self):
        x = probe.extract_msvc_proc

        def listing(number, first, hashed, before=""):
            return (f"CONST\tSEGMENT\n{before}$SG{number} DB '{first}', 00H\n$SG{number + 1} DB 'b', 00H\nCONST\tENDS\nf PROC\n"
                    f"\tlea\trcx, OFFSET FLAT:$SG{number}\n\tcall\t?w@?A0x{hashed}@@YAXPEBD@Z\nf ENDP\n")
        a = listing(10, "a;1", "bd41066c")
        self.assertTrue(self._same(x, a, listing(13, "a;1", "e6deff1e", "$SG10 DB 'x', 00H\n")))
        self.assertFalse(self._same(x, a, listing(10, "a;2", "bd41066c")))
        self.assertFalse(self._same(x, a, a.replace("FLAT:$SG10", "FLAT:$SG11")))
        self.assertFalse(self._same(x, a, a.replace("?w@", "?v@")))
        gone = a.replace("$SG10 DB", "$SG12 DB")
        self.assertFalse(self._same(x, gone, gone))

        three = a.replace("\tcall", "\tlea\trdx, OFFSET FLAT:$SG11\n\tlea\tr8, OFFSET FLAT:$SG10\n\tcall")
        self.assertTrue(self._same(x, three, three))
        self.assertFalse(self._same(x, three, three.replace("r8, OFFSET FLAT:$SG10", "r8, OFFSET FLAT:$SG11")))

    def test_msvc_throw_tables_belong_to_the_function(self):
        # What cl writes for `throw K(1);`, shortened. These names have no `$`; the segment tells what they are.
        text = """
xdata$x\tSEGMENT
_CT??_R0?AUK@@@8 DD 00H
\tDD\timagerel ??_R0?AUK@@@8
\tORG $+4
\tDD\t04H
_TI1?AUK@@ DD\t00H
\tDD\t00H
\tDD\timagerel _CT??_R0?AUK@@@8
xdata$x\tENDS
_TEXT\tSEGMENT
f PROC
\tlea\trdx, OFFSET FLAT:_TI1?AUK@@
\tcall\t_CxxThrowException
f ENDP
_TEXT\tENDS
"""
        x = probe.extract_msvc_proc
        self.assertTrue(self._same(x, text, text))
        for what, old, new in (("destructor", "DD\t00H\n\tDD\timagerel _CT", "DD\timagerel ??1K@@QEAA@XZ\n\tDD\timagerel _CT"),
                               ("type", "imagerel ??_R0?AUK@@@8", "imagerel ??_R0?AUM@@@8"), ("size, after a gap", "04H", "08H")):
            with self.subTest(what):
                self.assertIn(old, text)
                self.assertFalse(self._same(x, text, text.replace(old, new)))

    def test_msvc_constants_with_a_name(self):
        x = probe.extract_msvc_proc
        pc = """_DATA\tSEGMENT
m\tDD\t07H
\tDD\t08H
_DATA\tENDS
CONST\tSEGMENT
t\tDW\t01H
\tORG $+6
\tDQ\tFLAT:??_C@_01@x?$AA@
\tDQ\tFLAT:?w@?A0xbd41066c@@3QBHB+4
\tORG $+16
?w@?A0xbd41066c@@3QBHB DD 011H\t\t; w
\tDD\t012H
unused\tDD\t013H
CONST\tENDS
CONST\tSEGMENT
??_C@_01@x?$AA@ DB 'x', 00H\t\t\t; `string'
CONST\tENDS
rdata$r\tSEGMENT
??_R4V@@6B@ DD\t041H
rdata$r\tENDS
CONST\tSEGMENT
??_7V@@6B@ DQ\tFLAT:??_R4V@@6B@
\tDQ\tFLAT:?a@V@@UEAAHXZ
CONST\tENDS
_TEXT\tSEGMENT
f\tPROC
\tlea\trdx, OFFSET FLAT:??_7V@@6B@
\tmovsx\teax, WORD PTR t[rcx]
\tadd\teax, DWORD PTR m[rcx]
\tret\t0
f\tENDP
_TEXT\tENDS
"""
        self.assertEqual(x(pc, "f").uncompared, "")
        counts = [("DW\t01H", "DW\t02H"), ("$+6", "$+2"), ("$+16", "$+24"), ("3QBHB+4", "3QBHB+8"), ("DD\t012H", "DD\t0aH"), ("'x', 00H", "'y', 00H"),
                  ("041H", "042H"), ("?a@V", "?b@V")]
        for old, new in counts:
            with self.subTest(old, counts=True):
                self.assertIn(old, pc)
                self.assertFalse(self._same(x, pc, pc.replace(old, new)))
        for what, old, new in (("a variable", "07H", "09H"), ("not used", "013H", "014H"), ("a comment", "; w", "; v"), ("made up by the compiler", "bd41066c", "e6deff1e")):
            with self.subTest(what, counts=False):
                self.assertIn(old, pc)
                self.assertTrue(self._same(x, pc, pc.replace(old, new)))
        self.assertFalse(self._same(x, pc, pc.replace("t\tDW", "u\tDW").replace(" t[", " u[")))       # another name, as before

        # Xbox 360: one constant is reached through the address of another, and a section has only its name.
        x360 = """\t.data
m\tDD\t07H
\t.rdata
t\tDD\t01H
u\tDD\t02H
$SG10\tDB\t'x', 00H
;\tCOMDAT v
.rdata\tSEGMENT
v\tDD\t03H
\t.code
f PROC NEAR
\tlis          r11,t
\taddi         r10,r11,t
\tlwz          r3,4(r10)
\tlis          r11,m
\tblr
f\tENDP
END
"""
        for value, same in (("01H", False), ("02H", False), ("03H", True), ("07H", True), ("$SG1", True)):
            with self.subTest(value):
                self.assertIn(value, x360)
                self.assertEqual(self._same(x, x360, x360.replace(value, "$SG2" if "$" in value else "09H")), same)

    def test_gnu_constants_with_a_name(self):
        listing = """\t.text
f:
\tmovl\tt(,%rdi,4), %eax
\taddl\tm(,%rdi,4), %eax
\tret
\t.size\tf, .-f
\t.data
m:
\t.long\t7
\t.size\tm, 4
\t.section\t.rodata
u:
\t.long\t5
\t.size\tu, 4
t:
\t.long\t1
\t.zero\t12
\t.size\tt, 16
"""
        for value, same in (("long\t1", False), ("zero\t12", False), ("long\t5", True), ("long\t7", True)):
            for section in (".section\t.rodata", ".section\t.data.rel.ro.local,\"aw\"", '.section\t.rdata,"dr"', ".section\t__TEXT,__const"):
                with self.subTest(value, section=section):
                    text = listing.replace(".section\t.rodata", section)
                    self.assertEqual(self._same(probe.extract_gnu_proc, text, text.replace(value, value + "0")), same)

    def test_text_in_quotes_is_compared_to_the_letter(self):
        def msvc(text):
            return f"CONST\tSEGMENT\n$SG7\tDB\t'{text}', 00H\nCONST\tENDS\nf PROC\n\tlea\trcx, OFFSET FLAT:$SG7\n\tcall\ttake\nf ENDP\n"

        def in_catch(text):
            return msvc(text).replace("f PROC", "f$catch$0 PROC").replace("f ENDP", "f$catch$0 ENDP\nf PROC\n\tcall\tg\nf ENDP")

        def gnu(text):
            return f'\t.section\t.rodata.str1.1\n.LC0:\n\t.string\t"{text}"\n\t.text\nf:\n\tleaq\t.LC0(%rip), %rdi\n\tjmp\ttake\n'

        pairs = [("%d,%d", "%d, %d"), ("a  b", "a b"), ("ab  ", "ab "), (" ab", "  ab"), ("a\tb", "a b")]
        for extract, listing, more in (
            (probe.extract_msvc_proc, msvc, [("it''s  a", "it''s a"), ("[a+0]", "[a]"), ("n 4[a]", "n [a+4]")]),
            (probe.extract_msvc_proc, in_catch, [("it''s  a", "it''s a")]),
            (probe.extract_gnu_proc, gnu, [('say \\"a  b', 'say \\"a b'), ("it's  a", "it's a")]),
        ):
            for a, b in pairs + more:
                with self.subTest(listing.__name__, a=a, b=b):
                    self.assertTrue(self._same(extract, listing(a), listing(a)))
                    self.assertFalse(self._same(extract, listing(a), listing(b)))
        for row in ("\tDB\t'a  b'", "$L1:\tDB\t'a  b'", "\tcmp\teax, 'a  b'"):
            code = f"f PROC\n{row}\nf ENDP\n"
            self.assertFalse(self._same(probe.extract_msvc_proc, code, code.replace("a  b", "a b")), row)
        # Blanks around the text do not count.
        self.assertTrue(self._same(probe.extract_msvc_proc, msvc("ab"), msvc("ab").replace("DB\t'ab', 00H", "DB 'ab',00H")))
        # A quote that is not closed runs to the end of the row.
        cut = msvc("a; 1").replace("1', 00H", "1")
        self.assertTrue(self._same(probe.extract_msvc_proc, cut, cut))
        for new in ("; 2", ";  1"):
            self.assertFalse(self._same(probe.extract_msvc_proc, cut, cut.replace("; 1", new)))

    def test_gnu_tables_constants_and_cold_part_belong_to_the_function(self):
        x = probe.extract_gnu_proc
        text = """
\t.section .rodata.str1.1
.LC0:
\t.string "left # 1"
.LC1:
\t.string "unrelated"
\t.text
f:
.LFB0:
\t.cfi_personality 0x3,__gxx_personality_v0
\t.cfi_lsda 0x3,.LLSDA0
\tlea rdi, .LC0[rip]
.LEHB0:
\tcall g
.LEHE0:
\tjmp [QWORD PTR .LJTI0[0+rax*8]]
.L4:
\tret
\t.section .text.unlikely
f.cold:
.L5:
\tcall one
\t.cfi_endproc
\t.section .gcc_except_table
.LLSDA0:
\t.uleb128 .LLSDATT0-.LLSDATTD0
.LLSDATTD0:
\t.uleb128 .L5-.LFB0
\t.align 4
\t.long _ZTIi
.LLSDATT0:
\t.section .rodata
.LJTI0:
\t.quad .L4
\t.quad .L5
"""
        self.assertEqual(x(text, "f").uncompared, "")
        self.assertTrue(self._same(x, text, text.replace(".LC0", ".LC7").replace(".L4", ".L9").replace("unrelated", "other")))
        for old, new in (("left # 1", "left # 2"), ("_ZTIi", "_ZTIl"), ("call one", "call two"), ("quad .L4", "quad .L5"),
                         (".L5-.LFB0", ".L4-.LFB0")):
            with self.subTest(old):
                self.assertFalse(self._same(x, text, text.replace(old, new)))
        far = "f:\n\tjmp f.cold\n\t.cfi_endproc\nf.cold:\n\tcall one\n\t.cfi_endproc\n"
        self.assertTrue(self._same(x, far, far))
        self.assertFalse(self._same(x, far, far.replace("one", "two")))
        cut = text[:text.index("\t.section .gcc_except_table")]
        self.assertFalse(self._same(x, cut, cut))
        arm = "f:\n\t@ frame = 0\n\tldr\tr0, .L3\t@ one\n\tbx\tlr\n.L3:\t@ two\n\t.word\t1\n"
        self.assertTrue(self._same(x, arm, arm.replace("one", "x").replace("two", "y").replace("frame = 0", "frame = 8")))
        self.assertFalse(self._same(x, arm, arm.replace("word\t1", "word\t2")))

    def test_disassembly_is_completed_with_the_data_of_the_object(self):
        def section(name, kind, flags, body=b"", link=0, info=0, size=0):
            return name, kind, flags, body, link, info, size

        def elf(table, symbol_at=0, target=1, data_name="extab"):
            names, body, heads = b"\0", b"", b"\0" * 40
            symbols = b"\0" * 16 + struct.pack(">IIIBBH", 1, symbol_at, 4, 0, 0, 1) + struct.pack(">IIIBBH", 4, 0, 4, 0, 0, 1)
            parts = [section(data_name, 1, 2, table), section(".text", 1, 6, b"\x4e\x80\x00\x20"),
                     section(".symtab", 2, 0, symbols, 4, 0, 16), section(".strtab", 3, 0, b"\0@9\0@7\0"),
                     section(".relaextab", 4, 0, struct.pack(">IIi", 0, target << 8 | 1, 0), 3, 1, 12), section(".names", 3, 0)]
            for i, (name, kind, flags, content, link, info, size) in enumerate(parts):
                at = len(names)
                names += name.encode() + b"\0"
                if i == len(parts) - 1:
                    content = names
                heads += struct.pack(">10I", at, kind, flags, 0, 52 + len(body), len(content), link, info, 4, size)
                body += content
            head = b"\x7fELF\x01\x02\x01" + b"\0" * 9
            head += struct.pack(">HHIIIIIHHHHHH", 1, 20, 1, 0, 0, 52 + len(body), 0, 52, 0, 0, 40, len(parts) + 1, len(parts))
            return head + body + heads

        ret = "00000000 <f>:\n   0:\t4e 80 00 20 \tblr\n"
        jump = "00000000 <f>:\n   0:\t4e 80 04 20 \tbctr\n"
        constant = "00000000 <f>:\n   0:\tc0 00 00 00 \tlfs     f0,0(0)\n\t\t\t0: R_PPC_EMB_SDA21\t@9\n"

        def same(text, a, b):
            with tempfile.TemporaryDirectory() as d:
                sides = []
                for data in (a, b):
                    path = pathlib.Path(d) / "side.o"
                    if data is not None:
                        path.write_bytes(data)
                    sides.append(probe._add_object_data(probe.extract_objdump_proc(text, "f"), path))
                    path.unlink(missing_ok=True)
                return probe.same_code(*sides)

        one = elf(b"\0\0\0\1")
        self.assertTrue(same(ret, one, one))
        self.assertFalse(same(ret, one, elf(b"\0\0\0\2")))
        self.assertFalse(same(ret, one, elf(b"\0\0\0\1", symbol_at=2)))
        self.assertFalse(same(ret, one, elf(b"\0\0\0\1", target=2)))
        plain, changed = (elf(b"\0\0\0" + n, data_name=".data") for n in (b"\1", b"\2"))
        self.assertTrue(same(ret, plain, changed))
        for text in (jump, constant):
            self.assertTrue(probe.extract_objdump_proc(text, "f").uncompared)
            self.assertTrue(same(text, plain, plain))
            self.assertFalse(same(text, plain, changed))
        for unreadable in (None, b"\x7fELF\x01\x02", b"MZ .gcc_except_table"):
            self.assertFalse(same(ret, unreadable, unreadable))
        cold = ret + "\t\t\t0: R_X86_64_PC32\t.text.unlikely-0x4\n"
        self.assertFalse(self._same(probe.extract_objdump_proc, cold, cold))
        cold += "00000000 <f.cold>:\n   0:\t90 \tnop\n"
        self.assertTrue(self._same(probe.extract_objdump_proc, cold, cold))
        self.assertFalse(self._same(probe.extract_objdump_proc, cold, cold.replace("nop", "ud2")))
        jumps = cold.replace("90 \tnop", "ff e0 \tjmp    rax")
        self.assertIn("jump table", probe.extract_objdump_proc(jumps, "f").uncompared)
        self.assertFalse(self._same(probe.extract_objdump_proc, jumps, jumps))

    def test_nothing_is_the_same_without_a_listing(self):
        by_hand = probe.CompiledAsm("f", ["ret 0"], "ret 0", "ret 0")
        self.assertFalse(probe.same_code(by_hand, by_hand))

    def test_other_parsers_keep_jump_targets_and_name_case(self):
        def gnu(*rows):
            return "\n".join(["f:", *rows, "\t.size f, .-f", ""])

        def mwcc(*rows):
            return "\n".join(["f:", *rows, ".endfn f", ""])

        for extract, wrap in ((probe.extract_gnu_proc, gnu), (probe.extract_mwcc_proc, mwcc)):
            with self.subTest(extract.__name__):
                a = wrap("\tjne .L3", "\tcall one", ".L3:", "\tcall two", "\tret")
                self.assertTrue(self._same(extract, a, a.replace(".L3", ".L8")))
                self.assertFalse(self._same(extract, a, wrap("\tjne .L3", "\tcall one", "\tcall two", ".L3:", "\tret")))
                self.assertFalse(self._same(extract, a, a.replace("one", "One")))
        self.assertFalse(self._same(probe.extract_gnu_proc, gnu("\tret", "\t.word 1"), gnu("\tret", "\t.word 2")))
        for kind in (".byte", ".2byte"):
            self.assertFalse(self._same(probe.extract_gnu_proc, gnu("\tret", f"\t{kind} 1"), gnu("\tret", f"\t{kind} 2")))
        for row in ("\tbctr", "\tlfs f0, @5@sda21(r2)"):
            self.assertFalse(self._same(probe.extract_mwcc_proc, mwcc(row), mwcc(row)), row)
        dump = "00000000 <f>:\n   0:\te8 00 00 00 00\tcall   5 <f+0x5>\n\t\t\t1: R_386_PC32\tone\n   5:\tc3\tret\n"
        self.assertTrue(self._same(probe.extract_objdump_proc, dump, dump))
        self.assertFalse(self._same(probe.extract_objdump_proc, dump, dump.replace("one", "One")))

    def test_asm_same_needs_asm_differs_false(self):
        doc = json.loads((REPO_ROOT / "probes/x64-msvc-17.00/msvc17_source_operand_swap_no_effect.json").read_text("utf-8"))
        probe.validate_probe_doc(doc)
        doc["probe"]["expect"].pop("asm_differs")
        with self.assertRaises(probe.ProbeError):
            probe.validate_probe_doc(doc)


if __name__ == "__main__":
    unittest.main()
