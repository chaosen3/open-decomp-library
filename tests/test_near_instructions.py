"""Rules found by the instructions that differ. Every listing here is made up."""
import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from odl import diff, isa, mnemonics, profiles, server, store

DIFF = """--- target
+++ mine
  mov eax, dword ptr [esp+4]
- movsx eax, byte ptr [eax]
+ movzx eax, byte ptr [eax]
  ret 0
"""


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class NearTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(td.cleanup)
        self.conn = store.connect(str(pathlib.Path(td.name) / "t.sqlite3"))
        self.addCleanup(self.conn.close)
        store.init_db(self.conn)
        m = store.ensure_member(self.conn, "tester", trusted=True)
        self.actor = store.Actor(member_id=m["id"], login="tester", is_admin=False, model="test", harness="test")
        self.sign = self.post("On MSVC 2012 x86, a signed char loads with movsx and an unsigned char with movzx", "Declare it char for movsx.")
        self.other = self.post("On MSVC 2012 x86, a saved float goes through fld and fstp", "Copy the struct instead.")
        self.sent = []

    def post(self, title, fix):
        return store.post_claim(self.conn, profiles.load_profile("commons"), self.actor, {
            "title": title, "body": "Measured with a small test.", "fix": fix, "isa": "x86-msvc", "sections": ["x86/msvc-17.00"], "kind": "belief",
        })["id"]

    def opener(self, old=False):
        def send(req, timeout=0):
            tool, body = req.full_url.rsplit("/", 1)[1], json.loads(req.data)
            self.sent.append((tool, body))
            if tool == "search_terms":
                out = {"terms": store.search_terms(self.conn)}
            elif tool == "instruction_words":
                if old:
                    return Reply(b'{"ok": false, "error": "unknown tool"}')
                out = store.instruction_words(self.conn, body)
            else:
                out = store.find_fix_report(self.conn, body)
            return Reply(json.dumps({"ok": True, **out}).encode())
        return send

    def ask(self, old=False):
        pack = isa.load_pack("x86-msvc")
        feats = diff.analyse_diff(DIFF, pack)
        self.assertEqual(feats["instructions"], ["movsx", "movzx"])
        return diff.query_library(feats, pack, "http://library", toolchain="x86/msvc-17.00", opener=self.opener(old))

    def test_the_rule_that_names_them_is_found_and_the_names_are_not_sent(self):
        res, query = self.ask()
        self.assertEqual(res["results"][0]["id"], self.sign)
        self.assertIn("names the instructions that differ", res["results"][0]["why"])
        self.assertEqual(query["near"], {self.sign: 1.0})
        self.assertNotIn("mov", json.dumps([body for _tool, body in self.sent]))

    def test_an_older_library_is_asked_as_before(self):
        res, query = self.ask(old=True)
        self.assertNotIn("near", query)
        self.assertTrue(res["ok"])

    def test_near_is_checked(self):
        for bad in ([self.sign], {self.sign: 2}, {self.sign: -1}, {self.sign: True}, {self.sign: "1"}, {f"L{i}": 1 for i in range(101)}):
            with self.assertRaises(store.StoreError):
                store.find_fix_report(self.conn, {"near": bad})
        self.assertEqual(store.find_fix(self.conn, {"near": {"L9999": 1}, "toolchain": "x86/msvc-17.00"}), [])

    def test_only_the_compiler_asked_for(self):
        self.assertEqual([r[0] for r in store.instruction_words(self.conn, {"toolchain": "x86/msvc-17.00"})["rules"]], [self.sign, self.other])
        self.assertEqual(store.instruction_words(self.conn, {"toolchain": "x64/msvc-17.00"})["rules"], [])
        self.assertEqual(store.find_fix(self.conn, {"near": {self.sign: 1}, "toolchain": "x64/msvc-17.00"}), [])

    def test_the_server_keeps_the_table_until_a_rule_changes(self):
        app = server.LibraryApp(self.conn.execute("PRAGMA database_list").fetchone()["file"], profiles.load_profile("commons"))
        ask = lambda: app._dispatch_read(self.conn, None, "instruction_words", {"toolchain": "x86/msvc-17.00"})["rules"]
        with mock.patch.object(store, "instruction_words", wraps=store.instruction_words) as built:
            first = ask()
            self.assertEqual(ask(), first)
            self.assertEqual(built.call_count, 1)
            store.amend_claim(self.conn, self.actor, {"id": self.other, "fix": "Copy the struct with movq.", "reason": "test"})
            self.assertNotEqual(ask(), first)


class DetectorTests(unittest.TestCase):
    def tags(self, a, b):
        r = diff.analyse_diff("--- a\n+++ b\n" + "\n".join([f"- {x}" for x in a] + [f"+ {x}" for x in b]), isa.load_pack("x64-msvc"))
        return r["symptoms"], r["patterns"]

    def test_another_width_is_no_register_swap(self):
        self.assertEqual(self.tags(["test al, al"], ["test eax, eax"]), ([], ["width-extend"]))
        self.assertEqual(self.tags(["dec rdi"], ["dec edi"]), ([], ["width-extend"]))
        self.assertEqual(self.tags(["test ebx, ebx"], ["test edi, edi"])[0], ["register-swap"])

    def test_minus_two(self):
        self.assertNotIn("eh-frame", self.tags(["test rdx, -2"], ["sar rdx, 1"])[0])
        self.assertIn("eh-frame", self.tags(["mov qword ptr $t1[rsp], -2"], ["nop"])[0])
        self.assertIn("eh-frame", self.tags(["mov qword ptr [rsp+32], -2"], ["nop"])[0])


class NameTests(unittest.TestCase):
    def test_names(self):
        for word, arch, name in (
            ("JNZ", "x86", "jne"), ("cmovnbe", "x64", "cmova"), ("vfnmadd213ss", "x64", "vfnmadd213ss"), ("movsdx", "x64", "movsd"),
            ("rlwinm.", "ppc", "rlwinm"), ("move.l", "m68k", "move"), ("b.eq", "arm64", "b.eq"), ("widget", "x86", ""), ("mov", "any", ""),
        ):
            self.assertEqual(mnemonics.mnemonic(word, arch), name, (word, arch))

    def test_a_decorated_name_is_no_instruction(self):
        self.assertEqual(mnemonics.named_in("call ?add@@YAHH@Z; add_one(x), then imul.", "x86"), {"call", "imul"})

    def test_a_rare_instruction_counts_for_more(self):
        rules = [["L0001", "mov bswap", ""], ["L0002", "mov", ""], *([f"L{i:04}", "mov", ""] for i in range(3, 30))]
        near = diff.near_by_instructions(["bswap", "mov"], {"rules": rules})
        self.assertEqual(next(iter(near)), "L0001")
        self.assertLess(near["L0002"], 0.1)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class DiffPageTests(unittest.TestCase):
    """The website's diff page works the same out in the browser."""

    def node(self, code, data):
        js = "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify(" + code + "));"
        run = subprocess.run(["node", "-e", js, str(pathlib.Path(server.__file__).parent / "static" / "search.js")],
                             input=json.dumps(data), capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    # Rows as listings, disassemblers and IDA write them; the left side is compared with a `nop`.
    ROWS = [
        ("x86-msvc", "fadd st, st(1)"), ("x86-msvc", "00401000 fadd st, st(1)"), ("x86-msvc", "401000: 8b 44 24 04 mov eax, [esp+4]"),
        ("x86-msvc", ".text:00401000 mov eax, 28h"), ("x86-msvc", "mov eax, 0FFFFFFFEh"), ("x86-msvc", "mov [esp+0A0h], 00h"),
        ("x86-msvc", "and eax, 0FFh, 1h"), ("x86-msvc", "call sub_10h"), ("x86-msvc", "mov ah, bh"), ("x86-msvc", "setnz al"),
        ("ppc-mwcc", "adde r3, r4, r5"), ("ppc-mwcc", "80001234 7c0802a6 mflr r0"), ("ppc-mwcc", "rlwinm. r3, r3, 0, 1, 1"), ("ppc-mwcc", "dcbf r3, r4"),
        ("sh4-gcc", "bf .L12"), ("m68k-gcc", "abcd d0, d1"), ("m68k-gcc", "4e75 move.l d0, d1"), ("arm-gcc", "f000 f801 bl foo"), ("arm64-gcc", "b.eq .L1"),
    ]

    def test_the_same_instructions_differ(self):
        packs = server.LibraryApp.build_isa_packs_json(None)
        known = {p["id"] for p in packs["packs"]}
        rows = [(p, f"- {row}\n+ nop\n") for p, row in self.ROWS if p in known]
        self.assertGreater(len(rows), 15)
        got = self.node("i.rows.map(([p,d])=>{const k=m.hydratePack(i.packs.packs.find(x=>x.id===p),i.packs.mnemonics);"
                        "return [m.parseDiff(d,k).orig,m.analyseDiff(d,k).instructions]})", {"packs": packs, "rows": rows})
        for (pack_id, text), answer in zip(rows, got):
            pack = isa.load_pack(pack_id)
            self.assertEqual(answer, [diff.parse_diff(text, pack).orig, diff.analyse_diff(text, pack)["instructions"]], text)

    def test_the_same_rules_are_near(self):
        rules = [["L0003", "mov bswap", ""], ["L0001", "mov", "bswap"], ["L0002", "movsx", "mov"], ["L0002", "mov", ""],
                 *([f"L{i:04}", "mov", ""] for i in range(4, 90))]
        asks = [["bswap", "mov"], ["mov"], ["movsx"], ["fld"], []]
        got = self.node("i.asks.map(a=>Object.entries(m.nearByInstructions(a,{rules:i.rules})))", {"asks": asks, "rules": rules})
        self.assertEqual([[tuple(x) for x in g] for g in got], [list(diff.near_by_instructions(a, {"rules": rules}).items()) for a in asks])
        self.assertEqual(self.node("m.nearByInstructions(['mov'],undefined)", {}), {})      # the table did not load

    def test_without_the_names_nothing_is_guessed(self):
        """A browser can hold an /isa_packs.json from before the names were in it, for an hour."""
        packs = server.LibraryApp.build_isa_packs_json(None)
        self.assertEqual(self.node("m.analyseDiff(i.d,m.hydratePack(i.p)).instructions", {"d": DIFF, "p": packs["packs"][-1]}), [])


if __name__ == "__main__":
    unittest.main()
