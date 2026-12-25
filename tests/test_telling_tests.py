"""A rule's test has to tell A from B, wherever it comes from: the web form, the API, a rule file or `odl prove --expect`."""
import json
import pathlib
import re
import signal
import tempfile
import threading
import time
import unittest
import urllib.request

from odl import checker, probe, profiles, prove, server, store, toolchains, web_auth
from tests import test_prove
from tests.test_auth_and_checker import _BrowserClient

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PAIR = {"mode": "synthetic", "toolchain": "x64/msvc-17.00", "flags": "/O2", "symbol": "probe_fn",
        "source_a": "int probe_fn(int x) { return x + 1; }\n", "source_b": "int probe_fn(int x) { return x + 2; }\n"}
#: An `expect` nobody can evaluate as written, and a word of the answer.
BAD_EXPECT = [
    ({"a_contians": ["ret"]}, "no condition 'a_contians'"),
    ({"a_has": ["ret"]}, "no condition 'a_has'"),
    ({"a_contains": "^mov"}, "must be a list"),
    ({"b_absent": {"^mov": 1}}, "must be a list"),
    ({"a_order": "ab"}, "must be a list"),
    ({"a_contains": [7]}, "must be text"),
    ({"a_contains": [""]}, "must be text"),
    ({"a_contains": ["x" * 301]}, "1 to 300 characters"),
    ({"a_contains": ["x"] * 65}, "at most 64"),
    ({"a_contains": ["(mov"]}, "not a valid pattern"),
    ({"a_min_count": ["^mov"]}, "must be an object"),
    ({"a_min_count": {"^mov": "2"}}, "whole number"),
    ({"a_max_count": {"^mov": True}}, "whole number"),
    ({"b_max_count": {"^mov": -1}}, "whole number"),
    ({"a_insns_lt_b": "yes"}, "true or false"),
    ({"asm_differs": 1}, "true or false"),
    ({"summary": ["text"]}, "must be text"),
    ({"asm_same": True}, "requires"),
]


def _doc(**pr):
    return {"schema": probe.SCHEMA_ID, "mode": "synthetic", "id": "telling", "title": "An invented rule", "isa": "x64-msvc", "probe": {**PAIR, **pr}}


def _asm(*rows):
    text = "\n".join(rows)
    return probe.CompiledAsm(symbol="probe_fn", instructions=list(rows), raw_listing=text, full_text=text)


class ExpectTests(unittest.TestCase):
    def test_an_expect_that_cannot_be_evaluated_is_refused(self):
        for bad, words in BAD_EXPECT:
            with self.subTest(expect=str(bad)[:60]), self.assertRaisesRegex(probe.ProbeError, words):
                probe.validate_probe_doc(_doc(expect=bad))
        for bad in (["asm_differs"], "asm_differs"):
            with self.subTest(expect=bad), self.assertRaisesRegex(probe.ProbeError, "must be an object"):
                probe.validate_probe_doc(_doc(expect=bad))
            self.assertFalse(probe.says_how(bad))
        probe.validate_probe_doc(_doc(expect={"asm_differs": True, "a_contains": ["^mov"], "a_min_count": {"^mov": 0}, "b_order": None, "summary": ""}))

    def test_a_test_that_passes_both_ways_does_not_tell_apart(self):
        a, b = _asm("test rcx, rcx", "ret 0"), _asm("test rdx, rdx", "nop", "ret 0")
        for expect, apart in (({"a_contains": ["^test"]}, False), ({"a_contains": ["^test"], "b_absent": ["^call"]}, False), ({}, False),
                              ({"b_contains": ["^nop"]}, True), ({"a_insns_lt_b": True}, True), ({"a_max_count": {"^nop": 0}}, True)):
            with self.subTest(expect=expect):
                self.assertTrue(probe._eval_expect(expect, a, b)[0])
                self.assertEqual(probe.tells_apart(expect, a, b), apart)
        self.assertTrue(probe.tells_apart({"asm_same": True, "asm_differs": False}, a, a))

    @unittest.skipUnless(hasattr(signal, "setitimer"), "needs a Unix timer")
    def test_a_pattern_that_never_ends_is_stopped(self):
        start = time.monotonic()
        with self.assertRaisesRegex(probe.ProbeError, "took longer than"), probe._time_limit(0.3):
            re.search(r"(a+)+$", "a" * 60 + "b")
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    def test_starter_templates_of_the_web_form(self):
        js = (REPO_ROOT / "odl" / "static" / "odl.js").read_text(encoding="utf-8")
        body = js[js.index("var PROBE_TEMPLATES = {") + len("var PROBE_TEMPLATES = "):]
        templates = json.loads(re.sub(r"(?m)^(\s+)(\w+):", r'\1"\2":', body[: body.index("\n    };") + len("\n    }")]))
        self.assertGreater(len(templates), 15)
        registry = toolchains.discover_toolchains()
        for tc, t in templates.items():
            with self.subTest(toolchain=tc):
                expect = {"asm_differs": True, **{k: [t[f]] for k, f in (("a_contains", "a_has"), ("b_contains", "b_has")) if t[f]}}
                doc = _doc(toolchain=tc, flags=t["flags"], flags_b=t["flags_b"], symbol=t["symbol"], source_a=t["source_a"],
                           source_b=t["source_b"] or t["source_a"], expect=expect)
                doc["isa"] = t["isa"]
                probe.validate_probe_doc(doc)
                self.assertTrue(probe.says_how(expect))
                if toolchains.resolve_toolchain(tc, registry):
                    run = probe.verify_probe(doc, registry)
                    self.assertTrue(run.ok and run.tells_apart, (run.error, run.checks, run.a_instructions, run.b_instructions))


class ServerTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db = pathlib.Path(td.name) / "odl.sqlite3"
        self.prof = profiles.load_profile("commons")
        cfg = web_auth.AuthConfig(host="127.0.0.1", dev_login_requested=True, admins=frozenset({"alice"}))
        self.app = server.LibraryApp(db, self.prof, auth_cfg=cfg)
        self.conn = store.connect(str(db))
        self.addCleanup(self.conn.close)
        m = store.ensure_member(self.conn, "seed", trusted=True, is_admin=True)
        self.actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
        self.key, _ = store.create_api_key(self.conn, "bot", label="checker", is_checker=True)
        srv = server.create_server(self.app, "127.0.0.1", 0)
        self.app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def _claim(self, n, expect):
        return store.post_claim(self.conn, self.prof, self.actor, {
            "title": f"Invented rule number {n}", "kind": "measured", "isa": "x64-msvc", "fix": "None needed.", "body": "Invented.",
            "sections": ["x64/msvc-17.00"], "probe": {**PAIR, "source_b": PAIR["source_b"].replace("2", str(n + 2)), "expect": expect}})

    def test_patterns_of_the_web_form_reach_the_checker(self):
        alice = _BrowserClient(self.app.base_url)
        self.assertEqual(alice.post_form("/dev-login", {"login": "alice"})[0], 303)
        form = {
            "csrf": alice.csrf_from(alice.get("/")[2]), "title": "Invented rule from the form", "kind": "measured", "isa": "x64-msvc",
            "fix": "None needed.", "body": "Invented.", "section_cb": ["x64/msvc-17.00"], "probe_toolchain": PAIR["toolchain"],
            "probe_flags": "/O2", "probe_symbol": "probe_fn", "probe_source_a": PAIR["source_a"], "probe_source_b": PAIR["source_b"],
            "probe_summary": "One adds 1, the other 2.", "probe_a_has": "x\\+1$\n^ret", "probe_a_lacks": "x\\+2$", "probe_b_has": "x\\+2$", "probe_b_lacks": "x\\+1$",
        }
        st, hdrs, page = alice.post_form("/new", form)
        self.assertEqual(st, 303, page[-3000:])
        claim = store.get_claim(self.conn, hdrs["Location"].rsplit("/", 1)[-1])
        expect = claim["probe"]["expect"]
        self.assertEqual(expect, {"asm_differs": True, "summary": "One adds 1, the other 2.", "a_contains": ["x\\+1$", "^ret"],
                                  "a_absent": ["x\\+2$"], "b_contains": ["x\\+2$"], "b_absent": ["x\\+1$"]})
        probe.validate_probe_doc(_doc(expect=expect))
        st, _, page = alice.post_form("/new", {**form, "title": "Another invented rule", "probe_a_has": "(open"})
        self.assertEqual(st, 400)
        self.assertIn("not a valid pattern", page)

    def test_a_bad_expect_is_refused_when_posted_and_when_amended(self):
        cid = self._claim(0, {"asm_differs": True, "a_contains": ["x\\+1$"]})["id"]
        for n, (bad, words) in enumerate([*BAD_EXPECT, (["asm_differs"], "must be an object")]):
            with self.subTest(expect=str(bad)[:60]):
                with self.assertRaisesRegex(store.StoreError, words):
                    self._claim(n + 1, bad)
                with self.assertRaisesRegex(store.StoreError, words):
                    store.amend_claim(self.conn, self.actor, {"id": cid, "reason": "A better test.", "probe": {**PAIR, "expect": bad}})

    def test_a_broken_character_is_refused_and_an_old_one_breaks_no_reply(self):
        def read(path):
            with urllib.request.urlopen(self.app.base_url + path, timeout=20) as r:
                return r.status, r.read().decode("utf-8")

        half = "\ud800"
        base = {"title": "Invented rule", "kind": "measured", "isa": "x64-msvc", "fix": "None.", "body": "Invented.", "sections": ["x64/msvc-17.00"], "model": "m", "harness": "h"}
        good = {"asm_differs": True, "a_contains": ["x\\+1$"]}
        for name, more in (("pattern", {"probe": {**PAIR, "expect": {**good, "a_absent": [half]}}}), ("summary", {"probe": {**PAIR, "expect": {**good, "summary": half}}}),
                           ("another field", {"probe": {**PAIR, "expect": good, "oracle": half}}), ("a name", {"probe": {**PAIR, "expect": good, half: 1}}),
                           ("tag", {"tags": [half], "probe": {**PAIR, "expect": good}})):
            with self.subTest(name):
                resp = checker._api_call(self.app.base_url, "post_claim", {**base, **more}, self.key)
                self.assertIn("broken character", resp.get("error", ""), resp)
                if name != "tag":
                    with self.assertRaisesRegex(store.StoreError, "broken character"):
                        store.post_claim(self.conn, self.prof, self.actor, {**base, **more})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0], 0)
        deep = {"q": "x"}
        for _ in range(3000):
            deep = {"q": deep}
        self.assertEqual(self.app.execute_tool("search_library", deep, None)[0], 400)
        # A whole pair is a character like any other.
        cid = self._claim(1, {**good, "summary": "\U0001f600"})["id"]
        self.assertTrue(checker._api_call(self.app.base_url, "get_claim", {"id": cid, "note": "\U0001f600"}, self.key)["ok"])
        # A rule stored by an older server.
        self.conn.execute("UPDATE claims SET probe = ? WHERE id = ?", (json.dumps({**PAIR, "expect": {**good, "summary": "old " + half}}), cid))
        self.conn.commit()
        self.assertIn(cid, [p["id"] for p in checker._api_call(self.app.base_url, "pending_checks", {"limit": 50}, self.key)["pending"]])
        for path in ("/export/bundle.json", f"/claim/{cid}", "/"):
            with self.subTest(path):
                self.assertEqual(read(path)[0], 200)

    def test_what_the_checker_always_refuses_is_not_stored(self):
        good = {"asm_differs": True, "a_contains": ["x\\+1$"]}
        listing = "\n".join(f"0000000{n}: 8b 41 0{n}  mov eax, dword ptr [rcx+{n}]" for n in range(1, 9))
        for name, more in (("same sides", {"source_b": PAIR["source_a"]}), ("listing", {"expect": {**good, "summary": listing}}), ("too long", {"source_a": "//" + "x" * 70000})):
            pr = {**PAIR, "expect": good, **more}
            with self.subTest(name):
                with self.assertRaises(probe.ProbeError):
                    probe.validate_probe_doc(_doc(**pr))
                with self.assertRaises(store.StoreError):
                    store.post_claim(self.conn, self.prof, self.actor, {"title": "Invented rule", "kind": "measured", "isa": "x64-msvc", "fix": "None.", "body": "Invented.",
                                                                         "sections": ["x64/msvc-17.00"], "probe": pr})

    def test_one_bad_rule_does_not_hold_up_the_queue(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        fake = pathlib.Path(td.name) / "fake_cl.py"
        fake.write_text(test_prove.FAKE_CL, encoding="utf-8")
        config = pathlib.Path(td.name) / "toolchains.json"
        config.write_text(json.dumps({"toolchains": [{"id": PAIR["toolchain"], "driver": "msvc", "arch": "x64", "isa_pack": "x64-msvc", "version": "17.00.0",
                                                      "wrapper": [test_prove.sys.executable, "-s", "-B"], "compiler": str(fake)}]}), encoding="utf-8")
        ids = [self._claim(n, {"asm_differs": True, **more})["id"] for n, more in enumerate(({"a_contains": ["x\\+1$"]}, {"a_contains": ["x\\+1$"]}, {}))]
        # A rule stored by an older server, which took any condition.
        row = self.conn.execute("SELECT * FROM claims WHERE id = ?", (ids[0],)).fetchone()
        col = next(k for k in row.keys() if "probe" in k and "a_contains" in str(row[k]))
        self.conn.execute(f"UPDATE claims SET {col} = ? WHERE id = ?", (row[col].replace("a_contains", "a_contians"), ids[0]))
        self.conn.commit()
        res = checker.run_once(self.app.base_url, self.key, toolchains.load_config_file(config), out=lambda *a, **k: None)
        self.assertEqual((res["checked"], res["passed"], res["failed"]), (3, 2, 1))
        checks = {i: store.get_claim(self.conn, i)["latest_machine_check"] for i in ids}
        self.assertEqual([bool(checks[i]["agrees"]) for i in ids], [False, True, True])
        self.assertIn("a_contians", checks[ids[0]]["note"])
        self.assertEqual([(checks[i]["verdicts"] or {}).get("tells_apart") for i in ids], [None, True, False])
        weak = "It does not test how they differ"
        self.assertEqual([weak in self.app.render_claim(i, "blue", "cozy")[1].decode("utf-8") for i in ids], [False, False, True])

    def test_the_banner_goes_by_what_was_measured(self):
        weak = "It does not test how they differ"
        named, bare = {"asm_differs": True, "a_contains": ["^ret"]}, {"asm_differs": True}
        for n, (expect, verdicts, shown) in enumerate((
            (named, {}, False), (named, {"tells_apart": True}, False), (named, {"tells_apart": False}, True), (bare, {}, True),
            ({"asm_differs": False, "a_contains": ["^ret"], "b_contains": ["^ret"]}, {"tells_apart": False}, False),
        )):
            with self.subTest(expect=expect, verdicts=verdicts):
                cid = self._claim(n, expect)["id"]
                resp = checker._api_call(self.app.base_url, "post_check", {"id": cid, "agrees": True, "kit_version": "fake", "verdicts": verdicts, "note": "n", "model": "m", "harness": "h"}, self.key)
                self.assertTrue(resp.get("ok"), resp)
                self.assertEqual(weak in self.app.render_claim(cid, "blue", "cozy")[1].decode("utf-8"), shown)


class OwnExpectationTests(unittest.TestCase):
    """`odl prove --expect`, on the stand-in compiler of test_prove."""

    TC, A, OTHER = (getattr(test_prove.NoEffectTests, k) for k in ("TC", "A", "OTHER"))
    setUp, _prove = test_prove.NoEffectTests.setUp, test_prove.NoEffectTests._prove

    def _expect(self, expect, a=None, b=None):
        return self._prove(a or self.A, b or self.OTHER, no_effect=False, expect=json.dumps(expect))

    def test_whole_listing_conditions_are_checked_on_the_whole_listing(self):
        a, b = "int probe_fn(int x) { handler_1; return x; }\n", "int probe_fn(int x) { return x + 1; }\n"
        res = self._expect({"a_file_contains": ["catch\\$0 PROC"], "b_file_absent": ["catch\\$0 PROC"]}, a, b)
        self.assertTrue(res["meta"]["says_how"])
        with self.assertRaisesRegex(ValueError, "does not hold.*a_file_absent"):
            self._expect({"a_file_absent": ["catch\\$0 PROC"], "a_contains": ["x$"]}, a, b)

    def test_conditions_that_hold_both_ways_are_refused(self):
        for expect in ({"a_contains": ["^ret"]}, {"a_contains": ["^mov"], "b_contains": ["^ret"]}):
            with self.subTest(expect=expect), self.assertRaisesRegex(ValueError, "also holds with A and B swapped"):
                self._expect(expect)

    def test_remote_listing_must_be_whole(self):
        req = prove.pgm.validate_playground_request({"toolchain": self.TC, "symbol": "probe_fn", "flags": "/O2", "source_a": self.A, "source_b": self.OTHER})
        rows = {"ok": True, "asm_differs": True, "a_instructions": ["mov eax, 1", "ret 0"], "b_instructions": ["mov eax, 2", "ret 0"]}
        good = {"asm_differs": True, "a_contains": ["eax, 1"], "summary": "s"}

        def build(expect, **more):
            return prove.build_probe_document(pg_req=req, compile_res={**rows, **more}, mode="remote", expect_override=expect)

        self.assertTrue(build(good)[1]["says_how"])
        with self.assertRaisesRegex(ValueError, "a_file_contains looks at the whole listing.*--local"):
            build({**good, "a_file_contains": ["eax"]})
        for cut in ({"a_truncated": True}, {"b_count": 900}):
            with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, "the remote listing is cut"):
                build(good, **cut)
        with self.assertRaisesRegex(ValueError, "does not hold"):
            build({**good, "a_contains": ["eax, 2"]})
        with self.assertRaisesRegex(ValueError, "swapped"):
            build({**good, "a_contains": ["^ret"]})

    def test_wrong_types_are_named(self):
        for bad, words in BAD_EXPECT[:-1]:
            with self.subTest(expect=str(bad)[:60]), self.assertRaisesRegex(ValueError, words):
                self._expect(bad)
        with self.assertRaisesRegex(ValueError, "use --no-effect"):
            self._expect({"asm_same": True, "asm_differs": False})


if __name__ == "__main__":
    unittest.main()
