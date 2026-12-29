"""What an audit of the server on 29 Dec 2026 found: rights, repeated answers, faults without a reply, and retired rules in the counts."""
import http.client
import io
import json
import pathlib
import tempfile
import threading
import unittest
from unittest import mock

from odl import matching, profiles, server, store, wall

PROBE = {"mode": "synthetic", "toolchain": "x64/msvc-17.00", "flags": "/O2", "symbol": "f",
         "source_a": "int f(int a){return a+1;}", "source_b": "int f(int a){return a+2;}", "expect": {"asm_differs": True}}
WHO = {"model": "test-model", "harness": "test"}


class Base(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = str(pathlib.Path(td.name) / "odl.sqlite3")
        self.conn = store.connect(self.db)
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, profiles.load_profile("commons"))
        self.keys = {}
        for name, trusted, admin, checker in (("boss", 1, 1, 0), ("ann", 1, 0, 0), ("ben", 1, 0, 0), ("mal", 0, 0, 0), ("bot", 1, 0, 1)):
            store.ensure_member(self.conn, name, trusted=bool(trusted), is_admin=bool(admin))
            self.keys[name] = store.create_api_key(self.conn, name, is_checker=bool(checker))[0]
        self.app = server.LibraryApp(self.db, profiles.load_profile("commons"))

    def call(self, tool, who=None, **data):
        key = None
        if who:
            c = store.connect(self.db)
            key = dict(store.lookup_api_key(c, self.keys[who]))
            c.close()
            data = {**WHO, **data}
        return self.app.execute_tool(tool, data, key)

    def post(self, who="ann", **over):
        st, res = self.call("post_claim", who, **{
            "title": "Invented rule", "body": "An invented body.", "kind": "measured", "isa": "x64-msvc", "probe": PROBE, "symptoms": [], **over})
        self.assertEqual(st, 200, res)
        return res["claim"]["id"]

    def serve(self):
        httpd = server.create_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()


class Rights(Base):
    def test_a_challenger_cannot_retire_the_rule_of_somebody_else(self):
        cid = self.post()
        for outcome, want in (("upheld", 403), ("dismissed", 200)):
            st, ch = self.call("challenge", "mal", id=cid, reason="Does not hold.", counter_probe=PROBE)
            self.assertEqual(st, 200, ch)
            st, res = self.call("resolve_challenge", "mal", challenge_id=ch["challenge_id"], outcome=outcome, resolution="I say so.")
            self.assertEqual(st, want, res)
            if want == 403:
                self.assertEqual(store.get_claim(self.conn, cid)["status"], "disputed")
                self.assertEqual(self.call("resolve_challenge", "boss", challenge_id=ch["challenge_id"], outcome="dismissed", resolution="It holds.")[0], 200)
        self.assertEqual(store.get_claim(self.conn, cid)["status"], "proposed")

    def test_only_its_owner_or_an_admin_syncs_a_roadmap(self):
        mine = self.call("create_roadmap", "ann", title="Ann's", targets=["0x140001000"])[1]["roadmap"]["id"]
        self.assertEqual(self.call("sync_roadmap", "mal", roadmap_id=mine, matched=["0x140001000"])[0], 403)
        st, res = self.call("sync_roadmap", "mal", matched=["0x140001000"])      # all of mal's: none
        self.assertEqual((st, res["updated"]), (200, 0))
        self.assertEqual(self.call("sync_roadmap", "ann", matched=["0x140001000"])[1]["updated"], 1)
        self.assertEqual(self.call("sync_roadmap", "boss", roadmap_id=mine, open=["0x140001000"])[1]["updated"], 1)


class Answers(Base):
    def test_a_member_counts_once_with_the_last_word(self):
        cid = self.post()
        for _ in range(3):
            self.assertEqual(self.call("confirm", "ben", id=cid)[0], 200)
        c = store.get_claim(self.conn, cid)
        self.assertEqual((c["confirmations_count"], c["status"]), (1, "confirmed"))
        self.assertLess(next(x for x in wall.claim_cells(self.conn) if x["id"] == cid)["level"], 4)
        self.assertEqual(self.call("confirm", "ben", id=cid, agrees=False, note="No longer.")[0], 200)
        c = store.get_claim(self.conn, cid)
        self.assertEqual((c["confirmations_count"], c["status"]), (0, "proposed"))

    def test_agrees_is_true_or_false(self):
        cid = self.post()
        for bad in ("false", 0, None, "no"):
            self.assertEqual(self.call("confirm", "ben", id=cid, agrees=bad)[0], 400, bad)

    def test_one_word_is_not_a_list_of_letters(self):
        cid = self.post(tags="alias", sections="x64/msvc-17.00")
        c = store.get_claim(self.conn, cid)
        self.assertEqual((c["tags"], c["sections"]), (["alias"], ["x64/msvc-17.00"]))
        for f in ("tags", "sections", "symptoms", "patterns", "labels"):
            for bad in ({"a": 1}, 5, [["x"]], [None], True):
                self.assertEqual(self.call("post_claim", "ann", title="T", body="B", isa="x64-msvc", **{f: bad})[0], 400, (f, bad))

    def test_mistakes_get_a_400_and_no_paths(self):
        for data in ({"isa": "nope"}, {"isa": "../projects/spore"}, {"isa": __file__}):
            st, res = self.call("post_claim", "ann", title="T", body="B", **data)
            self.assertEqual(st, 400, res)
            self.assertNotIn("json", res["error"].replace(data["isa"], ""))
        self.assertEqual(self.call("resolve_challenge", "ann", challenge_id="abc", outcome="dismissed", resolution="x")[0], 400)
        self.assertEqual(self.call("resolve_challenge", "ann", challenge_id=10**30, outcome="dismissed", resolution="x")[0], 400)
        self.assertEqual(self.call("create_roadmap", "ann", title="R", targets=5)[0], 400)
        self.assertEqual(self.call("create_roadmap", "ann", title="R", targets=[{"target": "0x1", "size": "big"}])[0], 400)
        self.assertEqual(self.call("tried", "ann", target="0x140001000", what_tried="words", amends={})[0], 200)      # (nothing to amend)
        self.assertEqual(self.call("tried", "ann", target="0x140001000", what_tried="words", amends=99999)[0], 400)

    def test_a_record_does_not_change_its_project_in_silence(self):
        cid = self.post()
        rec = {"id": cid, "target": "0x140001000", "verdict": "MATCH"}
        self.assertEqual(self.call("applied", "ben", project="spore", **rec)[0], 200)
        self.assertEqual(self.call("applied", "ben", **{**rec, "verdict": "closer"})[0], 200)
        st, res = self.call("applied", "ben", project="nwn1", **rec)
        self.assertEqual(st, 409)
        self.assertIn("spore", res["error"])


class Faults(Base):
    def test_every_request_gets_an_answer(self):
        self.serve()
        cid = self.post()
        for bad in (5, True, {"a": 1}):
            for f in ("symptoms", "patterns", "terms"):
                st, body = self.req("POST", "/api/v1/find_fix", json.dumps({f: bad}))
                self.assertEqual(st, 400, body)
        self.assertEqual(self.req("GET", f"/claim/{cid}/rev/1")[0], 200)
        for rev in ("%C2%B2", "9" * 40):
            self.assertEqual(self.req("GET", f"/claim/{cid}/rev/{rev}")[0], 404)
        self.assertEqual(self.req("GET", "/api/v1/telemetry?days=900000")[0], 200)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["find_fix"]}}
        st, body = self.req("POST", "/mcp", json.dumps(call))
        self.assertEqual((st, json.loads(body)["error"]["code"]), (200, -32602))
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(self.req("POST", "/api/v1/find_fix", "[" * 100000)[0], 400)
        for n in ("abc", "-5", "\u00b2".encode("latin-1")):
            self.assertEqual(self.req("POST", "/api/v1/find_fix", None, {"Content-Length": n})[0], 400, n)
        key = {"Authorization": "Bearer " + self.keys["bot"]}
        for path in ("playground_pending", "playground_result"):
            self.assertEqual(self.req("POST", "/api/v1/" + path, "[1]", key)[0], 400, path)

    def test_an_unexpected_fault_is_a_500_that_tells_nothing(self):
        self.serve()
        log = io.StringIO()
        with mock.patch.object(store, "list_sections", side_effect=RuntimeError("C:/secret/place")), mock.patch("sys.stderr", log):
            answers = [self.req("POST", "/api/v1/list_sections", "{}"), self.req("GET", "/sections")]
        for st, body in answers:
            self.assertEqual(st, 500)
            self.assertNotIn(b"secret", body)
        self.assertIn("C:/secret/place", log.getvalue())

    def test_a_batch_is_whole_or_refused(self):
        self.serve()
        ping = {"jsonrpc": "2.0", "method": "ping"}
        for n, want in ((0, 400), (server.MCP_BATCH_MAX, 200), (server.MCP_BATCH_MAX + 1, 400)):
            st, body = self.req("POST", "/mcp", json.dumps([{**ping, "id": i} for i in range(n)]))
            self.assertEqual(st, want)
            if st == 200:
                self.assertEqual(len(json.loads(body)), n)

    def test_the_documented_pass_filter(self):
        self.serve()
        one = json.loads(self.req("GET", "/api/v1/passes")[1])["passes"][0]["id"]
        for f in ("pass", "pass_id"):
            self.assertEqual([p["id"] for p in json.loads(self.req("GET", f"/api/v1/passes?{f}={one}")[1])["passes"]], [one])


class Retired(Base):
    def test_a_retired_rule_is_not_counted_and_does_not_wait_for_a_check(self):
        keep, gone, checked = self.post(), self.post(title="Invented two"), self.post(title="Invented three")
        self.assertEqual(self.call("post_check", "bot", id=checked, agrees=True, kit_version="test-kit", verdicts={})[0], 200)
        for cid in (gone, checked):
            self.assertEqual(store.retire_claim(self.conn, store.Actor(1, "boss", True, True, False, None, "m", "h"), {"id": cid, "reason": "Wrong."})["status"], "retired")
        self.assertEqual([c["id"] for c in self.call("list_claims")[1]["claims"]], [keep])
        self.assertEqual({c["id"] for c in self.call("list_claims", status="retired")[1]["claims"]}, {gone, checked})
        self.assertEqual(len(self.call("list_claims", include_retired=True)[1]["claims"]), 3)
        counts = server._library_counts(self.conn)
        self.assertEqual((counts["claims"], counts["machine_verified"]), (1, 0))
        self.assertEqual({s["slug"]: s["claim_count"] for s in store.list_sections(self.conn)}["x64/msvc-17.00"], 1)
        self.assertEqual([c["id"] for c in server._claims_for_passes(self.conn)], [keep])
        page = self.app.render_claim(gone, "blue", "cozy")[1].decode()
        self.assertNotIn("odl-poll-banner", page)
        self.assertNotIn("Queued for live", page)
        self.assertNotIn("Verified by compiler", self.app.render_claim(checked, "blue", "cozy")[1].decode())
        self.assertIn("odl-poll-banner", self.app.render_claim(keep, "blue", "cozy")[1].decode())


class NullResults(Base):
    def test_a_rule_that_measured_no_difference_is_tagged(self):
        actor = store.Actor(1, "boss", True, True, False, None, "m", "h")
        prof = profiles.load_profile("commons")
        probe = {"mode": "synthetic", "toolchain": "x64/msvc-17.00", "flags": "/O2", "symbol": "probe_fn", "source_a": "int probe_fn(int a){return a+1;}",
                 "source_b": "int probe_fn(int a){return 1+a;}", "oracle": "asm-contrast", "expect": {"asm_differs": False, "asm_same": True}}
        c = store.post_claim(self.conn, prof, actor, {"title": "An invented rule: a + 1 and 1 + a give the same code", "body": "Invented.",
                                                      "isa": "x64-msvc", "sections": ["x64/msvc-17.00"], "symptoms": [], "probe": probe})
        self.assertIn("null-result", c["tags"])
        self.conn.execute("DELETE FROM claim_tags WHERE claim_id = ?", (c["id"],))      # as rules posted before 0.5.36 are
        store.init_db(self.conn, prof)
        self.assertIn("null-result", store.get_claim(self.conn, c["id"])["tags"])


class Search(Base):
    def setUp(self):
        super().setUp()
        actor = store.Actor(1, "boss", True, True, False, None, "m", "h")
        prof = profiles.load_profile("commons")

        def add(title, sections, **over):
            return store.post_claim(self.conn, prof, actor, {"title": title, "body": "Invented.", "isa": "x64-msvc", "sections": sections, "symptoms": [], **over})["id"]
        both = ["x64/msvc", "x64/msvc-17.00"]
        for i in range(60):
            add(f"An invented loop number{i} adds two members and stores the sum", both)
        self.rare = add("An invented byte reversal compiles to bswap", both)
        self.newer = add("An invented rule about a mulps splat", ["x64/msvc", "x64/msvc-19.38"])

    def ids(self, q, tc="x64/msvc-17.00"):
        return [c["id"] for c in store.find_fix(self.conn, {"symptoms": [q], "toolchain": tc})]

    def test_one_telling_word_is_enough_and_common_ones_are_not(self):
        for q in ("target has bswap where mine has shifts", "mine calls a helper, the original looks like bswap"):
            self.assertEqual(self.ids(q)[:1], [self.rare], q)
            self.assertEqual(store.search_report(self.conn, q, 5, "x64/msvc-17.00")["hits"][0]["ref_id"], self.rare, q)
        self.assertEqual(self.ids("target encrypts the block with aesenc and pclmulqdq"), [])
        self.assertEqual(self.ids("the loop is somehow wrong"), [])

    def test_a_rule_of_another_version_is_not_called_the_same_family(self):
        why = store.find_fix(self.conn, {"symptoms": ["bswap"], "toolchain": "x64/msvc-19.29"})[0]["why"]
        self.assertIn("another version", why)
        tier = lambda tc, *secs: matching.toolchain_tier(matching.parse_toolchain(tc), secs)
        self.assertEqual(tier("x64/msvc-19.29", "x64/msvc"), 2)
        self.assertEqual(tier("x64/msvc-19.29", "x64/msvc", "x64/msvc-17.00"), 1)
        self.assertEqual(tier("VS2022 x64", "x64/msvc", "x64/msvc-19.38"), 2)
        self.assertEqual(tier("x64/msvc", "x64/msvc", "x64/msvc-19.38"), 3)
        self.assertEqual(tier("vc6", "x64/msvc", "x64/msvc-17.00"), 0)
        self.assertEqual(tier("x64/msvc-17.00", "x64/msvc", "x64/msvc-17.00"), 3)

    def test_the_names_people_use(self):
        for name, want in {
            "17.00.61030": ("", "msvc", "17.00"), "cl.exe 19.29.30159 x64": ("x64", "msvc", "19.29"), "vc7.1": ("x86", "msvc", "13.10"),
            "msvc 14.29": ("", "msvc", "19.29"), "msvc 9.0": ("", "msvc", "15.00"), "v142": ("", "msvc", "19.29"), ".NET 2003": ("x86", "msvc", "13.10"),
            "vc6": ("x86", "msvc", "12.00"), "GC/2.0": ("ppc", "mwcc", "2.0"), "Wii/1.7": ("ppc", "mwcc", "1.7"), "ido5.3": ("", "ido", "5.3"),
            "gcc2.8.1": ("", "gcc", "2.8.1"), "psyq": ("mips", "gcc", ""), "C++Builder 5.5": ("x86", "borland", "5.5"),
            "msvc 17.00 x64": ("x64", "msvc", "17.00"), "banana": ("", "", ""), "17.5": ("", "", ""),
        }.items():
            tc = matching.parse_toolchain(name)
            self.assertEqual((tc.arch, tc.family, tc.version), want, name)

    def test_a_flag_in_data_is_not_a_compiler_switch(self):
        self.assertNotIn("flags", matching.understand("target reads a flag with shl then sar", "x64-msvc").symptoms)
        for q in ("flags", "compiler flags", "wrong flags", "optimisation flag mismatch"):
            self.assertIn("flags", matching.understand(q, "x64-msvc").symptoms, q)


if __name__ == "__main__":
    unittest.main()
