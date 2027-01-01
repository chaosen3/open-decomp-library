"""A flood of requests must slow the server down at most, never stop it (26 Dec 2026: it did)."""
import datetime
import dataclasses
import gzip
import json
import pathlib
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from odl import facts, importers, matching, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str, headers: dict[str, str] | None = None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=20) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


class _Library(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.seeded = pathlib.Path(td.name) / "seeded.sqlite3"
        cls.prof = profiles.load_profile("commons")
        conn = store.connect(str(cls.seeded))
        store.init_db(conn, cls.prof)
        importers.seed_synthetic_probes(conn, cls.prof, REPO_ROOT / "probes", cls._seed(conn))
        conn.close()

    @staticmethod
    def _seed(conn) -> store.Actor:
        m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
        return store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db = pathlib.Path(td.name) / "t.sqlite3"
        shutil.copyfile(self.seeded, db)
        self.app = server.LibraryApp(db, self.prof)
        self.conn = store.connect(str(db))
        self.addCleanup(self.conn.close)
        self.actor = self._seed(self.conn)

    def serve(self) -> str:
        self.httpd = srv = server.create_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        return self.app.base_url


class GateTests(unittest.TestCase):
    def test_lets_in_keeps_waiting_and_turns_away(self):
        g = server.Gate(1, 1, 10)
        self.assertTrue(g.enter())
        got: list[bool] = []
        th = threading.Thread(target=lambda: got.append(g.enter()))
        th.start()
        while g._places._value:         # until the second one waits
            pass
        self.assertFalse(g.enter())     # no place left: refused at once, not after 10 seconds
        g.leave()
        th.join(5)
        self.assertEqual(got, [True])
        g.leave()
        self.assertTrue(g.enter())

    def test_gives_up_after_the_wait_and_frees_the_place(self):
        g = server.Gate(1, 1, 0.01)
        self.assertTrue(g.enter())
        self.assertFalse(g.enter())
        self.assertFalse(g.enter())
        g.leave()
        self.assertTrue(g.enter())


class FloodTests(_Library):
    def _hold(self, name: str, n: int):
        """`n` requests get stuck in app.<name>; returns (all are in, let them go)."""
        inside, go = threading.Semaphore(0), threading.Event()

        def stuck(*a, **k):
            inside.release()
            go.wait(20)
            return 200, b"page"

        p = mock.patch.object(self.app, name, stuck)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(go.set)
        return (lambda: all(inside.acquire(timeout=10) for _ in range(n))), go

    def _start(self, url: str, n: int):
        out: list[int] = []
        ts = [threading.Thread(target=lambda: out.append(_get(url)[0]), daemon=True) for _ in range(n)]
        for t in ts:
            t.start()
        return ts, out

    def test_function_pages_are_limited_and_the_rest_of_the_site_is_not(self):
        self.app.fn_gate = server.Gate(2, 0, 5)
        base = self.serve()
        all_in, go = self._hold("render_fn", 2)
        ts, out = self._start(base + "/fn/0x140001000", 2)
        self.assertTrue(all_in())
        st, hdrs, body = _get(base + "/fn/0x140001000")
        self.assertEqual((st, hdrs["Retry-After"]), (503, "60"))
        self.assertIn(b"try again", body)
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertEqual(_get(base + "/healthz")[0], 200)
        self.assertEqual(_get(base + "/catalog")[0], 200)
        go.set()
        for t in ts:
            t.join(10)
        self.assertEqual(out, [200, 200])
        self.assertEqual(_get(base + "/fn/0x140001000")[0], 200)

    def test_a_page_that_fails_gives_its_place_back(self):
        self.app.fn_gate = server.Gate(1, 0, 0.01)
        base = self.serve()
        with mock.patch.object(self.app, "render_fn", side_effect=RuntimeError("x")), mock.patch("sys.stderr"):
            for _ in range(3):
                st, _, body = _get(base + "/fn/0x140001000")
                self.assertEqual(st, 500)
                self.assertNotIn(b"RuntimeError", body)
        self.assertEqual(_get(base + "/fn/0x140001000")[0], 200)

    def test_other_pages_have_a_limit_of_their_own(self):
        self.app.page_gate = server.Gate(1, 0, 5)
        base = self.serve()
        all_in, go = self._hold("render_claim", 1)
        ts, out = self._start(base + "/claim/L0001", 1)
        self.assertTrue(all_in())
        for path in ("/", "/catalog"):
            self.assertEqual(_get(base + path)[0], 503, path)
        for path in ("/healthz", "/api/v1/workers", "/robots.txt", "/fn/0x140001000", "/export/bundle.json"):
            self.assertEqual(_get(base + path)[0], 200, path)
        go.set()
        ts[0].join(10)
        self.assertEqual(out, [200])
        for path in ("/", "/nothing/here", "/catalog"):       # each gives its place back, a missing page too
            self.assertIn(_get(base + path)[0], (200, 404), path)

    def test_a_slow_reader_does_not_keep_a_place(self):
        self.app.page_gate = server.Gate(1, 0, 0.01)
        base = self.serve()
        started, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)
        real = server.http.server.BaseHTTPRequestHandler.end_headers

        def slow(handler):
            real(handler)
            if handler.path == "/roadmaps":
                started.set()
                go.wait(20)

        with mock.patch.object(server.http.server.BaseHTTPRequestHandler, "end_headers", slow):
            ts, out = self._start(base + "/roadmaps", 1)
            self.assertTrue(started.wait(10))
            self.assertEqual(_get(base + "/catalog")[0], 200)
            go.set()
            ts[0].join(10)
        self.assertEqual(out, [200])

    def test_more_requests_than_the_limit_get_a_short_answer(self):
        with mock.patch.object(server, "MAX_REQUESTS_AT_ONCE", 2):
            base = self.serve()
        all_in, go = self._hold("render_claim", 2)
        ts, out = self._start(base + "/claim/L0001", 2)
        self.assertTrue(all_in())
        st, hdrs, _ = _get(base + "/healthz")
        self.assertEqual((st, hdrs["Retry-After"]), (503, "10"))
        go.set()
        for t in ts:
            t.join(10)
        self.assertEqual(out, [200, 200])
        for _ in range(6):
            self.assertEqual(_get(base + "/healthz")[0], 200)

    def test_a_turned_away_client_can_send_its_request_after_the_answer(self):
        with mock.patch.object(server, "MAX_REQUESTS_AT_ONCE", 1), mock.patch.object(server, "MAX_LEAVING", 3):
            base = self.serve()
            port = int(base.rsplit(":", 1)[1])
            all_in, go = self._hold("render_claim", 1)
            ts, _ = self._start(base + "/claim/L0001", 1)
            self.assertTrue(all_in())
            late = [socket.create_connection(("127.0.0.1", port), 10) for _ in range(3)]
            time.sleep(0.3)      # the server has answered all of them; none has sent anything yet
            for s in late:
                for _ in range(3):
                    s.sendall(b"POST /api/v1/find_fix HTTP/1.1\r\nHost: x\r\n" + b"X-Long: " + b"a" * 5000 + b"\r\n")
                    time.sleep(0.02)
                got = b""
                while part := s.recv(4096):
                    got += part
                self.assertEqual(got, server.BUSY_REPLY)
                s.close()
            idle = [socket.create_connection(("127.0.0.1", port), 10) for _ in range(5)]      # two more than may wait
            t0 = time.monotonic()
            while len(self.httpd._leaving) != 3 and time.monotonic() - t0 < 5:
                time.sleep(0.02)
            self.assertEqual(len(self.httpd._leaving), 3)
            while self.httpd._leaving and time.monotonic() - t0 < 10:
                time.sleep(0.05)
            self.assertFalse(self.httpd._leaving)                                             # closed when their time is up
            for s in idle:
                s.close()
            go.set()
            ts[0].join(10)
        self.assertEqual(_get(base + "/healthz")[0], 200)

    def test_robots_keeps_crawlers_off_function_pages(self):
        st, _, body = _get(self.serve() + "/robots.txt")
        self.assertEqual(st, 200)
        self.assertIn("Disallow: /fn/", body.decode().splitlines())

    def test_a_silent_client_is_dropped(self):
        self.assertTrue(0 < server.make_handler(self.app).timeout <= 60)


class RankCacheTests(_Library):
    ASK = {"section": "x64/msvc-17.00", "isa": "x64", "limit": 5}

    def test_the_stamp_watches_every_table_the_ranking_reads(self):
        read: set[str] = set()

        def note(action, table, *_):
            if action == sqlite3.SQLITE_READ:
                read.add(table)
            return sqlite3.SQLITE_OK

        ids = [r["id"] for r in store.find_fix(self.conn, self.ASK)]
        store.record_applied(self.conn, self.actor, {"id": ids[0], "verdict": "MATCH", "target": "0x140001000"})
        self.conn.set_authorizer(note)
        for sec, isa in (("x64/msvc-17.00", "x64"), ("x86/msvc-6.0", "x86"), ("mips/ido-5.3", "mips")):
            store.find_fix_report(self.conn, {"section": sec, "isa": isa, "limit": 5})
        ranking = set(read)
        read.clear()
        store.rank_stamp(self.conn)
        self.conn.set_authorizer(None)
        self.assertLessEqual(ranking, store.RANK_TABLES)
        self.assertLessEqual(store.RANK_TABLES, read)

    def test_same_answer_built_once_and_the_copy_is_the_callers(self):
        plain = store.find_fix_report(self.conn, self.ASK)
        with mock.patch.object(store, "find_fix_report", wraps=store.find_fix_report) as f:
            first = self.app.ranked_for_brief(self.conn, self.ASK)
            self.assertEqual(first, plain)
            first["results"][0]["sections"].append("mine")
            first["results"].clear()
            self.assertEqual(self.app.ranked_for_brief(self.conn, self.ASK), plain)
            self.assertEqual(f.call_count, 1)
            self.app.ranked_for_brief(self.conn, {**self.ASK, "section": "x86/msvc-6.0"})
            self.assertEqual(f.call_count, 2)

    def test_every_change_shows_at_once(self):
        def fresh():
            self.assertEqual(self.app.ranked_for_brief(self.conn, self.ASK), store.find_fix_report(self.conn, self.ASK))

        fresh()
        ids = [r["id"] for r in store.find_fix(self.conn, self.ASK)]
        a, b = ids[-1], ids[0]
        changes = [
            lambda: store.record_applied(self.conn, self.actor, {"id": a, "verdict": "MATCH", "target": "0x140001000"}),
            lambda: store.record_applied(self.conn, self.actor, {"id": a, "verdict": "no effect", "target": "0x140001000"}),
            lambda: self.conn.execute("DELETE FROM claim_sections WHERE claim_id = ?", (b,)),
            lambda: self.conn.execute("INSERT INTO claim_tags(claim_id, tag) VALUES(?, 'zz')", (a,)),
            lambda: self.conn.execute("UPDATE claims SET title = 'New title', revision = revision + 1 WHERE id = ?", (a,)),
            lambda: self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = ?", (a,)),
            lambda: self.conn.execute("UPDATE members SET trusted = 0"),
        ]
        for i, change in enumerate(changes):
            with self.subTest(i):
                before = store.rank_stamp(self.conn)
                change()
                self.assertNotEqual(store.rank_stamp(self.conn), before)
                fresh()

    def test_the_cache_stays_small(self):
        with mock.patch.object(server, "RANK_CACHE_ENTRIES", 3):
            for n in range(1, 8):
                self.app.ranked_for_brief(self.conn, {**self.ASK, "limit": n})
        self.assertEqual(len(self.app._rank_cache), 3)


def _pending_one_by_one(conn, toolchain="", limit=50):
    """store.pending_checks as it was until 0.5.41: one query for every rule."""
    want = (toolchain or "").strip().lower()
    out = []
    for r in conn.execute("SELECT * FROM claims ORDER BY seq").fetchall():
        if r["kind"] != "measured" or r["status"] in ("retired", "superseded") or r["probe"] is None:
            continue
        pr = json.loads(r["probe"])
        if not isinstance(pr, dict) or pr.get("mode") != "synthetic":
            continue
        tc = str(pr.get("toolchain") or "")
        if store._asked_compiler(tc) != store._asked_compiler(want) if want else matching.stays_local(tc):
            continue
        if conn.execute("SELECT 1 FROM confirmations WHERE claim_id = ? AND claim_revision = ? AND is_machine = 1",
                        (r["id"], r["revision"])).fetchone():
            continue
        out.append({"id": r["id"], "title": r["title"], "isa": r["isa_pack"], "revision": r["revision"],
                    "symptoms": json.loads(r["symptoms"] or "[]"), "patterns": json.loads(r["patterns"] or "[]"), "probe": pr})
        if len(out) >= min(200, max(1, int(limit or 50))):
            break
    return out


class PageFrameTests(_Library):
    """Every page prints the library's numbers in its frame, so the frame must stay cheap however large the library is."""

    def _check(self, where: str, *, behind: int = 0, machine: int = 1, agrees: int = 1) -> None:
        self.conn.execute(
            "INSERT INTO confirmations(claim_id, claim_revision, member_id, is_machine, agrees, created_at) "
            f"SELECT id, revision - ?, ?, ?, ?, created_at FROM claims WHERE {where}",
            (behind, self.actor.member_id, machine, agrees))

    def _beat(self, worker: str, age_s: int, toolchains: str) -> None:
        seen = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=age_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.conn.execute("INSERT OR REPLACE INTO worker_heartbeats(worker_id, toolchains, last_seen) VALUES(?,?,?)", (worker, toolchains, seen))

    def test_pending_checks_are_the_rules_that_one_query_each_finds(self):
        c = self.conn
        c.execute("DELETE FROM confirmations")
        ids = [r["id"] for r in _pending_one_by_one(c, limit=200)]
        self.assertEqual(len(ids), 200)                                     # more than the limit allows are pending
        self.assertGreater(c.execute("SELECT COUNT(*) FROM claims WHERE kind = 'measured'").fetchone()[0], 200)

        def same():
            for tc in ("", "x64/msvc-17.00", " X86/MSVC-2003 ", "x86/borland-5.02", "no/such"):
                for limit in (50, 1, 7, 0, None, -3, 200, 999):
                    with self.subTest(toolchain=tc, limit=limit):
                        self.assertEqual(store.pending_checks(c, toolchain=tc, limit=limit), _pending_one_by_one(c, tc, limit))

        same()
        verified, stale, disagree, by_hand, project, borland, retired, old, both, no_dict = ids[:10]
        c.execute("UPDATE claims SET revision = 2 WHERE id IN (?,?)", (stale, both))
        self._check(f"id = '{verified}'")
        self._check(f"id IN ('{stale}', '{both}')", behind=1)
        self._check(f"id = '{both}'")
        self._check(f"id = '{disagree}'", agrees=0)
        self._check(f"id = '{by_hand}'", machine=0)
        c.execute("UPDATE claims SET probe = json_set(probe, '$.mode', 'project') WHERE id = ?", (project,))
        c.execute("UPDATE claims SET probe = json_set(probe, '$.toolchain', 'x86/borland-5.02') WHERE id = ?", (borland,))
        c.execute("UPDATE claims SET status = 'retired' WHERE id = ?", (retired,))
        c.execute("UPDATE claims SET status = 'superseded' WHERE id = ?", (old,))
        c.execute("UPDATE claims SET probe = 'null' WHERE id = ?", (no_dict,))
        same()
        got = [p["id"] for p in store.pending_checks(c, limit=200)]
        self.assertEqual([i for i in ids[:10] if i in got], [stale, by_hand])
        self.assertEqual([p["id"] for p in store.pending_checks(c, toolchain="x86/borland-5.02")], [borland])
        self._check("seq % 3 > 0")
        same()
        self._check("1")
        same()
        self.assertEqual(store.pending_checks(c), [])

    def test_the_number_of_compilers_online_is_the_one_of_list_workers(self):
        def same(n):
            self.assertEqual(store.online_compiler_count(self.conn), n)
            self.assertEqual(store.list_workers(self.conn)["online_compilers"], n)

        two = json.dumps({"x64/gcc": {"id": "x64/gcc", "aliases": ["gcc"]}, "x64/clang": {}})
        same(0)
        self._beat("a", 0, two)
        same(2)
        self._beat("b", 60, two)            # the same compilers on a second worker count again
        same(4)
        self._beat("gone", 400, two)
        self._beat("empty", 0, "{}")
        self._beat("blank", 0, "")
        self._beat("broken", 0, "{not json")
        same(4)
        self.conn.execute("UPDATE worker_heartbeats SET last_seen = 'yesterday' WHERE worker_id = 'b'")
        same(2)
        for age, n in ((180, 2), (181, 0)):      # the last second of the window counts
            with mock.patch.object(store, "_iso_age_seconds", return_value=age):
                self.assertEqual(store.online_compiler_count(self.conn) > 0, n > 0)
                self.assertEqual(store.online_compiler_count(self.conn), store.list_workers(self.conn)["online_compilers"])

    def test_a_page_costs_the_same_few_statements_however_many_rules_are_verified(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        for name in ("one", "two", "three"):
            facts.build_facts_db(pathlib.Path(td.name) / f"{name}.sqlite3", meta={"profile": name},
                                 functions=[{"target_ref": "0x1000", "name": "f"}])
        self.app.facts_path = td.name
        self._beat("a", 0, json.dumps({"x64/gcc": {}}))
        self.conn.execute("DELETE FROM confirmations")
        cid = self.conn.execute("SELECT id FROM claims WHERE kind = 'measured' ORDER BY seq").fetchone()[0]
        self._check(f"id = '{cid}'")
        pages = {
            "rule": lambda: self.app.render_claim(cid, "glacier", "standard")[1],
            "missing rule": lambda: self.app.render_claim("L9999", "glacier", "standard")[1],
            "not found": lambda: self.app.render_not_found("/nothing/here", "glacier", "standard"),
        }
        connect, seen = store.connect, []

        def traced(*a, **k):
            conn = connect(*a, **k)
            conn.set_trace_callback(seen.append)
            return conn

        def cost(page) -> int:
            # These two read every rule's probe in a handful of statements, so the count alone would not show them.
            whole = AssertionError("the page frame read the whole library for one number")
            seen.clear()
            with mock.patch.object(store, "connect", traced), \
                    mock.patch.object(store, "list_workers", side_effect=whole), \
                    mock.patch.object(store, "pending_checks", side_effect=whole), \
                    mock.patch.object(facts, "open_readonly", side_effect=AssertionError("a facts file was opened again")):
                self.assertIn(b"1 air-gapped compilers online", page())
            return len(seen)

        facts.get_meta(td.name)             # the first page after a start reads the facts files
        few = {name: cost(page) for name, page in pages.items()}
        self._check(f"kind = 'measured' AND id <> '{cid}'")
        many = {name: cost(page) for name, page in pages.items()}
        self.assertEqual(many, few)
        self.assertTrue(0 < many["not found"] <= 10, many)
        self.assertTrue(0 < many["rule"] <= 30, many)


def _export_one_by_one(conn, profile):
    """`store.export_clean_bundle` as it was up to 0.5.41, with one `_hydrate_claim` per claim: what the export must equal."""
    secs = [
        dict(r, meta=json.loads(r["meta"] or "{}")) for r in conn.execute(
            "SELECT slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta FROM sections ORDER BY kind, slug").fetchall()
    ]
    folds, earlier = store.fold_map(conn), store.earlier_texts(conn)
    mirror = store.is_mirror(conn)
    keep = {k: store._mirror_inline(conn, k) for k in ("claims", "roadmaps")}
    aside = {k: store.set_aside_ids(conn, k) if mirror else set() for k in ("claims", "roadmaps")}
    claims = []
    for r in conn.execute("SELECT * FROM claims WHERE status NOT IN ('retired','superseded') ORDER BY seq ASC").fetchall():
        if r["id"] in folds or r["id"] in aside["claims"] or (
            keep["claims"] is not None and r["seq"] < store.LOCAL_ID_BASE and r["id"] not in keep["claims"]
        ):
            continue
        c = store._hydrate_claim(conn, r, full=True)
        claims.append({
            **{k: c[k] for k in ("id", "title", "body", "kind")}, "isa": c["isa_pack"],
            **{k: c[k] for k in ("status", "sections", "tags", "labels", "symptoms", "patterns", "fix", "size_band", "probe",
                                 "machine_checks", "updated_at")},
            "earlier": sorted(earlier.get(c["id"], set()) - {store.said_digest(c["title"], c["body"])}),
        })
    roadmaps = []
    for rm in store.list_roadmaps(conn):
        if rm["status"] == "archived" or rm["id"] in aside["roadmaps"]:
            continue
        if keep["roadmaps"] is not None and int(rm["id"][2:]) < store.LOCAL_ID_BASE and rm["id"] not in keep["roadmaps"]:
            continue
        f = store.get_roadmap(conn, rm["id"])
        roadmaps.append({
            "id": f["id"], "title": f["title"], "section": f["section_slug"],
            **{k: f[k] for k in ("status", "spec_md", "suggested_header", "rule", "targets")},
        })
    return {
        "schema": "odl.bundle.v1", "exported_at": store.utc_now(), "profile": profile.id,
        "library_id": store._export_library_id(conn), "numbering_epoch": store._export_numbering_epoch(conn),
        "sections": secs, "claims": claims, "withdrawn": store.withdrawn_rules(conn, folds, earlier),
        "cross_checks": store._export_cross_checks(conn, {c["id"] for c in claims}), "roadmaps": roadmaps,
    }


def _text(bundle) -> str:
    return json.dumps(dict(bundle, exported_at=""), indent=1, ensure_ascii=False)


class ExportCacheTests(_Library):
    PATH = "/export/bundle.json"

    def setUp(self):
        super().setUp()
        m = store.ensure_member(self.conn, "second", trusted=True)
        self.other = store.Actor(member_id=m["id"], login="second", model="m", harness="test")
        self.ids = [r[0] for r in self.conn.execute(
            "SELECT id FROM claims WHERE json_extract(probe, '$.toolchain') = 'x64/msvc-17.00' ORDER BY seq").fetchall()]
        self.assertGreater(len(self.ids), 12)

    def _post(self, title="A rule of the test"):
        return store.post_claim(self.conn, self.prof, self.actor, {
            "title": title, "body": "Text \u00e9 \U0001f600 with \"quotes\".", "kind": "inferred", "isa": "x64-msvc",
            "sections": ["x64/msvc-17.00"], "tags": ["zz", "aa"], "team": title.replace(" ", "-"), "labels": ["b-2", "a-1"],
        })["id"]

    def _writes(self):
        """(name, write) for each kind of write that changes what the export says."""
        c, a, ids = self.conn, self.actor, self.ids
        state: dict[str, object] = {}

        def challenge():
            state["ch"] = store.challenge_claim(c, self.other, {"id": state["new"], "reason": "not so"})["challenge_id"]

        def roadmap():
            store.create_roadmap(c, a, {"title": "First map"})
            state["rm"] = store.create_roadmap(c, a, {"title": "Map", "section": "x64/msvc-17.00", "targets": ["0x140001000", "0x140002000"]})["id"]

        def match():
            state["match"] = store.record_match(c, a, {"target": "0x140001000", "technique": "t"})
            self.assertEqual(store.get_roadmap(c, state["rm"])["matched_targets"], 1)

        def sql(text, *params):
            return lambda: self.assertEqual(c.execute(text, params).rowcount, 1)

        return [
            ("post", lambda: state.update(new=self._post())),
            ("amend", lambda: store.amend_claim(c, a, {"id": ids[0], "title": "Another title", "reason": "r"})),
            ("challenge", challenge),
            ("resolve", lambda: store.resolve_challenge(c, a, {"challenge_id": state["ch"], "outcome": "dismissed", "resolution": "it is so"})),
            ("confirm", lambda: store.confirm_claim(c, self.other, {"id": ids[1]})),
            ("machine check", lambda: store.confirm_claim(c, a, {"id": ids[2], "agrees": True}, is_machine=True)),
            ("cross-check", lambda: store.post_cross_check(c, a, {
                "id": ids[3], "revision": 1, "toolchain": "x64/msvc-19.00", "compiler_version": "19.00.24215", "outcome": "holds"})),
            ("retire", lambda: store.retire_claim(c, a, {"id": ids[4], "reason": "wrong"})),
            ("put back", lambda: store.put_back(c, a, ids[4])),
            ("fold", lambda: store.mark_duplicate(c, a, {"id": ids[5], "duplicate_of": ids[6]})),
            ("section", lambda: store.create_section(c, a, {"slug": "mw/new-one", "kind": "middleware", "title": "New"})),
            ("roadmap", roadmap),
            ("target state", lambda: store.sync_roadmap_progress(c, a, {"roadmap_id": state["rm"], "held": ["0x140002000"]})),
            ("match record", match),
            # Writes that leave no event and no audit line: seeding and `odl sync` make such ones.
            ("target state alone", sql("UPDATE roadmap_targets SET state = 'open' WHERE target_ref = '0x140002000' AND state = 'held'")),
            ("patterns", sql("UPDATE claims SET patterns = '[\"zz\"]' WHERE id = ?", ids[7])),
            ("tag", sql("INSERT INTO claim_tags(claim_id, tag) VALUES(?, 'zz')", ids[7])),
            ("tag moved", sql("UPDATE claim_tags SET claim_id = ? WHERE claim_id = ? AND tag = 'zz'", ids[8], ids[7])),
            ("label", sql("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, 'up', 'l-1', ?)", ids[7], store.utc_now())),
            ("label moved", lambda: store.move_label(c, "up", "l-1", ids[8])),
            ("section link", sql("INSERT INTO claim_sections(claim_id, section_slug) VALUES(?, 'mw/new-one')", ids[7])),
            ("section alone", sql("UPDATE sections SET title = 'Nev' WHERE slug = 'mw/new-one'")),
            ("sync mode", lambda: store.set_meta(c, "sync_mode", "mirror")),
            ("library", lambda: store.set_meta(c, "sync_library_id", "other")),
            ("epoch", lambda: store.set_meta(c, "sync_upstream_epoch", "1")),
            ("token", lambda: store.set_meta(c, "sync_numbering_token", "t")),
            ("earlier", lambda: store.set_meta(c, "sync_earlier", json.dumps({ids[9]: ["d"]}))),
            ("withdrawn", lambda: store.set_meta(c, "sync_withdrawn", json.dumps([{"id": "L9999"}]))),
            ("set aside", lambda: store.set_meta(c, "sync_set_aside", json.dumps([ids[9]]))),
            ("roadmap set aside", lambda: store.set_meta(c, "sync_set_aside_roadmaps", json.dumps([state["rm"]]))),
            ("upstream's claims", lambda: store.set_meta(c, "sync_inline_claims", json.dumps(ids[:9]))),
            ("upstream's roadmaps", lambda: store.set_meta(c, "sync_inline_roadmaps", json.dumps([]))),
        ]

    def test_the_stamp_watches_everything_the_export_reads(self):
        for _, write in self._writes():      # with rows in every table, and for a library and a mirror
            write()
        read: set[str] = set()
        asked: set[str] = set()
        real = store.get_meta

        def note(action, table, *_):
            if action == sqlite3.SQLITE_READ:
                read.add(table)
            return sqlite3.SQLITE_OK

        def meta(conn, key, default=""):
            asked.add(key)
            return real(conn, key, default)

        modes = []
        for mode in ("mirror", ""):
            store.set_meta(self.conn, "sync_mode", mode)
            self.conn.set_authorizer(note)
            with mock.patch.object(store, "get_meta", meta):
                modes.append(store.export_clean_bundle(self.conn, self.prof)["library_id"])
            self.conn.set_authorizer(None)
        self.assertEqual(len(set(modes)), 2)
        exporting = {t for t in read if t}
        read.clear()
        self.conn.set_authorizer(note)
        store.export_stamp(self.conn)
        self.conn.set_authorizer(None)
        self.assertLessEqual(exporting, store.EXPORT_TABLES)
        self.assertLessEqual(store.EXPORT_TABLES, read)
        self.assertEqual(asked, set(store.EXPORT_META))

    def test_every_write_gives_a_new_stamp_and_a_new_body(self):
        before, (tag, body, _) = store.export_stamp(self.conn), self.app.export_bundle()
        for name, write in self._writes():
            with self.subTest(name):
                write()
                stamp, (new_tag, new_body, _) = store.export_stamp(self.conn), self.app.export_bundle()
                self.assertNotEqual(stamp, before)
                self.assertEqual(_text(json.loads(new_body)), _text(_export_one_by_one(self.conn, self.prof)))
                if name != "confirm":
                    self.assertNotEqual((new_tag, new_body), (tag, body))
                before, tag, body = stamp, new_tag, new_body

    def test_the_stamp_sees_an_edit_by_hand(self):
        """One that leaves `revision` and `updated_at` as they were. (The long texts of a claim are not watched this way.)"""
        c, cid = self.conn, self.ids[0]
        rm = store.create_roadmap(c, self.actor, {"title": "Map", "targets": ["0x140001000"]})["id"]
        edits = [
            *(("claims", "id", cid, col, val) for col, val in (
                ("title", "New"), ("kind", "belief"), ("isa_pack", "x86-msvc"), ("size_band", "zz"), ("patterns", '["zz"]'))),
            *(("roadmaps", "id", rm, col, val) for col, val in (
                ("title", "New"), ("section_slug", "x64/msvc-17.00"), ("spec_md", "zz"), ("suggested_header", "zz"), ("rule_json", '{"a": 1}'))),
            *(("roadmap_targets", "roadmap_id", rm, col, val) for col, val in (
                ("target_ref", "0x140002000"), ("size", 7), ("state", "held"))),
        ]
        for table, key, row, col, val in edits:
            with self.subTest(table=table, column=col):
                stamp, text = store.export_stamp(c), _text(store.export_clean_bundle(c, self.prof))
                self.assertEqual(c.execute(f"UPDATE {table} SET {col} = ? WHERE {key} = ?", (val, row)).rowcount, 1)
                self.assertNotEqual(_text(store.export_clean_bundle(c, self.prof)), text)
                self.assertNotEqual(store.export_stamp(c), stamp)

    def test_the_same_bundle_as_one_claim_at_a_time(self):
        c, a, ids = self.conn, self.actor, self.ids

        def same():
            new = store.export_clean_bundle(c, self.prof)
            self.assertEqual(_text(new), _text(_export_one_by_one(c, self.prof)))
            return new

        same()
        mine = self._post()
        store.confirm_claim(c, a, {"id": ids[0]}, is_machine=True)
        store.confirm_claim(c, a, {"id": ids[0], "agrees": False}, is_machine=True)
        store.confirm_claim(c, a, {"id": ids[1], "agrees": False}, is_machine=True)
        store.confirm_claim(c, a, {"id": ids[2]}, is_machine=True)
        store.confirm_claim(c, self.other, {"id": ids[2]})
        for tc, ver, outcome in (("x64/msvc-19.00", "19.00.24215", "holds"), ("x64/msvc-18.00", "18.00.31101", "no_difference")):
            store.post_cross_check(c, a, {"id": ids[2], "revision": 1, "toolchain": tc, "compiler_version": ver, "outcome": outcome})
        store.amend_claim(c, a, {"id": ids[2], "body": "Said otherwise.", "reason": "r"})      # its checks are of an older revision now
        store.challenge_claim(c, self.other, {"id": mine, "reason": "not so"})
        store.mark_duplicate(c, a, {"id": ids[3], "duplicate_of": ids[4], "note": "the same"})
        store.mark_duplicate(c, a, {"id": ids[4], "duplicate_of": ids[5]})
        store.retire_claim(c, a, {"id": ids[6], "reason": "wrong"})
        gone = self._post("A second rule")
        ch = store.challenge_claim(c, self.other, {"id": gone, "reason": "no"})["challenge_id"]
        store.resolve_challenge(c, a, {"challenge_id": ch, "outcome": "upheld", "resolution": "right"})
        store.create_roadmap(c, a, {"title": "Map", "targets": [{"target": "0x140001000", "size": 5}, "0x140002000"]})
        store.record_match(c, a, {"target": "0x140001000", "technique": "t"})
        store.create_roadmap(c, a, {"title": "Old map", "status": "archived"})
        b = same()
        got = {x["id"]: x for x in b["claims"]}
        self.assertEqual([got[i]["machine_checks"] for i in ids[:3]], [1, 0, 1])
        self.assertEqual(got[mine]["status"], "disputed")
        self.assertEqual(got[mine]["tags"], sorted(got[mine]["tags"]))
        self.assertEqual([x["label"] for x in got[mine]["labels"]], ["a-1", "b-2"])
        self.assertTrue(got[ids[2]]["earlier"])
        self.assertEqual({x["stale"] for x in b["cross_checks"] if x["id"] == ids[2]}, {True})
        self.assertEqual({x["id"]: x["folded_onto"] for x in b["withdrawn"]}, {ids[3]: ids[5], ids[4]: ids[5], ids[6]: None, gone: None})

    def test_the_number_of_statements_does_not_grow_with_the_claims(self):
        seen: list[str] = []
        self.conn.set_trace_callback(seen.append)
        store.export_clean_bundle(self.conn, self.prof)
        first = len(seen)
        self.conn.set_trace_callback(None)
        for n in range(5):
            self._post(f"Rule {n}")
        seen.clear()
        self.conn.set_trace_callback(seen.append)
        store.export_clean_bundle(self.conn, self.prof)
        self.conn.set_trace_callback(None)
        self.assertEqual(len(seen), first)
        self.assertLess(first, 60)

    def test_a_write_during_the_build_does_not_tear_the_bundle(self):
        real, left = store.withdrawn_rules, [self.ids[0], self.ids[1]]
        w = store.connect(self.app.db_path)
        self.addCleanup(w.close)

        def retire_first(*a):      # after the claims were read, before the withdrawn ones are
            if left:
                store.retire_claim(w, self.actor, {"id": left.pop(0), "reason": "wrong"})
            return real(*a)

        def where(bundle, cid):
            return [k for k in ("claims", "withdrawn") if cid in {x["id"] for x in bundle[k]}]

        with mock.patch.object(store, "withdrawn_rules", retire_first):
            torn = _export_one_by_one(self.conn, self.prof)
            self.assertEqual(where(torn, self.ids[0]), ["claims", "withdrawn"])      # the fault, as it was
            whole = json.loads(self.app.export_bundle()[1])
        self.assertEqual(left, [])
        self.assertEqual(where(whole, self.ids[1]), ["claims"])
        self.assertEqual(where(json.loads(self.app.export_bundle()[1]), self.ids[1]), ["withdrawn"])      # and it is not kept

    def _stuck_build(self):
        """The next builds wait in the export; returns (one has begun, let them go, the builds so far)."""
        began, go, builds = threading.Event(), threading.Event(), []
        real = store.export_clean_bundle

        def slow(*a):
            builds.append(1)
            began.set()
            go.wait(20)
            return real(*a)

        p = mock.patch.object(store, "export_clean_bundle", slow)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(go.set)
        return began, go, builds

    def _fetch(self, url, out):
        th = threading.Thread(target=lambda: out.append(_get(url)), daemon=True)
        th.start()
        return th

    def test_two_requests_at_once_build_once(self):
        url = self.serve() + self.PATH
        began, go, builds = self._stuck_build()
        out: list = []
        ts = [self._fetch(url, out)]
        self.assertTrue(began.wait(10))
        ts.append(self._fetch(url, out))
        free = server.PAGES_WAITING + 1
        t0 = time.monotonic()
        while self.app.export_gate._places._value > free - 2 and time.monotonic() - t0 < 10:      # until the second one waits
            time.sleep(0.005)
        self.assertEqual(self.app.export_gate._places._value, free - 2)
        go.set()
        for t in ts:
            t.join(10)
        self.assertEqual([x[0] for x in out], [200, 200])
        self.assertEqual(out[0][2], out[1][2])
        self.assertEqual(len(builds), 1)

    def test_a_request_whose_turn_does_not_come_is_told_to_come_back(self):
        self.app.export_gate = server.Gate(1, 1, 0.01)
        url = self.serve() + self.PATH
        began, go, _ = self._stuck_build()
        out: list = []
        th = self._fetch(url, out)
        self.assertTrue(began.wait(10))
        st, hdrs, _ = _get(url)
        self.assertEqual((st, hdrs["Retry-After"]), (503, "60"))
        go.set()
        th.join(10)
        self.assertEqual(out[0][0], 200)
        self.assertEqual(_get(url)[0], 200)

    def test_a_failed_build_gives_its_turn_back(self):
        self.app.export_gate = server.Gate(1, 0, 0.01)
        url = self.serve() + self.PATH
        with mock.patch.object(store, "export_clean_bundle", side_effect=RuntimeError("x")), mock.patch("sys.stderr"):
            self.assertEqual([_get(url)[0] for _ in range(2)], [500, 500])
        self.assertEqual(_get(url)[0], 200)

    def test_it_answers_while_the_places_for_pages_are_full(self):
        self.app.page_gate = server.Gate(1, 0, 0.01)
        base = self.serve()
        self.assertTrue(self.app.page_gate.enter())
        self.assertEqual(_get(base + "/catalog")[0], 503)
        self.assertEqual([_get(base + self.PATH)[0] for _ in range(2)], [200, 200])      # built, and kept

    def test_an_unchanged_library_keeps_its_etag_and_answers_304(self):
        url = self.serve() + self.PATH
        st, hdrs, body = _get(url)
        tag = hdrs["ETag"]
        self.assertEqual((st, hdrs["Cache-Control"], hdrs["Vary"]), (200, "public, max-age=300", "Accept-Encoding"))
        self.assertEqual(hdrs["Content-Type"], "application/json; charset=utf-8")
        self.assertIsNone(hdrs["Content-Encoding"])
        bundle = store.export_clean_bundle(self.conn, self.prof)
        bundle["exported_at"] = json.loads(body)["exported_at"]
        self.assertEqual(body, json.dumps(bundle, indent=1, ensure_ascii=False).encode("utf-8"))
        # Built again, because something the bundle does not hold was written or its time is up: still the same file.
        store.record_tried(self.conn, self.actor, {"target": "0x140001000", "what_tried": "x"})
        with mock.patch.object(store, "utc_now", return_value="2030-01-01T00:00:00Z"), \
                mock.patch.object(store, "export_clean_bundle", wraps=store.export_clean_bundle) as f:
            self.assertEqual(_get(url)[2], body)
            with mock.patch.object(server, "EXPORT_CACHE_SECONDS", 0):
                self.assertEqual(_get(url)[2], body)
            self.assertEqual(f.call_count, 2)
        strong = tag.removeprefix("W/")
        for said in (tag, strong, "*", f'"a", {tag}', f'W/"b",{strong} , "c"'):
            with self.subTest(said):
                st, hdrs, got = _get(url, {"If-None-Match": said})
                self.assertEqual((st, got, hdrs["ETag"], hdrs["Vary"]), (304, b"", tag, "Accept-Encoding"))
                self.assertEqual(hdrs["Cache-Control"], "public, max-age=300")
                self.assertIsNone(hdrs["Content-Length"])
        for said in ('"a"', strong.strip('"'), 'W/"*"', ""):
            self.assertEqual(_get(url, {"If-None-Match": said})[0], 200, said)
        self._post()
        st, hdrs, got = _get(url, {"If-None-Match": tag})
        self.assertEqual(st, 200)
        self.assertNotEqual(hdrs["ETag"], tag)
        self.assertNotEqual(got, body)

    def test_gzip_for_those_who_accept_it(self):
        url = self.serve() + self.PATH
        _, plain_hdrs, plain = _get(url)
        st, hdrs, packed = _get(url, {"Accept-Encoding": "deflate, gzip;q=0.8"})
        self.assertEqual((st, hdrs["Content-Encoding"], hdrs["ETag"]), (200, "gzip", plain_hdrs["ETag"]))
        self.assertEqual(int(hdrs["Content-Length"]), len(packed))
        self.assertLess(len(packed), len(plain))
        self.assertEqual(gzip.decompress(packed), plain)
        for said, want in (
            ("gzip", True), ("GZip", True), ("br, *", True), ("*;q=0.1", True), ("gzip; q=1.0", True), ("", False), ("identity", False),
            ("gzip;q=0", False), ("gzip; q=0.000", False), ("*, gzip;q=0", False), ("*;q=0", False), ("br", False), ("gzip;q=x", False),
        ):
            self.assertIs(server._accepts_gzip(said), want, said)

    def test_a_private_library_asks_for_a_key_also_when_the_file_is_ready(self):
        self.app.profile = dataclasses.replace(self.prof, public_read=False)
        raw, _ = store.create_api_key(self.conn, "seed", label="k")
        url, key = self.serve() + self.PATH, {"Authorization": f"Bearer {raw}"}
        st, hdrs, _ = _get(url, key)
        self.assertEqual((st, hdrs["Cache-Control"]), (200, "private, no-store"))
        self.assertIsNotNone(self.app._export)
        for more in ({}, {"If-None-Match": hdrs["ETag"]}, {"If-None-Match": "*"}, {"Authorization": "Bearer no"}):
            st, got, body = _get(url, more)
            self.assertEqual((st, got["ETag"]), (401, None))
            self.assertLess(len(body), 200)
        st, got, _ = _get(url, {**key, "If-None-Match": hdrs["ETag"]})
        self.assertEqual((st, got["Cache-Control"]), (304, "private, no-store"))


if __name__ == "__main__":
    unittest.main()
