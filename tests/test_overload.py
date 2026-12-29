"""A flood of requests must slow the server down at most, never stop it (26 Dec 2026: it did)."""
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

from odl import importers, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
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
        for path in ("/", "/catalog", "/export/bundle.json"):
            self.assertEqual(_get(base + path)[0], 503, path)
        for path in ("/healthz", "/api/v1/workers", "/robots.txt", "/fn/0x140001000"):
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


if __name__ == "__main__":
    unittest.main()
