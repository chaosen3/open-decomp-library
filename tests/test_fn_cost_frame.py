"""What every page costs in the library database: the numbers of its frame and the ranking of a function page."""
import json
import pathlib
import re
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

from odl import profiles, server, store

LOOK = ("glacier", "standard")


class _Library(unittest.TestCase):
    RULES = 60

    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.seeded = pathlib.Path(td.name) / "seeded.sqlite3"
        cls.prof = profiles.load_profile("commons")
        conn = store.connect(str(cls.seeded))
        store.init_db(conn, cls.prof)
        cls._rules(conn, 1, cls.RULES)
        conn.close()

    @staticmethod
    def _rules(conn, first: int, last: int) -> None:
        m = store.ensure_member(conn, "alice", trusted=True, is_admin=True)
        conn.execute("BEGIN")
        for n in range(first, last + 1):
            cid = f"L{n:04d}"
            conn.execute(
                "INSERT INTO claims(id, title, body, kind, isa_pack, author_id, status, probe, created_at, updated_at) "
                "VALUES(?, ?, 'An invented rule.', 'measured', 'x64-msvc', ?, 'proposed', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (cid, f"Invented rule {n}", m["id"]))
            conn.execute("INSERT INTO claim_sections(claim_id, section_slug) VALUES(?, 'x64/msvc-17.00')", (cid,))
            conn.execute("INSERT INTO claim_tags(claim_id, tag) VALUES(?, 'invented')", (cid,))
            if n % 2:
                conn.execute("INSERT INTO confirmations(claim_id, claim_revision, member_id, is_machine, agrees, created_at) "
                             "VALUES(?, 1, ?, 1, 1, '2026-01-01T00:00:00Z')", (cid, m["id"]))
        conn.execute("COMMIT")

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = pathlib.Path(td.name) / "t.sqlite3"
        shutil.copyfile(self.seeded, self.db)
        self.app = server.LibraryApp(self.db, self.prof)
        self.conn = store.connect(str(self.db))
        self.addCleanup(self.conn.close)
        m = store.ensure_member(self.conn, "alice")
        self.actor = store.Actor(member_id=m["id"], login="alice", is_admin=True, model="m", harness="h")

    def frame(self) -> bytes:
        return self.app.render_not_found("/x", *LOOK)

    def in_frame(self) -> bytes:
        n = server._library_counts(self.conn)
        return f"{n['claims']:,} rules ({n['machine_verified']:,} compiler-verified)".encode()

    #: Writes of every kind to each watched table: by the library's own functions and by plain SQL.
    def changes(self) -> dict:
        c, a = self.conn, self.actor
        ts = "'2026-01-01T00:00:00Z'"

        def lifted(table, sql):
            def run():
                for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? AND name LIKE '%\\_no\\_%' ESCAPE '\\'",
                                   (table,)).fetchall():
                    c.execute(f"DROP TRIGGER {r[0]}")
                c.execute(sql)
            return run

        def sql(text):
            return lambda: c.execute(text)

        return {
            "confirm": lambda: store.confirm_claim(c, a, {"id": "L0002", "note": "Seen.", "verdicts": {"passed": True}}, is_machine=True),
            "confirmations insert": sql(f"INSERT INTO confirmations(claim_id, claim_revision, member_id, is_machine, agrees, created_at) VALUES('L0004', 1, 1, 1, 1, {ts})"),
            "confirmations update": lifted("confirmations", "UPDATE confirmations SET agrees = 0 WHERE claim_id = 'L0001'"),
            "confirmations delete": lifted("confirmations", "DELETE FROM confirmations WHERE claim_id = 'L0003'"),
            "retire": lambda: store.retire_claim(c, a, {"id": "L0005", "reason": "Wrong after all."}),
            "fold": lambda: store.mark_duplicate(c, a, {"id": "L0007", "duplicate_of": "L0009", "reason": "The same rule."}),
            "claim_duplicates insert": sql(f"INSERT INTO claim_duplicates(claim_id, canonical_id, member_id, created_at) VALUES('L0010', 'L0011', 1, {ts})"),
            "claim_duplicates update": lifted("claim_duplicates", "UPDATE claim_duplicates SET canonical_id = 'L0013' WHERE claim_id = 'L0010'"),
            "claim_duplicates delete": lifted("claim_duplicates", "DELETE FROM claim_duplicates WHERE claim_id = 'L0010'"),
            "claims insert": lambda: self._rules(c, 900, 901),
            "claims update": sql("UPDATE claims SET status = 'retired' WHERE id = 'L0015'"),
            "claims back": sql("UPDATE claims SET status = 'proposed' WHERE id = 'L0015'"),
            "claims delete": lifted("claims", "DELETE FROM claims WHERE id = 'L0901'"),
            "claim_sections insert": sql("INSERT INTO claim_sections(claim_id, section_slug) VALUES('L0016', 'x86/msvc-6.0')"),
            "claim_sections update": sql("UPDATE claim_sections SET section_slug = 'x86/msvc-2003' WHERE claim_id = 'L0017'"),
            "claim_sections delete": sql("DELETE FROM claim_sections WHERE claim_id = 'L0018'"),
            "claim_tags insert": sql("INSERT INTO claim_tags(claim_id, tag) VALUES('L0016', 'zz')"),
            "claim_tags update": sql("UPDATE claim_tags SET tag = 'yy' WHERE claim_id = 'L0017'"),
            "claim_tags delete": sql("DELETE FROM claim_tags WHERE claim_id = 'L0018'"),
            "claim_labels insert": sql(f"INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES('L0016', 'team', 'one', {ts})"),
            "claim_labels update": lifted("claim_labels", "UPDATE claim_labels SET label = 'two'"),
            "claim_labels delete": lifted("claim_labels", "DELETE FROM claim_labels"),
            "cross_checks insert": sql(
                "INSERT INTO cross_checks(claim_id, claim_revision, source_toolchain, toolchain, compiler_version, outcome, member_id, created_at) "
                f"VALUES('L0016', 1, 'x64/msvc-17.00', 'x64/msvc-19.16', '19.16', 'holds', 1, {ts})"),
            "cross_checks update": lifted("cross_checks", "UPDATE cross_checks SET outcome = 'no_difference'"),
            "cross_checks delete": lifted("cross_checks", "DELETE FROM cross_checks"),
            "applied": lambda: store.record_applied(c, a, {"id": "L0019", "verdict": "MATCH", "target": "0x140001000"}),
            "applied again": lambda: store.record_applied(c, a, {"id": "L0019", "verdict": "no effect", "target": "0x140001000"}),
            "applied_records delete": lifted("applied_records", "DELETE FROM applied_records"),
            "members insert": lambda: store.ensure_member(c, "bob"),
            "members update": sql("UPDATE members SET trusted = 0 WHERE login = 'bob'"),
            "members delete": lifted("members", "DELETE FROM members WHERE login = 'bob'"),
        }


class MarkTests(_Library):
    ASK = {"section": "x64/msvc-17.00", "isa": "x64", "limit": 50}

    def test_every_write_shows_on_the_next_page(self):
        self.assertIn(self.in_frame(), self.frame())
        changes = self.changes()
        self.assertEqual({n.split()[0] for n in changes if " " in n} & store.RANK_TABLES, store.RANK_TABLES)
        seen = {store.rank_mark(self.conn)}
        for name, change in changes.items():
            with self.subTest(name):
                change()
                mark = store.rank_mark(self.conn)
                self.assertNotIn(mark, seen)
                seen.add(mark)
                self.assertEqual(self.app.library_counts(self.conn), server._library_counts(self.conn))
                self.assertIn(self.in_frame(), self.frame())
                self.assertEqual(self.app.ranked_for_brief(self.conn, self.ASK), store.find_fix_report(self.conn, self.ASK))

    def test_the_mark_watches_what_the_counts_and_the_ranking_read(self):
        read: set[tuple[str, str]] = set()

        def note(action, table, column, *_):
            if action == sqlite3.SQLITE_READ:
                read.add((table, column))
            return sqlite3.SQLITE_OK

        for change in self.changes().values():
            change()
        store.record_applied(self.conn, self.actor, {"id": "L0021", "verdict": "MATCH", "target": "0x140001000"})
        self.conn.set_authorizer(note)
        server._library_counts(self.conn)
        store.find_fix_report(self.conn, self.ASK)
        store.instruction_words(self.conn, {"toolchain": "x64/msvc-17.00"})
        self.conn.set_authorizer(None)
        self.assertLessEqual({t for t, _ in read}, store.RANK_TABLES)
        self.assertLessEqual({c for t, c in read if t == "members"}, {"id", "login", "trusted", "is_admin", "blocked"})

    def test_other_writes_leave_the_mark(self):
        mark = store.rank_mark(self.conn)
        self.conn.execute("UPDATE members SET last_seen = '2026-01-02T00:00:00Z'")
        store.record_tried(self.conn, self.actor, {"target": "0x140001000", "what_tried": "Swapped two locals."})
        self.assertEqual(store.rank_mark(self.conn), mark)

    def test_a_sign_in_leaves_the_mark_unless_it_changes_the_member(self):
        def sign_in(login, **more):
            store.upsert_github_member(self.conn, 7, login, "2020-01-01T00:00:00Z", **more)
            return store.rank_mark(self.conn)

        new = sign_in("carol")
        self.assertEqual(sign_in("carol"), new)
        other_case = sign_in("Carol")      # `login` compares without case, but is shown as written
        self.assertNotEqual(other_case, new)
        admin = sign_in("Carol", admins={"carol"})
        self.assertNotEqual(admin, other_case)
        self.assertEqual(sign_in("Carol"), admin)
        for column in ("trusted", "is_admin", "blocked"):
            with self.subTest(column):
                before = store.rank_mark(self.conn)
                self.conn.execute(f"UPDATE members SET {column} = 1 - {column} WHERE login = 'carol'")
                self.assertNotEqual(store.rank_mark(self.conn), before)

    def test_an_open_transaction_shows_to_itself_alone_and_not_after_a_rollback(self):
        before = self.in_frame()
        self.assertIn(before, self.frame())
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
        self.assertEqual(self.app.library_counts(self.conn), {"claims": 59, "machine_verified": 29, "duplicates": 0})
        self.assertIn(before, self.frame())
        self.conn.execute("ROLLBACK")
        self.assertEqual(self.app.library_counts(self.conn), {"claims": 60, "machine_verified": 30, "duplicates": 0})
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id IN ('L0001', 'L0002')")
        self.assertEqual(self.app.library_counts(self.conn), {"claims": 58, "machine_verified": 29, "duplicates": 0})

    def test_a_write_while_the_numbers_are_counted_is_not_missed(self):
        count = server._library_counts

        def slow(conn):
            got = count(conn)
            self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
            return got

        with mock.patch.object(server, "_library_counts", slow):
            self.frame()
        self.assertIn(b"59 rules (29 compiler-verified)", self.frame())

    def _copy(self) -> pathlib.Path:
        copy = self.db.with_name("copy.sqlite3")
        dst = sqlite3.connect(copy)
        self.conn.backup(dst)
        dst.close()
        return copy

    def _put_back(self, copy: pathlib.Path) -> None:
        src = sqlite3.connect(copy)
        src.backup(self.conn)
        src.close()

    def test_numbers_counted_after_a_write_are_not_kept_for_the_mark_before_it(self):
        copy, count = self._copy(), server._library_counts

        def late(conn):      # the write comes after the mark was read and before the counting
            self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
            return count(conn)

        with mock.patch.object(server, "_library_counts", late):
            self.assertIn(b"59 rules (29 compiler-verified)", self.frame())
        self._put_back(copy)      # the content that the first mark stands for
        self.assertIn(b"60 rules (30 compiler-verified)", self.frame())

    def test_two_contents_with_the_same_number_of_writes_have_different_marks(self):
        copy = self._copy()
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
        self.assertIn(b"59 rules (29 compiler-verified)", self.frame())
        self._put_back(copy)      # no page is asked for between this and the next write
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0002'")
        self.assertIn(b"59 rules (30 compiler-verified)", self.frame())
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0003'")
        self.assertEqual(self.app.library_counts(self.conn), {"claims": 58, "machine_verified": 29, "duplicates": 0})
        self.conn.execute("ROLLBACK")
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0004'")
        self.assertEqual(self.app.library_counts(self.conn), {"claims": 58, "machine_verified": 30, "duplicates": 0})

    def test_an_older_copy_put_in_place_and_changed_differently(self):
        copy = self._copy()
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
        self.assertIn(b"59 rules (29 compiler-verified)", self.frame())
        self._put_back(copy)
        self.assertIn(b"60 rules (30 compiler-verified)", self.frame())
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0002'")
        self.assertIn(b"59 rules (30 compiler-verified)", self.frame())

    def test_a_database_without_the_mark_still_gives_the_right_numbers(self):
        names = [r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%\\_mark\\_%' ESCAPE '\\'")]
        self.assertEqual(len(names), 3 * len(store.RANK_TABLES))
        for n in names:
            self.conn.execute(f"DROP TRIGGER {n}")
        self.conn.execute("DROP TABLE rank_mark")
        self.assertEqual(store.rank_mark(self.conn), "")
        for cid in ("L0001", "L0002"):
            self.conn.execute("UPDATE claims SET status = 'retired', revision = 2 WHERE id = ?", (cid,))
            self.assertIn(self.in_frame(), self.frame())
            self.assertEqual(self.app.ranked_for_brief(self.conn, self.ASK), store.find_fix_report(self.conn, self.ASK))
        store.init_db(self.conn, self.prof)      # the next start puts it back
        mark = store.rank_mark(self.conn)
        self.assertTrue(mark)
        store.init_db(self.conn, self.prof)      # and a second one leaves it
        self.assertEqual(store.rank_mark(self.conn), mark)

    def test_healthz_and_pages_during_writes(self):
        srv = server.create_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}/healthz"
        done, wrong = threading.Event(), []

        def look():
            last = 60
            while not done.is_set():
                now = self.app.render_not_found("/x", *LOOK)
                n = int(re.search(rb">(\d+) rules \(", now).group(1))
                if n > last:      # a number that was already replaced came back
                    wrong.append((last, n))
                last = n

        ts = [threading.Thread(target=look) for _ in range(4)]
        for t in ts:
            t.start()
        try:
            for n in range(1, 31):
                self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = ?", (f"L{n:04d}",))
                with urllib.request.urlopen(url, timeout=20) as r:
                    got = json.loads(r.read())
                self.assertEqual((got["claims"], got["machine_verified"]), (60 - n, 30 - (n + 1) // 2))
        finally:
            done.set()
            for t in ts:
                t.join(20)
        self.assertEqual(wrong, [])


class CostTests(_Library):
    def _steps(self, page) -> tuple[int, int]:
        """(SQLite's own work in thousands of steps, connections opened) for one call of `page`."""
        connect, ticks, opened = store.connect, [], []

        def counted(*a, **k):
            conn = connect(*a, **k)
            opened.append(1)
            conn.set_progress_handler(lambda: ticks.append(1), 1000)
            return conn

        with mock.patch.object(store, "connect", counted):
            page()
        return len(ticks), len(opened)

    def test_pages_do_not_read_the_rules_again(self):
        self._rules(self.conn, 1000, 3000)
        pages = {
            "not found": self.frame,
            "function": lambda: self.app.render_fn("0x140001000", *LOOK),
            "no address": lambda: self.app.render_fn("nothing%", *LOOK),
        }
        for name, page in pages.items():
            with self.subTest(name):
                page()                              # the first one after a write counts
                steps, opened = self._steps(page)
                self.assertLessEqual(steps, 3)      # with these 2,061 rules the counts alone take more than 30
                self.assertEqual(opened, 1)

    def test_a_write_elsewhere_costs_no_new_count(self):
        self.frame()
        with mock.patch.object(server, "_library_counts", side_effect=AssertionError("counted again")):
            store.record_tried(self.conn, self.actor, {"target": "0x140001000", "what_tried": "Swapped two locals."})
            self.conn.execute("UPDATE members SET last_seen = '2026-01-02T00:00:00Z'")
            self.assertIn(b"60 rules (30 compiler-verified)", self.frame())


if __name__ == "__main__":
    unittest.main()
