"""The ranking behind function pages: kept for as long as it is the answer, and built by one request for all that ask."""
import builtins
import pathlib
import sqlite3
import threading
import time
import types
import unittest
from unittest import mock

from odl import isa, server, store
from tests import test_fn_cost_frame as frame

ASK = {"section": "x64/msvc-17.00", "isa": "x64", "limit": 6}
OTHER = {**ASK, "section": "x86/msvc-6.0", "isa": "x86"}
HOUR, YEAR = 3600, 365 * 86400


class _Kept(frame._Library):
    def setUp(self):
        super().setUp()
        self.clock = 1000.0
        p = mock.patch.object(server, "time", types.SimpleNamespace(monotonic=lambda: self.clock, time=time.time, sleep=time.sleep))
        p.start()
        self.addCleanup(p.stop)
        self.builds: list[dict] = []
        self.build = store.find_fix_report
        self.use(self.build)

    def use(self, build) -> None:
        """Let `build` stand in for store.find_fix_report, and note every call."""
        def noted(conn, ask):
            self.builds.append(ask)
            return build(conn, ask)

        p = mock.patch.object(store, "find_fix_report", noted)
        p.start()
        self.addCleanup(p.stop)

    def ask(self, ask=ASK, conn=None):
        return self.app.ranked_for_brief(conn or self.conn, ask)

    def right(self, ask=ASK) -> None:
        self.assertEqual(self.ask(ask), self.build(self.conn, ask))

    def drop_mark(self) -> None:
        for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%\\_mark\\_%' ESCAPE '\\'").fetchall():
            self.conn.execute(f"DROP TRIGGER {r[0]}")
        self.conn.execute("DROP TABLE rank_mark")

    def together(self, asks: list[dict], during=None) -> list:
        """What each of `asks` gives (or raises), asked at the same moment on a connection of its own.

        The first build goes on until every request has looked at the library, and then `during` runs."""
        looked, all_looked, first = [], threading.Event(), threading.Lock()
        rank_mark, build = store.rank_mark, store.find_fix_report
        got: list = [None] * len(asks)

        def look(conn):
            mark = rank_mark(conn)
            looked.append(threading.get_ident())
            if len(set(looked)) == len(asks):
                all_looked.set()
            return mark

        def slow(conn, ask):
            if first.acquire(blocking=False):
                self.assertTrue(all_looked.wait(20))
                time.sleep(0.1)      # from the look at the mark to the wait is a few instructions
                if during:
                    during()
            return build(conn, ask)

        def run(i):
            conn = store.connect(str(self.db))
            try:
                got[i] = self.ask(asks[i], conn)
            except Exception as e:  # noqa: BLE001
                got[i] = e
            finally:
                conn.close()

        with mock.patch.object(store, "rank_mark", look), mock.patch.object(store, "find_fix_report", slow):
            ts = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(len(asks))]
            for t in ts:
                t.start()
            for t in ts:
                t.join(30)
        self.assertFalse([t for t in ts if t.is_alive()])
        self.assertEqual(getattr(self.app, "_rank_builds", {}), {})
        return got


class KeepTests(_Kept):
    def test_time_alone_causes_no_build(self):
        self.right()
        for passed in (59, 61, HOUR, 30 * 86400, YEAR):
            self.clock += passed
            self.right()
        self.assertEqual(len(self.builds), 1)

    def test_function_pages_an_hour_apart_rank_once(self):
        first = self.app.render_fn("0x140001000", *frame.LOOK)
        self.clock += HOUR
        self.assertEqual(self.app.render_fn("0x140001000", *frame.LOOK), first)
        self.app.render_fn("0x140002000", *frame.LOOK)
        self.assertEqual(len(self.builds), 1)
        self.assertLessEqual(set(self.builds[0]), server.RANK_LASTING_ASK)      # else pages would fall back to the limit

    def test_each_kind_of_write_causes_one_build(self):
        self.right()
        for name, change in self.changes().items():
            with self.subTest(name):
                change()
                self.builds.clear()
                self.right()
                self.clock += HOUR
                self.right()
                self.assertEqual(len(self.builds), 1)

    def test_a_write_elsewhere_causes_none(self):
        self.right()
        store.record_tried(self.conn, self.actor, {"target": "0x140001000", "what_tried": "Swapped two locals."})
        self.conn.execute("UPDATE members SET last_seen = '2026-01-02T00:00:00Z'")
        self.right()
        self.assertEqual(len(self.builds), 1)

    def test_the_caller_owns_what_it_gets(self):
        for _ in range(3):      # built, kept, kept
            got = self.ask()
            got["results"][0]["sections"].append("mine")
            got["results"].clear()
        self.right()

    def test_values_that_only_look_alike_are_different_questions(self):
        every = {"section": "", "isa": None, "limit": 6}
        named = {**every, "isa": "None"}      # an ISA of that name, which no rule has
        self.assertNotEqual(self.build(self.conn, every), self.build(self.conn, named))
        for ask in (every, named, every):
            self.right(ask)
        self.assertEqual(len(self.builds), 2)

    def test_the_one_not_used_for_longest_goes_first(self):
        with mock.patch.object(server, "RANK_CACHE_ENTRIES", 3):
            self.ask()
            for n in range(10, 20):
                self.ask({**ASK, "limit": n})
                self.ask()
                self.assertLessEqual(len(self.app._rank_cache), 3)
        self.assertEqual(self.builds.count(ASK), 1)


class DependsTests(_Kept):
    """Why the answer to a brief needs no time limit, and why others do."""

    def test_a_brief_asks_for_tables_under_the_mark_and_nothing_else(self):
        for change in self.changes().values():
            change()
        store.record_applied(self.conn, self.actor, {"id": "L0021", "verdict": "MATCH", "target": "0x140001000"})
        sections = [r[0] for r in self.conn.execute("SELECT slug FROM sections")] + ["", "no/such", "anything at all"]
        read: set[str] = set()

        def note(action, table, *_):
            if action == sqlite3.SQLITE_READ:
                read.add(table)
            return sqlite3.SQLITE_OK

        no = mock.Mock(side_effect=AssertionError("read a file or the clock"))
        for section in sections:      # (the first time may load a module)
            self.build(self.conn, {**ASK, "section": section})
        self.conn.set_authorizer(note)
        with mock.patch.object(store, "datetime", no), mock.patch.object(builtins, "open", no), \
                mock.patch.object(pathlib.Path, "read_text", no), mock.patch.object(pathlib.Path, "is_file", no), \
                mock.patch.object(isa, "load_pack", no), mock.patch.object(isa, "list_packs", no):
            no.datetime.now.side_effect = no.side_effect
            for section in sections:
                for pack in ("", "x64", "x86", "no-such"):
                    self.build(self.conn, {"section": section, "isa": pack, "limit": 6})
        self.conn.set_authorizer(None)
        self.assertEqual(read, store.RANK_TABLES)

    def test_an_unknown_toolchain_reads_sections_and_keeps_the_limit(self):
        ask = {"toolchain": "nonsense", "limit": 5}
        self.right(ask)
        mark = store.rank_mark(self.conn)
        store.create_section(self.conn, self.actor, {"slug": "x64/invented-1.0", "kind": "toolchain"})
        self.assertEqual(store.rank_mark(self.conn), mark)      # the mark does not know of this table
        self.clock += 60
        self.assertIn("x64/invented-1.0", self.ask(ask)["note"])
        self.right(ask)

    def test_instruction_words_reads_files_and_keeps_the_limit(self):
        ask = {"toolchain": "x64/msvc-17.00", "isa": ""}
        with mock.patch.object(isa, "load_pack", wraps=isa.load_pack) as load:
            def get():
                return self.app._ranked("instruction_words", store.instruction_words, self.conn, ask)
            self.assertEqual(get(), store.instruction_words(self.conn, ask))
            self.assertTrue(load.called)
            load.reset_mock()
            self.clock += 59
            get()
            self.assertFalse(load.called)
            self.clock += 1
            get()
            self.assertTrue(load.called)

    def test_without_the_mark_the_limit_holds(self):
        self.drop_mark()
        self.right()
        self.clock += 59
        self.right()
        self.assertEqual(len(self.builds), 1)
        self.clock += 1
        self.right()
        self.assertEqual(len(self.builds), 2)
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
        self.right()
        self.assertEqual(len(self.builds), 3)


class TogetherTests(_Kept):
    def test_eight_at_once_cause_one_build(self):
        got = self.together([ASK] * 8)
        self.assertEqual(len(self.builds), 1)
        want = self.build(self.conn, ASK)
        self.assertEqual(got, [want] * 8)
        self.assertEqual(len({id(g) for g in got}), 8)
        self.assertEqual(len({id(g["results"][0]) for g in got}), 8)

    def test_eight_at_once_without_the_mark_too(self):
        self.drop_mark()
        want = self.build(self.conn, ASK)
        self.assertEqual(self.together([ASK] * 8), [want] * 8)
        self.assertEqual(len(self.builds), 1)

    def test_another_question_does_not_wait(self):
        got, other_done = [], threading.Event()
        build = store.find_fix_report

        def slow(conn, ask):
            if ask == ASK:
                self.assertTrue(other_done.wait(20))
            return build(conn, ask)

        def first():
            conn = store.connect(str(self.db))
            got.append(self.ask(ASK, conn))
            conn.close()

        with mock.patch.object(store, "find_fix_report", slow):
            t = threading.Thread(target=first, daemon=True)
            t.start()
            self.right(OTHER)
            other_done.set()
            t.join(20)
        self.assertEqual(got, [self.build(self.conn, ASK)])

    def test_a_failing_build_reaches_its_own_request_alone(self):
        fail = iter([True])

        def boom():
            if next(fail, False):
                raise sqlite3.OperationalError("disk I/O error")

        got = self.together([ASK] * 8, during=boom)
        want = self.build(self.conn, ASK)
        errors = [g for g in got if isinstance(g, Exception)]
        self.assertEqual([str(e) for e in errors], ["disk I/O error"])
        self.assertEqual([g for g in got if not isinstance(g, Exception)], [want] * 7)
        self.assertEqual(len(self.builds), 1)      # (the failed one did not get as far as the count)
        self.right()

    def test_when_every_build_fails_nobody_is_left_waiting(self):
        def broken(conn, ask):
            raise store.StoreError(400, "no")

        with mock.patch.object(store, "find_fix_report", broken):
            got = self.together([ASK] * 8)
        self.assertEqual([(type(g), g.message) for g in got], [(store.StoreError, "no")] * 8)
        self.assertEqual(self.app._rank_cache, {})
        self.right()

    def test_a_write_during_the_build_is_seen_by_all_that_waited(self):
        self.use_late_write()
        got = self.together([ASK] * 8)
        now = self.build(self.conn, ASK)
        self.assertNotIn("L0001", [r["id"] for r in now["results"]])
        self.assertEqual(len(self.builds), 2)      # the one the write overtook, and one for the rest
        self.assertEqual(sum(g != now for g in got), 1)
        self.right()
        self.assertEqual(len(self.builds), 2)

    def use_late_write(self):
        """The first build has its answer when a write lands that changes it."""
        once = iter([True])

        def late(conn, ask):
            got = self.build(conn, ask)
            if next(once, False):
                self.assertIn("L0001", [r["id"] for r in got["results"]])
                self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
            return got

        self.use(late)

    def test_an_answer_overtaken_by_a_write_is_not_kept_for_an_older_copy(self):
        copy = sqlite3.connect(self.db.with_name("copy.sqlite3"))
        self.addCleanup(copy.close)
        self.conn.backup(copy)
        want, once = self.build(self.conn, ASK), iter([True])

        def after_the_write(conn, ask):
            if next(once, False):
                self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
            return self.build(conn, ask)

        self.use(after_the_write)
        self.assertNotEqual(self.ask(), want)
        copy.backup(self.conn)      # the library, and its mark, as they were before the write
        self.clock += HOUR
        self.assertEqual(self.ask(), want)

    def test_an_open_transaction_keeps_its_ranking_to_itself(self):
        before = self.ask()
        other = store.connect(str(self.db))
        self.addCleanup(other.close)
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("UPDATE claims SET status = 'retired' WHERE id = 'L0001'")
        self.right()
        self.assertNotEqual(self.ask(), before)
        self.assertEqual(self.ask(ASK, other), before)
        self.conn.execute("ROLLBACK")
        self.assertEqual(self.ask(), before)


if __name__ == "__main__":
    unittest.main()
