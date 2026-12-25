"""Withdrawing applied and match records: permissions, guards, migration, every reader, HTTP, MCP, CLI, and the web form."""
import contextlib
import dataclasses
import io
import json
import os
import pathlib
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from unittest import mock

from odl import brief, cli, importers, openapi, profiles, server, store, web_auth
from tests.test_auth_and_checker import _BrowserClient

# The three tables and the update guard as v0.5.13 created them.
V0513 = """
CREATE TABLE applied_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT, claim_id TEXT NOT NULL, member_id INTEGER NOT NULL, target_ref TEXT NOT NULL,
    section_slug TEXT NOT NULL DEFAULT '', project_slug TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL CHECK(verdict IN ('MATCH','closer','no effect')), note TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '', harness TEXT NOT NULL DEFAULT '', kit_version TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(claim_id, member_id, target_ref));
CREATE TABLE match_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT, target_ref TEXT NOT NULL, section_slug TEXT NOT NULL DEFAULT '',
    technique TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', claims TEXT NOT NULL DEFAULT '[]',
    oracle TEXT NOT NULL DEFAULT 'byte-match',
    verdict TEXT NOT NULL CHECK(verdict IN ('MATCH','verified','submitted','difftest-pass')),
    kit_version TEXT NOT NULL DEFAULT '', member_id INTEGER NOT NULL, model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE roadmap_targets(
    roadmap_id TEXT NOT NULL, target_ref TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','held','matched')), PRIMARY KEY(roadmap_id, target_ref));
CREATE TRIGGER match_records_no_update BEFORE UPDATE ON match_records
    BEGIN SELECT RAISE(ABORT, 'match_records is append-only'); END;
CREATE TRIGGER match_records_no_delete BEFORE DELETE ON match_records
    BEGIN SELECT RAISE(ABORT, 'match_records is append-only'); END;
INSERT INTO applied_records(claim_id, member_id, target_ref, verdict, created_at, updated_at)
    VALUES('L0001', 1, '0x00401000', 'MATCH', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
INSERT INTO match_records(target_ref, technique, claims, verdict, member_id, created_at)
    VALUES('0x00401000', 'Old invented technique', '["L0001"]', 'MATCH', 1, '2026-01-01T00:00:00Z');
INSERT INTO roadmap_targets VALUES('RM001', '0x00401000', 16, 'matched');
"""

T1, T2, T3 = "0x00401000", "0x00402000", "0x00403000"


def _claim(conn, profile, actor, title):
    return store.post_claim(conn, profile, actor, {
        "title": title, "body": "Invented rule used by the withdrawal tests.", "kind": "inferred",
        "isa": "x86-msvc", "sections": ["x86/msvc-2008-sp1"], "symptoms": ["store-order"], "fix": "Reorder the stores.",
    })["id"]


class StoreWithdrawTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.db = str(self.root / "lib.sqlite3")
        self.prof = profiles.load_profile("spore")
        self.conn = store.connect(self.db)
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.prof)
        self.admin, self.bob, self.carol = (
            store.Actor(member_id=store.ensure_member(self.conn, n, is_admin=n == "admin")["id"], login=n,
                        is_admin=n == "admin", model="test-model", harness="test-harness")
            for n in ("admin", "bob", "carol")
        )
        self.wrong = _claim(self.conn, self.prof, self.admin, "Invented rule about aligned stores")
        self.right = _claim(self.conn, self.prof, self.admin, "Invented rule about loop counters")

    def applied(self, cid, target=T1, actor=None, verdict="MATCH"):
        return store.record_applied(self.conn, actor or self.bob, {"id": cid, "target": target, "verdict": verdict})

    def match(self, target=T1, actor=None, verdict="MATCH", technique="Moved the counter", claims=()):
        return store.record_match(self.conn, actor or self.bob, {
            "target": target, "technique": technique, "verdict": verdict, "claims": list(claims)})

    def refused(self, status, fn, *a):
        with self.assertRaises(store.StoreError) as cm:
            fn(self.conn, *a)
        self.assertEqual(cm.exception.status, status, cm.exception.message)
        return cm.exception.message

    def results(self, cid):
        return store.get_claim(self.conn, cid)["results_text"]

    def target_state(self, rid, target=T1):
        return {t["target"]: t["state"] for t in store.get_roadmap(self.conn, rid)["targets"]}[target]

    def roadmap(self, state="open", target=T1):
        return store.create_roadmap(self.conn, self.admin, {
            "title": "Invented roadmap", "targets": [{"target": target, "size": 32, "state": state}]})["id"]

    # -- the case this was built for

    def test_records_on_the_wrong_claim_are_withdrawn(self):
        for cid in (self.wrong, self.right):
            self.applied(cid)
        m_wrong = self.match(technique="Aligned the stores", claims=[self.wrong])
        m_right = self.match(technique="Moved the counter", claims=[self.right])
        store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": T1, "reason": "wrong claim"})
        store.withdraw_match(self.conn, self.bob, {"record_id": m_wrong["id"], "reason": "wrong claim"})

        self.assertEqual(self.results(self.wrong), "no results yet")
        self.assertTrue(self.results(self.right).startswith("1 matched / 1 applied"))
        live = store.list_records(self.conn, claim=self.wrong, live_only=True)
        self.assertEqual((live["applied"], live["matches"]), ([], []))
        live = store.list_records(self.conn, claim=self.right, live_only=True)
        self.assertEqual((len(live["applied"]), [m["record_id"] for m in live["matches"]]), (1, [m_right["id"]]))

    # -- who, once, and what is logged

    def test_only_the_owner_or_an_admin(self):
        rec = self.applied(self.wrong)
        m = self.match()
        self.refused(403, store.withdraw_applied, self.carol, {"record_id": rec["record_id"]})
        self.refused(403, store.withdraw_match, self.carol, {"record_id": m["id"]})
        self.refused(404, store.withdraw_applied, self.carol, {"id": self.wrong, "target": T1})
        self.assertTrue(self.results(self.wrong).startswith("1 matched"))
        store.withdraw_applied(self.conn, self.admin, {"record_id": rec["record_id"]})
        store.withdraw_match(self.conn, self.admin, {"record_id": f"M{m['id']}"})
        mine = store.list_records(self.conn, member_id=self.bob.member_id)
        self.assertEqual([(r["withdrawn"], r["withdrawn_by"]) for r in mine["applied"] + mine["matches"]], [(True, "admin")] * 2)

    def test_twice_is_refused_and_keeps_the_first(self):
        rec, m = self.applied(self.wrong), self.match()
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"], "reason": "first"})
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"], "reason": "first"})
        self.assertIn("already withdrawn", self.refused(409, store.withdraw_applied, self.bob, {"id": self.wrong, "target": T1, "reason": "second"}))
        self.assertIn("already withdrawn", self.refused(409, store.withdraw_match, self.admin, {"record_id": m["id"], "reason": "second"}))
        mine = store.list_records(self.conn, member_id=self.bob.member_id)
        self.assertEqual([r["withdraw_reason"] for r in mine["applied"] + mine["matches"]], ["first", "first"])

    def test_bad_input(self):
        rec, m = self.applied(self.wrong), self.match()
        self.refused(404, store.withdraw_applied, self.bob, {"record_id": 999})
        self.refused(404, store.withdraw_match, self.bob, {"record_id": 999})
        self.refused(400, store.withdraw_applied, self.bob, {"record_id": "x"})
        self.refused(400, store.withdraw_match, self.bob, {})
        self.refused(400, store.withdraw_applied, self.bob, {"id": self.wrong})
        self.refused(404, store.withdraw_applied, self.bob, {"id": self.right, "record_id": rec["record_id"]})
        # A target or claim that does not fit the record number is refused: the number may be from the wrong list.
        self.assertIn(T1, self.refused(404, store.withdraw_applied, self.bob, {"record_id": rec["record_id"], "target": T2}))
        self.assertIn(T1, self.refused(404, store.withdraw_match, self.bob, {"record_id": m["id"], "address": T2}))
        self.refused(404, store.withdraw_match, self.bob, {"record_id": m["id"], "id": self.right})
        self.refused(400, store.withdraw_match, self.bob, {"record_id": m["id"], "reason": "x " * 200})
        self.refused(400, store.withdraw_match, self.bob, {"record_id": m["id"], "reason": "90 " * 40})
        live = store.list_records(self.conn, live_only=True)
        self.assertEqual((len(live["applied"]), len(live["matches"])), (1, 1))

    def test_record_number_with_the_right_target_and_claim(self):
        rec, m = self.applied(self.wrong, "0x00abcdef"), self.match("0x00abcdef", claims=[self.wrong])
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"], "id": self.wrong, "target": "0x00ABCDEF"})
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"], "id": self.wrong, "target": " 0x00ABCDEF "})
        live = store.list_records(self.conn, live_only=True)
        self.assertEqual((live["applied"], live["matches"]), ([], []))

    def test_event_and_audit_line(self):
        rec, m = self.applied(self.wrong), self.match()
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"], "reason": "wrong claim"})
        store.withdraw_match(self.conn, self.admin, {"record_id": m["id"]})
        ev = self.conn.execute("SELECT type, ref_id, member_id, model, summary FROM events ORDER BY id DESC LIMIT 2").fetchall()
        self.assertEqual([tuple(e)[:4] for e in ev], [
            ("match.withdraw", T1, self.admin.member_id, "test-model"),
            ("applied.withdraw", self.wrong, self.bob.member_id, "test-model")])
        self.assertIn("wrong claim", ev[1]["summary"])
        au = store.list_audit(self.conn, 2)
        self.assertEqual([(a["action"], a["target"], a["login"], a["ok"]) for a in au], [
            ("withdraw_match", T1, "admin", 1), ("withdraw_applied", f"{self.wrong}@{T1}", "bob", 1)])

    # -- guards

    def test_guards_allow_a_withdrawal_and_nothing_else(self):
        self.applied(self.wrong)
        self.match()
        wd = "withdrawn_at = 'now', withdrawn_by = 1"
        for table, skip in (("match_records", ()), ("applied_records", store._APPLIED_CONTENT)):
            cols = [r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")]
            content = [c for c in cols if not c.startswith("withdraw")]
            for c in content:
                val = {"id": "77", "member_id": "77", "verdict": "'closer'" if table == "applied_records" else "'verified'"}.get(c, "'zz'")
                with self.subTest(table=table, col=c, withdrawing=True), self.assertRaises(sqlite3.DatabaseError):
                    self.conn.execute(f"UPDATE {table} SET {c} = {val}, {wd}")
                if c not in skip:
                    with self.subTest(table=table, col=c), self.assertRaises(sqlite3.DatabaseError):
                        self.conn.execute(f"UPDATE {table} SET {c} = {val}")
            for half in ("withdrawn_at = 'now'", "withdrawn_by = 1", "withdraw_reason = 'x'"):
                with self.subTest(table=table, half=half), self.assertRaises(sqlite3.DatabaseError):
                    self.conn.execute(f"UPDATE {table} SET {half}")
            self.conn.execute(f"UPDATE {table} SET {wd}")
            with self.subTest(table=table, again=True), self.assertRaises(sqlite3.DatabaseError):
                self.conn.execute(f"UPDATE {table} SET withdrawn_at = 'later'")
            with self.subTest(table=table, delete=True), self.assertRaises(sqlite3.DatabaseError):
                self.conn.execute(f"DELETE FROM {table}")
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("UPDATE match_records SET withdrawn_at = NULL, withdrawn_by = NULL")
        # Only what posting again replaces may change on a live applied record.
        self.assertEqual(set(store._APPLIED_CONTENT), {"section_slug", "verdict", "note", "model", "harness", "updated_at"})

    def triggers(self, conn=None):
        return {r[0]: r[1] for r in (conn or self.conn).execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")}

    def test_guards_can_be_lifted_and_restored(self):
        rec, m = self.applied(self.wrong), self.match(claims=[self.wrong])
        fresh, tables = self.triggers(), list(store._update_guards())
        self.assertLessEqual({"applied_records", "match_records", "events", "revisions"}, set(tables))
        updates = {n for n, sql in fresh.items() if "BEFORE UPDATE" in sql}
        self.assertEqual(updates, {name for name, _ in store._update_guards().values()})
        for fn in (store.lift_update_guards, store.restore_update_guards):
            with self.assertRaises(RuntimeError):  # outside a transaction a crash would leave the tables unguarded
                fn(self.conn, tables)
        self.assertEqual(self.triggers(), fresh)

        # The case this is for: a claim id is renamed everywhere. A guard left by v0.5.13 must not stop it either.
        self.conn.execute("CREATE TRIGGER match_records_no_update BEFORE UPDATE ON match_records BEGIN SELECT RAISE(ABORT, 'old'); END")
        self.conn.execute("BEGIN IMMEDIATE")
        store.lift_update_guards(self.conn, ["applied_records", "match_records"])
        self.assertEqual(set(fresh) - set(self.triggers()), {"applied_records_guard", "match_records_withdraw_only"})
        self.conn.execute("UPDATE applied_records SET claim_id = 'L0901' WHERE id = ?", (rec["record_id"],))
        self.conn.execute("UPDATE match_records SET claims = '[\"L0901\"]' WHERE id = ?", (m["id"],))
        store.restore_update_guards(self.conn, ["applied_records", "match_records"])
        self.conn.execute("COMMIT")
        self.assertEqual(self.triggers(), fresh)
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("UPDATE applied_records SET claim_id = 'L0902'")

        self.conn.execute("BEGIN IMMEDIATE")
        store.lift_update_guards(self.conn, tables)
        self.assertEqual(set(fresh) - set(self.triggers()), updates)
        store.restore_update_guards(self.conn, tables)
        self.conn.execute("COMMIT")
        self.assertEqual(self.triggers(), fresh)
        self.conn.execute("BEGIN IMMEDIATE")
        store.lift_update_guards(self.conn, tables)
        self.conn.execute("ROLLBACK")
        self.assertEqual(self.triggers(), fresh)

    def test_guards_are_restored_from_a_one_shot_iterator(self):
        fresh, tables = self.triggers(), ["applied_records", "match_records"]
        self.conn.execute("BEGIN IMMEDIATE")
        store.lift_update_guards(self.conn, iter(tables))
        self.assertEqual(len(self.triggers()), len(fresh) - 2)
        store.restore_update_guards(self.conn, iter(tables))
        self.conn.execute("COMMIT")
        self.assertEqual(self.triggers(), fresh)

    def test_a_v0513_guard_put_back_does_not_block_a_withdrawal(self):
        m, fresh = self.match(), self.triggers()
        # What any v0.5.13 command does when it opens the file.
        self.conn.execute("CREATE TRIGGER IF NOT EXISTS match_records_no_update BEFORE UPDATE ON match_records "
                          "BEGIN SELECT RAISE(ABORT, 'match_records is append-only'); END;")
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual(self.triggers(), fresh)

    # -- upgrade of an existing database

    def test_two_processes_upgrade_at_once(self):
        self.conn.execute("ALTER TABLE roadmap_targets DROP COLUMN pre_match_state")
        errors = []

        def second():
            with contextlib.closing(store.connect(self.db)) as conn:
                try:
                    store.init_db(conn)
                except sqlite3.Error as e:
                    errors.append(str(e))
        self.conn.execute("BEGIN IMMEDIATE")
        t = threading.Thread(target=second)
        t.start()
        time.sleep(0.5)  # the second one is now at the write lock
        store._migrate(self.conn)
        self.conn.execute("COMMIT")
        t.join(30)
        self.assertEqual((t.is_alive(), errors), (False, []))

    def test_a_failed_upgrade_is_rolled_back(self):
        def cols():
            return [r[1] for r in self.conn.execute("PRAGMA table_info(roadmap_targets)")]
        self.conn.execute("ALTER TABLE roadmap_targets DROP COLUMN pre_match_state")
        # The columns are added first, so the failure comes after a change.
        with mock.patch.object(store, "_trigger_statements", return_value=["not SQL"]), self.assertRaises(sqlite3.OperationalError):
            store.init_db(self.conn)
        self.assertFalse(self.conn.in_transaction)  # an open one would lock the file for every other process
        self.assertNotIn("pre_match_state", cols())
        store.init_db(self.conn)
        self.assertIn("pre_match_state", cols())

    def test_v0513_database_upgrades_in_place(self):
        path = str(self.root / "old.sqlite3")
        raw = sqlite3.connect(path)
        raw.executescript(V0513)
        raw.close()
        conn = store.connect(path)
        self.addCleanup(conn.close)
        for _ in range(2):  # the second open must change nothing
            store.init_db(conn, self.prof)
        fresh = {t: {r[1] for r in self.conn.execute(f"PRAGMA table_info({t})")} for t in ("applied_records", "match_records", "roadmap_targets")}
        for t, cols in fresh.items():
            self.assertEqual({r[1] for r in conn.execute(f"PRAGMA table_info({t})")}, cols)
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        self.assertNotIn("match_records_no_update", names)
        self.assertLessEqual({"match_records_withdraw_only", "applied_records_guard", "match_records_no_delete", "applied_records_no_delete"}, names)

        owner = store.ensure_member(conn, "bob")
        bob = store.Actor(member_id=owner["id"], login="bob", model="m", harness="h")
        self.assertEqual(owner["id"], 1)
        self.assertEqual(_claim(conn, self.prof, bob, "Invented old rule"), "L0001")
        self.assertTrue(store.get_claim(conn, "L0001")["results_text"].startswith("1 matched / 1 applied"))
        with self.assertRaises(sqlite3.DatabaseError):
            conn.execute("UPDATE match_records SET technique = 'tampered'")
        store.withdraw_applied(conn, bob, {"id": "L0001", "target": T1})
        self.assertEqual(store.get_claim(conn, "L0001")["results_text"], "no results yet")
        # The state before an old record is not known, so the target is left alone and the reply says so.
        res = store.withdraw_match(conn, bob, {"record_id": 1})
        self.assertEqual((res["roadmaps_restored"], res["roadmaps_left_matched"]), ([], ["RM001"]))
        self.assertEqual(conn.execute("SELECT state FROM roadmap_targets").fetchone()[0], "matched")

    def sync(self, db, *extra):
        src = self.root / "repo"
        src.mkdir(exist_ok=True)
        (src / "a.cpp").write_text(f"// @ {T1}\nvoid f() {{}}\n", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["sync-roadmaps", "--source", str(src), "--db", db, *extra]), 0)
        return json.loads(out.getvalue())

    def test_sync_command_on_a_v0513_database(self):
        rid = self.roadmap()
        path = str(self.root / "old.sqlite3")
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shutil.copy(self.db, path)
        with contextlib.closing(sqlite3.connect(path)) as raw:
            raw.execute("ALTER TABLE roadmap_targets DROP COLUMN pre_match_state")
            raw.commit()

        def cols():
            with contextlib.closing(sqlite3.connect(path)) as raw:
                return [r[1] for r in raw.execute("PRAGMA table_info(roadmap_targets)")]
        self.assertEqual(self.sync(path, "--dry-run")["plan"][0]["to_update"], [T1])
        self.assertNotIn("pre_match_state", cols())  # a dry run does not upgrade the file
        out = self.sync(path)
        self.assertEqual((out["updated"], out["roadmaps_touched"]), (1, [rid]))
        self.assertIn("pre_match_state", cols())

    # -- readers

    def test_counts_ranking_and_list(self):
        for t in (T1, T2, T3):
            self.applied(self.wrong, t)
        c = store.get_claim(self.conn, self.wrong)["results"]
        self.assertEqual((c["match_others"], c["hit_rate"]), (3, 1.0))
        res = store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": T1})
        self.assertEqual((res["results"]["matched"], res["results"]["applied_total"], res["results"]["hit_rate"]), (2, 2, None))
        for t in (T2, T3):
            store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": t})
        row = next(c for c in store.list_claims(self.conn) if c["id"] == self.wrong)
        self.assertEqual((row["results_text"], row["results"]["result_weight"]), ("no results yet", 0.0))

    def test_brief_and_search_skip_a_withdrawn_match(self):
        m = self.match(technique="Unrolled the zebra loop")
        keep = self.match(technique="Hoisted the zebra constant", actor=self.carol)
        self.assertEqual(len(store.search_library(self.conn, "zebra")), 2)
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual([h["ref_id"] for h in store.search_library(self.conn, "zebra")], [f"M{keep['id']}"])
        b = brief.brief_one(self.conn, None, self.prof, T1)
        self.assertEqual([r["id"] for r in b["history"]["match_records"]], [keep["id"]])
        self.assertEqual(brief.brief_many(self.conn, None, self.prof, [T1])["items"][0]["match_count"], 1)

    def test_feeds_skip_withdrawn_records(self):
        def feed(section=""):
            return [(e["type"], e["author"]) for e in store.list_feed_events(self.conn, section)
                    if e["type"] in ("claim.applied", "match.record")]
        self.applied(self.wrong)
        self.applied(self.wrong, actor=self.carol)
        m = self.match(technique="Long words " * 20)
        self.match(technique="Other words")
        sec = "x86/msvc-2008-sp1"
        self.assertEqual(len(feed()), 4)
        self.assertEqual(len(feed(sec)), 2)
        store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": T1})
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual(feed(), [("match.record", "bob"), ("claim.applied", "carol")])
        self.assertEqual(feed(sec), [("claim.applied", "carol")])
        # Other events are untouched, and the withdrawal itself is listed.
        types = [e["type"] for e in store.list_feed_events(self.conn)]
        self.assertEqual(types.count("claim.post"), 2, types)
        self.assertIn("match.withdraw", types)
        self.assertIn("applied.withdraw", types)

    def test_posting_again_does_not_bring_the_withdrawn_entry_back(self):
        def feed():
            return [(e["author"], e["summary"].rsplit(": ")[-1]) for e in store.list_feed_events(self.conn) if e["type"] == "claim.applied"]
        self.applied(self.wrong, actor=self.carol)
        rec = self.applied(self.wrong)
        store.withdraw_applied(self.conn, self.admin, {"record_id": rec["record_id"], "reason": "x result #1 for y"})
        self.assertEqual(feed(), [("carol", "MATCH")])
        self.applied(self.wrong, verdict="closer")
        self.assertEqual(feed(), [("bob", "closer"), ("carol", "MATCH")])
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"]})
        self.applied(self.wrong)
        self.assertEqual(feed(), [("bob", "MATCH"), ("carol", "MATCH")])

    def test_feed_events_with_the_same_words(self):
        def feed():
            return [e["author"] for e in store.list_feed_events(self.conn) if e["type"] == "match.record"]
        first, _, second = self.match(), self.match(actor=self.carol), self.match()
        store.withdraw_match(self.conn, self.bob, {"record_id": first["id"]})
        self.assertEqual(feed(), ["bob", "carol", "bob"])  # bob's second record is live, and the two events look the same
        store.withdraw_match(self.conn, self.bob, {"record_id": second["id"]})
        self.assertEqual(feed(), ["carol"])

    def test_distiller_skips_withdrawn(self):
        self.applied(self.wrong)
        self.applied(self.wrong, T2, verdict="closer")
        store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": T1})
        out = self.root / "bundle.json"
        importers.distill_f4board_db(self.db, out, statuses=("proposed",))
        claims = {c["id"]: c for c in json.loads(out.read_text(encoding="utf-8"))["claims"]}
        self.assertEqual(claims[self.wrong]["provenance"]["applied_counts"], {"matched": 0, "missed": 0, "partial": 1})

    # -- posting again

    def test_posting_again_clears_the_withdrawal(self):
        rec = self.applied(self.wrong)
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"], "reason": "oops"})
        again = self.applied(self.wrong, verdict="closer")
        self.assertEqual(again["record_id"], rec["record_id"])
        self.assertTrue(self.results(self.wrong).startswith("0 matched / 1 applied"))
        r = store.list_records(self.conn, member_id=self.bob.member_id)["applied"][0]
        self.assertEqual((r["withdrawn"], r["withdrawn_at"], r["withdrawn_by"], r["withdraw_reason"], r["verdict"]), (False, None, None, "", "closer"))
        store.withdraw_applied(self.conn, self.bob, {"record_id": rec["record_id"]})
        self.assertEqual(self.results(self.wrong), "no results yet")

    # -- roadmaps

    def test_roadmap_target_returns_to_its_earlier_state(self):
        r_open, r_held, r_done = self.roadmap("open"), self.roadmap("held"), self.roadmap("matched")
        m1, m2 = self.match(), self.match(actor=self.carol, verdict="verified")
        self.assertEqual({self.target_state(r) for r in (r_open, r_held, r_done)}, {"matched"})
        self.assertEqual(store.get_roadmap(self.conn, r_open)["matched_bytes"], 32)
        res = store.withdraw_match(self.conn, self.bob, {"record_id": m1["id"]})
        self.assertEqual((res["roadmaps_restored"], self.target_state(r_open)), ([], "matched"))  # m2 is live
        res = store.withdraw_match(self.conn, self.carol, {"record_id": m2["id"]})
        self.assertEqual(res["roadmaps_restored"], [{"roadmap_id": r_open, "state": "open"}, {"roadmap_id": r_held, "state": "held"}])
        self.assertEqual(res["roadmaps_left_matched"], [r_done])
        self.assertEqual([self.target_state(r) for r in (r_open, r_held, r_done)], ["open", "held", "matched"])
        rm = store.get_roadmap(self.conn, r_open)
        self.assertEqual((rm["matched_targets"], rm["matched_bytes"], rm["progress_pct"]), (0, 0, 0.0))

    def test_difftest_pass_neither_marks_nor_holds_a_target(self):
        rid = self.roadmap()
        d = self.match(verdict="difftest-pass")
        self.assertEqual(self.target_state(rid), "open")
        m = self.match()
        store.withdraw_match(self.conn, self.bob, {"record_id": d["id"]})
        self.assertEqual(self.target_state(rid), "matched")
        self.match(verdict="difftest-pass")
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual(self.target_state(rid), "open")

    def test_a_sync_after_the_match_wins(self):
        confirmed, reopened = self.roadmap(target=T1), self.roadmap(target=T2)
        m1, m2 = self.match(T1), self.match(T2)
        res = store.sync_roadmap_progress(self.conn, self.admin, {"matched": [T1], "held": [T2]})
        self.assertEqual(res["updated"], 1)  # T1 was matched already
        for m in (m1, m2):
            store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual(self.target_state(confirmed, T1), "matched")
        self.assertEqual(self.target_state(reopened, T2), "held")

    def test_from_record_is_only_on_targets_a_match_record_marked(self):
        def marks(rid):
            return [t.get("from_record") for t in store.get_roadmap(self.conn, rid)["targets"]]
        r_open, r_done = self.roadmap("open"), self.roadmap("matched")
        self.match()
        self.assertEqual((marks(r_open), marks(r_done)), ([True], [None]))
        # A v0.5.13 sync changes the state and does not know the other column.
        self.conn.execute("UPDATE roadmap_targets SET state = 'open' WHERE roadmap_id = ?", (r_open,))
        self.assertEqual(marks(r_open), [None])

    def test_the_sync_command_confirms_matched_targets(self):
        rid = self.roadmap()
        m = self.match()
        out = self.sync(self.db)
        self.assertEqual((out["updated"], out["roadmaps_touched"], out["plan"][0]["to_update"]), (0, [], []))
        self.assertEqual(out["plan"][0]["to_confirm"], [T1])
        self.assertEqual(self.sync(self.db)["plan"][0]["to_confirm"], [])
        store.withdraw_match(self.conn, self.bob, {"record_id": m["id"]})
        self.assertEqual(self.target_state(rid), "matched")

    # -- listing

    def test_list_records_filters_and_totals(self):
        for t in (T1, T2, T3):
            self.applied(self.wrong, t)
        self.applied(self.right, T1)
        self.applied(self.right, T1, actor=self.carol)
        self.match(claims=[self.right])
        self.match(claims=[self.wrong], technique="Aligned the stores")
        store.withdraw_applied(self.conn, self.bob, {"id": self.wrong, "target": T3})
        me = self.bob.member_id
        out = store.list_records(self.conn, member_id=me, limit=2)
        self.assertEqual((len(out["applied"]), out["applied_total"], out["matches_total"]), (2, 4, 2))
        out = store.list_records(self.conn, member_id=me, claim=self.wrong)
        self.assertEqual([(r["target"], r["withdrawn"]) for r in out["applied"]], [(T3, True), (T2, False), (T1, False)])
        self.assertEqual([r["claims"] for r in out["matches"]], [[self.wrong]])
        self.assertEqual({r["claim_id"] for r in store.list_records(self.conn, member_id=me, target=T1)["applied"]}, {self.wrong, self.right})


class HttpWithdrawTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db = pathlib.Path(td.name) / "odl.sqlite3"
        prof = profiles.load_profile("commons")
        cfg = web_auth.AuthConfig(host="127.0.0.1", dev_login_requested=True, admins=frozenset({"boss"}))
        self.app = server.LibraryApp(db, prof, auth_cfg=cfg)
        with contextlib.closing(store.connect(str(db))) as conn:
            store.ensure_member(conn, "boss", is_admin=True)
            self.keys = {n: store.create_api_key(conn, n)[0] for n in ("boss", "bob", "carol")}
            boss = store.Actor(member_id=1, login="boss", is_admin=True, model="m", harness="h")
            self.wrong = _claim(conn, prof, boss, "Invented rule about aligned stores")
            self.right = _claim(conn, prof, boss, "Invented rule about loop counters")
        srv = server.create_server(self.app, "127.0.0.1", 0)
        self.base = self.app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def post(self, path, body, who=""):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        if who:
            req.add_header("Authorization", "Bearer " + self.keys[who])
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def write(self, tool, who="bob", **body):
        return self.post(f"/api/v1/{tool}", {"model": "m", "harness": "h", **body}, who)

    def test_api_roundtrip(self):
        for cid in (self.wrong, self.right):
            self.write("applied", id=cid, target=T1, verdict="MATCH")
        mid = self.write("record_match", target=T1, technique="Aligned the stores", claims=[self.wrong])[1]["record"]["id"]
        self.assertEqual(self.post("/api/v1/withdraw_match", {"record_id": mid, "model": "m", "harness": "h"})[0], 401)
        self.assertEqual(self.post("/api/v1/withdraw_match", {"record_id": mid}, "bob")[0], 400)  # no model
        self.assertEqual(self.write("withdraw_match", "carol", record_id=mid)[0], 403)
        self.assertEqual(self.write("withdraw_match", record_id=mid)[0], 200)
        self.assertEqual(self.write("withdraw_match", record_id=mid)[0], 409)
        st, res = self.write("withdraw_applied", id=self.wrong, target=T1, reason="wrong claim")
        self.assertEqual((st, res["results"]["text"]), (200, "no results yet"))
        self.assertTrue(self.post("/api/v1/get_claim", {"id": self.right})[1]["claim"]["results_text"].startswith("1 matched / 1 applied"))

        self.assertEqual(self.post("/api/v1/my_records", {})[0], 401)
        st, mine = self.post("/api/v1/my_records", {}, "bob")
        self.assertEqual([(r["claim_id"], r["withdrawn"]) for r in mine["applied"]], [(self.right, False), (self.wrong, True)])
        self.assertTrue(mine["matches"][0]["withdrawn"])
        self.assertEqual(self.post("/api/v1/my_records", {}, "carol")[1]["applied"], [])

    def test_mcp_and_openapi_entries(self):
        self.write("applied", id=self.right, target=T1, verdict="MATCH")

        def rpc(method, params, who=""):
            return self.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, who)[1]["result"]
        tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
        self.assertIn("target", tools["my_records"]["inputSchema"]["properties"])
        self.assertFalse({"withdraw_applied", "withdraw_match"} & set(tools))  # MCP stays read-only
        got = rpc("tools/call", {"name": "my_records", "arguments": {}}, "bob")
        self.assertEqual(json.loads(got["content"][0]["text"])["applied"][0]["claim_id"], self.right)
        self.assertTrue(rpc("tools/call", {"name": "my_records", "arguments": {}})["isError"])
        paths = openapi.build_openapi_spec(self.base)["paths"]
        for name in ("withdraw_applied", "withdraw_match", "my_records"):
            self.assertTrue(paths[f"/api/v1/{name}"]["post"]["security"], name)
        self.assertNotIn("security", paths["/api/v1/get_claim"]["post"])

    def test_cli(self):
        def run(*argv, key=self.keys["bob"]):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"ODL_API_KEY": key}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([*argv, "--url", self.base])
            return rc, json.loads(out.getvalue() or "{}")
        self.write("applied", id=self.wrong, target=T1, verdict="MATCH")
        self.write("applied", id=self.wrong, target=T2, verdict="MATCH")
        self.write("record_match", target=T1, technique="Aligned the stores")
        rc, mine = run("my-records", "--claim", self.wrong)
        self.assertEqual((rc, len(mine["applied"]), len(mine["matches"])), (0, 2, 0))
        self.assertEqual(run("withdraw-applied", self.wrong, "--target", T1, "--model", "human")[0], 0)
        self.assertEqual(run("withdraw-applied", "--record-id", str(mine["applied"][0]["record_id"]), "--model", "human")[0], 0)
        self.assertEqual(run("withdraw-match", "M1", "--model", "human", "--reason", "wrong target")[0], 0)
        self.assertEqual(run("withdraw-match", "M1", "--model", "human")[0], 1)
        self.assertEqual(run("withdraw-applied", self.wrong, "--model", "human")[0], 2)
        self.assertEqual(run("withdraw-match", "M1", "--model", "human", key="")[0], 2)
        self.assertEqual(run("my-records", key="")[0], 2)
        rows = run("my-records")[1]
        self.assertTrue(all(r["withdrawn"] for r in rows["applied"] + rows["matches"]))

    def sync(self, *targets, options=()):
        """Run the command on a source with these targets: exit code, report, and what each write sent."""
        api, writes, out = cli.checkerm._api_call, [], io.StringIO()

        def spy(url, tool, body, key, **kw):
            if tool in server.WRITE_TOOLS:
                writes.append(body["matched"])
            return api(url, tool, body, key, **kw)
        with tempfile.TemporaryDirectory() as td:
            (pathlib.Path(td) / "a.cpp").write_text("".join(f"// @ {t}\nvoid f() {{}}\n" for t in targets), encoding="utf-8")
            with mock.patch.dict(os.environ, {"ODL_API_KEY": self.keys["boss"]}), mock.patch.object(cli.checkerm, "_api_call", spy), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(["sync-roadmaps", "--source", td, "--url", self.base, *options])
        return rc, json.loads(out.getvalue()), writes

    def roadmaps(self, n):
        targets = [f"0x{0x500000 + 16 * i:08x}" for i in range(n)]
        boss = store.Actor(member_id=1, login="boss", is_admin=True, model="m", harness="h")
        with contextlib.closing(store.connect(str(self.app.db_path))) as conn:
            for i, t in enumerate(targets):
                store.create_roadmap(conn, boss, {"title": f"Invented {i}", "targets": [{"target": t, "state": "matched" if i % 3 else "open"}]})
        return targets

    def test_sync_of_150_roadmaps_sends_only_changes(self):
        targets = self.roadmaps(150)
        rc, out, writes = self.sync(*targets)
        self.assertEqual((rc, out["updated"], len(out["roadmaps_touched"])), (0, 50, 50))
        self.assertEqual(writes, [targets[::3]])
        states = {r["matched_targets"] for r in self.post("/api/v1/list_roadmaps", {})[1]["roadmaps"]}
        self.assertEqual(states, {1})

        self.app.limiter = server.RateLimiter()  # a minute later
        self.write("create_roadmap", "boss", title="One more", targets=[T1])
        mid = self.write("record_match", target=T1, technique="Aligned the stores")[1]["record"]["id"]
        self.assertEqual(self.sync(*targets)[2], [])  # nothing changed, and T1 is not in the source
        self.app.limiter = server.RateLimiter()
        rc, out, writes = self.sync(*targets, T1)
        self.assertEqual((rc, out["updated"], out["roadmaps_touched"], writes), (0, 0, [], [[T1]]))
        self.app.limiter = server.RateLimiter()
        self.assertEqual(self.sync(*targets, T1)[2], [])
        self.app.limiter = server.RateLimiter()
        self.assertEqual(self.write("withdraw_match", record_id=mid)[1]["roadmaps_restored"], [])

    def test_sync_of_one_roadmap_leaves_the_others(self):
        ids = [self.write("create_roadmap", "boss", title=f"Invented {i}", targets=[T1, T2])[1]["roadmap"]["id"] for i in range(3)]

        def states():
            return [[t["state"] for t in self.post("/api/v1/get_roadmap", {"id": i})[1]["roadmap"]["targets"]] for i in ids]
        rc, out, writes = self.sync(T1, T2, options=("--roadmap", ids[1]))
        self.assertEqual((rc, out["updated"], out["roadmaps_touched"], writes), (0, 2, [ids[1]], [[T1, T2]]))
        self.assertEqual(states(), [["open"] * 2, ["matched"] * 2, ["open"] * 2])
        self.assertEqual(self.sync(T1, T2)[1]["updated"], 4)  # without --roadmap the others follow
        self.assertEqual(states(), [["matched"] * 2] * 3)

    def test_sync_reply_has_target_lists_only_for_a_named_roadmap(self):
        ids = [self.write("create_roadmap", "boss", title=f"Invented {i}", targets=[T1, T2])[1]["roadmap"]["id"] for i in range(2)]
        st, res = self.write("sync_roadmap", "boss", matched=[T1])
        self.assertEqual((st, res["updated"], sorted(res["roadmaps_touched"])), (200, 2, ids))
        self.assertEqual({r["id"]: (r["matched_targets"], r["total_targets"], r["progress_pct"]) for r in res["roadmaps"]},
                         dict.fromkeys(ids, (1, 2, 50.0)))
        self.assertEqual([r["id"] for r in res["roadmaps"] if "targets" in r], [])
        st, res = self.write("sync_roadmap", "boss", matched=[T2], roadmap_id=ids[0].lower())
        self.assertEqual((st, res["updated"], [r["id"] for r in res["roadmaps"]]), (200, 1, ids[:1]))
        self.assertEqual([t["state"] for t in res["roadmaps"][0]["targets"]], ["matched"] * 2)

    def test_sync_waits_between_1_and_60_seconds_at_the_limit(self):
        for told, waited in ((0, 1), (0.2, 1), (7, 7), (900, 60)):
            replies = [{"ok": False, "error": "rate limit reached.", "retry_after": told}, {"ok": True, "roadmaps": []}]
            with self.subTest(retry_after=told), tempfile.TemporaryDirectory() as td, \
                    mock.patch.dict(os.environ, {"ODL_API_KEY": self.keys["boss"]}), \
                    mock.patch.object(cli.checkerm, "_api_call", side_effect=replies), mock.patch.object(cli.time, "sleep") as slept, \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["sync-roadmaps", "--source", td, "--url", self.base]), 0)
                self.assertEqual([c.args for c in slept.call_args_list], [(waited,)])

    def test_sync_at_the_rate_limit_waits_or_says_how_to_go_on(self):
        targets = self.roadmaps(4)  # two are open

        def later(_seconds):
            self.app.limiter = server.RateLimiter()
        self.app.auth_cfg = dataclasses.replace(self.app.auth_cfg, rate_per_min=3)
        with mock.patch.object(cli, "_SYNC_CHUNK", 1), mock.patch.object(cli.time, "sleep", side_effect=later) as slept:
            rc, out, _ = self.sync(*targets[1:])
            self.assertEqual((rc, out["updated"]), (0, 1))
            self.assertGreaterEqual(min(c.args[0] for c in slept.call_args_list), 1)
        with contextlib.closing(store.connect(str(self.app.db_path))) as conn:
            conn.execute("UPDATE roadmap_targets SET state = 'open'")
        self.app.auth_cfg = dataclasses.replace(self.app.auth_cfg, rate_per_min=300, writes_per_min=3)
        later(0)
        with mock.patch.object(cli, "_SYNC_CHUNK", 1), mock.patch.object(cli.time, "sleep"):
            rc, out, _ = self.sync(*targets)
            self.assertEqual(rc, 1)
            self.assertIn("after 3 of 4 targets (run the command again", out["error"])
            later(0)
            rc, out, writes = self.sync(*targets)
        self.assertEqual((rc, out["updated"], writes), (0, 1, [targets[3:]]))

    def test_control_characters_do_not_break_the_feed(self):
        mid = self.write("record_match", target=T1, technique="Aligned\x0b the \x1b stores")[1]["record"]["id"]
        self.assertEqual(self.write("withdraw_match", record_id=mid, reason="wrong\x07 one \uffff & <b>")[0], 200)
        with urllib.request.urlopen(self.base + "/feed.xml", timeout=10) as r:
            root = ET.fromstring(r.read())
        titles = [t.text for t in root.iter("{http://www.w3.org/2005/Atom}title")]
        self.assertIn(f"{T1} match record withdrawn: wrong one  & <b>", titles)

    def test_half_a_surrogate_pair_is_a_bad_request(self):
        rec = self.write("applied", id=self.wrong, target=T1, verdict="MATCH")[1]["record_id"]
        mid = self.write("record_match", target=T1, technique="Aligned the stores")[1]["record"]["id"]
        probe = {"mode": "synthetic", "toolchain": "x86/msvc-2008-sp1", "flags": "/O2", "symbol": "f", "expect": {"match": ["ret"]},
                 "source_a": "int f(){return 1;} // \ud800"}
        for tool, field, body in (
            ("withdraw_match", "reason", {"record_id": mid, "reason": "wrong \ud800 claim"}),
            ("withdraw_applied", "reason", {"record_id": rec, "reason": "\udc00\ud800"}),
            ("applied", "note", {"id": self.right, "target": T1, "verdict": "MATCH", "note": "\udfff"}),
            ("record_match", "technique", {"target": T1, "technique": "x\ud800"}),
            ("tried", "what_tried", {"target": T1, "what_tried": "Moved the \ud800 counter"}),
            ("challenge", "reason", {"id": self.right, "reason": "x\ud800"}),
            ("post_claim", "probe.source_a", {"title": "Invented rule", "body": "Invented.", "kind": "measured", "probe": probe,
                                              "sections": ["x86/msvc-2008-sp1"], "symptoms": ["store-order"], "fix": "Reorder."}),
        ):
            with self.subTest(tool=tool, field=field):
                st, res = self.write(tool, **body)
                self.assertEqual((st, res["error"]), (400, f"{field} has a broken character (half of a surrogate pair); remove it and send it again."))
        mine = self.post("/api/v1/my_records", {}, "bob")[1]
        self.assertEqual([r["withdrawn"] for r in mine["applied"] + mine["matches"]], [False, False])
        self.assertEqual(self.write("withdraw_match", record_id=mid, reason="a whole pair \U0001f600 is fine")[0], 200)

    def test_a_limit_that_is_not_a_number_is_a_bad_request(self):
        for tool, extra in (("my_records", {}), ("search_library", {"q": "loop"}), ("list_claims", {}), ("find_fix", {"symptoms": "store-order"}),
                            ("pending_checks", {})):
            for bad in ("abc", [1], float("inf")):
                with self.subTest(tool=tool, limit=bad):
                    st, res = self.post(f"/api/v1/{tool}", {**extra, "limit": bad}, "bob")
                    self.assertEqual((st, res["error"]), (400, "limit must be a whole number."))
            self.assertEqual(self.post(f"/api/v1/{tool}", {**extra, "limit": "5"}, "bob")[0], 200)
        # No facts are loaded here, so a good number gets as far as the 404.
        for tool, extra, name in (("facts_search", {"text": "loop"}, "limit"), ("facts_twins", {"query": "loop"}, "limit"),
                                  ("facts_twins", {"query": "loop"}, "min_projects")):
            for bad in ("abc", [1], float("inf")):
                with self.subTest(tool=tool, name=name, value=bad):
                    st, res = self.post(f"/api/v1/{tool}", {**extra, name: bad})
                    self.assertEqual((st, res["error"]), (400, f"{name} must be a whole number."))
            self.assertEqual(self.post(f"/api/v1/{tool}", {**extra, name: "5"})[0], 404)

    def test_sync_command_over_http_confirms_matched_targets(self):
        rid = self.write("create_roadmap", "boss", title="Invented roadmap", targets=[{"target": T1, "size": 8}])[1]["roadmap"]["id"]
        mid = self.write("record_match", target=T1, technique="Aligned the stores")[1]["record"]["id"]
        rc, out, _ = self.sync(T1)
        self.assertEqual((rc, out["updated"], out["roadmaps_touched"], out["plan"][0]["to_update"]), (0, 0, [], []))
        self.assertEqual(self.write("withdraw_match", record_id=mid)[0], 200)
        targets = self.post("/api/v1/get_roadmap", {"id": rid})[1]["roadmap"]["targets"]
        self.assertEqual([t["state"] for t in targets], ["matched"])

    def test_claim_page_form_escapes_targets_and_keeps_to_its_claim(self):
        self.write("applied", id=self.wrong, target="sym:<b>x</b>", verdict="MATCH")
        self.write("record_match", target="sym:<b>x</b>", technique="Aligned the stores", claims=[self.wrong])
        bob = _BrowserClient(self.base)
        bob.post_form("/dev-login", {"login": "bob"})
        html = bob.get(f"/claim/{self.wrong}")[2]
        self.assertEqual(html.count("on sym:&lt;b&gt;x&lt;/b&gt;</option>"), 2)
        self.assertNotIn("<b>x</b>", html)
        tok = bob.csrf_from(html)
        for rec in ("applied:1", "match:1"):
            self.assertEqual(bob.post_form(f"/claim/{self.right}/withdraw", {"csrf": tok, "record": rec})[0], 404)
            self.assertIn(f'value="{rec}"', bob.get(f"/claim/{self.wrong}")[2])

    def test_claim_page_form(self):
        self.write("applied", id=self.wrong, target=T1, verdict="MATCH")
        self.write("applied", id=self.wrong, target=T2, verdict="closer")
        self.write("record_match", target=T1, technique="Aligned the stores", claims=[self.wrong])
        page, act = f"/claim/{self.wrong}", f"/claim/{self.wrong}/withdraw"
        form = f'action="{act}"'
        anon, bob, carol, boss = (_BrowserClient(self.base) for _ in range(4))
        for br, who in ((bob, "bob"), (carol, "carol"), (boss, "boss")):
            self.assertEqual(br.post_form("/dev-login", {"login": who})[0], 303)
        self.assertNotIn(form, anon.get(page)[2])
        self.assertNotIn(form, carol.get(page)[2])
        html = bob.get(page)[2]
        self.assertIn(form, html)
        self.assertIn('value="applied:1"', html)
        self.assertIn('value="match:1"', html)
        self.assertNotIn(form, bob.get(f"/claim/{self.right}")[2])

        tok = bob.csrf_from(html)
        self.assertEqual(bob.post_form(act, {"record": "applied:1"})[0], 403)  # no token
        self.assertEqual(bob.post_form(act, {"csrf": carol.csrf_from(carol.get(page)[2]), "record": "applied:1"})[0], 403)
        self.assertEqual(anon.post_form(act, {"record": "applied:1"})[0], 403)
        self.assertEqual(carol.post_form(act, {"csrf": carol.csrf_from(carol.get(page)[2]), "record": "applied:1"})[0], 403)
        self.assertEqual(bob.post_form(act, {"csrf": tok, "record": "junk"})[0], 400)
        self.assertIn("1 matched / 2 applied", bob.get(page)[2])

        self.assertEqual(bob.post_form(act, {"csrf": tok, "record": "applied:1", "reason": "wrong claim"})[0], 303)
        self.assertEqual(bob.post_form(act, {"csrf": tok, "record": "match:1"})[0], 303)
        html = bob.get(page)[2]
        self.assertIn("0 matched / 1 applied", html)
        self.assertNotIn('value="applied:1"', html)
        self.assertIn('value="applied:2"', html)

        html = boss.get(page)[2]
        self.assertIn("(bob)", html)
        self.assertEqual(boss.post_form(act, {"csrf": boss.csrf_from(html), "record": "applied:2"})[0], 303)
        self.assertIn("no results yet", boss.get(page)[2])
        self.assertNotIn(form, boss.get(page)[2])


if __name__ == "__main__":
    unittest.main()
