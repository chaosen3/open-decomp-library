"""`odl sync` mirrors: upstream ids are kept, also when the export has gaps; older mirrors are converted."""
from __future__ import annotations

import io
import json
import pathlib
import re
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from odl import cli, importers, isa, profiles, server, store

TC = "x64/msvc-17.00"
BASE = store.LOCAL_ID_BASE


def _claim(n: int, title: str) -> dict:
    # Each claim has a section and a tag of its own, so a row that ends up under the wrong id shows.
    return {
        "id": f"L{n:04d}", "title": title, "body": f"Body of {title}.", "kind": "inferred",
        "isa": "x64-msvc", "sections": [TC, f"mw/lib{n}"], "tags": [f"tag{n}"], "labels": [], "symptoms": [], "patterns": [], "fix": "",
    }


def _bundle(claims: list[dict], roadmaps: list[dict] | None = None, library_id: str = "") -> dict:
    b = {"schema": "odl.bundle.v1", "exported_at": "2026-12-24T00:00:00Z", "profile": "commons",
         "sections": [], "claims": claims, "roadmaps": roadmaps or []}
    if library_id:
        b["library_id"] = library_id
    return b


def _roadmap(n: int, title: str) -> dict:
    return {"id": f"RM{n:03d}", "title": title, "section": TC, "status": "active", "spec_md": "", "suggested_header": "",
            "rule": {}, "targets": [{"target": f"0x0040{n:02d}00", "size": 16, "state": "open"}]}


def _dump(conn) -> str:
    # Every row of every table. The counters of sqlite_sequence are left out: opening a library (init_db) moves them.
    return "\n".join(line for line in conn.iterdump() if "sqlite_sequence" not in line)


class _Db:
    """A scratch library with the actors that write to it."""

    def __init__(self, root: pathlib.Path, name: str):
        self.path = root / name
        self.prof = profiles.load_profile("commons")
        self.conn = store.connect(str(self.path))
        self.conn.execute("PRAGMA synchronous = OFF")      # a scratch file: no need to wait for the disk
        store.init_db(self.conn, self.prof)
        m = store.ensure_member(self.conn, "upstream-sync", trusted=True, is_admin=True)
        self.sync_actor = store.Actor(member_id=m["id"], login=m["login"], is_admin=True, model="sync", harness="odl sync")
        self.seed_actor = store.Actor(member_id=m["id"], login=m["login"], is_admin=True, model="seed", harness="odl init")
        u = store.ensure_member(self.conn, "localuser", trusted=True)
        self.user = store.Actor(member_id=u["id"], login=u["login"], model="m", harness="h")
        a = store.ensure_member(self.conn, "localadmin", trusted=True, is_admin=True)
        self.admin = store.Actor(member_id=a["id"], login=a["login"], is_admin=True, model="m", harness="h")

    def sync(self, bundle: dict, root: pathlib.Path, mode: str | None = None, force: bool = False) -> dict:
        f = root / "bundle.json"
        f.write_text(json.dumps(bundle), encoding="utf-8")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            res = importers.sync_from_upstream(self.conn, self.prof, str(f), self.sync_actor, mode=mode, force=force)
            self.conn.execute("COMMIT")
            return res
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def titles(self) -> dict[str, str]:
        return {r["id"]: r["title"] for r in self.conn.execute("SELECT id, title FROM claims ORDER BY seq")}

    def roadmap_titles(self) -> dict[str, str]:
        return {r["id"]: r["title"] for r in self.conn.execute("SELECT id, title FROM roadmaps ORDER BY seq")}

    def dump(self) -> str:
        return _dump(self.conn)

    def old_style_sync(self, bundle: dict) -> None:
        """What `odl sync` did up to 0.5.12: number every upstream row locally, keep a claim's id only as a label."""
        for c in bundle["claims"]:
            store.post_claim(self.conn, self.prof, self.sync_actor, importers._claim_payload(c, self.prof, [f"up-{c['id'].lower()}"]), from_sync=True)
        for rm in bundle["roadmaps"]:
            store.create_roadmap(self.conn, self.sync_actor, rm)

    def close(self) -> None:
        self.conn.close()


class SyncMirrorIdTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._td.name)
        self._open: list[_Db] = []

    def tearDown(self):
        for d in self._open:
            d.close()
        self._td.cleanup()

    def db(self, name: str = "mirror.sqlite3") -> _Db:
        d = _Db(self.root, name)
        self._open.append(d)
        return d

    # The export leaves out retired, superseded and folded claims, so its ids have gaps. Here L0003 is missing.
    GAPPED = [_claim(1, "Rule one"), _claim(2, "Rule two"), _claim(4, "Rule four"), _claim(5, "Rule five")]
    # Archived roadmaps are left out too: RM002 is missing, and three roadmaps follow the gap.
    PLANS = [_roadmap(1, "Plan one"), _roadmap(3, "Plan three"), _roadmap(4, "Plan four"), _roadmap(5, "Plan five")]

    # ------------------------------------------------------------------ a new mirror

    def test_new_mirror_keeps_upstream_ids_across_a_gap(self):
        d = self.db()
        res = d.sync(_bundle(self.GAPPED, self.PLANS), self.root)
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(res["claims_imported"], 4)
        self.assertEqual(d.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM003": "Plan three", "RM004": "Plan four", "RM005": "Plan five"})
        # The label of the upstream id points at the claim of that id, and the search index knows it by that id.
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0004"), "L0004")
        hit = d.conn.execute("SELECT ref_id FROM search_index WHERE kind = 'claim' AND title = 'Rule four'").fetchone()
        self.assertEqual(hit["ref_id"], "L0004")

        # Idempotent; then the upstream fills the gap and posts one more.
        again = d.sync(_bundle(self.GAPPED, self.PLANS), self.root)
        self.assertEqual((again["claims_imported"], again["claims_updated"], again["claims_skipped"], again["roadmaps_imported"]), (0, 0, 4, 0))
        later = d.sync(_bundle(self.GAPPED + [_claim(3, "Rule three"), _claim(6, "Rule six")]), self.root)
        self.assertEqual(later["claims_imported"], 2)
        self.assertEqual(d.titles()["L0003"], "Rule three")
        self.assertEqual(d.titles()["L0006"], "Rule six")

    def test_local_rows_on_a_mirror_are_numbered_apart(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one")]), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})
        self.assertEqual(mine["id"], f"L{BASE + 1}")
        mine2 = store.post_claim(d.conn, d.prof, d.user, {"title": "My second note", "body": "Local.", "sections": [TC]})
        self.assertEqual(mine2["id"], f"L{BASE + 2}")
        rm = store.create_roadmap(d.conn, d.user, {"title": "My plan", "section": TC})
        self.assertEqual(rm["id"], f"RM{BASE + 1}")
        self.assertEqual(store.get_claim(d.conn, mine["id"])["title"], "My own note")
        # The upstream goes on posting; nothing collides and the local rows stay where they are.
        d.sync(_bundle(self.GAPPED + [_claim(6, "Rule six")], [_roadmap(1, "Plan one"), _roadmap(2, "Plan two")]), self.root)
        t = d.titles()
        self.assertEqual(t["L0006"], "Rule six")
        self.assertEqual(t[mine["id"]], "My own note")
        self.assertEqual(store.get_roadmap(d.conn, "RM002")["title"], "Plan two")
        # A library that is not a mirror numbers as before.
        plain = self.db("plain.sqlite3")
        self.assertEqual(store.post_claim(plain.conn, plain.prof, plain.user, {"title": "First", "body": "b", "sections": [TC]})["id"], "L0001")
        self.assertEqual(store.post_claim(plain.conn, plain.prof, plain.user, {"title": "Second", "body": "b", "sections": [TC]})["id"], "L0002")

    def test_a_request_body_cannot_choose_an_id_or_forge_the_upstream_label(self):
        d = self.db()
        c = store.post_claim(d.conn, d.prof, d.user, {"id": "L0777", "forced_id": "L0777", "from_sync": True, "title": "Asked for an id", "body": "b", "sections": [TC]})
        self.assertEqual(c["id"], "L0001")
        with self.assertRaises(store.StoreError):
            store.post_claim(d.conn, d.prof, d.user, {"title": "Forged", "body": "b", "sections": [TC], "team": "upstream", "labels": ["up-l0007"]})
        with self.assertRaises(store.StoreError):
            store.post_claim(d.conn, d.prof, d.sync_actor, {"title": "Taken", "body": "b", "sections": [TC]}, forced_id="L0001")
        with self.assertRaises(store.StoreError):
            store.post_claim(d.conn, d.prof, d.sync_actor, {"title": "Local range", "body": "b", "sections": [TC]}, forced_id=f"L{BASE + 5}")
        with self.assertRaises(store.StoreError):
            store.create_roadmap(d.conn, d.sync_actor, {"title": "Local range", "section": TC}, forced_id=f"RM{BASE + 5}")

    def test_the_upstream_text_is_followed_where_a_row_still_shares_its_title_or_body(self):
        """A number alone proves nothing (an upstream may be another library, restored from a backup, or renumbered).
        A rule amended in one half is followed in place; a rule rewritten in both halves at once cannot be told from
        another rule, so the row here is set aside with what points at it, and the upstream's rule is copied in under
        the number. Naming the library changes nothing in this."""
        for lib in ("", "lib"):
            d = self.db(f"m{lib}.sqlite3")
            d.sync(_bundle(self.GAPPED, library_id=lib), self.root)
            changed = [dict(c) for c in self.GAPPED]
            changed[2] = dict(changed[2], body="A better body.", fix="Do this.")
            res = d.sync(_bundle(changed, library_id=lib), self.root)
            self.assertEqual((res["claims_updated"], res["claims_skipped"], res["claims_imported"]), (1, 3, 0))
            four = store.get_claim(d.conn, "L0004")
            self.assertEqual((four["title"], four["body"], four["fix"], four["revision"]), ("Rule four", "A better body.", "Do this.", 2))
            self.assertEqual(d.sync(_bundle(changed, library_id=lib), self.root)["claims_updated"], 0)
            d.close()
        d = self.db()
        d.sync(_bundle(self.GAPPED, library_id="lib"), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on rule four"})
        changed = [dict(c) for c in self.GAPPED]
        changed[0] = dict(changed[0], body="Rule one, a better body.")                       # one half
        changed[1] = dict(changed[1], title="Rule two, a better title")                      # the other half
        changed[2] = dict(changed[2], title="Rule four, reworded", body="A better body.")    # both
        res = d.sync(_bundle(changed, library_id="lib"), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (2, 1))
        t = self._texts(d)
        self.assertEqual(t["L0001"], ("Rule one", "Rule one, a better body."))
        self.assertEqual(t["L0002"][0], "Rule two, a better title")
        self.assertEqual(t["L0004"], ("Rule four, reworded", "A better body."))
        self.assertEqual(t["L900000001"][0], "Rule four")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L900000001")
        self.assertTrue(any("L900000001" in w and "local id" in w for w in res["warnings"]))
        res = d.sync(_bundle(changed, library_id="lib"), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["renumbered"]["claims"]), (0, 0, {}))

    # ------------------------------------------------------------------ mirrors that already exist

    def test_old_mirror_is_converted_and_every_reference_follows(self):
        d = self.db()
        bundle = _bundle(self.GAPPED, self.PLANS)
        d.old_style_sync(bundle)
        # The trap: the old mirror calls "Rule four" L0003 and "Rule five" L0004; the plans after the gap are one low.
        self.assertEqual(d.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0003": "Rule four", "L0004": "Rule five"})
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM002": "Plan three", "RM003": "Plan four", "RM004": "Plan five"})
        # Local work that names rows by the mirror's ids, one of every kind.
        tgt = "unit:demo/app.exe::0x00401000"
        odd_tgt = "unit:demo.obj::L0004"          # a target whose name looks like an id
        store.record_applied(d.conn, d.user, {"id": "L0003", "target": tgt, "verdict": "MATCH", "note": "Used rule four."})
        store.record_applied(d.conn, d.user, {"id": "L0004", "target": tgt, "verdict": "closer", "note": "Used rule five."})
        store.record_applied(d.conn, d.user, {"id": "L0003", "target": odd_tgt, "verdict": "closer"})
        m = store.record_match(d.conn, d.user, {"target": tgt, "technique": "Rule four did it.", "claims": ["L0003", "L0001"]})
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "Agree with rule five."})
        store.challenge_claim(d.conn, d.user, {"id": "L0004", "reason": "Rule five looks too wide."})
        store.mark_duplicate(d.conn, d.admin, {"id": "L0001", "duplicate_of": "L0003", "note": "one is four"})
        d.conn.execute("UPDATE claims SET supersedes = 'L0003' WHERE id = 'L0004'")
        d.conn.execute("UPDATE claims SET superseded_by = 'L0004' WHERE id = 'L0003'")
        store.record_tried(d.conn, d.user, {"target": tgt, "what_tried": "A private note that must survive."})
        store.submit_rubric_review(d.conn, d.prof, d.user, {"target": "0x00400300", "roadmap_id": "RM002", "verdict": "ai-approved", "summary": "fine"})
        audit_before = [tuple(r) for r in d.conn.execute("SELECT id, action, target, detail FROM audit ORDER BY id")]

        res = d.sync(bundle, self.root)   # nothing made here by its owner, so no flag is needed
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(res["renumbered"]["claims"], {"L0003": "L0004", "L0004": "L0005"})
        self.assertEqual(res["renumbered"]["roadmaps"], {"RM002": "RM003", "RM003": "RM004", "RM004": "RM005"})
        self.assertEqual((res["claims_imported"], res["claims_updated"], res["claims_skipped"], res["roadmaps_imported"]), (0, 0, 4, 0))
        self.assertEqual(d.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT seq, id FROM claims ORDER BY seq")], [(1, "L0001"), (2, "L0002"), (4, "L0004"), (5, "L0005")])
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM003": "Plan three", "RM004": "Plan four", "RM005": "Plan five"})

        four, five = store.get_claim(d.conn, "L0004"), store.get_claim(d.conn, "L0005")
        self.assertEqual((four["title"], four["body"], four["revision"]), ("Rule four", "Body of Rule four.", 1))
        self.assertEqual((sorted(four["sections"]), four["tags"]), (sorted([TC, "mw/lib4"]), ["tag4"]))
        self.assertEqual((sorted(five["sections"]), five["tags"]), (sorted([TC, "mw/lib5"]), ["tag5"]))
        self.assertEqual((four["results"]["matched"], four["results"]["closer"], five["results"]["closer"]), (1, 1, 1))
        sup = {r["id"]: (r["supersedes"], r["superseded_by"]) for r in d.conn.execute("SELECT id, supersedes, superseded_by FROM claims")}
        self.assertEqual((sup["L0004"], sup["L0005"]), ((None, "L0005"), ("L0004", None)))
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], ["L0005"])
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM challenges")], ["L0005"])
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [("L0001", "L0004")])
        self.assertEqual([r[0] for r in d.conn.execute("SELECT revision FROM revisions WHERE claim_id = 'L0004' ORDER BY revision")], [1])
        self.assertEqual(json.loads(d.conn.execute("SELECT claims FROM match_records WHERE id = ?", (m["id"],)).fetchone()[0]), ["L0004", "L0001"])
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0004"), "L0004")
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0005"), "L0005")
        # The target that looks like an id is a target still.
        self.assertEqual(sorted(r[0] for r in d.conn.execute("SELECT target_ref FROM applied_records WHERE claim_id = 'L0004'")), sorted([tgt, odd_tgt]))
        # Search index: each claim and roadmap once, under its new id; found by id and by words; the old id finds nothing.
        idx = {r["ref_id"]: r["title"] for r in d.conn.execute("SELECT ref_id, title FROM search_index WHERE kind = 'claim'")}
        self.assertEqual(idx, {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        ridx = {r["ref_id"]: r["title"] for r in d.conn.execute("SELECT ref_id, title FROM search_index WHERE kind = 'roadmap'")}
        self.assertEqual(ridx, {"RM001": "Plan one", "RM003": "Plan three", "RM004": "Plan four", "RM005": "Plan five"})
        self.assertIn("L0004", d.conn.execute("SELECT extra FROM search_index WHERE kind = 'match' AND ref_id = ?", (f"M{m['id']}",)).fetchone()[0])
        self.assertEqual([h["ref_id"] for h in store.search_library(d.conn, "Plan four") if h.get("kind") == "roadmap"][:1], ["RM004"])
        # Events speak of the new ids; what someone typed (a title, a reason, a target) is left alone.
        ev = {}
        for r in d.conn.execute("SELECT type, ref_id, summary FROM events ORDER BY id"):
            ev.setdefault((r["type"], r["ref_id"]), []).append(r["summary"])
        self.assertEqual(ev[("claim.post", "L0004")], ["L0004: Rule four"])
        self.assertEqual(ev[("claim.post", "L0005")], ["L0005: Rule five"])
        self.assertNotIn(("claim.post", "L0003"), ev)
        self.assertIn(f"L0004 applied to {odd_tgt}: closer", ev[("claim.applied", "L0004")])
        self.assertEqual(ev[("claim.duplicate", "L0001")], ["L0001 folded as duplicate of L0004"])
        self.assertEqual(ev[("claim.challenge", "L0005")], ["L0005 challenged: Rule five looks too wide."])
        self.assertEqual(ev[("roadmap.create", "RM005")], ["RM005: Plan five"])
        # Roadmap rows follow too.
        self.assertEqual([t["target"] for t in store.get_roadmap(d.conn, "RM003")["targets"]], ["0x00400300"])
        self.assertEqual(d.conn.execute("SELECT roadmap_id FROM rubric_reviews").fetchone()[0], "RM003")
        # Nothing else was touched; the audit log is as written plus one line for the renumbering; the append-only
        # guards are back.
        self.assertEqual(len(store.list_tried(d.conn, tgt)), 1)
        audit_after = [tuple(r) for r in d.conn.execute("SELECT id, action, target, detail FROM audit ORDER BY id")]
        self.assertEqual(audit_after[:len(audit_before)], audit_before)
        self.assertEqual([a[1] for a in audit_after[len(audit_before):]], ["sync.renumber"])
        self.assertEqual(int(store.get_meta(d.conn, "sync_renumber_audit_id")), audit_after[len(audit_before)][0])
        for stmt in ("UPDATE revisions SET reason = 'x'", "UPDATE match_records SET note = 'x'", "UPDATE claim_labels SET label = 'x'",
                     "UPDATE events SET summary = 'x'", "DELETE FROM claims", "DELETE FROM applied_records"):
            with self.assertRaises(Exception, msg=stmt):
                d.conn.execute(stmt)
        log = json.loads(store.get_meta(d.conn, "sync_renumbered"))
        self.assertEqual(log[-1]["claims"], {"L0003": "L0004", "L0004": "L0005"})
        self.assertTrue(store.is_mirror(d.conn))
        # A second sync changes nothing.
        res2 = d.sync(bundle, self.root)
        self.assertEqual(res2["renumbered"], {"claims": {}, "roadmaps": {}})
        self.assertEqual((res2["claims_imported"], res2["claims_updated"]), (0, 0))

    def test_every_table_that_names_an_id_is_rewritten(self):
        """Guards the list in store.renumber_ids: a column missing from it would leave the old id behind here."""
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED, self.PLANS))
        store.record_applied(d.conn, d.user, {"id": "L0003", "target": "0x00401000", "verdict": "MATCH"})
        store.record_match(d.conn, d.user, {"target": "0x00401000", "technique": "t", "claims": ["L0003"]})
        store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "ok"})
        store.challenge_claim(d.conn, d.user, {"id": "L0003", "reason": "why"})
        store.mark_duplicate(d.conn, d.admin, {"id": "L0003", "duplicate_of": "L0004"})
        d.conn.execute("UPDATE claims SET supersedes = 'L0003', superseded_by = 'L0003' WHERE id = 'L0004'")
        # A label sync does not rewrite itself, and a fold that names the claim as the one kept.
        d.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES('L0003', 'seed', 'a-seed-label', 'x')")
        d.conn.execute("INSERT INTO claim_duplicates(claim_id, canonical_id, member_id, created_at) VALUES('L0001', 'L0003', 1, 'x')")
        store.submit_rubric_review(d.conn, d.prof, d.user, {"target": "0x00400300", "roadmap_id": "RM002", "verdict": "ai-approved"})
        d.sync(_bundle(self.GAPPED, self.PLANS), self.root)
        # "Rule four" is L0004 now. No row anywhere may still say L0003 (an id the upstream has not exported), and
        # RM002 likewise.
        left = []
        for (table,) in d.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'search_index_%' AND name NOT IN ('audit', 'meta', 'sqlite_sequence')").fetchall():
            for row in d.conn.execute(f"SELECT * FROM {table}").fetchall():
                for col, val in dict(row).items():
                    if isinstance(val, str) and ("L0003" in val or "RM002" in val):
                        left.append(f"{table}.{col}={val[:60]}")
        self.assertEqual(left, [])

    def test_old_mirror_with_the_owners_own_rows_asks_first(self):
        d = self.db()
        bundle = _bundle(self.GAPPED)
        d.old_style_sync(bundle)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})
        self.assertEqual(mine["id"], "L0005")          # an id the upstream also uses, for another rule
        store.record_applied(d.conn, d.user, {"id": "L0005", "target": "0x00401000", "verdict": "MATCH"})
        before = d.dump()
        with self.assertRaises(importers.SyncModeNeeded) as cm:
            d.sync(_bundle(self.GAPPED + [_claim(6, "Rule six")], [_roadmap(1, "Plan one")]), self.root)
        self.assertIn("--mirror", str(cm.exception))
        self.assertIn("--import", str(cm.exception))
        self.assertEqual(d.dump(), before)             # refused before anything was written, sections included

        res = d.sync(bundle, self.root, mode="mirror")
        local = f"L{BASE + 1}"
        self.assertEqual(res["renumbered"]["claims"], {"L0003": "L0004", "L0004": "L0005", "L0005": local})
        t = d.titles()
        self.assertEqual(t["L0005"], "Rule five")
        self.assertEqual(t[local], "My own note")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM applied_records").fetchone()[0], local)
        self.assertEqual(store.post_claim(d.conn, d.prof, d.user, {"title": "Another", "body": "b", "sections": [TC]})["id"], f"L{BASE + 2}")
        with self.assertRaises(ValueError):
            d.sync(bundle, self.root, mode="import")   # a mirror does not go back

    def test_rows_an_old_sync_wrote_but_the_upstream_no_longer_names_need_no_flag(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one"), _roadmap(3, "Plan three"), _roadmap(4, "Plan four")]))
        # Since then the upstream archived "Plan one" and renamed "Plan three" (same targets).
        now = [dict(_roadmap(3, "Plan three, renamed")), _roadmap(4, "Plan four")]
        res = d.sync(_bundle(self.GAPPED, now), self.root)
        self.assertEqual(res["mode"], "mirror")
        t = d.roadmap_titles()
        self.assertEqual(t["RM003"], "Plan three")              # known by its targets; held under the upstream's id
        self.assertEqual(t["RM004"], "Plan four")
        self.assertEqual(t[f"RM{BASE + 1}"], "Plan one")        # upstream id unknown: local range, and said so
        self.assertEqual(len(t), 3)
        self.assertTrue(any("could not be kept under an upstream id" in w and f"RM{BASE + 1}" in w for w in res["warnings"]))

    def test_a_malformed_old_label_still_leads_to_the_upstream_id(self):
        d = self.db()
        store.post_claim(d.conn, d.prof, d.sync_actor, importers._claim_payload(_claim(496, "Rule one"), d.prof, ["up-l496"]), from_sync=True)
        res = d.sync(_bundle([_claim(496, "Rule one")]), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0001": "L0496"})
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0496"), "L0496")

    # ------------------------------------------------------------------ what counts as an upstream row

    def test_a_title_alone_does_not_make_a_row_the_upstreams(self):
        d = self.db()
        store.post_claim(d.conn, d.prof, d.user, {"title": "rule FOUR ", "body": "MY OWN DIFFERENT TEXT", "sections": [TC]})
        before = d.dump()
        with self.assertRaises(importers.SyncModeNeeded):
            d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(d.dump(), before)
        res = d.sync(_bundle(self.GAPPED), self.root, mode="mirror")
        own = f"L{BASE + 1}"
        self.assertEqual(res["renumbered"]["claims"], {"L0001": own})
        self.assertEqual(store.get_claim(d.conn, own)["body"], "MY OWN DIFFERENT TEXT")
        self.assertEqual(store.get_claim(d.conn, "L0004")["body"], "Body of Rule four.")   # the upstream's rule, the upstream's text
        self.assertEqual(res["claims_imported"], 4)

    def test_same_title_and_body_or_a_seed_label_does_once_the_owner_says_mirror(self):
        d = self.db()
        # A library started from the repository's seeds, plus a rule its owner copied in word for word.
        store.post_claim(d.conn, d.prof, d.seed_actor, {"title": "Rule two", "body": "seeded text", "sections": [TC], "team": "seed", "labels": ["seed-two"]})
        store.post_claim(d.conn, d.prof, d.user, {"title": "Rule four", "body": "Body of Rule four.", "sections": [TC]})
        claims = [dict(c) for c in self.GAPPED]
        claims[1] = dict(claims[1], title="Rule two (renamed upstream)", labels=[{"team": "seed", "label": "seed-two"}])
        # A second upstream claim with the seeded row's old title must not claim it by title before the seed label does.
        claims.insert(0, dict(_claim(7, "Rule two"), body="Another rule that happens to share the title."))
        # The seeded row is known for the upstream's. The owner's copy is the owner's, however alike: ask first.
        before = d.dump()
        with self.assertRaises(importers.SyncModeNeeded):
            d.sync(_bundle(claims), self.root)
        self.assertEqual(d.dump(), before)
        res = d.sync(_bundle(claims), self.root, mode="mirror")
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(res["renumbered"]["claims"], {"L0001": "L0002", "L0002": "L0004"})
        self.assertEqual(sorted(d.titles()), ["L0001", "L0002", "L0004", "L0005", "L0007"])
        self.assertEqual(store.resolve_claim_id(d.conn, "seed:seed-two"), "L0002")
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0002"), "L0002")
        self.assertEqual(store.get_claim(d.conn, "L0007")["body"], "Another rule that happens to share the title.")
        self.assertEqual(store.get_claim(d.conn, "L0002")["title"], "Rule two (renamed upstream)")   # and its text was brought up to date
        self.assertEqual(res["claims_updated"], 1)

    def test_a_forged_upstream_label_is_not_trusted(self):
        d = self.db()
        # A row from before labels of team "upstream" were reserved: written by a user, not by sync.
        c = store.post_claim(d.conn, d.prof, d.user, {"title": "My secret own rule", "body": "b", "sections": [TC]})
        d.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, 'upstream', 'up-l0004', ?)", (c["id"], store.utc_now()))
        with self.assertRaises(importers.SyncModeNeeded):
            d.sync(_bundle(self.GAPPED), self.root)
        res = d.sync(_bundle(self.GAPPED), self.root, mode="mirror")
        self.assertEqual(d.titles()["L0004"], "Rule four")
        self.assertEqual(d.titles()[f"L{BASE + 1}"], "My secret own rule")
        self.assertTrue(any("were removed" in w for w in res["warnings"]))
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0004"), "L0004")     # the label names the upstream's rule again

    # ------------------------------------------------------------------ bundles that are not what they should be

    def test_bundle_ids_that_cannot_be_kept(self):
        # No ODL ids at all: not an ODL export. Imported, and the choice is not remembered.
        d = self.db()
        odd = [dict(_claim(1, "Rule one"), id="C-12"), dict(_claim(2, "Rule two"), id="C-13")]
        res = d.sync(_bundle(odd), self.root)
        self.assertEqual((res["mode"], res["claims_imported"]), ("import", 2))
        self.assertEqual(store.get_meta(d.conn, "sync_mode"), "")
        with self.assertRaises(ValueError):
            self.db("other.sqlite3").sync(_bundle(odd), self.root, mode="mirror")
        # Some unusable rows in an ODL export: the rest is mirrored under its ids, never numbered afresh.
        d2 = self.db("part.sqlite3")
        mixed = self.GAPPED + [dict(_claim(9, "No id"), id=""), dict(_claim(5, "Second five")), dict(_claim(8, "From a mirror"), id=f"L{BASE + 1}")]
        res = d2.sync(_bundle(mixed), self.root)
        self.assertEqual((res["mode"], res["claims_imported"]), ("mirror", 4))
        self.assertEqual(d2.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertTrue(any(w.startswith("3 claim(s)") and "left out" in w for w in res["warnings"]))
        # An empty export decides nothing.
        d3 = self.db("empty.sqlite3")
        self.assertEqual(d3.sync(_bundle([]), self.root)["mode"], "empty")
        self.assertEqual(store.get_meta(d3.conn, "sync_mode"), "")
        self.assertEqual(store.post_claim(d3.conn, d3.prof, d3.user, {"title": "First", "body": "b", "sections": [TC]})["id"], "L0001")

    def test_a_mirror_of_a_mirror_keeps_the_ids(self):
        a = self.db("a.sqlite3")
        a.sync(_bundle(self.GAPPED, self.PLANS, library_id="lib-origin"), self.root)
        store.post_claim(a.conn, a.prof, a.user, {"title": "Posted on A", "body": "Local to A.", "sections": [TC]})
        export = store.export_clean_bundle(a.conn, a.prof)
        self.assertEqual(export["library_id"], "lib-origin")      # a mirror passes on its upstream's name, not its own
        b = self.db("b.sqlite3")
        res = b.sync(export, self.root)
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(b.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertEqual(sorted(b.roadmap_titles()), ["RM001", "RM003", "RM004", "RM005"])
        self.assertTrue(any("left out" in w for w in res["warnings"]))

    def test_another_librarys_export_is_refused(self):
        other = [_claim(1, "Other one"), _claim(4, "Other four"), _claim(9, "Other nine")]
        # By name, when both carry one.
        d = self.db()
        d.sync(_bundle(self.GAPPED, library_id="lib-a"), self.root)
        before = d.dump()
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle(self.GAPPED + [_claim(6, "Rule six")], library_id="lib-b"), self.root)
        self.assertIn("lib-a", str(cm.exception))
        self.assertEqual(d.dump(), before)
        self.assertEqual(d.sync(_bundle(self.GAPPED + [_claim(6, "Rule six")], library_id="lib-a"), self.root)["claims_imported"], 1)
        # By what the shared ids hold, when there is no name to go by: a mirror, and an old mirror being converted.
        d2 = self.db("noname.sqlite3")
        d2.sync(_bundle(self.GAPPED), self.root)
        before = d2.dump()
        with self.assertRaises(ValueError) as cm:
            d2.sync(_bundle(other), self.root)
        self.assertIn("another library", str(cm.exception))
        self.assertEqual(d2.dump(), before)
        d3 = self.db("oldother.sqlite3")
        d3.old_style_sync(_bundle(self.GAPPED))
        before = d3.dump()
        with self.assertRaises(ValueError):
            d3.sync(_bundle(other), self.root)
        self.assertEqual(d3.dump(), before)
        # One rule rewritten from top to bottom is not another library: no refusal. The row is set aside, and said.
        d4 = self.db("one.sqlite3")
        d4.sync(_bundle(self.GAPPED), self.root)
        one = [dict(c) for c in self.GAPPED]
        one[0] = dict(one[0], title="Rule one, rewritten", body="All new.")
        res = d4.sync(_bundle(one), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (0, 1))
        self.assertEqual((d4.titles()["L0001"], d4.titles()["L900000001"]), ("Rule one, rewritten", "Rule one"))
        self.assertTrue(any("L900000001" in w and "local id" in w for w in res["warnings"]))
        # The owner can overrule the refusal for an upstream that did rewrite that much.
        res = d2.sync(_bundle(other), self.root, mode="mirror", force=True)
        self.assertEqual(d2.titles()["L0001"], "Other one")
        with self.assertRaises(ValueError):
            self.db("imp.sqlite3").sync(_bundle(other), self.root, mode="import", force=True)

    def test_exports_carry_the_librarys_name(self):
        d = self.db()
        mine = store.get_meta(d.conn, "library_id")
        self.assertEqual(len(mine), 32)
        self.assertEqual(store.export_clean_bundle(d.conn, d.prof)["library_id"], mine)
        store.init_db(d.conn, d.prof)
        self.assertEqual(store.get_meta(d.conn, "library_id"), mine)      # made once
        other = self.db("other.sqlite3")
        self.assertNotEqual(store.get_meta(other.conn, "library_id"), mine)

    # ------------------------------------------------------------------ an upstream that renumbers, or renames itself

    def test_a_mirror_follows_an_upstream_that_was_renumbered(self):
        """A mirror of a mirror. The one in the middle numbered the rules itself and was converted later."""
        origin = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11)]       # the origin has no L0008
        old_mid = [dict(c, id=f"L{i:04d}") for i, c in enumerate(origin, 1)]              # one low from the gap on
        d = self.db()
        d.sync(_bundle(old_mid), self.root)
        self.assertEqual((d.titles()["L0008"], d.titles()["L0009"]), ("Rule 9", "Rule 10"))
        tgt = "unit:demo/app.exe::0x00401000"
        store.record_applied(d.conn, d.user, {"id": "L0009", "target": tgt, "verdict": "MATCH", "note": "Used rule 10."})
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})
        # The middle mirror now exports the origin's ids. Three of the 10 rules moved.
        res = d.sync(_bundle(origin), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0008": "L0009", "L0009": "L0010", "L0010": "L0011"})
        self.assertTrue(any("3 claim(s)" in w and "under another id upstream" in w for w in res["warnings"]))
        t = d.titles()
        self.assertEqual([t[f"L{n:04d}"] for n in (7, 9, 10, 11)], ["Rule 7", "Rule 9", "Rule 10", "Rule 11"])
        self.assertNotIn("L0008", t)
        self.assertEqual(len(t), 11)                                                       # ten rules and the owner's note: no rule twice
        self.assertEqual(t[mine["id"]], "My own note")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM applied_records").fetchone()[0], "L0010")   # the result stayed with rule 10
        # Rule 9 is reworded upstream afterwards: the row under its right id now is brought up to date.
        now = [dict(c) for c in origin]
        now[7] = dict(now[7], body="Rule 9, said better.")
        self.assertEqual(d.sync(_bundle(now), self.root)["claims_updated"], 1)
        nine = store.get_claim(d.conn, "L0009")
        self.assertEqual((nine["body"], nine["revision"]), ("Rule 9, said better.", 2))
        for n in (9, 10, 11):
            self.assertEqual(store.resolve_claim_id(d.conn, f"upstream:up-l{n:04d}"), f"L{n:04d}")
        self.assertIsNone(d.conn.execute("SELECT 1 FROM claim_labels WHERE team = 'upstream' AND label = 'up-l0008'").fetchone())
        again = d.sync(_bundle(now), self.root)
        self.assertEqual((again["renumbered"], again["claims_updated"], again["claims_imported"]), ({"claims": {}, "roadmaps": {}}, 0, 0))

        # The same when this database is itself an old self-numbered mirror, whose labels hold the middle one's old ids.
        d2 = self.db("old2.sqlite3")
        d2.old_style_sync(_bundle(old_mid))
        d2.sync(_bundle(origin), self.root)
        t = d2.titles()
        self.assertEqual([t.get(f"L{n:04d}") for n in (7, 8, 9, 10, 11)], ["Rule 7", None, "Rule 9", "Rule 10", "Rule 11"])
        self.assertEqual(len(t), 10)

    def test_a_renumbered_row_that_also_changed_upstream_is_left_as_it_is(self):
        """The known limit of a mirror of a mirror: the middle one corrects its numbering and rule 9 was reworded in
        the same interval. Nothing here can show that the old row is rule 9, so it is not touched: it stays under its
        old number, which the export does not use, is listed as not in the export, and the rule is copied in anew."""
        origin = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11)]
        d = self.db()
        d.sync(_bundle([dict(c, id=f"L{i:04d}") for i, c in enumerate(origin, 1)]), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0008", "note": "on Rule 9"})
        now = [dict(c) for c in origin]
        now[7] = dict(now[7], body="Rule 9, said better.")
        res = d.sync(_bundle(now), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0009": "L0010", "L0010": "L0011"})
        t = self._texts(d)
        self.assertEqual((t["L0008"], t["L0009"]), (("Rule 9", "Body of Rule 9."), ("Rule 9", "Rule 9, said better.")))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0008")
        self.assertTrue(any("L0008" in w and "not in" in w for w in res["warnings"]))
        # If the upstream later uses that number for another rule, the leftover gives it up and is still not written over.
        later = now + [_claim(8, "A rule that was hidden")]
        res = d.sync(_bundle(later), self.root)
        t = self._texts(d)
        self.assertEqual((t["L0008"][0], t["L900000001"]), ("A rule that was hidden", ("Rule 9", "Body of Rule 9.")))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L900000001")

    def test_a_rule_posted_again_upstream_is_not_taken_for_a_renumbering(self):
        six = [_claim(n, f"Rule {n}") for n in range(1, 7)]
        # Upstream: L0002 retired and posted again word for word as L0007.
        now = [dict(c) for c in six if c["id"] != "L0002"] + [dict(six[1], id="L0007")]
        d = self.db()
        d.sync(_bundle(six), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "ok"})
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "two"})
        res = d.sync(_bundle(now), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0002": "L0007"})
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (0, 0))
        self.assertEqual(sorted(d.titles()), ["L0001", "L0003", "L0004", "L0005", "L0006", "L0007"])
        self.assertEqual(self._conf_rows(d), [("ok", "Rule 4"), ("two", "Rule 2")])                 # each stayed with its rule
        # The same with L0004 reworded in the same interval: a row moved between numbers, so numbers are in doubt in
        # this sync and a title under a number proves nothing. The reworded rule is copied in; the row is set aside.
        now2 = [dict(c) for c in now]
        now2[2] = dict(now2[2], body="Rule 4, said better.")
        u = self.db("both.sqlite3")
        u.sync(_bundle(six), self.root)
        store.confirm_claim(u.conn, u.user, {"id": "L0004", "note": "ok"})
        res = u.sync(_bundle(now2), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0002": "L0007", "L0004": "L900000001"})
        t = self._texts(u)
        self.assertEqual((t["L0004"][1], t["L900000001"]), ("Rule 4, said better.", ("Rule 4", "Body of Rule 4.")))
        self.assertEqual(u.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L900000001")

    def test_library_names_through_a_chain_of_mirrors(self):
        # An upstream that sends no name yet (0.5.12). Its mirror sends none either: never its own.
        m = self.db("m.sqlite3")
        m.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(store.export_clean_bundle(m.conn, m.prof)["library_id"], "")
        dn = self.db("dn.sqlite3")
        dn.sync(store.export_clean_bundle(m.conn, m.prof), self.root)
        self.assertEqual(store.get_meta(dn.conn, "sync_library_id"), "")
        # The upstream is upgraded and names itself. Both mirrors go on following it, from either source.
        m.sync(_bundle(self.GAPPED, library_id="origin"), self.root)
        self.assertEqual(store.export_clean_bundle(m.conn, m.prof)["library_id"], "origin")
        res = dn.sync(store.export_clean_bundle(m.conn, m.prof), self.root)
        self.assertEqual((res["claims_skipped"], res["claims_imported"], res["warnings"]), (4, 0, []))
        self.assertEqual(dn.sync(_bundle(self.GAPPED, library_id="origin"), self.root)["warnings"], [])
        # Another name is refused; the owner can say it is the same library under a new name.
        before = dn.dump()
        with self.assertRaises(ValueError):
            dn.sync(_bundle(self.GAPPED, library_id="moved"), self.root)
        self.assertEqual(dn.dump(), before)
        res = dn.sync(_bundle(self.GAPPED, library_id="moved"), self.root, mode="mirror", force=True)
        self.assertTrue(any("now follows the library moved" in w for w in res["warnings"]))
        self.assertEqual(store.get_meta(dn.conn, "sync_library_id"), "moved")
        # A library's own export is not something to sync from: it would turn the library into a mirror of itself.
        own = self.db("own.sqlite3")
        store.post_claim(own.conn, own.prof, own.user, {"title": "A rule", "body": "b", "sections": [TC]})
        before = own.dump()
        for mode in (None, "mirror", "import"):
            with self.assertRaises(ValueError) as cm:
                own.sync(store.export_clean_bundle(own.conn, own.prof), self.root, mode=mode)
            self.assertIn("own export", str(cm.exception))
        self.assertEqual(own.dump(), before)

    def test_a_library_seeded_with_its_owners_rules_asks_first(self):
        d = self.db()
        for n in (1, 2):      # seeded from the owner's own probe files, never synced
            store.post_claim(d.conn, d.prof, d.seed_actor, {"title": f"House rule {n}", "body": "b", "sections": [TC], "team": "seed", "labels": [f"house-{n}"]})
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "ok"})
        before = d.dump()
        with self.assertRaises(importers.SyncModeNeeded):
            d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(d.dump(), before)
        res = d.sync(_bundle(self.GAPPED), self.root, mode="mirror")
        self.assertEqual(res["renumbered"]["claims"], {"L0001": f"L{BASE + 1}", "L0002": f"L{BASE + 2}"})

    def test_a_seeded_rule_the_upstream_exports_later_is_held_once(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        # Seeded here from a newer image: a probe the upstream did not have yet.
        late = store.post_claim(d.conn, d.prof, d.seed_actor, {"title": "Rule six (seed wording)", "body": "Seed text.", "sections": [TC], "team": "seed", "labels": ["seed-six"]})
        self.assertEqual(late["id"], f"L{BASE + 1}")
        store.confirm_claim(d.conn, d.user, {"id": late["id"], "note": "ok"})
        six = dict(_claim(6, "Rule six"), labels=[{"team": "seed", "label": "seed-six"}])
        res = d.sync(_bundle(self.GAPPED + [six]), self.root)
        self.assertEqual(res["renumbered"]["claims"], {late["id"]: "L0006"})
        self.assertEqual((res["claims_imported"], res["claims_updated"]), (0, 1))
        self.assertEqual(sorted(d.titles()), ["L0001", "L0002", "L0004", "L0005", "L0006"])
        self.assertEqual(d.titles()["L0006"], "Rule six")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0006")
        # Labels other teams gave a claim upstream come along, so seeding after a sync finds the rule and adds no copy.
        d2 = self.db("fresh.sqlite3")
        d2.sync(_bundle(self.GAPPED + [six]), self.root)
        self.assertEqual(store.resolve_claim_id(d2.conn, "seed:seed-six"), "L0006")

    def test_diff_tags_and_probe_follow_the_upstream_and_local_edits_last_until_it_changes(self):
        pack = isa.load_pack("x64-msvc")
        s1, s2 = list(pack.symptom_ids)[:2]
        p1 = list(pack.pattern_ids)[0]

        def tags(cid: str) -> tuple[list, list]:
            r = d.conn.execute("SELECT symptoms, patterns FROM claims WHERE id = ?", (cid,)).fetchone()
            return json.loads(r[0]), json.loads(r[1])

        d = self.db()
        first = [dict(c) for c in self.GAPPED]
        first[0] = dict(first[0], symptoms=[s1])
        d.sync(_bundle(first), self.root)
        self.assertEqual(tags("L0001"), ([s1], []))
        then = [dict(c) for c in first]
        then[0] = dict(then[0], symptoms=[s1, s2], patterns=[p1])         # the words did not change
        res = d.sync(_bundle(then), self.root)
        self.assertEqual((res["claims_updated"], res["claims_skipped"]), (1, 3))
        self.assertEqual(tags("L0001"), ([s1, s2], [p1]))
        self.assertEqual(d.sync(_bundle(then), self.root)["claims_updated"], 0)
        # A claim edited on the mirror keeps the edit while the upstream leaves that claim alone ...
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "body": "Edited here.", "reason": "local wording"})
        store.retire_claim(d.conn, d.admin, {"id": "L0005", "reason": "not for us"})
        res = d.sync(_bundle(then), self.root)
        self.assertEqual((res["claims_updated"], res["warnings"]), (0, []))
        self.assertEqual(store.get_claim(d.conn, "L0002")["body"], "Edited here.")
        # ... and gets the upstream's claim back, whole, once the upstream changes it.
        last = [dict(c) for c in then]
        last[1] = dict(last[1], fix="Do it the upstream way.")
        res = d.sync(_bundle(last), self.root)
        two = store.get_claim(d.conn, "L0002")
        self.assertEqual((res["claims_updated"], two["body"], two["fix"]), (1, "Body of Rule two.", "Do it the upstream way."))

    def test_what_a_mirror_does_not_follow_is_said(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one")]), self.root)
        # Upstream: L0002 retired (so no longer exported), the roadmap renamed.
        now = [c for c in self.GAPPED if c["id"] != "L0002"]
        res = d.sync(_bundle(now, [_roadmap(1, "Plan one, renamed")]), self.root)
        self.assertTrue(any("not in this export" in w and "L0002" in w for w in res["warnings"]))
        self.assertTrue(any("roadmaps are copied once" in w and "RM001" in w for w in res["warnings"]))
        self.assertEqual(d.titles()["L0002"], "Rule two")
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one"})

    def test_a_distilled_board_is_not_a_library_to_mirror(self):
        d = self.db()
        board = _bundle([dict(_claim(12, "Board rule"), id="L0012"), dict(_claim(700, "Another"), id="L0700")])
        board["numbering"] = "source"
        res = d.sync(board, self.root)
        self.assertEqual((res["mode"], res["claims_imported"]), ("import", 2))
        self.assertEqual(sorted(d.titles()), ["L0001", "L0002"])
        self.assertEqual(store.get_meta(d.conn, "sync_mode"), "")
        with self.assertRaises(ValueError):
            self.db("m.sqlite3").sync(board, self.root, mode="mirror")

    # ------------------------------------------------------------------ what a request may not borrow

    def test_requests_cannot_pass_for_sync(self):
        d = self.db()
        app = server.LibraryApp(d.path, d.prof)
        key = {"member_id": d.user.member_id, "login": d.user.login, "is_admin": 0, "trusted": 1, "is_checker": 0, "id": 1, "last_used_at": None}
        for harness in ("odl sync", "ODL Init", "seed", "odl serve"):
            status, out = app.execute_tool("post_claim", {"model": "m", "harness": harness, "title": "Borrowed", "body": "b", "sections": [TC]}, key)
            self.assertEqual(status, 400)
            self.assertIn("reserved", out["error"])
        # The label sync writes is refused before anything is stored; a member called "upstream" keeps their other labels.
        with self.assertRaises(store.StoreError):
            store.post_claim(d.conn, d.prof, d.user, {"title": "Forged", "body": "b", "sections": [TC], "team": "upstream", "labels": ["up-l0007"]})
        self.assertEqual(d.titles(), {})
        u = store.ensure_member(d.conn, "upstream", trusted=True)
        up = store.Actor(member_id=u["id"], login=u["login"], model="m", harness="h")
        c = store.post_claim(d.conn, d.prof, up, {"title": "Mine", "body": "b", "sections": [TC], "labels": ["my-1"]})
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:my-1"), c["id"])

    def test_the_audit_page_does_not_link_ids_from_before_a_renumbering(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        store.amend_claim(d.conn, d.sync_actor, {"id": "L0003", "body": "Body of Rule four, amended.", "reason": "wording"})   # audit: L0003, then "Rule four"
        d.sync(_bundle(self.GAPPED), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0005", "note": "ok"})
        page = server.LibraryApp(d.path, d.prof).render_audit("blue", "cozy", user={"login": "localadmin", "is_admin": True, "csrf": "t", "avatar_url": "", "name": ""}).decode("utf-8")
        self.assertIn("<span class='mono'>L0003</span>", page)          # as written then: today no claim, or another, has that id
        self.assertNotIn("href='/claim/L0003'", page)
        self.assertIn("href='/claim/L0005'", page)                      # written after: linked

    # ------------------------------------------------------------------ import mode and the command line

    def test_import_mode_keeps_own_numbering_and_says_so(self):
        d = self.db()
        store.post_claim(d.conn, d.prof, d.user, {"title": "A rule this library wrote", "body": "b", "sections": [TC]})
        with self.assertRaises(importers.SyncModeNeeded):
            d.sync(_bundle(self.GAPPED, [_roadmap(3, "Plan three")]), self.root)
        res = d.sync(_bundle(self.GAPPED, [_roadmap(3, "Plan three")]), self.root, mode="import")
        self.assertEqual(res["mode"], "import")
        self.assertTrue(any("not the upstream's" in w for w in res["warnings"]))
        # Own numbering: the four upstream rules are L0002..L0005 here. The label is the one sure way to the
        # upstream's L0002, which this library calls L0003.
        self.assertEqual(d.titles(), {"L0001": "A rule this library wrote", "L0002": "Rule one", "L0003": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertEqual(store.resolve_claim_id(d.conn, "upstream:up-l0002"), "L0003")
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan three"})
        res2 = d.sync(_bundle(self.GAPPED, [_roadmap(3, "Plan three")]), self.root)   # the choice is remembered
        self.assertEqual((res2["mode"], res2["claims_imported"], res2["roadmaps_imported"]), ("import", 0, 0))
        # It can still be made a mirror later.
        res3 = d.sync(_bundle(self.GAPPED, [_roadmap(3, "Plan three")]), self.root, mode="mirror")
        self.assertEqual(d.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five", f"L{BASE + 1}": "A rule this library wrote"})
        self.assertEqual(d.roadmap_titles(), {"RM003": "Plan three"})
        self.assertEqual(res3["renumbered"]["roadmaps"], {"RM001": "RM003"})

    def test_cli_sync_over_a_gapped_export_and_refusal(self):
        f = self.root / "export.json"
        f.write_text(json.dumps(_bundle(self.GAPPED)), encoding="utf-8")
        dbp = self.root / "cli.sqlite3"
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["sync", "--db", str(dbp), "--upstream", str(f)]), 0)
        res = json.loads(out.getvalue())
        self.assertEqual((res["mode"], res["claims_imported"]), ("mirror", 4))
        conn = store.connect(str(dbp))
        try:
            self.assertEqual([r[0] for r in conn.execute("SELECT id FROM claims ORDER BY seq")], ["L0001", "L0002", "L0004", "L0005"])
            self.assertEqual({r[0] for r in conn.execute("SELECT harness FROM claims")}, {store.SYNC_HARNESS})
        finally:
            conn.close()

        d = self.db("old.sqlite3")
        d.old_style_sync(_bundle(self.GAPPED))
        store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})
        before = d.dump()
        d.close()
        self._open.remove(d)
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(cli.main(["sync", "--db", str(d.path), "--upstream", str(f), "--actor", "newbot"]), 2)
        self.assertIn("--mirror", err.getvalue())
        conn = store.connect(str(d.path))
        try:
            self.assertEqual(_dump(conn), before)     # a refused sync leaves every row as it was, and adds no member
        finally:
            conn.close()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["sync", "--db", str(d.path), "--upstream", str(f), "--mirror"]), 0)
        self.assertEqual(json.loads(out.getvalue())["renumbered"]["claims"]["L0005"], f"L{BASE + 1}")


    # ------------------------------------------------------------------ what the third review found

    def _mid_mirror(self, upstream: list[dict], name: str = "mid.sqlite3") -> dict:
        """The export of a mirror that an old `odl sync` numbered itself: the same rules, counted from 1 with no gaps."""
        u = self.db(name)
        u.old_style_sync(_bundle(upstream))
        return json.loads(json.dumps(store.export_clean_bundle(u.conn, u.prof)))

    def test_a_shifted_run_moves_even_if_its_last_row_is_gone_upstream(self):
        """The row at the end of a renumbered run has no counterpart any more (retired, rewritten, or edited here)."""
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 5, 6, 7, 8)]
        for case in ("retired", "rewritten", "edited here"):
            with self.subTest(case=case):
                d = self.db(f"d-{case}.sqlite3")
                d.sync(self._mid_mirror(root, f"u-{case}.sqlite3"), self.root)        # L0004 = Rule 5 ... L0007 = Rule 8
                store.confirm_claim(d.conn, d.user, {"id": "L0005", "note": "ok"})      # given to Rule 6
                now = [dict(c) for c in root]
                if case == "retired":
                    now = now[:-1]
                elif case == "rewritten":
                    now[-1] = dict(now[-1], title="Rule 8, said anew", body="Another body.")
                else:
                    store.amend_claim(d.conn, d.admin, {"id": "L0007", "title": "My wording", "body": "My body.", "reason": "local"})
                res = d.sync(_bundle(now), self.root)
                t = d.titles()
                self.assertEqual({k: t[k] for k in ("L0005", "L0006", "L0007")}, {"L0005": "Rule 5", "L0006": "Rule 6", "L0007": "Rule 7"})
                self.assertEqual(res["renumbered"]["claims"]["L0007"], f"L{BASE + 1}")
                self.assertEqual(t[f"L{BASE + 1}"], "My wording" if case == "edited here" else "Rule 8")
                self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0006")
                for c in now:      # every id of the export holds exactly the upstream's text
                    row = d.conn.execute("SELECT title, body FROM claims WHERE id = ?", (c["id"],)).fetchone()
                    self.assertEqual((row["title"], row["body"]), (c["title"], c["body"]), c["id"])
                again = d.sync(_bundle(now), self.root)
                self.assertEqual((again["renumbered"]["claims"], again["claims_updated"], again["claims_imported"]), ({}, 0, 0))

    def test_a_shifted_run_of_roadmaps_moves_too(self):
        plans = [_roadmap(1, "Plan one"), _roadmap(3, "Plan three"), _roadmap(4, "Plan four")]
        u = self.db("u.sqlite3")
        u.old_style_sync(_bundle([_claim(1, "Rule one")], plans))
        d = self.db()
        d.sync(json.loads(json.dumps(store.export_clean_bundle(u.conn, u.prof))), self.root)
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM002": "Plan three", "RM003": "Plan four"})
        res = d.sync(_bundle([_claim(1, "Rule one")], plans[:2]), self.root)          # Plan four archived upstream
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM003": "Plan three", f"RM{BASE + 1}": "Plan four"})
        self.assertEqual(res["renumbered"]["roadmaps"], {"RM002": "RM003", "RM003": f"RM{BASE + 1}"})

    def test_a_repost_leaves_its_neighbours_alone(self):
        d = self.db()
        nine = [_claim(n, f"Rule {n}") for n in range(1, 10)]
        d.sync(_bundle(nine), self.root)
        gone = [c for c in nine if c["id"] not in ("L0004", "L0005")]
        d.sync(_bundle(gone), self.root)                 # L0004 and L0005 retired upstream; the mirror keeps them
        # Rule 3 retired and posted again as L0010; L0002 retitled the same day; L0006 retired.
        now = [dict(c) for c in gone if c["id"] not in ("L0003", "L0006")] + [dict(nine[2], id="L0010")]
        now[1] = dict(now[1], title="Rule 2, better")
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "ok"})
        res = d.sync(_bundle(now), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0003": "L0010"})
        self.assertEqual(sorted(d.titles()), ["L0001", "L0002", "L0004", "L0005", "L0006", "L0007", "L0008", "L0009", "L0010"])
        self.assertEqual(d.titles()["L0002"], "Rule 2, better")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0002")
        self.assertTrue(any("not in this export" in w and "L0004, L0005, L0006" in w for w in res["warnings"]))

    def test_another_library_that_numbers_shared_rules_after_its_own_is_refused(self):
        shared = [_claim(n, f"Shared {n}") for n in range(1, 21)]
        mine = [_claim(n, f"Ours {n}") for n in range(21, 27)]
        theirs = [_claim(n, f"Theirs {n}") for n in range(1, 11)] + [dict(c, id=f"L{n + 10:04d}") for n, c in enumerate(shared, 1)]
        for style in ("mirror", "old"):
            with self.subTest(style=style):
                d = self.db(f"{style}.sqlite3")
                d.sync(_bundle(shared + mine), self.root) if style == "mirror" else d.old_style_sync(_bundle(shared + mine))
                before = d.dump()
                with self.assertRaises(ValueError) as cm:
                    d.sync(_bundle(theirs), self.root)
                self.assertIn("another library", str(cm.exception))
                self.assertEqual(d.dump(), before)
        # With --force the rows whose number cannot be trusted are set aside, never written over.
        res = d.sync(_bundle(theirs), self.root, mode="mirror", force=True)
        self.assertEqual({t for t in d.titles().values() if t.startswith("Ours")}, {f"Ours {n}" for n in range(21, 27)})
        self.assertTrue(all(_num > BASE for _num in (int(i[1:]) for i, t in d.titles().items() if t.startswith("Ours"))))
        self.assertEqual(res["claims_updated"], 0)

    def test_a_bundle_that_shares_no_id_with_the_mirror_is_refused(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        before = d.dump()
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle([_claim(20, "Elsewhere"), _claim(21, "Elsewhere too")]), self.root)
        self.assertIn("none of the 4", str(cm.exception))
        self.assertEqual(d.dump(), before)

    def test_about_twenty_shared_and_three_different_is_refused(self):
        twenty = [_claim(n, f"Rule {n}") for n in range(1, 24)]
        d = self.db()
        d.sync(_bundle(twenty), self.root)
        other = [dict(c) for c in twenty]
        for i in (3, 9, 15):
            other[i] = dict(other[i], title=f"Other {i}", body=f"Other body {i}.")
        with self.assertRaises(ValueError):
            d.sync(_bundle(other), self.root)
        one = [dict(c) for c in twenty]
        one[3] = other[3]
        res = d.sync(_bundle(one), self.root)                                        # one rewritten rule is no reason to refuse
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (0, 1))    # (no library name: the old row is set aside)
        self.assertEqual((d.titles()["L0004"], d.titles()["L900000001"]), ("Other 3", "Rule 4"))

    def test_a_failed_update_is_tried_again_and_said_again(self):
        d = self.db()
        two = [_claim(1, "Rule one"), _claim(2, "Rule two")]
        d.sync(_bundle(two), self.root)
        store.retire_claim(d.conn, d.admin, {"id": "L0001", "reason": "local"})       # a retired claim cannot be amended
        two[0] = dict(two[0], title="Rule one, better")
        for _ in range(2):
            res = d.sync(_bundle(two), self.root)
            self.assertTrue(any("L0001 differs" in w and "could not be updated" in w for w in res["warnings"]))
        d.conn.execute("UPDATE claims SET status = 'proposed' WHERE id = 'L0001'")
        self.assertEqual(d.sync(_bundle(two), self.root)["claims_updated"], 1)
        self.assertEqual(d.titles()["L0001"], "Rule one, better")

    def test_a_local_edit_outlasts_a_gap_in_the_export_and_a_renumbering(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "fix": "My local fix.", "reason": "local"})
        d.sync(_bundle([c for c in self.GAPPED if c["id"] != "L0002"]), self.root)     # left out of one export
        res = d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(res["claims_updated"], 0)
        self.assertEqual(store.get_claim(d.conn, "L0002")["fix"], "My local fix.")
        # The same edit on a mirror of a mirror whose numbering is corrected afterwards.
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 4, 5)]
        m = self.db("m.sqlite3")
        m.sync(self._mid_mirror(root), self.root)
        store.amend_claim(m.conn, m.admin, {"id": "L0003", "fix": "My local fix.", "reason": "local"})
        res = m.sync(_bundle(root), self.root)
        self.assertEqual((res["renumbered"]["claims"].get("L0003"), res["claims_updated"]), ("L0004", 0))
        self.assertEqual(store.get_claim(m.conn, "L0004")["fix"], "My local fix.")

    def test_a_probe_only_change_is_followed(self):
        seed = self.db("seed.sqlite3")
        importers.seed_synthetic_probes(seed.conn, seed.prof, pathlib.Path(importers.__file__).parent.parent / "probes", seed.seed_actor)
        b = json.loads(json.dumps(store.export_clean_bundle(seed.conn, seed.prof)))
        b["claims"] = [c for c in b["claims"] if c.get("probe")][:3]
        d = self.db()
        d.sync(b, self.root)
        probe = b["claims"][0]["probe"]
        probe = json.loads(probe) if isinstance(probe, str) else json.loads(json.dumps(probe))
        inner = probe["probe"] if isinstance(probe.get("probe"), dict) else probe
        inner["source_a"] = inner["source_a"] + "\n// said again\n"
        b["claims"][0]["probe"] = probe
        res = d.sync(b, self.root)
        self.assertEqual(res["claims_updated"], 1)
        self.assertIn("said again", json.dumps(store.get_claim(d.conn, b["claims"][0]["id"])["probe"]))
        self.assertEqual(d.sync(b, self.root)["claims_updated"], 0)

    def test_a_mirror_stores_the_upstreams_diff_tags_and_guesses_none(self):
        c = dict(_claim(1, "Registers swapped: operand order of an add differs"), symptoms=[], patterns=[])
        d = self.db()
        d.sync(_bundle([c]), self.root)
        row = d.conn.execute("SELECT symptoms, patterns FROM claims WHERE id = 'L0001'").fetchone()
        self.assertEqual((row["symptoms"], row["patterns"]), ("[]", "[]"))
        own = store.post_claim(d.conn, d.prof, d.user, {"title": c["title"], "body": "Mine.", "sections": [TC]})
        self.assertNotEqual(d.conn.execute("SELECT symptoms FROM claims WHERE id = ?", (own["id"],)).fetchone()[0], "[]")

    def test_labels_of_a_bundle_are_checked_like_any_other(self):
        c1 = dict(_claim(1, "Rule one"), labels=[
            {"team": " upstream", "label": "up-l0004"}, {"team": "Seed ", "label": " ok-1 "}, {"team": "x y", "label": "fine"},
            {"team": "bob", "label": "L0002"}, {"team": "bob", "label": "a" * 60}, {"team": "", "label": "x"}, {"team": "bob", "label": "two\nlines"},
        ])
        c2 = dict(_claim(2, "Rule two"), labels=[{"team": "seed", "label": "ok-1"}])
        d = self.db()
        res = d.sync(_bundle([c1, c2, _claim(4, "Rule four")]), self.root)
        got = sorted((r["claim_id"], r["team"], r["label"]) for r in d.conn.execute("SELECT claim_id, team, label FROM claim_labels"))
        self.assertEqual(got, [("L0001", "seed", "ok-1"), ("L0001", "upstream", "up-l0001"), ("L0002", "upstream", "up-l0002"), ("L0004", "upstream", "up-l0004")])
        self.assertTrue(any("6 label(s) of the bundle were not copied" in w for w in res["warnings"]))
        with self.assertRaises(sqlite3.IntegrityError):
            d.conn.execute("DELETE FROM claim_labels WHERE claim_id = 'L0001'")       # the delete guard is back in place

    def test_seeded_rows_on_a_mirror_bring_no_warning_about_labels(self):
        probes = pathlib.Path(importers.__file__).parent.parent / "probes"
        src = self.db("src.sqlite3")
        importers.seed_synthetic_probes(src.conn, src.prof, probes, src.seed_actor)
        b = json.loads(json.dumps(store.export_clean_bundle(src.conn, src.prof)))
        d = self.db()
        importers.seed_synthetic_probes(d.conn, d.prof, probes, d.seed_actor)
        d.sync(b, self.root, mode="mirror")
        res = d.sync(b, self.root)
        self.assertEqual(res["warnings"], [])
        # A label that names another row is dropped, and that is said.
        d.conn.execute("DROP TRIGGER IF EXISTS claim_labels_no_delete")
        d.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES('L0001', 'upstream', 'up-l0999', 'x')")
        res = d.sync(b, self.root)
        self.assertTrue(any("L0001 (up-l0999)" in w for w in res["warnings"]))
        self.assertIsNone(d.conn.execute("SELECT 1 FROM claim_labels WHERE label = 'up-l0999'").fetchone())
        self.assertIsNotNone(d.conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'claim_labels_no_delete'").fetchone())

    def test_a_copy_of_the_upstreams_file_can_become_its_mirror(self):
        up = self.db("up.sqlite3")
        for n in (1, 2, 3):
            store.post_claim(up.conn, up.prof, up.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        store.confirm_claim(up.conn, up.admin, {"id": "L0002", "note": "ok"})
        up.conn.commit()
        dst = sqlite3.connect(str(self.root / "copy.sqlite3"))       # a faithful copy of the file, as a backup makes it
        up.conn.backup(dst)
        dst.close()
        store.post_claim(up.conn, up.prof, up.user, {"title": "Rule 4", "body": "Body 4.", "sections": [TC]})
        store.amend_claim(up.conn, up.admin, {"id": "L0003", "fix": "A fix.", "reason": "better"})
        b = json.loads(json.dumps(store.export_clean_bundle(up.conn, up.prof)))
        d = self.db("copy.sqlite3")
        for mode, force in ((None, False), ("mirror", False), ("import", False)):
            with self.assertRaises(ValueError) as cm:
                d.sync(b, self.root, mode=mode, force=force)
            self.assertIn("--mirror --force", str(cm.exception))
        res = d.sync(b, self.root, mode="mirror", force=True)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"], res["claims_updated"]), ({}, 1, 1))
        self.assertEqual(d.titles(), {"L0001": "Rule 1", "L0002": "Rule 2", "L0003": "Rule 3", "L0004": "Rule 4"})
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0002")
        self.assertTrue(store.is_mirror(d.conn))
        self.assertEqual(d.sync(b, self.root)["claims_imported"], 0)                  # an ordinary mirror from here on
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "Mine", "body": "Local.", "sections": [TC]})
        self.assertEqual(mine["id"], f"L{BASE + 1}")

    def test_an_old_mirror_not_yet_converted_exports_no_library_name(self):
        u = self.db("u.sqlite3")
        u.old_style_sync(_bundle(self.GAPPED))
        self.assertEqual(store.export_clean_bundle(u.conn, u.prof)["library_id"], "")
        lib = self.db("lib.sqlite3")
        lib.sync(_bundle(self.GAPPED), self.root, mode="import")                     # a library of its own keeps its name
        self.assertEqual(store.export_clean_bundle(lib.conn, lib.prof)["library_id"], store.get_meta(lib.conn, "library_id"))

    def test_board_numbers_are_never_read_as_upstream_ids(self):
        d = self.db()
        board = _bundle([dict(_claim(2, "Board rule X")), dict(_claim(700, "Board rule Y"))])
        board["numbering"] = "source"
        d.sync(board, self.root)
        self.assertEqual(sorted(r[0] for r in d.conn.execute("SELECT label FROM claim_labels WHERE team = 'upstream'")), ["src-l0002", "src-l0700"])
        self.assertEqual(d.sync(board, self.root)["claims_imported"], 0)              # still found again
        with self.assertRaises(ValueError):        # nothing it holds is in the export: asked first
            d.sync(_bundle(self.GAPPED), self.root, mode="mirror")
        res = d.sync(_bundle(self.GAPPED), self.root, mode="mirror", force=True)
        t = d.titles()
        self.assertEqual({k: t[k] for k in ("L0001", "L0002", "L0004", "L0005")}, {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five"})
        self.assertEqual({t[f"L{BASE + 1}"], t[f"L{BASE + 2}"]}, {"Board rule X", "Board rule Y"})
        self.assertEqual(res["claims_updated"], 0)
        # A board bundle adds nothing to a mirror.
        res = d.sync(board, self.root)
        self.assertEqual(res["claims_imported"], 0)
        self.assertEqual(len(d.titles()), 6)

    def test_a_label_alone_proves_nothing_in_a_library_that_kept_its_own_numbering(self):
        d = self.db()
        d.sync(_bundle([_claim(1, "Rule one"), _claim(2, "Rule two"), _claim(4, "Rule four")]), self.root, mode="import")
        d.sync(_bundle([_claim(3, "Other three"), _claim(5, "Other five")]), self.root)     # another library, same choice
        res = d.sync(_bundle([_claim(1, "Rule one"), _claim(2, "Rule two"), _claim(3, "Rule three"), _claim(4, "Rule four")]), self.root, mode="mirror", force=True)
        t = d.titles()
        self.assertEqual({k: t[k] for k in ("L0001", "L0002", "L0003", "L0004")}, {"L0001": "Rule one", "L0002": "Rule two", "L0003": "Rule three", "L0004": "Rule four"})
        self.assertEqual(sorted(v for k, v in t.items() if int(k[1:]) > BASE), ["Other five", "Other three"])
        self.assertEqual(res["claims_updated"], 0)

    def test_a_sync_that_fails_midway_leaves_nothing_behind(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED, self.PLANS))
        store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "ok"})
        before = d.dump()
        bad = _bundle(self.GAPPED + [dict(_claim(9, "Rule nine"), symptoms=["no-such-symptom"])], self.PLANS)
        with self.assertRaises(store.StoreError):
            d.sync(bad, self.root)
        self.assertEqual(d.dump(), before)
        self.assertEqual(store.get_meta(d.conn, "sync_mode"), "")

    def test_cli_import_and_force(self):
        f = self.root / "export.json"
        f.write_text(json.dumps(_bundle(self.GAPPED, library_id="one")), encoding="utf-8")
        g = self.root / "export2.json"
        g.write_text(json.dumps(_bundle(self.GAPPED, library_id="two")), encoding="utf-8")

        def run(*argv: str) -> tuple[int, dict, str]:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(["sync", *argv])
            return code, (json.loads(out.getvalue()) if out.getvalue().strip() else {}), err.getvalue()

        imp = str(self.root / "imp.sqlite3")
        code, res, _ = run("--db", imp, "--upstream", str(f), "--import")
        self.assertEqual((code, res["mode"]), (0, "import"))
        self.assertEqual(run("--db", imp, "--upstream", str(f), "--import", "--force")[0], 2)      # --force goes with a mirror
        mir = str(self.root / "mir.sqlite3")
        self.assertEqual(run("--db", mir, "--upstream", str(f))[1]["mode"], "mirror")
        code, _, err = run("--db", mir, "--upstream", str(g))
        self.assertEqual(code, 2)
        self.assertIn("--mirror --force", err)
        code, res, _ = run("--db", mir, "--upstream", str(g), "--mirror", "--force")
        self.assertEqual(code, 0)
        self.assertTrue(any("now follows the library two" in w for w in res["warnings"]))

    # ------------------------------------------------------------------ never written over (fifth round)

    def _texts(self, d: _Db) -> dict[str, tuple[str, str]]:
        return {r["id"]: (r["title"], r["body"]) for r in d.conn.execute("SELECT id, title, body FROM claims ORDER BY seq")}

    def test_an_old_title_given_to_a_new_rule_does_not_carry_the_old_row_along(self):
        """The upstream rewrote L0003 and posted a new rule under the old title. The old row is neither of them."""
        six = [_claim(n, f"Rule {n}") for n in range(1, 7)]
        d = self.db()
        d.old_style_sync(_bundle(six))
        store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "on the old Rule 3"})
        now = [dict(c) for c in six]
        now[2] = dict(now[2], title="Rule 3, said anew", body="Another body.")
        now.append(dict(_claim(7, "Rule 3"), body="A new rule that took the old title."))
        res = d.sync(_bundle(now), self.root)
        t = self._texts(d)
        self.assertEqual(t["L0003"], ("Rule 3, said anew", "Another body."))
        self.assertEqual(t["L0007"], ("Rule 3", "A new rule that took the old title."))
        self.assertEqual(t[f"L{BASE + 1}"], ("Rule 3", "Body of Rule 3."))                # kept, not written over
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], f"L{BASE + 1}")
        self.assertEqual(res["claims_updated"], 0)
        self.assertFalse(any("title and place alone" in w for w in res["warnings"]))
        self.assertTrue(any(f"L{BASE + 1}" in w and "local ids" in w for w in res["warnings"]))

    def test_a_shifted_row_whose_text_changed_upstream_is_set_aside_not_guessed(self):
        """Mirror of a mirror over a gap; the upstream changed the body of one shifted rule since. Its title stands
        one place up, but a title under another number is no proof (an upstream may give an old title to a new rule):
        the row keeps its text and its confirmation under a local id, and the upstream's rule is copied in."""
        up = [_claim(n, f"Rule {n}") for n in (1, 2, 4, 5, 6)]
        d = self.db()
        d.sync(self._mid_mirror(up), self.root)                                          # L0003 = Rule 4, L0004 = Rule 5, L0005 = Rule 6
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on Rule 5"})
        now = [dict(c) for c in up]
        now[3] = dict(now[3], body="Rule 5, with a corrected body.")
        res = d.sync(_bundle(now), self.root)
        t = self._texts(d)
        self.assertEqual({k: v[0] for k, v in t.items()},
                         {"L0001": "Rule 1", "L0002": "Rule 2", "L0004": "Rule 4", "L0005": "Rule 5", "L0006": "Rule 6", "L900000001": "Rule 5"})
        self.assertEqual(t["L0005"][1], "Rule 5, with a corrected body.")
        self.assertNotEqual(t["L900000001"][1], "Rule 5, with a corrected body.")
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L900000001")
        self.assertTrue(any("L900000001" in w and "local id" in w for w in res["warnings"]))
        # An old mirror of the library itself is treated the same at its conversion: nothing in it says whose
        # numbers its labels are, so the amended rule is copied in and the old words stay under a local id.
        o = self.db("old.sqlite3")
        o.old_style_sync(_bundle(up))
        store.confirm_claim(o.conn, o.user, {"id": "L0004", "note": "on Rule 5"})
        res = o.sync(_bundle(now), self.root)
        self.assertEqual(self._texts(o)["L0005"], ("Rule 5", "Rule 5, with a corrected body."))
        self.assertEqual(self._texts(o)["L900000001"], ("Rule 5", "Body of Rule 5."))
        self.assertEqual(o.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L900000001")
        self.assertTrue(any("L900000001" in w and "local id" in w for w in res["warnings"]))
        # Once it is a mirror, the next amendment of that rule is followed in place.
        later = [dict(c) for c in now]
        later[3] = dict(later[3], body="Rule 5, corrected again.")
        res = o.sync(_bundle(later), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (1, 0))
        self.assertEqual(self._texts(o)["L0005"], ("Rule 5", "Rule 5, corrected again."))

    def test_a_moved_rule_is_not_taken_for_a_rewritten_one(self):
        """Mirror of a mirror. The two rules after the last gap changed their bodies upstream before this mirror
        learnt the right numbers. Under L0011 the bundle now has the rule this mirror holds as L0010: nothing here
        may be written over with another rule, and the confirmation stays with the rule it was given to."""
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12)]
        d = self.db()
        d.sync(self._mid_mirror(root), self.root)                                        # L0010 = Rule 11, L0011 = Rule 12
        store.confirm_claim(d.conn, d.user, {"id": "L0011", "note": "on Rule 12"})
        now = [dict(c) for c in root]
        now[-2] = dict(now[-2], body="Rule 11, corrected.")
        now[-1] = dict(now[-1], body="Rule 12, corrected.")
        res = d.sync(_bundle(now), self.root)
        t = self._texts(d)
        for c in now:
            self.assertEqual(t[c["id"]], (c["title"], c["body"]), c["id"])
        self.assertEqual(res["claims_updated"], 0)
        conf = d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0]
        self.assertEqual(t[conf], ("Rule 12", "Body of Rule 12."))
        self.assertGreater(int(conf[1:]), BASE)

    def test_force_after_a_refusal_sets_rows_aside_as_the_refusal_says(self):
        shared = [_claim(n, f"Rule {n}") for n in range(1, 21)]
        d = self.db()
        d.sync(_bundle(shared + [_claim(n, f"Ours {n}") for n in range(21, 26)]), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0022", "note": "on Ours 22"})
        theirs = _bundle(shared + [_claim(n, f"Theirs {n}") for n in range(21, 26)])
        with self.assertRaises(ValueError) as cm:
            d.sync(theirs, self.root)
        self.assertIn("are not written over", str(cm.exception))
        res = d.sync(theirs, self.root, mode="mirror", force=True)
        t = d.titles()
        self.assertEqual([t[f"L{n:04d}"] for n in range(21, 26)], [f"Theirs {n}" for n in range(21, 26)])
        self.assertEqual(sorted(v for k, v in t.items() if int(k[1:]) > BASE), [f"Ours {n}" for n in range(21, 26)])
        self.assertEqual(res["claims_updated"], 0)
        conf = d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0]
        self.assertEqual(t[conf], "Ours 22")
        # the same when the bundle names another library
        e = self.db("e.sqlite3")
        e.sync(_bundle([_claim(n, f"A {n}") for n in range(1, 6)], library_id="lib-a"), self.root)
        res = e.sync(_bundle([_claim(n, f"B {n}") for n in range(1, 6)], library_id="lib-b"), self.root, mode="mirror", force=True)
        self.assertEqual(res["claims_updated"], 0)
        self.assertEqual(sorted(e.titles().values()), sorted([f"A {n}" for n in range(1, 6)] + [f"B {n}" for n in range(1, 6)]))

    def test_a_bundle_that_shares_one_id_and_says_something_else_under_it_is_refused(self):
        d = self.db()
        d.sync(_bundle([_claim(n, f"Rule {n}") for n in range(1, 11)]), self.root)
        before = d.dump()
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle([_claim(n, f"Foreign {n}") for n in range(10, 30)]), self.root)
        self.assertIn("only 1 of the 10", str(cm.exception))
        self.assertEqual(d.dump(), before)
        # a mirror of one rule whose upstream rewrote that rule is not such a case
        one = self.db("one.sqlite3")
        one.sync(_bundle([_claim(1, "Only rule")]), self.root)
        self.assertEqual(one.sync(_bundle([dict(_claim(1, "Only rule, anew"), body="New body.")]), self.root)["claims_imported"], 1)
        self.assertEqual(one.titles(), {"L900000001": "Only rule", "L0001": "Only rule, anew"})
        # and rows an earlier sync set aside are not counted among the upstream's: the next rewrite is not refused either
        self.assertEqual(one.sync(_bundle([dict(_claim(1, "Only rule, third"), body="Third body.")]), self.root)["claims_imported"], 1)

    def test_a_new_upstream_claim_this_odl_cannot_store_is_named(self):
        d = self.db()
        d.sync(_bundle([_claim(1, "Rule one")]), self.root)
        with self.assertRaises(store.StoreError) as cm:
            d.sync(_bundle([_claim(1, "Rule one"), dict(_claim(2, "Rule two"), symptoms=["a-symptom-of-the-future"])]), self.root)
        self.assertIn("upstream claim L0002", str(cm.exception))
        self.assertEqual(sorted(d.titles()), ["L0001"])

    def test_the_first_sync_as_a_mirror_names_the_claims_whose_text_it_replaced(self):
        """An old mirror kept no record of what the upstream said, so a row reworded on it cannot be told from a rule
        the upstream changed. A new title or body is kept under a local id; a changed fix is set back and named."""
        three = [_claim(n, f"Rule {n}") for n in (1, 2, 3)]
        d = self.db()
        d.old_style_sync(_bundle(three))
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "body": "My own wording.", "reason": "local"})
        store.amend_claim(d.conn, d.admin, {"id": "L0003", "fix": "My own fix.", "reason": "local"})
        store.record_applied(d.conn, d.user, {"id": "L0002", "target": "unit:demo/app.exe::0x00401000", "verdict": "MATCH"})
        res = d.sync(_bundle(three), self.root)
        t = self._texts(d)
        self.assertEqual((t["L0002"][1], t["L900000001"]), ("Body of Rule 2.", ("Rule 2", "My own wording.")))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM applied_records").fetchone()[0], "L900000001")
        self.assertTrue(any("L900000001" in w and "local id" in w for w in res["warnings"]))
        self.assertEqual(store.get_claim(d.conn, "L0003")["fix"], "")
        self.assertTrue(any("said something else here" in w and "L0003" in w and "revisions" in w for w in res["warnings"]))
        self.assertTrue(any("My own fix." in r["snapshot"] for r in d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = 'L0003'")))
        self.assertEqual(res["lists"]["set_aside"], ["L900000001"])
        self.assertEqual(res["lists"]["updated"], ["L0003"])

    def test_roadmaps_the_export_no_longer_has_are_named(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one"), _roadmap(2, "Plan two")]), self.root)
        res = d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one")]), self.root)
        self.assertTrue(any("roadmap(s) held here are not in this export" in w and "RM002" in w for w in res["warnings"]))

    def test_a_library_that_took_in_a_distilled_board_still_exports_its_name(self):
        lib = self.db("lib.sqlite3")
        store.post_claim(lib.conn, lib.prof, lib.user, {k: v for k, v in _claim(1, "Our own rule").items() if k not in ("id", "labels")})
        board = _bundle([dict(_claim(12, "Board rule"))])
        board["numbering"] = "source"
        lib.sync(board, self.root)
        self.assertEqual(store.export_clean_bundle(lib.conn, lib.prof)["library_id"], store.get_meta(lib.conn, "library_id"))
        self.assertTrue(store.get_meta(lib.conn, "library_id"))

    # ------------------------------------------------------------------ never written over (sixth round)
    # A row is amended only if it shares its title or its body with the upstream's row under its number. Nothing
    # an upstream says about itself (its name, its numbering epoch) makes a row follow a number on trust.

    def _conf_rows(self, d: _Db) -> list[tuple[str, str]]:
        """(note, title of the claim the confirmation is on now)"""
        return [(r["note"], r["title"]) for r in d.conn.execute(
            "SELECT k.note AS note, c.title AS title FROM confirmations k JOIN claims c ON c.id = k.claim_id ORDER BY k.id")]

    def test_a_forced_switch_of_library_leaves_nothing_to_be_written_over_later(self):
        d = self.db()
        d.sync(_bundle([_claim(1, "A 1"), _claim(2, "A 2")], library_id="A"), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "on A 2"})
        d.sync(_bundle([_claim(1, "B 1")], library_id="B"), self.root, mode="mirror", force=True)
        self.assertEqual(d.titles()["L0002"], "A 2")                # B has no L0002 yet: the row waits under its number
        d.sync(_bundle([_claim(1, "B 1"), _claim(2, "B 2")], library_id="B"), self.root)
        t = d.titles()
        self.assertEqual((t["L0001"], t["L0002"]), ("B 1", "B 2"))
        self.assertEqual(sorted(v for k, v in t.items() if k.startswith("L9")), ["A 1", "A 2"])
        self.assertEqual(self._conf_rows(d), [("on A 2", "A 2")])

    def test_a_repost_next_to_a_rewrite_and_an_old_title_on_a_new_rule(self):
        """Between two syncs the upstream retires L0002 and posts it again as L0004, rewrites L0003 outright, and
        gives L0003's old title to a new rule L0005. The row of L0003 must not follow its old title to L0005."""
        three = [_claim(n, f"rule {n}") for n in (1, 2, 3)]
        after = [_claim(1, "rule 1"), dict(_claim(3, "wide"), body="w"), _claim(4, "rule 2"), dict(_claim(5, "rule 3"), body="another")]
        for name, lib in (("named.sqlite3", "lib"), ("noname.sqlite3", "")):
            d = self.db(name)
            d.sync(_bundle(three, library_id=lib), self.root)
            store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "on rule 3"})
            d.sync(_bundle(after, library_id=lib), self.root)
            t = self._texts(d)
            self.assertEqual((t["L0004"][0], t["L0005"]), ("rule 2", ("rule 3", "another")), name)
            # named or not, nothing proves that L0003 is still the same rule: the old row is set aside as it was
            self.assertEqual((t["L0003"], t["L900000001"]), (("wide", "w"), ("rule 3", "Body of rule 3.")))
            self.assertEqual(self._conf_rows(d), [("on rule 3", "rule 3")])
        old = self.db("old.sqlite3")
        old.old_style_sync(_bundle(three))
        store.confirm_claim(old.conn, old.user, {"id": "L0003", "note": "on rule 3"})
        old.sync(_bundle(after), self.root)
        self.assertEqual(self._conf_rows(old), [("on rule 3", "rule 3")])
        self.assertEqual(self._texts(old)["L0005"], ("rule 3", "another"))

    def test_mirror_of_a_mirror_a_row_is_not_amended_into_the_rule_that_moved_to_its_number(self):
        """The middle mirror corrects its numbering; meanwhile the upstream amended rule 4 and retired rule 6. The row
        here that held rule 6 under L0004 must not become rule 4."""
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 4, 6, 7)]
        now = [dict(c) for c in root if c["id"] != "L0006"]
        now[2] = dict(now[2], body="amended")
        for kind in ("mirror", "old"):
            d = self.db(kind + ".sqlite3")
            mid = self._mid_mirror(root, "mid-" + kind + ".sqlite3")
            d.old_style_sync(mid) if kind == "old" else d.sync(mid, self.root)
            self.assertEqual(d.titles()["L0004"], "Rule 6")
            store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on Rule 6"})
            d.sync(_bundle(now, library_id="R"), self.root)
            t = self._texts(d)
            self.assertEqual(t["L0004"], ("Rule 4", "amended"), kind)
            self.assertEqual(self._conf_rows(d), [("on Rule 6", "Rule 6")], kind)
            self.assertIn(("Rule 6", "Body of Rule 6."), list(t.values()), kind)

    def test_mirror_of_a_mirror_rules_that_share_a_title_are_not_taken_for_each_other(self):
        root = [dict(_claim(1, "a"), body="1"), dict(_claim(3, "S"), body="3"), dict(_claim(4, "S"), body="4")]
        d = self.db()
        d.sync(self._mid_mirror(root), self.root)                    # L0002 = (S, 3), L0003 = (S, 4)
        self.assertEqual(self._texts(d)["L0003"], ("S", "4"))
        store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "on S 4"})
        now = [dict(root[0]), dict(root[1], body="3x"), dict(root[2], body="4x")]
        d.sync(_bundle(now), self.root)
        t = self._texts(d)
        self.assertEqual((t["L0003"], t["L0004"]), (("S", "3x"), ("S", "4x")))
        cid = d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0]
        self.assertEqual(t[cid], ("S", "4"))                         # the confirmed row was not written over

    def test_mirror_of_a_mirror_a_leftover_gives_up_its_number_when_the_export_uses_it(self):
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 5)]
        d = self.db()
        d.sync(self._mid_mirror(root), self.root)                    # rule 5 is L0004 here
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on Rule 5"})
        now = [dict(c) for c in root]
        now[3] = dict(now[3], title="Rule 5, rewritten", body="All new.")
        d.sync(_bundle(now, library_id="R"), self.root)
        self.assertEqual(d.titles()["L0004"], "Rule 5")              # the known limit: a leftover under a free number
        for _ in range(2):                                           # the library is known by now; the number comes into use
            d.sync(_bundle(now + [_claim(4, "Rule 4")], library_id="R"), self.root)
            t = self._texts(d)
            self.assertEqual(t["L0004"], ("Rule 4", "Body of Rule 4."))
            self.assertEqual(self._conf_rows(d), [("on Rule 5", "Rule 5")])
            self.assertEqual(len(t), 6)

    def test_mirror_of_a_mirror_retitled_rules_after_the_last_gap(self):
        up = [_claim(n, f"Rule {n}") for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12)]
        d = self.db()
        d.sync(self._mid_mirror(up), self.root)                      # L0010 = Rule 11, L0011 = Rule 12
        store.confirm_claim(d.conn, d.user, {"id": "L0011", "note": "on Rule 12"})
        for both in (False, True):
            now = [dict(c) for c in up]
            now[9] = dict(now[9], title="Rule 11, renamed", **({"body": "New 11."} if both else {}))
            now[10] = dict(now[10], title="Rule 12, renamed", **({"body": "New 12."} if both else {}))
            d.sync(_bundle(now), self.root)
            self.assertEqual(self._conf_rows(d), [("on Rule 12", "Rule 12")])
            self.assertEqual(d.titles()["L0011"], "Rule 11, renamed")

    def test_a_mirror_passes_on_only_what_its_upstream_exports(self):
        """Real exports down a chain. The middle mirror was numbered by an older sync and holds a rule of its own under
        an upstream number; converted, it keeps that row as a leftover but does not export it as the library's."""
        root = [_claim(n, f"Rule {n}") for n in (1, 2, 4)]
        mid = self.db("mid.sqlite3")
        mid.old_style_sync(_bundle(root))                                   # 1, 2, 3 (= rule 4)
        exp = lambda: json.loads(json.dumps(store.export_clean_bundle(mid.conn, mid.prof)))
        down = self.db("down.sqlite3")
        down.sync(exp(), self.root)
        store.confirm_claim(down.conn, down.user, {"id": "L0003", "note": "on Rule 4"})
        mid.sync(_bundle(root + [_claim(3, "Rule 3, back from retirement")], library_id="root"), self.root)
        e = exp()
        self.assertEqual([c["id"] for c in e["claims"]], ["L0001", "L0002", "L0003", "L0004"])
        down.sync(e, self.root)
        t = down.titles()
        self.assertEqual((t["L0003"], t["L0004"]), ("Rule 3, back from retirement", "Rule 4"))
        self.assertEqual(self._conf_rows(down), [("on Rule 4", "Rule 4")])
        # a leftover on the middle one: a row under an upstream number that the upstream's bundle does not have
        mid2 = self.db("mid2.sqlite3")
        mid2.sync(_bundle(root + [_claim(5, "Rule 5")], library_id="root"), self.root)
        mid2.sync(_bundle(root, library_id="root"), self.root)              # rule 5 retired upstream: kept here, not exported
        self.assertIn("L0005", mid2.titles())
        self.assertEqual([c["id"] for c in store.export_clean_bundle(mid2.conn, mid2.prof)["claims"]], ["L0001", "L0002", "L0004"])
        own = store.post_claim(mid2.conn, mid2.prof, mid2.user, {"title": "Mine", "body": "Local.", "sections": [TC]})
        self.assertIn(own["id"], [c["id"] for c in store.export_clean_bundle(mid2.conn, mid2.prof)["claims"]])
        lib = self.db("lib.sqlite3")                                        # a library exports everything it holds
        store.post_claim(lib.conn, lib.prof, lib.user, {"title": "A", "body": "a", "sections": [TC]})
        self.assertEqual(len(store.export_clean_bundle(lib.conn, lib.prof)["claims"]), 1)
        self.assertEqual(store.export_clean_bundle(lib.conn, lib.prof)["numbering_epoch"], "")      # a library never renumbers

    def test_small_things_the_fifth_review_found(self):
        # roadmaps gone from an export that has no roadmaps left are still named
        d = self.db()
        d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one")]), self.root)
        res = d.sync(_bundle(self.GAPPED, []), self.root)
        self.assertTrue(any("RM001" in w for w in res["warnings"]))
        # a claim whose tags alone were set as the upstream has them is not listed among the replaced texts
        o = self.db("old.sqlite3")
        o.old_style_sync(_bundle(self.GAPPED))
        o.conn.execute("UPDATE claims SET symptoms = ? WHERE id = 'L0001'", (json.dumps(["register-swap"]),))
        res = o.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(res["claims_updated"], 1)
        self.assertFalse(any("said something else here" in w for w in res["warnings"]))
        self.assertTrue(any("diff tags" in w for w in res["warnings"]))
        # a library that took in a bundle with ids that are not ODL ids still exports its own name
        lib = self.db("lib.sqlite3")
        store.post_claim(lib.conn, lib.prof, lib.user, {"title": "Mine", "body": "Local.", "sections": [TC]})
        lib.sync(_bundle([dict(_claim(1, "Foreign"), id="42")]), self.root)
        self.assertEqual(store.export_clean_bundle(lib.conn, lib.prof)["library_id"], store.get_meta(lib.conn, "library_id"))

    # ------------------------------------------------------------------ the rule for keeping a number, gate by gate

    THIRTY = [_claim(n, f"Rule {n}") for n in range(1, 31)]
    FOUR_PLANS = [_roadmap(n, f"Plan {n}") for n in range(1, 5)]
    LOCAL_1, LOCAL_2, LOCAL_3 = (f"L{BASE + n}" for n in (1, 2, 3))

    @staticmethod
    def _with(rows: list[dict], an_id: str, **new) -> list[dict]:
        """The same rows, with one of them (a claim or a roadmap) changed."""
        return [dict(r, **new) if r["id"] == an_id else r for r in rows]

    @staticmethod
    def _export(d: _Db) -> dict:
        return json.loads(json.dumps(store.export_clean_bundle(d.conn, d.prof)))

    @staticmethod
    def _seed(d: _Db, title: str = "Seeded rule", body: str = "Seed text.", label: str = "seed-a") -> str:
        """A rule seeded from the repository's files on this database; its id."""
        return store.post_claim(d.conn, d.prof, d.seed_actor, {"title": title, "body": body, "sections": [TC], "team": "seed", "labels": [label]})["id"]

    @staticmethod
    def _aside(d: _Db) -> list[str]:
        return json.loads(store.get_meta(d.conn, "sync_set_aside", "[]"))

    def _named(self, d: _Db, claims: list[dict], plans: list[dict] | None = None, lib: str = "lib", **how) -> dict:
        """A sync from an upstream that names its library."""
        return d.sync(_bundle(claims, plans, library_id=lib), self.root, **how)

    def test_a_rule_missing_from_one_export_and_back_with_a_new_body_is_set_aside(self):
        # After the gap the number is no longer known to be the same rule's, so a shared title is not enough.
        d = self.db()
        self._named(d, self.THIRTY)
        self._named(d, [c for c in self.THIRTY if c["id"] != "L0003"])
        res = self._named(d, self._with(self.THIRTY, "L0003", body="New."))
        self.assertEqual(res["renumbered"]["claims"], {"L0003": self.LOCAL_1})
        self.assertEqual(self._texts(d)["L0003"], ("Rule 3", "New."))

    def test_an_import_database_made_a_mirror_keeps_a_row_only_by_its_exact_text(self):
        d = self.db()
        gapped = self.THIRTY[1:]
        self._named(d, gapped, mode="import")
        res = self._named(d, self._with(gapped, "L0005", body="New."), mode="mirror")
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (0, 1))
        self.assertEqual(self._texts(d)["L0005"], ("Rule 5", "New."))
        self.assertIn(("Rule 5", "Body of Rule 5."), self._texts(d).values())

    def test_a_row_coming_back_from_a_local_id_does_not_count_as_an_upstream_renumbering(self):
        # The upstream takes a rewrite back, so the old row returns to L0003. L0007 is retitled at the same time;
        # a title change is followed by the body, a body change by the title, and both must still work.
        for change in ({"body": "New."}, {"title": "New title"}):
            with self.subTest(change=change):
                d = self.db(f"{next(iter(change))}.sqlite3")
                self._named(d, self.THIRTY)
                self._named(d, self._with(self.THIRTY, "L0003", title="Rewritten", body="All new."))
                res = self._named(d, self._with(self.THIRTY, "L0007", **change))
                self.assertEqual(res["renumbered"]["claims"][self.LOCAL_1], "L0003")
                self.assertEqual(res["claims_updated"], 1)
                self.assertNotIn("L0007", res["renumbered"]["claims"])

    def _mirror_with_a_placed_seed(self) -> _Db:
        """A mirror on which a rule was seeded that the upstream exports afterwards, reworded, as L0040."""
        d = self.db()
        self._named(d, self.THIRTY)
        self.assertEqual(self._seed(d), self.LOCAL_1)
        self._named(d, self.THIRTY + [dict(_claim(40, "Seeded, reworded"), labels=[{"team": "seed", "label": "seed-a"}])])
        self.assertEqual(d.titles()["L0040"], "Seeded, reworded")
        return d

    SEED_ELSEWHERE = dict(_claim(41, "A third rule"), labels=[{"team": "seed", "label": "seed-a"}])

    def test_a_seeded_row_under_an_upstream_number_does_not_follow_its_seed_label(self):
        # The upstream gives L0040 to another rule and the seed label to L0041 in one go.
        d = self._mirror_with_a_placed_seed()
        self._named(d, self.THIRTY + [_claim(40, "Another rule"), self.SEED_ELSEWHERE])
        self.assertEqual((d.titles()[self.LOCAL_2], d.titles()["L0041"]), ("Seeded, reworded", "A third rule"))

    def test_a_seeded_row_set_aside_earlier_does_not_follow_its_seed_label(self):
        d = self._mirror_with_a_placed_seed()
        self._named(d, self.THIRTY + [_claim(40, "Another rule")])
        self.assertEqual(self._aside(d), [self.LOCAL_2])
        self._named(d, self.THIRTY + [_claim(40, "Another rule"), self.SEED_ELSEWHERE])
        self.assertEqual((d.titles()[self.LOCAL_2], d.titles()["L0041"]), ("Seeded, reworded", "A third rule"))

    def test_a_row_set_aside_is_remembered_when_a_later_sync_sets_another_aside(self):
        d = self._mirror_with_a_placed_seed()
        self._named(d, self.THIRTY + [_claim(40, "Another rule")])
        now = self._with(self.THIRTY, "L0003", title="Rewritten", body="All new.") + [_claim(40, "Another rule")]
        self._named(d, now)
        self.assertEqual(self._aside(d), [self.LOCAL_2, self.LOCAL_3])
        self._named(d, now + [self.SEED_ELSEWHERE])
        self.assertEqual((d.titles()[self.LOCAL_2], d.titles()["L0041"]), ("Seeded, reworded", "A third rule"))

    def test_a_row_set_aside_does_not_follow_its_title_to_a_new_rule(self):
        d = self.db()
        self._named(d, self.THIRTY)
        now = self._with(self.THIRTY, "L0003", title="Rewritten", body="All new.")
        self._named(d, now)
        self._named(d, now + [dict(_claim(40, "Rule 3"), body="A new rule under the old title.")])
        t = self._texts(d)
        self.assertEqual((t[self.LOCAL_1], t["L0040"]), (("Rule 3", "Body of Rule 3."), ("Rule 3", "A new rule under the old title.")))

    def test_a_roadmap_set_aside_does_not_follow_its_title_to_a_new_roadmap(self):
        d = self.db()
        self._named(d, self.THIRTY, self.FOUR_PLANS)
        now = [self.FOUR_PLANS[0], dict(_roadmap(9, "Another plan"), id="RM002"), *self.FOUR_PLANS[2:]]
        self._named(d, self.THIRTY, now)
        self.assertEqual(d.roadmap_titles()[f"RM{BASE + 1}"], "Plan 2")
        self._named(d, self.THIRTY, now + [_roadmap(8, "Plan 2")])            # the old title, other targets
        self.assertEqual((d.roadmap_titles()[f"RM{BASE + 1}"], d.roadmap_titles()["RM008"]), ("Plan 2", "Plan 2"))

    def test_an_import_database_made_a_mirror_keeps_a_roadmap_only_by_its_exact_content(self):
        d = self.db()
        self._named(d, self.THIRTY, self.FOUR_PLANS, mode="import")
        now = [dict(_roadmap(8, "Plan 1"), id="RM001"), *self.FOUR_PLANS[1:]]      # same title, other targets
        self._named(d, self.THIRTY, now, mode="mirror")
        self.assertEqual(d.roadmap_titles()[f"RM{BASE + 1}"], "Plan 1")
        self.assertEqual([t["target"] for t in store.get_roadmap(d.conn, "RM001")["targets"]], ["0x00400800"])

    def test_a_mirror_exports_its_own_roadmaps_and_not_those_gone_upstream(self):
        d = self.db()
        self._named(d, self.THIRTY, self.FOUR_PLANS)
        self._named(d, self.THIRTY, self.FOUR_PLANS[:3])
        mine = store.create_roadmap(d.conn, d.user, {"title": "Mine", "section": TC})["id"]
        self.assertEqual({r["id"] for r in self._export(d)["roadmaps"]}, {"RM001", "RM002", "RM003", mine})

    def test_a_roadmap_missing_from_one_export_and_back_renamed_is_set_aside(self):
        d = self.db()
        self._named(d, self.THIRTY, self.FOUR_PLANS)
        self._named(d, self.THIRTY, self.FOUR_PLANS[:3])
        self._named(d, self.THIRTY, self._with(self.FOUR_PLANS, "RM004", title="Renamed"))
        self.assertEqual((d.roadmap_titles()["RM004"], d.roadmap_titles()[f"RM{BASE + 1}"]), ("Renamed", "Plan 4"))

    def test_a_forced_switch_of_library_keeps_a_number_only_for_the_exact_text(self):
        # Without --force a new body under a known title is followed in place. From another library it is not, for a
        # roadmap's targets as little as for a claim's body.
        d = self.db()
        self._named(d, self.THIRTY, self.FOUR_PLANS)
        self._named(d, self._with(self.THIRTY, "L0005", body="New."), self._with(self.FOUR_PLANS, "RM002", title="Renamed"),
                    lib="other", mode="mirror", force=True)
        self.assertEqual(self._texts(d)[self.LOCAL_1], ("Rule 5", "Body of Rule 5."))
        self.assertEqual(self._texts(d)["L0005"], ("Rule 5", "New."))
        self.assertEqual((d.roadmap_titles()["RM002"], d.roadmap_titles()[f"RM{BASE + 1}"]), ("Renamed", "Plan 2"))

    def test_a_forced_switch_of_library_sets_a_locally_rewritten_row_aside(self):
        # The other library says under L0005 what the last sync said there; that shows nothing about this row.
        d = self.db()
        self._named(d, self.THIRTY)
        store.amend_claim(d.conn, d.admin, {"id": "L0005", "title": "Mine", "body": "Mine.", "reason": "local"})
        self._named(d, self.THIRTY, lib="other", mode="mirror", force=True)
        self.assertEqual((d.titles()[self.LOCAL_1], d.titles()["L0005"]), ("Mine", "Rule 5"))

    def test_an_import_database_forced_to_mirror_another_library_keeps_no_number_on_trust(self):
        # Rows whose number the bundle does not have get local ids as well.
        d = self.db()
        self._named(d, self.THIRTY[:12], mode="import")
        self._named(d, [_claim(n, f"Theirs {n}") for n in range(1, 5)], mode="mirror", force=True)
        t = d.titles()
        self.assertEqual({k: v for k, v in t.items() if int(k[1:]) <= BASE}, {f"L{n:04d}": f"Theirs {n}" for n in range(1, 5)})
        self.assertEqual(sorted(v for k, v in t.items() if int(k[1:]) > BASE), sorted(f"Rule {n}" for n in range(1, 13)))

    def test_a_row_rewritten_on_the_mirror_keeps_its_number_while_the_upstream_is_unchanged(self):
        d = self.db()
        self._named(d, self.THIRTY)
        store.amend_claim(d.conn, d.admin, {"id": "L0005", "title": "Mine", "body": "Mine.", "reason": "local"})
        res = self._named(d, self.THIRTY)
        self.assertEqual((d.titles()["L0005"], res["renumbered"]["claims"]), ("Mine", {}))

    def test_a_title_two_rows_here_share_does_not_identify_either(self):
        d = self.db()
        self._named(d, self._with(self.THIRTY, "L0006", title="Rule 5"))
        # L0006 has a title of its own upstream by now, so in the bundle "Rule 5" is unique; here it is not.
        self._named(d, self._with(self.THIRTY, "L0005", body="New."))
        self.assertEqual(self._texts(d)[self.LOCAL_1], ("Rule 5", "Body of Rule 5."))
        self.assertEqual(self._texts(d)["L0005"], ("Rule 5", "New."))

    def test_a_title_two_rules_of_the_bundle_share_does_not_identify_either(self):
        d = self.db()
        self._named(d, self.THIRTY)
        self._named(d, self._with(self.THIRTY, "L0005", body="New.") + [dict(_claim(40, "Rule 5"), body="Another rule.")])
        self.assertEqual(self._texts(d)[self.LOCAL_1], ("Rule 5", "Body of Rule 5."))

    def test_no_claim_is_placed_by_its_title(self):
        """A seeded rule with the title of an upstream rule and other words: the upstream may have given that title to
        another rule, so the seeded row is not amended into it. With the export's seed label it is the same rule."""
        for labelled in (False, True):
            with self.subTest(labelled=labelled):
                d = self.db(f"t{int(labelled)}.sqlite3")
                mine = self._seed(d, "Rule 5", "Older words.")
                store.confirm_claim(d.conn, d.user, {"id": mine, "note": "on the older words"})
                rows = self._with(self.THIRTY, "L0005", labels=[{"team": "seed", "label": "seed-a"}]) if labelled else self.THIRTY
                res = self._named(d, rows, mode="mirror")
                t = self._texts(d)
                self.assertEqual(t["L0005"], ("Rule 5", "Body of Rule 5."))
                self.assertEqual(len(t), 30 if labelled else 31)
                self.assertFalse(any("title alone" in w for w in res["warnings"]))
                where = d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0]
                self.assertEqual(where, "L0005" if labelled else self.LOCAL_1)
                if not labelled:
                    self.assertEqual(t[self.LOCAL_1], ("Rule 5", "Older words."))
                d.close()

    # ------------------------------------------------------------------ never written over (seventh round)

    def test_two_upstream_roadmaps_that_say_the_same_both_keep_their_numbers(self):
        d = self.db()
        plans = [_roadmap(1, "Port zlib"), dict(_roadmap(1, "Port zlib"), id="RM002"), _roadmap(3, "Other plan")]
        self.assertEqual(self._named(d, self.GAPPED, plans)["roadmaps_imported"], 3)
        store.submit_rubric_review(d.conn, d.prof, d.user, {"target": "0x00400100", "roadmap_id": "RM001", "verdict": "ai-approved", "summary": "fine"})
        for _ in range(2):
            res = self._named(d, self.GAPPED, plans)
            self.assertEqual((res["roadmaps_imported"], res["renumbered"]["roadmaps"]), (0, {}))
            self.assertEqual(d.roadmap_titles(), {"RM001": "Port zlib", "RM002": "Port zlib", "RM003": "Other plan"})
            self.assertEqual(d.conn.execute("SELECT roadmap_id FROM rubric_reviews").fetchone()[0], "RM001")

    def test_two_upstream_claims_that_say_the_same_both_keep_their_numbers(self):
        d = self.db()
        twins = [_claim(1, "Same rule"), dict(_claim(2, "Same rule")), _claim(3, "Rule 3"), _claim(4, "Rule 4")]
        d.sync(_bundle(twins), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0001", "note": "on L0001"})
        now = self._with(twins, "L0001", fix="Do this.")
        res = d.sync(_bundle(now), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["renumbered"]["claims"]), (1, 0, {}))
        self.assertEqual([store.get_claim(d.conn, i)["fix"] for i in ("L0001", "L0002")], ["Do this.", ""])
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0001")
        self.assertEqual(d.sync(_bundle(now), self.root)["claims_updated"], 0)

    def test_a_row_retired_under_a_local_id_stays_there_when_the_upstream_takes_its_rewrite_back(self):
        for how in ("retired", "superseded"):
            with self.subTest(how=how):
                d = self.db(f"{how}.sqlite3")
                self._named(d, self.GAPPED)
                self._named(d, self._with(self.GAPPED, "L0004", title="Rewritten", body="All new."))
                if how == "retired":
                    store.retire_claim(d.conn, d.admin, {"id": self.LOCAL_1, "reason": "stale copy"})
                else:      # no call sets this status today; the database allows it
                    d.conn.execute("UPDATE claims SET status = 'superseded' WHERE id = ?", (self.LOCAL_1,))
                self._named(d, self.GAPPED)
                rows = {r["id"]: (r["title"], r["status"]) for r in d.conn.execute("SELECT id, title, status FROM claims")}
                self.assertEqual(rows[self.LOCAL_1], ("Rule four", how))
                self.assertEqual(rows["L0004"][0], "Rule four")
                self.assertNotIn(rows["L0004"][1], ("retired", "superseded"))
                self.assertIn("L0004", [c["id"] for c in self._export(d)["claims"]])

    def test_a_seeded_rule_retired_on_the_mirror_stays_retired_when_the_upstream_exports_it(self):
        d = self.db()
        self._named(d, self.GAPPED)
        store.retire_claim(d.conn, d.admin, {"id": self._seed(d), "reason": "not for us"})
        bundle = self.GAPPED + [dict(_claim(6, "Seeded rule, reworded"), labels=[{"team": "seed", "label": "seed-a"}])]
        res = self._named(d, bundle)
        self.assertEqual((res["claims_imported"], res["renumbered"]["claims"]), (1, {}))
        rows = {r["id"]: (r["title"], r["status"]) for r in d.conn.execute("SELECT id, title, status FROM claims")}
        self.assertEqual(rows[self.LOCAL_1], ("Seeded rule", "retired"))
        self.assertEqual(rows["L0006"], ("Seeded rule, reworded", "proposed"))
        after = d.dump()
        for _ in range(2):
            self._named(d, bundle)
            self.assertEqual(d.dump(), after)

    def test_a_bundle_with_nothing_a_mirror_can_hold_changes_nothing(self):
        board = dict(_bundle([_claim(1, "Board rule"), _claim(2, "Another")], [_roadmap(7, "Board plan")]), numbering="source")
        foreign = _bundle([dict(_claim(1, "Foreign"), id="B-17")])
        d = self.db()
        self._named(d, self.GAPPED, self.PLANS)
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on rule four"})

        def state() -> tuple:
            return (d.dump(), dict(self._export(d), exported_at=""),
                    store.get_meta(d.conn, "sync_upstream"), store.get_meta(d.conn, "sync_inline_claims"))

        before = state()
        self.assertEqual([c["id"] for c in before[1]["claims"]], [c["id"] for c in self.GAPPED])
        for name, bundle in (("board", board), ("foreign ids", foreign), ("empty", _bundle([])), ("empty, named", _bundle([], library_id="lib"))):
            with self.subTest(bundle=name):
                f = self.root / f"other-{len(name)}.json"      # another source, which must not be noted as the upstream
                f.write_text(json.dumps(bundle), encoding="utf-8")
                res = importers.sync_from_upstream(d.conn, d.prof, str(f), d.sync_actor)
                self.assertEqual((res["mode"], res["claims_imported"], res["roadmaps_imported"]), ("mirror", 0, 0))
                self.assertTrue(any("nothing was changed" in w for w in res["warnings"]))
                self.assertEqual(state(), before)
        # The mirror still knows which numbers the upstream's last export had, so an amendment is followed in place.
        res = self._named(d, self._with(self.GAPPED, "L0004", body="A better body."), self.PLANS)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (1, 0))
        self.assertEqual(self._texts(d)["L0004"], ("Rule four", "A better body."))
        self.assertEqual(self._conf_rows(d), [("on rule four", "Rule four")])

    def test_seed_labels_are_written_by_seeding_and_sync_alone(self):
        d = self.db()
        for actor in (d.user, d.admin):
            for team in ("seed", " Seed "):
                with self.assertRaises(store.StoreError) as cm:
                    store.post_claim(d.conn, d.prof, actor, {"title": "Forged", "body": "b", "sections": [TC], "team": team, "labels": ["seed-x"]})
                self.assertEqual(cm.exception.status, 400)
        self.assertEqual(d.titles(), {})
        seeded = self._seed(d)
        self.assertEqual(store.resolve_claim_id(d.conn, "seed:seed-a"), seeded)
        # Sync copies the seed labels the upstream's claims carry, and may write them itself.
        store.post_claim(d.conn, d.prof, d.sync_actor, {"title": "By sync", "body": "b", "sections": [TC], "team": "seed", "labels": ["seed-b"]}, from_sync=True)
        self.assertEqual(store.resolve_claim_id(d.conn, "seed:seed-b"), "L0002")
        m = self.db("m.sqlite3")
        m.sync(_bundle(self._with(self.GAPPED, "L0004", labels=[{"team": "seed", "label": "seed-c"}])), self.root)
        self.assertEqual(store.resolve_claim_id(m.conn, "seed:seed-c"), "L0004")

    def test_a_copy_of_the_librarys_file_does_not_lose_its_own_rows_to_rows_of_the_same_title(self):
        up = self.db("up.sqlite3")
        for n in (1, 2, 3):
            store.post_claim(up.conn, up.prof, up.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        dst = sqlite3.connect(str(self.root / "copy.sqlite3"))
        up.conn.backup(dst)
        dst.close()
        d = self.db("copy.sqlite3")
        # Both sides go on by themselves and use the same next number for a row of the same title.
        for lib, words, target in ((d, "Found on the copy.", "0x00401000"), (up, "The library's own words.", "0x00999000")):
            c = store.post_claim(lib.conn, lib.prof, lib.user, {"title": "Loop counter", "body": words, "sections": [TC]})
            rm = store.create_roadmap(lib.conn, lib.user, {"title": "Port zlib", "section": TC, "targets": [target], "spec_md": words})
            self.assertEqual((c["id"], rm["id"]), ("L0004", "RM001"))
        store.confirm_claim(d.conn, d.admin, {"id": "L0004", "note": "on the copy's rule"})
        store.submit_rubric_review(d.conn, d.prof, d.user, {"target": "0x00401000", "roadmap_id": "RM001", "verdict": "ai-approved"})
        res = d.sync(self._export(up), self.root, mode="mirror", force=True)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["roadmaps_imported"]), (0, 1, 1))
        t = self._texts(d)
        self.assertEqual(t["L0004"], ("Loop counter", "The library's own words."))
        self.assertEqual(t[self.LOCAL_1], ("Loop counter", "Found on the copy."))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], self.LOCAL_1)
        self.assertEqual(store.get_roadmap(d.conn, "RM001")["spec_md"], "The library's own words.")
        self.assertEqual(store.get_roadmap(d.conn, f"RM{BASE + 1}")["spec_md"], "Found on the copy.")
        self.assertEqual(d.conn.execute("SELECT roadmap_id FROM rubric_reviews").fetchone()[0], f"RM{BASE + 1}")

    def test_rows_rewritten_on_the_mirror_do_not_make_the_upstream_look_like_another_library(self):
        d = self.db()
        d.sync(_bundle(self.THIRTY), self.root)
        for n in (3, 4):
            store.amend_claim(d.conn, d.admin, {"id": f"L{n:04d}", "title": f"Mine {n}", "body": f"My body {n}.", "reason": "local"})
        for bundle in (self.THIRTY, self.THIRTY + [_claim(31, "Rule 31")]):
            res = d.sync(_bundle(bundle), self.root)
            self.assertEqual((res["claims_updated"], res["renumbered"]["claims"]), (0, {}))
        self.assertEqual((d.titles()["L0003"], d.titles()["L0004"], d.titles()["L0031"]), ("Mine 3", "Mine 4", "Rule 31"))

    def test_a_repost_with_amendments_beside_it_does_not_look_like_another_library(self):
        for n, k in ((30, 2), (60, 4)):
            with self.subTest(rules=n, amended=k):
                rules = [_claim(i, f"Rule {i}") for i in range(1, n + 1)]
                d = self.db(f"{n}.sqlite3")
                d.sync(_bundle(rules), self.root)
                now = rules[1:] + [dict(rules[0], id=f"L{n + 1:04d}")]
                amended = [f"L{i:04d}" for i in range(5, 5 + k)]
                for i in amended:
                    now = self._with(now, i, body="Amended.")
                res = d.sync(_bundle(now), self.root)
                # A row moved between numbers, so a shared title proves nothing in this sync: these are set aside.
                self.assertEqual(res["renumbered"]["claims"], {"L0001": f"L{n + 1:04d}", **{i: f"L{BASE + j}" for j, i in enumerate(amended, 1)}})
                self.assertEqual([self._texts(d)[i][1] for i in amended], ["Amended."] * k)

    def test_the_refusal_names_ids_this_database_holds(self):
        # An old mirror of L0011..L0020 calls them L0001..L0010; its owner can only look up those.
        d = self.db()
        d.old_style_sync(_bundle([_claim(n, f"Rule {n}") for n in range(11, 21)]))
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle([_claim(n, f"Theirs {n}") for n in range(11, 21)]), self.root)
        named = re.findall(r"\bL\d{4,}\b", str(cm.exception))
        self.assertEqual(len(named), 3)
        self.assertLessEqual(set(named), set(d.titles()))

    def test_a_retired_rule_does_not_hide_the_rule_that_took_over_its_title(self):
        d = self.db()
        eight = [_claim(n, f"Rule {n}") for n in range(1, 8)]
        d.sync(_bundle(eight), self.root)
        now = [c for c in eight if c["id"] != "L0003"] + [dict(_claim(8, "Rule 3"), body="Corrected.")]
        d.sync(_bundle(now), self.root)
        self.assertEqual((d.titles()["L0003"], d.titles()["L0008"]), ("Rule 3", "Rule 3"))      # the retired one is kept
        store.confirm_claim(d.conn, d.user, {"id": "L0008", "note": "on the new one"})
        res = d.sync(_bundle(self._with(now, "L0008", body="Corrected again.")), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["renumbered"]["claims"]), (1, 0, {}))
        self.assertEqual(self._texts(d)["L0008"], ("Rule 3", "Corrected again."))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0008")

    def test_a_label_goes_to_the_upstreams_rule_when_the_row_that_had_it_is_set_aside(self):
        labels = [{"team": "teamx", "label": "x3"}, {"team": "seed", "label": "seed-3"}]
        d = self.db()
        labelled = self._with(self.GAPPED, "L0004", labels=labels)
        self._named(d, labelled)
        self.assertEqual(store.resolve_claim_id(d.conn, "teamx:x3"), "L0004")
        res = self._named(d, self._with(labelled, "L0004", title="Rewritten", body="All new."))
        self.assertEqual(d.titles()[self.LOCAL_1], "Rule four")
        for ref in ("teamx:x3", "seed:seed-3"):
            self.assertEqual(store.resolve_claim_id(d.conn, ref), "L0004", ref)
        self.assertFalse(any("were not copied" in w for w in res["warnings"]))
        for stmt in ("UPDATE claim_labels SET label = 'x'", "DELETE FROM claim_labels"):      # the guards are back
            with self.assertRaises(sqlite3.IntegrityError):
                d.conn.execute(stmt)

    def test_a_label_left_on_a_row_set_aside_earlier_goes_to_the_upstreams_rule_later(self):
        d = self.db()
        self._named(d, self._with(self.GAPPED, "L0004", labels=[{"team": "teamx", "label": "x3"}]))
        now = self._with(self.GAPPED, "L0004", title="Rewritten", body="All new.")
        self._named(d, now)                                             # this export gives the rule no label
        self.assertEqual(store.resolve_claim_id(d.conn, "teamx:x3"), self.LOCAL_1)
        self._named(d, self._with(now, "L0004", labels=[{"team": "teamx", "label": "x3"}]))
        self.assertEqual(store.resolve_claim_id(d.conn, "teamx:x3"), "L0004")

    def test_a_label_another_claim_holds_is_left_there_and_named(self):
        d = self.db()
        label = [{"team": "teamx", "label": "x1"}]
        self._named(d, self._with(self.GAPPED, "L0001", labels=label))
        res = self._named(d, self._with(self.GAPPED, "L0002", labels=label))
        self.assertEqual(store.resolve_claim_id(d.conn, "teamx:x1"), "L0001")
        self.assertTrue(any("teamx:x1 (on L0001)" in w and "not copied" in w for w in res["warnings"]), res["warnings"])

    def test_a_local_number_is_not_given_out_again_after_its_row_went_back_upstream(self):
        rewritten = self._with(self.GAPPED, "L0004", title="Rewritten", body="All new.")
        plans = [_roadmap(1, "Plan one"), _roadmap(2, "Plan two")]
        other_plan = [dict(_roadmap(9, "Another plan"), id="RM001"), plans[1]]
        reposted = rewritten + [dict(self.GAPPED[2], id="L0006")]                # the old texts, under new numbers
        plans_reposted = other_plan + [dict(plans[0], id="RM003")]
        for then in ("post", "set aside"):
            with self.subTest(then=then):
                d = self.db(f"{then}.sqlite3")
                self._named(d, self.GAPPED, plans)
                self._named(d, rewritten, other_plan)
                self.assertEqual(self._aside(d), [self.LOCAL_1])
                res = self._named(d, reposted, plans_reposted)
                self.assertEqual(res["renumbered"], {"claims": {self.LOCAL_1: "L0006"}, "roadmaps": {f"RM{BASE + 1}": "RM003"}})
                self.assertEqual(self._aside(d), [])                             # the row is the upstream's again
                self.assertEqual((store.get_meta(d.conn, "local_high_claims"), store.get_meta(d.conn, "local_high_roadmaps")), (str(BASE + 1),) * 2)
                if then == "post":
                    new = store.post_claim(d.conn, d.prof, d.user, {"title": "Mine", "body": "b", "sections": [TC]})["id"]
                    new_rm = store.create_roadmap(d.conn, d.user, {"title": "Mine", "section": TC})["id"]
                else:
                    res = self._named(d, self._with(reposted, "L0001", title="Rewritten too", body="New as well."),
                                      [*plans_reposted[:1], dict(_roadmap(8, "A third plan"), id="RM002"), plans_reposted[2]])
                    new, new_rm = res["renumbered"]["claims"]["L0001"], res["renumbered"]["roadmaps"]["RM002"]
                    self.assertEqual(self._aside(d), [self.LOCAL_2])
                self.assertEqual((new, new_rm), (self.LOCAL_2, f"RM{BASE + 2}"))

    def test_the_list_of_rows_set_aside_holds_only_local_ids_that_exist(self):
        d = self.db()
        rewritten = self._with(self.GAPPED, "L0004", title="Rewritten", body="All new.")
        for bundle, aside in ((self.GAPPED, []), (rewritten, [self.LOCAL_1]), (self.GAPPED, [self.LOCAL_2]), (rewritten, [self.LOCAL_3])):
            self._named(d, bundle)
            self.assertEqual(self._aside(d), aside)
            self.assertLessEqual(set(aside), set(d.titles()))
        # A rule seeded afterwards gets a number no other row ever had, so its seed label still places it.
        late = self._seed(d)
        self.assertEqual(late, f"L{BASE + 4}")
        res = self._named(d, rewritten + [dict(_claim(6, "Seeded, reworded"), labels=[{"team": "seed", "label": "seed-a"}])])
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({late: "L0006"}, 0))
        self.assertEqual(d.titles()["L0006"], "Seeded, reworded")

    def test_a_mirror_does_not_pass_on_the_rows_it_set_aside(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "Mine", "body": "b", "sections": [TC]})["id"]
        self._named(d, self._with(self.GAPPED, "L0004", title="Rewritten", body="All new."))
        self.assertEqual(self._aside(d), [self.LOCAL_2])
        self.assertEqual([c["id"] for c in self._export(d)["claims"]], ["L0001", "L0002", "L0004", "L0005", mine])

    def test_the_numbering_epoch_changes_when_and_only_when_a_sync_changed_ids(self):
        lib = self.db("lib.sqlite3")
        store.post_claim(lib.conn, lib.prof, lib.user, {"title": "A", "body": "a", "sections": [TC]})
        self.assertEqual(self._export(lib)["numbering_epoch"], "")
        d = self.db()
        plans = [_roadmap(1, "Plan one")]
        self._named(d, self.GAPPED, plans)
        fresh = self._export(d)["numbering_epoch"]
        amended = self._with(self.GAPPED, "L0002", body="A better body.")
        self._named(d, amended + [_claim(6, "Rule six")], plans)                 # text and new rows: no id changed
        self.assertEqual(self._export(d)["numbering_epoch"], fresh)
        self._named(d, self._with(amended, "L0004", title="Rewritten", body="All new."), plans)
        by_claim = self._export(d)["numbering_epoch"]
        self.assertNotEqual(by_claim, fresh)
        self._named(d, self._with(amended, "L0004", title="Rewritten", body="All new."), [dict(_roadmap(9, "Another plan"), id="RM001")])
        by_roadmap = self._export(d)["numbering_epoch"]
        self.assertNotIn(by_roadmap, (fresh, by_claim))
        # A mirror of this mirror passes the change on, though none of its own ids changed.
        e = self.db("e.sqlite3")
        e.sync(self._export(d), self.root)
        self.assertEqual(self._export(e)["numbering_epoch"], by_roadmap)

    def _chain(self) -> tuple[_Db, _Db, list[dict]]:
        """upstream -> a middle mirror an old sync numbered itself -> D, made from the middle's real export."""
        up = [_claim(n, f"Rule {n}") for n in range(1, 41)] + [dict(_claim(42, "X"), body="b2"), dict(_claim(44, "T"), body="b3")]
        mid = self.db("mid.sqlite3")
        mid.old_style_sync(_bundle(up))
        d = self.db()
        d.sync(self._export(mid), self.root)
        self.assertEqual(self._texts(d)["L0042"], ("T", "b3"))                   # the upstream's L0044
        store.confirm_claim(d.conn, d.user, {"id": "L0042", "note": "on T, b3"})
        return mid, d, up

    def test_a_middle_mirror_that_converts_does_not_have_a_confirmed_row_amended_into_another_rule(self):
        mid, d, up = self._chain()
        # L0042 takes the title that L0044 gives up; the middle one learns the upstream's numbers in the same sync.
        now = self._with(self._with(up, "L0042", title="T", body="b2x"), "L0044", title="T9", body="b3x")
        before = self._export(mid)["numbering_epoch"]
        mid.sync(_bundle(now), self.root)
        self.assertNotEqual(self._export(mid)["numbering_epoch"], before)
        res = d.sync(self._export(mid), self.root)
        t = self._texts(d)
        self.assertEqual((t["L0042"], t["L0044"]), (("T", "b2x"), ("T9", "b3x")))
        self.assertEqual(res["claims_updated"], 0)
        cid = d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0]
        self.assertGreater(int(cid[1:]), BASE)
        self.assertEqual(t[cid], ("T", "b3"))

    def test_a_middle_mirror_whose_numbering_stands_has_its_amendments_followed_in_place(self):
        mid, d, up = self._chain()
        mid.sync(_bundle(up), self.root)                                         # the middle converts, D follows it
        d.sync(self._export(mid), self.root)
        self.assertEqual(self._texts(d)["L0044"], ("T", "b3"))
        mid.sync(_bundle(self._with(up, "L0044", body="b3x")), self.root)
        res = d.sync(self._export(mid), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["renumbered"]["claims"]), (1, 0, {}))
        self.assertEqual(self._texts(d)["L0044"], ("T", "b3x"))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0044")

    def test_a_changed_numbering_epoch_alone_makes_a_mirror_go_by_exact_text_for_one_sync(self):
        d = self.db()
        plans = [_roadmap(1, "Plan one"), _roadmap(2, "Plan two")]
        d.sync(dict(_bundle(self.GAPPED, plans), numbering_epoch="one"), self.root)
        now = self._with(self.GAPPED, "L0004", body="Amended.")
        d.sync(dict(_bundle(now, self._with(plans, "RM002", title="Renamed")), numbering_epoch="two"), self.root)
        self.assertEqual(self._texts(d)[self.LOCAL_1], ("Rule four", "Body of Rule four."))
        self.assertEqual(d.roadmap_titles()[f"RM{BASE + 1}"], "Plan two")
        # The new epoch is known from here on.
        res = d.sync(dict(_bundle(self._with(now, "L0004", body="Amended again."), self._with(plans, "RM002", title="Renamed")), numbering_epoch="two"), self.root)
        self.assertEqual((res["claims_updated"], res["renumbered"]["claims"]), (1, {}))

    def test_a_row_that_was_retired_here_is_named_apart_when_it_is_set_aside(self):
        d = self.db()
        self._named(d, self.GAPPED)
        store.retire_claim(d.conn, d.admin, {"id": "L0004", "reason": "wrong here"})
        now = self._with(self._with(self.GAPPED, "L0004", title="Rewritten", body="All new."), "L0002", title="Also", body="Also new.")
        res = self._named(d, now)
        self.assertEqual({d.titles()[self.LOCAL_1], d.titles()[self.LOCAL_2]}, {"Rule two", "Rule four"})
        retired = res["renumbered"]["claims"]["L0004"]
        said = [w for w in res["warnings"] if "had been retired here" in w]
        self.assertEqual(len(said), 1)
        self.assertIn(retired, said[0])
        self.assertNotIn(res["renumbered"]["claims"]["L0002"], said[0])          # that one had not been retired
        self.assertEqual(store.get_claim(d.conn, retired)["status"], "retired")
        self.assertEqual(store.get_claim(d.conn, "L0004")["status"], "proposed")

    def test_a_retired_row_set_aside_with_nothing_in_its_place_is_not_said_to_be_active_again(self):
        d = self.db()
        self._named(d, self.GAPPED, mode="import")
        store.retire_claim(d.conn, d.admin, {"id": "L0004", "reason": "wrong here"})      # the upstream's L0005
        res = self._named(d, self.GAPPED[:3], mode="mirror")
        self.assertEqual(res["renumbered"]["claims"]["L0004"], self.LOCAL_1)
        self.assertFalse(any("had been retired here" in w for w in res["warnings"]))

    # ------------------------------------------------------------------ which of several rows with one text

    def test_a_title_is_shared_by_a_rule_until_the_export_after_its_retirement(self):
        """L0003 and L0008 have one title here. In the sync in which L0003 goes, the title does not say which of the
        two an amended L0008 is; that holds for a mirror and for an old mirror being converted."""
        rules = [_claim(n, f"Rule {n}") for n in range(1, 8)] + [dict(_claim(8, "Rule 3"), body="Corrected.")]
        now = self._with(rules[:2] + rules[3:], "L0008", body="Corrected again.")
        for style in ("mirror", "old"):
            with self.subTest(style=style):
                d = self.db(f"{style}.sqlite3")
                d.sync(_bundle(rules), self.root) if style == "mirror" else d.old_style_sync(_bundle(rules))
                d.sync(_bundle(now), self.root)
                t = self._texts(d)
                self.assertEqual((t["L0008"][1], t[self.LOCAL_1]), ("Corrected again.", ("Rule 3", "Corrected.")))

    def test_a_row_whose_number_the_export_uses_again_counts_among_those_that_share_a_title(self):
        rules = [_claim(n, f"Rule {n}") for n in range(1, 8)]
        without = [c for c in rules if c["id"] != "L0003"] + [dict(_claim(8, "Rule 3"), body="Corrected.")]
        d = self.db()
        self._named(d, rules)
        self._named(d, without)
        # L0003 comes back as something else while L0008 is amended: two rows here have the title "Rule 3".
        self._named(d, self._with(without, "L0008", body="Corrected again.") + [dict(_claim(3, "Back"), body="All new.")])
        aside = {self._texts(d)[i] for i in self._aside(d)}
        self.assertEqual(aside, {("Rule 3", "Body of Rule 3."), ("Rule 3", "Corrected.")})

    def test_a_rule_held_twice_and_posted_again_once_moves_neither_row(self):
        twins = [_claim(1, "Same rule"), dict(_claim(2, "Same rule")), *self.GAPPED[2:]]
        d = self.db()
        self._named(d, twins)
        res = self._named(d, twins[2:] + [_claim(9, "Same rule")])
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({}, 1))
        self.assertEqual({i for i, t in d.titles().items() if t == "Same rule"}, {"L0001", "L0002", "L0009"})

    def test_a_rule_posted_again_twice_does_not_move_the_row(self):
        d = self.db()
        self._named(d, self.GAPPED)
        res = self._named(d, self.GAPPED[1:] + [dict(self.GAPPED[0], id="L0007"), dict(self.GAPPED[0], id="L0008")])
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({}, 2))
        self.assertEqual(d.titles()["L0001"], "Rule one")

    def test_a_rule_posted_on_a_mirror_keeps_its_local_id_when_the_upstream_says_the_same(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "Rule six", "body": "Body of Rule six.", "sections": [TC]})["id"]
        res = self._named(d, self.GAPPED + [_claim(6, "Rule six")])
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({}, 1))
        self.assertEqual((d.titles()[mine], d.titles()["L0006"]), ("Rule six", "Rule six"))

    def test_a_seeded_row_is_preferred_to_the_owners_copy_of_the_same_rule(self):
        d = self.db()
        store.post_claim(d.conn, d.prof, d.user, {"title": "Rule four", "body": "Body of Rule four.", "sections": [TC]})
        self.assertEqual(self._seed(d, "Rule four", "Body of Rule four."), "L0002")
        res = self._named(d, self.GAPPED, mode="mirror")
        self.assertEqual(res["renumbered"]["claims"], {"L0001": self.LOCAL_1, "L0002": "L0004"})

    def test_roadmaps_without_targets_do_not_share_anything_by_that(self):
        d = self.db()
        self._named(d, self.GAPPED, [dict(_roadmap(1, "Plan one"), targets=[])])
        self._named(d, self.GAPPED, [dict(_roadmap(1, "Another plan"), targets=[])])
        self.assertEqual(d.roadmap_titles(), {"RM001": "Another plan", f"RM{BASE + 1}": "Plan one"})

    def test_a_number_goes_to_the_row_with_the_exact_text_not_to_the_holder_with_the_same_title(self):
        d = self.db()
        self._named(d, self.GAPPED)
        four = self.GAPPED[2]
        for words in ({"title": "Rewritten", "body": "All new."}, {"title": four["title"], "body": "All new."}):
            self._named(d, self._with(self.GAPPED, "L0004", **words))            # set aside, then amended in place
        self.assertEqual(self._texts(d)["L0004"], ("Rule four", "All new."))
        self._named(d, self.GAPPED)                                              # the first text again
        t = self._texts(d)
        self.assertEqual((t["L0004"], t[self.LOCAL_2]), (("Rule four", "Body of Rule four."), ("Rule four", "All new.")))
        self.assertNotIn(self.LOCAL_1, t)

    def test_two_old_labels_for_one_absent_number_leave_it_to_the_first_row(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        for title, label in (("Gone", "up-l0009"), ("Gone too", "up-l9")):       # the second is a malformed old label
            store.post_claim(d.conn, d.prof, d.sync_actor, importers._claim_payload(_claim(9, title), d.prof, [label]), from_sync=True)
        self._named(d, self.GAPPED)
        self.assertEqual((d.titles()["L0009"], d.titles()[self.LOCAL_1]), ("Gone", "Gone too"))

    def test_an_import_database_made_a_mirror_places_no_seeded_row_by_its_title(self):
        d = self.db()
        self._seed(d, "Rule four", "Seed wording.")
        self._named(d, self.GAPPED, mode="import")
        res = self._named(d, self.GAPPED, mode="mirror")
        self.assertEqual(self._texts(d)[self.LOCAL_1], ("Rule four", "Seed wording."))
        self.assertEqual(self._texts(d)["L0004"], ("Rule four", "Body of Rule four."))
        self.assertFalse(any("title alone" in w for w in res["warnings"]))

    def test_a_copy_forced_over_a_refusal_keeps_its_own_rows_under_unused_numbers(self):
        """Two rules posted on the copy have another rule under their number upstream, enough for a refusal. --force
        sets those two aside; the copy's numbers are the library's still, so a third one stays where it is."""
        up = self.db("up.sqlite3")
        for n in (1, 2, 3):
            store.post_claim(up.conn, up.prof, up.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        dst = sqlite3.connect(str(self.root / "copy.sqlite3"))
        up.conn.backup(dst)
        dst.close()
        d = self.db("copy.sqlite3")
        for lib, who, numbers in ((d, "Copy", (4, 5, 6)), (up, "Library", (4, 5))):
            for n in numbers:
                store.post_claim(lib.conn, lib.prof, lib.user, {"title": f"{who} {n}", "body": f"{who} body {n}.", "sections": [TC]})
        d.sync(self._export(up), self.root, mode="mirror", force=True)
        self.assertEqual(d.titles(), {"L0001": "Rule 1", "L0002": "Rule 2", "L0003": "Rule 3", "L0004": "Library 4", "L0005": "Library 5",
                                      "L0006": "Copy 6", self.LOCAL_1: "Copy 4", self.LOCAL_2: "Copy 5"})

    def test_rules_seeded_here_that_the_upstream_exports_reworded_do_not_look_like_another_library(self):
        # A seed label says which packaged rule a row is, so a rule the upstream reworded is still that rule: it is
        # no sign of another library, with or without a library name, and the row moves to the upstream's number.
        for lib in ("", "lib"):
            with self.subTest(library_id=lib):
                d = self.db(f"m-{lib or 'none'}.sqlite3")
                d.sync(_bundle(self.THIRTY, library_id=lib), self.root)
                one, two = self._seed(d, "Seeded one", label="seed-1"), self._seed(d, "Seeded two", label="seed-2")
                self.assertEqual((one, two), (self.LOCAL_1, self.LOCAL_2))
                store.confirm_claim(d.conn, d.user, {"id": one, "note": "on seeded one"})
                reworded = [dict(_claim(40 + n, f"Reworded {n}"), labels=[{"team": "seed", "label": f"seed-{n}"}]) for n in (1, 2)]
                res = d.sync(_bundle(self.THIRTY + reworded, library_id=lib), self.root)
                self.assertEqual(res["renumbered"]["claims"], {one: "L0041", two: "L0042"})
                self.assertEqual((res["claims_imported"], res["claims_updated"]), (0, 2))
                self.assertEqual(self._texts(d)["L0041"], ("Reworded 1", "Body of Reworded 1."))
                self.assertEqual(self._conf_rows(d), [("on seeded one", "Reworded 1")])

    def test_a_library_of_seeded_rules_alone_takes_an_export_that_holds_them_under_other_numbers(self):
        d = self.db()
        for n in (1, 2, 3):
            self._seed(d, f"Seeded {n}", label=f"seed-{n}")
        res = d.sync(_bundle([dict(_claim(10 + n, f"Reworded {n}"), labels=[{"team": "seed", "label": f"seed-{n}"}]) for n in (1, 2, 3)]), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0001": "L0011", "L0002": "L0012", "L0003": "L0013"})
        self.assertEqual(d.titles(), {"L0011": "Reworded 1", "L0012": "Reworded 2", "L0013": "Reworded 3"})

    def test_a_bundle_with_roadmaps_alone_leaves_the_claims_of_a_mirror_as_they_were(self):
        d = self.db()
        self._named(d, self.GAPPED, self.PLANS)
        store.confirm_claim(d.conn, d.user, {"id": "L0004", "note": "on rule four"})
        held = [c["id"] for c in self._export(d)["claims"]]
        res = self._named(d, [], self.PLANS + [_roadmap(6, "Plan six")])
        self.assertEqual((res["claims_imported"], res["claims_updated"], res["roadmaps_imported"]), (0, 0, 1))
        self.assertTrue(any("holds no claim" in w and "left as they were" in w for w in res["warnings"]))
        self.assertEqual([c["id"] for c in self._export(d)["claims"]], held)       # the mirror still passes them on
        # ... and still follows them: an amendment of the body alone is applied in place.
        res = self._named(d, self._with(self.GAPPED, "L0004", body="A better body."), self.PLANS)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["renumbered"]["claims"]), (1, 0, {}))
        self.assertEqual(self._conf_rows(d), [("on rule four", "Rule four")])
        # The same for roadmaps when a bundle has claims alone.
        plans = [r["id"] for r in self._export(d)["roadmaps"]]
        res = self._named(d, self.GAPPED)
        self.assertTrue(any("holds no roadmap" in w and "left as they were" in w for w in res["warnings"]))
        self.assertEqual([r["id"] for r in self._export(d)["roadmaps"]], plans)

    def test_a_mirror_does_not_pass_on_the_roadmaps_it_set_aside(self):
        d = self.db()
        self._named(d, self.GAPPED, self.PLANS)
        mine = store.create_roadmap(d.conn, d.user, {"title": "My plan", "section": TC, "targets": ["0x00777000"]})["id"]
        # The upstream now has another roadmap under RM001 (another title, other targets).
        other = dict(_roadmap(9, "Quite another plan"), id="RM001")
        self._named(d, self.GAPPED, self._with(self.PLANS, "RM001", **{k: other[k] for k in ("title", "targets")}))
        stale = f"RM{BASE + 2}"
        self.assertEqual(d.roadmap_titles()[stale], "Plan one")
        self.assertEqual(json.loads(store.get_meta(d.conn, "sync_set_aside_roadmaps", "[]")), [stale])
        out = {r["id"]: r["title"] for r in self._export(d)["roadmaps"]}
        self.assertEqual(out, {"RM001": "Quite another plan", "RM003": "Plan three", "RM004": "Plan four", "RM005": "Plan five", mine: "My plan"})
        # When the upstream takes the change back, the stale row is the upstream's roadmap again and is passed on.
        self._named(d, self.GAPPED, self.PLANS)
        self.assertEqual(d.roadmap_titles()["RM001"], "Plan one")
        self.assertEqual(json.loads(store.get_meta(d.conn, "sync_set_aside_roadmaps", "[]")), [f"RM{BASE + 3}"])
        self.assertNotIn(f"RM{BASE + 3}", [r["id"] for r in self._export(d)["roadmaps"]])
        # A roadmap set aside by a later sync joins the list; the earlier one stays on it.
        third = dict(_roadmap(8, "A third plan"), id="RM003")
        self._named(d, self.GAPPED, self._with(self.PLANS, "RM003", **{k: third[k] for k in ("title", "targets")}))
        self.assertEqual(json.loads(store.get_meta(d.conn, "sync_set_aside_roadmaps", "[]")), [f"RM{BASE + 3}", f"RM{BASE + 4}"])
        self.assertEqual(sorted(r["id"] for r in self._export(d)["roadmaps"]), ["RM001", "RM003", "RM004", "RM005", mine])

    def test_seeding_writes_seed_labels_whatever_its_actor_is_called(self):
        # `odl init` and `odl serve` seed through this function; an embedding program may name its actor otherwise.
        d = self.db()
        probes = pathlib.Path(importers.__file__).parent.parent / "probes"
        res = importers.seed_synthetic_probes(d.conn, d.prof, probes, d.admin)
        self.assertGreater(res["imported"], 0)
        self.assertEqual(d.conn.execute("SELECT COUNT(*) FROM claim_labels WHERE team = 'seed'").fetchone()[0], res["imported"])


    # ------------------------------------------------------------------ what the eighth review found

    # An upstream that holds nothing under L0001 (retired), P under L0002 and Q under L0003, and what it exports after
    # it gave Q a new title and Q's old title to P.
    HAND_BEFORE = [dict(_claim(2, "P title"), body="P body"), dict(_claim(3, "Q title"), body="Q body")]
    HAND_AFTER = [dict(_claim(2, "Q title"), body="P body"), dict(_claim(3, "Q better"), body="Q body")]

    def _confirmed_text(self, d: _Db) -> tuple[str, str]:
        r = d.conn.execute("SELECT c.title, c.body FROM confirmations k JOIN claims c ON c.id = k.claim_id").fetchone()
        return (r["title"], r["body"])

    def test_two_old_mirrors_in_a_row_that_both_convert_write_no_rule_over(self):
        """M was numbered by an old sync (P = L0001, Q = L0002) and so was D, from M. The number in D's label for Q is
        M's old one; under it the converted M has P, with Q's old title."""
        mid = self.db("mid.sqlite3")
        mid.old_style_sync(_bundle(self.HAND_BEFORE))
        d = self.db()
        d.old_style_sync(self._export(mid))
        self.assertEqual(d.titles(), {"L0001": "P title", "L0002": "Q title"})
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "on Q"})
        mid.sync(_bundle(self.HAND_AFTER), self.root)
        self.assertTrue(self._export(mid)["numbering_epoch"])
        d.sync(self._export(mid), self.root)
        t = self._texts(d)
        self.assertEqual((t["L0002"], t["L0003"]), (("Q title", "P body"), ("Q better", "Q body")))
        self.assertEqual(self._confirmed_text(d), ("Q title", "Q body"))
        self.assertGreater(int(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0][1:]), BASE)

    def test_a_database_an_old_sync_numbered_says_so_in_its_export(self):
        lib = self.db("lib.sqlite3")
        store.post_claim(lib.conn, lib.prof, lib.user, {"title": "Own", "body": "b", "sections": [TC]})
        self.assertEqual(self._export(lib)["numbering_epoch"], "")                # a library never renumbers
        mid = self.db("mid.sqlite3")
        mid.old_style_sync(_bundle(self.HAND_BEFORE))
        out = self._export(mid)
        self.assertEqual(out.get("library_id", ""), "")
        self.assertTrue(out["numbering_epoch"].startswith("unconverted/"))
        self.assertEqual(self._export(mid)["numbering_epoch"], out["numbering_epoch"])       # the same at every export
        mid.sync(_bundle(self.HAND_BEFORE), self.root)
        after = self._export(mid)["numbering_epoch"]
        self.assertTrue(after and not after.startswith("unconverted/"))
        board = self.db("board.sqlite3")                                         # another system's numbers: its own
        board.sync(dict(_bundle(self.GAPPED), numbering="source"), self.root)
        self.assertEqual(self._export(board)["numbering_epoch"], "")

    def test_a_mirror_of_an_unconverted_database_notices_when_that_database_is_remade_or_left(self):
        """D mirrors M while M still carries an old sync's numbering. Later D gets the library's own numbers, from M
        made afresh or from the library itself: under Q's old number there is P, with Q's old title."""
        for how in ("afresh", "library"):
            with self.subTest(how=how):
                mid = self.db(f"mid-{how}.sqlite3")
                mid.old_style_sync(_bundle(self.HAND_BEFORE))
                d = self.db(f"d-{how}.sqlite3")
                d.sync(self._export(mid), self.root)
                store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "on Q"})
                if how == "afresh":
                    new = self.db("mid-new.sqlite3")
                    new.sync(_bundle(self.HAND_AFTER), self.root)
                    src = self._export(new)
                else:
                    src = _bundle(self.HAND_AFTER)
                d.sync(src, self.root)
                self.assertEqual(self._texts(d)["L0002"], ("Q title", "P body"))
                self.assertEqual(self._confirmed_text(d), ("Q title", "Q body"))

    def test_a_bundle_of_one_kind_does_not_use_up_a_new_numbering_for_the_other_kind(self):
        d = self.db()
        plans = [dict(_roadmap(1, "Plan"), targets=["0x00401000"])]
        d.sync(dict(_bundle(self.HAND_BEFORE, plans), numbering_epoch="one"), self.root)
        self.assertEqual(self._texts(d)["L0003"], ("Q title", "Q body"))
        store.confirm_claim(d.conn, d.user, {"id": "L0003", "note": "on Q"})
        # The upstream's numbering changed: L0003 is P now, with Q's old title. First a bundle with roadmaps alone.
        moved = [dict(_claim(3, "Q title"), body="P body"), dict(_claim(4, "Q better"), body="Q body")]
        res = d.sync(dict(_bundle([], plans), numbering_epoch="two"), self.root)
        self.assertTrue(any("holds no claim" in w for w in res["warnings"]))
        d.sync(dict(_bundle(moved, plans), numbering_epoch="two"), self.root)
        self.assertEqual(self._texts(d)["L0003"], ("Q title", "P body"))
        self.assertEqual(self._confirmed_text(d), ("Q title", "Q body"))
        # The other way round: claims alone under a third numbering, then a roadmap with the old title under RM001.
        d.sync(dict(_bundle(moved), numbering_epoch="three"), self.root)
        other = [dict(_roadmap(1, "Plan"), targets=["0x00402000"])]
        d.sync(dict(_bundle(moved, other), numbering_epoch="three"), self.root)
        got = {r["id"]: (r["title"], [t["target"] for t in store.get_roadmap(d.conn, r["id"])["targets"]]) for r in d.conn.execute("SELECT id, title FROM roadmaps")}
        self.assertEqual(got, {"RM001": ("Plan", ["0x00402000"]), f"RM{BASE + 1}": ("Plan", ["0x00401000"])})
        # Once both kinds were compared under it, the numbering is known: an amendment is followed in place again.
        res = d.sync(dict(_bundle(self._with(moved, "L0004", body="Q body, better"), other), numbering_epoch="three"), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (1, 0))

    def test_a_seeded_rule_whose_title_and_body_went_to_two_upstream_rules_is_kept_whole(self):
        d = self.db()
        mine = self._seed(d, "Seed title", "seed body")
        store.confirm_claim(d.conn, d.user, {"id": mine, "note": "on the seed body"})
        rows = [dict(_claim(12, "Seed title"), body="another rule"), dict(_claim(13, "Seed title, clearer"), body="seed body")]
        self._named(d, rows, mode="mirror")
        t = self._texts(d)
        self.assertEqual((t["L0012"], t["L0013"], t[self.LOCAL_1]),
                         (("Seed title", "another rule"), ("Seed title, clearer", "seed body"), ("Seed title", "seed body")))
        self.assertEqual(self._confirmed_text(d), ("Seed title", "seed body"))

    def test_a_rule_seeded_and_retired_here_that_the_upstream_exports_comes_in_active_and_is_named(self):
        d = self.db()
        mine = self._seed(d, "Seed rule", "old body", label="s1")
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "not wanted here"})
        rows = self.GAPPED + [dict(_claim(7, "Seed rule"), body="new body", labels=[{"team": "seed", "label": "s1"}])]
        res = self._named(d, rows, mode="mirror")
        got = {r["id"]: (r["body"], r["status"]) for r in d.conn.execute("SELECT id, body, status FROM claims WHERE title = 'Seed rule'")}
        self.assertEqual(got[self.LOCAL_1], ("old body", "retired"))
        self.assertEqual(got["L0007"][0], "new body")
        self.assertNotEqual(got["L0007"][1], "retired")
        self.assertTrue(any("seeded and retired here" in w and "L0007" in w for w in res["warnings"]), res["warnings"])
        # The seed label names the upstream's row now, so seeding again adds no second copy; the result says it moved.
        self.assertEqual(store.resolve_claim_id(d.conn, "seed:s1"), "L0007")
        self.assertEqual(res["lists"]["labels_moved"], [f"seed:s1 ({self.LOCAL_1} -> L0007)"])
        self.assertTrue(any("label(s) went from a row that was set aside" in w for w in res["warnings"]))
        res = self._named(d, rows)
        self.assertFalse(any("seeded and retired here" in w for w in res["warnings"]))

    def test_a_label_the_owner_gave_a_rule_of_their_own_is_not_moved_to_an_upstream_rule(self):
        up = self.db("up.sqlite3")
        for n in (1, 2, 3, 4):
            store.post_claim(up.conn, up.prof, up.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        dst = sqlite3.connect(str(self.root / "copy.sqlite3"))
        up.conn.backup(dst)
        dst.close()
        d = self.db("copy.sqlite3")
        store.post_claim(d.conn, d.prof, d.user, {"title": "Copy's rule", "body": "Made on the copy.", "sections": [TC], "labels": ["foo"]})
        store.post_claim(up.conn, up.prof, up.user, {"title": "T five", "body": "Five.", "sections": [TC]})
        store.post_claim(up.conn, up.prof, up.user, {"title": "T six", "body": "Six.", "sections": [TC], "labels": ["foo"]})
        res = d.sync(self._export(up), self.root, mode="mirror", force=True)
        self.assertEqual((d.titles()[self.LOCAL_1], d.titles()["L0005"], d.titles()["L0006"]), ("Copy's rule", "T five", "T six"))
        self.assertEqual(store.resolve_claim_id(d.conn, "localuser:foo"), self.LOCAL_1)
        self.assertEqual(res["lists"]["labels_not_copied"], [f"localuser:foo (on {self.LOCAL_1})"])
        self.assertEqual(res["lists"]["labels_moved"], [])
        self.assertTrue(any("not copied" in w and "localuser:foo" in w for w in res["warnings"]))

    def test_a_library_refuses_the_export_of_its_own_mirror_and_says_what_it_is(self):
        lib = self.db("lib.sqlite3")
        for n in (1, 2, 3):
            store.post_claim(lib.conn, lib.prof, lib.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        m = self.db("m.sqlite3")
        m.sync(self._export(lib), self.root)
        store.post_claim(m.conn, m.prof, m.user, {"title": "Made on the mirror", "body": "b", "sections": [TC]})
        before = lib.dump()
        for mode in (None, "import"):
            with self.assertRaises(ValueError) as cm:
                lib.sync(self._export(m), self.root, mode=mode)
            msg = str(cm.exception)
            self.assertIn("own export", msg)
            self.assertIn("mirror of it", msg)
            self.assertIn("stops being a library", msg)
        self.assertEqual(lib.dump(), before)

    def test_import_takes_rules_of_a_second_library_that_share_numbers_with_the_first(self):
        d = self.db()
        a = [_claim(n, f"Rule {n}") for n in range(1, 6)]
        b = [_claim(n, f"Other {n}") for n in range(1, 8)]
        self._named(d, a, lib="a", mode="import")
        res = self._named(d, b, lib="b")
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (7, 0))
        self.assertEqual(len(d.titles()), 12)
        self.assertEqual(res["lists"]["imported_without_label"], [f"L{n:04d} (Other {n})" for n in range(1, 6)])
        self.assertTrue(any("without their upstream label" in w and "L0001" in w for w in res["warnings"]))
        # The label still names the first library's rule; the rest of the second library's rows carry theirs.
        self.assertEqual(d.titles()[store.resolve_claim_id(d.conn, "upstream:up-l0001")], "Rule 1")
        self.assertEqual(d.titles()[store.resolve_claim_id(d.conn, "upstream:up-l0006")], "Other 6")
        # Nothing comes in twice, and a rule the second library amends in one half is still the one held here.
        res = self._named(d, self._with(b, "L0002", body="Other 2, amended."), lib="b")
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (0, 7))
        self.assertEqual(res["lists"], {})

    def test_import_takes_the_own_rows_of_two_mirrors_and_gives_them_no_upstream_label(self):
        d = self.db()
        base = [_claim(n, f"Rule {n}") for n in (1, 2)]
        own_p = dict(_claim(1, "Own of p"), id=f"L{BASE + 1}")
        own_q = dict(_claim(1, "Own of q"), id=f"L{BASE + 1}")
        self.assertEqual(self._named(d, base + [own_p], mode="import")["claims_imported"], 3)
        res = self._named(d, base + [own_q])
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (1, 2))
        self.assertEqual(sorted(d.titles().values()), ["Own of p", "Own of q", "Rule 1", "Rule 2"])
        self.assertEqual(d.conn.execute("SELECT COUNT(*) FROM claim_labels WHERE label LIKE 'up-l9%'").fetchone()[0], 0)

    def test_import_from_a_mirror_that_converted_since_still_takes_the_new_upstream_rules(self):
        """The mirror in between numbered the rules itself when this library first imported from it, so the label
        `up-l0004` sits on a rule that mirror's owner made. After its conversion L0004 and L0005 are the upstream's."""
        d = self.db()
        first = [_claim(1, "Rule 1"), _claim(2, "Rule 2"), dict(_claim(3, "Rule 4"), body="Body of Rule 4."),
                 dict(_claim(4, "Mine a"), body="a"), dict(_claim(5, "Mine b"), body="b")]
        self._named(d, first, lib="", mode="import")
        later = [_claim(1, "Rule 1"), _claim(2, "Rule 2"), _claim(4, "Rule 4"), _claim(5, "New upstream rule"),
                 dict(_claim(1, "Mine a"), id=f"L{BASE + 1}", body="a"), dict(_claim(2, "Mine b"), id=f"L{BASE + 2}", body="b")]
        res = self._named(d, later, lib="")
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (1, 5))
        self.assertIn("New upstream rule", d.titles().values())
        self.assertEqual(len(d.titles()), 6)
        self.assertTrue(any("without their upstream label" in w and "L0005" in w for w in res["warnings"]))

    def test_a_claim_or_section_with_an_isa_pack_this_odl_lacks_is_named_and_nothing_changes(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        before = d.dump()
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle(self.GAPPED + [dict(_claim(9, "New"), isa="arm64-new")]), self.root)
        self.assertIn("upstream claim L0009", str(cm.exception))
        self.assertIn("arm64-new", str(cm.exception))
        for sec, word in (({"slug": "q/x", "kind": "toolchain", "title": "t", "isa_pack": "arm64-new"}, "arm64-new"),
                          ({"slug": "q/x", "kind": "platform", "title": "t"}, "section kind")):
            b = _bundle(self.GAPPED)
            b["sections"] = [sec]
            with self.assertRaises(ValueError) as cm:
                d.sync(b, self.root)
            self.assertIn("upstream section q/x", str(cm.exception))
            self.assertIn(word, str(cm.exception))
        self.assertEqual(d.dump(), before)
        # On the command line: one message, exit code 2.
        f = self.root / "isa.json"
        f.write_text(json.dumps(_bundle(self.GAPPED + [dict(_claim(9, "New"), isa="arm64-new")])), encoding="utf-8")
        d.close()
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["sync", "--db", str(d.path), "--upstream", str(f)]), 2)
        self.assertIn("upstream claim L0009", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_completed_and_draft_roadmaps_that_leave_the_export_are_named_too(self):
        d = self.db()
        plans = [_roadmap(1, "A"), dict(_roadmap(2, "D"), status="completed"), dict(_roadmap(3, "E"), status="draft"), _roadmap(4, "F")]
        d.sync(_bundle(self.GAPPED, plans), self.root)
        self.assertEqual([r["status"] for r in d.conn.execute("SELECT status FROM roadmaps ORDER BY seq")], ["active", "completed", "draft", "active"])
        res = d.sync(_bundle(self.GAPPED, plans[:1]), self.root)
        self.assertEqual(res["lists"]["roadmaps_not_in_export"], ["RM002", "RM003", "RM004"])
        self.assertTrue(any("roadmap(s) held here are not in this export" in w and "RM002" in w and "RM003" in w for w in res["warnings"]))
        self.assertEqual([r["id"] for r in self._export(d)["roadmaps"]], ["RM001"])

    def test_a_rule_made_here_that_the_upstream_now_holds_word_for_word_is_named(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        other = store.post_claim(d.conn, d.prof, d.user, {"title": "Another of mine", "body": "b", "sections": [TC]})["id"]
        now = self.GAPPED + [dict(_claim(6, "My rule"), body="My body.")]
        res = d.sync(_bundle(now), self.root)
        self.assertEqual((d.titles()["L0006"], d.titles()[mine]), ("My rule", "My rule"))
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0006)"])
        self.assertTrue(any("say exactly what the export holds" in w and mine in w and other not in w for w in res["warnings"]))
        # Retired, it is not named again.
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "the upstream has it"})
        res = d.sync(_bundle(now), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])
        self.assertFalse(any("say exactly what the export holds" in w for w in res["warnings"]))

    def test_a_seeded_rule_corrected_here_is_named_when_the_upstream_text_replaces_the_correction(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = self._seed(d, "Seed", "seed body", label="s1")
        store.amend_claim(d.conn, d.admin, {"id": mine, "body": "corrected here", "reason": "local"})
        store.confirm_claim(d.conn, d.user, {"id": mine, "note": "ok"})
        res = d.sync(_bundle(self.GAPPED + [dict(_claim(6, "Seed"), body="seed body", labels=[{"team": "seed", "label": "s1"}])]), self.root)
        self.assertEqual(self._texts(d)["L0006"], ("Seed", "seed body"))
        self.assertEqual(d.conn.execute("SELECT claim_id FROM confirmations").fetchone()[0], "L0006")
        self.assertTrue(any("seeded here" in w and "L0006" in w and "revisions" in w for w in res["warnings"]), res["warnings"])
        self.assertTrue(any("corrected here" in r["snapshot"] for r in d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = 'L0006'")))
        self.assertEqual(res["lists"]["placed_by_seed_label"], ["L0006"])

    def test_the_result_holds_every_id_a_warning_cuts_short(self):
        rows = [_claim(n, f"Rule {n}") for n in range(1, 31)]
        d = self.db()
        d.old_style_sync(_bundle(rows))
        res = d.sync(_bundle([dict(c, body="Amended " + c["title"]) for c in rows[:25]] + rows[25:]), self.root)
        self.assertTrue(any("and 5 more" in w for w in res["warnings"]))
        self.assertEqual(res["lists"]["set_aside"], [f"L{BASE + n}" for n in range(1, 26)])
        gone = d.sync(_bundle(rows[25:]), self.root)
        self.assertEqual(gone["lists"]["claims_not_in_export"], [f"L{n:04d}" for n in range(1, 26)])
        self.assertEqual(json.loads(json.dumps(gone))["lists"], gone["lists"])          # plain lists: the command line prints them

    # ------------------------------------------------------------------ gaps the eighth review's mutants showed

    FORTY = [_claim(n, f"Rule {n}") for n in range(1, 41)]

    @staticmethod
    def _rewritten(rows: list[dict], n: int) -> list[dict]:
        """The same rows, the first `n` of them with another title and another body."""
        return [dict(c, title="New " + c["title"], body="New " + c["body"]) if i < n else c for i, c in enumerate(rows)]

    def test_two_rules_rewritten_in_ten_are_refused_as_another_librarys(self):
        # One is let through (test_another_librarys_export_is_refused); two are where the refusal starts.
        d = self.db()
        d.sync(_bundle(self.FORTY[:10]), self.root)
        before = d.dump()
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle(self._rewritten(self.FORTY[:10], 2)), self.root)
        self.assertIn("under 2 of the 10 ids", str(cm.exception))
        self.assertEqual(d.dump(), before)

    def test_exactly_one_rule_in_twenty_rewritten_is_not_refused(self):
        d = self.db()
        d.sync(_bundle(self.FORTY), self.root)
        res = d.sync(_bundle(self._rewritten(self.FORTY, 2)), self.root)
        self.assertEqual(res["lists"]["set_aside"], [self.LOCAL_1, self.LOCAL_2])
        self.assertEqual((d.titles()["L0001"], d.titles()[self.LOCAL_1]), ("New Rule 1", "Rule 1"))

    def test_a_little_more_than_one_rule_in_twenty_rewritten_is_refused(self):
        d = self.db()
        d.sync(_bundle(self.FORTY[:39]), self.root)
        with self.assertRaises(ValueError) as cm:
            d.sync(_bundle(self._rewritten(self.FORTY[:39], 2)), self.root)
        self.assertIn("under 2 of the 39 ids", str(cm.exception))

    def test_an_edit_made_after_the_conversion_outlasts_the_next_sync(self):
        # The conversion changes no text, but it has to note what the upstream said: only then does the next sync see
        # that the difference was made here.
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        d.sync(_bundle(self.GAPPED), self.root)
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "body": "Edited here.", "reason": "local wording"})
        res = d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual((res["claims_updated"], res["claims_skipped"]), (0, 4))
        self.assertEqual(store.get_claim(d.conn, "L0002")["body"], "Edited here.")

    def test_line_endings_and_the_case_of_a_title_do_not_make_another_rule(self):
        # An old mirror goes by exact text alone, so a difference counted here would set the row aside.
        old = [dict(_claim(1, "Rule one"), body="First.\r\nSecond."), dict(_claim(3, "Rule three"), body="Third.")]
        d = self.db()
        d.old_style_sync(_bundle(old))
        now = [dict(old[0], body="First.\nSecond."), dict(old[1], title="RULE THREE")]
        res = d.sync(_bundle(now), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({"L0002": "L0003"}, 0))
        self.assertEqual(d.titles(), {"L0001": "Rule one", "L0003": "RULE THREE"})
        # On the mirror, line endings alone are no amendment.
        self.assertEqual(d.sync(_bundle([old[0], now[1]]), self.root)["claims_updated"], 0)

    def test_the_event_of_a_resolved_challenge_follows_its_claim(self):
        d = self.db()
        rows = [_claim(1, "Rule one"), _claim(3, "Rule three")]
        d.old_style_sync(_bundle(rows))                                  # "Rule three" is L0002 here
        store.challenge_claim(d.conn, d.user, {"id": "L0002", "reason": "Too wide."})
        ch = d.conn.execute("SELECT id FROM challenges").fetchone()[0]
        store.resolve_challenge(d.conn, d.admin, {"challenge_id": ch, "outcome": "upheld", "resolution": "It is."})
        d.sync(_bundle(rows), self.root)
        ev = d.conn.execute("SELECT ref_id, summary FROM events WHERE type = 'challenge.resolve'").fetchone()
        self.assertEqual((ev["ref_id"], ev["summary"]), ("L0003", f"Challenge #{ch} on L0003 upheld"))

    def test_the_old_to_new_tables_of_earlier_syncs_are_kept(self):
        d = self.db()
        rows = [_claim(1, "Rule one"), _claim(3, "Rule three")]
        d.old_style_sync(_bundle(rows))
        d.sync(_bundle(rows), self.root)
        d.sync(_bundle(self._with(rows, "L0003", title="Another", body="Another body.")), self.root)
        log = json.loads(store.get_meta(d.conn, "sync_renumbered"))
        self.assertEqual([t["claims"] for t in log], [{"L0002": "L0003"}, {"L0003": self.LOCAL_1}])

    def test_a_database_with_roadmaps_of_its_own_alone_asks_first(self):
        # No claim in it: the question must be asked for the roadmaps too, made here or seeded here.
        for who in ("user", "seed_actor"):
            with self.subTest(made_by=who):
                d = self.db(f"{who}.sqlite3")
                store.create_roadmap(d.conn, getattr(d, who), {"title": "A plan of this library", "section": TC})
                before = d.dump()
                with self.assertRaises(importers.SyncModeNeeded) as cm:
                    d.sync(_bundle(self.GAPPED), self.root)
                self.assertIn("0 claim(s) and 1 roadmap(s) of its own", str(cm.exception))
                self.assertEqual(d.dump(), before)

    def test_an_old_mirror_that_holds_roadmaps_alone_needs_no_flag(self):
        # That an earlier sync filled it shows in its roadmaps only.
        d = self.db()
        d.old_style_sync(_bundle([], [_roadmap(1, "Plan one"), _roadmap(3, "Plan three")]))
        res = d.sync(_bundle([], [_roadmap(1, "Plan one")]), self.root)
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", f"RM{BASE + 1}": "Plan three"})

    def test_an_old_roadmap_whose_targets_changed_is_found_by_its_title(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED[:1], [_roadmap(1, "Plan one"), _roadmap(3, "Plan three")]))
        now = [_roadmap(1, "Plan one"), dict(_roadmap(3, "Plan three"), targets=[{"target": "0x00500000"}])]
        res = d.sync(_bundle(self.GAPPED[:1], now), self.root)
        self.assertEqual((res["renumbered"]["roadmaps"], res["roadmaps_imported"]), ({"RM002": "RM003"}, 0))
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one", "RM003": "Plan three"})

    def test_a_roadmap_of_another_mirrors_local_range_is_left_out(self):
        d = self.db()
        res = d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one"), dict(_roadmap(2, "Made on a mirror"), id=f"RM{BASE + 1}")]), self.root)
        self.assertEqual(d.roadmap_titles(), {"RM001": "Plan one"})
        self.assertTrue(any("0 claim(s) and 1 roadmap(s) of the bundle were left out" in w for w in res["warnings"]))

    def test_the_kind_and_the_size_band_of_a_claim_are_copied(self):
        d = self.db()
        d.sync(_bundle([dict(_claim(1, "Rule one"), kind="belief", size_band="0-100")]), self.root)
        self.assertEqual(tuple(d.conn.execute("SELECT kind, size_band FROM claims").fetchone()), ("belief", "0-100"))

    def test_a_change_of_source_and_a_new_title_are_said(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        moved = self.root / "elsewhere.json"
        moved.write_text(json.dumps(_bundle(self._with(self.GAPPED, "L0001", title="Rule one, renamed"))), encoding="utf-8")
        res = importers.sync_from_upstream(d.conn, d.prof, str(moved), d.sync_actor)
        self.assertTrue(any("last synced from" in w and "bundle.json" in w and "elsewhere.json" in w for w in res["warnings"]))
        self.assertTrue(any("carry a new title" in w and "L0001" in w for w in res["warnings"]))
        self.assertEqual(res["lists"]["retitled"], ["L0001"])

    # What the ninth round's faults showed, in the same way.

    def _copy_of(self, lib: _Db, name: str = "copy.sqlite3") -> _Db:
        """A copy of a library's file, opened as a database of its own."""
        dst = sqlite3.connect(str(self.root / name))
        lib.conn.backup(dst)
        dst.close()
        return self.db(name)

    @staticmethod
    def _seeded_label(claim: dict, *labels: str, team: str = "seed") -> dict:
        return dict(claim, labels=[{"team": team, "label": lb} for lb in labels])

    @staticmethod
    def _add_label(d: _Db, claim_id: str, team: str, label: str) -> None:
        """A label from before such labels were reserved."""
        d.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, ?, ?, '2026-01-01T00:00:00Z')", (claim_id, team, label))

    def _said(self, res: dict, words: str) -> list[str]:
        return [w for w in res["warnings"] if words in w]

    # -- which rows are placed, and where

    def test_a_claim_with_two_seed_labels_takes_one_seeded_row(self):
        d = self.db()
        self._named(d, self.GAPPED)
        one, two = self._seed(d, "Seeded one", label="s1"), self._seed(d, "Seeded two", label="s2")
        res = self._named(d, self.GAPPED + [self._seeded_label(_claim(6, "Rule six"), "s1", "s2")])
        self.assertEqual(res["renumbered"]["claims"], {one: "L0006"})
        self.assertEqual((d.titles()["L0006"], d.titles()[two]), ("Rule six", "Seeded two"))
        self.assertEqual(res["lists"]["labels_not_copied"], [f"seed:s2 (on {two})"])

    def test_a_seed_label_does_not_bring_a_second_row_under_a_number_that_is_held(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = self._seed(d, "Rule four, seed wording", label="s4")      # seeded beside the upstream's rule, which had no label
        res = self._named(d, self._with(self.GAPPED, "L0004", labels=[{"team": "seed", "label": "s4"}]))
        self.assertEqual(res["renumbered"]["claims"], {})
        self.assertEqual((d.titles()["L0004"], d.titles()[mine]), ("Rule four", "Rule four, seed wording"))

    def test_a_seed_label_on_a_row_that_seeding_did_not_write_proves_nothing(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})["id"]
        self._add_label(d, mine, "seed", "s6")
        self._named(d, self.GAPPED + [self._seeded_label(_claim(6, "Rule six"), "s6")])
        self.assertEqual((d.titles()["L0006"], self._texts(d)[mine]), ("Rule six", ("My own note", "Local.")))

    def test_another_teams_label_and_a_malformed_one_are_not_read_as_seed_labels(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = self._seed(d, label="s6")
        six = self._seeded_label(_claim(6, "Rule six"), "s6", team="another-team")
        six["labels"].append("s6")                                       # no team at all
        self._named(d, self.GAPPED + [six])
        self.assertEqual((d.titles()["L0006"], d.titles()[mine]), ("Rule six", "Seeded rule"))

    def test_a_seeded_row_placed_by_its_text_does_not_follow_its_label_to_another_claim(self):
        # The text is the better proof: L0006 says what the row says, L0007 only carries its label.
        six_seven = [_claim(6, "Rule six"), self._seeded_label(_claim(7, "Rule seven"), "s1")]
        for marked in (True, False):
            with self.subTest(marked=marked):
                d = self.db(f"m{marked}.sqlite3")
                if marked:
                    self._named(d, self.GAPPED)
                mine = self._seed(d, "Rule six", "Body of Rule six.", label="s1")
                store.confirm_claim(d.conn, d.user, {"id": mine, "note": "on rule six"})
                self._named(d, self.GAPPED + six_seven, mode="mirror")
                self.assertEqual(self._conf_rows(d), [("on rule six", "Rule six")])
                self.assertEqual(d.titles(), {"L0001": "Rule one", "L0002": "Rule two", "L0004": "Rule four", "L0005": "Rule five",
                                              "L0006": "Rule six", "L0007": "Rule seven"})

    def test_an_old_row_with_two_upstream_labels_goes_by_the_first(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED + [_claim(9, "Gone")]))
        self._add_label(d, "L0005", "upstream", "up-l0008")              # dated before the label sync wrote
        self._named(d, self.GAPPED)
        self.assertEqual(d.titles()["L0008"], "Gone")
        self.assertNotIn("L0009", d.titles())

    def test_a_copys_own_rows_that_lose_their_numbers_are_named(self):
        up = self.db("up.sqlite3")
        for n in range(1, 4):
            store.post_claim(up.conn, up.prof, up.user, {"title": f"Rule {n}", "body": f"Body {n}.", "sections": [TC]})
        d = self._copy_of(up)
        for lib, who, numbers in ((d, "Copy", (4, 5)), (up, "Library", (4,))):
            for n in numbers:
                store.post_claim(lib.conn, lib.prof, lib.user, {"title": f"{who} {n}", "body": f"{who} body {n}.", "sections": [TC]})
        res = d.sync(self._export(up), self.root, mode="mirror", force=True)
        self.assertEqual(res["lists"]["set_aside"], [self.LOCAL_1])
        self.assertTrue(self._said(res, "could not be kept under an upstream id"))
        # The same later, when the library comes to use the number the copy's other row was left under.
        store.post_claim(up.conn, up.prof, up.user, {"title": "Library 5", "body": "Library body 5.", "sections": [TC]})
        res = d.sync(self._export(up), self.root)
        self.assertEqual((res["lists"]["set_aside"], d.titles()[self.LOCAL_2], d.titles()["L0005"]), ([self.LOCAL_2], "Copy 5", "Library 5"))

    def test_a_claim_without_a_body_is_known_by_its_title_as_its_body(self):
        # The store keeps the title as the body of such a claim; the comparison has to do the same.
        d = self.db()
        rows = [_claim(1, "Rule one"), dict(_claim(3, "Rule three"), body=None)]
        d.old_style_sync(_bundle(rows))
        res = d.sync(_bundle(rows), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"], res["claims_updated"]), ({"L0002": "L0003"}, 0, 0))
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "Mine", "body": "Mine", "sections": [TC]})["id"]
        res = d.sync(_bundle(rows + [dict(_claim(4, "Mine"), body="")]), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0004)"])

    def test_old_roadmaps_that_share_a_title_or_targets_are_not_guessed_at(self):
        tgt, other = [{"target": "0x00401000"}], [{"target": "0x00402000"}]
        cases = {
            # Two rows with the title of the bundle's roadmap, neither with its targets.
            "title": ([("Plan", ["0x00403000"]), ("Plan", ["0x00404000"])], dict(_roadmap(5, "Plan"), targets=tgt)),
            # Two rows with its targets, neither with its title.
            "targets": ([("First", ["0x00401000"]), ("Second", ["0x00401000"])], dict(_roadmap(5, "Plan"), targets=tgt)),
            # No targets on either side: nothing in common.
            "no targets": ([("First", [])], dict(_roadmap(5, "Plan"), targets=[])),
        }
        for name, (held, theirs) in cases.items():
            with self.subTest(shared=name):
                d = self.db(f"{name}.sqlite3")
                for title, targets in held:
                    store.create_roadmap(d.conn, d.sync_actor, {"title": title, "section": TC, "targets": targets})
                res = d.sync(_bundle(self.GAPPED, [theirs]), self.root)
                self.assertEqual(res["roadmaps_imported"], 1)
                self.assertEqual(d.roadmap_titles(), {"RM005": "Plan", **{f"RM{BASE + i}": t for i, (t, _x) in enumerate(held, 1)}})
        # A row with the same targets does not join the row that has the roadmap's title as well.
        d = self.db("both.sqlite3")
        for title in ("Plan", "Another plan for it"):
            store.create_roadmap(d.conn, d.sync_actor, {"title": title, "section": TC, "targets": ["0x00401000"]})
        d.sync(_bundle(self.GAPPED, [dict(_roadmap(5, "Plan"), targets=tgt), dict(_roadmap(6, "Unrelated"), targets=other)]), self.root)
        self.assertEqual(d.roadmap_titles(), {"RM005": "Plan", "RM006": "Unrelated", f"RM{BASE + 1}": "Another plan for it"})

    # -- the numbering epoch

    def test_a_renamed_roadmap_keeps_its_number_while_the_numbering_stands(self):
        d = self.db()
        d.sync(dict(_bundle(self.GAPPED, self.PLANS), numbering_epoch="one"), self.root)
        now = self._with(self.PLANS, "RM003", title="Plan three, renamed")
        res = d.sync(dict(_bundle(self.GAPPED, now), numbering_epoch="one"), self.root)
        self.assertEqual((res["renumbered"]["roadmaps"], res["roadmaps_imported"]), ({}, 0))
        self.assertTrue(self._said(res, "roadmaps are copied once"))

    def test_an_upstream_that_starts_to_send_an_empty_numbering_epoch_has_not_renumbered(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)                          # 0.5.12 sends no such key
        res = d.sync(dict(_bundle(self._with(self.GAPPED, "L0004", body="A better body.")), numbering_epoch=""), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (1, 0))

    def test_two_unconverted_databases_do_not_pass_for_one_numbering(self):
        """D followed one database that an old sync numbered and is pointed at another. L0002 is Q in the first, and P
        with Q's old title in the second."""
        one, two, d = self.db("one.sqlite3"), self.db("two.sqlite3"), self.db()
        one.old_style_sync(_bundle(self.HAND_BEFORE))
        two.old_style_sync(_bundle([_claim(1, "A rule before them"), *self.HAND_AFTER]))
        d.sync(self._export(one), self.root)
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "on Q"})
        d.sync(self._export(two), self.root)
        self.assertEqual(self._texts(d)["L0002"], ("Q title", "P body"))
        self.assertEqual(self._confirmed_text(d), ("Q title", "Q body"))

    def test_an_upstream_label_someone_wrote_by_hand_does_not_make_a_library_an_old_mirror(self):
        d = self.db()
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "Mine", "body": "b", "sections": [TC]})["id"]
        self._add_label(d, mine, "upstream", "up-l0004")
        out = self._export(d)
        self.assertEqual((out["library_id"], out["numbering_epoch"]), (store.get_meta(d.conn, "library_id"), ""))

    # -- refusals

    def test_force_alone_does_not_turn_a_library_into_a_mirror_of_itself(self):
        lib = self.db("lib.sqlite3")
        store.post_claim(lib.conn, lib.prof, lib.user, {"title": "A rule", "body": "b", "sections": [TC]})
        before = lib.dump()
        with self.assertRaises(ValueError) as cm:
            lib.sync(self._export(lib), self.root, force=True)
        self.assertIn("own export", str(cm.exception))
        self.assertEqual(lib.dump(), before)

    def test_rows_of_a_board_beside_rows_of_a_library_are_not_all_called_a_boards(self):
        for with_library in (False, True):
            with self.subTest(with_library=with_library):
                d = self.db(f"b{with_library}.sqlite3")
                d.sync(dict(_bundle([_claim(12, "Board rule"), _claim(700, "Another")]), numbering="source"), self.root)
                if with_library:
                    d.old_style_sync(_bundle([_claim(21, "Of a library")]))
                with self.assertRaises(ValueError) as cm:
                    d.sync(_bundle(self.GAPPED), self.root)
                self.assertEqual("another system's numbering" in str(cm.exception), not with_library)
                self.assertEqual("looks like another library's" in str(cm.exception), with_library)

    def test_ids_are_not_renumbered_onto_a_number_that_is_held(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        before = d.dump()
        with self.assertRaises(store.StoreError) as cm:
            store.renumber_ids(d.conn, d.sync_actor, {"L0001": "L0002"})
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(d.dump(), before)

    def test_the_label_sync_writes_cannot_be_forged_in_capitals(self):
        d = self.db()
        with self.assertRaises(store.StoreError):
            store.post_claim(d.conn, d.prof, d.user, {"title": "Forged", "body": "b", "sections": [TC], "team": "upstream", "labels": ["UP-L0007"]})

    # -- what is said, and the lists

    def test_the_same_library_from_another_address_brings_no_warning(self):
        d = self.db()
        self._named(d, self.GAPPED)
        f = self.root / "elsewhere.json"
        f.write_text(json.dumps(_bundle(self.GAPPED, library_id="lib")), encoding="utf-8")
        self.assertEqual(importers.sync_from_upstream(d.conn, d.prof, str(f), d.sync_actor)["warnings"], [])

    def test_a_row_that_leaves_its_local_id_for_an_upstream_one_is_said(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine = self._seed(d, "Rule six", "Body of Rule six.")
        res = self._named(d, self.GAPPED + [_claim(6, "Rule six")])
        self.assertEqual(res["renumbered"]["claims"], {mine: "L0006"})
        self.assertTrue(self._said(res, "1 claim(s) and 0 roadmap(s) that had local ids here"))

    def test_a_renumbering_is_in_the_feed_of_events_once(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED, self.PLANS))
        for _ in range(2):
            d.sync(_bundle(self.GAPPED, self.PLANS), self.root)
        got = [r["summary"] for r in d.conn.execute("SELECT summary FROM events WHERE type = 'sync.renumber'")]
        self.assertEqual(got, ["Renumbered 2 claim(s) and 3 roadmap(s) to match the upstream library's ids"])

    def test_rows_already_retired_or_archived_here_are_not_named_when_they_leave_the_export(self):
        d = self.db()
        self._named(d, self.GAPPED, self.PLANS)
        store.retire_claim(d.conn, d.admin, {"id": "L0002", "reason": "not for us"})
        d.conn.execute("UPDATE roadmaps SET status = 'archived' WHERE id = 'RM003'")
        res = self._named(d, [self.GAPPED[0], self.GAPPED[3]], [self.PLANS[0], self.PLANS[3]])
        self.assertEqual((res["lists"]["claims_not_in_export"], res["lists"]["roadmaps_not_in_export"]), (["L0004"], ["RM004"]))

    def test_a_bundle_of_roadmaps_alone_lists_no_claim_as_gone(self):
        d = self.db()
        self._named(d, self.GAPPED, self.PLANS)
        self.assertEqual(self._named(d, [], self.PLANS)["lists"]["claims_not_in_export"], [])
        # A mirror that never held a claim has none to be left as they were.
        only = self.db("plans.sqlite3")
        for _ in range(2):
            self.assertEqual(self._named(only, [], self.PLANS)["warnings"], [])

    def test_a_forced_switch_names_the_replaced_texts_once(self):
        d = self.db()
        self._named(d, self.GAPPED, lib="a")
        self._seed(d, label="s6")
        now = self._with(self.GAPPED, "L0001", fix="Do this.") + [self._seeded_label(_claim(6, "Rule six"), "s6")]
        res = self._named(d, now, lib="b", mode="mirror", force=True)
        self.assertEqual(res["lists"]["updated"], ["L0001", "L0006"])
        self.assertTrue("L0001, L0006" in self._said(res, "said something else here")[0])
        self.assertEqual(self._said(res, "seeded here"), [])

    def test_the_warning_about_seeded_rules_names_those_alone_and_only_on_a_mirror(self):
        rows = self._with(self.GAPPED, "L0001", body="A better body.") + [self._seeded_label(_claim(6, "Rule six"), "s6")]
        d = self.db()
        self._named(d, self.GAPPED)
        self._seed(d, label="s6")
        said = self._said(self._named(d, rows), "seeded here")
        self.assertEqual((len(said), "L0006" in said[0], "L0001" in said[0]), (1, True, False))
        # A library that becomes a mirror hears of all replaced texts in one warning.
        fresh = self.db("fresh.sqlite3")
        self._seed(fresh, label="s6")
        res = self._named(fresh, rows, mode="mirror")
        self.assertTrue(self._said(res, "said something else here"))
        self.assertEqual(self._said(res, "seeded here"), [])

    def test_only_a_retired_seeded_rule_whose_upstream_copy_came_in_is_called_that(self):
        words = "seeded and retired here"
        # One claim carries the labels of a retired row and of a live one: the live row becomes the claim.
        d = self.db("two.sqlite3")
        self._named(d, self.GAPPED)
        dead, live = self._seed(d, "Seeded one", label="s1"), self._seed(d, "Seeded two", label="s2")
        store.retire_claim(d.conn, d.admin, {"id": dead, "reason": "not wanted"})
        res = self._named(d, self.GAPPED + [self._seeded_label(_claim(6, "Rule six"), "s1", "s2")])
        self.assertEqual((res["renumbered"]["claims"], self._said(res, words)), ({live: "L0006"}, []))
        for retired in (False, True):
            with self.subTest(retired=retired):
                d = self.db(f"r{retired}.sqlite3")
                self._named(d, self.GAPPED)
                self._seed(d, "Rule six", "Body of Rule six.", label="s1")
                self._named(d, self.GAPPED + [_claim(6, "Rule six")])     # the seeded row is L0006 now
                if retired:
                    # Retired under its number, which it keeps: no copy of it comes in under the label's new claim.
                    store.retire_claim(d.conn, d.admin, {"id": "L0006", "reason": "not wanted"})
                    six = _claim(6, "Rule six")
                else:
                    six = _claim(6, "Quite another rule")                # live, and it loses its number
                res = self._named(d, self.GAPPED + [six, self._seeded_label(_claim(7, "Rule seven"), "s1")])
                self.assertEqual(d.titles()["L0007"], "Rule seven")
                self.assertEqual(self._said(res, words), [])

    def test_a_rule_under_a_local_id_is_compared_with_the_first_of_two_alike_and_not_when_superseded(self):
        d = self.db()
        self._named(d, self.GAPPED)
        mine, old = (store.post_claim(d.conn, d.prof, d.user, {"title": t, "body": f"Body of {t}.", "sections": [TC]})["id"] for t in ("Mine", "Old"))
        d.conn.execute("UPDATE claims SET status = 'superseded' WHERE id = ?", (old,))
        res = self._named(d, self.GAPPED + [_claim(6, "Mine"), _claim(7, "Mine"), _claim(8, "Old")])
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0006)"])

    def test_the_list_of_claims_whose_diff_tags_alone_changed(self):
        d = self.db()
        self._named(d, self.GAPPED)
        tag = list(isa.load_pack("x64-msvc").symptom_ids)[0]
        res = self._named(d, self._with(self.GAPPED, "L0002", symptoms=[tag]))
        self.assertEqual((res["lists"]["retagged"], res["lists"]["updated"], res["claims_updated"]), (["L0002"], [], 1))

    def test_a_boards_labels_stay_on_its_rows_when_the_database_becomes_a_mirror(self):
        d = self.db()
        d.sync(dict(_bundle([_claim(12, "Board rule")]), numbering="source"), self.root)
        d.sync(_bundle(self.GAPPED), self.root, mode="mirror", force=True)
        self.assertEqual(d.titles()[store.resolve_claim_id(d.conn, "upstream:src-l0012")], "Board rule")

    # -- import mode

    def test_import_knows_a_retitled_rule_by_its_label_and_body(self):
        d = self.db()
        self._named(d, self.GAPPED, mode="import")
        res = self._named(d, self._with(self.GAPPED, "L0004", title="Rule four, renamed"))
        self.assertEqual((res["claims_imported"], res["claims_skipped"], res["lists"]), (0, 4, {}))

    def test_import_knows_a_seeded_rule_by_its_seed_label_and_no_other_teams(self):
        d = self.db()
        self._seed(d, "Seed wording", label="s6")
        six = _claim(6, "Rule six")
        res = self._named(d, [self._seeded_label(six, "s6")], mode="import")
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (0, 1))
        res = self._named(d, [self._seeded_label(six, "s6", team="another-team")])
        self.assertEqual((res["claims_imported"], res["claims_skipped"]), (1, 0))


    # ---- what the tests of the ninth round showed in the code ----

    def test_a_bundle_a_mirror_can_hold_nothing_of_still_answers_with_the_lists(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        res = d.sync(_bundle([]), self.root)
        self.assertEqual(res["lists"], {})
        self.assertTrue(any("nothing was changed" in w for w in res["warnings"]))

    def test_import_names_the_claim_the_store_cannot_take_and_nothing_changes(self):
        for extra, word in (({"isa": "arm64-new"}, "arm64-new"), ({"kind": "odd-kind"}, "'kind' must be one of")):
            with self.subTest(extra=extra):
                d = self.db(f"imp-{len(word)}.sqlite3")
                d.sync(_bundle(self.GAPPED), self.root, mode="import")
                before = d.dump()
                with self.assertRaises(ValueError) as cm:
                    d.sync(_bundle(self.GAPPED + [dict(_claim(9, "New"), **extra)]), self.root, mode="import")
                self.assertIn("upstream claim 'L0009' cannot be stored here", str(cm.exception))
                self.assertIn(word, str(cm.exception))
                self.assertEqual(d.dump(), before)
        # On the command line: one message, exit code 2, and the database as it was.
        d = self.db("imp-cli.sqlite3")
        d.sync(_bundle(self.GAPPED), self.root, mode="import")
        d.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        n = d.conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        f = self.root / "isa-import.json"
        f.write_text(json.dumps(_bundle(self.GAPPED + [_claim(8, "Good"), dict(_claim(9, "New"), isa="arm64-new")])), encoding="utf-8")
        d.close()
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["sync", "--db", str(d.path), "--upstream", str(f), "--import"]), 2)
        self.assertIn("upstream claim 'L0009'", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        conn = store.connect(str(d.path))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0], n)      # 'Good' was rolled back too
        finally:
            conn.close()

    def test_a_roadmap_the_store_cannot_take_is_named_in_both_modes(self):
        for mode, shown in (("mirror", "upstream roadmap RM004 cannot"), ("import", "upstream roadmap 'RM004' cannot")):
            with self.subTest(mode=mode):
                d = self.db(f"rm-{mode}.sqlite3")
                d.sync(_bundle(self.GAPPED), self.root, mode=mode)
                before = d.dump()
                with self.assertRaises(ValueError) as cm:
                    d.sync(_bundle(self.GAPPED, [dict(_roadmap(4, "P"), status="paused-new")]), self.root, mode=mode)
                self.assertIn(shown, str(cm.exception))
                self.assertIn("roadmap status must be one of", str(cm.exception))
                self.assertEqual(d.dump(), before)

    def test_a_retired_seeded_rule_with_two_seed_labels_is_named_once(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        i = store.post_claim(d.conn, d.prof, d.seed_actor, {"title": "Seed", "body": "b", "sections": [TC], "team": "seed", "labels": ["s1", "s2"]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": i, "reason": "x"})
        res = d.sync(_bundle(self.GAPPED + [dict(_claim(7, "Seed new"), labels=[{"team": "seed", "label": "s1"}, {"team": "seed", "label": "s2"}])]), self.root)
        said = [w for w in res["warnings"] if "seeded and retired here" in w]
        self.assertEqual(len(said), 1)
        self.assertTrue(said[0].startswith("1 rule(s) "), said[0])
        self.assertEqual(said[0].count("L0007"), 1)

    def test_a_seeded_rule_set_aside_and_then_retired_is_named_when_the_upstream_exports_it(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        store.post_claim(d.conn, d.prof, d.seed_actor, {"title": "Rule six", "body": "Body of Rule six.", "sections": [TC], "team": "seed", "labels": ["s1"]})
        more = self.GAPPED + [_claim(3, "Rule 3")]
        d.sync(_bundle(more + [_claim(6, "Rule six")]), self.root)                       # the seeded row becomes L0006
        res = d.sync(_bundle(more + [_claim(6, "Quite another")]), self.root)            # and loses the number again
        aside = res["lists"]["set_aside"][0]
        store.retire_claim(d.conn, d.admin, {"id": aside, "reason": "not wanted"})
        res = d.sync(_bundle(more + [_claim(6, "Quite another"), dict(_claim(7, "Rule six"), labels=[{"team": "seed", "label": "s1"}])]), self.root)
        rows = {r["id"]: r["status"] for r in d.conn.execute("SELECT id, status FROM claims WHERE title = 'Rule six'")}
        self.assertEqual(rows, {"L0007": "proposed", aside: "retired"})
        self.assertTrue(any("seeded and retired here" in w and "L0007" in w for w in res["warnings"]), res["warnings"])
        # Said once: the next sync of the same export says nothing about it.
        res = d.sync(_bundle(more + [_claim(6, "Quite another"), dict(_claim(7, "Rule six"), labels=[{"team": "seed", "label": "s1"}])]), self.root)
        self.assertFalse(any("seeded and retired here" in w for w in res["warnings"]))


    # ---- what the last review found ----

    def _probed(self) -> tuple[list[dict], dict]:
        """Three exported claims with probes, and a changed copy of the first one's probe."""
        seed = self.db("probed-seed.sqlite3")
        importers.seed_synthetic_probes(seed.conn, seed.prof, pathlib.Path(importers.__file__).parent.parent / "probes", seed.seed_actor)
        claims = [c for c in self._export(seed)["claims"] if c.get("probe")][:3]
        probe = claims[0]["probe"]
        probe = json.loads(probe) if isinstance(probe, str) else json.loads(json.dumps(probe))
        inner = probe["probe"] if isinstance(probe.get("probe"), dict) else probe
        inner["source_a"] = inner["source_a"] + "\n// changed on the mirror\n"
        return claims, probe

    def test_a_rule_the_owner_retired_does_not_take_an_upstream_id_at_the_conversion(self):
        # The owner posted a rule here, posted it to the library too, and retired the copy here.
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "posted to the library"})
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        res = d.sync(_bundle(up), self.root, mode="mirror")
        rows = {r["id"]: r["status"] for r in d.conn.execute("SELECT id, status FROM claims WHERE title = 'My rule'")}
        self.assertEqual(rows, {"L0007": "proposed", res["renumbered"]["claims"][mine]: "retired"})
        self.assertGreater(store.ID_RE.match(res["renumbered"]["claims"][mine]).group(1), str(store.LOCAL_ID_BASE))
        self.assertIn("L0007", [c["id"] for c in self._export(d)["claims"]])
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])      # a retired copy is no twin
        again = d.sync(_bundle(up), self.root)
        self.assertEqual((again["claims_imported"], again["claims_updated"], again["renumbered"]["claims"]), (0, 0, {}))
        # The upstream's later amendment is followed: the row under its id is not the retired one.
        res = d.sync(_bundle(self._with(up, "L0007", body="My body, corrected.")), self.root)
        self.assertEqual((res["claims_updated"], store.get_claim(d.conn, "L0007")["body"]), (1, "My body, corrected."))

    def test_a_live_copy_and_not_a_retired_one_takes_the_upstream_id(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        dead = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": dead, "reason": "posted twice"})
        d.conn.execute("DELETE FROM search_index WHERE ref_id = ?", (dead,))      # (posting the same title again is refused while it is indexed)
        live = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule ", "body": "My body.", "sections": [TC]})["id"]
        store.record_applied(d.conn, d.user, {"id": live, "target": "unit:x/y.exe::0x00401000", "verdict": "MATCH", "note": "mine"})
        res = d.sync(_bundle(self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]), self.root, mode="mirror")
        self.assertEqual(res["renumbered"]["claims"][live], "L0007")
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = 'L0007'").fetchone()[0], "proposed")
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM applied_records")], ["L0007"])
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])

    def test_a_seeded_rule_retired_here_is_copied_in_active_also_when_the_words_are_the_same(self):
        # A database that holds seeded rules alone is not asked how to keep it because one of them was retired.
        d = self.db()
        a = self._seed(d, "Seeded A", "Seed text A.", "seed-a")
        b = self._seed(d, "Seeded B", "Seed text B.", "seed-b")
        store.retire_claim(d.conn, d.admin, {"id": b, "reason": "not wanted here"})
        up = [dict(_claim(1, "Seeded A"), body="Seed text A.", labels=[{"team": "seed", "label": "seed-a"}]),
              dict(_claim(7, "Seeded B"), body="Seed text B.", labels=[{"team": "seed", "label": "seed-b"}])]
        res = d.sync(_bundle(up), self.root)                                   # no flag, and no question
        rows = {r["id"]: r["status"] for r in d.conn.execute("SELECT id, status FROM claims WHERE title = 'Seeded B'")}
        self.assertEqual(rows, {"L0007": "proposed", self.LOCAL_1: "retired"})
        self.assertEqual(res["lists"]["seeded_and_retired_here"], ["L0007"])
        self.assertTrue(any("seeded and retired here" in w and "L0007" in w for w in res["warnings"]))
        self.assertEqual(store.resolve_claim_id(d.conn, "seed:seed-b"), "L0007")
        self.assertEqual([c["id"] for c in self._export(d)["claims"]], ["L0001", "L0007"])
        again = d.sync(_bundle(up), self.root)
        self.assertEqual((again["claims_imported"], again["renumbered"]["claims"], again["lists"]["seeded_and_retired_here"]), (0, {}, []))
        self.assertEqual(a, "L0001")

    def test_a_rule_retired_here_under_its_upstream_label_stays_retired_under_the_number(self):
        # A row an old sync wrote stands for its upstream number: the owner's retirement of it is kept.
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        store.retire_claim(d.conn, d.admin, {"id": "L0003", "reason": "wrong here"})      # the old mirror's L0003 is the upstream's L0004
        res = d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(res["renumbered"]["claims"]["L0003"], "L0004")
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = 'L0004'").fetchone()[0], "retired")

    def test_the_same_text_notice_leaves_out_a_pair_that_is_settled(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        res = d.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0007)"])
        self.assertTrue(any("mark it a duplicate" in w for w in res["warnings"]))
        # Folded onto the upstream's row: settled, no longer named.
        store.mark_duplicate(d.conn, d.admin, {"id": mine, "duplicate_of": "L0007"})
        res = d.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])
        self.assertFalse(any("say exactly what the export holds" in w for w in res["warnings"]))

    def test_the_same_text_notice_does_not_advise_retiring_the_only_live_copy(self):
        for how in ("retired", "folded"):
            with self.subTest(how=how):
                d = self.db(f"twin-{how}.sqlite3")
                up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
                d.sync(_bundle(up), self.root)
                d.conn.execute("DELETE FROM search_index WHERE ref_id = 'L0007'")      # (so that the same title can be posted)
                mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
                if how == "retired":
                    store.retire_claim(d.conn, d.admin, {"id": "L0007", "reason": "kept my own"})
                else:
                    store.mark_duplicate(d.conn, d.admin, {"id": "L0007", "duplicate_of": mine})
                res = d.sync(_bundle(up), self.root)
                self.assertEqual(res["lists"]["same_text_under_local_id"], [])
                self.assertFalse(any("say exactly what the export holds" in w for w in res["warnings"]))

    def test_a_probe_that_a_sync_replaces_is_kept_in_the_revision(self):
        claims, changed = self._probed()
        cid = claims[0]["id"]
        d = self.db()
        d.sync(_bundle(claims), self.root)
        store.amend_claim(d.conn, d.admin, {"id": cid, "probe": changed, "reason": "tried something here"})
        d.sync(_bundle(claims), self.root)                                     # the same export: the change made here stays
        self.assertIn("changed on the mirror", json.dumps(store.get_claim(d.conn, cid)["probe"]))
        res = d.sync(_bundle(self._with(claims, cid, fix="Do it the other way.")), self.root)
        self.assertEqual((res["lists"]["updated"], res["lists"]["retagged"]), ([cid], []))
        self.assertNotIn("changed on the mirror", json.dumps(store.get_claim(d.conn, cid)["probe"]))
        snaps = [json.loads(r[0]) for r in d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = ? ORDER BY revision", (cid,))]
        self.assertIn("changed on the mirror", json.dumps(snaps[-1]["replaced_probe"]))
        self.assertTrue(all("replaced_probe" not in s for s in snaps[:-1]))      # an amendment made here records none

    def test_a_probe_changed_on_an_old_mirror_is_kept_when_the_conversion_replaces_it(self):
        claims, changed = self._probed()
        cid = claims[0]["id"]
        d = self.db()
        d.old_style_sync(_bundle(claims))
        old = store.resolve_claim_id(d.conn, f"upstream:up-{cid.lower()}")
        store.amend_claim(d.conn, d.admin, {"id": old, "probe": changed, "reason": "tried something here"})
        res = d.sync(_bundle(claims), self.root)
        self.assertEqual(res["lists"]["updated"], [cid])
        self.assertTrue(any("is in its revisions" in w and cid in w for w in res["warnings"]))
        snaps = [json.loads(r[0]) for r in d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = ? ORDER BY revision", (cid,))]
        self.assertIn("changed on the mirror", json.dumps(snaps[-1]["replaced_probe"]))

    def test_a_change_of_the_probe_alone_is_listed_as_updated(self):
        claims, changed = self._probed()
        cid = claims[0]["id"]
        d = self.db()
        d.sync(_bundle(claims), self.root)
        res = d.sync(_bundle(self._with(claims, cid, probe=changed)), self.root)
        self.assertEqual((res["claims_updated"], res["lists"]["updated"], res["lists"]["retagged"], res["lists"]["retitled"]), (1, [cid], [], []))
        snap = json.loads(d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = ? ORDER BY revision DESC LIMIT 1", (cid,)).fetchone()[0])
        self.assertNotIn("changed on the mirror", json.dumps(snap["replaced_probe"]))      # it holds the probe that was replaced

    def test_every_warning_that_is_cut_short_has_its_list(self):
        d = self.db()
        seeded = [self._seed(d, f"Seeded {n}", f"Seed text {n}.", f"seed-{n}") for n in range(1, 26)]
        for i in seeded:
            store.retire_claim(d.conn, d.admin, {"id": i, "reason": "not wanted here"})
        up = [dict(_claim(100 + n, f"Seeded {n}"), body=f"Other words {n}.", labels=[{"team": "seed", "label": f"seed-{n}"}]) for n in range(1, 26)]
        plans = [_roadmap(n, f"Plan {n}") for n in range(1, 26)]
        res = d.sync(_bundle(up, plans), self.root)
        self.assertTrue(any("seeded and retired here" in w and "and 5 more" in w for w in res["warnings"]))
        self.assertEqual(res["lists"]["seeded_and_retired_here"], [f"L{100 + n:04d}" for n in range(1, 26)])
        res = d.sync(_bundle(up, [dict(p, title=p["title"] + " (renamed)") for p in plans]), self.root)
        self.assertTrue(any("the upstream's title differs now" in w and "and 5 more" in w for w in res["warnings"]))
        self.assertEqual(res["lists"]["roadmaps_retitled"], [f"RM{n:03d}" for n in range(1, 26)])
        self.assertEqual(sorted(res["lists"]), sorted([
            "set_aside", "updated", "retitled", "retagged", "claims_not_in_export", "roadmaps_not_in_export", "labels_not_copied",
            "labels_moved", "placed_by_seed_label", "same_text_under_local_id", "retired_here_same_text_copied_in", "seeded_and_retired_here",
            "retired_here_active_upstream", "roadmaps_retitled", "labels_removed", "older_copies_folded",
            "withdrawn_upstream", "withdrawn_upstream_kept", "active_upstream_again",
        ]))

    def test_rules_retired_here_whose_number_holds_an_active_rule_now_are_listed(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        store.retire_claim(d.conn, d.admin, {"id": "L0003", "reason": "wrong here"})      # the upstream's L0004
        res = d.sync(_bundle(self._with(self.GAPPED, "L0004", title="Rewritten", body="All new.")), self.root)
        self.assertEqual(len(res["lists"]["retired_here_active_upstream"]), 1)
        gone = res["lists"]["retired_here_active_upstream"][0]
        self.assertEqual((d.titles()[gone], d.titles()["L0004"]), ("Rule four", "Rewritten"))
        self.assertTrue(any("had been retired here" in w and gone in w for w in res["warnings"]))

    def test_upstream_labels_a_sync_removes_are_listed(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        d.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, 'upstream', 'up-l0777', '2026-01-01T00:00:00Z')", (mine,))
        res = d.sync(_bundle(self.GAPPED), self.root)
        self.assertEqual(res["lists"]["labels_removed"], [f"{mine} (up-l0777)"])
        self.assertIsNone(d.conn.execute("SELECT 1 FROM claim_labels WHERE label = 'up-l0777'").fetchone())

    def test_every_guard_of_the_schema_is_back_after_a_sync_that_moved_a_label_and_renumbered(self):
        def guards(conn) -> dict[str, str]:
            return {r[0]: r[1] for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")}

        d = self.db()
        want = guards(d.conn)
        self.assertGreaterEqual(set(want), {"claim_labels_no_update", "claim_labels_no_delete"})
        self.assertTrue(any("UPDATE ON match_records" in sql for sql in want.values()))      # (whatever that guard is called)
        d.old_style_sync(_bundle(self._with(self.GAPPED, "L0004", labels=[{"team": "teamx", "label": "x3"}])))
        d.sync(_bundle(self._with(self.GAPPED, "L0004", labels=[{"team": "teamx", "label": "x3"}])), self.root)      # renumbers
        self.assertEqual(guards(d.conn), want)
        res = d.sync(_bundle(self._with(self.GAPPED, "L0004", title="Rewritten", body="All new.", labels=[{"team": "teamx", "label": "x3"}])), self.root)
        self.assertEqual(len(res["lists"]["labels_moved"]), 1)                 # move_label ran
        self.assertEqual(guards(d.conn), want)

    def test_a_roadmap_the_owner_made_with_an_upstream_title_keeps_out_of_the_upstreams_number(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one"), _roadmap(3, "Plan three")]))
        mine = store.create_roadmap(d.conn, d.user, dict(_roadmap(9, "Plan four"), id="", targets=[{"target": "0x00409900", "size": 16, "state": "open"}]))["id"]
        res = d.sync(_bundle(self.GAPPED, [_roadmap(1, "Plan one"), _roadmap(3, "Plan three"), _roadmap(4, "Plan four")]), self.root, mode="mirror")
        self.assertGreater(store.ROADMAP_ID_RE.match(res["renumbered"]["roadmaps"][mine]).group(1), str(store.LOCAL_ID_BASE))
        r4 = store.get_roadmap(d.conn, "RM004")
        self.assertEqual([t["target"] for t in r4["targets"]], ["0x00400400"])
        self.assertEqual([t["target"] for t in store.get_roadmap(d.conn, res["renumbered"]["roadmaps"][mine])["targets"]], ["0x00409900"])

    def test_the_answer_to_a_bundle_a_mirror_can_hold_nothing_of_has_every_key_and_true_counts(self):
        d = self.db()
        full = d.sync(_bundle(self.GAPPED), self.root)
        odd = [dict(_claim(n, f"Odd {n}"), id=f"X-{n}") for n in (1, 2, 3)]
        res = d.sync(_bundle(odd, [dict(_roadmap(1, "Odd plan"), id="PLAN-1")]), self.root)
        self.assertEqual(sorted(res), sorted(full))
        self.assertEqual((res["mode"], res["claims_imported"], res["claims_updated"], res["claims_skipped"], res["roadmaps_imported"], res["roadmaps_skipped"]), ("mirror", 0, 0, 0, 0, 0))
        self.assertTrue(any("3 claim(s) and 1 roadmap(s)" in w for w in res["warnings"]), res["warnings"])

    def test_an_export_with_no_claim_and_no_roadmap_says_so(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        before = d.titles()
        res = d.sync(_bundle([]), self.root)
        self.assertEqual((res["mode"], d.titles()), ("empty", before))
        self.assertTrue(any("holds no claim and no roadmap" in w for w in res["warnings"]), res["warnings"])

    def test_a_rule_retired_here_that_comes_back_as_the_upstreams_is_named_once(self):
        # The owner retired a rule here; the export holds the same words, so the upstream's rule is copied in, active.
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "posted to the library"})
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        res = d.sync(_bundle(up), self.root, mode="mirror")
        local = res["renumbered"]["claims"][mine]
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [f"{local} (= L0007)"])
        self.assertTrue(any("folded onto another rule here, say exactly" in w and local in w and "L0007" in w for w in res["warnings"]), res["warnings"])
        again = d.sync(_bundle(up), self.root)                                 # said once: at the sync that copies it in
        self.assertEqual(again["lists"]["retired_here_same_text_copied_in"], [])
        self.assertFalse(any("folded onto another rule here, say exactly" in w for w in again["warnings"]), again["warnings"])

    def test_a_rule_retired_on_a_mirror_is_named_when_the_upstream_takes_it_in_later(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        live = store.post_claim(d.conn, d.prof, d.user, {"title": "My other rule", "body": "Other body.", "sections": [TC]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "posted to the library"})
        self.assertEqual(d.sync(_bundle(self.GAPPED), self.root)["lists"]["retired_here_same_text_copied_in"], [])
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body."), dict(_claim(8, "My other rule"), body="Other body.")]
        res = d.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [f"{mine} (= L0007)"])
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{live} (= L0008)"])      # a live copy is a twin, not this notice
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = ?", (mine,)).fetchone()[0], "retired")
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = 'L0007'").fetchone()[0], "proposed")

    def test_the_retired_copy_notice_leaves_out_what_the_seed_notice_names(self):
        d = self.db()
        b = self._seed(d, "Seeded B", "Seed text B.", "seed-b")
        store.retire_claim(d.conn, d.admin, {"id": b, "reason": "not wanted here"})
        res = d.sync(_bundle([dict(_claim(7, "Seeded B"), body="Seed text B.", labels=[{"team": "seed", "label": "seed-b"}])]), self.root)
        self.assertEqual((res["lists"]["seeded_and_retired_here"], res["lists"]["retired_here_same_text_copied_in"]), (["L0007"], []))
        self.assertEqual(sum("retired here" in w for w in res["warnings"]), 1, res["warnings"])

    # ------------------------------------------------------------------ what the last mutation run showed

    def test_the_same_text_notice_leaves_out_a_superseded_copy_on_either_side(self):
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        d = self.db("sup-local.sqlite3")                                        # the local copy was superseded here
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        d.conn.execute("UPDATE claims SET status = 'superseded' WHERE id = ?", (mine,))
        res = d.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])
        self.assertFalse(any("say exactly what the export holds under an upstream id; both" in w for w in res["warnings"]), res["warnings"])
        e = self.db("sup-upstream.sqlite3")                                     # the upstream's row was superseded here
        e.sync(_bundle(up), self.root)
        e.conn.execute("DELETE FROM search_index WHERE ref_id = 'L0007'")      # (so that the same title can be posted)
        store.post_claim(e.conn, e.prof, e.user, {"title": "My rule", "body": "My body.", "sections": [TC]})
        e.conn.execute("UPDATE claims SET status = 'superseded' WHERE id = 'L0007'")
        res = e.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [])

    def test_a_rule_retired_on_the_mirror_stays_retired_when_the_upstream_posts_it_again(self):
        six = [_claim(n, f"Rule {n}") for n in range(1, 7)]
        d = self.db()
        d.sync(_bundle(six), self.root)
        store.retire_claim(d.conn, d.admin, {"id": "L0002", "reason": "not wanted on this mirror"})
        # Upstream: L0002 retired and posted again word for word as L0007.
        now = [dict(c) for c in six if c["id"] != "L0002"] + [dict(six[1], id="L0007")]
        res = d.sync(_bundle(now), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({"L0002": "L0007"}, 0))
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = 'L0007'").fetchone()[0], "retired")
        self.assertIsNone(d.conn.execute("SELECT 1 FROM claims WHERE id = 'L0002'").fetchone())
        self.assertNotIn("L0007", [c["id"] for c in self._export(d)["claims"]])
        again = d.sync(_bundle(now), self.root)
        self.assertEqual((again["renumbered"]["claims"], again["claims_imported"], again["claims_updated"]), ({}, 0, 0))

    def test_a_database_whose_only_own_rule_is_retired_is_still_asked_how_to_keep_it(self):
        # (a rule SEEDED and retired here is no row to ask about; one the owner made is: its id changes under --mirror)
        d = self.db()
        self._seed(d, "Seeded A", "Seed text A.", "seed-a")
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})["id"]
        store.retire_claim(d.conn, d.admin, {"id": mine, "reason": "no longer true"})
        up = [dict(_claim(1, "Seeded A"), body="Seed text A.", labels=[{"team": "seed", "label": "seed-a"}]), _claim(2, "Rule two")]
        before = d.dump()
        with self.assertRaises(importers.SyncModeNeeded) as cm:
            d.sync(_bundle(up), self.root)
        self.assertIn("--mirror", str(cm.exception))
        self.assertEqual(d.dump(), before)
        res = d.sync(_bundle(up), self.root, mode="mirror")
        self.assertEqual(res["renumbered"]["claims"], {mine: self.LOCAL_1})
        self.assertEqual(d.conn.execute("SELECT status FROM claims WHERE id = ?", (self.LOCAL_1,)).fetchone()[0], "retired")
        self.assertEqual(d.titles()["L0002"], "Rule two")

    def test_a_sync_that_leaves_the_probe_alone_records_no_replaced_probe(self):
        claims, _changed = self._probed()
        cid = claims[0]["id"]
        d = self.db()
        d.sync(_bundle(claims), self.root)
        res = d.sync(_bundle(self._with(claims, cid, fix="Do it the other way.")), self.root)
        self.assertEqual(res["lists"]["updated"], [cid])
        snaps = [json.loads(r[0]) for r in d.conn.execute("SELECT snapshot FROM revisions WHERE claim_id = ? ORDER BY revision", (cid,))]
        self.assertGreaterEqual(len(snaps), 2)
        self.assertTrue(all("replaced_probe" not in s for s in snaps), snaps[-1].keys())

    # ------------------------------------------------------------------ what the check of the last fixes found

    def _twice(self, d: _Db) -> tuple[str, str]:
        """The owner's rule 'My rule', posted twice with the same words."""
        a = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        d.conn.execute("DELETE FROM search_index WHERE ref_id = ?", (a,))      # (so that the same title can be posted)
        b = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        return a, b

    def test_a_folded_copy_does_not_take_the_upstream_id_from_the_live_one(self):
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        for folded_first in (True, False):
            with self.subTest(folded_first=folded_first):
                d = self.db(f"fold-{folded_first}.sqlite3")
                d.old_style_sync(_bundle(self.GAPPED))
                a, b = self._twice(d)
                gone, live = (a, b) if folded_first else (b, a)
                store.mark_duplicate(d.conn, d.admin, {"id": gone, "duplicate_of": live})
                store.record_applied(d.conn, d.user, {"id": live, "target": "unit:x/y.exe::0x00401000", "verdict": "MATCH", "note": "mine"})
                res = d.sync(_bundle(up), self.root, mode="mirror")
                ren = res["renumbered"]["claims"]
                self.assertEqual(ren[live], "L0007")
                self.assertGreater(store.ID_RE.match(ren[gone]).group(1), str(store.LOCAL_ID_BASE))
                self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [(ren[gone], "L0007")])
                self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM applied_records")], ["L0007"])
                self.assertIn("L0007", [c["id"] for c in self._export(d)["claims"]])
                self.assertEqual((res["claims_imported"], res["lists"]["same_text_under_local_id"], res["lists"]["retired_here_same_text_copied_in"]), (0, [], []))
                again = d.sync(_bundle(up), self.root)
                self.assertEqual((again["renumbered"]["claims"], again["claims_imported"], again["claims_updated"], again["warnings"]), ({}, 0, 0, []))

    def test_a_rule_folded_here_onto_another_rule_is_copied_in_active_and_named(self):
        # The only copy here is folded onto ANOTHER rule of the owner's: it takes no upstream id, on a database becoming
        # a mirror or on a mirror; the upstream's rule comes in, active, and the result names the pair once.
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]
        for kind in ("old mirror", "mirror"):
            with self.subTest(kind=kind):
                d = self.db(f"foldother-{kind[:3]}.sqlite3")
                if kind == "old mirror":
                    d.old_style_sync(_bundle(self.GAPPED))
                else:
                    d.sync(_bundle(self.GAPPED), self.root)
                mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
                other = store.post_claim(d.conn, d.prof, d.user, {"title": "My better rule", "body": "Better.", "sections": [TC]})["id"]
                store.mark_duplicate(d.conn, d.admin, {"id": mine, "duplicate_of": other})
                res = d.sync(_bundle(up), self.root, mode="mirror" if kind == "old mirror" else None)
                ren = res["renumbered"]["claims"]
                mine, other = ren.get(mine, mine), ren.get(other, other)
                self.assertEqual(res["claims_imported"], 1)
                self.assertEqual(d.conn.execute("SELECT status, harness FROM claims WHERE id = 'L0007'").fetchone()[1], "odl sync")
                self.assertGreater(store.ID_RE.match(mine).group(1), str(store.LOCAL_ID_BASE))
                self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [(mine, other)])
                self.assertIn("L0007", [c["id"] for c in self._export(d)["claims"]])
                self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [f"{mine} (= L0007)"])
                self.assertTrue(any("folded onto another rule here, say exactly" in w and mine in w for w in res["warnings"]), res["warnings"])
                self.assertEqual(res["lists"]["same_text_under_local_id"], [])
                again = d.sync(_bundle(up), self.root)
                self.assertEqual((again["claims_imported"], again["renumbered"]["claims"], again["lists"]["retired_here_same_text_copied_in"]), (0, {}, []))

    def test_a_seeded_rule_folded_here_is_copied_in_active_without_a_question(self):
        d = self.db()
        a = self._seed(d, "Seeded A", "Seed text A.", "seed-a")
        b = self._seed(d, "Seeded B", "Seed text B.", "seed-b")
        store.mark_duplicate(d.conn, d.admin, {"id": b, "duplicate_of": a})
        up = [dict(_claim(1, "Seeded A"), body="Seed text A.", labels=[{"team": "seed", "label": "seed-a"}]),
              dict(_claim(7, "Seeded B"), body="Seed text B.", labels=[{"team": "seed", "label": "seed-b"}])]
        res = d.sync(_bundle(up), self.root)                                   # no flag, and no question
        self.assertEqual(res["lists"]["seeded_and_retired_here"], ["L0007"])
        self.assertTrue(any("seeded and retired here (or folded" in w and "L0007" in w for w in res["warnings"]), res["warnings"])
        self.assertEqual(d.conn.execute("SELECT harness FROM claims WHERE id = 'L0007'").fetchone()[0], "odl sync")
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [(self.LOCAL_1, "L0001")])
        self.assertEqual([c["id"] for c in self._export(d)["claims"]], ["L0001", "L0007"])
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [])   # the seed notice names it already
        again = d.sync(_bundle(up), self.root)
        self.assertEqual((again["claims_imported"], again["renumbered"]["claims"], again["lists"]["seeded_and_retired_here"]), (0, {}, []))

    def test_a_local_twin_that_another_rule_is_folded_onto_is_still_named(self):
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        dup = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule, said again", "body": "Again.", "sections": [TC]})["id"]
        store.mark_duplicate(d.conn, d.admin, {"id": dup, "duplicate_of": mine})      # `mine` is the canonical side of a fold
        res = d.sync(_bundle(self.GAPPED + [dict(_claim(7, "My rule"), body="My body.")]), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0007)"])

    def test_the_same_text_notice_names_the_copy_that_is_live_here_when_the_export_holds_the_words_twice(self):
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body."), dict(_claim(8, "My rule"), body="My body.")]
        d = self.db()
        d.sync(_bundle(up), self.root)
        store.retire_claim(d.conn, d.admin, {"id": "L0007", "reason": "held twice upstream"})
        d.conn.execute("DELETE FROM search_index WHERE ref_id IN ('L0007', 'L0008')")      # (so that the same title can be posted)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        res = d.sync(_bundle(up), self.root)
        self.assertEqual(res["lists"]["same_text_under_local_id"], [f"{mine} (= L0008)"])

    def test_an_empty_export_into_a_database_kept_with_import_says_so(self):
        d = self.db()
        own = store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})["id"]
        for mode in ("import", None):
            res = d.sync(_bundle([]), self.root, mode=mode)
            self.assertEqual((res["claims_imported"], res["renumbered"]["claims"]), (0, {}))
            self.assertTrue(any("holds no claim and no roadmap" in w for w in res["warnings"]), res["warnings"])
        self.assertEqual(d.titles(), {own: "My own note"})

    def test_the_revision_page_shows_the_probe_a_sync_replaced(self):
        claims, changed = self._probed()
        cid = claims[0]["id"]
        d = self.db()
        d.sync(_bundle(claims), self.root)
        changed = json.loads(json.dumps(changed).replace("changed on the mirror", "changed on the mirror <b>&</b>"))
        store.amend_claim(d.conn, d.admin, {"id": cid, "probe": changed, "reason": "tried something here"})
        d.sync(_bundle(self._with(claims, cid, fix="Do it the other way.")), self.root)
        d.conn.commit()
        last = d.conn.execute("SELECT MAX(revision) FROM revisions WHERE claim_id = ?", (cid,)).fetchone()[0]
        app = server.LibraryApp(d.path, d.prof)
        st, page = app.render_claim_rev(cid, last, "blue", "cozy")
        page = page.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn("Probe this revision replaced", page)
        self.assertIn("changed on the mirror &lt;b&gt;&amp;&lt;/b&gt;", page)
        self.assertNotIn("changed on the mirror <b>", page)
        st, earlier = app.render_claim_rev(cid, last - 1, "blue", "cozy")       # the amendment made here replaced nothing a sync kept
        self.assertNotIn("Probe this revision replaced", earlier.decode("utf-8"))

    def test_a_seeded_rule_folded_on_a_mirror_takes_no_upstream_id_by_its_words(self):
        # On a mirror (not at a conversion), and the export gives the rule no seed label: only the words agree.
        d = self.db()
        d.sync(_bundle(self.GAPPED), self.root)
        s = self._seed(d, "Seeded B", "Seed text B.", "seed-b")
        store.mark_duplicate(d.conn, d.admin, {"id": s, "duplicate_of": "L0001"})
        res = d.sync(_bundle(self.GAPPED + [dict(_claim(7, "Seeded B"), body="Seed text B.")]), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({}, 1))
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [(s, "L0001")])
        self.assertIn("L0007", [c["id"] for c in self._export(d)["claims"]])
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [f"{s} (= L0007)"])

    def test_an_upstream_rule_folded_on_the_mirror_moves_with_its_fold_when_it_is_renumbered(self):
        six = [_claim(n, f"Rule {n}") for n in range(1, 7)]
        d = self.db()
        d.sync(_bundle(six), self.root)
        store.mark_duplicate(d.conn, d.admin, {"id": "L0002", "duplicate_of": "L0003"})
        now = [dict(c) for c in six if c["id"] != "L0002"] + [dict(six[1], id="L0009")]      # retired upstream and posted again
        res = d.sync(_bundle(now), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"]), ({"L0002": "L0009"}, 0))
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")], [("L0009", "L0003")])

    def test_a_folded_rule_the_upstream_rewrites_is_named_as_active_again(self):
        for how in ("retired", "folded"):
            with self.subTest(how=how):
                d = self.db(f"revived-{how}.sqlite3")
                d.sync(_bundle(self.GAPPED), self.root)
                if how == "retired":
                    store.retire_claim(d.conn, d.admin, {"id": "L0002", "reason": "not wanted"})
                else:
                    store.mark_duplicate(d.conn, d.admin, {"id": "L0002", "duplicate_of": "L0001"})
                res = d.sync(_bundle(self._with(self.GAPPED, "L0002", title="Rewritten", body="All new.")), self.root)
                self.assertEqual(res["lists"]["retired_here_active_upstream"], [self.LOCAL_1])
                self.assertTrue(any("had been retired here, or folded" in w and self.LOCAL_1 in w for w in res["warnings"]), res["warnings"])
        d = self.db("revived-live.sqlite3")                                     # a live row that is set aside is not named so
        d.sync(_bundle(self.GAPPED), self.root)
        res = d.sync(_bundle(self._with(self.GAPPED, "L0002", title="Rewritten", body="All new.")), self.root)
        self.assertEqual((res["lists"]["set_aside"], res["lists"]["retired_here_active_upstream"]), ([self.LOCAL_1], []))

    def test_the_owners_put_away_copy_is_named_beside_a_seeded_one(self):
        d = self.db()
        d.old_style_sync(_bundle(self.GAPPED))
        s = self._seed(d, "My rule", "My body.", "seed-b")
        d.conn.execute("DELETE FROM search_index WHERE ref_id = ?", (s,))      # (so that the same title can be posted)
        mine = store.post_claim(d.conn, d.prof, d.user, {"title": "My rule", "body": "My body.", "sections": [TC]})["id"]
        for cid in (s, mine):
            store.retire_claim(d.conn, d.admin, {"id": cid, "reason": "not wanted here"})
        up = self.GAPPED + [dict(_claim(7, "My rule"), body="My body.", labels=[{"team": "seed", "label": "seed-b"}])]
        res = d.sync(_bundle(up), self.root, mode="mirror")
        self.assertEqual(res["lists"]["seeded_and_retired_here"], ["L0007"])
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [f"{res['renumbered']['claims'][mine]} (= L0007)"])

    def test_an_export_of_roadmaps_alone_is_not_called_empty(self):
        d = self.db()
        store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [TC]})
        res = d.sync(_bundle([], [_roadmap(1, "Plan one")]), self.root, mode="import")
        self.assertEqual(res["roadmaps_imported"], 1)
        self.assertFalse(any("holds no claim and no roadmap" in w for w in res["warnings"]), res["warnings"])


if __name__ == "__main__":
    unittest.main()
