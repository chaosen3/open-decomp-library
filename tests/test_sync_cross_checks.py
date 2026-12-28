"""`odl sync` takes the upstream's cross-check results along (rules run on compilers they were not written for)."""
from __future__ import annotations

import dataclasses
import unittest
from unittest import mock

from odl import store
from tests.test_cross_checks import DST, SRC, VERSION, probe
from tests.test_sync_earlier_texts import UpstreamCase
from tests.test_sync_mirror_ids import _Db

OTHER, OTHER_VERSION = "x64/msvc-19.16", "19.16.27051"
NONE = {"added": 0, "left_out": 0}


class SyncCrossCheckTests(UpstreamCase):
    @staticmethod
    def _new(title: str) -> dict:
        return {"title": title, "body": f"Body of {title}.", "sections": [SRC], "probe": probe(f"neg eax|{title}|ret 0", "ret 0")}

    def check(self, cid: str, outcome: str = "holds", toolchain: str = DST, version: str = VERSION, d: _Db | None = None,
              when: str = "", machine: bool = False) -> None:
        d = d or self.up
        rev = d.conn.execute("SELECT revision FROM claims WHERE id = ?", (cid,)).fetchone()[0]
        good = outcome == "holds"
        with mock.patch.object(store, "utc_now", return_value=when or store.utc_now()):
            store.post_cross_check(d.conn, dataclasses.replace(d.user, is_checker=machine), {
                "id": cid, "revision": rev, "toolchain": toolchain, "compiler_version": version, "outcome": outcome,
                "a_instructions": 3, "b_instructions": 2, "checks_passed": 2 if good else 1, "checks_total": 2,
            })

    def shown(self, d: _Db) -> dict[tuple[str, str], tuple[str, bool]]:
        return {(x["claim_id"], x["toolchain"]): (x["outcome"], x["stale"]) for x in store.newest_cross_checks(d.conn)}

    def assertSettled(self, d: _Db, bundle: dict) -> None:
        before = sorted(d.dump().splitlines())
        self.assertEqual(d.sync(bundle, self.root)["cross_checks"], NONE)
        self.assertEqual(sorted(d.dump().splitlines()), before)

    def assertSettledBut(self, d: _Db, left_out: int) -> None:
        self.assertEqual(d.sync(self.export(), self.root)["cross_checks"], {**NONE, "left_out": left_out})

    # ------------------------------------------------------------------ the export

    def test_the_export_has_the_newest_result_of_each_rule_and_compiler_and_no_names(self):
        self.assertEqual(self.export()["cross_checks"], [])
        self.check("L0001", "no_difference")
        self.check("L0001", when="2026-12-01T10:00:00Z")
        self.check("L0002", "differs_otherwise", OTHER, OTHER_VERSION, when="2026-12-02T10:00:00Z")
        self.check("L0003")
        self.check("L0004")
        self.amend(self.up, "L0002", "Rule 2, better")
        store.retire_claim(self.up.conn, self.up.admin, {"id": "L0003", "reason": "wrong"})
        store.mark_duplicate(self.up.conn, self.up.admin, {"id": "L0004", "duplicate_of": "L0005", "note": "the same"})
        b = self.export()
        counts = {"a_instructions": 3, "b_instructions": 2, "checks_total": 2}
        self.assertEqual(b["cross_checks"], [
            {"id": "L0001", "toolchain": DST, "compiler_version": VERSION, "outcome": "holds", "stale": False, "is_machine": False,
             "created_at": "2026-12-01T10:00:00Z", "checks_passed": 2, **counts},
            {"id": "L0002", "toolchain": OTHER, "compiler_version": OTHER_VERSION, "outcome": "differs_otherwise", "stale": True,
             "is_machine": False, "created_at": "2026-12-02T10:00:00Z", "checks_passed": 1, **counts},
        ])
        self.assertNotIn("localuser", str(b["cross_checks"]))

    # ------------------------------------------------------------------ a mirror

    def test_a_mirror_shows_and_uses_the_upstreams_results(self):
        self.check("L0001", machine=True)
        self.check("L0002", "no_difference")
        self.check("L0002", "holds", OTHER, OTHER_VERSION)
        self.amend(self.up, "L0002", "Rule 2, better")
        d = self.db()
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["cross_checks"], {**NONE, "added": 3})
        self.assertEqual(self.shown(d), self.shown(self.up))
        self.assertEqual(self.shown(d)["L0002", DST], ("no_difference", True))
        self.assertEqual(self.export(d)["cross_checks"], self.export()["cross_checks"])      # a mirror of the mirror gets the same
        self.assertEqual({r[0] for r in d.conn.execute("SELECT harness FROM cross_checks")}, {store.SYNC_HARNESS})
        self.assertEqual(
            [x["outcome"] for x in store.list_cross_checks(d.conn, {"id": "L0001", "toolchain": DST})["cross_checks"]], ["holds"])
        self.assertIn("L0001", store._cross_held(d.conn, DST))      # what `find_fix` and `brief` go by
        self.assertSettled(d, self.export())

    def test_a_mirror_follows_new_and_repeated_results(self):
        self.check("L0001", "no_difference", when="2026-12-01T10:00:00Z")
        self.check("L0002")
        d = self.mirror()
        self.check("L0001")                                          # measured again, another outcome
        self.check("L0003")                                          # new
        self.amend(self.up, "L0002", "Rule 2, better")               # the same result, on an older revision now
        self.assertEqual(d.sync(self.export(), self.root)["cross_checks"], {**NONE, "added": 2})
        self.assertEqual(self.shown(d), {("L0001", DST): ("holds", False), ("L0002", DST): ("holds", True), ("L0003", DST): ("holds", False)})
        self.assertEqual(self.shown(d), self.shown(self.up))
        self.assertEqual(len(store.newest_cross_checks(d.conn, claim_id="L0001", history=True)), 2)      # nothing is taken away
        self.assertSettled(d, self.export())
        self.check("L0002")                                          # and measured on the new revision
        self.assertEqual(d.sync(self.export(), self.root)["cross_checks"], {**NONE, "added": 1})
        self.assertEqual(self.shown(d), self.shown(self.up))
        self.assertSettled(d, self.export())

    def test_a_change_a_mirror_does_not_copy_still_marks_the_result_as_older(self):
        self.check("L0001")
        d = self.mirror()
        b = self.export()
        b["cross_checks"][0]["stale"] = True      # the rule was amended upstream in a field a mirror leaves alone
        self.assertEqual(d.sync(b, self.root)["cross_checks"], {**NONE, "added": 1})
        self.assertEqual(self.shown(d), {("L0001", DST): ("holds", True)})
        self.assertSettled(d, b)

    def test_an_older_upstream_leaves_the_results_alone(self):
        self.check("L0001")
        d = self.mirror()
        for b in ({k: v for k, v in self.export().items() if k != "cross_checks"}, dict(self.export(), cross_checks="text"),
                  dict(self.export(), cross_checks=[])):
            self.assertEqual(d.sync(b, self.root)["cross_checks"], NONE)
            self.assertEqual(self.shown(d), {("L0001", DST): ("holds", False)})

    def test_results_posted_on_the_mirror_stay(self):
        self.check("L0001", "no_difference", when="2026-12-01T10:00:00Z")
        self.check("L0002", when="2026-12-05T10:00:00Z")
        d = self.mirror()
        self.check("L0001", d=d, when="2026-12-03T10:00:00Z")                          # newer than the upstream's
        self.check("L0002", "no_difference", d=d, when="2026-12-05T11:00:00Z")         # older than the upstream's next one
        self.check("L0003", d=d)                                                       # the upstream has none
        self.check("L0002", when="2026-12-06T10:00:00Z")
        d.sync(self.export(), self.root)
        self.assertEqual({k: v[0] for k, v in self.shown(d).items()}, {("L0001", DST): "holds", ("L0002", DST): "holds", ("L0003", DST): "holds"})
        self.assertEqual(d.conn.execute("SELECT COUNT(*) FROM cross_checks WHERE harness != ?", (store.SYNC_HARNESS,)).fetchone()[0], 3)
        self.assertSettled(d, self.export())
        self.check("L0001", "differs_otherwise", when="2026-12-07T10:00:00Z")          # and now the upstream's is newer
        d.sync(self.export(), self.root)
        self.assertEqual(self.shown(d)["L0001", DST][0], "differs_otherwise")

    def test_a_rule_with_another_probe_here_gets_no_results(self):
        self.check("L0001")
        self.check("L0002")
        d = self.mirror()
        store.amend_claim(d.conn, d.admin, {"id": "L0001", "probe": probe("neg eax|mine|ret 0", "ret 0"), "reason": "mine"})
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "fix": "Another way to say it.", "reason": "mine"})
        self.assertEqual(self.shown(d), {("L0001", DST): ("holds", True), ("L0002", DST): ("holds", True)})
        self.assertEqual(d.sync(self.export(), self.root)["cross_checks"], {"added": 1, "left_out": 1})
        self.assertEqual(self.shown(d), {("L0001", DST): ("holds", True), ("L0002", DST): ("holds", False)})      # L0002 has the upstream's probe still
        self.assertSettledBut(d, 1)
        self.check("L0001", "no_difference")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["cross_checks"], {**NONE, "left_out": 1})
        self.assertIn("1 cross-check result(s) of the export were not copied", " ".join(res["warnings"]))
        self.assertEqual(self.shown(d)["L0001", DST], ("holds", True))                 # what was measured before the change here

    def test_entries_that_do_not_fit_are_left_out(self):
        self.check("L0001", when="2026-12-01T10:00:00Z")
        good = self.export()["cross_checks"][0]
        bad = [None, "text", 7, [], {}, dict(good, id=None), dict(good, id="L0099"), dict(good, outcome="maybe"), dict(good, outcome=None),
               dict(good, toolchain="x64/unheard-of-1.0"), dict(good, toolchain=None), dict(good, toolchain=SRC, compiler_version="17.00.61030"),
               dict(good, compiler_version="a\nb"), dict(good, checks_passed=5), dict(good, checks_passed="2"), dict(good, a_instructions=-1),
               dict(good, created_at=None), dict(good, created_at="yesterday"), dict(good, created_at=["2026-12-01T10:00:00Z"])]
        d = self.db()
        res = d.sync(dict(self.export(), cross_checks=[*bad, good, dict(good, outcome="no_difference", checks_passed=1)]), self.root)
        self.assertEqual(res["cross_checks"], {**NONE, "added": 1, "left_out": len(bad)})
        self.assertEqual(self.shown(d), {("L0001", DST): ("holds", False)})            # the first one of a rule and compiler counts

    def test_a_result_follows_its_rule_to_another_number(self):
        self.check("L0002")
        d = self.mirror()
        b = self.export()
        ids = {"L0002": "L0003", "L0003": "L0002"}
        for x in (*b["claims"], *b["cross_checks"]):
            x["id"] = ids.get(x["id"], x["id"])
        b["numbering_epoch"] = "other"
        d.sync(b, self.root)
        self.assertEqual(self.rows(d)["L0003"][0], "Rule 2")
        self.assertEqual(self.shown(d), {("L0003", DST): ("holds", False)})

    def test_a_library_with_its_own_numbers_gets_them_too(self):
        self.check("L0002")
        d = self.db()
        store.post_claim(d.conn, d.prof, d.admin, self._new("A rule of its own"))
        store.post_claim(d.conn, d.prof, d.admin, self._new("Rule 4"))      # (found by its title, so it has no upstream label)
        self.check("L0004")
        res = d.sync(self.export(), self.root, mode="import")
        self.assertEqual(res["cross_checks"], {**NONE, "added": 1, "left_out": 1})
        cid = next(i for i, t in d.titles().items() if t == "Rule 2")
        self.assertNotEqual(cid, "L0002")
        self.assertEqual(self.shown(d), {(cid, DST): ("holds", False)})
        self.assertSettledBut(d, 1)


if __name__ == "__main__":
    unittest.main()
