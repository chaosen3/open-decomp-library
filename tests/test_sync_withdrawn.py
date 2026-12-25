"""`odl sync` follows a rule that the upstream retired or folded onto another: the export lists those rules."""
from __future__ import annotations

import unittest

from odl import importers, store
from tests.test_sync_earlier_texts import LOCAL_1, UpstreamCase, _older
from tests.test_sync_mirror_ids import _Db


def _before_0519(bundle: dict) -> dict:
    """The same export as odl 0.5.18 sends it."""
    return {k: v for k, v in bundle.items() if k != "withdrawn"}


def _said(title: str) -> str:
    return store.said_digest(title, f"Body of {title}.")


class SyncWithdrawnTests(UpstreamCase):
    def retire(self, cid: str, reason: str = "wrong", d: _Db | None = None) -> None:
        d = d or self.up
        store.retire_claim(d.conn, d.admin, {"id": cid, "reason": reason})

    def fold(self, cid: str, onto: str, note: str = "the same", d: _Db | None = None) -> None:
        d = d or self.up
        store.mark_duplicate(d.conn, d.admin, {"id": cid, "duplicate_of": onto, "note": note})

    def uphold(self, cid: str, resolution: str, d: _Db | None = None) -> None:
        d = d or self.up
        ch = store.challenge_claim(d.conn, d.user, {"id": cid, "reason": "it is not so"})["challenge_id"]
        store.resolve_challenge(d.conn, d.admin, {"challenge_id": ch, "outcome": "upheld", "resolution": resolution})

    def assertSettled(self, d: _Db, bundle: dict) -> None:
        """Another sync of the same export changes nothing."""
        before = sorted(d.dump().splitlines())      # (a value of `meta` written again moves to its end)
        res = d.sync(bundle, self.root)
        self.assertEqual(sorted(d.dump().splitlines()), before)
        self.assertEqual((res["claims_imported"], res["claims_updated"], res["claims_withdrawn"]), (0, 0, 0))

    def last_reason(self, d: _Db, cid: str) -> str:
        return d.conn.execute("SELECT reason FROM revisions WHERE claim_id = ? ORDER BY revision DESC", (cid,)).fetchone()[0]

    # ------------------------------------------------------------------ the export

    def test_the_export_lists_the_rules_that_were_retired_or_folded(self):
        self.assertEqual(self.export()["withdrawn"], [])
        self.amend(self.up, "L0002", "Rule 2, better")
        self.retire("L0002", "wrong on\ncl 19.29")
        self.uphold("L0003", "both sides are the same")
        self.fold("L0004", "L0005", "one rule twice")
        self.fold("L0005", "L0001", "and once more")
        b = self.export()
        self.assertEqual([c["id"] for c in b["claims"]], ["L0001"])
        self.assertEqual(b["withdrawn"], [
            {"id": "L0002", "folded_onto": None, "reason": "wrong on cl 19.29", "said": sorted([_said("Rule 2"), _said("Rule 2, better")])},
            {"id": "L0003", "folded_onto": None, "reason": "both sides are the same", "said": [_said("Rule 3")]},
            {"id": "L0004", "folded_onto": "L0001", "reason": "one rule twice", "said": [_said("Rule 4")]},      # (where the chain ends)
            {"id": "L0005", "folded_onto": "L0001", "reason": "and once more", "said": [_said("Rule 5")]},
        ])
        self.retire("L0005", "not even that")                                    # folded first, then retired
        self.assertEqual(self.export()["withdrawn"][3], {"id": "L0005", "folded_onto": None, "reason": "not even that", "said": [_said("Rule 5")]})

    def test_values_of_the_wrong_kind_are_ignored(self):
        good = {"id": "L0002", "folded_onto": "L0001", "reason": "why", "said": [_said("Rule 2")]}
        for bad in (None, "text", 7, {"L0002": good}, [None, "L0002", 7, []], [dict(good, id=None)], [dict(good, id=["L0002"])],
                    [dict(good, id=LOCAL_1)], [dict(good, id="RM002")], [dict(good, said=None)], [dict(good, said=["x", 3])],
                    [{"id": "L0002"}], [dict(good, id="L0003")]):
            with self.subTest(withdrawn=bad):
                self.assertEqual(importers._withdrawn({"withdrawn": bad}, {"L0003"}), {})
        self.assertEqual(importers._withdrawn({"withdrawn": [good, dict(good, reason="second")]}, set()), {"L0002": good})
        for onto in (None, 5, "L0002", LOCAL_1, ["L0001"]):
            self.assertIsNone(importers._withdrawn({"withdrawn": [dict(good, folded_onto=onto)]}, set())["L0002"]["folded_onto"])
        for reason, want in ((None, ""), ({"a": 1}, "{'a': 1}"), ("two\nlines", "two lines"), ("w" * 900, "w" * 300), ("\ud800", "")):
            self.assertEqual(importers._withdrawn({"withdrawn": [dict(good, reason=reason)]}, set())["L0002"]["reason"], want)

    # ------------------------------------------------------------------ a mirror

    def test_a_mirror_retires_and_folds_as_the_upstream_did(self):
        d = self.mirror()
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "seen here"})
        self.retire("L0002", "wrong on cl 19.29")
        self.fold("L0004", "L0001", "one rule twice")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["claims_withdrawn"], 2)
        self.assertEqual(res["lists"]["withdrawn_upstream"], ["L0002", "L0004 (= L0001)"])
        self.assertEqual(res["lists"]["claims_not_in_export"], [])
        self.assertEqual(len(res["warnings"]), 1)
        self.assertIn("retired upstream, or folded there", res["warnings"][0])
        self.assertEqual(self.rows(d)["L0002"], ("Rule 2", "retired"))
        self.assertEqual(self.folds(d), {"L0004": "L0001"})
        self.assertIn("retired upstream: wrong on cl 19.29", self.last_reason(d, "L0002"))
        self.assertIn("one rule twice", d.conn.execute("SELECT note FROM claim_duplicates").fetchone()[0])
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], ["L0002"])
        self.assertEqual([c["id"] for c in self.export(d)["claims"]], ["L0001", "L0003", "L0005"])
        self.assertSettled(d, self.export())

    def test_an_export_without_the_list_is_handled_as_before(self):
        d = self.mirror()
        self.retire("L0002")
        self.fold("L0004", "L0001")
        res = d.sync(_before_0519(self.export()), self.root)
        self.assertEqual((res["claims_withdrawn"], res["lists"]["withdrawn_upstream"]), (0, []))
        self.assertEqual(res["lists"]["claims_not_in_export"], ["L0002", "L0004"])
        self.assertTrue(any("does not show why" in w and "L0002, L0004" in w for w in res["warnings"]))
        self.assertEqual({s for _t, s in self.rows(d).values()}, {"proposed"})
        self.assertEqual(self.export(d)["withdrawn"], [])
        # An upgrade of the upstream settles them.
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0002", "L0004 (= L0001)"])

    def test_a_rule_that_was_changed_here_stays(self):
        d = self.mirror()
        self.amend(d, "L0002", "My own words")
        store.amend_claim(d.conn, d.admin, {"id": "L0003", "fix": "My own fix.", "reason": "mine"})
        for i in ("L0002", "L0003", "L0004"):
            self.retire(i)
        for _ in range(2):      # named at every sync, for as long as it is so
            res = d.sync(self.export(), self.root)
            self.assertEqual(res["lists"]["withdrawn_upstream_kept"], ["L0002", "L0003"])
            self.assertTrue(any("stay active here" in w and "L0002, L0003" in w for w in res["warnings"]))
            self.assertFalse(any("does not show why" in w for w in res["warnings"]))
        self.assertEqual(self.rows(d)["L0002"], ("My own words", "proposed"))
        self.assertEqual((self.rows(d)["L0003"][1], self.rows(d)["L0004"][1]), ("proposed", "retired"))
        self.assertSettled(d, self.export())

    def test_a_row_that_says_something_the_rule_never_said_stays(self):
        d = self.mirror()
        self.retire("L0002")
        b = self.export()
        b["withdrawn"][0]["said"] = [_said("Another rule")]
        res = d.sync(b, self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], []))
        self.assertEqual((res["lists"]["claims_not_in_export"], self.rows(d)["L0002"][1]), (["L0002"], "proposed"))

    def test_a_rule_that_is_active_and_listed_as_retired_is_active(self):
        d = self.mirror()
        b = self.export()
        b["withdrawn"] = [{"id": "L0002", "folded_onto": None, "reason": "", "said": [_said("Rule 2")]}]
        self.assertEqual(d.sync(b, self.root)["claims_withdrawn"], 0)
        self.assertEqual(self.export(d)["withdrawn"], [])

    def test_a_rule_that_was_rewritten_and_then_retired(self):
        d = self.mirror()
        self.amend(self.up, "L0002", "Something else entirely")
        self.amend(self.up, "L0003", "All new too")
        self.retire("L0002")
        self.fold("L0003", "L0001")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["withdrawn_upstream"], ["L0002", "L0003 (= L0001)"])
        self.assertEqual(res["lists"]["set_aside"], [])
        self.assertSettled(d, self.export())

    def test_the_rule_it_was_folded_onto_was_put_away_here(self):
        # Following would leave neither of the two on this mirror.
        d = self.mirror()
        self.retire("L0001", d=d)
        self.fold("L0003", "L0004", d=d)                                         # here the other way round than upstream
        self.fold("L0002", "L0001")
        self.fold("L0004", "L0003")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], ["L0002", "L0004"]))
        self.assertEqual({i: s for i, (_t, s) in self.rows(d).items() if s == "retired"}, {"L0001": "retired"})
        self.assertEqual(self.folds(d), {"L0003": "L0004"})
        self.assertSettled(d, self.export())

    def test_the_rule_it_was_folded_onto_was_retired_upstream_later(self):
        d = self.mirror()
        late = self.mirror("late.sqlite3")
        self.fold("L0002", "L0001")
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0002 (= L0001)"])
        self.retire("L0001", "wrong after all")
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0001"])
        self.assertEqual(late.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0001", "L0002"])
        self.assertIn("folded upstream onto L0001, which the export does not have either: the same", self.last_reason(late, "L0002"))
        for m in (d, late):
            self.assertEqual([c["id"] for c in self.export(m)["claims"]], ["L0003", "L0004", "L0005"])
            self.assertSettled(m, self.export())

    def test_a_new_mirror_has_only_the_active_rules(self):
        self.retire("L0002")
        d = self.mirror()
        self.assertEqual(list(self.rows(d)), ["L0001", "L0003", "L0004", "L0005"])

    def test_rules_put_away_here_already_are_left_as_they_are(self):
        d = self.mirror()
        self.retire("L0002", "not wanted here", d=d)
        self.fold("L0003", "L0004", "my own fold", d=d)
        self.retire("L0002")
        self.fold("L0003", "L0001")
        before = d.dump()
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["claims_withdrawn"], res["lists"]["withdrawn_upstream_kept"], res["lists"]["claims_not_in_export"]), (0, [], []))
        self.assertIn("not wanted here", self.last_reason(d, "L0002"))
        self.assertEqual(self.folds(d), {"L0003": "L0004"})
        self.assertNotEqual(before, d.dump())      # (what the export said is remembered)
        self.assertSettled(d, self.export())

    def test_open_challenges_and_local_folds_go_with_the_rule(self):
        d = self.mirror()
        store.challenge_claim(d.conn, d.user, {"id": "L0002", "reason": "I doubt it"})
        mine = store.post_claim(d.conn, d.prof, d.user, self._new("Mine"))["id"]
        self.fold(mine, "L0003", d=d)
        self.retire("L0002")
        self.fold("L0003", "L0001")
        d.sync(self.export(), self.root)
        self.assertEqual(self.rows(d)["L0002"][1], "retired")
        self.assertEqual(d.conn.execute("SELECT status FROM challenges").fetchone()[0], "upheld")
        self.assertEqual(store.fold_map(d.conn), {mine: "L0001", "L0003": "L0001"})

    def test_a_rule_onto_which_a_live_one_was_folded_here_stays(self):
        # Retiring L0002 would take L0003 with it, and `mine` with L0004: both are still rules.
        d = self.mirror()
        mine = store.post_claim(d.conn, d.prof, d.user, self._new("Mine"))["id"]
        self.fold("L0003", "L0002", d=d)
        self.fold(mine, "L0004", d=d)
        self.retire("L0002")
        self.retire("L0004")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], ["L0002", "L0004"]))
        self.assertTrue(any("a rule folded onto them here is to stay" in w for w in res["warnings"]))
        self.assertEqual({s for _t, s in self.rows(d).values()}, {"proposed"})
        self.assertSettled(d, self.export())
        self.retire("L0003")                                                     # now nothing is lost with L0002
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0002"])
        self.retire(mine, d=d)
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0004"])
        self.assertSettled(d, self.export())

    def test_a_live_rule_folded_here_onto_one_that_was_folded_upstream(self):
        # (a chain: L0003 was folded onto L0002 here, L0002 onto L0001 upstream, and L0001 is retired in the end)
        d = self.mirror()
        self.fold("L0003", "L0002", d=d)
        self.fold("L0002", "L0001")
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0002 (= L0001)"])
        self.retire("L0001")
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream_kept"], ["L0001"])
        self.assertEqual(store.fold_map(d.conn), {"L0002": "L0001", "L0003": "L0001"})
        self.assertSettled(d, self.export())

    def test_a_reason_this_odl_would_refuse_does_not_stop_the_sync(self):
        d = self.mirror()
        self.retire("L0002")
        self.fold("L0003", "L0001")
        b = self.export()
        for w in b["withdrawn"]:
            w["reason"] = "push rbp mov rbp, rsp " + " ".join(["48 8b c4 55 56 57"] * 12)
        with self.assertRaises(store.StoreError):
            store._check_clean("reason", b["withdrawn"][0]["reason"])
        self.assertEqual(d.sync(b, self.root)["claims_withdrawn"], 2)
        self.assertEqual(self.last_reason(d, "L0002"), "retired by admin: odl sync: retired upstream")

    # ------------------------------------------------------------------ active upstream after all

    def test_a_rule_that_is_active_upstream_after_all_is_put_back(self):
        d = self.mirror()
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "seen here"})
        self.assertEqual(self.rows(d)["L0002"][1], "confirmed")
        before = self.export()
        self.retire("L0002")
        self.fold("L0003", "L0001")
        after = self.export()
        d.sync(after, self.root)
        res = d.sync(before, self.root)
        self.assertEqual(res["lists"]["active_upstream_again"], ["L0002", "L0003"])
        self.assertTrue(any("active in this export" in w and "L0002, L0003" in w for w in res["warnings"]))
        self.assertEqual((self.rows(d)["L0002"], self.rows(d)["L0003"]), (("Rule 2", "confirmed"), ("Rule 3", "proposed")))
        self.assertEqual(self.folds(d), {})
        self.assertSettled(d, before)
        self.assertEqual(d.sync(after, self.root)["lists"]["withdrawn_upstream"], ["L0002", "L0003 (= L0001)"])      # and once more
        self.assertSettled(d, after)

    def test_a_challenge_that_the_sync_closed_is_open_again(self):
        d = self.mirror()
        ch = store.challenge_claim(d.conn, d.user, {"id": "L0002", "reason": "I doubt it"})["challenge_id"]
        b = self.export()
        self.retire("L0002")
        row = lambda: tuple(d.conn.execute("SELECT status, resolved_by, resolution, resolved_at FROM challenges WHERE id = ?", (ch,)).fetchone())
        for _ in range(2):
            d.sync(self.export(), self.root)
            self.assertEqual((self.rows(d)["L0002"][1], row()[0]), ("retired", "upheld"))
            d.sync(b, self.root)
            self.assertEqual((self.rows(d)["L0002"][1], row()), ("disputed", ("open", None, None, None)))
        store.resolve_challenge(d.conn, d.admin, {"challenge_id": ch, "outcome": "dismissed", "resolution": "it holds"})
        d.sync(self.export(), self.root)
        d.sync(b, self.root)
        self.assertEqual((self.rows(d)["L0002"][1], row()[0], row()[2]), ("proposed", "rejected", "it holds"))

    def test_a_change_made_here_still_counts_after_a_rule_was_put_back(self):
        d = self.mirror()
        b = self.export()
        self.fold("L0003", "L0001")
        d.sync(self.export(), self.root)
        store.amend_claim(d.conn, d.admin, {"id": "L0003", "fix": "My own fix.", "reason": "mine"})
        d.sync(b, self.root)
        self.assertEqual(self.rows(d)["L0003"][1], "proposed")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], ["L0003"]))

    def test_a_rule_put_back_also_gets_the_words_it_has_now(self):
        d = self.mirror()
        b = self.export()
        self.retire("L0002")
        d.sync(self.export(), self.root)
        b["claims"][1].update(title="Rule 2, corrected", body="New body.", earlier=[_said("Rule 2")])
        res = d.sync(b, self.root)
        self.assertEqual((res["lists"]["active_upstream_again"], res["lists"]["updated"]), (["L0002"], ["L0002"]))
        self.assertEqual(self.rows(d)["L0002"], ("Rule 2, corrected", "proposed"))
        self.assertSettled(d, b)

    def test_what_was_put_away_here_is_never_put_back(self):
        d = self.mirror()
        b = self.export()
        self.retire("L0002", d=d)
        self.fold("L0003", "L0004", d=d)
        self.uphold("L0005", "no", d=d)
        d.sync(b, self.root)
        self.fold("L0001", "L0004")
        d.sync(self.export(), self.root)
        self.retire("L0001", "nor this one", d=d)                                # folded by the sync, then retired here
        res = d.sync(b, self.root)
        self.assertEqual(res["lists"]["active_upstream_again"], [])
        self.assertEqual({i for i, (_t, s) in self.rows(d).items() if s == "retired"}, {"L0001", "L0002", "L0005"})
        self.assertEqual(self.folds(d), {"L0003": "L0004", "L0001": "L0004"})

    def test_a_rule_put_back_and_then_retired_here_stays_retired(self):
        d = self.mirror()
        b = self.export()
        self.retire("L0002")
        d.sync(self.export(), self.root)
        d.sync(b, self.root)
        self.uphold("L0002", "wrong here", d=d)                                  # (writes no revision)
        self.assertEqual(d.sync(b, self.root)["lists"]["active_upstream_again"], [])
        self.assertEqual(self.rows(d)["L0002"][1], "retired")

    def test_the_guards_of_the_tables_are_back(self):
        d = self.mirror()
        guards = lambda: sorted(r[0] for r in d.conn.execute("SELECT sql FROM sqlite_master WHERE type = 'trigger'"))
        want, b = guards(), self.export()
        self.fold("L0003", "L0001")
        d.sync(self.export(), self.root)
        d.sync(b, self.root)
        self.assertEqual(guards(), want)

    # ------------------------------------------------------------------ retired and posted again

    def test_a_rule_that_was_retired_and_posted_again(self):
        early, late = self.mirror("early.sqlite3"), self.mirror("late.sqlite3")
        self.retire("L0002")
        early.sync(self.export(), self.root)
        self.assertEqual(self.rows(early)["L0002"][1], "retired")
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Rule 2"))      # L0006
        for d in (early, late):
            res = d.sync(self.export(), self.root)
            self.assertEqual(res["renumbered"]["claims"], {"L0002": "L0006"})
            self.assertEqual(self.rows(d)["L0006"], ("Rule 2", "proposed"))
            self.assertEqual((len(self.rows(d)), self.folds(d)), (5, {}))
            self.assertSettled(d, self.export())

    def test_a_number_that_a_withdrawn_rule_had_goes_to_another_rule(self):
        # (an upstream that was set up afresh) Nothing here was put away by the owner, so nothing is said about that.
        d = self.mirror()
        self.retire("L0002")
        d.sync(self.export(), self.root)
        b = self.export()
        b["claims"].insert(1, dict(b["claims"][0], id="L0002", title="Another rule", body="Other words."))
        b["withdrawn"] = []
        res = d.sync(b, self.root)
        self.assertEqual((res["lists"]["set_aside"], res["lists"]["retired_here_active_upstream"]), ([LOCAL_1], []))
        self.assertEqual((self.rows(d)["L0002"], self.rows(d)[LOCAL_1]), (("Another rule", "proposed"), ("Rule 2", "retired")))

    # ------------------------------------------------------------------ copies under local ids

    def _with_copy_of_rule_2(self) -> _Db:
        """A mirror on which odl 0.5.17 set the first words of L0002 aside."""
        d = self.mirror()
        self.amend(self.up, "L0002", "Something else entirely")
        d.sync(_before_0519(_older(self.export())), self.root)
        self.assertEqual(self.rows(d)[LOCAL_1][0], "Rule 2")
        return d

    def test_a_copy_set_aside_goes_with_its_rule(self):
        for how, listed in (("retire", ["L0002", LOCAL_1]), ("fold", ["L0002 (= L0001)", f"{LOCAL_1} (= L0001)"])):
            with self.subTest(how):
                self.tearDown(), self.setUp()
                d = self._with_copy_of_rule_2()
                self.retire("L0002") if how == "retire" else self.fold("L0002", "L0001")
                res = d.sync(self.export(), self.root)
                self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["older_copies_folded"]), (listed, []))
                self.assertEqual([c["id"] for c in self.export(d)["claims"]], ["L0001", "L0003", "L0004", "L0005"])
                self.assertSettled(d, self.export())

    def test_a_copy_that_a_sync_folded_does_not_hold_its_rule_back(self):
        d = self._with_copy_of_rule_2()
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["older_copies_folded"], [f"{LOCAL_1} (= L0002)"])
        self.retire("L0002")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), (["L0002"], []))

    def test_a_copy_folded_by_hand_does_not_hold_its_rule_back(self):
        d = self._with_copy_of_rule_2()
        self.fold(LOCAL_1, "L0002", "an old copy", d=d)
        self.retire("L0002")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), (["L0002"], []))
        self.assertSettled(d, self.export())

    def test_a_copy_that_stays_is_listed(self):
        d = self._with_copy_of_rule_2()
        mine = store.post_claim(d.conn, d.prof, d.user, self._new("Mine"))["id"]
        self.fold(mine, LOCAL_1, d=d)
        self.retire("L0002")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), (["L0002"], [LOCAL_1]))
        self.assertSettled(d, self.export())

    def test_a_copy_that_says_what_an_active_rule_said_goes_to_that_one(self):
        d = self._with_copy_of_rule_2()
        self.amend(self.up, "L0003", "Rule 2")
        self.amend(self.up, "L0003", "Rule 3")
        self.retire("L0002")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["older_copies_folded"]), (["L0002"], [f"{LOCAL_1} (= L0003)"]))

    def test_a_copy_of_two_withdrawn_rules(self):
        # Both said its words. Withdrawn in one way, the copy goes too; withdrawn in two ways, it stays.
        for second, listed in ((lambda: self.retire("L0003"), [LOCAL_1]), (lambda: self.fold("L0003", "L0001"), [])):
            self.tearDown(), self.setUp()
            d = self._with_copy_of_rule_2()
            self.amend(self.up, "L0003", "Rule 2")
            self.retire("L0002")
            second()
            res = d.sync(self.export(), self.root)
            self.assertEqual([x for x in res["lists"]["withdrawn_upstream"] if x.startswith("L9")], listed)
            self.assertEqual(self.rows(d)[LOCAL_1][1], "retired" if listed else "proposed")

    def test_a_copy_that_was_edited_or_made_here_stays(self):
        d = self._with_copy_of_rule_2()
        store.amend_claim(d.conn, d.admin, {"id": LOCAL_1, "fix": "My own fix.", "reason": "mine"})
        mine = store.post_claim(d.conn, d.prof, d.user, self._new("Rule 4, my way"))["id"]
        store.amend_claim(d.conn, d.user, {"id": mine, "title": "Rule 4", "body": "Body of Rule 4.", "reason": "the same words"})
        self.retire("L0002")
        self.retire("L0004")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["withdrawn_upstream"], ["L0002", "L0004"])
        self.assertEqual((self.rows(d)[LOCAL_1][1], self.rows(d)[mine][1]), ("proposed", "proposed"))

    def test_a_retired_copy_is_not_reported_as_put_away_by_the_owner(self):
        d = self._with_copy_of_rule_2()
        self.retire("L0002")
        d.sync(self.export(), self.root)
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Rule 2"))      # L0006
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["retired_here_same_text_copied_in"], [])
        self.assertEqual(self.rows(d)["L0006"], ("Rule 2", "proposed"))
        self.assertSettled(d, self.export())

    # ------------------------------------------------------------------ other databases

    def test_an_old_mirror_is_converted_and_follows_at_once(self):
        before = self.export()
        self.amend(self.up, "L0002", "Rule 2, better")
        self.retire("L0002")
        self.fold("L0004", "L0001")
        d = self.db()
        d.old_style_sync(dict(before, claims=before["claims"][1:] + before["claims"][:1]))      # its own numbers
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["withdrawn_upstream"], ["L0002", "L0004 (= L0001)"])
        self.assertEqual((res["lists"]["set_aside"], res["claims_imported"]), ([], 0))
        self.assertSettled(d, self.export())

    def test_a_copy_of_the_upstreams_own_file_follows(self):
        d = self.db()
        self.up.conn.backup(d.conn)
        self.retire("L0002")
        self.fold("L0004", "L0001")
        res = d.sync(self.export(), self.root, mode="mirror", force=True)
        self.assertEqual(res["lists"]["withdrawn_upstream"], ["L0002", "L0004 (= L0001)"])
        self.retire("L0003")
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0003"])

    def test_a_mirror_passes_the_list_on(self):
        near, far = self.mirror("near.sqlite3"), self.mirror("far.sqlite3")
        self.retire("L0002", "wrong")
        near.sync(self.export(), self.root)
        fresh = self.mirror("fresh.sqlite3")                                     # it never held L0002
        self.retire("L0005", "not wanted here", d=near)                          # its owner's choice, not the library's
        for m in (near, fresh):
            self.assertEqual(self.export(m)["withdrawn"], self.export()["withdrawn"])
        res = far.sync(self.export(near), self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["claims_not_in_export"]), (["L0002"], ["L0005"]))

    def test_a_database_an_old_sync_numbered_lists_nothing(self):
        # What its owner put away is no rule the library withdrew, and its numbers are not the library's.
        d = self.db()
        b = self.export()
        d.old_style_sync(dict(b, claims=b["claims"][1:]))
        self.retire("L0001", "not wanted here", d=d)
        self.assertEqual(self.export(d)["withdrawn"], [])

    def test_a_rule_comes_back_with_the_one_that_was_folded_onto_it_here(self):
        # Both withdrawn, both go. The one folded here is a rule again, by its number or a new one: in one sync or in two.
        for again, now in ((None, "L0003"), ("Rule 3", "L0006")):
            for steps in (1, 2):
                with self.subTest(now=now, steps=steps):
                    self.tearDown(), self.setUp()
                    d = self.mirror()
                    self.fold("L0003", "L0002", d=d)
                    self.retire("L0002")
                    one = self.export()
                    self.retire("L0003")
                    if steps == 2:
                        self.assertEqual(d.sync(self.export(), self.root)["lists"]["withdrawn_upstream"], ["L0002"])
                    if again:
                        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new(again))
                        one = self.export()
                    res = d.sync(one, self.root)
                    self.assertEqual((self.rows(d)["L0002"][1], res["lists"]["withdrawn_upstream_kept"]), ("proposed", ["L0002"]))
                    self.assertEqual(self.folds(d), {now: "L0002"})
                    self.assertSettled(d, one)

    def test_a_changed_rule_that_is_folded_here_keeps_the_one_it_leads_to(self):
        for by_sync in (False, True):
            with self.subTest(by_sync=by_sync):
                self.tearDown(), self.setUp()
                d = self.mirror()
                if by_sync:
                    self.fold("L0003", "L0001")
                    d.sync(self.export(), self.root)
                store.amend_claim(d.conn, d.admin, {"id": "L0003", "fix": "My own fix.", "reason": "mine"})
                if not by_sync:
                    self.fold("L0003", "L0001", d=d)
                    self.retire("L0003")
                self.retire("L0001")
                res = d.sync(self.export(), self.root)
                self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], ["L0001"]))
                self.assertSettled(d, self.export())

    def test_an_export_of_withdrawn_rules_alone_must_name_its_library(self):
        d = self.db()
        old = {k: v for k, v in self.export().items() if k != "library_id"}
        d.sync(old, self.root)
        other = self.db("other.sqlite3")
        store.post_claim(other.conn, other.prof, other.admin, self._new("Another library's"))
        self.retire("L0001", d=other)
        before, b = d.dump(), self.export(other)
        for bundle in (b, {k: v for k, v in b.items() if k != "library_id"}):
            res = d.sync(bundle, self.root)
            self.assertEqual((res["claims_withdrawn"], res["lists"], d.dump()), (0, {}, before))

    def test_a_rule_the_export_says_nothing_about_keeps_the_one_it_was_folded_onto_here(self):
        d = self.mirror()
        self.fold("L0003", "L0002", d=d)
        self.retire("L0002")
        self.retire("L0003")
        b = self.export()
        b["withdrawn"] = [w for w in b["withdrawn"] if w["id"] != "L0003"]
        res = d.sync(b, self.root)
        self.assertEqual((res["lists"]["withdrawn_upstream"], res["lists"]["withdrawn_upstream_kept"]), ([], ["L0002"]))

    def test_the_last_rules_of_a_library_are_withdrawn(self):
        d = self.mirror()
        for i in range(1, 6):
            self.retire(f"L{i:04d}")
        b = self.export()
        self.assertEqual((b["claims"], b["roadmaps"]), ([], []))
        res = d.sync(b, self.root)
        self.assertEqual((res["claims_withdrawn"], len(res["warnings"])), (5, 1))
        self.assertEqual({s for _t, s in self.rows(d).values()}, {"retired"})
        self.assertEqual(self.export(d)["withdrawn"], b["withdrawn"])
        self.assertSettled(d, b)

    def test_an_export_without_claims_leaves_the_list_alone(self):
        d = self.mirror()
        self.retire("L0002")
        d.sync(self.export(), self.root)
        store.create_roadmap(self.up.conn, self.up.admin, {"title": "Plan", "section": "x64/msvc-17.00", "targets": ["0x401000"]})
        res = d.sync(dict(self.export(), claims=[], withdrawn=[]), self.root)
        self.assertEqual((res["roadmaps_imported"], res["claims_withdrawn"]), (1, 0))
        self.assertEqual([w["id"] for w in self.export(d)["withdrawn"]], ["L0002"])

    def test_a_forced_sync_follows_too(self):
        d = self.mirror()
        self.retire("L0002")
        b = dict(self.export(), library_id="another-name")
        with self.assertRaises(ValueError):
            d.sync(b, self.root)
        self.assertEqual(self.rows(d)["L0002"][1], "proposed")
        self.assertEqual(d.sync(b, self.root, mode="mirror", force=True)["lists"]["withdrawn_upstream"], ["L0002"])

    def test_a_database_with_its_own_numbers_does_not_follow(self):
        d = self.db()
        d.sync(self.export(), self.root, mode="import")
        self.retire("L0002")
        before = d.dump()
        self.assertEqual(d.sync(self.export(), self.root)["claims_withdrawn"], 0)
        self.assertEqual(d.dump(), before)


if __name__ == "__main__":
    unittest.main()
