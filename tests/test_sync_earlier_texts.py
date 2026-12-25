"""`odl sync` follows a rule that was rewritten in title and body at once: the export says what each rule said before."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from odl import importers, store
from tests.test_sync_mirror_ids import TC, _bundle, _claim, _Db

LOCAL_1 = f"L{store.LOCAL_ID_BASE + 1}"


def _older(bundle: dict) -> dict:
    """The same export as odl 0.5.17 sends it."""
    return dict(bundle, claims=[{k: v for k, v in c.items() if k != "earlier"} for c in bundle["claims"]])


class UpstreamCase(unittest.TestCase):
    """An upstream library `self.up` with five rules, and mirrors made from its export."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._td.name)
        self._open: list[_Db] = []
        self.up = self.db("upstream.sqlite3")
        for n in range(1, 6):
            store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new(f"Rule {n}"))

    def tearDown(self):
        for d in self._open:
            d.close()
        self._td.cleanup()

    def db(self, name: str = "mirror.sqlite3") -> _Db:
        d = _Db(self.root, name)
        self._open.append(d)
        return d

    @staticmethod
    def _new(title: str) -> dict:
        return {"title": title, "body": f"Body of {title}.", "sections": [TC]}

    def amend(self, d: _Db, cid: str, title: str, body: str | None = None) -> None:
        store.amend_claim(d.conn, d.admin, {"id": cid, "title": title, "body": body or f"Body of {title}.", "reason": "better"})

    def export(self, d: _Db | None = None) -> dict:
        d = d or self.up
        return json.loads(json.dumps(store.export_clean_bundle(d.conn, d.prof)))

    def mirror(self, name: str = "mirror.sqlite3") -> _Db:
        d = self.db(name)
        d.sync(self.export(), self.root)
        return d

    @staticmethod
    def rows(d: _Db) -> dict[str, tuple[str, str]]:
        return {r["id"]: (r["title"], r["status"]) for r in d.conn.execute("SELECT id, title, status FROM claims ORDER BY seq")}

    @staticmethod
    def folds(d: _Db) -> dict[str, str]:
        return {r[0]: r[1] for r in d.conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates")}


class SyncEarlierTextsTests(UpstreamCase):
    # ------------------------------------------------------------------ the export

    def test_the_export_says_what_each_rule_said_before(self):
        self.amend(self.up, "L0002", "Rule 2, better")
        self.amend(self.up, "L0002", "Rule 2, best")
        self.amend(self.up, "L0003", "Rule 3, tried")
        self.amend(self.up, "L0003", "Rule 3")                                   # and back again
        store.amend_claim(self.up.conn, self.up.admin, {"id": "L0004", "fix": "Only a fix.", "reason": "more"})
        got = {c["id"]: c["earlier"] for c in self.export()["claims"]}
        said = lambda t: store.said_digest(t, f"Body of {t}.")
        self.assertEqual(got, {
            "L0001": [], "L0002": sorted([said("Rule 2"), said("Rule 2, better")]), "L0003": [said("Rule 3, tried")], "L0004": [], "L0005": [],
        })

    def test_the_fingerprint_is_the_one_other_versions_compute(self):
        # Mirrors compare these values with their own: a change of the recipe would make them lose track of every rule.
        self.assertEqual(store.said_digest("  A Title ", "Line one\r\nLine two\n"), store.said_digest("a title", "Line one\nLine two"))
        self.assertEqual(store.said_digest("A title", "Line one\nLine two"), "cc511b21a525b33e1d59")
        self.assertNotEqual(store.said_digest("ab", "c"), store.said_digest("a", "bc"))

    # ------------------------------------------------------------------ a mirror

    def test_a_rule_rewritten_in_both_halves_is_followed_in_place(self):
        d = self.mirror()
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "seen here"})
        self.amend(self.up, "L0002", "Rule 2, better")
        self.amend(self.up, "L0002", "Something else entirely")                  # two steps between two syncs
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"]), (1, 0))
        self.assertEqual((res["lists"]["updated"], res["lists"]["set_aside"]), (["L0002"], []))
        self.assertEqual(list(self.rows(d)), ["L0001", "L0002", "L0003", "L0004", "L0005"])
        self.assertEqual(self.rows(d)["L0002"][0], "Something else entirely")
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], ["L0002"])
        after = d.dump()
        self.assertEqual(d.sync(self.export(), self.root)["claims_updated"], 0)
        self.assertEqual(d.dump(), after)

    def test_an_export_without_earlier_texts_is_handled_as_before(self):
        d = self.mirror()
        self.amend(self.up, "L0002", "Something else entirely")
        res = d.sync(_older(self.export()), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["lists"]["set_aside"]), (0, 1, [LOCAL_1]))
        self.assertEqual(self.folds(d), {})

    def test_values_of_the_wrong_kind_are_ignored(self):
        good = store.said_digest("Rule 2", "Body of Rule 2.")
        for bad in (None, "text", good, 7, {good: 1}, [None, 3, [good], "", "junk", good.upper(), good + "\n", good * 2]):
            with self.subTest(earlier=bad):
                self.assertEqual(importers._earlier({"earlier": bad}), frozenset())
        self.assertEqual(importers._earlier({"earlier": ["x" * 300000, good]}), {good})

    def test_a_large_rewrite_does_not_look_like_another_library(self):
        # Without a library id on both sides the texts are compared: four of five rules differ in both halves.
        nameless = lambda b: {k: v for k, v in b.items() if k != "library_id"}
        d = self.db()
        d.sync(nameless(self.export()), self.root)
        for n in (1, 2, 3, 4):
            self.amend(self.up, f"L000{n}", f"New words {n}")
        with self.assertRaises(ValueError):
            d.sync(_older(nameless(self.export())), self.root)
        res = d.sync(nameless(self.export()), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["lists"]["set_aside"]), (4, 0, []))

    def test_another_library_is_still_refused(self):
        other = self.db("other.sqlite3")
        for n in range(1, 6):
            store.post_claim(other.conn, other.prof, other.admin, self._new(f"Foreign {n}"))
            self.amend(other, f"L000{n}", f"Foreign {n}, amended")
        d = self.mirror()
        before = d.dump()
        b = self.export(other)
        for bundle in (b, {k: v for k, v in b.items() if k != "library_id"}):
            with self.assertRaises(ValueError):
                d.sync(bundle, self.root)
            self.assertEqual(d.dump(), before)

    def test_a_row_changed_here_is_not_written_over(self):
        self.amend(self.up, "L0002", "Rule 2, better")
        first = self.export()
        self.amend(self.up, "L0002", "Something else entirely")
        now = self.export()
        for n, (case, change, title, fix) in enumerate((
            ("other words", {"title": "My own version", "body": "Mine."}, "My own version", ""),
            ("only its fix", {"fix": "My own fix."}, "Rule 2, better", "My own fix."),
            ("the words it had before", {"title": "Rule 2", "body": "Body of Rule 2."}, "Rule 2", ""),
        )):
            for force in (False, True):
                with self.subTest(case=case, force=force):
                    d = self.db(f"m{n}{force}.sqlite3")
                    d.sync(first, self.root)
                    store.amend_claim(d.conn, d.admin, dict(change, id="L0002", reason="mine"))
                    res = d.sync(now, self.root, mode="mirror", force=force)
                    self.assertEqual((res["lists"]["set_aside"], res["lists"]["updated"]), ([LOCAL_1], []))
                    self.assertEqual(self.rows(d)["L0002"][0], "Something else entirely")
                    mine = store.get_claim(d.conn, LOCAL_1)
                    self.assertEqual((mine["title"], mine["fix"]), (title, fix))
                    self.assertEqual(self.folds(d), {})

    def test_a_change_made_here_and_since_overtaken_does_not_stand_in_the_way(self):
        d = self.mirror()
        store.amend_claim(d.conn, d.admin, {"id": "L0002", "fix": "My own fix.", "reason": "mine"})
        store.amend_claim(self.up.conn, self.up.admin, {"id": "L0002", "fix": "The fix.", "reason": "more"})
        d.sync(self.export(), self.root)                                         # the upstream's text again
        self.assertEqual(store.get_claim(d.conn, "L0002")["fix"], "The fix.")
        self.amend(self.up, "L0002", "Something else entirely")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["updated"], res["lists"]["set_aside"]), (["L0002"], []))

    def test_rows_edited_here_do_not_make_the_upstream_look_like_another_library(self):
        nameless = lambda b: {k: v for k, v in b.items() if k != "library_id"}
        d = self.db()
        d.sync(nameless(self.export()), self.root)
        for i in ("L0001", "L0002", "L0003"):
            store.amend_claim(d.conn, d.admin, {"id": i, "fix": "My own fix.", "reason": "mine"})
            self.amend(self.up, i, f"New words for {i}")
        with self.assertRaises(ValueError):
            d.sync(_older(nameless(self.export())), self.root)
        self.assertEqual(len(d.sync(nameless(self.export()), self.root)["lists"]["set_aside"]), 3)

    def test_a_forced_sync_follows_an_older_copy_too(self):
        d = self.mirror()
        self.amend(self.up, "L0002", "Something else entirely")
        b = dict(self.export(), library_id="another name for it")
        with self.assertRaises(ValueError):
            d.sync(b, self.root)
        res = d.sync(b, self.root, mode="mirror", force=True)
        self.assertEqual((res["lists"]["updated"], res["lists"]["set_aside"]), (["L0002"], []))

    def test_a_rule_retired_here_stays_retired(self):
        d = self.mirror()
        store.retire_claim(d.conn, d.admin, {"id": "L0002", "reason": "not for us"})
        self.amend(self.up, "L0002", "Something else entirely")
        res = d.sync(self.export(), self.root)
        self.assertEqual(self.rows(d)["L0002"], ("Rule 2", "retired"))
        self.assertNotIn(LOCAL_1, self.rows(d))
        self.assertTrue(any("L0002 differs from the upstream" in w for w in res["warnings"]))

    def test_two_rules_that_swap_their_texts_keep_their_numbers(self):
        d = self.mirror()
        store.confirm_claim(d.conn, d.user, {"id": "L0001", "note": "on rule 1"})
        self.amend(self.up, "L0001", "Between")
        self.amend(self.up, "L0002", "Rule 1")
        self.amend(self.up, "L0001", "Rule 2")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["renumbered"]["claims"], {})
        self.assertEqual((self.rows(d)["L0001"][0], self.rows(d)["L0002"][0]), ("Rule 2", "Rule 1"))
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], ["L0001"])

    def test_a_rule_folded_upstream_onto_one_that_took_its_words(self):
        d = self.mirror()
        self.amend(self.up, "L0001", "Rule 2")
        store.mark_duplicate(self.up.conn, self.up.admin, {"id": "L0002", "duplicate_of": "L0001", "note": "the same"})
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["lists"]["withdrawn_upstream"]), ({}, ["L0002 (= L0001)"]))
        self.assertEqual(self.folds(d), {"L0002": "L0001"})
        self.assertEqual(self.rows(d)["L0001"][0], "Rule 2")
        self.assertEqual(len(self.rows(d)), 5)

    def test_a_number_that_names_another_rule_now_is_not_followed(self):
        # The upstream was set up afresh: its L0002 is another rule, and has a history of its own.
        d = self.mirror()
        fresh = self.db("fresh.sqlite3")
        for t in ("Rule 1", "Foreign", "Rule 3", "Rule 4", "Rule 5"):
            store.post_claim(fresh.conn, fresh.prof, fresh.admin, self._new(t))
        self.amend(fresh, "L0002", "Foreign, amended")
        store.set_meta(fresh.conn, "library_id", store.get_meta(self.up.conn, "library_id"))
        res = d.sync(self.export(fresh), self.root)
        self.assertEqual(res["lists"]["set_aside"], [LOCAL_1])
        self.assertEqual((self.rows(d)["L0002"][0], self.rows(d)[LOCAL_1][0]), ("Foreign, amended", "Rule 2"))
        self.assertEqual(self.folds(d), {})

    # ------------------------------------------------------------------ copies that an older odl left behind

    def _with_stale_copy(self, name: str = "mirror.sqlite3") -> _Db:
        """A mirror that odl 0.5.17 synced over a rewrite: Rule 2 has a local id, its new text the number."""
        d = self.db(name)
        d.sync(self.before, self.root)
        d.sync(_older(self.export()), self.root)
        self.assertEqual(self.rows(d)[LOCAL_1][0], "Rule 2")
        return d

    def _rewrite(self) -> None:
        self.before = self.export()
        self.amend(self.up, "L0002", "Something else entirely")

    def test_a_copy_set_aside_earlier_is_folded_onto_its_rule(self):
        self._rewrite()
        d = self._with_stale_copy()
        store.confirm_claim(d.conn, d.user, {"id": LOCAL_1, "note": "seen here"})
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["older_copies_folded"], [f"{LOCAL_1} (= L0002)"])
        self.assertTrue(any("older copies" in w and LOCAL_1 in w for w in res["warnings"]))
        self.assertEqual(self.folds(d), {LOCAL_1: "L0002"})
        self.assertEqual(store.get_claim(d.conn, LOCAL_1)["title"], "Rule 2")
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], [LOCAL_1])
        after = d.dump()
        self.assertEqual(d.sync(self.export(), self.root)["lists"]["older_copies_folded"], [])      # once
        self.assertEqual(d.dump(), after)

    def test_a_copy_two_rules_could_claim_is_not_folded(self):
        # L0002 took the words of L0004, which has said them all along and has no earlier texts of its own.
        self._rewrite()
        d = self._with_stale_copy()                                              # says "Rule 2"
        self.amend(self.up, "L0003", "Rule 2")
        self.amend(self.up, "L0003", "Rule 3")
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Fresh"))
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["older_copies_folded"], self.folds(d)), ([], {}))
        for history in (False, True):
            with self.subTest(history=history):
                b = {"claims": [_claim(4, "Four"), dict(_claim(2, "Four"), earlier=["0" * 20])]}
                if history:
                    b["claims"][0]["earlier"] = ["1" * 20]
                e = self.db(f"e{history}.sqlite3")
                e.sync(_bundle([_claim(3, "Four"), _claim(9, "Nine")]), self.root)
                e.sync(_bundle([_claim(3, "Three"), _claim(9, "Nine")]), self.root)     # sets the copy of "Four" aside
                self.assertEqual(self.rows(e)[LOCAL_1][0], "Four")
                res = e.sync(_bundle(b["claims"] + [_claim(3, "Three"), _claim(9, "Nine")]), self.root)
                self.assertEqual((res["lists"]["older_copies_folded"], self.folds(e)), ([], {}))
                self.assertEqual(len(res["lists"]["same_text_under_local_id"]), 1)

    def test_a_copy_of_what_a_rule_says_now_is_folded_without_advice_to_the_owner(self):
        d = self.mirror()
        old = _older(self.export())
        self.amend(self.up, "L0002", "Something else entirely")
        d.sync(_older(self.export()), self.root)                                 # sets "Rule 2" aside
        self.amend(self.up, "L0002", "Rule 2")                                   # the upstream returns to it
        self.assertEqual(_older(self.export())["claims"][1]["title"], old["claims"][1]["title"])
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Fresh"))
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["lists"]["older_copies_folded"], [f"{LOCAL_1} (= L0002)"])
        self.assertEqual((res["lists"]["same_text_under_local_id"], res["lists"]["retired_here_same_text_copied_in"]), ([], []))

    def test_copies_whose_words_come_back_under_a_new_number(self):
        # (one copy would take the new number itself; of two with the same words neither does)
        now = [_claim(3, "Three"), _claim(5, "Five"), _claim(9, "Nine")]
        both = [f"{LOCAL_1} (= L0004)", f"L{store.LOCAL_ID_BASE + 2} (= L0004)"]
        for name, extra in (("an older export", {}), ("this version's", {"earlier": ["0" * 20]})):
            with self.subTest(export=name):
                d = self.db(f"{len(name)}.sqlite3")
                d.sync(_bundle([_claim(3, "Four"), _claim(5, "Four"), _claim(9, "Nine")], library_id="lib"), self.root)
                d.sync(_bundle(now, library_id="lib"), self.root)                # sets both copies of "Four" aside
                res = d.sync(_bundle([dict(now[0], **extra), *now[1:], _claim(4, "Four")], library_id="lib"), self.root)
                lists = res["lists"]
                if extra:
                    self.assertEqual((lists["older_copies_folded"], set(self.folds(d).values())), (both, {"L0004"}))
                    self.assertEqual(lists["same_text_under_local_id"], [])
                else:
                    self.assertEqual((lists["older_copies_folded"], self.folds(d)), ([], {}))
                    self.assertEqual(lists["same_text_under_local_id"], both)
                # Nobody here retired or folded anything, so there is nothing to advise about.
                self.assertEqual(lists["retired_here_same_text_copied_in"], [])
                self.assertFalse(any("Retire or fold the upstream's rule here" in w for w in res["warnings"]))

    def test_a_copy_folded_in_one_sync_does_not_move_a_row_in_the_next(self):
        # One rule posted twice; an old copy of it was set aside; the owner has a version of their own.
        up, d = self.db("twice.sqlite3"), self.db()
        for t in ("Same", "Same", "Other"):
            store.post_claim(up.conn, up.prof, up.admin, self._new(t))
        d.sync(self.export(up), self.root)
        self.amend(up, "L0001", "Between")
        d.sync(_older(self.export(up)), self.root)
        self.amend(up, "L0001", "Same")
        store.mark_duplicate(up.conn, up.admin, {"id": "L0002", "duplicate_of": "L0001"})
        d.sync(_older(self.export(up)), self.root)
        self.amend(d, "L0001", "Mine")
        self.assertTrue(d.sync(self.export(up), self.root)["lists"]["older_copies_folded"])
        after = d.dump()
        res = d.sync(self.export(up), self.root)
        self.assertEqual((res["renumbered"]["claims"], self.rows(d)["L0001"][0]), ({}, "Mine"))
        self.assertEqual(d.dump(), after)

    def test_a_folded_copy_does_not_keep_its_own_rule_from_a_new_number(self):
        self._rewrite()
        d = self._with_stale_copy()
        self.amend(self.up, "L0002", "Rule 2")                                   # the upstream returns to the old words
        d.sync(self.export(), self.root)
        self.assertEqual((self.rows(d)["L0002"][0], self.folds(d)), ("Rule 2", {LOCAL_1: "L0002"}))
        store.confirm_claim(d.conn, d.user, {"id": "L0002", "note": "seen here"})
        store.retire_claim(self.up.conn, self.up.admin, {"id": "L0002", "reason": "posted again below"})
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Rule 2"))
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"], self.folds(d)), ({"L0002": "L0006"}, 0, {LOCAL_1: "L0006"}))
        self.assertEqual([r[0] for r in d.conn.execute("SELECT claim_id FROM confirmations")], ["L0006"])

    def test_a_copy_that_was_edited_retired_or_made_here_is_left_alone(self):
        self._rewrite()
        for n, case in enumerate(("edited here", "retired here", "its rule retired here", "its rule folded onto it", "made here")):
            with self.subTest(case=case):
                d = self._with_stale_copy(f"m{n}.sqlite3")
                if case == "edited here":
                    store.amend_claim(d.conn, d.admin, {"id": LOCAL_1, "fix": "My own fix.", "reason": "mine"})
                elif case == "its rule retired here":
                    store.retire_claim(d.conn, d.admin, {"id": "L0002", "reason": "I want the old words"})
                elif case == "its rule folded onto it":
                    store.mark_duplicate(d.conn, d.admin, {"id": "L0002", "duplicate_of": LOCAL_1, "note": "I want the old words"})
                else:
                    store.retire_claim(d.conn, d.admin, {"id": LOCAL_1, "reason": "stale"})
                if case == "made here":
                    store.post_claim(d.conn, d.prof, d.user, self._new("Rule 2"))
                folds, rows = self.folds(d), self.rows(d)
                self.assertEqual(d.sync(self.export(), self.root)["lists"]["older_copies_folded"], [])
                self.assertEqual((self.folds(d), self.rows(d)), (folds, rows))

    # ------------------------------------------------------------------ databases that numbered the rules themselves

    def test_an_old_mirror_is_converted_with_the_rules_that_were_rewritten(self):
        store.retire_claim(self.up.conn, self.up.admin, {"id": "L0002", "reason": "a gap"})
        d = self.db("old.sqlite3")
        d.old_style_sync(self.export())                                          # Rule 3 is L0002 here, and so on
        self.assertEqual(self.rows(d)["L0002"][0], "Rule 3")
        self.amend(self.up, "L0003", "Something else entirely")
        res = d.sync(self.export(), self.root)
        self.assertEqual(res["mode"], "mirror")
        self.assertEqual(res["renumbered"]["claims"], {"L0002": "L0003", "L0003": "L0004", "L0004": "L0005"})
        self.assertEqual((res["claims_imported"], res["claims_updated"], res["lists"]["set_aside"]), (0, 1, []))
        self.assertEqual({i: t for i, (t, _s) in self.rows(d).items()}, {
            "L0001": "Rule 1", "L0003": "Something else entirely", "L0004": "Rule 4", "L0005": "Rule 5"})

    def test_a_new_copy_beside_the_old_one_takes_the_number(self):
        # The old sync could hold a rule twice: the copy with the old words has the label, the one with the new none.
        d = self.db("old.sqlite3")
        d.old_style_sync(self.export())
        self.amend(self.up, "L0002", "Something else entirely")
        now = next(c for c in self.export()["claims"] if c["id"] == "L0002")
        store.post_claim(d.conn, d.prof, d.sync_actor, importers._claim_payload(now, d.prof, []), from_sync=True)
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["claims_imported"], res["claims_updated"]), (0, 0))
        aside = res["lists"]["set_aside"]
        self.assertEqual((len(aside), self.rows(d)["L0002"][0], self.rows(d)[aside[0]][0]), (1, "Something else entirely", "Rule 2"))
        self.assertEqual(self.folds(d), {aside[0]: "L0002"})

    def test_a_row_without_a_label_is_found_by_an_earlier_text_unless_it_was_made_here(self):
        for made_here in (False, True):
            with self.subTest(made_here=made_here):
                d = self.db(f"plain-{made_here}.sqlite3")
                store.post_claim(d.conn, d.prof, d.admin if made_here else d.seed_actor, self._new("Rule 4"), from_seed=not made_here)
                self.amend(self.up, "L0004", f"Other words, {made_here}")
                if made_here:
                    before = d.dump()
                    with self.assertRaises(importers.SyncModeNeeded):
                        d.sync(self.export(), self.root)
                    self.assertEqual(d.dump(), before)
                    d.sync(self.export(), self.root, mode="mirror")
                    self.assertEqual(self.rows(d)[LOCAL_1][0], "Rule 4")
                    self.assertEqual(self.folds(d), {})
                else:
                    res = d.sync(self.export(), self.root)
                    self.assertEqual(res["renumbered"]["claims"], {"L0001": "L0004"})
                    self.assertEqual((res["claims_imported"], res["claims_updated"]), (4, 1))
                self.assertEqual(self.rows(d)["L0004"][0], f"Other words, {made_here}")

    def test_an_earlier_text_of_two_rules_places_nothing(self):
        d = self.db("plain.sqlite3")
        store.post_claim(d.conn, d.prof, d.seed_actor, self._new("Shared words"), from_seed=True)
        for n in (1, 2):
            self.amend(self.up, f"L000{n}", "Shared words")
            self.amend(self.up, f"L000{n}", f"Own words {n}")
        res = d.sync(self.export(), self.root, mode="mirror")
        self.assertEqual((res["claims_imported"], res["lists"]["set_aside"], self.folds(d)), (5, [LOCAL_1], {}))

    def test_two_rules_that_once_said_the_same_are_told_apart_by_their_labels(self):
        for n in (1, 2):
            self.amend(self.up, f"L000{n}", "Shared words")
        d = self.db("old.sqlite3")
        d.old_style_sync(self.export())
        for n in (1, 2):
            self.amend(self.up, f"L000{n}", f"Own words {n}")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["claims_imported"], res["claims_updated"], res["lists"]["set_aside"]), (0, 2, []))
        self.assertEqual((self.rows(d)["L0001"][0], self.rows(d)["L0002"][0]), ("Own words 1", "Own words 2"))

    def test_a_text_that_rules_have_now_is_not_placed_by_one_that_once_had_it(self):
        d = self.db("plain.sqlite3")
        store.post_claim(d.conn, d.prof, d.seed_actor, self._new("Shared words"), from_seed=True)
        for i in ("L0001", "L0002", "L0003"):
            self.amend(self.up, i, "Shared words")
        self.amend(self.up, "L0003", "Rule 3")
        res = d.sync(self.export(), self.root, mode="mirror")
        self.assertEqual((res["claims_imported"], res["renumbered"]["claims"]), (5, {"L0001": LOCAL_1}))

    def test_a_seeded_rule_retired_or_edited_here_is_not_placed_by_an_earlier_text(self):
        self.amend(self.up, "L0004", "Other words")
        for how in ("retired", "edited"):
            with self.subTest(how=how):
                d = self.db(f"{how}.sqlite3")
                store.post_claim(d.conn, d.prof, d.seed_actor, self._new("Rule 4"), from_seed=True)
                if how == "retired":
                    store.retire_claim(d.conn, d.admin, {"id": "L0001", "reason": "not for us"})
                else:
                    store.amend_claim(d.conn, d.admin, {"id": "L0001", "fix": "My own fix.", "reason": "mine"})
                res = d.sync(self.export(), self.root, mode="mirror")
                self.assertEqual((res["claims_imported"], res["renumbered"]["claims"]), (5, {"L0001": LOCAL_1}))
                self.assertEqual((self.rows(d)["L0004"][0], self.rows(d)[LOCAL_1][0], self.folds(d)), ("Other words", "Rule 4", {}))

    def test_a_copy_of_the_upstreams_own_file_is_followed(self):
        # Every edit in it was made by the upstream itself.
        self.amend(self.up, "L0002", "Rule 2, better")
        d = self.db()
        self.up.conn.backup(d.conn)
        self.amend(self.up, "L0002", "Something else entirely")
        res = d.sync(self.export(), self.root, mode="mirror", force=True)
        self.assertEqual((res["claims_imported"], res["lists"]["updated"], res["lists"]["set_aside"]), (0, ["L0002"], []))
        # Later too, but for what is edited on the mirror from now on.
        store.amend_claim(d.conn, d.admin, {"id": "L0004", "fix": "My own fix.", "reason": "mine"})
        self.amend(self.up, "L0003", "Rule 3, all new")
        self.amend(self.up, "L0004", "Rule 4, all new")
        res = d.sync(self.export(), self.root)
        self.assertEqual((res["lists"]["updated"], res["lists"]["set_aside"]), (["L0003"], [LOCAL_1]))
        self.assertEqual(store.get_claim(d.conn, LOCAL_1)["fix"], "My own fix.")

    def test_a_rule_the_owner_made_in_such_a_copy_is_not_taken_for_an_older_text(self):
        d = self.db()
        self.up.conn.backup(d.conn)
        store.post_claim(d.conn, d.prof, d.admin, self._new("Mine"))              # L0006 here
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Else"))
        store.post_claim(self.up.conn, self.up.prof, self.up.admin, self._new("Mine"))
        self.amend(self.up, "L0007", "Mine, amended")
        res = d.sync(self.export(), self.root, mode="mirror", force=True)
        self.assertEqual(res["renumbered"]["claims"], {"L0006": LOCAL_1})
        self.assertEqual([self.rows(d)[i][0] for i in ("L0006", "L0007", LOCAL_1)], ["Else", "Mine, amended", "Mine"])

    # ------------------------------------------------------------------ a mirror of a mirror

    def test_a_mirror_passes_the_earlier_texts_on(self):
        far = self.mirror("far.sqlite3")
        self.amend(self.up, "L0002", "Something else entirely")
        near = self.mirror("near.sqlite3")                                       # made after the change: it never held the old words
        self.assertEqual(self.export(near)["claims"][1]["earlier"], self.export()["claims"][1]["earlier"])
        res = far.sync(self.export(near), self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["lists"]["set_aside"]), (1, 0, []))
        self.assertEqual(self.rows(far)["L0002"][0], "Something else entirely")

    def test_a_rule_that_the_mirror_in_between_rewrote_twice(self):
        near = self.mirror("near.sqlite3")
        self.amend(near, "L0003", "Words of the mirror")
        far = self.db("far.sqlite3")
        far.sync(self.export(near), self.root)
        self.amend(near, "L0003", "Newer words of it")
        res = far.sync(self.export(near), self.root)
        self.assertEqual((self.rows(far)["L0003"][0], res["claims_updated"], res["lists"]["set_aside"]), ("Newer words of it", 1, []))

    def test_the_mirror_in_between_has_changed_its_numbering(self):
        # A row it set aside changes its `numbering_epoch`; numbers then prove nothing at the next sync, texts do.
        near = self.mirror("near.sqlite3")
        far = self.db("far.sqlite3")
        far.sync(self.export(near), self.root)
        self.amend(near, "L0003", "Words of the mirror")
        self.amend(self.up, "L0003", "Upstream words")
        self.amend(self.up, "L0002", "Something else entirely")
        self.assertEqual(near.sync(self.export(), self.root)["lists"]["set_aside"], [LOCAL_1])
        b = self.export(near)
        self.assertTrue(b["numbering_epoch"])
        res = far.sync(b, self.root)
        self.assertEqual((res["claims_updated"], res["claims_imported"], res["lists"]["set_aside"]), (2, 0, []))
        self.assertEqual((self.rows(far)["L0002"][0], self.rows(far)["L0003"][0]), ("Something else entirely", "Upstream words"))


if __name__ == "__main__":
    unittest.main()
