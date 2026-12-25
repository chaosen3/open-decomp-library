"""What only the combination of features can break: ids renamed by `odl sync` under withdrawn records and cross-checks."""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import test_sync_mirror_ids as ts
from odl import store

T1, T2 = "unit:x/y.exe::0x00401000", "unit:x/y.exe::0x00402000"
OTHER = "x64/msvc-19.29"


def _probed(n: int, title: str) -> dict:
    return dict(ts._claim(n, title), kind="measured", probe={
        "mode": "synthetic", "toolchain": ts.TC, "flags": "/O2", "symbol": "probe_fn", "lang": "cpp",
        "source_a": f"int probe_fn(int a) {{ return a + {n}; }}", "source_b": f"int probe_fn(int a) {{ return a - {n}; }}",
        "expect": {"asm_differs": True},
    })


class ConversionTests(ts.SyncMirrorIdTests):
    """An old mirror (it numbered the upstream's rules itself) that holds every kind of record is converted."""

    UP = [_probed(1, "Rule one"), _probed(2, "Rule two"), _probed(4, "Rule four"), _probed(5, "Rule five")]

    def _guards(self, d) -> dict[str, str]:
        return {r[0]: r[1] for r in d.conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")}

    def _old_mirror(self):
        d = self.db()
        d.old_style_sync(ts._bundle(self.UP))
        # "Rule four" is L0003 here and L0004 upstream; "Rule five" is L0004 here and L0005 upstream.
        store.record_applied(d.conn, d.user, {"id": "L0003", "target": T1, "verdict": "MATCH", "note": "kept"})
        store.record_applied(d.conn, d.user, {"id": "L0004", "target": T2, "verdict": "MATCH", "note": "a mistake"})
        store.withdraw_applied(d.conn, d.user, {"id": "L0004", "target": T2, "reason": "wrong rule"})
        kept = store.record_match(d.conn, d.user, {"target": T1, "technique": "keptword", "claims": ["L0003"]})["id"]
        gone = store.record_match(d.conn, d.user, {"target": T2, "technique": "goneword", "claims": ["L0003", "L0004"]})["id"]
        store.withdraw_match(d.conn, d.user, {"record_id": gone, "reason": "wrong rule"})
        store.post_cross_check(d.conn, d.admin, {
            "id": "L0003", "revision": 1, "toolchain": OTHER, "compiler_version": "19.29.30159", "outcome": "holds",
            "a_instructions": 3, "b_instructions": 3, "checks_passed": 1, "checks_total": 1,
        })
        return d, kept, gone

    def test_records_withdrawals_and_cross_checks_follow_their_rule(self):
        d, kept, gone = self._old_mirror()
        want = self._guards(d)
        res = d.sync(ts._bundle(self.UP), self.root)
        self.assertEqual(res["renumbered"]["claims"], {"L0003": "L0004", "L0004": "L0005"})
        rows = [tuple(r) for r in d.conn.execute("SELECT claim_id, note, withdrawn_at IS NOT NULL, withdraw_reason FROM applied_records ORDER BY id")]
        self.assertEqual(rows, [("L0004", "kept", 0, ""), ("L0005", "a mistake", 1, "wrong rule")])
        rows = [(r[0], json.loads(r[1]), r[2]) for r in d.conn.execute("SELECT technique, claims, withdrawn_at IS NOT NULL FROM match_records ORDER BY id")]
        self.assertEqual(rows, [("keptword", ["L0004"], 0), ("goneword", ["L0004", "L0005"], 1)])
        self.assertEqual([tuple(r) for r in d.conn.execute("SELECT claim_id, toolchain, outcome FROM cross_checks")], [("L0004", OTHER, "holds")])
        shown = store.list_cross_checks(d.conn, {"id": "L0004"})["cross_checks"]
        self.assertEqual([(x["toolchain"], x["outcome"]) for x in shown], [(OTHER, "holds")])
        self.assertEqual(store.get_claim(d.conn, "L0004")["results"]["matched"], 1)
        self.assertEqual(store.get_claim(d.conn, "L0005")["results"]["matched"], 0)      # still withdrawn
        self.assertEqual(self._guards(d), want)

    def test_a_withdrawn_match_stays_out_of_the_search_index(self):
        d, kept, gone = self._old_mirror()
        refs = lambda: {r[0] for r in d.conn.execute("SELECT ref_id FROM search_index WHERE kind = 'match'")}
        self.assertEqual(refs(), {f"M{kept}"})
        d.sync(ts._bundle(self.UP), self.root)
        self.assertEqual(refs(), {f"M{kept}"})

    def test_events_and_feeds_name_the_new_ids_and_keep_withdrawn_records_out(self):
        d, kept, gone = self._old_mirror()
        feed = lambda: sorted((e["type"], e["ref_id"], e["summary"]) for e in store.list_feed_events(d.conn) if e["type"] in ("claim.applied", "match.record", "claim.cross_check"))
        self.assertEqual(feed(), [("claim.applied", "L0003", f"L0003 applied to {T1}: MATCH"), ("match.record", T1, f"{T1} MATCH: keptword")])
        d.sync(ts._bundle(self.UP), self.root)
        self.assertEqual(feed(), [("claim.applied", "L0004", f"L0004 applied to {T1}: MATCH"), ("match.record", T1, f"{T1} MATCH: keptword")])
        said = {r[0]: r[1] for r in d.conn.execute("SELECT type, summary FROM events WHERE type IN ('applied.withdraw', 'claim.cross_check')")}
        self.assertTrue(said["applied.withdraw"].startswith("L0005 result #"), said)
        self.assertTrue(said["claim.cross_check"].startswith("L0004 cross-checked on"), said)

    def test_a_record_can_be_withdrawn_and_posted_again_after_the_rename(self):
        d, kept, gone = self._old_mirror()
        d.sync(ts._bundle(self.UP), self.root)
        store.withdraw_applied(d.conn, d.user, {"id": "L0004", "target": T1, "reason": "on second thought"})
        store.record_applied(d.conn, d.user, {"id": "L0005", "target": T2, "verdict": "closer", "note": "again"})
        rows = [tuple(r) for r in d.conn.execute("SELECT claim_id, verdict, withdrawn_at IS NOT NULL FROM applied_records ORDER BY id")]
        self.assertEqual(rows, [("L0004", "MATCH", 1), ("L0005", "closer", 0)])
        for sql in ("UPDATE applied_records SET claim_id = 'L0001'", "UPDATE match_records SET claims = '[]'", "UPDATE cross_checks SET outcome = 'holds'"):
            with self.subTest(sql=sql), self.assertRaises(Exception):
                d.conn.execute(sql)

    def test_a_second_sync_changes_nothing_and_a_refused_one_leaves_the_guards(self):
        d, kept, gone = self._old_mirror()
        want = self._guards(d)
        store.post_claim(d.conn, d.prof, d.user, {"title": "My own note", "body": "Local.", "sections": [ts.TC]})
        before = d.dump()
        with self.assertRaises(ValueError):
            d.sync(ts._bundle(self.UP), self.root)      # it holds a rule of the owner's: asked first
        self.assertEqual((d.dump(), self._guards(d)), (before, want))
        d.sync(ts._bundle(self.UP), self.root, mode="mirror")
        after = d.dump()
        res = d.sync(ts._bundle(self.UP), self.root)
        self.assertEqual((res["renumbered"]["claims"], res["claims_imported"], res["claims_updated"]), ({}, 0, 0))
        self.assertEqual(d.conn.execute("SELECT COUNT(*) FROM cross_checks").fetchone()[0], 1)
        rows = lambda text: [x for x in text.splitlines() if "INSERT INTO \"audit\"" not in x and "INSERT INTO \"events\"" not in x and "INSERT INTO \"meta\"" not in x]
        self.assertEqual(rows(d.dump()), rows(after))


# (the base class is there for its helpers; its own tests run in their own module)
for _name in [n for n in dir(ts.SyncMirrorIdTests) if n.startswith("test_")]:
    if _name not in ConversionTests.__dict__:
        setattr(ConversionTests, _name, None)


if __name__ == "__main__":
    unittest.main()
