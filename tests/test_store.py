"""Tests for SQLite WAL epistemic core, append-only triggers, sections, roadmaps, and FTS5."""
import sqlite3
import tempfile
import pathlib
import unittest

from odl import profiles, store


CP = {
    "mode": "synthetic", "toolchain": "x86/msvc-2008-sp1", "flags": "/O2 /fp:fast", "symbol": "f",
    "source_a": "extern \"C\" float f(float x) { return x / 3.0f; }", "expect": {"asm_differs": True},
}


class StoreEpistemicTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.db_path = str(pathlib.Path(self.td.name) / "lib.sqlite3")
        self.profile = profiles.load_profile("spore")
        self.conn = store.connect(self.db_path)
        store.init_db(self.conn, self.profile)
        m1 = store.ensure_member(self.conn, "alice", trusted=True, is_admin=True)
        m2 = store.ensure_member(self.conn, "bob", trusted=True, is_admin=False)
        self.alice = store.Actor(member_id=m1["id"], login="alice", is_admin=True, model="Claude Sonnet 5.5", harness="Claude Code")
        self.bob = store.Actor(member_id=m2["id"], login="bob", is_admin=False, model="Gemini Neon", harness="Antigravity")

    def tearDown(self):
        self.conn.close()
        self.td.cleanup()

    def test_append_only_triggers_block_deletes(self):
        claim = store.post_claim(self.conn, self.profile, self.alice, {
            "title": "Use __thiscall for member functions to emit ret N cleanup",
            "body": "Member functions on Win32 x86 MSVC pass this in ecx and clean stack args via ret N.",
            "kind": "inferred",
            "isa": "x86-msvc",
            "sections": ["x86/msvc-2008-sp1"],
            "symptoms": ["calling-conv"],
            "fix": "Declare as class member (__thiscall).",
        })
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("DELETE FROM claims WHERE id = ?", (claim["id"],))
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("DELETE FROM events")
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("UPDATE revisions SET reason = 'tampered'")

    def test_confirmation_lifecycle_and_no_self_confirm(self):
        c = store.post_claim(self.conn, self.profile, self.alice, {
            "title": "/arch:IA32 emits x87 fld/fmulp while /arch:SSE2 emits XMM mulss",
            "body": "Measured clean-room contrast on x86 MSVC.",
            "kind": "measured",
            "isa": "x86-msvc",
            "sections": ["x86/msvc-2008-sp1", "x86/msvc-2003"],
            "symptoms": ["x87-fpu-stack", "flags"],
            "fix": "Pass /arch:IA32 for x87 units.",
            "probe": {
                "mode": "synthetic",
                "toolchain": "x86/msvc-2008-sp1",
                "flags": "/O2 /arch:IA32",
                "flags_b": "/O2 /arch:SSE2",
                "symbol": "f",
                "source_a": "extern \"C\" float f(float a, float b) { return a * b; }",
                "expect": {"asm_differs": True},
            },
        })
        self.assertEqual(c["id"], "L0001")
        self.assertEqual(c["status"], "proposed")

        # Self-confirmation is refused
        with self.assertRaises(store.StoreError) as cm:
            store.confirm_claim(self.conn, self.alice, {"id": "L0001", "note": "confirming myself"})
        self.assertEqual(cm.exception.status, 403)

        # Machine check does NOT move status to confirmed
        c_mc = store.confirm_claim(self.conn, self.alice, {"id": "L0001", "note": "bot check"}, is_machine=True)
        self.assertEqual(c_mc["status"], "proposed")
        self.assertEqual(c_mc["machine_checks"], 1)

        # Second trusted human confirms -> confirmed
        c_conf = store.confirm_claim(self.conn, self.bob, {"id": "L0001", "note": "re-ran on VS2008 SP1"})
        self.assertEqual(c_conf["status"], "confirmed")
        self.assertEqual(c_conf["confirmations_count"], 1)

        # Challenge on measured claim requires counter_probe
        with self.assertRaises(store.StoreError):
            store.challenge_claim(self.conn, self.bob, {"id": "L0001", "reason": "no counter probe"})
        ch = store.challenge_claim(self.conn, self.bob, {
            "id": "L0001",
            "reason": "Differs under /fp:fast",
            "counter_probe": dict(CP),
        })
        self.assertEqual(ch["claim"]["status"], "disputed")

        # "amended" says the claim was corrected, so it needs an amendment made after the challenge
        ch_id = self.conn.execute("SELECT id FROM challenges WHERE claim_id = 'L0001' AND status = 'open'").fetchone()[0]
        done = {"challenge_id": ch_id, "outcome": "amended", "resolution": "Right: the title now names the flag"}
        with self.assertRaises(store.StoreError) as cm:
            store.resolve_challenge(self.conn, self.bob, done)
        self.assertEqual((cm.exception.status, "amend_claim first" in cm.exception.message), (409, True))
        store.amend_claim(self.conn, self.alice, {"id": "L0001", "title": "Without /fp:fast, an invented rule", "reason": "scope"})
        after = store.resolve_challenge(self.conn, self.bob, done)
        self.assertEqual((after["status"], after["revision"]), ("confirmed", 2))      # kept, and no longer disputed
        self.assertEqual(self.conn.execute("SELECT status FROM challenges WHERE id = ?", (ch_id,)).fetchone()[0], "amended")
        with self.assertRaises(store.StoreError) as cm:
            store.resolve_challenge(self.conn, self.bob, {**done, "outcome": "fixed"})
        self.assertEqual(cm.exception.status, 409)                 # already closed
        store.challenge_claim(self.conn, self.bob, {"id": "L0001", "reason": "Another point", "counter_probe": dict(CP)})

        # A dismissed challenge is stored as 'rejected' and the claim gets its status back
        ch_id = self.conn.execute("SELECT id FROM challenges WHERE claim_id = 'L0001' AND status = 'open'").fetchone()[0]
        with self.assertRaises(store.StoreError) as cm:
            store.resolve_challenge(self.conn, self.bob, {"challenge_id": ch_id, "outcome": "dismissed"})
        self.assertEqual(cm.exception.status, 400)            # a resolution text is required
        back = store.resolve_challenge(self.conn, self.bob, {"challenge_id": ch_id, "outcome": "dismissed", "resolution": "Same code under /fp:fast on re-run"})
        self.assertEqual(back["status"], "confirmed")
        row = self.conn.execute("SELECT status, resolution, resolved_at FROM challenges WHERE id = ?", (ch_id,)).fetchone()
        self.assertEqual((row[0], row[1]), ("rejected", "Same code under /fp:fast on re-run"))
        self.assertTrue(row[2])
        with self.assertRaises(store.StoreError) as cm:
            store.resolve_challenge(self.conn, self.bob, {"challenge_id": ch_id, "outcome": "upheld", "resolution": "again"})
        self.assertEqual(cm.exception.status, 409)

    def test_applied_hit_rates_and_section_affinity_ranking(self):
        c1 = store.post_claim(self.conn, self.profile, self.alice, {
            "title": "Generic x86 volatile store fix",
            "body": "Preserves stores.",
            "kind": "inferred",
            "isa": "x86-msvc",
            "sections": ["x86/msvc"],
            "symptoms": ["store-order"],
            "fix": "Mark volatile.",
        })
        c2 = store.post_claim(self.conn, self.profile, self.alice, {
            "title": "VS2003 Havok volatile store fix",
            "body": "Exact VS2003 Havok store pinning.",
            "kind": "inferred",
            "isa": "x86-msvc",
            "sections": ["x86/msvc-2003", "mw/havok"],
            "symptoms": ["store-order"],
            "fix": "Mark member volatile in VS2003 Havok struct.",
        })
        # Author's own apply on c1 counts 0 weight; Bob's applies on c2 boost c2
        store.record_applied(self.conn, self.alice, {"id": c1["id"], "target": "0x00401000", "verdict": "MATCH"})
        store.record_applied(self.conn, self.bob, {"id": c2["id"], "target": "0x00402000", "verdict": "MATCH", "section": "x86/msvc-2003"})
        store.record_applied(self.conn, self.bob, {"id": c2["id"], "target": "0x00402040", "verdict": "MATCH", "section": "x86/msvc-2003"})
        store.record_applied(self.conn, self.bob, {"id": c2["id"], "target": "0x00402080", "verdict": "closer", "section": "x86/msvc-2003"})

        hits = store.find_fix(self.conn, {"isa": "x86-msvc", "section": "x86/msvc-2003", "symptoms": ["store-order"]})
        self.assertEqual(hits[0]["id"], c2["id"])
        self.assertEqual(hits[0]["results"]["match_others"], 2)
        self.assertAlmostEqual(hits[0]["results"]["hit_rate"], 0.667, places=3)
        self.assertEqual(hits[1]["results"]["result_weight"], 0.0)

    def test_roadmaps_progress_rubric_and_fts(self):
        rm = store.create_roadmap(self.conn, self.alice, {
            "title": "EASTL vector and Creature subsystem",
            "section": "x86/msvc-2008-sp1",
            "spec_md": "Recover eastl::vector layout and core cCreature update methods.",
            "suggested_header": "namespace eastl { template<class T> struct vector { T *mpBegin, *mpEnd, *mpCapacity; }; }",
            "targets": [
                {"target": "0x00401230", "size": 120},
                {"target": "0x00401300", "size": 280},
            ],
        })
        self.assertEqual(rm["id"], "RM001")
        self.assertEqual(rm["total_targets"], 2)
        self.assertEqual(rm["progress_pct"], 0.0)

        # Matching a target updates roadmap progress automatically
        store.record_match(self.conn, self.bob, {
            "target": "0x00401230",
            "technique": "Matched __thiscall + eastl::vector layout under VS2008 SP1",
            "verdict": "MATCH",
            "oracle": "byte-match",
        })
        rm2 = store.get_roadmap(self.conn, "RM001")
        self.assertEqual(rm2["matched_targets"], 1)
        self.assertEqual(rm2["matched_bytes"], 120)
        self.assertEqual(rm2["progress_pct"], 50.0)

        # Rubric review recorded
        rv = store.submit_rubric_review(self.conn, self.profile, self.bob, {
            "target": "0x00401230",
            "roadmap_id": "RM001",
            "verdict": "ai-approved",
            "findings": [{"id": "S1", "status": "pass"}, {"id": "S2", "status": "pass"}],
            "summary": "Clean-room and passes gate.py under VS2008 SP1.",
        })
        self.assertEqual(rv["verdict"], "ai-approved")

        # FTS5 finds both roadmap and match record
        fts = store.search_library(self.conn, "eastl")
        self.assertGreaterEqual(len(fts), 2)


class TagGuessingTests(unittest.TestCase):
    """Tags are guessed from the words of a claim only when it has no compiler probe."""

    WORDS = {
        "title": "Passing a call result inline loads the vftable store order before the tail call",
        "body": "The callee-saved push order changes and the vtable store moves; compare the call target.",
        "fix": "Store the result in a local first.",
    }

    def setUp(self):
        self.conn = store.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.profile = profiles.load_profile("commons")
        store.init_db(self.conn, self.profile)
        mid = store.ensure_member(self.conn, "author", trusted=True)
        self.actor = store.Actor(member_id=mid["id"], login="author", is_admin=False, model="m", harness="h")

    def _post(self, **kw):
        data = {**self.WORDS, "isa": "x64-msvc", "sections": ["x64/msvc-17.00"], **kw}
        return store.post_claim(self.conn, self.profile, self.actor, data)

    def _probe(self):
        return {
            "mode": "synthetic", "toolchain": "x64/msvc-17.00", "symbol": "probe_fn", "flags": "/O2",
            "source_a": "int probe_fn(int a) { return a + 1; }\n", "source_b": "int probe_fn(int a) { return a + 2; }\n",
            "expect": {"asm_differs": True},
        }

    def test_words_alone_are_still_read(self):
        c = self._post(kind="inferred")
        self.assertTrue(c["symptoms"])
        self.assertTrue(c["patterns"])

    def test_an_amendment_can_correct_the_sections(self):
        cid = self._post(kind="measured", probe=self._probe(), sections=["x86/msvc-2008-sp1", "x86/msvc"])["id"]
        found = lambda slug: [c["id"] for c in store.list_claims(self.conn, {"section": slug})]
        self.assertEqual(found("x86/msvc"), [cid])
        c = store.amend_claim(self.conn, self.actor, {"id": cid, "sections": ["X86/msvc-2008-sp1", "x86/msvc-2008-sp1"], "reason": "wrong tag"})
        self.assertEqual((c["sections"], c["revision"], found("x86/msvc"), found("x86/msvc-2008-sp1")), (["x86/msvc-2008-sp1"], 2, [], [cid]))
        store.amend_claim(self.conn, self.actor, {"id": cid, "title": "Another invented title", "reason": "title only"})
        self.assertEqual(store.get_claim(self.conn, cid)["sections"], ["x86/msvc-2008-sp1"])      # left out: kept
        for bad in ([], [" "], ["x86/msvc-2oo8"], ["not a slug"]):
            with self.subTest(bad=bad), self.assertRaises(store.StoreError) as cm:
                store.amend_claim(self.conn, self.actor, {"id": cid, "sections": bad, "reason": "x"})
            self.assertEqual(cm.exception.status, 400)
        self.assertEqual((store.get_claim(self.conn, cid)["revision"], found("x86/msvc-2008-sp1")), (3, [cid]))
        other = store.Actor(member_id=store.ensure_member(self.conn, "other", trusted=True)["id"], login="other", model="m", harness="h")
        with self.assertRaises(store.StoreError) as cm:
            store.amend_claim(self.conn, other, {"id": cid, "sections": ["x86/msvc"], "reason": "not mine"})
        self.assertEqual(cm.exception.status, 403)

    def test_a_probe_keeps_the_tags_it_came_with(self):
        for sent in ({"symptoms": ["load-order"], "patterns": []}, {"symptoms": [], "patterns": ["imm-diff"]},
                     {"symptoms": [], "patterns": []}, {}):
            with self.subTest(sent=sent):
                c = self._post(kind="measured", probe=self._probe(), title=f"{self.WORDS['title']} {len(str(sent))}", **sent)
                self.assertEqual(c["symptoms"], sent.get("symptoms", []))
                self.assertEqual(c["patterns"], sent.get("patterns", []))


if __name__ == "__main__":
    unittest.main()