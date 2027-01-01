"""Tests for generalized read-only facts.sqlite3, Spore & objdiff importers, and brief()."""
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from odl import brief, facts, importers, profiles, store


class FactsAndBriefTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.td.name)
        self.db_path = self.root / "spore.sqlite3"
        self.facts_path = self.root / "facts.sqlite3"
        self.profile = profiles.load_profile("spore")
        self.conn = store.connect(str(self.db_path))
        store.init_db(self.conn, self.profile)
        m = store.ensure_member(self.conn, "chaosen3", trusted=True, is_admin=True)
        self.actor = store.Actor(member_id=m["id"], login="chaosen3", is_admin=True, model="seed", harness="test")

    def tearDown(self):
        self.conn.close()
        self.td.cleanup()

    def test_spore_names_importer_routes_multi_compiler_units_and_brief(self):
        names_txt = self.root / "names.txt"
        names_txt.write_text(
            "# Spore community names\n"
            "0x00401230 cCreature::Update // size:0x90 unit:game/Creature.obj\n"
            "0x009a1000 hkWorld::stepDeltaTime // size:0x140 unit:havok/hkWorld.obj\n",
            encoding="utf-8",
        )
        res = importers.import_spore_names(names_txt, self.facts_path, profile=self.profile)
        self.assertEqual(res["functions"], 2)
        self.assertEqual(res["units"], 2)

        # Verify multi-compiler routing inside one binary!
        game_fn = facts.lookup_function(self.facts_path, "0x00401230")
        self.assertEqual(game_fn["function"]["toolchain"], "x86/msvc-2008-sp1")
        hk_fn = facts.lookup_function(self.facts_path, "0x009a1000")
        self.assertEqual(hk_fn["function"]["toolchain"], "x86/msvc-2003")

        # Add a roadmap, tried note, and matching section claim, then call brief()
        store.post_claim(self.conn, self.profile, self.actor, {
            "title": "VS2003 Havok uses /arch:IA32 x87 FPU",
            "body": "Havok units in Spore compile under VS2003 with x87.",
            "kind": "inferred",
            "isa": "x86-msvc",
            "sections": ["x86/msvc-2003", "mw/havok"],
            "symptoms": ["x87-fpu-stack"],
            "fix": "Compile with VS2003 /arch:IA32.",
        })
        store.create_roadmap(self.conn, self.actor, {
            "title": "Havok Physics Step Pipeline",
            "section": "x86/msvc-2003",
            "targets": [{"target": "0x009a1000", "size": 320}],
        })
        store.record_tried(self.conn, self.actor, {
            "target": "0x009a1000",
            "what_tried": "Compiled under VS2008 SP1 with /Oy; stack frame and float instructions mismatched.",
            "suspected_cause": "Wrong compiler generation (needs VS2003 Toolkit).",
        })

        b = brief.brief_one(self.conn, self.facts_path, self.profile, "0x009a1000")
        self.assertEqual(b["identity"]["name"], "hkWorld::stepDeltaTime")
        self.assertEqual(b["build"]["toolchain"], "x86/msvc-2003")
        self.assertEqual(b["roadmaps"][0]["id"], "RM001")
        self.assertEqual(b["likely_claims"][0]["id"], "L0001")
        self.assertEqual(len(b["history"]["tried"]), 1)

        bm = brief.brief_many(self.conn, self.facts_path, self.profile, ["0x00401230", "0x009a1000"])
        self.assertEqual(len(bm["items"]), 2)
        self.assertEqual(bm["errors"], [])

        # Takedown removes facts cleanly without affecting claims
        self.assertTrue(facts.takedown(self.facts_path))
        with self.assertRaises(store.StoreError):
            facts.lookup_function(self.facts_path, "0x009a1000")
        self.assertEqual(len(store.list_claims(self.conn)), 1)

    def test_objdiff_report_importer_supports_unit_symbol_targets(self):
        rep = self.root / "report.json"
        rep.write_text(json.dumps({
            "units": [{
                "name": "main/Player.o",
                "metadata": {"source_path": "src/Player.cpp"},
                "functions": [
                    {"name": "Player::Tick", "size": 256},
                    {"name": "Player::Jump", "address": 0x80012340, "size": 96},
                ],
            }]
        }), encoding="utf-8")
        out_db = self.root / "objdiff_facts.sqlite3"
        res = importers.import_objdiff_report(rep, out_db, project_name="gc-demo", toolchain="ppc/mwcc-2.4.7")
        self.assertEqual(res["functions"], 2)

        fn1 = facts.lookup_function(out_db, "unit:main/Player.o::Player::Tick")
        self.assertEqual(fn1["function"]["name"], "Player::Tick")
        fn2 = facts.lookup_function(out_db, "0x80012340")
        self.assertEqual(fn2["function"]["name"], "Player::Jump")

    def test_multi_project_facts_directory_routing_and_search(self):
        fdir = self.root / "facts_dir"
        fdir.mkdir()
        facts.build_facts_db(
            fdir / "f3decomp.sqlite3",
            meta={"source": "f3_decomp/units.json", "credit": "CC0 f3", "profile": "f3decomp"},
            functions=[{"target_ref": "0x00401000", "name": "NiObject::GetRTTI", "unit": "NiObject.cpp", "toolchain": "x86/msvc-2005"}],
            units=[{"unit": "NiObject.cpp", "toolchain": "x86/msvc-2005", "flags": ["/O2"], "function_count": 1}],
        )
        facts.build_facts_db(
            fdir / "fnvdecomp.sqlite3",
            meta={"source": "fnv_decomp/units.json", "credit": "CC0 fnv", "profile": "fnvdecomp"},
            functions=[{"target_ref": "0x00401000", "name": "PlayerCharacter::Update", "unit": "Player.cpp", "toolchain": "x86/msvc-2008-sp1"}],
            units=[{"unit": "Player.cpp", "toolchain": "x86/msvc-2008-sp1", "flags": ["/O2"], "function_count": 1}],
        )
        dbs = facts.list_facts_dbs(fdir)
        self.assertEqual([d["project"] for d in dbs], ["f3decomp", "fnvdecomp"])
        meta = facts.get_meta(fdir)
        self.assertEqual(meta["function_count"], "2")

        # Exact disambiguation by project on colliding address 0x00401000
        r_f3 = facts.lookup_function(fdir, "0x00401000", project="f3decomp")
        r_fnv = facts.lookup_function(fdir, "0x00401000", project="fnvdecomp")
        self.assertEqual(r_f3["function"]["name"], "NiObject::GetRTTI")
        self.assertEqual(r_fnv["function"]["name"], "PlayerCharacter::Update")

        # Cross-project search returns tagged hits from both DBs
        hits = facts.search_facts(fdir, "Update")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["project"], "fnvdecomp")

        # Summary aggregates counts across all projects and filters cleanly per project
        ov_all = facts.summary(fdir)
        self.assertEqual(ov_all["counts"]["functions"], 2)
        self.assertEqual(len(ov_all["projects"]), 2)
        ov_f3 = facts.summary(fdir, project="f3decomp")
        self.assertEqual(ov_f3["counts"]["functions"], 1)

        # Brief falls back to covering roadmap section & project profile when target isn't in facts
        dbp = self.root / "odl_brief.sqlite3"
        prof = profiles.load_profile("commons")
        conn = store.connect(dbp)
        try:
            store.init_db(conn, prof)
            m = store.ensure_member(conn, "tester", trusted=True, is_admin=True)
            actor = store.Actor(member_id=m["id"], login="tester", is_admin=True)
            store.create_roadmap(conn, actor, {
                "id": "RM99",
                "title": "RenderWare VC2003 slice",
                "section": "x86/msvc-2003",
                "targets": [{"target": "0x0112c570", "size": 8, "state": "open"}],
            })
            b = brief.brief_one(conn, fdir, prof, "0x0112c570", project="spore")
            self.assertEqual(b["build"]["toolchain"], "x86/msvc-2003")
            self.assertEqual(b["isa"], "x86-msvc")
        finally:
            conn.close()

    def _build(self, path, *names, **meta):
        facts.build_facts_db(
            path, meta={"source": "test", **meta},
            functions=[{"target_ref": hex(0x1000 + 16 * i), "name": n} for i, n in enumerate(names)],
            units=[{"unit": f"{n}.cpp", "flags": ["/O2"], "function_count": i} for i, n in enumerate(names)])

    def test_unchanged_facts_files_are_opened_once(self):
        fdir = self.root / "many"
        for n in "abc":
            self._build(fdir / f"{n}.sqlite3", f"{n}1", f"{n}2", profile=n)
        calls = {
            "list": lambda: facts.list_facts_dbs(fdir),
            "meta": lambda: facts.get_meta(fdir),
            "meta b": lambda: facts.get_meta(fdir, project="b"),
            "meta file": lambda: facts.get_meta(fdir / "a.sqlite3"),
            "all": lambda: facts.summary(fdir),
            "home": lambda: facts.summary(fdir, unit_limit=1),
            "one": lambda: facts.summary(fdir, project="c"),
        }
        first = {k: f() for k, f in calls.items()}
        self.assertEqual(first["meta"]["function_count"], "6")
        self.assertEqual(first["all"]["counts"], {"functions": 6, "types": 0, "units": 6, "globals": 0})
        self.assertEqual(first["one"]["meta"]["profile"], "c")
        plain = json.dumps(first)
        with mock.patch.object(facts, "open_readonly", side_effect=AssertionError("opened again")):
            for k, f in calls.items():
                with self.subTest(k):
                    got = f()
                    self.assertEqual(got, first[k])
                    # What a caller does to its answer stays with the caller.
                    if k == "list":
                        got[0]["title"] = "mine"
                        got.pop()
                    elif k.startswith("meta"):
                        got["source"] = "mine"
                    else:
                        got["counts"]["functions"] = 0
                        got["meta"]["source"] = "mine"
                        got["projects"][0]["title"] = "mine"
                        got["units"][0]["flags"].append("mine")
                        got["units"][0]["unit"] = "mine"
            self.assertEqual(json.dumps({k: f() for k, f in calls.items()}), plain)

    def test_a_replaced_added_or_removed_facts_file_shows_at_once(self):
        fdir = self.root / "swap"
        self._build(fdir / "a.sqlite3", "x1", profile="a")
        self._build(fdir / "b.sqlite3", "x1", profile="b")

        def state():
            s = facts.summary(fdir)
            return [(d["project"], d["functions"]) for d in facts.list_facts_dbs(fdir)], s["counts"]["functions"], s["units"][0]["unit"]

        self.assertEqual(state(), ([("a", 1), ("b", 1)], 2, "x1.cpp"))
        self._build(fdir / "a.sqlite3", "y1", "y2", "y3", profile="a")
        self.assertEqual(state(), ([("a", 3), ("b", 1)], 4, "y3.cpp"))

        # The same size and the same time: the file is still another one.
        st = (fdir / "b.sqlite3").stat()
        self._build(self.root / "other.sqlite3", "x1", profile="q")
        os.utime(self.root / "other.sqlite3", ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual((self.root / "other.sqlite3").stat().st_size, st.st_size)
        os.replace(self.root / "other.sqlite3", fdir / "b.sqlite3")
        self.assertEqual(state()[0], [("a", 3), ("q", 1)])

        self._build(fdir / "c.sqlite3", "z1", profile="c")
        self.assertEqual(state()[0], [("a", 3), ("c", 1), ("q", 1)])
        self.assertTrue(facts.takedown(fdir / "a.sqlite3"))
        self.assertEqual(state()[0], [("c", 1), ("q", 1)])
        facts.takedown(fdir / "c.sqlite3")
        facts.takedown(fdir / "b.sqlite3")
        self.assertIsNone(facts.get_meta(fdir))
        self.assertIsNone(facts.summary(fdir))

    def test_a_facts_file_that_did_not_open_is_tried_again(self):
        fdir = self.root / "flaky"
        self._build(fdir / "a.sqlite3", "x1", profile="a")
        self._build(fdir / "b.sqlite3", "x1", profile="b")
        real = facts.open_readonly
        with mock.patch.object(facts, "open_readonly", lambda p: None if pathlib.Path(p).stem == "b" else real(p)):
            self.assertEqual([d["project"] for d in facts.list_facts_dbs(fdir)], ["a"])
        self.assertEqual([d["project"] for d in facts.list_facts_dbs(fdir)], ["a", "b"])
        with mock.patch.object(facts, "open_readonly", return_value=None):
            self.assertEqual(facts.summary(fdir)["counts"]["functions"], 0)
        self.assertEqual(facts.summary(fdir)["counts"]["functions"], 2)
        (fdir / "c.sqlite3").write_bytes(b"this is not a database" * 100)
        for _ in range(2):
            self.assertEqual([d["project"] for d in facts.list_facts_dbs(fdir)], ["a", "b"])

    def test_only_a_few_facts_folders_are_remembered(self):
        for i in range(facts._KNOWN_PATHS + 3):
            self.assertEqual(facts.list_facts_dbs(self.root / f"none{i}"), [])
        self.assertLessEqual(len(facts._known), facts._KNOWN_PATHS)


if __name__ == "__main__":
    unittest.main()
