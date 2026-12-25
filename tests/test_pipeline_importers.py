"""Tests for roadmap progress sync, CC0 units.json & linker .map importers, and read-only f4board distiller."""
from __future__ import annotations

import json
import pathlib
import sqlite3
import tempfile
import unittest

from odl import facts, importers, profiles, store


class PipelineImportersTests(unittest.TestCase):
    def test_plan_roadmap_sync_keeps_only_each_roadmaps_own_targets(self):
        plan = importers.plan_roadmap_sync(
            ["0x008D8650", "0x008d93e0", "0x00111111", "not a target"],
            [
                {"id": "RM001", "title": "A", "targets": [
                    {"target": "0x008d8650", "state": "open"},
                    {"target": "0x008d93e0", "state": "matched"},
                    {"target": "0x008d9990", "state": "open"},
                ]},
                {"id": "RM002", "title": "B", "targets": []},
            ],
        )
        self.assertEqual([p["roadmap_id"] for p in plan], ["RM001", "RM002"])
        self.assertEqual(plan[0]["targets"], 3)
        self.assertEqual(plan[0]["matched_before"], 1)
        self.assertEqual(plan[0]["matched_in_source"], 2)
        self.assertEqual(plan[0]["to_update"], ["0x008d8650"])
        self.assertEqual(plan[0]["to_confirm"], [])
        self.assertEqual(plan[1]["to_update"], [])

    def test_scan_matched_targets_and_sync_roadmap_progress(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Clean-room repo marker scan (// @ 0x...)
            src_dir = root / "repo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "dbpf.cpp").write_text(
                "// @ 0x008d8650\nvoid a() {}\n// @ 0x008D93E0\nvoid b() {}\n",
                encoding="utf-8",
            )
            matched = importers.scan_matched_targets(root / "repo")
            self.assertEqual(matched, ["0x008d8650", "0x008d93e0"])

            # 2. objdiff JSON report scan
            rep = root / "objdiff.json"
            rep.write_text(json.dumps({
                "units": [{
                    "name": "main/Player.o",
                    "functions": [
                        {"name": "Update", "virtual_address": 0x80001234, "fuzzy_match_percent": 100.0},
                        {"name": "Draw", "virtual_address": 0x80001300, "fuzzy_match_percent": 75.5},
                    ],
                }]
            }), encoding="utf-8")
            m_obj = importers.scan_matched_targets(rep)
            self.assertIn("0x80001234", m_obj)
            self.assertIn("unit:main/Player.o::Update", m_obj)
            self.assertNotIn("0x80001300", m_obj)

            # 3. Sync roadmap progress in SQLite
            db = root / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            conn = store.connect(str(db))
            try:
                store.init_db(conn, prof)
                m = store.ensure_member(conn, "syncer", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="syncer", is_admin=True, model="test", harness="test")
                rm = store.create_roadmap(conn, actor, {
                    "title": "Test Spore DBPF",
                    "section": "x86/msvc-2008-sp1",
                    "targets": [
                        {"target": "0x008d8650", "size": 96, "state": "open"},
                        {"target": "0x008d93e0", "size": 112, "state": "open"},
                        {"target": "0x008d9990", "size": 48, "state": "open"},
                    ],
                })
                self.assertEqual(rm["matched_targets"], 0)
                res = store.sync_roadmap_progress(conn, actor, {"matched": matched})
                self.assertEqual(res["updated"], 2)
                self.assertEqual(res["roadmaps_touched"], [rm["id"]])
                updated_rm = store.get_roadmap(conn, rm["id"])
                self.assertEqual(updated_rm["matched_targets"], 2)
                self.assertEqual(updated_rm["matched_bytes"], 208)
                self.assertAlmostEqual(updated_rm["progress_pct"], 66.7, places=1)
            finally:
                conn.close()

    def test_import_units_json_and_linker_map(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # CC0 units.json (f3_decomp / fnv_decomp format)
            uj = root / "units.json"
            uj.write_text(json.dumps({
                "units": [
                    {
                        "source": "src/gamebryo/NiObject.cpp",
                        "compiler": "vs2005",
                        "flags": ["/O2", "/GS", "/EHsc"],
                        "functions": [
                            {"address": "0x00401000", "symbol": "?GetRTTI@NiObject@@UBEPBVNiRTTI@@XZ", "size": 16},
                            {"address": "0x00401020", "symbol": "?IncRef@NiRefObject@@QAEXXZ", "size": 12},
                        ],
                    }
                ]
            }), encoding="utf-8")
            fdb = root / "f3_facts.sqlite3"
            r = importers.import_units_json(uj, fdb, project_name="f3decomp")
            self.assertEqual(r["functions"], 2)
            fn = facts.lookup_function(fdb, "0x00401000")["function"]
            self.assertEqual(fn["toolchain"], "x86/msvc-2005")
            self.assertEqual(fn["unit"], "src/gamebryo/NiObject.cpp")

            # Linker .map (MSVC + mwld + GNU ld)
            mp = root / "game.map"
            mp.write_text(
                " 0001:00001000       _WinMain@16                00402000 f   main.obj\n"
                "  80004000 000040 80004000  4 Player_Update Player.o\n"
                " .text          0x0000000080010000       0x80 engine/math.o\n"
                "                0x0000000080010000                vec3_norm\n",
                encoding="utf-8",
            )
            mdb = root / "map_facts.sqlite3"
            rm = importers.import_linker_map(mp, mdb, project_name="sample", toolchain="x86/msvc-2008-sp1")
            self.assertEqual(rm["functions"], 3)
            self.assertEqual(facts.lookup_function(mdb, "0x00402000")["function"]["name"], "_WinMain@16")
            self.assertEqual(facts.lookup_function(mdb, "0x80004000")["function"]["size"], 0x40)
            self.assertEqual(facts.lookup_function(mdb, "0x80010000")["function"]["name"], "vec3_norm")

    def test_distill_f4board_db_clean_room_and_roundtrip_sync(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            legacy = root / "board.sqlite3"
            c = sqlite3.connect(str(legacy))
            c.executescript("""
                CREATE TABLE claims(seq INTEGER PRIMARY KEY, id TEXT, title TEXT, body TEXT, kind TEXT,
                    status TEXT, symptoms TEXT, fix TEXT, size_band TEXT);
                CREATE TABLE claim_tags(claim_id TEXT, tag TEXT);
                CREATE TABLE applied_records(claim_id TEXT, outcome TEXT);
                CREATE TABLE claim_duplicates(claim_id TEXT, canonical_id TEXT);
            """)
            c.execute(
                "INSERT INTO claims VALUES(1,'L0001','Clean MSVC x64 cmov rule',"
                "'Ternary on two loaded ints emits cmovg while an if-else with side effect emits jle.',"
                "'measured','confirmed','[\"cmov-vs-branch\"]','Use ternary for branchless select','small')"
            )
            c.execute("INSERT INTO claim_tags VALUES('L0001','havok')")
            c.execute("INSERT INTO applied_records VALUES('L0001','matched')")
            c.execute("INSERT INTO applied_records VALUES('L0001','matched')")
            # A claim containing a raw disassembly/hex dump (36 bytes) that MUST be blocked by clean-room guard
            c.execute(
                "INSERT INTO claims VALUES(2,'L0002','Bad raw listing',"
                "'48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 57 48 83 ec 20 48 8b f9 48 8b ea 48 85 c9 74 12 48 8b 01 ff 50 08',"
                "'inferred','confirmed','[]','','small')"
            )
            c.commit()
            c.close()

            bundle_out = root / "f4_distilled.json"
            res = importers.distill_f4board_db(legacy, bundle_out)
            self.assertTrue(res["ok"])
            self.assertEqual(res["distilled"], 1)
            self.assertEqual(res["skipped_guard"], 1)

            bdata = json.loads(bundle_out.read_text(encoding="utf-8"))
            self.assertEqual(bdata["schema"], "odl.bundle.v1")
            self.assertEqual(bdata["claims"][0]["sections"], ["x64/msvc-17.00", "x64/msvc", "mw/havok"])
            self.assertEqual(bdata["claims"][0]["provenance"]["applied_counts"]["matched"], 2)

            # Round-trip sync into a fresh ODL database
            odl_db = root / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            oc = store.connect(str(odl_db))
            try:
                store.init_db(oc, prof)
                m = store.ensure_member(oc, "sync", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="sync", is_admin=True, model="sync", harness="odl sync")
                sr = importers.sync_from_upstream(oc, prof, str(bundle_out), actor)
                self.assertEqual(sr["claims_imported"], 1)
                self.assertEqual(sr["mode"], "import")     # a distilled board carries the board's ids, never mirrored
            finally:
                oc.close()

    def test_import_f4_index_and_distill_verdict_schema(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            idx = root / "function_index.json"
            idx.write_text(json.dumps({
                "functions": [
                    {"address": "0x140001060", "size": 32, "kind": "pdata"},
                    {"address": "0x140002000", "size": 16, "kind": "leaf"},
                ]
            }), encoding="utf-8")
            syms = root / "f4decomp_symbols.json"
            syms.write_text(json.dumps({
                "symbols": {
                    "?Update@Actor@@UEAAXM@Z": "0x140001060",
                    "??_7Actor@@6B@": "0x142c00000",
                }
            }), encoding="utf-8")
            usets = root / "pdb_unit_sets.json"
            usets.write_text(json.dumps({
                "sets": [["/O2", "/GS-", "/fp:fast"]],
                "runs": [["0x140001060", "0x140001fff", 0]],
            }), encoding="utf-8")
            out_db = root / "f4decomp.sqlite3"
            res = importers.import_f4_index(idx, out_db, symbols_path=syms, unit_sets_path=usets)
            self.assertEqual(res["functions"], 2)
            self.assertEqual(res["globals"], 1)
            fn = facts.lookup_function(out_db, "0x140001060")
            self.assertEqual(fn["function"]["name"], "Actor::Update")
            self.assertEqual(fn["unit"]["flags"], ["/O2", "/GS-", "/fp:fast"])

            # Verify distill_f4board_db reads real `verdict` column cleanly
            bdb = root / "board_verdict.sqlite3"
            c = sqlite3.connect(bdb)
            c.executescript("""
                CREATE TABLE claims(seq INTEGER PRIMARY KEY, id TEXT, title TEXT, body TEXT, kind TEXT, status TEXT, fix TEXT, size_band TEXT, symptoms TEXT);
                CREATE TABLE applied_records(claim_id TEXT, verdict TEXT);
                INSERT INTO claims VALUES(1,'L0001','Clean MSVC x64 quirk','Clean prose explaining /O2 behavior.','inferred','confirmed','Use local copy','','["load-order"]');
                INSERT INTO applied_records VALUES('L0001','MATCH'),('L0001','closer');
            """)
            c.commit()
            c.close()
            bout = root / "b.json"
            dr = importers.distill_f4board_db(bdb, bout)
            self.assertEqual(dr["distilled"], 1)
            doc = json.loads(bout.read_text(encoding="utf-8"))
            self.assertEqual(doc["claims"][0]["provenance"]["applied_counts"]["matched"], 1)
            self.assertEqual(doc["claims"][0]["provenance"]["applied_counts"]["partial"], 1)

    def test_import_c2_csv_and_new_project_profiles(self):
        from odl import profiles
        for pid in ("msvc2012-c2", "nwn2-aesir", "nwn1"):
            pr = profiles.load_profile(pid)
            self.assertEqual(pr.id, pid)
            self.assertEqual(pr.default_isa, "x86-msvc")

        with tempfile.TemporaryDirectory() as td:
            csv_p = pathlib.Path(td) / "functions.csv"
            csv_p.write_text(
                "va,size,cold,trained,object,older,names\n"
                "10042540,131,,y,misc.obj,2005 2008,?PosOfHighBit@@YIH_K@Z\n"
                "10042670,51,,n,btopt.obj,,?bitMasks@@YI_KHH@Z\n",
                encoding="utf-8",
            )
            out_db = pathlib.Path(td) / "msvc2012-c2.sqlite3"
            res = importers.import_c2_csv(csv_p, out_db)
            self.assertEqual(res["functions"], 2)
            self.assertEqual(res["units"], 2)
            hits = facts.search_facts(out_db, "PosOfHighBit", limit=5)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["ref"], "0x10042540")
            self.assertEqual(hits[0]["project"], "msvc2012-c2")

    def test_import_portboard_and_jedi_profiles(self):
        import gzip

        for pid in ("fnv-sugarbombs", "jedi-outcast", "jedi-academy"):
            pr = profiles.load_profile(pid)
            self.assertEqual(pr.id, pid)
            self.assertEqual(pr.default_isa, "x86-msvc")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "checkpoint.json").write_text(json.dumps({
                "branch": "win32/gamebryo-integration",
                "head": "c51f42625b7b7da6",
                "publicFiles": "files-test.json",
                "publicNames": "names-test.bin",
            }), encoding="utf-8")
            (root / "files-test.json").write_text(json.dumps([
                {"path": "src/gamebryo2.2/corelibs/nimain/niobject.cpp", "module": "Gamebryo"},
            ]), encoding="utf-8")
            names = [
                ["?ContainsTrait@Tile@@QAE_NH@Z", "Same start", "0x00a01230", 3, 1, [0], [["?Shell@@YAXH@Z", ["0089-tile.obj"]]], 1],
                ["?g_TimeGlobal@@3PAVTimeGlobal@@A", "Named data", "0x011c5680", 1, 1, [0], [], 0],
            ]
            (root / "names-test.bin").write_bytes(gzip.compress(json.dumps(names).encode("utf-8")))
            out_db = root / "fnv-sugarbombs.sqlite3"
            res = importers.import_portboard(root, out_db)
            self.assertEqual(res["functions"], 1)
            self.assertEqual(res["globals"], 1)
            fn = facts.lookup_function(out_db, "0x00a01230")["function"]
            self.assertEqual(fn["name"], "Tile::ContainsTrait")
            self.assertEqual(fn["unit"], "0089-tile.obj")
            self.assertEqual(fn["toolchain"], "x86/msvc-2008-sp1")


if __name__ == "__main__":
    unittest.main()
