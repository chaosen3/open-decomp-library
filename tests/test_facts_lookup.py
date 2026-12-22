"""Tests for v0.5.4 facts lookup improvements: suffix fallback, namespace detection, type-first search, and MSVC 2015-2022 parsing."""
from __future__ import annotations

import json
import pathlib
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from odl import facts as factsm, matching as matchm, profiles, server, store


def _seed_spore_like_db(path: pathlib.Path, project: str = "spore-test") -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(factsm.FACTS_SCHEMA)
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('project', ?)", (project,))
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('title', 'Spore Test PDB')")
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('source', 'test_pdb')")

        # Insert 40 template method functions BEFORE types in facts_fts (reproducing real PDB rowid order)
        for i in range(40):
            addr = f"0x{0x00401000 + i * 0x20:08x}"
            nm = f"AutoRefCount<SP::cSPPlayMode_Creature>::Method_{i:02d}"
            conn.execute(
                "INSERT INTO facts_functions(target_ref, address, name, class_name, unit, size, tier, toolchain, source, cite) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (addr, addr, nm, "AutoRefCount<SP::cSPPlayMode_Creature>", "PlayMode.obj", 24, "high", "x86/msvc-2003", "test_pdb", f"// src: TEST {addr}"),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (nm, "function", addr, "high", "test_pdb"),
            )

        # Namespace-only functions (no struct of this name exists in facts_types)
        for i, fn_short in enumerate(("DeadOrInjured_Decide", "FindTarget_Execute", "ResetState")):
            addr = f"0x{0x00501000 + i * 0x20:08x}"
            nm = f"SP::CitizenTree::{fn_short}"
            conn.execute(
                "INSERT INTO facts_functions(target_ref, address, name, class_name, unit, size, tier, toolchain, source, cite) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (addr, addr, nm, "SP::CitizenTree", "CitizenTree.obj", 48, "high", "x86/msvc-2003", "test_pdb", f"// src: TEST {addr}"),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (nm, "function", addr, "high", "test_pdb"),
            )

        # Types: unambiguous qualified, nested qualified, ambiguous suffix, forward-decl + full def, template noise
        types = [
            ("SP::cSPUIStringConfig", "struct", 0, [], []),  # forward-decl stub
            ("SP::cSPUIStringConfig", "struct", 12, [], [
                {"offset": "0x0", "type": "int", "name": "mFlags"},
                {"offset": "0x4", "type": "float", "name": "mScale"},
                {"offset": "0x8", "type": "int", "name": "mMode"},
            ]),
            ("SP::Editor::cEditorLaunchData", "struct", 8, [], [
                {"offset": "0x0", "type": "int", "name": "mEditorId"},
                {"offset": "0x4", "type": "int", "name": "mModelType"},
            ]),
            ("AutoRefCount<SP::cSPPlayMode_Creature>", "class", 4, [], [
                {"offset": "0x0", "type": "SP::cSPPlayMode_Creature*", "name": "mpObject"},
            ]),
            ("SP::cSPPlayMode_Creature", "class", 16, [], [
                {"offset": "0x0", "type": "void*", "name": "__vfptr"},
                {"offset": "0x4", "type": "int", "name": "mState"},
            ]),
            ("SP::cGalaxyGameEntryUIStateMachine", "class", 8, [], [
                {"offset": "0x0", "type": "int", "name": "mEntryState"},
            ]),
            ("Alpha::SharedNode", "struct", 8, [], [{"offset": "0x0", "type": "int", "name": "a"}]),
            ("Beta::SharedNode", "struct", 8, [], [{"offset": "0x0", "type": "int", "name": "b"}]),
            ("NS::ExactBeatsSuffix", "struct", 8, [], [{"offset": "0x0", "type": "int", "name": "ns_v"}]),
        ]
        for tname, kind, sz, bases, fields in types:
            conn.execute(
                "INSERT INTO facts_types(name, kind, size, bases, fields, method_count, header, source) VALUES(?,?,?,?,?,?,?,?)",
                (tname, kind, sz, json.dumps(bases), json.dumps(fields), 2, "", "test_pdb"),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (tname, "type", tname, "high", "test_pdb"),
            )
        conn.commit()
    finally:
        conn.close()


def _seed_exact_db(path: pathlib.Path, project: str = "exact-test") -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(factsm.FACTS_SCHEMA)
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('project', ?)", (project,))
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('title', 'Exact Test PDB')")
        conn.execute("INSERT INTO facts_meta(key, value) VALUES('source', 'test_pdb')")
        conn.execute(
            "INSERT INTO facts_types(name, kind, size, bases, fields, method_count, header, source) VALUES(?,?,?,?,?,?,?,?)",
            ("ExactBeatsSuffix", "struct", 16, "[]", json.dumps([{"offset": "0x0", "type": "int", "name": "exact_v"}]), 0, "", "test_pdb"),
        )
        conn.execute(
            "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
            ("ExactBeatsSuffix", "type", "ExactBeatsSuffix", "high", "test_pdb"),
        )
        conn.commit()
    finally:
        conn.close()


class FactsLookupImprovementTests(unittest.TestCase):
    def test_suffix_fallback_ambiguity_and_exact_priority(self):
        with tempfile.TemporaryDirectory() as td:
            fdir = pathlib.Path(td)
            # Name alphabetically so spore-test is scanned BEFORE exact-test
            _seed_spore_like_db(fdir / "a-spore-test.sqlite3", "a-spore-test")
            _seed_exact_db(fdir / "z-exact-test.sqlite3", "z-exact-test")

            # 1. Unqualified suffix resolves unambiguously to full definition (skipping 0-field forward decl)
            lt = factsm.lookup_type(fdir, "cSPUIStringConfig", project="a-spore-test")
            self.assertEqual(lt["type"]["name"], "SP::cSPUIStringConfig")
            self.assertEqual(lt["type"]["size"], 12)
            self.assertEqual(len(lt["type"]["fields"]), 3)
            self.assertEqual(lt["type"]["resolved_from"], "cSPUIStringConfig")

            hdr = factsm.generate_cpp_header(fdir, "cSPUIStringConfig", project="a-spore-test")
            self.assertEqual(hdr["name"], "SP::cSPUIStringConfig")
            self.assertEqual(hdr["resolved_from"], "cSPUIStringConfig")
            self.assertIn("struct cSPUIStringConfig {", hdr["header_cpp"])
            self.assertIn("static_assert(sizeof(cSPUIStringConfig) == 0xC", hdr["header_cpp"])

            # 2. Partial nested suffix (`Editor::cEditorLaunchData` -> `SP::Editor::cEditorLaunchData`)
            hdr2 = factsm.generate_cpp_header(fdir, "Editor::cEditorLaunchData", project="a-spore-test")
            self.assertEqual(hdr2["name"], "SP::Editor::cEditorLaunchData")
            self.assertEqual(hdr2["resolved_from"], "Editor::cEditorLaunchData")

            # 3. diff_type_layouts also resolves unambiguous suffix
            tdiff = factsm.diff_type_layouts(fdir, "cSPUIStringConfig")
            self.assertEqual(tdiff["matched_count"], 1)
            self.assertEqual(tdiff["resolved_name"], "SP::cSPUIStringConfig")
            self.assertEqual(tdiff["resolved_from"], "cSPUIStringConfig")

            # 4. Exact match in a later DB MUST beat suffix match in an earlier DB
            ex = factsm.lookup_type(fdir, "ExactBeatsSuffix")
            self.assertEqual(ex["type"]["name"], "ExactBeatsSuffix")
            self.assertEqual(ex["project"], "z-exact-test")
            ex_hdr = factsm.generate_cpp_header(fdir, "ExactBeatsSuffix")
            self.assertEqual(ex_hdr["name"], "ExactBeatsSuffix")
            self.assertEqual(ex_hdr["project"], "z-exact-test")

            # 5. Ambiguous suffix returns 404 with both candidates in did_you_mean
            with self.assertRaises(store.StoreError) as cm:
                factsm.lookup_type(fdir, "SharedNode", project="a-spore-test")
            self.assertEqual(cm.exception.status, 404)
            self.assertIn("ambiguous", cm.exception.message)
            self.assertEqual(cm.exception.extra["did_you_mean"], ["Beta::SharedNode", "Alpha::SharedNode"])

            with self.assertRaises(store.StoreError) as cm_h:
                factsm.generate_cpp_header(fdir, "SharedNode", project="a-spore-test")
            self.assertEqual(cm_h.exception.status, 404)
            self.assertEqual(cm_h.exception.extra["did_you_mean"], ["Beta::SharedNode", "Alpha::SharedNode"])

    def test_namespace_detection_and_qualified_did_you_mean(self):
        with tempfile.TemporaryDirectory() as td:
            fdir = pathlib.Path(td)
            _seed_spore_like_db(fdir / "spore-test.sqlite3", "spore-test")

            # 1. Qualified namespace-only scope reports function count + samples
            with self.assertRaises(store.StoreError) as cm:
                factsm.generate_cpp_header(fdir, "SP::CitizenTree", project="spore-test")
            self.assertEqual(cm.exception.status, 404)
            self.assertIn("namespace/scope", cm.exception.message)
            self.assertEqual(cm.exception.extra["namespace_scope"], "SP::CitizenTree")
            self.assertEqual(cm.exception.extra["namespace_function_count"], 3)
            self.assertIn("SP::CitizenTree::DeadOrInjured_Decide", cm.exception.extra["namespace_functions"])

            # 2. Unqualified namespace-only scope also detected via FTS5 fallback
            with self.assertRaises(store.StoreError) as cm_u:
                factsm.lookup_type(fdir, "CitizenTree", project="spore-test")
            self.assertEqual(cm_u.exception.status, 404)
            self.assertEqual(cm_u.exception.extra["namespace_scope"], "SP::CitizenTree")
            self.assertEqual(cm_u.exception.extra["namespace_function_count"], 3)

            # 3. Missing type with qualified prefix match surfaces SP::cGalaxyGameEntryUIStateMachine in did_you_mean
            with self.assertRaises(store.StoreError) as cm_g:
                factsm.lookup_type(fdir, "cGalaxyGameEntry", project="spore-test")
            self.assertIn("SP::cGalaxyGameEntryUIStateMachine", cm_g.exception.extra["did_you_mean"])

            # 4. diff_type_layouts also includes namespace_scope / namespace_functions on 0-match
            tdiff = factsm.diff_type_layouts(fdir, "SP::CitizenTree")
            self.assertEqual(tdiff["matched_count"], 0)
            self.assertEqual(tdiff["namespace_scope"], "SP::CitizenTree")
            self.assertEqual(tdiff["namespace_function_count"], 3)

    def test_facts_search_type_priority_and_kind_filter_over_http_and_mcp(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            fdir = td_p / "facts"
            fdir.mkdir()
            _seed_spore_like_db(fdir / "spore-test.sqlite3", "spore-test")

            # Direct search_facts puts SP::cSPPlayMode_Creature (kind=type) at index 0 despite 40 earlier function rows
            hits = factsm.search_facts(fdir, "cSPPlayMode_Creature", limit=10, project="spore-test")
            self.assertEqual(len(hits), 10)
            self.assertEqual(hits[0]["kind"], "type")
            self.assertEqual(hits[0]["name"], "SP::cSPPlayMode_Creature")
            self.assertTrue(any(h["kind"] == "function" for h in hits))

            # kind="type" returns only types, exact/suffix before template instantiation
            type_hits = factsm.search_facts(fdir, "cSPPlayMode_Creature", limit=10, project="spore-test", kind="type")
            self.assertTrue(all(h["kind"] == "type" for h in type_hits))
            self.assertEqual(type_hits[0]["name"], "SP::cSPPlayMode_Creature")
            self.assertEqual(type_hits[1]["name"], "AutoRefCount<SP::cSPPlayMode_Creature>")

            # kind="function" returns only functions
            fn_hits = factsm.search_facts(fdir, "cSPPlayMode_Creature", limit=10, project="spore-test", kind="function")
            self.assertEqual(len(fn_hits), 10)
            self.assertTrue(all(h["kind"] == "function" for h in fn_hits))

            with self.assertRaises(store.StoreError) as cm_bad:
                factsm.search_facts(fdir, "cSPPlayMode_Creature", project="spore-test", kind="invalid")
            self.assertEqual(cm_bad.exception.status, 400)

            # Live HTTP & MCP check: /api/v1/facts/header preserves extra hints on 404, MCP facts_search honours kind
            db = td_p / "odl.sqlite3"
            app = server.LibraryApp(db, profiles.load_profile("commons"), facts_path=str(fdir))
            srv = server.create_server(app, "127.0.0.1", 0)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                with self.assertRaises(urllib.error.HTTPError) as http_cm:
                    urllib.request.urlopen(f"{base}/api/v1/facts/header?name=SP::CitizenTree&project=spore-test", timeout=10)
                self.assertEqual(http_cm.exception.code, 404)
                err_body = json.loads(http_cm.exception.read().decode("utf-8"))
                self.assertEqual(err_body["namespace_scope"], "SP::CitizenTree")
                self.assertEqual(err_body["namespace_function_count"], 3)

                req = urllib.request.Request(
                    f"{base}/mcp",
                    data=json.dumps({
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "facts_search", "arguments": {"text": "cSPPlayMode_Creature", "project": "spore-test", "kind": "type"}},
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    payload = json.loads(json.loads(r.read().decode("utf-8"))["result"]["content"][0]["text"])
                self.assertEqual(payload["hits"][0]["name"], "SP::cSPPlayMode_Creature")
                self.assertTrue(all(h["kind"] == "type" for h in payload["hits"]))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_msvc_2015_2019_2022_toolchain_parsing(self):
        self.assertEqual(matchm.parse_toolchain("VS2019 x64"), matchm.ToolchainId("x64", "msvc", "19.29"))
        self.assertEqual(matchm.parse_toolchain("x64/msvc-19.29"), matchm.ToolchainId("x64", "msvc", "19.29"))
        self.assertEqual(matchm.parse_toolchain("MSVC 2015 x64"), matchm.ToolchainId("x64", "msvc", "19.00"))
        self.assertEqual(matchm.parse_toolchain("x64/msvc-19.00"), matchm.ToolchainId("x64", "msvc", "19.00"))
        self.assertEqual(matchm.parse_toolchain("VS2022 x64"), matchm.ToolchainId("x64", "msvc", "19.34"))
        # Must not collide VC14 / VS2015 with MSVC 14.00 (VS2005)
        self.assertEqual(matchm.parse_toolchain("MSVC 14.00 x86"), matchm.ToolchainId("x86", "msvc", "14.00"))
        self.assertEqual(matchm.parse_toolchain("VS2005 x86"), matchm.ToolchainId("x86", "msvc", "14.00"))
        self.assertEqual(matchm.parse_toolchain("vc14 x64"), matchm.ToolchainId("x64", "msvc", "19.00"))
        self.assertEqual(matchm.parse_toolchain("x64/msvc-19.38"), matchm.ToolchainId("x64", "msvc", "19.38"))

    def test_dota_underlords_profile_and_commons_sections(self):
        du = profiles.load_profile("dota-underlords")
        self.assertEqual(du.default_isa, "x64-msvc")
        commons = profiles.load_profile("commons")
        c_slugs = {s["slug"] for s in commons.sections}
        for slug in ("x64/msvc-19.29", "x64/msvc-19.00", "mw/source2", "mw/protobuf-3.5"):
            self.assertIn(slug, c_slugs)
        name, ver, stack_summary = server._parse_project_meta(du)
        self.assertEqual(name, "Dota Underlords")
        self.assertIn("Source 2", stack_summary)
        self.assertIn("Protobuf 3.5", stack_summary)


if __name__ == "__main__":
    unittest.main()
