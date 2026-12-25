"""`brief`, `brief_many` and the /fn page for an address that several projects have. Every name here is invented."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from odl import brief, facts, mcp, profiles, server, store, web_auth


def build(folder: pathlib.Path, project: str, rows: list[tuple[int, int, str]]) -> None:
    facts.build_facts_db(
        folder / f"{project}.sqlite3", meta={"profile": project, "source": "invented"},
        functions=[{"target_ref": hex(ea), "size": size, "name": name} for ea, size, name in rows])


class BriefOtherMatchesTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = pathlib.Path(td.name)
        self.dir = root / "facts"
        self.dir.mkdir()
        build(self.dir, "crowgame", [(0x1000, 0x40, "Crow::go")])
        build(self.dir, "farmgame", [(0x1010, 0x10, "Tractor::go"), (0x1010, 0x10, "Tractor::" + "y" * 500), (0x9000, 4, "Tractor::stop")])
        build(self.dir, "seagame", [(0x1010, 0x10, "Fish<int>::go")])
        self.prof = profiles.load_profile("commons")
        self.conn = store.connect(root / "odl.sqlite3")
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.prof)
        self.conn.commit()
        self.app = server.LibraryApp(root / "odl.sqlite3", self.prof, facts_path=self.dir, auth_cfg=web_auth.AuthConfig(dev_login_requested=False))

    def identity(self, target, **kw):
        return brief.brief_one(self.conn, self.dir, self.prof, target, **kw)["identity"]

    def page(self, target, **kw):
        status, body = self.app.render_fn(target, "light", "cosy", **kw)
        self.assertEqual(status, 200)
        return body.decode("utf-8")

    def test_brief(self):
        got = self.identity("0x1010")
        self.assertEqual(got["name"], "Tractor::go")
        self.assertEqual([(o["project"], o["match"]) for o in got["other_projects"]], [("seagame", "exact"), ("crowgame", "inside")])
        self.assertEqual(got["note"], facts.lookup_function(self.dir, "0x1010")["note"])
        self.assertEqual((got["names_at_address"], [len(n) for n in got["other_names"]]), (2, [200]))

    def test_nothing_to_add(self):
        for got in (self.identity("0x1010", project="seagame"), self.identity("0x9000")):
            self.assertEqual({"note", "other_projects", "other_names", "names_at_address"} & set(got), set())

    def test_brief_of_an_address_inside_a_function(self):
        got = self.identity("0x1014")
        self.assertNotIn("name", got)
        self.assertEqual((got["inside"]["project"], got["inside"]["name"]), ("crowgame", "Crow::go"))
        self.assertEqual([o["project"] for o in got["other_projects"]], ["farmgame", "seagame"])
        self.assertTrue(got["note"].startswith("no function starts at 0x1014; it is inside Crow::go"))
        self.assertEqual(got["note"].count("Pass project to choose"), 1)
        self.assertEqual(self.identity("0x7777"), {"note": "no symbol facts found for 0x7777"})

    def test_an_address_that_is_data_is_named(self):
        facts.build_facts_db(self.dir / "zoogame.sqlite3", meta={"profile": "zoogame", "source": "invented"}, functions=[], globals_=[
            {"target_ref": "0x7000", "name": "??_7Crow@birds@@6B@", "tier": "medium", "source": "invented"},
            {"target_ref": "0x7008", "name": "g_nest", "tier": "medium", "source": "invented"}])
        for target, shown in (("0x7000", "birds::Crow::`vftable'"), ("0x7008", "g_nest")):
            for project in ("", "zoogame"):
                with self.subTest(target=target, project=project), self.assertRaises(store.StoreError) as cm:
                    facts.lookup_function(self.dir, target, project=project)
                self.assertEqual((cm.exception.status, cm.exception.message), (404, f"no function starts at {target}; it is data: {shown} (zoogame)"))
                self.assertEqual((cm.exception.extra["global"]["name"], cm.exception.extra["global"]["project"]), (shown, "zoogame"))
        self.assertIn("it is data: birds::Crow", self.identity("0x7000")["note"])
        with self.assertRaises(store.StoreError) as cm:
            facts.lookup_function(self.dir, "0x7000", project="seagame")
        self.assertIn("no symbol facts found", cm.exception.message)

    def test_long_names_are_cut(self):
        build(self.dir, "crowgame", [(0x1000, 0x40, "Crow::" + "c" * 500)])
        build(self.dir, "seagame", [(0x1000, 0x40, "Fish::" + "f" * 500)])
        got = self.identity("0x1000")
        self.assertEqual((len(got["name"]), [len(o["name"]) for o in got["other_projects"]]), (506, [200]))
        got = self.identity("0x1004")
        self.assertEqual((len(got["inside"]["name"]), [len(o["name"]) for o in got["other_projects"]]), (200, [200]))
        many = brief.brief_many(self.conn, self.dir, self.prof, ["0x1004"])["items"][0]
        for note in (got["note"], many["note"]):
            self.assertIn("inside Crow::ccc", note)
            self.assertNotIn("c" * 121, note)
            self.assertNotIn("f" * 121, note)
        with self.assertRaises(store.StoreError) as ctx:
            facts.lookup_function(self.dir, "0x1004")
        self.assertEqual(len(ctx.exception.extra["inside"]["name"]), 506)       # the lookup itself still gives all of it

    def test_brief_many(self):
        reply = brief.brief_many(self.conn, self.dir, self.prof, ["0x1010", "0x9000", "0x1014"])
        first, second, third = reply["items"]
        self.assertIn("seagame", first["note"])
        self.assertNotIn("note", second)
        self.assertIn("inside Crow::go", third["note"])

    def test_over_mcp(self):
        reply = mcp.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "brief", "arguments": {"target": "0x1010"}}},
            profile_id="commons", profile_title="", forbidden_note="", read_tools={"brief"},
            executor=lambda tool, args: self.app.execute_tool(tool, args, None))
        self.assertFalse(reply["result"]["isError"])
        self.assertIn("seagame", json.loads(reply["result"]["content"][0]["text"])["identity"]["note"])

    def test_fn_page(self):
        page = self.page("0x1010")
        self.assertIn("Other projects also match this address", page)
        self.assertIn("/fn/0x1000?project=crowgame", page)
        self.assertIn('<span class="mono">Fish&lt;int&gt;::go</span>', page)
        self.assertIn("2 names share this address", page)
        page = self.page("0x1014")
        self.assertIn('href="/fn/0x1000?project=crowgame">Open 0x1000</a>', page)
        self.assertIn("Other projects also match this address", page)
        for page in (self.page("0x1010", project="seagame"), self.page("0x9000"), self.page("0x7777")):
            self.assertNotIn("Other projects also match", page)
            self.assertNotIn("names share this address", page)


if __name__ == "__main__":
    unittest.main()
