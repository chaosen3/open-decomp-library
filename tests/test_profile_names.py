"""A project name that a visitor sends is looked up among the profiles; it is never opened as a file. All names invented."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from unittest import mock

from odl import brief, facts, profiles, server, store, web_auth


class ProfileNamesTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.dir = self.root / "facts"
        self.dir.mkdir()
        facts.build_facts_db(
            self.dir / "crowgame.sqlite3", meta={"profile": "crowgame", "source": "invented"},
            functions=[{"target_ref": "0x1000", "size": 0x40, "name": "Crow::go"}])
        self.prof = profiles.load_profile("commons")
        self.conn = store.connect(self.root / "odl.sqlite3")
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.prof)
        self.conn.commit()
        self.app = server.LibraryApp(self.root / "odl.sqlite3", self.prof, facts_path=self.dir, auth_cfg=web_auth.AuthConfig(dev_login_requested=False))
        # a file shaped like a profile, outside the profiles folder
        self.planted = self.root / "planted.json"
        self.planted.write_text(json.dumps({
            "id": "planted", "title": "Planted title", "default_isa": "x64-msvc",
            "sections": [{"slug": "x64/planted-9.99", "kind": "toolchain", "version": "9.99", "title": "planted"}],
        }), encoding="utf-8")

    def files_read(self, fn) -> list[str]:
        """The files whose text `fn` reads through pathlib."""
        seen: list[str] = []
        real = pathlib.Path.read_text

        def read_text(p, *a, **k):
            seen.append(str(p))
            return real(p, *a, **k)
        with mock.patch.object(pathlib.Path, "read_text", read_text):
            fn()
        return seen

    def test_every_profile_name_is_a_plain_name(self):
        names = profiles.list_profiles()
        self.assertIn("commons", names)
        for name in names:
            self.assertEqual(profiles.load_profile(name, paths=False).id, profiles.load_profile(name).id, name)

    def test_the_command_line_still_takes_a_path(self):
        self.assertEqual(profiles.load_profile(str(self.planted)).id, "planted")

    def test_a_name_from_a_visitor_is_not_a_path(self):
        inside = pathlib.Path(profiles.DEFAULT_PROJECTS_DIR)
        stem = str(self.planted)[:-len(".json")]
        for sent in (str(self.planted), stem, "../" * 12 + stem.lstrip("/\\"), str(inside / "commons.json"), "../projects/commons",
                     "commons/../commons", "commons\\..\\commons", "", ".", "..", "a" * 65, "com\0mons", "commons.json/"):
            with self.subTest(sent=sent[-40:]):
                with self.assertRaises(FileNotFoundError):
                    profiles.load_profile(sent, paths=False)

    def test_a_function_page_does_not_open_the_file_named_as_project(self):
        want = brief.brief_one(self.conn, self.dir, self.prof, "0x1000", project="nosuchproject")
        for sent in (str(self.planted), str(self.planted)[:-len(".json")], str(self.root / "odl.sqlite3")):
            with self.subTest(sent=sent[-24:]):
                seen = self.files_read(lambda: self.assertEqual(
                    brief.brief_one(self.conn, self.dir, self.prof, "0x1000", project=sent)["build"], want["build"]))
                self.assertEqual([p for p in seen if pathlib.Path(p).parent != pathlib.Path(profiles.DEFAULT_PROJECTS_DIR)], [])
                status, body = self.app.render_fn("0x1000", "light", "cosy", project=sent)
                page = body.decode("utf-8")
                self.assertNotIn("planted-9.99", page)
                self.assertNotIn("Planted title", page)

    def test_a_project_page_does_not_open_a_file(self):
        for sent in (str(self.planted), str(self.planted)[:-len(".json")]):
            seen = self.files_read(lambda: self.assertEqual(self.app.render_shelf_detail(sent, "light", "cosy")[0], 404))
            self.assertEqual(seen, [])
        self.assertEqual(self.app.render_shelf_detail("commons", "light", "cosy")[0], 200)


if __name__ == "__main__":
    unittest.main()
