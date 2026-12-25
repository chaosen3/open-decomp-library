"""`import-facts --format names-csv`: names CSV, source-file comments and graded layouts. All data here is invented."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from odl import cli, facts, importers, profiles

COMMIT = "0123456789abcdef0123456789abcdef01234567"

NAMES = """ea,name
0x140001000,?Fly@Crow@bird@@QEAAXM@Z
0x140001000,?Glide@Crow@bird@@QEAAXM@Z
0x140001040,??1Crow@bird@@UEAA@XZ
0x140001040,??1Egg@bird@@UEAA@XZ
0x140001080,??_ECrow@bird@@W7EAAPEAXI@Z
0x1400010a0,plain_c_function
0x1400010c0,$LN7
0x1400010d0,?dtor$0@?0??Fly@Crow@bird@@QEAAXM@Z@4HA
0x140001100,?Hatch@Egg@bird@@SAPEAVCrow@2@XZ
0x140001140,??@0123456789abcdef0123456789abcdef@
0x140001180,?Shared@bird@@YAXXZ
0x140002000,??_7Crow@bird@@6B@
0x140002010,??_R4Crow@bird@@6B@
0x140002020,??_C@_03ABCDEFGH@abc@
0x140002030,__real@3f800000
0x140002040,plain_c_table
0x140002050,?s_count@Crow@bird@@2HA
nonsense,?Bad@@YAXXZ
"""


# the MIT licence as an upstream LICENSE has it, with an invented holder
LICENCE_TEXT = """MIT License

Copyright (c) 2026 bird watchers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
GOOD = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
WIDE = "ea,name,class,kind,size,tier,toolchain,source\n"
# no width, right-to-left mark, Arabic letter mark, embedding, isolate, soft hyphen, a BOM inside the text
INVISIBLE = "\u200b\u200f\u061c\u202e\u2066\u00ad\ufeff"
STATED = {"source": "birds 1.0", "licence": "CC0-1.0", "credit": "bird watchers"}


def _field(offset, size, ftype, name, grade):
    return {"offset": offset, "size": size, "type": ftype, "name": name, "grades": [grade, grade, grade]}


def _type(fields, *, size=16, size_grade="exact", kind="class", bases=()):
    return {"kind": kind, "rtti_name": None, "size": size, "size_grade": size_grade, "align": 8,
            "bases": list(bases), "fields": fields}


def _make_repo(root: pathlib.Path) -> pathlib.Path:
    repo = root / "clone"
    layouts = repo / "data" / "layouts"
    layouts.mkdir(parents=True)
    (repo / "data" / "names_by_address.csv").write_text(NAMES, encoding="utf-8")
    grades = ["offset", "type", "name"]
    (layouts / "bird.json").write_text(json.dumps({"game_version": "9.9", "grades": grades, "types": {
        "bird::Animal": _type([_field(8, 4, "float", "weight", "exact")]),
        "bird::Crow": _type([
            _field(16, 8, "bird::Egg *", "egg", "exact"),
            _field(24, None, "bird::Mood", "mood", "exact"),
            _field(28, 4, "int", "guessed", "code"),
            _field(32, 4, "int", "weaker", "weak"),
        ], size=40, bases=["bird::Animal"]),
    }}), encoding="utf-8")
    (layouts / "nest.json").write_text(json.dumps({"game_version": "9.9", "grades": grades, "types": {
        "nest::Loose": _type([_field(0, 4, "int", "twigs", "exact")], size=4, size_grade="min", kind=None),
        "nest::Unsure": _type([_field(0, 4, "int", "a", "weak"), _field(4, 4, "int", "b", "code")], size_grade="min"),
        "nest::HeaderOnly": _type([], size_grade="header"),
        "nest::Opaque": _type([], size=24, kind="struct"),
    }}), encoding="utf-8")
    src = repo / "source"
    (src / "bird").mkdir(parents=True)
    (src / "_unassigned").mkdir()
    (src / "bird" / "Crow.cpp").write_text(
        "#include <bird/Crow.hpp>\n"
        "void bird::Crow::Fly(float) { SECRET_BODY(); }  // 0x140001000\n"
        "bird::Crow::~Crow() {}  // 0x140001040\n"
        "int bird::Crow::s_count = 0;  // 0x140002050\n"
        "char pad[4]; // 38 uint8_t[0x3C-0x38]\n"
        "void bird::Shared() {}  // 0x140001180\n", encoding="utf-8")
    (src / "bird" / "Egg.cpp").write_text("void bird::Shared() {}  // 0x140001180\n", encoding="utf-8")
    (src / "_unassigned" / "bird.cpp").write_text(
        "void bird::Crow::Glide(float) {}  // 0x140001000\n"
        "bird::Crow *bird::Egg::Hatch() { return 0; }  // 0x140001100\n", encoding="utf-8")
    (repo / "LICENSE").write_text(LICENCE_TEXT, encoding="utf-8")
    (repo / "vendor").mkdir()
    (repo / "vendor" / "note.txt").write_text("VENDOR_TEXT", encoding="utf-8")
    refs = repo / ".git" / "refs" / "heads"
    refs.mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
    (refs / "main").write_text(COMMIT + "\n", encoding="ascii")
    (repo / ".git" / "config").write_text(
        '[core]\n\tbare = false\n[remote "other"]\n\turl = https://example.org/wrong\n[remote "origin"]\n'
        "\turl = https://someone:SECRET_TOKEN@example.org/birds/cp2077-symbols.git\n\tfetch = +refs/heads/*\n", encoding="utf-8")
    return repo


class NamesCsvImportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = pathlib.Path(tmp.name)
        cls.repo = _make_repo(cls.root)
        cls.db = cls.root / "cyberpunk2077.sqlite3"
        # the repo's namespace groups are kept here so the rules for folded names can be seen on them too
        cls.res = importers.import_names_csv(cls.repo, cls.db, profile="cyberpunk2077", unassigned_units=True)

    def _rows(self, sql):
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(sql).fetchall()

    def test_functions(self):
        rows = self._rows("SELECT target_ref, name, unit, module, class_name FROM facts_functions ORDER BY id")
        self.assertEqual(rows, [
            # folded twins: one row a name, in file order; a real source file wins over an `_unassigned` one
            ("0x140001000", "bird::Crow::Fly", "bird/Crow.cpp", "game", "bird::Crow"),
            ("0x140001000", "bird::Crow::Glide", "bird/Crow.cpp", "game", "bird::Crow"),
            ("0x140001040", "bird::Crow::~Crow", "bird/Crow.cpp", "game", "bird::Crow"),
            # folded with a destructor from Crow.cpp, but not a Crow: that file does not define it
            ("0x140001040", "bird::Egg::~Egg", "", "", "bird::Egg"),
            ("0x140001080", "bird::Crow::`vector deleting destructor'", "", "", "bird::Crow"),
            ("0x1400010a0", "plain_c_function", "", "", ""),
            ("0x140001100", "bird::Egg::Hatch", "_unassigned/bird.cpp", "game", "bird::Egg"),
            ("0x140001180", "bird::Shared", "", "", "bird"),       # two source files claim it: neither is taken
        ])
        fn = facts.lookup_function(self.db, "0x140001040")
        self.assertEqual(fn["function"]["decorated"], "??1Crow@bird@@UEAA@XZ")
        self.assertEqual((fn["function"]["tier"], fn["function"]["toolchain"]), ("high", "x64/msvc-19.29"))
        self.assertIn("0x140001040", fn["cite"])
        self.assertIn("(cp2077-symbols 9.9, example.org/birds/cp2077-symbols)", fn["cite"])
        self.assertEqual(fn["type"]["name"], "bird::Crow")

    def test_globals(self):
        self.assertEqual(self._rows("SELECT target_ref, name, type, section, unit FROM facts_globals ORDER BY id"), [
            ("0x140002000", "bird::Crow::`vftable'", "", "", ""),
            ("0x140002010", "bird::Crow::`RTTI Complete Object Locator'", "", "", ""),
            ("0x140002040", "plain_c_table", "", "", ""),
            ("0x140002050", "bird::Crow::s_count", "", "", "bird/Crow.cpp"),
        ])

    def test_left_out_names_are_counted(self):
        self.assertEqual(self.res["names_left_out"], {
            "label": 1, "exception funclet": 1, "not decoded": 1, "string literal": 1, "constant": 1, "bad row": 1,
        })
        c = self.res["counts"]
        self.assertEqual(c["names_read"], 17)
        self.assertEqual(c["functions"] + c["globals"] + sum(self.res["names_left_out"].values()), 18)

    def test_groups_and_oversize_files_are_not_units_by_default(self):
        db = self.root / "default.sqlite3"
        res = importers.import_names_csv(self.repo, db, profile="cyberpunk2077")
        with contextlib.closing(sqlite3.connect(db)) as conn:
            units = conn.execute("SELECT unit, function_count FROM facts_units ORDER BY unit").fetchall()
            hatch = conn.execute("SELECT unit, module FROM facts_functions WHERE name = 'bird::Egg::Hatch'").fetchall()
            note = conn.execute("SELECT value FROM facts_meta WHERE key = 'units_note'").fetchone()[0]
        self.assertEqual(units, [("bird/Crow.cpp", 3)])            # the namespace group is no source file
        self.assertEqual(hatch, [("", "")])                        # the name stays, without a unit
        self.assertEqual((res["counts"]["namespace_groups_not_units"], res["counts"]["names_in_namespace_groups"]), (1, 1))
        self.assertEqual(res["counts"]["oversize_files_not_units"], 0)
        self.assertIn("not from debug information", note)

        # a "file" with more names than one file can hold is a stretch the repo could not cut: named, and left out
        small = self.root / "small.sqlite3"
        res = importers.import_names_csv(self.repo, small, profile="cyberpunk2077", max_unit_names=3)
        with contextlib.closing(sqlite3.connect(small)) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM facts_units").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM facts_functions WHERE unit <> ''").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM facts_functions").fetchone()[0], 8)
            self.assertIn("bird/Crow.cpp", conn.execute("SELECT value FROM facts_meta WHERE key = 'units_note'").fetchone()[0])
        self.assertEqual(res["counts"]["oversize_files_not_units"], 1)
        self.assertEqual(res["counts"]["folded_functions_without_unit"], 0)

    def test_units(self):
        self.assertEqual(
            self._rows("SELECT unit, module, source_file, function_count FROM facts_units ORDER BY unit"),
            [("_unassigned/bird.cpp", "game", "", 1), ("bird/Crow.cpp", "game", "bird/Crow.cpp", 3)])
        self.assertEqual(self.res["counts"]["addresses_shared_by_files"], 1)
        self.assertEqual(self.res["counts"]["addresses_with_unit"], 4)
        self.assertEqual(self.res["counts"]["folded_functions_without_unit"], 1)
        self.assertEqual(len(facts.lookup_unit(self.db, "bird/Crow.cpp")["functions"]), 3)

    def test_only_exact_layout_data_is_kept(self):
        rows = self._rows("SELECT name, kind, size, header FROM facts_types ORDER BY name")
        self.assertEqual(rows, [
            ("bird::Animal", "class", 16, ""), ("bird::Crow", "class", 40, ""),
            ("nest::Loose", "struct", None, ""), ("nest::Opaque", "struct", 24, ""),
        ])
        crow = facts.lookup_type(self.db, "bird::Crow")["type"]
        self.assertEqual(crow["bases"], ["bird::Animal"])
        self.assertEqual(crow["fields"], [
            {"offset": "0x10", "type": "bird::Egg *", "name": "egg", "size": 8},
            {"offset": "0x18", "type": "bird::Mood", "name": "mood"},
        ])
        flat = facts.flatten_type_layout(self.db, "bird::Crow")
        self.assertEqual([f["name"] for f in flat["fields"]], ["weight", "egg", "mood"])
        self.assertEqual(flat["ptr_size"], 8)
        self.assertEqual((self.res["counts"]["fields"], self.res["counts"]["fields_left_out"]), (4, 4))

    def test_meta_and_nothing_else_from_the_clone(self):
        meta = facts.get_meta(self.db)
        self.assertEqual((meta["profile"], meta["game_version"], meta["source_commit"]), ("cyberpunk2077", "9.9", COMMIT))
        # all of it is read from the clone: its address, its LICENSE, the version in its layouts
        self.assertEqual(meta["source_repo"], "https://example.org/birds/cp2077-symbols")
        self.assertEqual(meta["source"], "cp2077-symbols 9.9")
        self.assertEqual(meta["licence"], "MIT (bird watchers)")
        self.assertEqual(meta["credit"], "bird watchers (MIT), https://example.org/birds/cp2077-symbols; arch=x64 (Win64)")
        self.assertIn("vendor/", meta["not_imported"])
        self.assertEqual(meta["licence_text"], LICENCE_TEXT)       # the notice travels with the names
        self.assertTrue(self.res["licence_text_stored"])
        self.assertEqual(facts.list_facts_dbs(self.db)[0]["title"], "Cyberpunk 2077")
        raw = self.db.read_bytes()
        self.assertNotIn(b"SECRET_BODY", raw)
        self.assertNotIn(b"VENDOR_TEXT", raw)
        self.assertNotIn(b"SECRET_TOKEN", raw)

    def test_search_and_twins(self):
        self.assertEqual(facts.search_facts(self.db, "Hatch", kind="function")[0]["ref"], "0x140001100")
        twins = facts.find_twins(self.db, "Crow Glide", min_projects=1)["twins"]
        self.assertIn("bird::crow::glide", [t["canonical"] for t in twins])

    def test_cli_and_csv_alone(self):
        alone = self.root / "names.csv"
        alone.write_text(NAMES, encoding="utf-8")
        out = self.root / "cli.sqlite3"
        text = io.StringIO()
        args = ["import-facts", "--format", "names-csv", "--input", str(alone), "--out", str(out)]
        stated = ["--source", "birds 1.0", "--licence", "CC0-1.0", "--credit", "bird watchers"]
        for more, message in (
            (stated, "needs --profile"),
            # no profile lends its texts to a CSV that says nothing
            (["--profile", "cyberpunk2077"], "nobody states the source, licence, credit"),
            (["--profile", "spore"], "nobody states the source, licence, credit"),
            (["--profile", "nosuch", *stated], "'nosuch' not found"),
            (["--profile", str(self.repo / "data" / "layouts" / "bird.json"), *stated], "is not a profile"),
        ):
            with self.subTest(more=more):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(cli.main([*args, *more]), 1)
                self.assertIn(message, err.getvalue())
                self.assertFalse(out.exists())
        with contextlib.redirect_stdout(text):
            rc = cli.main([*args, *stated, "--profile", "cyberpunk2077"])
        self.assertEqual(rc, 0)
        res = json.loads(text.getvalue())
        self.assertEqual((res["functions"], res["types"], res["units"], res["source_commit"]), (8, 0, 0, ""))
        meta = facts.get_meta(out)
        self.assertEqual((meta["licence"], meta["source_repo"]), ("CC0-1.0", ""))
        self.assertNotIn("not_imported", meta)
        self.assertNotIn("cp2077-symbols", json.dumps(meta))

    def test_other_formats_keep_their_default_profile(self):
        with mock.patch.object(cli.impm, "import_spore_names", return_value={}) as imp, contextlib.redirect_stdout(io.StringIO()):
            cli.main(["import-facts", "--format", "spore-names", "--input", "x", "--out", "y"])
        self.assertEqual(imp.call_args.kwargs["profile"].id, "spore")
        with mock.patch.object(cli.impm, "import_objdiff_report", return_value={}) as imp, contextlib.redirect_stdout(io.StringIO()):
            cli.main(["import-facts", "--format", "objdiff-report", "--input", "x", "--out", "y"])
        self.assertEqual(imp.call_args.kwargs["project_name"], "spore")

    def test_prepared_csv_with_its_own_columns_and_meta(self):
        csv_path = self.root / "other.csv"
        csv_path.write_text(
            "ea,name,class,kind,size,tier,toolchain,source\n"
            "0x140001000,Crow::Fly,Crow,function,48,low,x64/msvc-19.00,project name\n"
            '0x140001040,"Nest<Crow, 4>::~Nest","Nest<Crow, 4>",function,,medium,,RTTI\n'
            # a plain name past the last decorated function would be taken for data without the `kind` column
            "0x140009000,Crow::Land,Crow,function,16,,,\n"
            "0x140002000,??_7Crow@@6B@,Crow,global,,medium,,vftable\n"
            "0x140002010,Crow::Odd,Crow,thing,,,,\n", encoding="utf-8")
        beside = self.root / "other.meta.json"
        beside.write_text(json.dumps({**STATED, "game_version": "1.0",
                                      "source_commit": COMMIT}), encoding="utf-8")
        out = self.root / "other.sqlite3"
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            rc = cli.main(["import-facts", "--format", "names-csv", "--input", str(csv_path), "--out", str(out),
                           "--profile", "skyrim-se"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text.getvalue())["names_left_out"], {"bad row": 1})
        with contextlib.closing(sqlite3.connect(out)) as conn:
            self.assertEqual(conn.execute(
                "SELECT target_ref, name, class_name, size, tier, toolchain, source, decorated FROM facts_functions ORDER BY id").fetchall(), [
                ("0x140001000", "Crow::Fly", "Crow", 48, "low", "x64/msvc-19.00", "birds 1.0: project name", ""),
                ("0x140001040", "Nest<Crow, 4>::~Nest", "Nest<Crow, 4>", None, "medium", "x64/msvc-19.16", "birds 1.0: RTTI", ""),
                ("0x140009000", "Crow::Land", "Crow", 16, "high", "x64/msvc-19.16", "birds 1.0", ""),
            ])
            self.assertEqual(conn.execute("SELECT target_ref, name, tier, source FROM facts_globals").fetchall(),
                             [("0x140002000", "Crow::`vftable'", "medium", "birds 1.0: vftable")])
        meta = facts.get_meta(out)
        self.assertEqual((meta["profile"], meta["licence"], meta["game_version"], meta["source_commit"], meta["toolchain"]),
                         ("skyrim-se", "CC0-1.0", "1.0", COMMIT, "x64/msvc-19.16"))
        beside.write_text('{"licence": 3}', encoding="utf-8")
        with self.assertRaises(ValueError):
            importers.import_names_csv(csv_path, out, profile="skyrim-se")

    def test_skyrim_profile(self):
        prof = profiles.load_profile("skyrim-se")
        self.assertEqual((prof.suggest_toolchain(), prof.flag_variants), ("x64/msvc-19.16", {}))

    def test_commit_from_packed_refs_and_bad_refs(self):
        git = self.root / "packed" / ".git"
        git.mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
        (git / "packed-refs").write_text(f"# pack-refs\n{COMMIT} refs/heads/main\n", encoding="ascii")
        self.assertEqual(importers._read_git_commit(git.parent), COMMIT)
        (git / "HEAD").write_text("ref: refs/../../secret\n", encoding="ascii")
        self.assertEqual(importers._read_git_commit(git.parent), "")

    def test_profile(self):
        prof = profiles.load_profile("cyberpunk2077")
        self.assertTrue(prof.public_read)
        self.assertEqual(prof.suggest_toolchain(), "x64/msvc-19.29")
        self.assertEqual(prof.flag_variants, {})
        dota = profiles.load_profile("dota-underlords")
        shared = [next(s for s in p.sections if s["slug"] == "x64/msvc-19.29") for p in (prof, dota)]
        self.assertEqual(shared[0], shared[1])
        self.assertIn("19.29.30148 is the build used for probes, not a claim about a game's own build", shared[0]["title"])


class PreparedCsvTest(unittest.TestCase):
    """What a CSV and its side file may hold, and what happens to the old database when they are wrong."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.csv = self.dir / "birds.csv"
        self.out = self.dir / "birds.sqlite3"

    def _side(self, **entries):
        (self.dir / "birds.meta.json").write_text(json.dumps(entries), encoding="utf-8")

    def _import(self, text, **kw):
        self.csv.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
        kw.setdefault("profile", "skyrim-se")
        return importers.import_names_csv(self.csv, self.out, **kw)

    def _rows(self, sql):
        with contextlib.closing(sqlite3.connect(self.out)) as conn:
            return conn.execute(sql).fetchall()

    def _refused(self, text, pattern, **kw):
        """The import raises a ValueError, the database that was there stays, and no `.new` file is left."""
        before = self.out.read_bytes() if self.out.exists() else None
        with self.assertRaisesRegex(ValueError, pattern):
            self._import(text, **kw)
        self.assertEqual(self.out.read_bytes() if self.out.exists() else None, before)
        self.assertEqual([p.name for p in self.dir.glob("*.new*")], [])

    def test_bom_is_accepted_and_unusable_files_keep_the_old_database(self):
        self._side(**STATED)
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        self.assertEqual(self._import("\ufeff" + good)["functions"], 1)
        (self.dir / "birds.meta.json").write_text("\ufeff" + json.dumps(STATED), encoding="utf-8")
        self.assertEqual(self._import(good)["functions"], 1)
        self._refused("EA,Name\n0x140001000,?Fly@Crow@@QEAAXXZ\n", "no column ea and no column name")
        self._refused("ea,sym\n0x140001000,?Fly@Crow@@QEAAXXZ\n", "no column name")
        self._refused("", "no column ea")
        self._refused(good.encode("utf-16"), "no column ea")
        self._refused("ea,name\n", "no usable row")
        self._refused("ea,name\nxyz,?Fly@Crow@@QEAAXXZ\n", "no usable row.*bad row")
        self.assertEqual(self._rows("SELECT name FROM facts_functions"), [("Crow::Fly",)])

    def test_cli_reports_an_error_and_keeps_the_old_database(self):
        self._side(**STATED)
        self._import("ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n")
        before = self.out.read_bytes()
        self.csv.write_text("address,name\n", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["import-facts", "--format", "names-csv", "--input", str(self.csv), "--out", str(self.out),
                           "--profile", "skyrim-se"])
        self.assertEqual((rc, self.out.read_bytes()), (1, before))
        self.assertIn("no column ea", err.getvalue())

    def test_import_over_an_existing_database_replaces_it(self):
        self._side(**STATED)
        self._import("ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n0x140001040,?Hop@Crow@@QEAAXXZ\n")
        self._import("ea,name\n0x140001080,?Land@Crow@@QEAAXXZ\n")
        self.assertEqual(self._rows("SELECT target_ref, name FROM facts_functions"), [("0x140001080", "Crow::Land")])
        self.assertEqual(facts.search_facts(self.out, "Hop", kind="function"), [])

    def test_source_licence_and_credit_must_be_stated(self):
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        self._refused(good, "source, licence, credit of birds.csv")
        for left_out in STATED:
            self._side(**{k: v for k, v in STATED.items() if k != left_out})
            self._refused(good, f"states the {left_out} of")
        self._side(**{**STATED, "licence": " "})
        self._refused(good, "states the licence of")
        # the Cyberpunk profile lends nothing, not even to a CSV that names cp2077-symbols as its source
        for source in ("birds 1.0", "cp2077-symbols 2.51"):
            self._side(source=source)
            self._refused(good, "states the licence, credit of", profile="cyberpunk2077")

        self._side(**STATED)
        self._import(good)
        meta = facts.get_meta(self.out)
        self.assertEqual({k: meta[k] for k in STATED}, STATED)
        self.assertNotIn("cp2077", json.dumps(meta))
        self.assertNotIn("not_imported", meta)
        self.assertNotIn("units_note", meta)
        self.assertNotIn("licence_text", meta)
        self.assertEqual(meta["toolchain"], "x64/msvc-19.16")       # the profile's own, not Cyberpunk's
        self.assertEqual(meta["source_repo"], "")                   # the profile's address is not where birds come from
        repo = profiles.load_profile("skyrim-se").upstream_repo
        self._side(**{**STATED, "credit": f"bird watchers, {repo}"})
        self._import(good)
        self.assertEqual(facts.get_meta(self.out)["source_repo"], repo)     # until the stated credit names it

    def test_the_command_line_wins_over_the_side_file(self):
        self.csv.write_text("ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n", encoding="utf-8")
        args = ["import-facts", "--format", "names-csv", "--input", str(self.csv), "--out", str(self.out),
                "--profile", "skyrim-se", "--source", "crows 2", "--licence", "MIT", "--credit", "crow watchers",
                "--toolchain", "x64/msvc-19.00"]
        for side in ({}, {**STATED, "toolchain": "x64/msvc-17.00"}):
            self._side(**side)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(args), 0)
            meta = facts.get_meta(self.out)
            self.assertEqual([meta[k] for k in ("source", "licence", "credit", "toolchain")],
                             ["crows 2", "MIT", "crow watchers", "x64/msvc-19.00"])
            self.assertEqual(self._rows("SELECT source, toolchain FROM facts_functions"), [("crows 2", "x64/msvc-19.00")])

    def test_licence_text_from_the_side_file(self):
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        (self.dir / "LICENSE").write_text("some other licence", encoding="utf-8")
        self._side(**STATED)
        self.assertFalse(self._import(good)["licence_text_stored"])     # a LICENSE that merely lies beside a lone CSV
        (self.dir / "up").mkdir()
        (self.dir / "up" / "LICENSE.txt").write_text(LICENCE_TEXT, encoding="utf-8")
        self._side(**STATED, licence_file="up/LICENSE.txt")
        self.assertTrue(self._import(good)["licence_text_stored"])
        meta = facts.get_meta(self.out)
        self.assertEqual(meta["licence_text"], LICENCE_TEXT)
        self.assertNotIn("licence_file", meta)                          # a path on this machine is not published
        (self.dir / "secrets.txt").write_text("SECRET", encoding="utf-8")
        self._side(**STATED, licence_file="secrets.txt")
        self._refused(good, "the name must start with LICENSE")
        self._side(**STATED, licence_file="up/LICENSE.md")
        self._refused(good, "not a regular file")

        self._side(**STATED, licence_file="up/LICENSE.txt")
        limit = importers._LICENCE_MAX_BYTES
        for raw, pattern in ((b"a" * (limit + 1), "is over"), (b"\xa9 2026 birds", "is not UTF-8"),
                             ("a\u202eb".encode(), "invisible characters")):
            (self.dir / "up" / "LICENSE.txt").write_bytes(raw)
            self._refused(good, pattern)
        (self.dir / "up" / "LICENSE.txt").write_bytes(b"\xef\xbb\xbf" + b"a" * (limit - 3))
        self._import(good)
        self.assertEqual(facts.get_meta(self.out)["licence_text"], "a" * (limit - 3))       # without the BOM

        self._side(**STATED, licence_text=LICENCE_TEXT, licence_file="secrets.txt")
        self.assertTrue(self._import(good)["licence_text_stored"])      # several lines are what a licence has
        self.assertEqual(facts.get_meta(self.out)["licence_text"], LICENCE_TEXT)
        self._side(**STATED, licence_text=" \n")
        self.assertFalse(self._import(good)["licence_text_stored"])
        self.assertNotIn("licence_text", facts.get_meta(self.out))

    def test_bad_cells_are_counted(self):
        self._side(**STATED)
        ok = "0x140001000,Crow::Fly,Crow,function,48,low,x64/msvc-19.00,made up\n"
        bad = [
            *(f"0x140001010,Crow::Hop,Crow,function,{v},low,,\n" for v in ("0x40", "abc", "4.5", "-4", "2147483649", "9" * 20)),
            *(f"{v},Crow::Hop,Crow,function,4,low,,\n" for v in ("0", "0x0", "-5", "1_4000", "0x1" + "0" * 16, "")),
            "0x140001010,Crow::Hop,Crow,function,4,certain,,\n",
            "0x140001010,Crow::Hop,Crow,function,4,low,<b>x</b>,\n",
            "0x140001010,Crow::Hop,Crow,function,4,low,../..,\n",
            '0x140001010,"Crow::Hop\nint more() { }",Crow,function,4,low,,\n',
            '0x140001010,Crow::Hop,"Crow\nx",function,4,low,,\n',
            '0x140001010,Crow::Hop,Crow,function,4,low,,"made\nup"\n',
            "0x140001010,Crow::\x00Hop,Crow,function,4,low,,\n",
            *(f"0x140001010,Crow{c}::Hop,Crow,function,4,low,,\n" for c in INVISIBLE),
            *(f"0x140001010,Crow::Hop,Crow,function,4,low,,made{c}up\n" for c in INVISIBLE),
            "0x140001010,Box<int, 4>::Hop,Crow,function,4,low,,\n",         # the comma is not quoted
            "0x140001010\n",
        ]
        latin = b"0x140001010,Caf\xe9::Hop,Crow,function,4,low,,\n"
        edge = "0x140001020,Caf\u00e9::Fly,,function,2147483648,low,,\n"        # the largest size, a letter that is not ASCII
        res = self._import((WIDE + ok + "".join(bad) + edge).encode() + latin)
        self.assertEqual(res["names_left_out"], {"bad row": len(bad) + 1})
        self.assertEqual(self._rows("SELECT target_ref, name, size FROM facts_functions"),
                         [("0x140001000", "Crow::Fly", 48), ("0x140001020", "Caf\u00e9::Fly", 1 << 31)])

    def test_a_file_the_csv_reader_gives_up_on_names_the_line(self):
        self._side(**STATED)
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        self._import(good)
        self._refused(good + "0x140001010," + "A" * 200000 + "\n", "birds.csv, line 3: ")
        self._refused(good + '0x140001010,"?Hop@Crow@@QEAAXXZ\n', "birds.csv, line [34]: ")

    def test_no_new_file_is_left_when_the_build_fails(self):
        self._side(**STATED)
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        self._import(good)
        with mock.patch.object(facts.store, "utc_now", side_effect=ValueError("stop here")):
            self._refused(good, "stop here")
        before = self.out.read_bytes()
        for stop in (KeyboardInterrupt, MemoryError, sqlite3.OperationalError):
            with mock.patch.object(facts.store, "utc_now", side_effect=stop), self.assertRaises(stop):
                self._import(good)
            self.assertEqual((self.out.read_bytes(), list(self.dir.glob("*.new*"))), (before, []))

    def test_duplicate_rows_are_dropped_and_counted(self):
        self._side(**STATED)
        res = self._import(
            WIDE
            + "0x140001000,Crow::Fly,Crow,function,4,low,,one\n"
            + "0x140001000,Crow::Fly,Crow,function,8,medium,,two\n"
            + "0x140001000,Crow::Glide,Crow,function,4,medium,,three\n"
            # two overloads folded into one address read the same, and are two symbols
            + "0x140001040,?Hop@Crow@@QEAAXH@Z,,function,4,low,,four\n"
            + "0x140001040,?Hop@Crow@@QEAAXM@Z,,function,4,medium,,five\n")
        self.assertEqual(res["names_left_out"], {"duplicate row": 1})
        self.assertEqual(self._rows("SELECT name, size, tier, source FROM facts_functions ORDER BY id"), [
            ("Crow::Fly", 4, "low", "birds 1.0: one"), ("Crow::Glide", 4, "medium", "birds 1.0: three"),
            ("Crow::Hop", 4, "low", "birds 1.0: four"), ("Crow::Hop", 4, "medium", "birds 1.0: five"),
        ])

    def test_side_file_entries_are_checked(self):
        good = "ea,name\n0x140001000,?Fly@Crow@@QEAAXXZ\n"
        for entry, pattern in (
            ({"source_commit": "C:/Users/someone"}, "source_commit must be"),
            ({"toolchain": "evil"}, "toolchain must look like"),
            ({"source_repo": "javascript:alert(1)"}, "source_repo must be"),
            ({"names_note": "one\ntwo"}, "meta entry 'names_note'"),
            ({"source": "birds\n1.0"}, "meta entry 'source'"),
            ({"licence_text": "a\x00b"}, "licence text has control or invisible"),
            *(({"names_note": f"a{c}b"}, "meta entry 'names_note'") for c in INVISIBLE + "\ufffd\ud800\u2028\u2029"),
            # everything stored is published, so a key nobody expects is refused by its name
            ({"path": "C:/Users/someone/x"}, "has 'path', which is not one of its keys"),
            ({"license": "MIT"}, "has 'license'"), ({"counts": "9"}, "has 'counts'"), ({"profile": "x"}, "has 'profile'"),
        ):
            with self.subTest(entry=entry):
                self._side(**{**STATED, **entry})
                self._refused(good, pattern)
        (self.dir / "birds.meta.json").write_text("{", encoding="utf-8")
        self._refused(good, "birds.meta.json: ")
        (self.dir / "birds.meta.json").write_text("[" * 200000, encoding="utf-8")
        self._refused(good, "birds.meta.json: ")

    def test_class_column_wins_over_the_decoded_scope(self):
        self._side(**STATED)
        self._import(WIDE + "0x140001000,a::b::Fly,a::Crow,function,4,low,,\n0x140001010,a::b::Hop,,function,4,low,,\n")
        self.assertEqual(self._rows("SELECT name, class_name FROM facts_functions ORDER BY id"),
                         [("a::b::Fly", "a::Crow"), ("a::b::Hop", "a::b")])

    def test_source_files_that_are_links_are_not_read(self):
        repo = _make_repo(self.dir)
        (repo / "source" / "bird" / "Linked.cpp").write_text("int x;  // 0x1400010a0\n", encoding="utf-8")
        units, _shared = importers._source_units_by_address(repo / "source")
        self.assertEqual(units[0x1400010A0], "bird/Linked.cpp")
        # a real link needs a privilege on Windows, so the answer of is_symlink() is made up
        with mock.patch.object(pathlib.Path, "is_symlink", lambda p: p.name in ("Linked.cpp", "LICENSE")):
            units, _shared = importers._source_units_by_address(repo / "source")
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
        self.assertNotIn(0x1400010A0, units)
        self.assertIn(0x140001000, units)

    def test_unknown_and_repeated_columns_are_errors_that_name_them(self):
        self._side(**STATED)
        self._import(GOOD)
        row = "0x140001000,Crow::Fly,Crow,function,48,low,,x\n"
        for text, pattern in (
            (WIDE.replace("kind", "Kind") + row, "unknown column 'Kind'"),
            ("ea,name,name\n0x140001000,?Fly@Crow@@QEAAXXZ,zzz\n", "repeated column 'name'"),
            ("ea,name, size,kind\n0x140001000,Crow::Fly,4,function\n", "unknown column ' size'"),
            ("ea,name,\n0x140001000,Crow::Fly,\n", "unknown column ''"),
            ("ea,name,note,when\n0x140001000,Crow::Fly,a,b\n", "unknown column 'note', 'when'"),
            ("ea,name,x_a,x_a\n0x140001000,Crow::Fly,a,b\n", "repeated column 'x_a'"),
            ("ea,name,size\n0x140001000,Crow::Fly,4\n", r"no column kind \(without it size cannot"),
        ):
            with self.subTest(text=text):
                self._refused(text, pattern)
        # the way to keep a column of one's own
        self._import("x_note,ea,name\nhello there,0x140001000,?Fly@Crow@@QEAAXXZ\n")
        self.assertEqual(self._rows("SELECT name FROM facts_functions"), [("Crow::Fly",)])
        self.assertNotIn(b"hello there", self.out.read_bytes())

    def test_every_shipped_profile_can_be_used(self):
        self._side(**STATED)
        names = profiles.list_profiles()
        self.assertIn("f4decomp", names)
        for name in names:
            with self.subTest(profile=name):
                self.assertEqual(self._import(GOOD, profile=name)["functions"], 1)
                meta = facts.get_meta(self.out)
                self.assertEqual({k: meta[k] for k in STATED}, STATED)
                self.assertEqual((meta["profile"], meta["source_repo"]), (profiles.load_profile(name).id, ""))

    def test_a_csv_alone_takes_nothing_from_the_checkout_it_lies_in(self):
        repo = _make_repo(self.dir)
        for where in (repo / "data", repo):
            csv_path = where / "mine.csv"
            csv_path.write_text(GOOD, encoding="utf-8")
            csv_path.with_name("mine.meta.json").write_text(json.dumps(STATED), encoding="utf-8")
            res = importers.import_names_csv(csv_path, self.out, profile="skyrim-se")
            meta = facts.get_meta(self.out)
            self.assertEqual((res["licence_text_stored"], res["types"], res["units"]), (False, 0, 0))
            self.assertEqual((meta["source_commit"], meta["source_repo"], meta["game_version"]), ("", "", ""))
            self.assertNotIn("licence_text", meta)

    def test_a_clone_that_does_not_say_where_it_comes_from(self):
        repo = _make_repo(self.dir)
        config, licence = repo / ".git" / "config", repo / "LICENSE"
        url, mit = config.read_text(encoding="utf-8"), licence.read_text(encoding="utf-8")

        def refused(pattern):
            with self.assertRaisesRegex(ValueError, pattern):
                importers.import_names_csv(repo, self.out, profile="cyberpunk2077")

        for text in ("GPL\n", mit.replace("free of charge", "for money"),
                     mit.replace("\n\nPerm", "\nCopyright (c) 2025 egg watchers\n\nPerm")):       # two holders: which?
            licence.write_text(text, encoding="utf-8")
            refused("states the licence, credit of")
        licence.unlink()
        refused("states the licence, credit of")
        licence.write_text(mit, encoding="utf-8")
        config.write_text(url.replace("https://someone:SECRET_TOKEN@example.org/", "C:/Users/someone/"), encoding="utf-8")
        refused("states the source, credit of")
        config.unlink()
        refused("states the source, credit of")
        self.assertFalse(self.out.exists())
        # what is stated wins over what the clone says
        importers.import_names_csv(repo, self.out, profile="cyberpunk2077", source_label="a", credit="b", licence="c", commit="1234567")
        meta = facts.get_meta(self.out)
        self.assertEqual([meta[k] for k in ("source", "credit", "licence", "source_commit")], ["a", "b", "c", "1234567"])
        self.assertNotIn("not_imported", meta)          # without an address nobody knows that it is cp2077-symbols
        (repo / "data" / "names_by_address.meta.json").write_text(json.dumps({"source_commit": "89abcdef"}), encoding="utf-8")
        importers.import_names_csv(repo, self.out, profile="cyberpunk2077", source_label="a", credit="b", commit="1234567")
        self.assertEqual(facts.get_meta(self.out)["source_commit"], "1234567")

    def test_a_layout_file_of_another_shape_is_an_error(self):
        repo = _make_repo(self.dir)
        path = repo / "data" / "layouts" / "odd.json"
        exact = {"grades": ["exact"], "offset": 0}
        self.out.write_bytes(b"old")
        for doc in ("{", "{}", "[]", '{"types": []}', '{"types": {"A": 3}}', "[" * 200000,
                    json.dumps({"types": {"A": _type([], size=1 << 70)}}), json.dumps({"types": {"A": _type([], size="4")}}),
                    json.dumps({"types": {"A": _type([{**exact, "offset": -8}])}}),
                    json.dumps({"types": {"A": _type([{**exact, "size": 1 << 70}])}}),
                    *(json.dumps({"types": {"A": _type([], kind=k)}}) for k in ("cl\u202ess", "k" * 1000, "", "Class", 3, ["class"])),
                    *(json.dumps({"game_version": v, "types": {}}) for v in (["C:/x"], 2.5, {}, False))):
            with self.subTest(doc=doc[:80]):
                path.write_text(doc, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "odd.json is not a layout file"):
                    importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
        self.assertEqual(self.out.read_bytes(), b"old")
        path.write_text(json.dumps({"game_version": None, "types": {
            "nest::A\u200b": _type([]), "nest::Fine": _type([]),
            **{f"kinds::{k}": _type([], kind=k) for k in ("class", "struct", "union", "enum", None)}}}), encoding="utf-8")
        importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
        self.assertEqual(self._rows("SELECT name, kind FROM facts_types WHERE name LIKE 'kinds::%' ORDER BY name"), [
            ("kinds::None", "struct"), *((f"kinds::{k}", k) for k in ("class", "enum", "struct", "union"))])
        self.assertEqual(self._rows("SELECT name FROM facts_types WHERE name LIKE 'nest::A%' OR name = 'nest::Fine'"), [("nest::Fine",)])
        res = importers.import_names_csv(repo, self.out, profile="cyberpunk2077", layouts=False)
        self.assertEqual((res["types"], res["counts"]["fields"], res["game_version"]), (0, 0, "9.9"))

    def test_a_source_file_with_an_invisible_character_in_its_name_is_not_read(self):
        repo = _make_repo(self.dir)
        (repo / "source" / "bird" / "Od\u200bd.cpp").write_text("int x;  // 0x1400010a0\n", encoding="utf-8")
        self.assertNotIn(0x1400010A0, importers._source_units_by_address(repo / "source")[0])

    def test_a_folded_name_whose_brackets_do_not_pair_has_no_unit(self):
        repo = _make_repo(self.dir)
        (repo / "data" / "names_by_address.csv").write_text(
            WIDE + "0x140001000,Fly,bird::Crow<int>,function,4,low,,\n0x140001000,Hop,bird::Crow<int,function,4,low,,\n",
            encoding="utf-8")
        res = importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
        self.assertEqual(self._rows("SELECT name, unit FROM facts_functions ORDER BY id"),
                         [("Fly", "bird/Crow.cpp"), ("Hop", "")])
        self.assertEqual(res["counts"]["folded_functions_without_unit"], 1)

    def test_the_output_never_overwrites_the_input(self):
        self._side(**STATED)
        self.csv.write_text(GOOD, encoding="utf-8")
        new = self.dir / "names.sqlite3.new"
        new.write_text(GOOD, encoding="utf-8")
        side = self.dir / "birds.meta.json"
        for given, out in ((self.csv, self.csv), (self.csv, side), (new, self.dir / "names.sqlite3")):
            before = given.read_bytes(), side.read_bytes()
            with self.assertRaisesRegex(ValueError, "would overwrite the input"):
                importers.import_names_csv(given, out, profile="skyrim-se")
            self.assertEqual((given.read_bytes(), side.read_bytes()), before)
        # the same file, spelled in another way
        (self.dir / "up").mkdir()
        with self.assertRaisesRegex(ValueError, "would overwrite the input birds.csv"):
            importers.import_names_csv(self.csv, self.dir / "up" / ".." / "birds.csv", profile="skyrim-se")
        self.assertEqual(self.csv.read_text(encoding="utf-8"), GOOD)

    def test_the_output_never_overwrites_the_licence_or_a_file_of_the_clone(self):
        licence = self.dir / "LICENSE"
        licence.write_text(LICENCE_TEXT, encoding="utf-8")
        self._side(**STATED, licence_file="LICENSE")
        self.csv.write_text(GOOD, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "would overwrite the input LICENSE"):
            importers.import_names_csv(self.csv, licence, profile="skyrim-se")
        self.assertEqual(licence.read_text(encoding="utf-8"), LICENCE_TEXT)

        repo = _make_repo(self.dir)
        (repo / "notes.new").write_text("mine", encoding="utf-8")
        files = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file()}
        for out in ("LICENSE", "source/bird/Egg.cpp", "vendor/note.txt", ".git/HEAD", "data/names_by_address.csv", "notes"):
            with self.subTest(out=out), self.assertRaisesRegex(ValueError, "the output would overwrite"):
                importers.import_names_csv(repo, repo / out, profile="cyberpunk2077")
        self.assertEqual({p: p.read_bytes() for p in repo.rglob("*") if p.is_file()}, files)
        self.assertEqual(importers.import_names_csv(repo, repo / "birds.sqlite3", profile="cyberpunk2077")["types"], 4)     # a new file

    def test_an_input_that_is_not_there_is_named(self):
        (self.dir / "empty").mkdir()
        for given, missing in (("nofile.csv", "nofile.csv"), ("empty", "names_by_address.csv")):
            err = io.StringIO()
            with self.subTest(given=given), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["import-facts", "--format", "names-csv", "--input", str(self.dir / given),
                                           "--out", str(self.out), "--profile", "skyrim-se"]), 1)
                self.assertRegex(err.getvalue(), f"{missing} does not exist")
        self.assertFalse(self.out.exists())

    def test_only_the_whole_mit_licence_and_nothing_else_is_called_mit(self):
        holder = importers._mit_holder
        for years in ("2026", "2019-2026", "2019, 2021-2026"):
            with self.subTest(years=years):
                self.assertEqual(holder(LICENCE_TEXT.replace("2026", years)), "bird watchers")
        self.assertEqual(holder(LICENCE_TEXT.replace("watchers", "watchers. All rights reserved.")), "bird watchers")
        self.assertEqual(holder(LICENCE_TEXT.replace("bird watchers", "Bird Watchers, Inc.").replace("\n", "\r\n")), "Bird Watchers, Inc.")
        for text in (LICENCE_TEXT + "\nThe names in data/ are CC-BY-NC, not MIT.\n", LICENCE_TEXT + "\nApache License 2.0 also applies.\n",
                     LICENCE_TEXT.replace("without restriction", "for study"), LICENCE_TEXT[:300], "Birds\n\n" + LICENCE_TEXT,
                     LICENCE_TEXT.replace("bird watchers", "b" * 201)):
            with self.subTest(text=text[-60:]):
                self.assertEqual(holder(text), "")
        started = time.perf_counter()
        for text in ("1 " * 120000, "1 " + "x " * 120000, "1" * 240000, "1 a, " * 48000):
            self.assertEqual(holder("MIT License Copyright (c) " + text), "")
        self.assertLess(time.perf_counter() - started, 2)

    def test_a_clone_whose_licence_adds_terms_must_be_stated(self):
        repo = _make_repo(self.dir)
        with (repo / "LICENSE").open("a", encoding="utf-8") as fh:
            fh.write("\nThe names in data/ may not be sold.\n")
        with self.assertRaisesRegex(ValueError, "states the licence, credit of"):
            importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
        importers.import_names_csv(repo, self.out, profile="cyberpunk2077", licence="MIT with an exception", credit="bird watchers")
        self.assertIn("may not be sold", facts.get_meta(self.out)["licence_text"])

    def test_the_side_file_of_a_clone_wins_over_what_the_clone_says(self):
        repo = _make_repo(self.dir)
        config, licence = repo / ".git" / "config", repo / "LICENSE"
        config.write_text(config.read_text(encoding="utf-8").replace("cp2077-symbols", "birdnames"), encoding="utf-8")
        licence.write_text(LICENCE_TEXT.replace("2026", "2019-2026"), encoding="utf-8")
        side = repo / "data" / "names_by_address.meta.json"

        def meta_with(**entries):
            side.write_text(json.dumps(entries), encoding="utf-8")
            importers.import_names_csv(repo, self.out, profile="cyberpunk2077")
            return facts.get_meta(self.out)

        meta = meta_with()                              # nothing stated: all of it is the clone's
        self.assertEqual([meta[k] for k in ("source", "licence", "source_repo")],
                         ["birdnames 9.9", "MIT (bird watchers)", "https://example.org/birds/birdnames"])
        self.assertEqual(meta["credit"], "bird watchers (MIT), https://example.org/birds/birdnames; arch=x64 (Win64)")
        self.assertIn("taken from the address comments", meta["units_note"])        # the texts about cp2077-symbols are not for it
        self.assertNotIn("not_imported", meta)
        stated = {"licence": "CC0-1.0", "licence_text": "Take\nwhat you like.\n", "credit": "nest watchers",
                  "source_repo": "https://example.net/nest/names"}
        meta = meta_with(**stated)
        self.assertEqual({k: meta[k] for k in stated}, stated)
        self.assertEqual(meta["source"], "birdnames 9.9")
        meta = meta_with(licence="CC0-1.0", source_repo=stated["source_repo"], toolchain="ppc/mwcc-2.4.7")      # the text is still the clone's
        self.assertEqual([meta[k] for k in ("licence", "source_repo", "licence_text")],
                         ["CC0-1.0", stated["source_repo"], licence.read_text(encoding="utf-8")])
        # "x64 (Win64)" is only said where the toolchain is one for it
        self.assertEqual(meta["credit"], "bird watchers (MIT), https://example.org/birds/birdnames")

    def test_source_repo_is_a_plain_address(self):
        for url in ("https://bob:SECRET@example.org/a/b", "https://bob@example.org/a/b", "https:// ", "https://example.org",
                    'https://example.org/"><script>x</script>', "https://example.org/a b", "https://example.org/a?token=SECRET",
                    "https://example.org/a#b", "https://example.org/a\\b", "ftp://example.org/a", "example.org/a"):
            with self.subTest(url=url):
                self._side(**STATED, source_repo=url)
                self._refused(GOOD, "source_repo must be a plain")
                with self.assertRaises(ValueError) as ctx:
                    self._import(GOOD)
                self.assertNotIn("SECRET", str(ctx.exception))
        for url in ("https://example.org/a/b", "http://example.org:8080/a/b.git", "https://example.org/home/crow/"):
            with self.subTest(url=url):
                self._side(**STATED, source_repo=url)
                self._import(GOOD)
                self.assertEqual(facts.get_meta(self.out)["source_repo"], url)

    def test_a_path_on_this_machine_is_not_published(self):
        paths = ("C:\\Users\\someone\\birds", "from d:/birds/x.csv", "see /home/someone/x", "(/c/Users/someone/x)", "/mnt/c/users/someone/",
                 "file:///birds/x", "~/birds", "\\\\nest\\Users\\someone\\x")
        for key in ("credit", "title", "source", "licence", "names_note", "not_imported", "licence_text"):
            for path in paths if key == "credit" else paths[:1]:
                with self.subTest(key=key, path=path):
                    self._side(**{**STATED, key: path})
                    self._refused(GOOD, f"meta entry '{key}' has a drive path or a home folder")
        self._side(**STATED)
        self._refused(GOOD, "meta entry 'credit' has a drive path", credit="C:/Users/someone")
        fine = "https://example.org/home/crow, source/home/x.cpp, and/or a:b, http://example.org/~crow/, x64/msvc"
        self._side(**{**STATED, "names_note": fine})
        self._import(GOOD)
        self.assertEqual(facts.get_meta(self.out)["names_note"], fine)

    def test_a_malformed_profile_file_is_a_message(self):
        self._side(**STATED)
        self.csv.write_text(GOOD, encoding="utf-8")
        prof = self.dir / "prof.json"
        for text in ("[" * 200000, '{"id": 5}', '{"id": 5, "title": "x"}', '{"id": ["a"], "title": 3}', '{"id": "a", "title": ["b"]}', '{"id": "a", "sections": [1]}',
                     '{"id": "a", "flag_variants": {"unit_toolchains": 5}}', "[]", '{"title": "x"}'):
            err = io.StringIO()
            prof.write_text(text, encoding="utf-8")
            with self.subTest(text=text[:60]), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["import-facts", "--format", "names-csv", "--input", str(self.csv), "--out", str(self.out),
                                           "--profile", str(prof)]), 1)
                self.assertRegex(err.getvalue(), r"^import-facts error: .*prof\.json is not a profile\n$")
        self.assertFalse(self.out.exists())

    def test_cli_turns_a_database_error_into_a_message(self):
        self._side(**STATED)
        self.csv.write_text(GOOD, encoding="utf-8")
        err = io.StringIO()
        with mock.patch.object(facts.store, "utc_now", side_effect=sqlite3.OperationalError("disk full")), \
                contextlib.redirect_stderr(err):
            rc = cli.main(["import-facts", "--format", "names-csv", "--input", str(self.csv), "--out", str(self.out),
                           "--profile", "skyrim-se"])
        self.assertEqual((rc, err.getvalue()), (1, "import-facts error: disk full\n"))


if __name__ == "__main__":
    unittest.main()
