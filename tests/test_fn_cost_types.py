"""What a function page costs in the type records: the answers stay those of diff_type_layouts, the tables stay unread."""
import contextlib
import json
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from odl import brief, facts, profiles, store


def _type(name, size=8, fields=1, **more):
    return {"name": name, "size": size,
            "fields": [{"offset": hex(4 * i), "type": "int", "name": f"m{i}"} for i in range(fields)], **more}


class TypeCostTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.fdir = self.root / "facts"
        self.profile = profiles.load_profile("spore")
        self.conn = store.connect(str(self.root / "lib.sqlite3"))
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.profile)

    def _build(self, project, types=(), functions=(), where=None):
        facts.build_facts_db(
            (where or self.fdir) / f"{project}.sqlite3", meta={"source": "test", "profile": project}, types=list(types),
            functions=[{"target_ref": hex(0x401000 + 16 * i), "name": n, "size": 16} for i, n in enumerate(functions)])

    def _small(self):
        self._build("asker", functions=[
            "Shared::f", "Deep::f", "Twice::f", "Nowhere::f", "iterator::f", "B>::f", "odd::f", "we_ird%::f", "Empty::f"])
        self._build("one", [
            _type("Shared", 8, 2), _type("shared", 16, 3), _type("NS::Deep", 24, 4), _type("A::Twice"), _type("K0::iterator"),
            _type("K1::iterator"), _type("T<A::B>"), _type("A:::odd", 4, 1), _type("X::we_ird%", 12, 1), _type("X::weXird%", 12, 1)])
        self._build("two", [
            _type("Shared", None, 0), _type("Shared", 32, 1), _type("ns::deep", 40, 0), _type("B::Twice"), _type("Empty", None, 0)])

    def _brief(self, i, where=None, project="asker"):
        return brief.brief_one(self.conn, where or self.fdir, self.profile, hex(0x401000 + 16 * i), project=project)["type"]

    @contextlib.contextmanager
    def _counted(self):
        """Counts the symbol files opened and the steps SQLite takes in them (its instructions, so rows visited, not time)."""
        seen = {"opened": 0, "steps": 0}
        real = facts.open_readonly

        def step():
            seen["steps"] += 1

        def opened(path):
            conn = real(path)
            if conn is not None:
                seen["opened"] += 1
                conn.set_progress_handler(step, 1)
            return conn

        with mock.patch.object(facts, "open_readonly", side_effect=opened):
            yield seen

    def test_a_page_names_the_sibling_layouts(self):
        self._small()
        got = {}
        for i, name in enumerate(["Shared", "Deep", "Twice", "Nowhere", "iterator", "B>", "odd", "we_ird%", "Empty"]):
            info = self._brief(i)
            got[name] = info and [(p["project"], p["size"], p["size_hex"], p["fields"]) for p in info["sibling_layouts_available"]]
        self.assertEqual(got, {
            "Shared": [("one", 8, "0x8", 2), ("two", 32, "0x20", 1)],       # the spelling asked for, the row with fields
            "Deep": [("one", 24, "0x18", 4), ("two", 40, "0x28", 0)],       # one longer name, in either case
            "Twice": None,                                                  # two longer names: neither
            "Nowhere": None,
            "iterator": None,
            "B>": [("one", 8, "0x8", 1)],
            "odd": [("one", 4, "0x4", 1)],
            "we_ird%": [("one", 12, "0xc", 1)],                             # _ and % are letters here
            "Empty": [("two", None, "?", 0)],
        })
        self.assertIn("facts_type_diff(name='Shared')", self._brief(0)["hint"])

    def test_the_short_answer_is_the_long_one(self):
        self._small()
        for name in ["Shared", "SHARED", "struct Shared", "RE::Shared", "Deep", "ns::DEEP", "Twice", "Nowhere", "iterator", "B>",
                     "::odd", ":odd", "odd", "we_ird%", "%", "_", "it\0x", "\0", "iterator\0", "Empty", "x" * 5000, "\u00e9"]:
            with self.subTest(name[:20]):
                long = facts.diff_type_layouts(self.fdir, name)["projects"]
                self.assertEqual(facts.type_layout_sizes(self.fdir, name),
                                 [{k: p[k] for k in ("project", "size", "size_hex", "field_count")} for p in long])
        for name in ("", "  ", "::", None):
            self.assertEqual(facts.type_layout_sizes(self.fdir, name), [])
            with self.assertRaises(store.StoreError):
                facts.diff_type_layouts(self.fdir, name)
        self.assertEqual(facts.type_layout_sizes(self.root / "none", "Shared"), [])

    def test_a_name_with_very_many_types(self):
        n = facts._MAX_TYPE_IDS + 20
        self._build("asker", functions=["iterator::f", "fwd::f"])
        self._build("many", [_type(f"K{i}::iterator") for i in range(n)] + [_type("N::fwd", None, 0)] * n + [_type("N::fwd", 12, 1)])
        self.assertIsNone(self._brief(0))
        self.assertEqual(self._brief(1)["sibling_layouts_available"], [{"project": "many", "size": 12, "size_hex": "0xc", "fields": 1}])
        res = facts.diff_type_layouts(self.fdir, "iterator")
        self.assertEqual((res["matched_count"], res["did_you_mean"][:2]), (0, ["K0::iterator", "K1::iterator"]))
        self.assertEqual(facts.diff_type_layouts(self.fdir, "fwd")["resolved_name"], "N::fwd")

    def test_hints_keep_their_order(self):
        self._build("one", [_type(n) for n in (
            "Node<int>", "NODE<a>", "NodeList", "Nodes<int>", "nodeX", "A::NodeB", "A::NodeC<int>", "MyNode", "Anode<int>", "Other")])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "node")["did_you_mean"],
                         ["NODE<a>", "Node<int>", "nodeX", "NodeList", "Nodes<int>", "A::NodeB", "A::NodeC<int>"])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "ode")["did_you_mean"], [])          # too short to look inside names
        self.assertEqual(facts.diff_type_layouts(self.fdir, "thenode")["did_you_mean"], [])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "ther")["did_you_mean"], ["Other"])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "other\0x")["did_you_mean"], ["Other"])      # LIKE stops at a NUL

    def test_a_replaced_file_is_read_again(self):
        self._build("asker", functions=["Late::f"])
        self._build("one", [_type("Other")])
        self.assertIsNone(self._brief(0))
        self._build("one", [_type("NS::Late", 48, 2)])
        self.assertEqual(self._brief(0)["sibling_layouts_available"], [{"project": "one", "size": 48, "size_hex": "0x30", "fields": 2}])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "Late")["resolved_name"], "NS::Late")
        self._build("two", [_type("Late", 4)])
        self.assertEqual([p["project"] for p in self._brief(0)["sibling_layouts_available"]], ["two"])
        (self.fdir / "two.sqlite3").unlink()
        self.assertEqual([p["project"] for p in self._brief(0)["sibling_layouts_available"]], ["one"])

    def test_a_file_replaced_while_a_request_runs(self):
        self._build("asker", functions=["Late::f"])
        self._build("one", [_type("Old::Thing")])
        gone = self.root / "gone.sqlite3"           # the file as the running request has it open
        gone.write_bytes((self.fdir / "one.sqlite3").read_bytes())
        listed = facts._facts_files(self.fdir)
        self._build("one", [_type("NS::Late", 48, 2)])
        self.assertIsNone(facts._type_names(next(f for f in listed if f.entry["project"] == "one")))    # not under the old stamp
        facts.list_facts_dbs(self.fdir)             # another request lists the new file

        class Running:              # Windows does not replace an open file, so: the old rows under the new file's path
            def __init__(self, conn, path):
                self.conn, self.path = conn, path

            def execute(self, sql, *args):
                cur = self.conn.execute(sql, *args)
                return mock.Mock(fetchone=lambda: (0, "main", str(self.path))) if "database_list" in sql else cur

        with contextlib.closing(facts.open_readonly(gone)) as conn:
            self.assertEqual(facts._find_type_row_in_conn(Running(conn, self.fdir / "one.sqlite3"), "Late"), (None, []))
        self.assertEqual([p["size"] for p in self._brief(0)["sibling_layouts_available"]], [48])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "Late")["resolved_name"], "NS::Late")

    def test_one_lookup_does_not_read_all_names(self):
        self._small()
        with mock.patch.object(facts, "_TypeNames", side_effect=AssertionError("read")):
            self.assertIsNone(facts.lookup_function(self.fdir, "0x401000", project="asker")["type"])

    def test_names_with_a_nul_or_the_last_character(self):
        self._build("asker", functions=["Foo::f"])
        self._build("one", [_type("A::Foo\0x", 12), _type("Q\U0010ffffz"), _type("Bar\0y", 4)])
        self.assertEqual([p["size"] for p in self._brief(0)["sibling_layouts_available"]], [12])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "Foo")["resolved_name"], "A::Foo\0x")
        self.assertEqual(facts.diff_type_layouts(self.fdir, "BAR\0y")["matched_count"], 1)
        self.assertEqual(facts.diff_type_layouts(self.fdir, "Q")["did_you_mean"], ["Q\U0010ffffz"])

    def test_records_build_facts_db_does_not_write(self):
        self._build("asker", functions=["Shared::f", "Deep::f"])
        self._build("one", [_type("Shared"), _type("NS::Deep")])
        with contextlib.closing(sqlite3.connect(self.fdir / "one.sqlite3")) as conn:
            conn.executescript(
                "CREATE TABLE t AS SELECT * FROM facts_types; DROP TABLE facts_types; ALTER TABLE t RENAME TO facts_types;"
                "INSERT INTO facts_types(id, name) VALUES (9, NULL); UPDATE facts_types SET bases = '{' WHERE name = 'Shared'")
        self.assertEqual([p["size"] for p in self._brief(1)["sibling_layouts_available"]], [8])
        self.assertEqual(facts.diff_type_layouts(self.fdir, "Deep")["available_type_projects"][0]["types"], 3)
        for ask in (facts.diff_type_layouts, facts.type_layout_sizes):
            with self.assertRaises(json.JSONDecodeError):
                ask(self.fdir, "Shared")

    def test_a_common_class_name_does_not_read_the_own_table(self):
        steps = []
        for n in (600, 6000):
            where = self.root / f"c{n}"
            self._build("asker", [_type(f"K{i}::iterator") for i in range(600)] + [_type(f"Own{i}") for i in range(n)],
                        ["iterator::f"], where)
            facts.type_layout_sizes(where, "iterator")
            with self._counted() as seen:
                self.assertIsNone(facts.lookup_function(where, "0x401000")["type"])
            steps.append(seen["steps"])
        self.assertLess(steps[1], steps[0] + 200)

    def test_threads_read_the_names_once(self):
        self._small()
        want = [self._brief(i) for i in range(9)]
        other = self.root / "other"                 # the same files at a path nobody asked for yet
        for fp in self.fdir.glob("*.sqlite3"):
            other.mkdir(exist_ok=True)
            (other / fp.name).write_bytes(fp.read_bytes())
        facts.list_facts_dbs(other)
        built, got, go = [], {}, threading.Barrier(8)
        real = facts._TypeNames

        def one(k):
            go.wait()
            got[k] = [facts.type_layout_sizes(other, n) for n in ("Shared", "Deep", "Twice", "Nowhere")]

        with mock.patch.object(facts, "_TypeNames", side_effect=lambda c: built.append(1) or real(c)):
            threads = [threading.Thread(target=one, args=(k,)) for k in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(built), 3)
        self.assertEqual({json.dumps(v) for v in got.values()}, {json.dumps(got[0])})
        self.assertEqual([p["size"] for p in got[0][0]], [p["size"] for p in want[0]["sibling_layouts_available"]])

    def _grown(self, ask):
        """Steps of `ask(dir)` over files with few and with many types, each after a first call."""
        out = []
        for n in (50, 5000):
            where = self.root / f"n{n}"
            self._build("asker", [_type(f"Own{i}") for i in range(n)], ["Nowhere::f", "Shared::f", "Deep::f"], where)
            for p in ("one", "two", "three"):
                self._build(p, [_type(f"NS{i}::Name{i}") for i in range(n)] + [_type("Shared"), _type("NS::Deep")], where=where)
            ask(where)
            with self._counted() as seen:
                ask(where)
            out.append(seen)
        return out

    def test_a_page_does_not_read_the_type_tables(self):
        for i, name in enumerate(["Nowhere", "Shared", "Deep"]):
            with self.subTest(name):
                small, large = self._grown(lambda where, i=i: self._brief(i, where))
                self.assertLess(large["steps"], small["steps"] + 200)
                self.assertEqual(large["opened"], small["opened"])

    def test_a_class_no_project_knows_opens_no_other_file(self):
        small, large = self._grown(lambda where: self._brief(0, where))
        self.assertEqual((small["opened"], large["opened"]), (1, 1))        # the project's own, for the function

    def test_a_comparison_that_finds_the_type_does_not_read_the_tables(self):
        for name in ("Shared", "Deep"):
            with self.subTest(name):
                small, large = self._grown(lambda where, name=name: facts.diff_type_layouts(where, name))
                self.assertLess(large["steps"], small["steps"] + 200)


if __name__ == "__main__":
    unittest.main()
