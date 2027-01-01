"""The symbol pages a function page links to: units and types. The answers stay, the tables stay unread."""
import contextlib
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from odl import facts, store


def _type(name, size=8, fields=1, **more):
    return {"name": name, "size": size,
            "fields": [{"offset": hex(4 * i), "type": "int", "name": f"m{i}"} for i in range(fields)], **more}


def _fn(i, unit, name=None):
    return {"target_ref": hex(0x401000 + 16 * i), "name": name or f"f{i}", "size": 16, "unit": unit}


class LinkedCostTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.fdir = self.root / "facts"

    def _build(self, project, functions=(), types=(), units=(), where=None):
        facts.build_facts_db((where or self.fdir) / f"{project}.sqlite3", meta={"source": "test", "profile": project},
                             functions=list(functions), types=list(types), units=[{"unit": u, "module": u} for u in units])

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

    def _unit(self, unit, **more):
        res = facts.lookup_unit(self.fdir, unit, **more)
        return res["project"], res["unit"]["unit"], [f["name"] for f in res["functions"]]

    def _error(self, ask, *args, **more):
        with self.assertRaises(store.StoreError) as ctx:
            ask(self.fdir, *args, **more)
        return ctx.exception

    # units

    def _units(self):
        # the order of the rows is not that of the addresses, and two functions share one
        self._build("one", [_fn(9, "src/A.cpp", "nine"), _fn(3, "SRC/a.cpp", "three"), _fn(5, "src/A.cpp", "five"),
                            _fn(5, "src/a.cpp", "five again"), _fn(1, "b_%.c"), _fn(2, "bxy.c"), _fn(4, "\u00c9.c"), _fn(6, "n\0x"),
                            _fn(7, ""), _fn(8, "")] + [_fn(20 + i, "rest") for i in range(20)],
                    units=["src/a.cpp", "SRC/A.CPP", "only/Unit.c"])
        self._build("two", [_fn(1, "src/A.cpp", "other"), _fn(2, "Two.c")])

    def test_a_unit_in_any_case(self):
        self._units()
        want = ["three", "five", "five again", "nine"]
        for name in ("src/A.cpp", "SRC/A.CPP", "src/a.cpp", "  sRc/a.cPP "):
            self.assertEqual(self._unit(name), ("one", "src/a.cpp", want), name)
        self.assertEqual(self._unit("src/a.CPP", limit=2)[2], want[:2])
        self.assertEqual(self._unit("src/a.cpp", limit=-1)[2], want[:1])
        self.assertEqual(self._unit("SRC/a.cpp", project="two"), ("two", "SRC/a.cpp", ["other"]))
        self.assertEqual(self._unit("two.C"), ("two", "two.C", ["f2"]))
        self.assertEqual(self._unit("only/unit.c"), ("one", "only/Unit.c", []))

    def test_unit_names_are_not_patterns(self):
        self._units()
        self.assertEqual(self._unit("B_%.c")[2], ["f1"])
        self.assertEqual(self._unit("\u00c9.C")[2], ["f4"])
        self.assertEqual(self._unit("")[2], ["f7", "f8"])
        self.assertEqual(self._unit("N\0y")[2], ["f6"])         # NOCASE compares up to a NUL, and then the lengths
        for name in ("src", "a.cpp", "n", "n\0", "n\0xy", "\u00e9.c", "%", "x" * 70000, "b__.c", "'"):
            self.assertEqual(str(self._error(facts.lookup_unit, name)), f"unit {name!r} not found")
        self._error(facts.lookup_unit, "src/a.cpp", project="none")

    def test_a_unit_that_is_most_of_the_file(self):
        fns = [_fn(i * 7 % 900, "Main" if i % 9 else "MAIN", f"n{i * 7 % 900}") for i in range(900)] + [_fn(1000, "small.c")]
        self._build("one", fns)
        self.assertEqual(self._unit("main")[2], [f"n{i}" for i in range(500)])
        self.assertEqual(self._unit("SMALL.c")[2], ["f1000"])

    def test_a_replaced_file_has_its_new_units(self):
        self._units()
        self.assertEqual(self._unit("two.c")[0], "two")
        self._build("two", [_fn(1, "pad.c"), _fn(2, "pad.c"), _fn(3, "New.c"), _fn(4, "two.c")])
        self.assertEqual(self._unit("new.c"), ("two", "new.c", ["f3"]))
        self.assertEqual(self._unit("two.c")[2], ["f4"])
        (self.fdir / "two.sqlite3").unlink()
        self._error(facts.lookup_unit, "new.c")

    def _swapped(self, ask, rebuild):
        """The answer when the file is replaced after it was listed, so that the rows kept are those of the old one."""
        ask()
        real = facts._facts_files

        def listed(path):
            files = real(path)
            rebuild()
            return files

        with mock.patch.object(facts, "_facts_files", side_effect=listed):
            return ask()

    def test_a_file_replaced_while_a_request_runs(self):
        self._build("one", [_fn(1, "a.c"), _fn(2, "b.c")], [_type("N::Foo", 4), _type("N::Bar", 8)])
        facts.type_layout_sizes(self.fdir, "Foo")

        def rebuild():
            self._build("one", [_fn(2, "b.c"), _fn(3, "b.c"), _fn(1, "a.c")], [_type("N::Bar", 8), _type("N::Q"), _type("N::Foo", 40)])

        self.assertEqual(self._swapped(lambda: self._unit("A.c"), rebuild)[2], ["f1"])
        self._build("one", [], [_type("N::Foo", 4), _type("N::Bar", 8)])
        facts.type_layout_sizes(self.fdir, "Foo")
        self.assertEqual(self._swapped(lambda: facts.lookup_type(self.fdir, "foo")["type"]["size"], rebuild), 40)
        self._build("one", [], [_type("N::Foo", 4), _type("N::Bar", 8)])
        facts.type_layout_sizes(self.fdir, "Foo")
        self.assertEqual(self._swapped(lambda: facts.flatten_type_layout(self.fdir, "foo")["size"], rebuild), 40)

    def test_files_without_the_indexes_or_with_other_records(self):
        self._units()
        with contextlib.closing(sqlite3.connect(self.fdir / "one.sqlite3")) as conn:
            conn.executescript("DROP INDEX ff_unit; DROP INDEX ff_target; UPDATE facts_functions SET unit = x'7372632f612e637070' "
                               "WHERE name = 'nine'")
        self.assertEqual(self._unit("src/A.cpp")[2], ["three", "five", "five again"])      # a blob is not a text
        with contextlib.closing(sqlite3.connect(self.fdir / "one.sqlite3")) as conn:
            conn.executescript("DROP TABLE facts_units")
        with self.assertRaises(sqlite3.OperationalError):
            facts.lookup_unit(self.fdir, "src/A.cpp")

    def test_threads_read_the_units_once(self):
        self._units()
        facts.list_facts_dbs(self.fdir)
        built, got, go, real = [], [], threading.Barrier(8), facts._UnitNames

        def one():
            go.wait()
            got.append([self._unit("SRC/a.cpp"), self._unit("TWO.c")])

        with mock.patch.object(facts, "_UnitNames", side_effect=lambda c: built.append(1) or real(c)):
            threads = [threading.Thread(target=one) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual((len(built), len(got)), (2, 8))
        self.assertTrue(all(g == got[0] for g in got))

    def _grown(self, ask, build):
        """Steps of `ask()` over few and over many records, each after a first call."""
        out = []
        for n in (1000, 8000):
            self.fdir = self.root / f"n{n}"
            build(n)
            ask()
            with self._counted() as seen:
                ask()
            out.append(seen)
        return out

    def test_a_unit_does_not_read_the_functions(self):
        def build(n):
            for p in ("one", "two", "three"):
                self._build(p, [_fn(i, f"u{i // 10}.c") for i in range(n)], units=[f"u{i // 10}.c" for i in range(0, n, 10)])
        for ask in (lambda: self._unit("U50.C"), lambda: self._unit("u50.c", project="two"),
                    lambda: self._error(facts.lookup_unit, "nope.c")):
            small, large = self._grown(ask, build)
            self.assertLess(large["steps"], small["steps"] + 200)
            self.assertLessEqual(large["opened"], 1)

    def test_a_large_unit_is_read_to_the_limit_only(self):
        small, large = self._grown(lambda: self._unit("main", limit=50),
                                   lambda n: self._build("one", [_fn(i, "main") for i in range(n)]))
        self.assertLess(large["steps"], small["steps"] + 200)

    def test_a_unit_spread_over_the_file_is_not_sorted(self):
        """A tenth of the file: the first functions of it are found soon in address order, sorting reads all of them."""
        for limit in (1, 10):
            small, large = self._grown(
                lambda limit=limit: self._unit("PART", limit=limit),
                lambda n: self._build("one", [_fn(i, "part" if i % 10 == 3 else f"u{i // 50}") for i in range(n)]))
            self.assertLess(large["steps"], small["steps"] + 1000)

    def test_a_large_unit_gives_the_same_wherever_it_is(self):
        """Spread, in one piece at the end or the start, spread but for its last few; rows not in order, shared addresses."""
        n = 6000
        where = {"spread": lambda i: i % 8 == 1, "end": lambda i: i >= n - 750, "start": lambda i: i < 750,
                 "few": lambda i: i % 200 == 0 or i >= n - 700}
        for kind, is_in in where.items():
            fns = [_fn(i // 2, ("Part", "part", "PART")[i % 3] if is_in(i) else f"u{i // 40}", f"n{i}")
                   for i in sorted(range(n), key=lambda i: i * 7919 % n)]
            self._build("one", fns)
            want = [f["name"] for f in sorted(fns, key=lambda f: f["target_ref"]) if f["unit"].lower() == "part"]
            for limit in (1, 2, 7, 29, 30, 31, 90, 500):
                with self.subTest(kind=kind, limit=limit):
                    self.assertEqual(self._unit("pArt", limit=limit)[2], want[:limit])

    # types

    def _ask_all(self, name, **more):
        """What each public function says of a type: its name, or the names it suggests."""
        out = []
        for ask in (facts.lookup_type, facts.flatten_type_layout, facts.generate_cpp_header):
            try:
                res = ask(self.fdir, name, **more)
                out.append(res["type"]["name"] if "type" in res else res["name"])
            except store.StoreError as e:
                out.append((e.status, e.extra["did_you_mean"]))
        self.assertEqual(out[1:], out[:1] * 2)
        return out[0]

    def _types(self):
        self._build("one", [_fn(1, "", "Space::f")], [
            _type("Shared", 8, 2), _type("shared", 16, 3), _type("NS::Deep", 24, 0), _type("A::Twice"), _type("RE::Odd", 4),
            _type("X::we_ird%", 12), _type("X::weXird%", 12), _type("K::Nul\0x"), _type("Node<int>"), _type("NodeList"),
            _type("A::NodeB"), _type("MyNode"), _type("NS::Child", 32, 1, bases=["Deep"])])
        self._build("two", [], [_type("ns::deep", 40, 2), _type("B::Twice"), _type("Shared", 99, 9)])
        self._build("zero", [_fn(1, "z.c")])

    def test_types_are_found_as_before_with_and_without_kept_names(self):
        self._types()
        for kept in (False, True):
            if kept:
                facts.type_layout_sizes(self.fdir, "Shared")
            with self.subTest(kept=kept):
                self.assertEqual(all(f.type_names is not None for f in facts._facts_files(self.fdir)), kept)
                self.assertEqual(self._ask_all("SHARED", project="one"), "shared")
                self.assertEqual(facts.lookup_type(self.fdir, "Shared")["project"], "one")
                self.assertEqual(facts.flatten_type_layout(self.fdir, "Shared")["project"], "two")     # more fields
                deep = facts.lookup_type(self.fdir, "deep")
                self.assertEqual((deep["project"], deep["type"]["name"], deep["type"]["resolved_from"]), ("two", "ns::deep", "deep"))
                self.assertEqual(facts.flatten_type_layout(self.fdir, "deep")["project"], "two")
                self.assertEqual(self._ask_all("twice"), (404, ["A::Twice", "B::Twice"]))
                self.assertEqual(self._ask_all("Twice", project="two"), "B::Twice")
                self.assertEqual(self._ask_all("WE_IRD%"), "X::we_ird%")
                self.assertEqual(self._ask_all("nul"), "K::Nul\0x")
                self.assertEqual(self._ask_all("node"), (404, ["Node<int>", "NodeList", "A::NodeB", "MyNode"]))
                self.assertEqual(self._ask_all("nowhere"), (404, []))
                self.assertEqual(self._ask_all("Shared", project="zero"), (404, []))
                self.assertEqual(facts.lookup_type(self.fdir, "odd")["type"]["name"], "RE::Odd")
                self.assertEqual(self._error(facts.flatten_type_layout, "odd").extra["did_you_mean"], ["RE::Odd"])   # asks for `Odd`
                self.assertEqual([c["name"] for c in facts.flatten_type_layout(self.fdir, "child")["inheritance_chain"]],
                                 ["NS::Deep", "NS::Child"])
                self.assertEqual(self._error(facts.lookup_type, "Space").extra["namespace_functions"], ["Space::f"])
                self.assertEqual([h["name"] for h in facts.search_facts(self.fdir, "%deep", project="one", kind="type")], ["NS::Deep"])
                with self.assertRaises(sqlite3.OperationalError):       # SQLite refuses so long a pattern
                    facts.lookup_type(self.fdir, "z" * 60000)

    def test_one_lookup_does_not_read_all_names(self):
        self._types()
        with mock.patch.object(facts, "_TypeNames", side_effect=AssertionError("read")):
            self._ask_all("deep")
            self._ask_all("nowhere")
            facts.search_facts(self.fdir, "nowhere", project="one")

    def _many_types(self, n):
        for p in ("one", "two"):
            self._build(p, [], [_type(f"NS{i}::Name{i}") for i in range(n)] + [_type("N::Deep" if p == "one" else "Other")])
        facts.type_layout_sizes(self.fdir, "Deep")

    def test_a_type_that_is_found_does_not_read_the_tables(self):
        for ask in (lambda: self._ask_all("deep"), lambda: self._ask_all("n::deep"), lambda: self._ask_all("Deep", project="one"),
                    lambda: facts.search_facts(self.fdir, "N::Deep", project="two")):
            small, large = self._grown(ask, self._many_types)
            self.assertLess(large["steps"], small["steps"] + 200)
            self.assertEqual(large["opened"], small["opened"])

    def test_hints_take_one_scan(self):
        """A name that only the last pattern finds: the names were read three times."""
        def steps(ask):
            with contextlib.closing(facts.open_readonly(self.fdir / "one.sqlite3")) as conn:
                seen = []
                conn.set_progress_handler(lambda: seen.append(1) and None, 1)
                got = ask(conn)
            return len(seen), got

        def hints(conn):
            out = []
            facts._collect_type_hints_in_conn(conn, "fix0", out)
            return out

        self._build("one", [], [_type(f"NS{i}::Name{i}") for i in range(5000)] + [_type("A::MyPrefix0"), _type("Prefix01")])
        scan, _ = steps(lambda c: c.execute("SELECT name FROM facts_types WHERE name LIKE ?", ("%fix0%",)).fetchall())
        taken, got = steps(hints)
        self.assertEqual(got, ["Prefix01", "A::MyPrefix0"])
        self.assertLess(taken, scan * 1.5)

    def test_hints_among_very_many_names(self):
        n = facts._MAX_HINT_IDS + 50
        self._build("one", [], [_type(f"MyNode{i}") for i in range(n)] + [_type("A::NodeB"), _type("N::xNode")])
        self.assertEqual(self._ask_all("node"), (404, ["A::NodeB", "MyNode0", "MyNode1", "MyNode2", "MyNode3", "MyNode4", "MyNode5",
                                                      "MyNode6", "MyNode7", "MyNode8"]))


if __name__ == "__main__":
    unittest.main()
