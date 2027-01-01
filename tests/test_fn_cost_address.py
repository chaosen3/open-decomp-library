"""What `lookup_function` answers for an address, and how much of a symbol database it reads for it. Names are invented.

Cost is counted in SQLite's own steps (its progress handler), so a slow or busy machine changes nothing."""
from __future__ import annotations

import os
import pathlib
import random
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from odl import facts, store

STEP = 50               # SQLite reports every so many of its steps
MANY = 4000             # functions in a large project


def build(folder: pathlib.Path, project: str, rows: list[dict], **kw) -> pathlib.Path:
    path = folder / f"{project}.sqlite3"
    facts.build_facts_db(path, meta={"profile": project, "source": "invented"}, functions=rows, **kw)
    return path


def fn(ref: str, size: int | None, name: str, **kw) -> dict:
    return {"target_ref": ref, "size": size, "name": name, **kw}


class Base(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = pathlib.Path(td.name)

    def ask(self, target, path=None, **kw):
        """('at', name) for a function that starts there, ('in', name, offset), or the start of the 404's text."""
        try:
            return "at", facts.lookup_function(path or self.dir, target, **kw)["function"]["name"]
        except store.StoreError as exc:
            inside = (exc.extra or {}).get("inside")
            return ("in", inside["name"], inside["offset"]) if inside else str(exc).split(" ")[0:2]


class AnswerTest(Base):
    def test_forms_of_an_address(self):
        build(self.dir, "wide", [fn("0x140001000", 0x40, "Wide::a"), fn("0x140001040", 0x10, "Wide::b"), fn("0x140009000", 8, "Wide::c")])
        build(self.dir, "slim", [fn("0x14000000", 0x40, "Slim::a"), fn("0x14000100", 0x40, "Slim::b")],
              globals_=[{"target_ref": "0x14000800", "name": "gCount"}])
        for target, want in {
            "0x140001000": ("at", "Wide::a"),
            "0x14000103F": ("in", "Wide::a", "+0x3f"),
            "0x140001041": ("in", "Wide::b", "+0x1"),
            "140001041": ("in", "Wide::b", "+0x1"),
            " 0x140009007 ": ("in", "Wide::c", "+0x7"),
            "0x14000010": ("in", "Slim::a", "+0x10"),
            "0x14000100": ("at", "Slim::b"),
            "0x140001050": ["no", "symbol"],             # just past the end
            "0x140000fff": ["no", "symbol"],             # below the first
            "0x14000140": ["no", "symbol"],
            "0x0140001001": ["no", "symbol"],            # a length that no project has
            "0x1400": ["no", "symbol"],
            "0x14000800": ["no", "function"],            # data
            "sym:Wide::a": ["no", "symbol"],
        }.items():
            with self.subTest(target):
                self.assertEqual(self.ask(target), want)
        for target in ("", "   ", "0xnope", "wide:0x140001000"):
            with self.subTest(target), self.assertRaises(store.StoreError) as ctx:
                facts.lookup_function(self.dir, target)
            self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(self.ask("0x14000010", project="wide"), ["no", "symbol"])

    def test_empty_database(self):
        build(self.dir, "none", [])
        self.assertEqual(self.ask("0x00401000"), ["no", "symbol"])

    def test_lengths_that_alternate(self):
        """In text order the addresses of one length are split up by those of others. The reference is the plain rule:
        of the four closest below it that are as long as the address, the closest that contains it."""
        rnd = random.Random(5)
        rows = []
        for i in range(600):
            ref = f"0x{rnd.randrange(0x1000, 16 ** rnd.choice((4, 5, 6))):x}"
            rows += [fn(ref, rnd.choice((0, None, 1, 8, 0x200, 0x4000)), f"F{i}_{k}") for k in range(rnd.choice((1, 1, 2, 5)))]
        rows += [fn(f"unit:a.o::f{i}", 16, f"U{i}", address=a) for i, a in enumerate(("", "0xABCD", "elsewhere"))]
        path = build(self.dir, "mixed", rows)
        kept = [(str(r.get("address") or r["target_ref"]) if r["target_ref"].startswith("0x") else r["address"], i, r) for i, r in enumerate(rows)]
        starts = {a for a, _, _ in kept}
        kinds = set()
        for _ in range(1500):
            n = rnd.choice((4, 5, 6, 7))
            addr = f"0x{rnd.randrange(16 ** n):0{n}x}"
            if addr in starts:
                continue
            below = sorted((k for k in kept if len(k[0]) == len(addr) and k[0] < addr), key=lambda k: k[:2], reverse=True)[:4]
            want = ["no", "symbol"]
            for a, _, r in below:
                if int(a, 16) < int(addr, 16) < int(a, 16) + (r["size"] or 0):
                    want = ("in", r["name"], f"+0x{int(addr, 16) - int(a, 16):x}")
                    break
            kinds.add(want[0])
            self.assertEqual(self.ask(addr, path), want, addr)
        self.assertEqual(kinds, {"in", "no"})

    def test_replaced_file(self):
        """What is kept of a file must go when the file is replaced, for one whose addresses have another length too."""
        path = build(self.dir, "game", [fn("0x00401000", 0x40, "Old::a")])
        self.assertEqual(self.ask("0x00401010"), ("in", "Old::a", "+0x10"))
        self.assertEqual(self.ask("0x140001010"), ["no", "symbol"])
        build(self.dir, "game", [fn("0x140001000", 0x40, "New::a"), fn("0x140002000", 0x40, "New::b")])
        os.utime(path, ns=(1, 1))
        self.assertEqual(self.ask("0x140001010"), ("in", "New::a", "+0x10"))
        self.assertEqual(self.ask("0x00401010"), ["no", "symbol"])

    def test_file_replaced_while_it_is_opened(self):
        """A connection to the old file next to the new file's stamp must leave nothing wrong behind."""
        path = build(self.dir, "game", [fn("0x00401000", 0x40, "Old::a")])
        other = pathlib.Path(tempfile.mkdtemp(dir=self.dir))
        new = build(other, "game", [fn("0x140001000", 0x40, "New::a")])
        real = facts.open_readonly
        facts.list_facts_dbs(self.dir)

        def swapped(p):
            conn = real(new)                    # what a reader gets when the swap comes just before the open
            os.utime(path, ns=(2, 2))
            return conn
        with mock.patch.object(facts, "open_readonly", swapped):
            facts._lookup_function_single(str(path), "game", "0x140001010")
        self.assertEqual(self.ask("0x00401010"), ("in", "Old::a", "+0x10"))

    def test_file_replaced_just_before_it_is_opened(self):
        """What is kept of the old file must not be used for the new one that the connection reads."""
        path = build(self.dir, "game", [fn("0x00401000", 0x40, "Old::a")])
        self.assertEqual(self.ask("0x140001010"), ["no", "symbol"])         # keeps what the old file has
        other = pathlib.Path(tempfile.mkdtemp(dir=self.dir))
        new = build(other, "game", [fn("0x140001000", 0x40, "New::a")])
        real = facts.open_readonly

        def swapped(p):
            if new.exists():
                os.replace(new, path)
                os.utime(path, ns=(2, 2))
            return real(p)
        with mock.patch.object(facts, "open_readonly", swapped):
            _, inside = facts._lookup_function_single(str(path), "game", "0x140001010")
        self.assertEqual((inside or {}).get("name"), "New::a")

    def test_address_that_is_not_text(self):
        """`build_facts_db` cannot write one, but a file made elsewhere can hold a blob."""
        path = build(self.dir, "game", [fn("0x00401000", 0x40, "A"), fn("0x140001000", 0x40, "B")])
        conn = sqlite3.connect(path)
        conn.execute("INSERT INTO facts_functions(target_ref, address, name, size) VALUES('sym:x', x'30783132333435363738', 'X', 8)")
        conn.commit()
        conn.close()
        self.assertEqual(self.ask("0x00402000"), ["no", "symbol"])
        self.assertEqual(self.ask("0x00401010"), ("in", "A", "+0x10"))
        self.assertEqual(self.ask("0x140001010"), ("in", "B", "+0x10"))

    def test_threads_that_come_together_read_a_file_once(self):
        path = build(self.dir, "game", [fn("0x00401000", 0x40, "A")])
        real, reads, got = facts._read_address_runs, [], []
        gate = threading.Barrier(8)

        def slow(conn):
            reads.append(1)
            time.sleep(0.3)
            return real(conn)

        def work():
            gate.wait()
            got.append(self.ask("0x00401010", path))
        with mock.patch.object(facts, "_read_address_runs", slow):
            threads = [threading.Thread(target=work) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(got, [("in", "A", "+0x10")] * 8)
        self.assertEqual(len(reads), 1)

    def test_threads(self):
        rows = [fn(f"0x{0x1000 + i * 0x10:x}", 0x10, f"T{i}") for i in range(0x2000)]        # 4 and 5 digits
        build(self.dir, "game", rows)
        bad = []

        def work(seed):
            rnd = random.Random(seed)
            for _ in range(40):
                i = rnd.randrange(len(rows))
                got = self.ask(f"0x{0x1001 + i * 0x10:x}")
                if got != ("in", f"T{i}", "+0x1"):
                    bad.append((i, got))
        threads = [threading.Thread(target=work, args=(s,)) for s in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(bad, [])


class CostTest(Base):
    def steps(self, target, **kw) -> int:
        """SQLite steps, to the nearest STEP per connection, that one lookup takes."""
        real, count = facts.open_readonly, [0]

        def counted(path):
            conn = real(path)

            def tick():
                count[0] += 1
                return 0
            if conn is not None:
                conn.set_progress_handler(tick, STEP)
            return conn
        with mock.patch.object(facts, "open_readonly", counted):
            self.ask(target, **kw)
        return count[0] * STEP

    def test_address_of_another_length(self):
        build(self.dir, "wide", [fn(f"0x{0x140000000 + i * 0x20:x}", 0x10, f"W{i}") for i in range(MANY)])
        build(self.dir, "slim", [fn(f"0x{0x10000000 + i * 0x20:08x}", 0x10, f"S{i}") for i in range(MANY)])
        self.ask("0x1fffffff")                  # the first lookup may read what it keeps of each file
        for target in ("0x1fffffff", "0x1ffffffff", "0x7100000000", "0xffff", "0x10000018", "0x140000018"):
            for project in ("", "wide", "slim"):
                with self.subTest(target, project=project):
                    self.assertLess(self.steps(target, project=project), MANY // 4)

    def test_mixed_lengths(self):
        """One address of another length must not bring the walk back."""
        build(self.dir, "both", [fn("0x10000000", 0x10, "Lone")] + [fn(f"0x{0x140000000 + i * 0x20:x}", 0x10, f"W{i}") for i in range(MANY)])
        self.ask("0x1fffffff")
        self.assertEqual(self.ask("0x1000000f"), ("in", "Lone", "+0xf"))
        for target in ("0x1fffffff", "0x1000000f", "0xffffffff", "0x1ffffffff", "0x7100000000"):
            with self.subTest(target):
                self.assertLess(self.steps(target), MANY // 4)

    def test_first_read_of_a_file(self):
        """A few addresses of another length must not make the one-off read of a file fetch every address."""
        path = build(self.dir, "both", [fn("sym:other", 1, "X"), fn("0x10000000", 0x10, "Lone")]
                     + [fn(f"0x{0x140000000 + i * 0x20:x}", 0x10, f"W{i}") for i in range(MANY)])
        conn = facts.open_readonly(path)
        self.addCleanup(conn.close)
        with mock.patch.object(facts.itertools, "groupby", side_effect=AssertionError("read row by row")):
            runs = facts._read_address_runs(conn)
        self.assertEqual({n: len(r) for n, r in runs.items()}, {0: 1, 10: 1, 11: 1})


if __name__ == "__main__":
    unittest.main()
