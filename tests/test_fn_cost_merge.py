"""What the pieces of the cheaper symbol pages rely on when they are put together. All names invented."""
from __future__ import annotations

import array
import pathlib
import random
import tempfile
import threading
import unittest

from odl import facts


class KeptNamesOrderTest(unittest.TestCase):
    def plain(self, rows):
        """The order one stable sort of all entries gives: what `rows()` bisects in."""
        hashes, ids = [], []
        for row_id, raw in rows:
            if raw is None:
                continue
            low = raw.lower().split(b"\0", 1)[0]
            hashes.append(hash(low))
            ids.append(row_id)
            at = low.find(b"::")
            while at >= 0:
                hashes.append(hash(low[at:]))
                ids.append(row_id)
                at = low.find(b"::", at + 1)
        order = sorted(range(len(hashes)), key=hashes.__getitem__)
        return array.array("q", (hashes[i] for i in order)), array.array("q", (ids[i] for i in order))

    def test_sorting_in_parts_gives_the_order_of_one_sort(self):
        rnd = random.Random(3)
        words = ["Crow", "Tractor", "Fish", "Barn", "iterator", "Node", "a", ""]
        rows = []
        for row_id in range(1, 6001):
            name = "::".join(rnd.choice(words) + (str(rnd.randrange(40)) if rnd.random() < 0.7 else "") for _ in range(rnd.randrange(1, 4)))
            rows.append((row_id, None if rnd.random() < 0.01 else name.encode("utf-8")))
        rows += [(9000 + i, b"Same::iterator") for i in range(300)]         # many rows with one hash: their order must hold
        rnd.shuffle(rows)
        for sample in ([], rows[:1], rows):
            kept = facts._KeptNames(sample)
            hashes, ids = self.plain(sample)
            self.assertEqual((kept._hashes, kept._ids), (hashes, ids))
            self.assertEqual(kept.count, len(sample))
        self.assertEqual(sorted(kept.rows("iterator", suffix=True))[-300:], list(range(9000, 9300)))

    def test_every_sign_of_hash_finds_its_part(self):
        for h in (-2 ** 63, -2 ** 58 - 1, -2 ** 58, -1, 0, 1, 2 ** 58 - 1, 2 ** 58, 2 ** 63 - 1):
            self.assertIn((h >> 58) + 32, range(64), h)
        self.assertEqual([(h >> 58) + 32 for h in (-2 ** 63, -1, 0, 2 ** 63 - 1)], [0, 31, 32, 63])


class WarmTest(unittest.TestCase):
    def test_warm_reads_what_the_linked_pages_keep(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        folder = pathlib.Path(td.name)
        facts.build_facts_db(
            folder / "crowgame.sqlite3", meta={"profile": "crowgame", "source": "invented"},
            functions=[{"target_ref": "0x1000", "size": 0x40, "name": "Crow::go", "unit": "crow.obj"}],
            types=[{"name": "Farm::Crow", "size": 8, "fields": []}])
        facts.warm(folder)
        (f,) = facts._facts_files(folder)
        self.assertIsNotNone(f.type_names)
        self.assertIsNotNone(f.unit_names)
        with facts._runs_lock:
            self.assertIn(str(folder / "crowgame.sqlite3"), facts._runs)
        self.assertEqual(facts.lookup_unit(folder, "CROW.OBJ")["functions"][0]["name"], "Crow::go")

    def test_warm_beside_requests(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        folder = pathlib.Path(td.name)
        for n in range(4):
            facts.build_facts_db(
                folder / f"game{n}.sqlite3", meta={"profile": f"game{n}", "source": "invented"},
                functions=[{"target_ref": hex(0x1000 + 16 * i), "size": 16, "name": f"G{n}::f{i}", "unit": f"u{i % 7}.obj"} for i in range(300)],
                types=[{"name": f"G{n}::T{i}", "size": 8, "fields": []} for i in range(300)])
        want = facts.lookup_function(folder, "0x1010", project="game2")["function"]["name"]
        errors: list[BaseException] = []

        def ask():
            try:
                for _ in range(40):
                    assert facts.lookup_function(folder, "0x1010", project="game2")["function"]["name"] == want
                    assert facts.lookup_type(folder, "T5", project="game1")["type"]["name"] == "G1::T5"
                    assert len(facts.lookup_unit(folder, "U3.OBJ", project="game0")["functions"]) == 43
            except BaseException as e:          # noqa: BLE001 - handed to the test's own thread
                errors.append(e)
        threads = [threading.Thread(target=ask) for _ in range(6)] + [threading.Thread(target=facts.warm, args=(folder,)) for _ in range(3)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
