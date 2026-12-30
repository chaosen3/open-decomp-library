"""Tests for the UI review fixes: whole-library counts, the claim wall, catalog paging,
not-found pages, the open-challenge banner and the page shell (skip link, labels, tabs)."""
from __future__ import annotations

import json
import pathlib
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from odl import c2_passes, importers, passes, profiles, server, store, wall

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str):
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=10) as r:
            return r.status, dict(r.headers.items()), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8")


class HealthCountTests(unittest.TestCase):
    """/healthz, the footer, the workers page and the wall count the library the same way."""

    def test_healthz_leaves_duplicates_out_like_the_footer(self):
        # Its own library: a duplicate mark cannot be undone, so it must not touch the shared one below.
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                bot = store.Actor(member_id=store.ensure_member(conn, "checker", trusted=True)["id"], login="checker", model="bot", harness="test")
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes" / "x86-mingw", actor)
                ids = [r[0] for r in conn.execute("SELECT id FROM claims ORDER BY seq")]
                self.assertGreaterEqual(len(ids), 3)
                for cid in ids[:2]:
                    store.confirm_claim(conn, bot, {"id": cid, "agrees": True, "kit_version": "test-kit 1.0"}, is_machine=True)
                store.mark_duplicate(conn, actor, {"id": ids[1], "duplicate_of": ids[0], "note": "same rule"})
                conn.commit()
                cells = wall.claim_cells(conn)
            finally:
                conn.close()
            srv = server.create_server(app, "127.0.0.1", 0)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            app.base_url = base
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                st, _, body = _get(f"{base}/healthz")
                _, _, home = _get(f"{base}/")
                _, _, workers = _get(f"{base}/workers")
            finally:
                srv.shutdown()
                srv.server_close()
        hz = json.loads(body)
        self.assertEqual(st, 200)
        self.assertTrue(hz["ok"])
        # two verified claims, one of them folded onto the other: it is counted once, as a duplicate
        self.assertEqual(hz["claims"], len(ids) - 1)
        self.assertEqual(hz["machine_verified"], 1)
        self.assertEqual(hz["duplicates"], 1)
        self.assertEqual((len(cells), sum(1 for c in cells if c["verified"])), (hz["claims"], hz["machine_verified"]))
        self.assertIn(f'<span>VERIFIED</span><strong>{hz["machine_verified"]}/{hz["claims"]}</strong>', home)
        self.assertRegex(workers, r'Verified Claims.{0,200}?>\s*1\s*<')


class ImpactSortTests(unittest.TestCase):
    """The catalog's impact sort ranks the whole library, not the page it happens to be on."""

    def test_impact_sort_ranks_every_claim_then_pages(self):
        # Its own library: recorded results stay, so they must not touch the shared one below.
        old_page = server.CATALOG_PAGE
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                user = store.Actor(member_id=store.ensure_member(conn, "someone", trusted=True)["id"], login="someone", model="m", harness="test")
                bot = store.Actor(member_id=store.ensure_member(conn, "checker", trusted=True)["id"], login="checker", model="bot", harness="test")
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes" / "x86-mingw", actor)
                ids = [r[0] for r in conn.execute("SELECT id FROM claims ORDER BY seq")]
                self.assertGreaterEqual(len(ids), 5)
                oldest, second = ids[0], ids[1]
                # The oldest claim is the most proven: two matches by someone else. The second oldest has
                # one match and one miss; a third has only a compiler check.
                for tgt in ("0x00401000", "0x00401040"):
                    store.record_applied(conn, user, {"id": oldest, "target": tgt, "verdict": "MATCH"})
                store.record_applied(conn, user, {"id": second, "target": "0x00402000", "verdict": "MATCH"})
                store.record_applied(conn, user, {"id": second, "target": "0x00402040", "verdict": "no effect"})
                store.confirm_claim(conn, bot, {"id": ids[2], "agrees": True, "kit_version": "test-kit 1.0"}, is_machine=True)
                conn.commit()
                order = store.impact_order(conn)
                self.assertEqual(order["ids"][:3], [oldest, second, ids[2]])
                self.assertEqual(sorted(order["ids"]), sorted(ids))
                self.assertEqual((order["applied"], order["matched"]), (4, 3))
                # one page holding everything is the order the page sort always gave
                everything = store.list_claims(conn, {"limit": 1000})
                everything.sort(key=lambda c: (
                    -float(c["results"]["result_weight"]), -int(c["results"]["matched"]),
                    -int(c["results"]["applied_total"]), -int(c["machine_checks"]), c["id"],
                ))
                self.assertEqual(order["ids"], [c["id"] for c in everything])
                self.assertEqual([c["id"] for c in store.claims_by_ids(conn, [second, "L9999", oldest])], [second, oldest])
                self.assertEqual(store.claims_by_ids(conn, [oldest])[0], next(c for c in everything if c["id"] == oldest))
                # filters narrow the ranking and its totals
                mine = store.impact_order(conn, {"author": "nobody"})
                self.assertEqual(mine, {"ids": [], "applied": 0, "matched": 0})
                # The tool's own sort, list_claims(sort="results"), ranks every claim as well and then cuts
                # its page: the two proven claims are the oldest, yet a limit of 2 returns exactly them.
                by_results = sorted(everything, key=lambda c: (-c["results"]["matched"], -(c["results"]["hit_rate"] or -1.0), c["id"]))
                self.assertEqual([c["id"] for c in by_results[:2]], [oldest, second])
                self.assertEqual([c["id"] for c in store.list_claims(conn, {"limit": 2})], list(reversed(ids))[:2])
                self.assertEqual(store.list_claims(conn, {"sort": "results", "limit": 2}), by_results[:2])
                self.assertEqual(store.list_claims(conn, {"sort": "results", "limit": 2, "offset": 2}), by_results[2:4])
                self.assertEqual(store.list_claims(conn, {"sort": "results", "limit": 1000}), by_results)
                self.assertEqual(store.list_claims(conn, {"sort": "results", "author": "nobody"}), [])
                self.assertEqual(
                    [c["id"] for c in app.execute_tool("list_claims", {"sort": "results", "limit": 1}, None)[1]["claims"]], [oldest]
                )
            finally:
                conn.close()
            srv = server.create_server(app, "127.0.0.1", 0)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            app.base_url = base
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            server.CATALOG_PAGE = 2
            try:
                _, _, plain = _get(f"{base}/catalog")
                pages_html = [_get(f"{base}/catalog?sort=impact" + (f"&page={n}" if n > 1 else ""))[2] for n in range(1, -(-len(ids) // 2) + 1)]
            finally:
                server.CATALOG_PAGE = old_page
                srv.shutdown()
                srv.server_close()
        row_ids = lambda html: re.findall(r"<td class='mono' data-v='(L\d+)'>", html)
        # newest first by default: the two proven claims are on the last page, yet the button counts them
        self.assertEqual(row_ids(plain), list(reversed(ids))[:2])
        self.assertIn("Sort by Impact (4)", plain)
        self.assertIn("newest first", plain)
        # by impact: they lead page 1, and the pages together hold every claim once, in rank order
        self.assertEqual(row_ids(pages_html[0]), [oldest, second])
        self.assertEqual([i for h in pages_html for i in row_ids(h)], order["ids"])
        for h in pages_html:
            self.assertIn("4 real-world applied verdict(s) (3 MATCH)", h)
            self.assertIn("most proven first", h)
        self.assertIn('href="/catalog?sort=impact&amp;page=2" rel="next">Next', pages_html[0])
        self.assertIn('rel="prev">&laquo; Previous', pages_html[1])


class ShownStateTests(unittest.TestCase):
    """What a square, a badge and a banner may say about a claim. Its own library: folds and retirements stay."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        prof = profiles.load_profile("commons")
        self.app = server.LibraryApp(pathlib.Path(self._td.name) / "odl.sqlite3", prof)
        self.conn = store.connect(str(self.app.db_path))
        self.addCleanup(self.conn.close)
        m = store.ensure_member(self.conn, "boss", trusted=True, is_admin=True)
        self.boss = store.Actor(member_id=m["id"], login="boss", is_admin=True, model="m", harness="h")
        b = store.ensure_member(self.conn, "checker", trusted=True)
        self.bot = store.Actor(member_id=b["id"], login="checker", model="bot", harness="h")
        self.prof = prof

    def claim(self, title: str, **extra) -> str:
        return store.post_claim(self.conn, self.prof, self.boss, {
            "title": title, "body": "Invented.", "sections": ["x64/msvc-17.00"], "symptoms": ["register-swap"], "fix": "Do it so.", **extra})["id"]

    def check(self, cid: str, agrees: bool, kit: str = "test-kit 1.0") -> None:
        store.confirm_claim(self.conn, self.bot, {"id": cid, "agrees": agrees, "kit_version": kit}, is_machine=True)

    def squares(self) -> dict[str, str]:
        html = self.app.render_shelves("blue", "cozy").decode("utf-8")
        return {m[1]: (m[0] or "").replace("cur", "").strip() for m in re.findall(r'<a(?: class="([a-z ]*)")? href="/claim/(L\d+)" aria-label', html)}

    def test_the_newest_check_decides_and_a_retired_claim_is_never_gold(self):
        never, good, broke, mended, retired, upheld = (self.claim(f"Invented rule {w}") for w in ("one", "two", "three", "four", "five", "six"))
        for cid in (good, broke, mended, retired, upheld):
            self.check(cid, True, "test-kit old")
        self.check(broke, False)
        self.check(mended, False)
        self.check(mended, True, "test-kit new")
        store.retire_claim(self.conn, self.boss, {"id": retired, "reason": "no longer true"})
        ch = store.challenge_claim(self.conn, self.bot, {"id": upheld, "reason": "Does not hold."})
        self.assertEqual(self.squares()[upheld], "d")
        store.resolve_challenge(self.conn, self.boss, {"challenge_id": ch["challenge_id"], "outcome": "upheld", "resolution": "Right."})
        self.assertEqual(self.squares(), {never: "", good: "v", broke: "f", mended: "v", retired: "x", upheld: "x"})
        kits = {k: v[3] for k, v in self.app.build_wall_index()["claims"].items()}
        self.assertEqual({k for k, v in kits.items() if v}, {good, mended})      # only these read CERTIFIED
        self.assertIn("new", kits[mended])
        home = self.app.render_shelves("blue", "cozy").decode("utf-8")
        self.assertIn("last check failed", home)
        self.assertIn("</i> retired", home)
        # The number stays the footer's: claims with an agreeing check.
        self.assertEqual(sum(1 for c in wall.claim_cells(self.conn) if c["verified"]), server._library_counts(self.conn)["machine_verified"])

    def test_no_number_on_the_home_page_includes_a_retired_claim(self):
        kept, gone = self.claim("Invented rule one"), self.claim("Invented rule two")
        only = self.claim("Invented rule three", sections=["x86/msvc-13.10"], symptoms=["stack-layout"])
        for cid in (kept, gone, only):
            self.check(cid, True)
        for cid in (gone, only):
            store.retire_claim(self.conn, self.boss, {"id": cid, "reason": "no longer true"})
        home = self.app.render_shelves("blue", "cozy").decode("utf-8")
        self.assertEqual(self.squares(), {kept: "v", gone: "x", only: "x"})      # the squares stay
        self.assertIn('data-total="1"', home)
        self.assertIn(">All <b>1</b>", home)
        self.assertRegex(home, r'data-wall-sym="register-swap"[^>]*>register-swap <b>1</b>')
        self.assertNotIn('data-wall-sym="stack-layout"', home)
        self.assertEqual(sorted(re.findall(r'class="wg-ct"><b>(\d+)</b>', home)), ["0", "1"])
        self.assertIn('COMPILERS WITH RULES</span><span class="n">1<', home)
        self.assertRegex(home, r'id="odl-dos-claims">\d+ OF 1 CLAIMS')
        self.assertNotRegex(home, r'data-claims="[2-9]"')

    def test_a_checked_claim_does_not_also_read_proposed(self):
        never, good, broke, void, agreed, disputed, retired = (self.claim(f"Invented rule {w}") for w in ("one", "two", "three", "four", "five", "six", "seven"))
        for cid in (good, agreed, disputed, retired):
            self.check(cid, True)
        self.check(broke, False)
        store.confirm_claim(self.conn, self.bot, {"id": void, "agrees": False, "kit_version": "k", "verdicts": {"not_measured": "a flag is ignored"}}, is_machine=True)
        store.confirm_claim(self.conn, self.bot, {"id": agreed, "agrees": True})
        store.challenge_claim(self.conn, self.bot, {"id": disputed, "reason": "Does not hold."})
        store.retire_claim(self.conn, self.boss, {"id": retired, "reason": "no longer true"})
        want = {never: ("warn", "not verified yet"), good: ("cert", "verified"), broke: ("bad", "check failed"), void: ("warn", "not measured"),
                agreed: ("ok", "confirmed"), disputed: ("bad", "disputed"), retired: ("warn", "retired")}
        subs = {i["href"][7:]: i["sub"] for i in self.app.build_jump_index()["items"] if i["kind"] == "claim"}
        for cid, (cls, words) in want.items():
            with self.subTest(words=words):
                page = self.app.render_claim(cid, "blue", "cozy")[1].decode("utf-8")
                self.assertRegex(page, rf'<span class="pill sec">{cid}</span><span class="pill {cls}"[^>]*>{words}</span>')
                self.assertEqual(subs[cid], "not verified yet" if cid == void else words)
                self.assertEqual(store.get_claim(self.conn, never)["status"], "proposed")      # the API's word stays
        catalog = self.app.render_catalog({}, "blue", "cozy").decode("utf-8")
        self.assertIn(">Not verified yet<", catalog)
        self.assertNotIn(">Proposed<", catalog)

    def test_one_post_counts_a_symptom_once(self):
        cid = self.claim("Invented rule that repeats itself", symptoms=["register-swap"] * 40)
        self.claim("Invented rule", symptoms=["stack-layout"])
        cells = wall.claim_cells(self.conn)
        self.assertEqual(next(c for c in cells if c["id"] == cid)["symptoms"], ["register-swap"])
        self.assertEqual(dict(wall.symptom_counts(cells)), {"register-swap": 1, "stack-layout": 1})

    def test_a_long_challenge_does_not_push_the_claim_off_its_page(self):
        cid = self.claim("Invented rule")
        ch = store.challenge_claim(self.conn, self.bot, {"id": cid, "reason": "word " * 5000})
        self.assertLessEqual(len(self.conn.execute("SELECT reason FROM challenges WHERE id = ?", (ch["challenge_id"],)).fetchone()[0]), 2000)
        page = self.app.render_claim(cid, "blue", "cozy")[1].decode("utf-8")
        top = page[page.index("dispute-banner"):page.index("Finding &amp; Fix")]
        self.assertLess(len(top), 1500)

    def test_a_passed_check_says_when_the_test_proves_little(self):
        pr = {"mode": "synthetic", "toolchain": "x64/msvc-17.00", "flags": "/O2", "symbol": "f", "lang": "cpp", "source_a": "int f(){return 1;}", "source_b": "int f(){return 2;}"}
        for expect, shown in (({"asm_differs": True}, True), ({"asm_differs": True, "a_contains": ["mov eax, 1"]}, False)):
            with self.subTest(expect=expect):
                cid = self.claim(f"Invented rule {shown}", kind="measured", probe={**pr, "expect": expect})
                self.check(cid, True)
                self.assertEqual("It does not test how they differ" in self.app.render_claim(cid, "blue", "cozy")[1].decode("utf-8"), shown)

    def test_a_closed_challenge_shows_how_it_was_resolved(self):
        cid = self.claim("Invented rule")
        ch = store.challenge_claim(self.conn, self.bot, {"id": cid, "reason": "Only at /O2."})["challenge_id"]
        page = lambda: self.app.render_claim(cid, "blue", "cozy")[1].decode("utf-8")
        self.assertIn("dispute-banner", page())
        self.assertNotIn("Resolution:", page())
        store.amend_claim(self.conn, self.boss, {"id": cid, "title": "Invented rule at /O2", "reason": "scope"})
        store.resolve_challenge(self.conn, self.boss, {"challenge_id": ch, "outcome": "amended", "resolution": "Right <b>so</b>: scoped."})
        html = page()
        self.assertNotIn("dispute-banner", html)
        self.assertIn("<span class='pill '>challenge (amended)</span>", html)
        self.assertIn("<strong>Resolution:</strong> Right &lt;b&gt;so&lt;/b&gt;: scoped.</p>", html)

    def test_the_pass_pages_notice_ids_that_a_sync_changed(self):
        a = self.claim("Invented rule")
        app = self.app
        self.addCleanup(setattr, server, "PASS_CACHE_MIN_SECONDS", server.PASS_CACHE_MIN_SECONDS)
        server.PASS_CACHE_MIN_SECONDS = 0
        ids = lambda: set(re.findall(r"L\d+", json.dumps(app.pass_atlas(self.conn))))
        self.assertEqual(ids(), {a})
        self.conn.execute("BEGIN")      # (as odl sync does: guards are lifted inside one transaction)
        store.renumber_ids(self.conn, self.boss, {a: "L0777"})
        self.conn.execute("COMMIT")
        self.assertEqual(ids(), {"L0777"})

    def test_a_label_of_two_teams_is_not_called_missing(self):
        a, b = self.claim("Invented rule one"), self.claim("Invented rule two")
        for cid, team in ((a, "teamone"), (b, "teamtwo")):
            self.conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, ?, 'my-label', 'x')", (cid, team))
        st, page = self.app.render_claim("my-label", "blue", "cozy")
        page = page.decode("utf-8")
        self.assertEqual(st, 409)
        self.assertIn("ambiguous", page)
        self.assertNotIn("Nothing lives at this address", page)
        self.assertNotIn("Claim not found", page)
        self.assertIn("Nothing lives at this address", self.app.render_claim("L9999", "blue", "cozy")[1].decode("utf-8"))

    def test_an_offset_that_is_no_offset(self):
        self.claim("Invented rule")
        for bad in (10**30, float("inf"), float("nan"), -5, "x", None):
            with self.subTest(offset=bad):
                st, out = self.app.execute_tool("list_claims", {"offset": bad}, None)
                self.assertEqual((st, len(out["claims"])), (200, 0 if bad in (10**30,) else 1))

    def test_a_section_counts_as_the_catalog_does(self):
        a, b = self.claim("Invented rule one"), self.claim("Invented rule two")
        store.mark_duplicate(self.conn, self.boss, {"id": b, "duplicate_of": a})
        n = next(x["claim_count"] for x in store.list_sections(self.conn) if x["slug"] == "x64/msvc-17.00")
        self.assertEqual((n, store.count_claims(self.conn, {"section": "x64/msvc-17.00"})), (1, 1))

    def test_the_number_of_compilers_counts_compilers(self):
        self.claim("Invented rule one")
        n = lambda: int(re.search(r'COMPILERS WITH RULES</span><span class="n">(\d+)<', self.app.render_shelves("blue", "cozy").decode("utf-8"))[1])
        self.assertEqual(n(), 1)
        self.claim("Invented rule two", sections=["abi"])
        self.claim("Invented rule three", sections=["x64/made-up.9"])
        self.assertEqual(n(), 1)

    def test_a_mistyped_address_with_a_dot_gets_the_page_and_a_file_does_not(self):
        srv = server.create_server(self.app, "127.0.0.1", 0)
        base = self.app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for path, styled in (("/section/x64/msvc-17.00", True), ("/nothing", True), ("/wp-login.php", False), ("/old.css", False), ("/.env", False)):
                with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(base + path)
                self.assertEqual((cm.exception.code, b"Nothing lives at this address" in cm.exception.read()), (404, styled))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_a_tap_is_judged_by_what_was_picked_before_it(self):
        # (the order of events was tried in a browser with touch emulation; this keeps the handler in place)
        js = (REPO_ROOT / "odl" / "static" / "odl.js").read_text(encoding="utf-8")
        self.assertIn('wallBody.addEventListener("pointerdown", function () { pickedBefore = activeCell; });', js)
        self.assertIn("touchOnly && a !== pickedBefore", js)


class UIReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        db = pathlib.Path(cls._td.name) / "odl.sqlite3"
        prof = profiles.load_profile("commons")
        cls.app = server.LibraryApp(db, prof)
        conn = store.connect(str(db))
        try:
            m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
            actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
            bot_m = store.ensure_member(conn, "checker", trusted=True)
            bot = store.Actor(member_id=bot_m["id"], login="checker", model="bot", harness="test")
            for d in ("x86-mingw", "arm-agbcc"):
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes" / d, actor)
            importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes" / "x64-msvc-2012" / "x64_cmov_vs_branch.json", actor)
            cls.ids = [r[0] for r in conn.execute("SELECT id FROM claims ORDER BY seq")]
            # One machine-verified claim, and one that is verified but has an open challenge.
            store.confirm_claim(conn, bot, {"id": cls.ids[0], "agrees": True, "kit_version": "test-kit 1.0"}, is_machine=True)
            store.confirm_claim(conn, bot, {"id": cls.ids[1], "agrees": True, "kit_version": "test-kit 1.0"}, is_machine=True)
            store.challenge_claim(conn, bot, {
                "id": cls.ids[1],
                "reason": "Does not reproduce with the stated flags on a second machine.",
                "counter_probe": store.get_claim(conn, cls.ids[1])["probe"],
            })
            conn.commit()
        finally:
            conn.close()
        cls.srv = server.create_server(cls.app, "127.0.0.1", 0)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.app.base_url = cls.base
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls._td.cleanup()

    def test_cells_cover_every_claim_and_match_the_footer(self):
        conn = store.connect(str(self.app.db_path))
        try:
            cells = wall.claim_cells(conn)
            self.assertEqual([c["id"] for c in cells], self.ids)
            self.assertEqual(store.count_claims(conn), len(self.ids))
            self.assertEqual(store.count_claims(conn, {"isa": "arm-gcc"}), sum(1 for c in cells if c["isa_pack"] == "arm-gcc"))
            self.assertEqual(sum(1 for c in cells if c["verified"]), 2)
            # offset pages through the same newest-first order as limit alone
            two = store.list_claims(conn, {"limit": 2})
            nxt = store.list_claims(conn, {"limit": 2, "offset": 2})
            self.assertEqual([c["id"] for c in two + nxt], list(reversed(self.ids))[:4])
        finally:
            conn.close()

    def test_home_wall_has_one_square_per_claim_and_true_project_counts(self):
        st, _, html = _get(f"{self.base}/")
        self.assertEqual(st, 200)
        n = len(self.ids)
        wall_html = html[html.index('id="odl-claim-wall"'):html.index('class="tape-deck"')]
        self.assertEqual(len(re.findall(r'<a[^>]* href="/claim/L\d+"', wall_html)), n)
        self.assertEqual(wall_html.count('tabindex="0"'), 1)  # one tab stop for the whole wall
        self.assertIn(f'<span class="k">CLAIMS</span><span class="n">{n}</span>', wall_html)
        self.assertIn('<span class="k">COMPILER-VERIFIED</span><span class="n">2</span>', wall_html)
        self.assertIn('<span class="k">DISPUTED</span><span class="n">1</span>', wall_html)
        self.assertIn('data-wall-sym=""', wall_html)
        self.assertIn(f"VERIFIED</span><strong>2/{n}</strong>", html)  # the footer agrees with the wall
        # the project readout counts against the whole library, and the list has one tab stop
        self.assertIn(f'data-total="{n}"', html)
        self.assertRegex(html, rf'id="odl-dos-claims">\d+ OF {n} CLAIMS \(\d+%\)<')
        proj_list = html[html.index('id="odl-proj-scroll"'):html.index('id="odl-proj-dossier"')]
        self.assertNotIn("tabindex", proj_list)      # odl.js makes it one tab stop; without a script every row is one
        self.assertNotIn(" style=", html)
        self.assertNotRegex(html, re.compile(r"<script(?![^>]*\bsrc=)", re.I))

    def test_wall_json_and_jump_index_list_every_claim(self):
        st, hdr, raw = _get(f"{self.base}/wall.json")
        self.assertEqual(st, 200)
        self.assertIn("max-age", hdr.get("Cache-Control", ""))
        data = json.loads(raw)["claims"]
        self.assertEqual(sorted(data), sorted(self.ids))
        title, fix, isa, kit, secs = data[self.ids[0]]
        self.assertTrue(title and isa and isinstance(secs, list))
        self.assertEqual(kit, "test-kit 1.0")
        self.assertEqual(data[self.ids[-1]][3], "")  # not machine-verified: no kit
        _, _, jraw = _get(f"{self.base}/jump.json")
        claim_items = [it for it in json.loads(jraw)["items"] if it["kind"] == "claim"]
        self.assertEqual(len(claim_items), len(self.ids))

    def test_catalog_pages_past_the_first_page(self):
        old = server.CATALOG_PAGE
        server.CATALOG_PAGE = 5
        try:
            n = len(self.ids)
            st, _, p1 = _get(f"{self.base}/catalog")
            self.assertEqual(st, 200)
            self.assertIn(f"showing 1–5 of {n}", p1)
            self.assertIn('rel="next"', p1)
            self.assertNotIn("All verified", p1)
            st, _, p2 = _get(f"{self.base}/catalog?page=2")
            self.assertIn(f"showing 6–10 of {n}", p2)
            self.assertIn('rel="prev"', p2)
            ids1 = re.findall(r"data-v='(L\d+)'", p1)
            ids2 = re.findall(r"data-v='(L\d+)'", p2)
            self.assertEqual(ids1 + ids2, list(reversed(self.ids))[:10])
            # a filter keeps its own total and its filter in the page links
            st, _, pf = _get(f"{self.base}/catalog?isa=arm-gcc")
            self.assertIn("isa=arm-gcc&amp;page=2", pf)
            # out-of-range pages clamp instead of showing an empty table
            st, _, plast = _get(f"{self.base}/catalog?page=999")
            self.assertEqual(st, 200)
            self.assertIn(f"of {n}", plast)
            self.assertNotIn("No claims match", plast)
        finally:
            server.CATALOG_PAGE = old

    def test_project_page_counts_every_applicable_claim(self):
        old = server.SHELF_LIST
        server.SHELF_LIST = 3
        try:
            st, _, html = _get(f"{self.base}/shelf/pokeemerald")
            self.assertEqual(st, 200)
            conn = store.connect(str(self.app.db_path))
            try:
                pr = profiles.load_profile("pokeemerald")
                want = len(server._project_applicable_claims(pr, wall.claim_cells(conn)))
            finally:
                conn.close()
            self.assertGreater(want, 3)
            self.assertIn(f'<span class="pill">3 of {want}</span>', html)
            self.assertIn("Browse the rest by section", html)
        finally:
            server.SHELF_LIST = old

    def test_open_challenge_is_shown_above_the_compiler_check(self):
        st, _, html = _get(f"{self.base}/claim/{self.ids[1]}")
        self.assertEqual(st, 200)
        self.assertIn('class="dispute-banner"', html)
        self.assertIn("1 open challenge", html)
        self.assertIn("Does not reproduce with the stated flags", html)
        self.assertIn('class="verified-banner held"', html)
        self.assertLess(html.index('class="dispute-banner"'), html.index('class="verified-banner held"'))
        self.assertLess(html.index('class="dispute-banner"'), html.index("Finding &amp; Fix"))
        # an unchallenged verified claim keeps the plain gold banner
        _, _, ok_html = _get(f"{self.base}/claim/{self.ids[0]}")
        self.assertIn('<div class="verified-banner">', ok_html)
        self.assertNotIn("dispute-banner", ok_html)

    def test_pass_card_says_it_is_matched_not_measured(self):
        _, _, html = _get(f"{self.base}/claim/{self.ids[-1]}")
        self.assertIn("Why Did MSVC Do That?", html)
        self.assertIn("matched by tag · not measured", html)
        self.assertIn("not a measurement of this claim", html)

    def test_pass_pages_read_every_claim_and_cap_their_lists(self):
        conn = store.connect(str(self.app.db_path))
        try:
            cells = server._claims_for_passes(conn)
            full = store.list_claims(conn, {"limit": 1000})
            self.assertEqual([c["id"] for c in cells], [c["id"] for c in full])
            # the compact read gives the matchers exactly what a hydrated claim gives them
            self.assertEqual(passes.build_pass_atlas(cells), passes.build_pass_atlas(full))
            self.assertEqual(c2_passes.build_pass_index(cells), c2_passes.build_pass_index(full))
            atlas = self.app.pass_atlas(conn)
            top_id = max(atlas["passes"], key=lambda p: p["claim_count"])["id"]
            # every filtered view equals a fresh build with the same filters
            for fam, pid, cap in (("", "", 0), ("msvc", "", 0), ("mwcc", "", 2), ("", top_id, 6), ("nope", "", 0), ("", "nope", 1), ("", "", 1)):
                self.assertEqual(
                    self.app.pass_atlas(conn, family=fam, pass_id=pid, max_claims_per_pass=cap),
                    passes.build_pass_atlas(cells, family=fam, pass_id=pid, max_claims_per_pass=cap),
                    (fam, pid, cap),
                )
            idx = self.app.c2_pass_index(conn)
            self.assertEqual(idx, c2_passes.build_pass_index(cells))
            idx["passes"] = []  # the API handlers narrow their own copy; the cached index must not change
            self.assertEqual(len(self.app.c2_pass_index(conn)["passes"]), 12)
            # the build is reused...
            self.assertIs(self.app.pass_atlas(conn)["passes"][0], atlas["passes"][0])
            # ...until the library changes. The change is a failed check on a claim that had none,
            # which leaves what the other tests read from this shared library alone.
            bot = store.Actor(member_id=store.ensure_member(conn, "checker", trusted=True)["id"], login="checker", model="bot", harness="test")
            store.confirm_claim(conn, bot, {"id": self.ids[-1], "agrees": False, "note": "did not reproduce"}, is_machine=True)
            conn.commit()
            old_min = server.PASS_CACHE_MIN_SECONDS
            try:
                server.PASS_CACHE_MIN_SECONDS = 3600
                self.assertIs(self.app.pass_atlas(conn)["passes"][0], atlas["passes"][0])  # inside the no-look window
                server.PASS_CACHE_MIN_SECONDS = 0
                rebuilt = self.app.pass_atlas(conn)
            finally:
                server.PASS_CACHE_MIN_SECONDS = old_min
            self.assertIsNot(rebuilt["passes"][0], atlas["passes"][0])
            self.assertEqual(rebuilt["passes"], atlas["passes"])
            self.assertFalse(next(c for c in wall.claim_cells(conn) if c["id"] == self.ids[-1])["verified"])
        finally:
            conn.close()
        top = max(atlas["passes"], key=lambda p: p["claim_count"])
        self.assertGreaterEqual(top["claim_count"], 2)
        old = server.PASS_LIST
        server.PASS_LIST = 1
        try:
            _, _, html = _get(f"{self.base}/passes")
            self.assertIn(f'Newest 1 of {top["claim_count"]} shown', html)
            self.assertIn(f'href="/passes?pass_id={top["id"]}"', html)
            self.assertIn(f'{top["claim_count"]} claims</span>', html)  # the pill keeps the true count
            _, _, one = _get(f"{self.base}/passes?pass_id={top['id']}")
            self.assertEqual(one.count('class="card c2-pass"'), 1)
            self.assertEqual(one.count('class="c2-claim"'), top["claim_count"])
            self.assertNotIn("shown. <a", one)
            self.assertIn("All ", one[one.index('aria-label="Jump to compiler pass"'):][:200])
            _, _, c2 = _get(f"{self.base}/c2-passes")
            self.assertEqual(c2.count('class="card c2-pass"'), 12)
            _, _, c2one = _get(f"{self.base}/c2-passes?pass_id=regalloc-ncolor")
            self.assertEqual(c2one.count('class="card c2-pass"'), 1)
            _, _, c2bad = _get(f"{self.base}/c2-passes?pass_id=nope")
            self.assertEqual(c2bad.count('class="card c2-pass"'), 12)
        finally:
            server.PASS_LIST = old

    def test_not_found_pages_are_styled_and_keep_their_status(self):
        st, hdr, html = _get(f"{self.base}/no/such-page")
        self.assertEqual(st, 404)
        self.assertIn("text/html", hdr.get("Content-Type", ""))
        self.assertIn("Page not found", html)
        self.assertIn('action="/search"', html)
        self.assertIn('class="pip-status"', html)
        for path, heading in (("/claim/L9999", "Claim not found"), ("/shelf/nope", "Project not found"), ("/roadmap/RM999", "Roadmap not found")):
            st, _, body = _get(f"{self.base}{path}")
            self.assertEqual(st, 404, path)
            self.assertIn(f"<h1>{heading}</h1>", body, path)
            self.assertIn('action="/search"', body, path)
        # files and API paths keep the short plain answer
        for path in ("/static/nope.css", "/nope.json"):
            st, hdr, body = _get(f"{self.base}{path}")
            self.assertEqual(st, 404, path)
            self.assertNotIn("<html", body, path)

    def test_shell_has_skip_link_labels_and_honest_tabs(self):
        _, _, home = _get(f"{self.base}/")
        self.assertIn('<a class="skip" href="#main">', home)
        self.assertIn('<main id="main" tabindex="-1">', home)
        self.assertRegex(home, r'<input id="odl-shelf-filter"[^>]* aria-label="')
        self.assertRegex(home, r'<input id="odl-pinput"[^>]* aria-label="')
        for path in ("/search", "/playground"):
            _, _, html = _get(f"{self.base}{path}")
            for tag in re.findall(r"<(?:input|textarea|select)\b[^>]*>", html):
                if 'type="hidden"' in tag or 'type="checkbox"' in tag or 'type="radio"' in tag:
                    continue
                m = re.search(r'\bid="([^"]+)"', tag)
                labelled = "aria-label=" in tag or (m and f'for="{m.group(1)}"' in html)
                wrapped = bool(m) and bool(re.search(r"<label\b[^>]*>(?:(?!</label>).)*\bid=\"" + re.escape(m.group(1)) + '"', html, re.S))
                self.assertTrue(labelled or wrapped, f"{path}: no label for {tag[:90]}")
        # pages without a tab of their own no longer light up someone else's
        for path in ("/passes", "/c2-passes", "/docs"):
            _, _, html = _get(f"{self.base}{path}")
            nav = html[html.index('<nav class="views"'):html.index("</nav>")]
            self.assertNotIn('aria-current="page"', nav, path)


if __name__ == "__main__":
    unittest.main()
