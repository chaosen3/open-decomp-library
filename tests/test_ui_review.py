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

from odl import importers, profiles, server, store, wall

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str):
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=10) as r:
            return r.status, dict(r.headers.items()), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8")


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
        self.assertEqual(proj_list.count('tabindex="0"'), 1)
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
