"""Tests for Priority 1: /search (FTS5 + zero-leak browser Paste-a-Diff analyzer) and /isa_packs.json."""
import json
import pathlib
import re
import tempfile
import threading
import unittest
import urllib.request

from odl import importers, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str):
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")


class SearchAndDiffPageTests(unittest.TestCase):
    def test_search_fts_isa_packs_and_zero_leak_html_invariants(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes", actor)
            finally:
                conn.close()

            srv = server.create_server(app, "127.0.0.1", 0)
            app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = app.base_url
                # 1. /search page loads cleanly with strict CSP invariants
                st, ct, html = _get(f"{base}/search")
                self.assertEqual(st, 200)
                self.assertIn("text/html", ct)
                self.assertIn("/static/search.js", html)
                self.assertIn('id="odl-diff-input"', html)
                # CRITICAL zero-leak invariant: diff textarea MUST NOT have a name= attribute
                ta = re.search(r"<textarea[^>]*id=\"odl-diff-input\"[^>]*>", html)
                self.assertIsNotNone(ta)
                self.assertNotIn("name=", ta.group(0))
                # Strict CSP: zero inline styles or inline script blocks
                self.assertNotIn("style=", html)
                self.assertNotRegex(html, r"<script(?![^>]*src=)")

                # 2. Server-side FTS5 search (?q=EHsc) returns matching claims
                st, _, fts_html = _get(f"{base}/search?q=EHsc")
                self.assertEqual(st, 200)
                self.assertIn("/claim/L", fts_html)
                self.assertIn("EHsc", fts_html)

                # 3. /isa_packs.json exposes all 5 declarative ISA packs with regex grammar
                #    under an address of its own for each version, so that no browser keeps the last version's
                packs_url = re.search(r'data-packs="([^"]+)"', html).group(1)
                self.assertEqual(packs_url, f"/isa_packs.json?v={server.__version__}")
                self.assertIn('getAttribute("data-packs")', (pathlib.Path(server.__file__).parent / "static" / "search.js").read_text(encoding="utf-8"))
                st, _, packs_s = _get(base + packs_url)
                self.assertEqual(st, 200)
                packs = {p["id"]: p for p in json.loads(packs_s)["packs"]}
                for pid in ("base", "x64-msvc", "x86-msvc", "ppc-mwcc", "mips-ido"):
                    self.assertIn(pid, packs)
                    self.assertIn("asm", packs[pid])
                    self.assertTrue(packs[pid]["symptoms"])

                # 4. /static/search.js serves cleanly and avoids unsafe innerHTML
                st, ct, js = _get(f"{base}/static/search.js")
                self.assertEqual(st, 200)
                self.assertIn("javascript", ct)
                self.assertNotIn("innerHTML", js)
                self.assertIn("/api/v1/find_fix", js)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
