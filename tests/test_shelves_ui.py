"""Tests for Fallout Terminal OS UI, split-pane archive selector + dossier,
the claim wall, bottom status HUD, and Enclave/Amber/Green themes."""
from __future__ import annotations

import pathlib
import re
import tempfile
import threading
import unittest
import urllib.request

from odl import importers, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _get(url: str, headers: dict[str, str] | None = None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, dict(r.headers.items()), r.read().decode("utf-8")


class PipBoyTerminalUITests(unittest.TestCase):
    def test_robco_pipboy_home_directory_bookcase_and_themes(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes" / "x64-msvc-2012" / "x64_cmov_vs_branch.json", actor)
            finally:
                conn.close()

            srv = server.create_server(app, "127.0.0.1", 0)
            app.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = app.base_url
                st, _, html = _get(f"{base}/")
                self.assertEqual(st, 200)
                # Default Graphite & Glacier theme (labeled Glacier) + Steel + Copper switcher + clean footer bar
                self.assertIn('data-theme="glacier"', html)
                self.assertIn('>Glacier<', html)
                self.assertIn('>Steel<', html)
                self.assertIn('>Copper<', html)
                self.assertNotIn("data-set-density", html)
                self.assertNotIn('data-set-theme="paper"', html)
                self.assertNotIn("dot-live", html)
                self.assertNotIn("sys-banner", html)
                self.assertNotIn("ROBCO ARCHIVE TERMLINK", html)
                self.assertIn('class="pip-status"', html)
                # Split-pane project browser + live dossier (ZERO SaaS KPI statcards on /!)
                self.assertIn('id="odl-proj-list"', html)
                self.assertIn('id="odl-proj-scroll"', html)
                self.assertIn('id="odl-proj-filters"', html)
                self.assertIn('data-proj-plat="pc"', html)
                self.assertIn('data-proj-plat="switch"', html)
                self.assertIn('id="odl-proj-dossier"', html)
                self.assertNotIn("fluid-stats", html)
                self.assertNotIn("(1.10.163) Shelf", html)
                # Claim wall (one square per claim, grouped by compiler) + readout; the tape rack is gone
                self.assertIn('id="odl-claim-wall"', html)
                self.assertIn('id="odl-wall-body"', html)
                self.assertIn('data-wall-group="x64/msvc-17.00"', html)
                self.assertIn('href="/claim/L0001"', html)
                self.assertIn('class="tape-deck"', html)
                self.assertNotIn("odl-holotape-rack", html)
                self.assertNotIn("tape-grip", html)
                self.assertNotIn("spine-pip", html)
                # Strict CSP: zero inline styles or scripts
                self.assertNotIn(" style=", html)
                self.assertNotRegex(html, re.compile(r"<script(?![^>]*\bsrc=)", re.I))

                # Themes + legacy cookie fallback (Glacier default -> Steel -> Copper)
                for ck, want in (
                    ("odl_theme=glacier", 'data-theme="glacier"'),
                    ("odl_theme=steel", 'data-theme="steel"'),
                    ("odl_theme=copper", 'data-theme="copper"'),
                    ("odl_theme=enclave", 'data-theme="glacier"'),
                    ("odl_theme=amber", 'data-theme="glacier"'),
                    ("odl_theme=green", 'data-theme="glacier"'),
                    ("odl_theme=paper", 'data-theme="glacier"'),
                    ("odl_theme=robco", 'data-theme="glacier"'),
                ):
                    _, _, thtml = _get(f"{base}/", {"Cookie": ck})
                    self.assertIn(want, thtml, ck)

                # /shelves aliases cleanly to /
                st_s, _, sh_html = _get(f"{base}/shelves")
                self.assertEqual(st_s, 200)
                self.assertIn('id="odl-proj-list"', sh_html)

                # /shelf/f4decomp: strict ISA filter, zero truncated SVG text, crisp living technical labels
                st_f4, _, f4_html = _get(f"{base}/shelf/f4decomp")
                self.assertEqual(st_f4, 200)
                self.assertIn("Fallout 4 (v1.10.163)", f4_html)
                self.assertIn(">PROJECT<", f4_html)
                self.assertNotIn("PROJECT SHEL", f4_html)
                self.assertNotIn("Fallout 4 (1.10.163) She", f4_html)
                self.assertNotIn("Back to shelves", f4_html)
                self.assertIn("L0001", f4_html)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
