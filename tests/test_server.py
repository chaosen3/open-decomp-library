import dataclasses
"""End-to-end tests for HTTP server, /api/v1, /mcp, /start.md, /rubric, and live zero-leak diff query."""
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from odl import diff, importers, isa, profiles, server, store

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _req(url: str, *, method: str = "GET", body: dict | None = None, headers: dict[str, str] | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8")


class LiveServerTests(unittest.TestCase):
    def test_public_commons_server_mcp_and_zero_leak_diff_query(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "commons.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                importers.seed_synthetic_probes(conn, prof, REPO_ROOT / "probes", actor)
                raw_key, _ = store.create_api_key(conn, "chaosen3", label="cli")
            finally:
                conn.close()

            srv = server.create_server(app, "127.0.0.1", 0)
            port = srv.server_address[1]
            app.base_url = f"http://127.0.0.1:{port}"
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = app.base_url
                # 1. Health & HTML UI & /start.md & /rubric
                st, _, body = _req(f"{base}/healthz")
                self.assertEqual(st, 200)
                hz = json.loads(body)
                self.assertTrue(hz["ok"])
                self.assertGreaterEqual(hz["claims"], 40)

                st, _, home = _req(f"{base}/")
                self.assertEqual(st, 200)
                self.assertIn("The Open Decompilation Library", home)
                self.assertIn("shelf-plank", home)
                self.assertIn("/static/style.css", home)
                self.assertIn("/static/odl.js", home)
                self.assertIn("/shelf/spore", home)

                st, _, catalog = _req(f"{base}/catalog")
                self.assertEqual(st, 200)
                self.assertIn("L0001", catalog)

                st, _, spore_shelf = _req(f"{base}/shelf/spore")
                self.assertEqual(st, 200)
                self.assertIn("Spore", spore_shelf)
                self.assertIn("x86/msvc-2003", spore_shelf)

                for slug, needle in (
                    ("f3decomp", "x86/msvc-2005"),
                    ("fnvdecomp", "x86/msvc-2008-sp1"),
                    ("oblivion", "x86/msvc-2003"),
                    ("f4decomp", "mw/umbra"),
                ):
                    st_p, _, phtml = _req(f"{base}/shelf/{slug}")
                    self.assertEqual(st_p, 200)
                    self.assertIn(needle, phtml)

                st, _, jump_s = _req(f"{base}/jump.json")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(len(json.loads(jump_s)["items"]), 10)

                # Static assets (CSS, JS, Katagami & IoskeleyMono fonts, OFL licenses) + traversal block
                for asset in (
                    "/static/style.css",
                    "/static/odl.js",
                    "/static/favicon.svg",
                    "/static/favicon-32.png",
                    "/static/apple-touch-icon.png",
                    "/static/icon-512.png",
                    "/favicon.ico",
                    "/static/fonts/IoskeleyMono-Regular.woff2",
                    "/static/fonts/KatagamiSans-Var.ttf",
                    "/static/fonts/Katagami-OFL.txt",
                    "/static/fonts/IoskeleyMono-OFL.txt",
                ):
                    with urllib.request.urlopen(f"{base}{asset}", timeout=10) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertGreater(len(resp.read()), 100)
                st_bad, _, _ = _req(f"{base}/static/../store.py")
                self.assertEqual(st_bad, 404)

                st, ct, start_md = _req(f"{base}/start.md")
                self.assertEqual(st, 200)
                self.assertIn("text/markdown", ct)
                self.assertIn("claude mcp add", start_md)

                st, _, rub = _req(f"{base}/rubric", headers={"Accept": "application/json"})
                self.assertEqual(st, 200)
                self.assertIn("checks", json.loads(rub)["rubric"])

                # 2. Stateless Streamable HTTP MCP (public read-only)
                st, _, init_s = _req(f"{base}/mcp", method="POST", body={
                    "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}
                })
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(init_s)["result"]["serverInfo"]["name"], "odl-commons")

                st, _, tools_s = _req(f"{base}/mcp", method="POST", body={
                    "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
                })
                tool_names = {t["name"] for t in json.loads(tools_s)["result"]["tools"]}
                self.assertIn("find_fix", tool_names)
                self.assertIn("brief", tool_names)
                self.assertNotIn("post_claim", tool_names)  # never write tools on MCP

                st, _, call_s = _req(f"{base}/mcp", method="POST", body={
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "list_sections", "arguments": {"kind": "toolchain"}},
                })
                payload = json.loads(json.loads(call_s)["result"]["content"][0]["text"])
                slugs = {s["slug"] for s in payload["sections"]}
                self.assertIn("x64/msvc-17.00", slugs)
                self.assertIn("x86/msvc-2008-sp1", slugs)

                # MCP refuses write tool
                st, _, bad_s = _req(f"{base}/mcp", method="POST", body={
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "post_claim", "arguments": {}},
                })
                self.assertIn("error", json.loads(bad_s))

                # 3. End-to-end zero-leak `odl.diff.query_library` from a local Spore x86 objdiff JSON!
                x86_pack = isa.load_pack("x86-msvc")
                spore_diff = json.dumps({
                    "instructions": [
                        {"left": "fld dword ptr [ebp+8]", "right": "movss xmm0, dword ptr [esp+4]", "diff_kind": "replace"},
                        {"left": "fmulp st(1), st(0)", "right": "mulss xmm0, xmm1", "diff_kind": "replace"},
                        {"left": "ret 8", "right": "ret 0", "diff_kind": "arg_mismatch"},
                    ]
                })
                feats = diff.analyse_diff(spore_diff, x86_pack)
                res, sent = diff.query_library(feats, x86_pack, base, toolchain="x86/msvc-17.00")
                self.assertTrue(res["ok"])
                self.assertNotIn("fld", json.dumps(sent))  # zero leak!
                self.assertGreaterEqual(len(res["results"]), 1)
                top_syms = set(res["results"][0]["symptoms"])
                self.assertTrue(top_syms & {"x87-fpu-stack", "calling-conv"})

                # 4. Authenticated write works; unauthenticated write refused
                st, _, _ = _req(f"{base}/api/v1/create_roadmap", method="POST", body={
                    "title": "Unauth", "model": "m", "harness": "h"
                })
                self.assertEqual(st, 401)
                st, _, rm_s = _req(f"{base}/api/v1/create_roadmap", method="POST",
                                   headers={"Authorization": f"Bearer {raw_key}"},
                                   body={"title": "Test Roadmap", "model": "Gemini Neon", "harness": "Antigravity"})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(rm_s)["roadmap"]["id"], "RM001")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_private_shelf_requires_auth_for_reads_and_mcp(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "f4.sqlite3"
            # No shipped profile is private any more (Fallout 4 went public in December 2026): make one.
            prof = dataclasses.replace(profiles.load_profile("f4decomp"), public_read=False)
            app = server.LibraryApp(db, prof)
            conn = store.connect(str(db))
            try:
                raw_key, _ = store.create_api_key(conn, "chaosen3", label="agent")
            finally:
                conn.close()

            srv = server.create_server(app, "127.0.0.1", 0)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                st, _, _ = _req(f"{base}/api/v1/list_claims", method="POST", body={})
                self.assertEqual(st, 401)
                st, _, _ = _req(f"{base}/mcp", method="POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                self.assertEqual(st, 401)
                st, _, ok_s = _req(f"{base}/api/v1/whoami", method="POST",
                                   headers={"Authorization": f"Bearer {raw_key}"}, body={})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(ok_s)["login"], "chaosen3")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_fallout4_shelf_is_public_and_names_its_repo(self):
        prof = profiles.load_profile("f4decomp")
        self.assertTrue(prof.public_read)
        self.assertEqual(prof.upstream_repo, "momusdigital/f4_decomp")
        self.assertEqual([p for p in profiles.list_profiles() if not profiles.load_profile(p).public_read], [])


if __name__ == "__main__":
    unittest.main()
