import dataclasses
"""End-to-end tests for HTTP server, /api/v1, /mcp, /start.md, /rubric, and live zero-leak diff query."""
import contextlib
import io
import os
from unittest import mock
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from odl import cli, diff, importers, isa, profiles, server, store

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
                self.assertIn('id="odl-claim-wall"', home)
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

    def test_sync_roadmaps_over_http_sends_only_roadmap_targets(self):
        """A whole-repo scan is far over the 256 KB body limit; the command must still sync, and preview."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "repo" / "src"
            src.mkdir(parents=True)
            # 30,000 invented markers: about 400 KB if posted in one request.
            (src / "many.cpp").write_text(
                "".join(f"// @ 0x{0x00500000 + 16 * i:08x}\nvoid f{i}() {{}}\n" for i in range(30000)), encoding="utf-8")
            db = root / "odl.sqlite3"
            app = server.LibraryApp(db, profiles.load_profile("commons"))
            conn = store.connect(str(db))
            try:
                m = store.ensure_member(conn, "syncer", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="syncer", is_admin=True, model="test", harness="test")
                rm = store.create_roadmap(conn, actor, {
                    "title": "Invented roadmap",
                    "section": "x86/msvc-2008-sp1",
                    "targets": [
                        {"target": "0x00500000", "size": 16, "state": "open"},
                        {"target": "0x00500010", "size": 16, "state": "matched"},
                        {"target": "0x00400000", "size": 16, "state": "open"},  # not in the scan
                    ],
                })
                raw_key, _ = store.create_api_key(conn, "syncer", label="sync")
                conn.commit()
            finally:
                conn.close()

            srv = server.create_server(app, "127.0.0.1", 0)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            threading.Thread(target=srv.serve_forever, daemon=True).start()

            def run(*extra, key=raw_key):
                buf = io.StringIO()
                env = {"ODL_API_KEY": key} if key else {}
                with mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(buf):
                    if not key:
                        os.environ.pop("ODL_API_KEY", None)
                        os.environ.pop("ODL_CHECKER_KEY", None)
                    rc = cli.main(["sync-roadmaps", "--source", str(root / "repo"), "--url", base, *extra])
                return rc, json.loads(buf.getvalue())

            try:
                # The old single request is refused by the server, which is the bug this guards.
                big = importers.scan_matched_targets(root / "repo")
                try:
                    st, _, _ = _req(f"{base}/api/v1/sync_roadmap", method="POST", body={"matched": big},
                                    headers={"Authorization": f"Bearer {raw_key}"})
                    refused = st in (400, 413)
                except (ConnectionError, urllib.error.URLError):
                    refused = True      # the server may hang up before the client has sent the whole body
                self.assertTrue(refused)

                rc, out = run("--dry-run", key="")           # a preview needs no key and writes nothing
                self.assertEqual(rc, 0)
                self.assertTrue(out["dry_run"])
                self.assertEqual(out["scanned_matched"], 30000)
                self.assertEqual(out["plan"][0]["to_update"], ["0x00500000"])
                self.assertEqual(out["plan"][0]["matched_in_source"], 2)
                self.assertEqual(out["updated"], 0)
                st, _, body = _req(f"{base}/api/v1/get_roadmap", method="POST", body={"id": rm["id"]})
                self.assertEqual(json.loads(body)["roadmap"]["matched_targets"], 1)

                rc, out = run()
                self.assertEqual(rc, 0)
                self.assertEqual(out["updated"], 1)
                self.assertEqual(out["roadmaps_touched"], [rm["id"]])
                st, _, body = _req(f"{base}/api/v1/get_roadmap", method="POST", body={"id": rm["id"]})
                self.assertEqual(json.loads(body)["roadmap"]["matched_targets"], 2)

                rc, out = run("--roadmap", rm["id"])          # a second run has nothing left to do
                self.assertEqual(rc, 0)
                self.assertEqual(out["updated"], 0)
                self.assertEqual(out["plan"][0]["to_update"], [])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
