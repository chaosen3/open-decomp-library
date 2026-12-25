import json
import pathlib
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from odl import checker, compiler_worker, playground, probe, profiles, server, store, toolchains, web_auth


class PlaygroundTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self.td.name) / "odl.sqlite3"
        self.spool = pathlib.Path(self.td.name) / "spool"
        self.prof = profiles.load_profile("commons")
        conn = store.connect(self.db_path)
        try:
            store.init_db(conn, self.prof)
            store.ensure_member(conn, "author", trusted=True, is_admin=True)
            store.ensure_member(conn, "plain", trusted=True, is_admin=False)
            self.chk_key, _ = store.create_api_key(conn, "author", label="relay", is_checker=True)
            self.user_key, _ = store.create_api_key(conn, "plain", label="user", is_checker=False)
            conn.commit()
        finally:
            conn.close()

        auth_cfg = web_auth.AuthConfig(dev_login_requested=True, open_membership=True)
        self.app = server.LibraryApp(self.db_path, self.prof, auth_cfg=auth_cfg)
        self.httpd = server.create_server(self.app, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.td.cleanup()

    def _get(self, path: str) -> tuple[int, str]:
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8")

    def _post(self, path: str, payload: dict, key: str | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json"}
        if key:
            hdrs["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_all_20_presets_validate_and_sandbox_rejects_bad_inputs(self):
        self.assertEqual(len(playground.PLAYGROUND_PRESETS), 26)
        for p in playground.PLAYGROUND_PRESETS:
            norm = playground.validate_playground_request(p)
            self.assertEqual(norm["toolchain"], p["toolchain"])
            self.assertEqual(norm["isa_pack"], p["isa"])
            self.assertEqual(len(norm["cache_key"]), 32)

        # Sandbox rejections
        bad_cases = [
            {"toolchain": "x64/gcc", "flags": "-O2 -fplugin=/tmp/evil.so", "source_a": "int probe_fn(int x){return x;}"},
            {"toolchain": "x64/gcc", "flags": "-O2", "source_a": '#include "/etc/passwd"\nint probe_fn(int x){return x;}'},
            {"toolchain": "x64/msvc-17.00", "flags": "/O2 /FoC:\\evil.obj", "source_a": "int probe_fn(int x){return x;}"},
            {"toolchain": "x64/gcc", "flags": "-O2", "source_a": "int probe_fn(int x){return x;}\n" + ("a" * 5000)},
            {"toolchain": "x64/gcc", "flags": "-O2", "symbol": "bad;rm", "source_a": "int probe_fn(int x){return x;}"},
        ]
        for bad in bad_cases:
            with self.assertRaises((ValueError, probe.ProbeError)):
                playground.validate_playground_request(bad)

    def test_playground_http_auth_enrichment_cache_and_long_poll(self):
        # 1. GET /playground HTML page & CSP invariants
        st, html_p = self._get("/playground")
        self.assertEqual(st, 200)
        self.assertIn("Clean-Room A/B Compiler Playground", html_p)
        self.assertIn("playground.js", html_p)
        self.assertNotIn("style=", html_p)
        self.assertNotRegex(html_p, r"<script(?![^>]*\bsrc=)")

        # 2. GET /api/v1/playground_presets (including alias propagation from worker heartbeats)
        st, _ = self._post("/api/v1/worker_heartbeat", {
            "worker_id": "win",
            "label": "Test win worker",
            "airgapped": True,
            "model": "odl-relay",
            "harness": "unittest",
            "toolchains": {
                "x64/msvc-17.00": {"id": "x64/msvc-17.00", "driver": "msvc", "arch": "x64", "version": "17.00.61030", "aliases": []},
                "x86/msvc-14.00": {"id": "x86/msvc-14.00", "driver": "msvc", "arch": "x86", "version": "14.00.50727", "aliases": ["x86/msvc-2005"]},
            },
        }, key=self.chk_key)
        self.assertEqual(st, 200)
        st, raw_pre = self._get("/api/v1/playground_presets")
        self.assertEqual(st, 200)
        pre_doc = json.loads(raw_pre)
        self.assertTrue(pre_doc["ok"])
        self.assertEqual(len(pre_doc["presets"]), 26)
        self.assertIn("x86/msvc-2005", pre_doc["online_compilers"])

        # 3. Worker endpoints enforce checker-key auth
        st, _ = self._post("/api/v1/playground_pending", {"wait_seconds": 0})
        self.assertEqual(st, 401)
        st, _ = self._post("/api/v1/playground_pending", {"wait_seconds": 0}, key=self.user_key)
        self.assertEqual(st, 403)
        st, _ = self._post("/api/v1/playground_result", {"id": "pg_000000", "result": {"ok": True}}, key=self.user_key)
        self.assertEqual(st, 403)

        # 4. Sandbox rejection over HTTP
        st, bad_res = self._post("/api/v1/playground_compile", {
            "toolchain": "x64/gcc",
            "flags": "-O2 -fplugin=evil.so",
            "source_a": "int probe_fn(int x) { return x; }\n",
        })
        self.assertEqual(st, 400)
        self.assertFalse(bad_res["ok"])

        # 5. Long-poll wakeup: start checker wait_seconds=4 in background, then submit compile
        polled: dict = {}

        def _bg_poll():
            t0 = time.monotonic()
            s, d = self._post("/api/v1/playground_pending", {"wait_seconds": 4, "toolchains": ["x64/msvc-17.00"]}, key=self.chk_key)
            polled["status"] = s
            polled["data"] = d
            polled["elapsed"] = time.monotonic() - t0

        th = threading.Thread(target=_bg_poll, daemon=True)
        th.start()
        time.sleep(0.15)

        req_payload = {
            "toolchain": "x64/msvc-17.00",
            "symbol": "probe_fn",
            "flags": "/O2 /GS- /GR /fp:fast",
            "flags_b": "/O2 /GS- /GR /fp:fast",
            "source_a": "int probe_fn(int x) { return x / 4; }\n",
            "source_b": "unsigned int probe_fn(unsigned int x) { return x / 4; }\n",
        }
        st, sub = self._post("/api/v1/playground_compile", req_payload)
        self.assertEqual(st, 202)
        self.assertFalse(sub["cached"])
        jid = sub["job"]["id"]

        th.join(timeout=6.0)
        self.assertEqual(polled.get("status"), 200)
        self.assertLess(polled.get("elapsed", 9.0), 3.0)
        self.assertEqual(len(polled["data"]["jobs"]), 1)
        self.assertEqual(polled["data"]["jobs"][0]["id"], jid)

        # 6. Checker posts sanitized compile output -> GET /api/v1/playground_job/<id> enriches diff, assertions, c2.dll pass
        st, done_post = self._post("/api/v1/playground_result", {
            "id": jid,
            "result": {
                "ok": True,
                "toolchain": "x64/msvc-17.00",
                "driver": "msvc",
                "compiler_version": "17.00.61030",
                "symbol": "probe_fn",
                "asm_differs": True,
                "a_instructions": ["mov eax, ecx", "cdq", "and edx, 3", "add eax, edx", "sar eax, 2", "ret 0"],
                "b_instructions": ["mov eax, ecx", "shr eax, 2", "ret 0"],
                "a_count": 6,
                "b_count": 3,
                "elapsed_ms": 412,
                "error": "",
            },
        }, key=self.chk_key)
        self.assertEqual(st, 200)

        st, jraw = self._get(f"/api/v1/playground_job/{jid}")
        self.assertEqual(st, 200)
        jdoc = json.loads(jraw)
        self.assertEqual(jdoc["job"]["status"], "done")
        self.assertGreater(jdoc["job"]["diff"]["diff_rows"], 0)
        self.assertIn(r"\bcdq\b", jdoc["job"]["suggested_expect"]["a_contains"])
        self.assertIn(r"\bshr\b", jdoc["job"]["suggested_expect"]["b_contains"])
        self.assertTrue(any(p["id"] == "lowering-intrinsics" for p in jdoc["job"]["c2_passes"]))

        # 7. Identical request hits SHA-256 compile cache immediately (200, cached=True)
        st, sub2 = self._post("/api/v1/playground_compile", req_payload)
        self.assertEqual(st, 200)
        self.assertTrue(sub2["cached"])
        self.assertEqual(sub2["job"]["id"], jid)
        self.assertIn("diff", sub2["job"])
        # A worker that did not measure asm_same is not made to look as if it had.
        self.assertNotIn("asm_same", jdoc["job"]["result"])

    def test_end_to_end_airgapped_spool_compile_with_local_toolchain(self):
        reg = toolchains.discover_toolchains()
        preset = next((p for p in playground.PLAYGROUND_PRESETS if toolchains.resolve_toolchain(p["toolchain"], reg)), None)
        if preset is None:
            self.skipTest("no local compiler matching a playground preset installed in this environment")

        # Advertise worker capabilities into spool
        compiler_worker.write_capabilities(self.spool, reg, worker_id="local")
        st, sub = self._post("/api/v1/playground_compile", preset)
        self.assertEqual(st, 202)
        jid = sub["job"]["id"]

        # Run air-gapped worker in background while relay dispatches the job via /spool
        stop_ev = threading.Event()

        def _worker():
            while not stop_ev.is_set():
                compiler_worker.run_worker_once(self.spool, reg, worker_id="local", out=lambda *a, **k: None)
                time.sleep(0.1)

        wt = threading.Thread(target=_worker, daemon=True)
        wt.start()
        try:
            n = checker.run_playground_relay_once(
                self.base, self.chk_key, self.spool, wait_seconds=0, job_timeout=30.0, out=lambda *a, **k: None
            )
            self.assertEqual(n, 1)
        finally:
            stop_ev.set()
            wt.join(timeout=3.0)

        st, jraw = self._get(f"/api/v1/playground_job/{jid}")
        self.assertEqual(st, 200)
        job = json.loads(jraw)["job"]
        self.assertEqual(job["status"], "done", msg=f"compile failed: {job.get('result')}")
        self.assertTrue(job["result"]["ok"])
        self.assertTrue(job["result"]["asm_differs"])
        self.assertGreater(job["result"]["a_count"], 0)
        self.assertGreater(job["result"]["b_count"], 0)

    def test_matrix_presets_fanout_equivalence_groups_and_bisection(self):
        # 1. Every curated matrix preset passes validation & sandbox checks
        self.assertGreaterEqual(len(playground.MATRIX_PRESETS), 6)
        for mp in playground.MATRIX_PRESETS:
            v = playground.validate_matrix_request(mp)
            self.assertGreaterEqual(len(v["cells"]), 2)

        # 2. Presets endpoint includes matrix_presets
        st, raw = self._get("/api/v1/playground_presets")
        self.assertEqual(st, 200)
        pdoc = json.loads(raw)
        self.assertGreaterEqual(len(pdoc["matrix_presets"]), 6)

        # 3. Submit a 3-cell VC 2003 flag-bisector matrix, complete via checker API, verify grouping & boundary detection
        mx_req = {
            "title": "VC 2003 /Op bisect",
            "symbol": "blend_fn",
            "lang": "cpp",
            "source": "float blend_fn(float a, float b, float c) { float t = a * b; return t + c; }\n",
            "cells": [
                {"label": "/O2 default", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy"},
                {"label": "/O2 /GR-", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR-"},
                {"label": "/O2 /Op", "toolchain": "x86/msvc-2003", "flags": "/O2 /Op /GS- /Oy /GR-"},
            ],
        }
        st, sub = self._post("/api/v1/playground_matrix", mx_req)
        self.assertEqual(st, 202)
        self.assertEqual(sub["queued"], 3)
        mid = sub["matrix"]["id"]
        self.assertTrue(mid.startswith("mx_"))

        # Claim all 3 queued cell jobs and return: cell 0 & cell 1 identical (Group A), cell 2 differs with fstp/fld (Group B)
        st, pend = self._post("/api/v1/playground_pending", {"toolchains": ["x86/msvc-2003"], "limit": 5, "wait": 0}, key=self.chk_key)
        self.assertEqual(st, 200)
        self.assertEqual(len(pend["jobs"]), 3)
        base_asm = ["fld dword ptr _a$[esp-4]", "fmul dword ptr _b$[esp-4]", "fadd dword ptr _c$[esp-4]", "ret 0"]
        op_asm = ["fld dword ptr _a$[esp-4]", "fmul dword ptr _b$[esp-4]", "fstp dword ptr _t$[esp-4]", "fld dword ptr _t$[esp-4]", "fadd dword ptr _c$[esp-4]", "ret 0"]
        for c in sub["matrix"]["cells"]:
            insns = op_asm if "/Op" in c["flags"] else base_asm
            st, _ = self._post("/api/v1/playground_result", {
                "id": c["job_id"],
                "result": {
                    "ok": True, "toolchain": "x86/msvc-13.10", "driver": "msvc", "compiler_version": "13.10.3077",
                    "symbol": "blend_fn", "asm_differs": False,
                    "a_instructions": insns, "b_instructions": insns,
                    "a_count": len(insns), "b_count": len(insns), "elapsed_ms": 95, "error": "",
                    "asm_same": "/Op" not in c["flags"],
                },
            }, key=self.chk_key)
            self.assertEqual(st, 200)
            _st, jraw = self._get(f"/api/v1/playground_job/{c['job_id']}")
            self.assertIs(json.loads(jraw)["job"]["result"]["asm_same"], "/Op" not in c["flags"])

        st, mraw = self._get(f"/api/v1/playground_matrix/{mid}")
        self.assertEqual(st, 200)
        mx = json.loads(mraw)["matrix"]
        self.assertEqual(mx["status"], "done")
        sm = mx["summary"]
        self.assertEqual(sm["unique_outputs"], 2)
        self.assertEqual(sm["cell_groups"], {"0": "A", "1": "A", "2": "B"})
        self.assertEqual(len(sm["transitions"]), 1)
        tr = sm["transitions"][0]
        self.assertEqual(tr["from_index"], 1)
        self.assertEqual(tr["to_index"], 2)
        self.assertGreater(tr["diff_rows"], 0)
        self.assertIn("x87-fpu-stack", tr["symptoms"])

        # 4. Re-submitting same matrix hits 100% cache immediately (200, queued=0)
        st, sub2 = self._post("/api/v1/playground_matrix", mx_req)
        self.assertEqual(st, 200)
        self.assertEqual(sub2["queued"], 0)
        self.assertEqual(sub2["matrix"]["status"], "done")


if __name__ == "__main__":
    unittest.main()
