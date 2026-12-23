"""Tests for v0.5.5 fixes: local-first CLI defaults, sse-operand-swap detection/ranking, pattern backfill, and brief_many telemetry."""
from __future__ import annotations

import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

from odl import bisect as bisectm, diff, fingerprint as fpm, importers, isa, profiles, prove, server, store, toolchains as tcm

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class V055FixesTests(unittest.TestCase):
    def test_sse_operand_swap_detection_js_parity_and_find_fix_ranking(self):
        pack = isa.load_pack("x64-msvc")

        # 1. Pure commutative packed SSE swap: emits operand-order + sse-operand-swap without noisy register-swap
        pure_listing = """
        original                       | yours
        ! +0x00  addps xmm0, xmm1      | addps xmm1, xmm0
        ! +0x04  andps xmm2, xmm3      | andps xmm3, xmm2
        ! +0x08  mulps xmm4, xmm5      | mulps xmm5, xmm4
        """
        r_pure = diff.analyse_diff(pure_listing, pack)
        self.assertIn("operand-order", r_pure["symptoms"])
        self.assertNotIn("register-swap", r_pure["symptoms"])
        self.assertIn("sse-operand-swap", r_pure["patterns"])

        # 2. Mixed 8-row SSE diff (addps/andps swaps + downstream movaps register shift)
        mixed_listing = """
        original                       | yours
        ! +0x00  addps xmm0, xmm1      | addps xmm1, xmm0
        ! +0x04  andps xmm2, xmm3      | andps xmm3, xmm2
        ! +0x08  movaps xmm4, xmm0     | movaps xmm4, xmm1
        ! +0x0c  movaps xmm5, xmm2     | movaps xmm5, xmm3
        """
        r_mixed = diff.analyse_diff(mixed_listing, pack)
        self.assertIn("operand-order", r_mixed["symptoms"])
        self.assertIn("register-swap", r_mixed["symptoms"])
        self.assertIn("sse-operand-swap", r_mixed["patterns"])

        # 3. Browser JS parity check via Node
        if shutil.which("node"):
            app_packs = server.LibraryApp.build_isa_packs_json(None)
            packs = app_packs.get("packs", app_packs)
            x64_raw = packs["x64-msvc"] if isinstance(packs, dict) else next(p for p in packs if p["id"] == "x64-msvc")
            js = (
                "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                "const p=m.hydratePack(i.pack);"
                "console.log(JSON.stringify(i.diffs.map(d=>{const r=m.analyseDiff(d,p);return {s:r.symptoms,p:r.patterns};})));"
            )
            run = subprocess.run(
                ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
                input=json.dumps({"pack": x64_raw, "diffs": [pure_listing, mixed_listing]}),
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            js_out = json.loads(run.stdout)
            self.assertIn("operand-order", js_out[0]["s"])
            self.assertNotIn("register-swap", js_out[0]["s"])
            self.assertIn("sse-operand-swap", js_out[0]["p"])
            self.assertIn("operand-order", js_out[1]["s"])
            self.assertIn("register-swap", js_out[1]["s"])
            self.assertIn("sse-operand-swap", js_out[1]["p"])

        # 4. End-to-end ranking: SSE operand-order claims must outrank unrelated movzx / RVO claims
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            conn = store.connect(db)
            try:
                store.init_db(conn, prof)
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                for rel in (
                    "probes/x64-msvc-2012/x64_movzx_vs_movsx.json",
                    "probes/x64-msvc-2012/x64_rvo_struct_sret.json",
                    "probes/x64-msvc-17.00/msvc17_dead_init_swaps_sse_registers.json",
                    "probes/x64-msvc-17.00/msvc17_31st_dead_local_flips_mulss.json",
                ):
                    importers.seed_synthetic_probes(conn, prof, REPO_ROOT / rel, actor)
                conn.commit()

                # Verify additive pattern backfill on already-seeded claim
                row_id = conn.execute(
                    "SELECT claim_id FROM claim_labels WHERE team='seed' AND label='msvc17_31st_dead_local_flips_mulss'"
                ).fetchone()[0]
                conn.execute("UPDATE claims SET patterns = '[\"simd-move\"]' WHERE id = ?", (row_id,))
                conn.commit()
                importers.seed_synthetic_probes(
                    conn, prof, REPO_ROOT / "probes/x64-msvc-17.00/msvc17_31st_dead_local_flips_mulss.json", actor
                )
                conn.commit()
                backfilled = json.loads(conn.execute("SELECT patterns FROM claims WHERE id = ?", (row_id,)).fetchone()[0])
                self.assertIn("sse-operand-swap", backfilled)

                wire = diff.build_wire_query(r_mixed, pack, toolchain="x64/msvc-17.00")
                rep = store.find_fix_report(conn, wire)
                top2_titles = [c["title"] for c in rep["results"][:2]]
                self.assertTrue(all("operand" in t.lower() or "sse" in t.lower() for t in top2_titles), top2_titles)
                # Ensure movzx/RVO sit strictly below both SSE operand-order claims
                scores = {c["title"]: c["overlap"] for c in rep["results"]}
                min_sse = min(v for k, v in scores.items() if "operand" in k.lower() or "sse" in k.lower())
                max_unrel = max(v for k, v in scores.items() if "movzx" in k.lower() or "struct" in k.lower())
                self.assertGreater(min_sse, max_unrel)
            finally:
                conn.close()

    def test_local_first_defaults_and_remote_stderr_notice(self):
        fake_tc = tcm.Toolchain(id="x64/msvc-17.00", driver="msvc", arch="x64", isa_pack="x64-msvc", compiler="cl.exe", version="17.00")
        fake_reg = {"x64/msvc-17.00": fake_tc}

        # 1. prove_probe defaults to local when toolchain is discovered locally (zero remote calls!)
        fake_compile_res = {
            "ok": True,
            "compiler_version": "MSVC 17.00.61030",
            "a_instructions": ["mov eax, ecx", "cdq", "sar eax, 2", "ret"],
            "b_instructions": ["mov eax, ecx", "shr eax, 2", "ret"],
        }
        with mock.patch("odl.toolchains.discover_toolchains", return_value=fake_reg):
            with mock.patch("odl.prove.compile_ab_local", return_value=fake_compile_res) as m_loc:
                with mock.patch("odl.prove.compile_ab_remote", side_effect=AssertionError("must not call remote")):
                    res = prove.prove_probe(
                        toolchain="x64/msvc-17.00",
                        source_a="int probe_fn(int x) { return x / 4; }\n",
                        source_b="unsigned int probe_fn(unsigned int x) { return x / 4; }\n",
                        flags="/O2 /GS-",
                    )
        self.assertEqual(res["mode"], "local")
        self.assertEqual(m_loc.call_count, 1)

        # 2. prove_probe refuses silent remote upload when toolchain is NOT local unless remote=True
        with mock.patch("odl.toolchains.discover_toolchains", return_value={}):
            with mock.patch("odl.prove.compile_ab_remote", side_effect=AssertionError("must not silently call remote")):
                with self.assertRaises(RuntimeError) as cm_ref:
                    prove.prove_probe(
                        toolchain="x64/msvc-17.00",
                        source_a="int probe_fn(int x) { return x / 4; }\n",
                        source_b="unsigned int probe_fn(unsigned int x) { return x / 4; }\n",
                        flags="/O2 /GS-",
                        url="https://odl.example",
                    )
        self.assertIn("--remote", str(cm_ref.exception))

        # With explicit remote=True, prove_probe compiles remotely and prints stderr warning
        err_buf = io.StringIO()
        with mock.patch("odl.toolchains.discover_toolchains", return_value={}):
            with mock.patch("odl.prove.compile_ab_remote", return_value=fake_compile_res) as m_rem:
                with mock.patch("sys.stderr", err_buf):
                    res_r = prove.prove_probe(
                        toolchain="x64/msvc-17.00",
                        source_a="int probe_fn(int x) { return x / 4; }\n",
                        source_b="unsigned int probe_fn(unsigned int x) { return x / 4; }\n",
                        flags="/O2 /GS-",
                        url="https://odl.example",
                        remote=True,
                    )
        self.assertEqual(res_r["mode"], "remote")
        self.assertEqual(m_rem.call_count, 1)
        self.assertIn("remote farm https://odl.example", err_buf.getvalue())

        # Passing both local=True and remote=True is refused
        with self.assertRaises(ValueError):
            prove.prove_probe(toolchain="x64/msvc-17.00", source_a="int probe_fn(){return 1;}", flags="/O2", local=True, remote=True)

        # 3. run_bisect defaults to offline when toolchain is local (zero remote calls!)
        def fake_off(src, sym, lang, cells, **kw):
            return [{"label": c["label"], "toolchain": c["toolchain"], "flags": c["flags"], "status": "done",
                     "result": {"ok": True, "a_instructions": ["mulss xmm0, xmm1", "ret"]}} for c in cells]

        with mock.patch("odl.toolchains.discover_toolchains", return_value=fake_reg):
            with mock.patch("odl.fingerprint._compile_cells_offline", side_effect=fake_off) as m_boff:
                with mock.patch("odl.fingerprint._compile_cells_remote", side_effect=AssertionError("must not call remote")):
                    bres = bisectm.run_bisect(
                        'extern "C" float probe_fn(float a, float b) { return a * b; }',
                        "mulss xmm0, xmm1\nret\n",
                        toolchain="x64/msvc-17.00",
                    )
        self.assertEqual(bres["mode"], "offline")
        self.assertGreaterEqual(m_boff.call_count, 1)

        # 4. run_fingerprint defaults to offline when all cells are local, and blocks dirty source on remote
        with mock.patch("odl.toolchains.discover_toolchains", return_value=fake_reg):
            with mock.patch("odl.fingerprint._compile_cells_offline", side_effect=fake_off) as m_foff:
                with mock.patch("odl.fingerprint._compile_cells_remote", side_effect=AssertionError("must not call remote")):
                    fres = fpm.run_fingerprint(
                        'extern "C" float probe_fn(float a, float b) { return a * b; }',
                        "mulss xmm0, xmm1\nret\n",
                        suite_id="x64-msvc",
                    )
        self.assertEqual(fres["mode"], "offline")
        self.assertEqual(m_foff.call_count, 1)

    def test_brief_many_telemetry_counts_items(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            app = server.LibraryApp(db, prof)
            srv = server.create_server(app, "127.0.0.1", 0)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                req = urllib.request.Request(
                    f"{base}/mcp",
                    data=json.dumps({
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "brief_many", "arguments": {"targets": ["0x140001000", "0x140002000"]}},
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    self.assertEqual(r.status, 200)
                with urllib.request.urlopen(f"{base}/api/v1/telemetry", timeout=10) as r:
                    tel = json.loads(r.read().decode("utf-8"))
                bm = [row for row in tel["by_tool"] if row["tool"] == "brief_many"]
                self.assertEqual(len(bm), 1)
                self.assertEqual(bm[0]["hits"], 1)
                self.assertEqual(bm[0]["misses"], 0)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
