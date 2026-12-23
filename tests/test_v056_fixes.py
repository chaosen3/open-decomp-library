"""Tests for v0.5.6 security & field fixes (ODL_GAPS.md):
- Never leak LIBRARY_API_KEY to ODL --url
- Parent-directory local toolchain discovery
- Explicit --remote opt-in on prove / bisect / fingerprint
- Truncation detection & 300-char --fix pre-submit validation in odl prove
- Memory-folded & moved-row commutative SSE swap detection (Python + JS parity)
- diagnostic-only tag backfill & surfacing in find_fix / MCP / CLI
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from odl import bisect as bisectm, cli, companion, diff, fingerprint as fpm, importers, isa, mcp_compact, profiles, prove, server, store, toolchains as tcm

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class V056FixesTests(unittest.TestCase):
    def test_library_api_key_is_never_sent_to_odl_url(self):
        captured_keys: list[str] = []

        def fake_query(feats, pack, url, key="", toolchain="", **kw):
            captured_keys.append(key)
            return {"ok": True, "results": []}, {"isa": pack.id, "symptoms": [], "patterns": [], "terms": []}

        with tempfile.TemporaryDirectory() as td:
            diff_p = pathlib.Path(td) / "d.txt"
            diff_p.write_text("! addps xmm0, xmm1 | addps xmm1, xmm0\n", encoding="utf-8")
            env_patch = {"LIBRARY_API_KEY": "secret_other_host_token", "ODL_API_KEY": ""}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                with mock.patch("odl.diff.query_library", side_effect=fake_query):
                    buf = io.StringIO()
                    with mock.patch("sys.stdout", buf):
                        rc = cli.main(["diff", "--isa", "x64-msvc", str(diff_p), "--query", "--url", "https://odl.example"])
                self.assertEqual(rc, 0)
                self.assertEqual(captured_keys, [""])

                # WatchSession must also ignore LIBRARY_API_KEY
                ws = companion.WatchSession([str(diff_p)], isa="x64-msvc", diff_file=str(diff_p), url="https://odl.example")
                self.assertEqual(ws.key, "")

    def test_parent_directory_toolchain_discovery(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td).resolve()
            ido = root / "toolchains" / "ido-5.3" / "cc"
            ido.parent.mkdir(parents=True, exist_ok=True)
            ido.write_text("#!/bin/sh\n", encoding="utf-8")
            sub = root / "work" / "1428b5920" / "sub"
            sub.mkdir(parents=True, exist_ok=True)
            old_cwd = os.getcwd()
            try:
                os.chdir(sub)
                reg = tcm.discover_toolchains()
                self.assertIn("mips/ido-5.3", reg)
                self.assertEqual(pathlib.Path(reg["mips/ido-5.3"].compiler).resolve(), ido.resolve())
            finally:
                os.chdir(old_cwd)

    def test_bisect_and_fingerprint_require_explicit_remote_when_compiler_missing(self):
        with mock.patch("odl.toolchains.discover_toolchains", return_value={}):
            with mock.patch("odl.fingerprint._compile_cells_remote", side_effect=AssertionError("must not call remote")):
                with self.assertRaises(RuntimeError) as cm_b:
                    bisectm.run_bisect(
                        'extern "C" float probe_fn(float a, float b) { return a * b; }',
                        "mulss xmm0, xmm1\nret\n",
                        toolchain="x64/msvc-17.00",
                    )
                self.assertIn("--remote", str(cm_b.exception))

                with self.assertRaises(RuntimeError) as cm_f:
                    fpm.run_fingerprint(
                        'extern "C" float probe_fn(float a, float b) { return a * b; }',
                        "mulss xmm0, xmm1\nret\n",
                        suite_id="x64-msvc",
                    )
                self.assertIn("--remote", str(cm_f.exception))

    def test_prove_truncation_reporting_and_local_fix_length_validation(self):
        pg_req = {
            "toolchain": "x64/msvc-17.00",
            "isa_pack": "x64-msvc",
            "symbol": "probe_fn",
            "probe": {
                "toolchain": "x64/msvc-17.00",
                "symbol": "probe_fn",
                "flags": "/O2 /GS-",
                "flags_b": "/O2 /GS-",
                "source_a": "int probe_fn(int x) { return x + 1; }\n",
                "source_b": "int probe_fn(int x) { return x + 2; }\n",
            },
        }
        same_200 = [f"add eax, {i}" for i in range(200)]
        # Diverged past cap: must report truncation instead of "compiled to identical assembly"
        with self.assertRaises(ValueError) as cm_tr:
            prove.build_probe_document(
                pg_req=pg_req,
                compile_res={
                    "ok": True,
                    "compiler_version": "17.00",
                    "asm_differs": True,
                    "a_instructions": same_200,
                    "b_instructions": list(same_200),
                    "a_count": 260,
                    "b_count": 260,
                    "a_truncated": True,
                    "b_truncated": True,
                },
            )
        self.assertIn("AFTER the 200-instruction preview cap", str(cm_tr.exception))
        self.assertIn("260", str(cm_tr.exception))

        # Local pre-submit check rejects >300 char --fix cleanly
        with self.assertRaises(ValueError) as cm_fix:
            prove.build_probe_document(
                pg_req=pg_req,
                compile_res={
                    "ok": True,
                    "compiler_version": "17.00",
                    "a_instructions": ["add eax, 1", "ret"],
                    "b_instructions": ["add eax, 2", "ret"],
                },
                fix="x" * 305,
            )
        self.assertIn("300 chars", str(cm_fix.exception))

    def test_memory_folded_and_moved_sse_swaps_python_and_js_parity(self):
        pack = isa.load_pack("x64-msvc")
        # 1. Memory-folded commutative SSE swap (0x1416d6580 cut-out pattern)
        mem_fold = "\n".join([
            "--- target",
            "+++ candidate",
            "-movaps xmm0, xmmword ptr [rcx]",
            "-mulps xmm0, xmm1",
            "+mulps xmm1, xmmword ptr [rcx]",
        ])
        r_mf = diff.analyse_diff(mem_fold, pack)
        self.assertIn("operand-order", r_mf["symptoms"])
        self.assertIn("sse-operand-swap", r_mf["patterns"])

        # 2. Moved-row swapped commutative SSE op (shifted by 1 row in aligned output)
        moved_sse = "\n".join([
            "--- target",
            "+++ candidate",
            "-movaps xmm2, xmm0",
            "-addps xmm0, xmm1",
            "+addps xmm1, xmm0",
            "+movaps xmm2, xmm1",
        ])
        r_mv = diff.analyse_diff(moved_sse, pack)
        self.assertIn("operand-order", r_mv["symptoms"])
        self.assertIn("sse-operand-swap", r_mv["patterns"])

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
                input=json.dumps({"pack": x64_raw, "diffs": [mem_fold, moved_sse]}),
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            out = json.loads(run.stdout)
            self.assertIn("operand-order", out[0]["s"])
            self.assertIn("sse-operand-swap", out[0]["p"])
            self.assertIn("operand-order", out[1]["s"])
            self.assertIn("sse-operand-swap", out[1]["p"])

    def test_diagnostic_only_tag_backfill_and_surfacing(self):
        with tempfile.TemporaryDirectory() as td:
            db = pathlib.Path(td) / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            conn = store.connect(db)
            try:
                store.init_db(conn, prof)
                m = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="seed", is_admin=True, model="seed", harness="test")
                probe_p = REPO_ROOT / "probes/x64-msvc-17.00/msvc17_dead_init_swaps_sse_registers.json"
                importers.seed_synthetic_probes(conn, prof, probe_p, actor)
                conn.commit()
                cid = conn.execute(
                    "SELECT claim_id FROM claim_labels WHERE team='seed' AND label='msvc17_dead_init_swaps_sse_registers'"
                ).fetchone()[0]
                # Simulate pre-v0.5.6 DB missing the tag, then re-seed and verify backfill
                conn.execute("DELETE FROM claim_tags WHERE claim_id = ? AND tag = 'diagnostic-only'", (cid,))
                conn.commit()
                importers.seed_synthetic_probes(conn, prof, probe_p, actor)
                conn.commit()

                rep = store.find_fix_report(conn, {"symptoms": ["operand-order"], "toolchain": "x64/msvc-17.00"})
                self.assertGreaterEqual(len(rep["results"]), 1)
                top = rep["results"][0]
                self.assertIn("diagnostic-only", top["tags"])
                self.assertIn("diagnostic only", top["why"])
                short = mcp_compact.compact("find_fix", {}, rep)
                self.assertTrue(short["results"][0].get("diagnostic_only"))
            finally:
                conn.close()

    def test_v057_destructive_copy_comm_swap_fingerprint_cli_and_local_truncation(self):
        # 1. Exact L0272 destructive copy+comm-op pattern (Python + JS parity)
        pack = isa.load_pack("x64-msvc")
        l0272_a = [
            "movaps xmm2, xmmword ptr [rdx+32]", "movaps xmm3, xmmword ptr [rdx]",
            "minps xmm2, xmmword ptr [rdx+48]", "maxps xmm3, xmmword ptr [rdx+16]",
            "movaps xmm0, xmm2", "movaps xmm1, xmm3",
            "subps xmm1, xmm2", "addps xmm0, xmm3", "subps xmm2, xmm3",
            "movaps xmmword ptr [rcx], xmm0", "movaps xmmword ptr [rcx+16], xmm1",
            "movaps xmmword ptr [rcx+32], xmm2", "ret 0",
        ]
        l0272_b = [
            "movaps xmm3, xmmword ptr [rdx]", "movaps xmm2, xmmword ptr [rdx+32]",
            "maxps xmm3, xmmword ptr [rdx+16]", "minps xmm2, xmmword ptr [rdx+48]",
            "movaps xmm0, xmm3", "movaps xmm1, xmm3",
            "addps xmm0, xmm2", "subps xmm1, xmm2", "subps xmm2, xmm3",
            "movaps xmmword ptr [rcx], xmm0", "movaps xmmword ptr [rcx+16], xmm1",
            "movaps xmmword ptr [rcx+32], xmm2", "ret 0",
        ]
        from odl import playground as pgm
        ana = pgm.analyze_playground_asm("x64-msvc", l0272_a, l0272_b)
        self.assertIn("operand-order", ana["symptoms"])
        self.assertIn("sse-operand-swap", ana["patterns"])

        # JS parity via Node
        if shutil.which("node"):
            aligned_txt = "\n".join(
                f"{'!' if r['kind'] != 'same' else ' '} {r['a']} | {r['b']}"
                for r in pgm.align_asm_diff(l0272_a, l0272_b)["rows"]
            )
            app_packs = server.LibraryApp.build_isa_packs_json(None)
            packs = app_packs.get("packs", app_packs)
            x64_raw = packs["x64-msvc"] if isinstance(packs, dict) else next(p for p in packs if p["id"] == "x64-msvc")
            js = (
                "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                "const p=m.hydratePack(i.pack);const r=m.analyseDiff(i.diff,p);"
                "console.log(JSON.stringify({s:r.symptoms,p:r.patterns}));"
            )
            run = subprocess.run(
                ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
                input=json.dumps({"pack": x64_raw, "diff": aligned_txt}),
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            out = json.loads(run.stdout)
            self.assertIn("operand-order", out["s"])
            self.assertIn("sse-operand-swap", out["p"])

        # 2. odl fingerprint prints clean single-line error (no Python traceback) when missing local toolchain
        with tempfile.TemporaryDirectory() as td:
            src_p = pathlib.Path(td) / "s.cpp"
            tgt_p = pathlib.Path(td) / "t.asm"
            src_p.write_text('extern "C" float probe_fn(float a, float b) { return a * b; }\n', encoding="utf-8")
            tgt_p.write_text("mulss xmm0, xmm1\nret\n", encoding="utf-8")
            err_buf = io.StringIO()
            with mock.patch("odl.toolchains.discover_toolchains", return_value={}):
                with mock.patch("sys.stderr", err_buf):
                    rc = cli.main(["fingerprint", str(src_p), "--target", str(tgt_p), "--suite", "x64-msvc"])
            self.assertEqual(rc, 1)
            self.assertIn("fingerprint error:", err_buf.getvalue())
            self.assertIn("--remote", err_buf.getvalue())
            self.assertNotIn("Traceback", err_buf.getvalue())

        # 3. Local truncation error must NOT advise "or compile locally"
        pg_req = {
            "toolchain": "x64/msvc-17.00", "isa_pack": "x64-msvc", "symbol": "probe_fn",
            "probe": {"toolchain": "x64/msvc-17.00", "symbol": "probe_fn", "flags": "/O2", "flags_b": "/O2",
                      "source_a": "int probe_fn(int x){return x+1;}\n", "source_b": "int probe_fn(int x){return x+2;}\n"},
        }
        same_200 = [f"add eax, {i}" for i in range(200)]
        with self.assertRaises(ValueError) as cm_loc:
            prove.build_probe_document(
                pg_req=pg_req,
                compile_res={"ok": True, "compiler_version": "17.00", "asm_differs": True,
                             "a_instructions": same_200, "b_instructions": list(same_200),
                             "a_count": 2100, "b_count": 2100, "a_truncated": True, "b_truncated": True},
                mode="local",
            )
        self.assertNotIn("compile locally", str(cm_loc.exception))
        self.assertIn("shorten the probe", str(cm_loc.exception))


if __name__ == "__main__":
    unittest.main()
