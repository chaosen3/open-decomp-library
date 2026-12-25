import ast
import json
import pathlib
import tempfile
import threading
import unittest

from odl import checker, compiler_worker, probe, profiles, server, store, toolchains


class SandboxAndAirgappedSpoolTests(unittest.TestCase):
    def test_compiler_worker_has_zero_network_imports(self):
        src = (pathlib.Path(__file__).resolve().parent.parent / "odl" / "compiler_worker.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = {"socket", "urllib", "http", "ssl", "ftplib", "smtplib", "requests", "httpx"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden, set(), f"compiler_worker must never import network modules: {imported & forbidden}")

    def test_probe_sandbox_blocks_arbitrary_includes_directives_and_unsafe_flags(self):
        bad_sources = [
            '#include "/etc/passwd"\nint f(int x) { return x; }\n',
            '#include <stdio.h>\nint f(int x) { return x; }\n',
            '#include <../etc/shadow>\nint f(int x) { return x; }\n',
            '#include_next <stdint.h>\nint f(int x) { return x; }\n',
            '#embed "/etc/passwd"\nint f(int x) { return x; }\n',
            '#line 1 "/etc/passwd"\nint f(int x) { return x; }\n',
            '#pragma comment(lib, "evil.lib")\nint f(int x) { return x; }\n',
        ]
        for s in bad_sources:
            with self.assertRaises(probe.ProbeError, msg=f"should block source: {s!r}"):
                probe.validate_probe_source(s)

        # Safe allowlisted headers still pass
        probe.validate_probe_source("#include <intrin.h>\n#include <xmmintrin.h>\nint f(int x){return x;}\n")

        bad_flags = [
            ("x64/gcc", "-O2 -fplugin=/tmp/evil.so"),
            ("x64/gcc", "-O2 -wrapper /bin/sh"),
            ("x64/gcc", "-O2 -specs=/etc/passwd"),
            ("x64/gcc", "-O2 -B /tmp"),
            ("x64/gcc", "-O2 -o /tmp/pwn"),
            ("x64/gcc", "-O2 @/etc/passwd"),
            ("x64/gcc", "-O2 -I /etc"),
            ("x64/clang", "-O2 -Xclang -load"),
            ("x64/msvc-17.00", "/O2 /FI/etc/passwd"),
            ("x64/msvc-17.00", "/O2 /Fo/tmp/x.obj"),
            ("arm/gcc", "-O2 `id`"),
        ]
        for tc, fl in bad_flags:
            with self.assertRaises(probe.ProbeError, msg=f"should block {tc} flags {fl!r}"):
                probe.validate_probe_flags(fl, tc)

        # Store submission gate rejects malicious probes before SQLite write
        with tempfile.TemporaryDirectory() as td:
            prof = profiles.load_profile("commons")
            conn = store.connect(pathlib.Path(td) / "odl.sqlite3")
            try:
                store.init_db(conn, prof)
                m = store.ensure_member(conn, "tester", trusted=True)
                actor = store.Actor(member_id=m["id"], login="tester")
                with self.assertRaises(store.StoreError):
                    store.post_claim(conn, prof, actor, {
                        "title": "Malicious include probe",
                        "body": "Attempts to read host files via include.",
                        "kind": "measured",
                        "isa_pack": "x64-gcc",
                        "sections": ["x64/gcc"],
                        "probe": {
                            "mode": "synthetic",
                            "toolchain": "x64/gcc",
                            "flags": "-O2",
                            "symbol": "f",
                            "source_a": '#include "/etc/passwd"\nint f(int x){return x;}\n',
                            "source_b": "int f(int x){return x+1;}\n",
                            "expect": {"asm_differs": True},
                        },
                    })
            finally:
                conn.close()

    def test_airgapped_relay_and_offline_worker_spool_roundtrip(self):
        reg = toolchains.discover_toolchains()
        tc = toolchains.resolve_toolchain("x64/msvc-17.00", reg) or toolchains.resolve_toolchain("x64/gcc", reg)
        if tc is None:
            self.skipTest("no local MSVC or GCC compiler available for spool roundtrip")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            spool = root / "spool"
            db_path = root / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            conn = store.connect(db_path)
            try:
                store.init_db(conn, prof)
                m = store.ensure_member(conn, "author", trusted=True, is_admin=True)
                actor = store.Actor(member_id=m["id"], login="author", is_admin=True)
                is_msvc = tc.driver == "msvc"
                store.post_claim(conn, prof, actor, {
                    "title": "Air-gapped spool test probe",
                    "body": "Tests relay -> offline compiler worker -> post_check via shared spool.",
                    "kind": "measured",
                    "isa_pack": "x64-msvc" if is_msvc else "x64-gcc",
                    "sections": [tc.id],
                    "probe": {
                        "mode": "synthetic",
                        "toolchain": tc.id,
                        "flags": "/O2 /GS-" if is_msvc else "-O2",
                        "symbol": "shift_test",
                        "source_a": "int shift_test(int x) { return x >> 2; }\n",
                        "source_b": "unsigned int shift_test(unsigned int x) { return x >> 2; }\n",
                        "expect": {"asm_differs": True, "a_contains": ["^sar"]},
                    },
                })
                raw_key, _ = store.create_api_key(conn, "author", label="relay", is_checker=True)
                conn.commit()
            finally:
                conn.close()

            app = server.LibraryApp(db_path, prof)
            httpd = server.create_server(app, "127.0.0.1", 0)
            port = httpd.server_address[1]
            t_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
            t_srv.start()
            try:
                # 1. Multi-worker spool: advertise a dummy 'linux' worker + real 'win' worker simultaneously
                compiler_worker.write_capabilities(spool, {}, worker_id="linux")
                compiler_worker.write_capabilities(spool, {tc.id: tc}, worker_id="win")
                stop_ev = threading.Event()

                def worker_bg():
                    while not stop_ev.is_set():
                        if compiler_worker.run_worker_once(spool, {tc.id: tc}, worker_id="win", out=lambda *a, **k: None) > 0:
                            break
                        stop_ev.wait(0.05)

                t_wrk = threading.Thread(target=worker_bg, daemon=True)
                t_wrk.start()

                # 2. Network-only relay dispatches via /spool and posts the verdict back to ODL
                res = checker.run_relay_once(
                    f"http://127.0.0.1:{port}", raw_key, spool, job_timeout=20.0, out=lambda *a, **k: None
                )
                stop_ev.set()
                t_wrk.join(timeout=5)
                self.assertEqual(res["checked"], 1)
                self.assertEqual(res["passed"], 1)
                self.assertEqual(res["failed"], 0)
                conn = store.connect(db_path)
                try:
                    cid = conn.execute("SELECT id FROM claims").fetchone()[0]
                    self.assertIs(store.get_claim(conn, cid)["latest_machine_check"]["verdicts"]["tells_apart"], True)
                finally:
                    conn.close()
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
