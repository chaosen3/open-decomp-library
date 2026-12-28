"""Tests for Track 4: One-Command Probe Authoring (`odl prove`)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import threading
import unittest
from unittest import mock

from odl import checker, cli, probe, profiles, prove, server, store, toolchains, web_auth


class _FakeResp:
    def __init__(self, obj: dict):
        self._data = json.dumps(obj).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ProveProbeTests(unittest.TestCase):
    def test_synthesize_and_build_valid_probe_doc_and_reject_identical(self):
        pg_req = {
            "toolchain": "x64/msvc-17.00",
            "isa_pack": "x64-msvc",
            "symbol": "probe_fn",
            "probe": {
                "toolchain": "x64/msvc-17.00",
                "symbol": "probe_fn",
                "flags": "/O2 /GS-",
                "flags_b": "/O2 /GS-",
                "source_a": "int probe_fn(int x) { return x / 4; }\n",
                "source_b": "unsigned int probe_fn(unsigned int x) { return x / 4; }\n",
            },
        }
        res_ok = {
            "ok": True,
            "compiler_version": "MSVC 17.00.61030",
            "a_instructions": ["mov eax, ecx", "cdq", "and edx, 3", "add eax, edx", "sar eax, 2", "ret"],
            "b_instructions": ["mov eax, ecx", "shr eax, 2", "ret"],
        }
        doc, meta = prove.build_probe_document(
            pg_req=pg_req,
            compile_res=res_ok,
            title="Signed x / 4 emits cdq+sar while unsigned x / 4 emits shr",
            fix="Use unsigned integer type when disassembly shows shr without cdq bias.",
        )
        probe.validate_probe_doc(doc)
        self.assertEqual(doc["schema"], "odl.probe.v1")
        self.assertEqual(doc["isa"], "x64-msvc")
        self.assertTrue(doc["probe"]["expect"]["asm_differs"])
        self.assertIn(r"\bcdq\b", doc["probe"]["expect"]["a_contains"])
        self.assertIn(r"\bshr\b", doc["probe"]["expect"]["b_contains"])
        self.assertTrue(meta["passes"])
        self.assertEqual(meta["passes"][0]["family"], "msvc")

        # Identical A and B assembly must be rejected
        res_same = dict(res_ok, b_instructions=list(res_ok["a_instructions"]))
        with self.assertRaises(ValueError):
            prove.build_probe_document(pg_req=pg_req, compile_res=res_same)

    def test_remote_prove_writes_json_and_submits_to_live_server(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            db_path = root / "odl.sqlite3"
            prof = profiles.load_profile("commons")
            conn = store.connect(db_path)
            try:
                store.init_db(conn, prof)
                store.ensure_member(conn, "author", trusted=True, is_admin=True)
                api_key, _ = store.create_api_key(conn, "author", label="prove-test")
                conn.commit()
            finally:
                conn.close()

            auth_cfg = web_auth.AuthConfig(dev_login_requested=True, open_membership=True)
            app = server.LibraryApp(db_path, prof, auth_cfg=auth_cfg)
            httpd = server.create_server(app, "127.0.0.1", 0)
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                # Mock only playground_compile/job while letting post_claim hit our real live server!
                import urllib.request as ur

                def hybrid_opener(req, timeout=20):
                    if req.full_url.endswith("/api/v1/playground_compile"):
                        return _FakeResp({
                            "ok": True,
                            "job": {
                                "id": "pg_mock1",
                                "status": "done",
                                "result": {
                                    "ok": True,
                                    "compiler_version": "MWCC 2.4.7",
                                    "a_instructions": ["fmadds f1, f1, f2, f3", "blr"],
                                    "b_instructions": ["fmuls f1, f1, f2", "fadds f1, f1, f3", "blr"],
                                },
                            },
                        })
                    return ur.urlopen(req, timeout=timeout)

                out_json = root / "out_probe.json"
                res = prove.prove_probe(
                    toolchain="ppc/mwcc-2.4.7",
                    source_a="float probe_fn(float a, float b, float c) { return a * b + c; }\n",
                    flags="-O4,p -fp hard -fp_contract on",
                    flags_b="-O4,p -fp hard -fp_contract off",
                    title="CodeWarrior -fp_contract on fuses a*b+c into fmadds",
                    fix="Toggle -fp_contract on/off to match fmadds vs fmuls+fadds.",
                    url=base,
                    out_path=out_json,
                    submit=True,
                    api_key=api_key,
                    opener=hybrid_opener,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(out_json.is_file())
                written = json.loads(out_json.read_text(encoding="utf-8"))
                probe.validate_probe_doc(written)
                self.assertEqual(written["isa"], "ppc-mwcc")
                self.assertIn(r"\bfmadds\b", written["probe"]["expect"]["a_contains"])
                self.assertTrue(res["submitted"]["ok"])
                self.assertEqual(res["submitted"]["claim"]["id"], "L0001")
                report = prove.format_prove_report(res)
                self.assertIn("PROVEN CLEAN-ROOM SYNTHETIC PROBE", report)
                self.assertIn("L0001", report)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_prove_blocks_dirty_content_and_bad_flags(self):
        # Unsafe compiler flag rejected before any network or compile call
        with self.assertRaises(Exception):
            prove.prove_probe(
                toolchain="x64/gcc",
                source_a="int probe_fn(int x) { return x + 1; }\n",
                flags="-O2 -fplugin=/tmp/evil.so",
                local=True,
            )
        # CLI parser accepts odl prove arguments cleanly
        rc = cli.main(["prove", "--toolchain", "x64/gcc", "--source-a", "int probe_fn(int x){return x;}", "--flags", "-O2 -fplugin=/tmp/evil.so", "--local"])
        self.assertEqual(rc, 1)


# A stand-in for cl.exe, run by this Python as the toolchain's wrapper. One instruction per statement of the function.
# Casts and `const` cost nothing, /Od adds a nop, `repeat_N(x)` is N rows, and label numbers depend on the file.
# `handler_N` is a catch block, listed after the function. `char b[8]` gets the next stack offset, `take(b)` uses it, and `done:` places the label that `if` jumps to.
FAKE_CL = r"""
import re, sys
out = next(a[3:] for a in sys.argv[1:] if a.startswith("/Fa"))
src = open(sys.argv[-1], encoding="utf-8").read()
if "broken" in src:
    sys.exit("error C2065: undeclared identifier")
name = re.search(r"(\w+)\(", src).group(1)
label = "$LN%d@%s" % (len(src), name)
rows = ["nop"] if "/Od" in sys.argv else []
handler = ""
equates, offset = [], 32
for st in re.sub(r"\(int\)|const ", "", src[src.index("{") + 1:src.rindex("}")]).split(";"):
    st = st.strip()
    if st.startswith("done:"):
        rows.append(label + ":")
        st = st[5:].strip()
    buf = re.match(r"char (\w+)\[(\d+)\]", st)
    use = re.match(r"take\((\w+)\)", st)
    rep = re.match(r"repeat_(\d+)", st)
    if st.startswith("handler_"):
        handler = "%s$catch$0 PROC\n\tmov eax, %s\n%s$catch$0 ENDP\n" % (name, st[8:], name)
    elif rep:
        rows += ["inc eax"] * int(rep.group(1))
    elif buf:
        equates.append("%s$ = %d" % (buf.group(1), offset))
        offset += int(buf.group(2))
    elif use:
        rows += ["lea rcx, QWORD PTR %s$[rsp]" % use.group(1), "call take"]
    elif st.startswith("if"):
        rows += ["jle SHORT " + label]
    elif st:
        rows += ["mov eax, " + st.replace(" ", "")]
if "empty" not in src:
    rows.append("ret 0")
with open(out, "w", encoding="utf-8") as f:
    f.write("\n".join(equates) + "\n%s PROC\n%s\n%s ENDP\n" % (name, "\n".join("\t" + r for r in rows), name))
    f.write(handler)
"""


class NoEffectTests(unittest.TestCase):
    TC = "x64/msvc-17.00"
    A = "int probe_fn(int x) { return x + 1; }\n"
    CAST = "int probe_fn(int x) { return (int)x + 1; }\n"
    OTHER = "int probe_fn(int x) { return x + 2; }\n"

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        fake = self.root / "fake_cl.py"
        fake.write_text(FAKE_CL, encoding="utf-8")
        self.config = self.root / "toolchains.json"
        self.config.write_text(json.dumps({"toolchains": [{
            "id": self.TC, "driver": "msvc", "arch": "x64", "isa_pack": "x64-msvc", "version": "17.00.0",
            "wrapper": [sys.executable, "-s", "-B"], "compiler": str(fake),
        }]}), encoding="utf-8")
        self.registry = toolchains.load_config_file(self.config)

    def _prove(self, source_a, source_b="", **kw):
        kw.setdefault("no_effect", True)
        return prove.prove_probe(toolchain=self.TC, source_a=source_a, source_b=source_b, flags=kw.pop("flags", "/O2"),
                                 local=True, toolchains_config=str(self.config), **kw)

    def _cli(self, source_a, source_b, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["prove", "--toolchain", self.TC, "--source-a", source_a, "--source-b", source_b, "--flags", "/O2",
                           "--local", "--toolchains", str(self.config), *extra])
        return rc, out.getvalue(), err.getvalue()

    def test_cli_writes_a_document_the_checker_passes_and_fails_once_b_differs(self):
        path = self.root / "null.json"
        rc, out, err = self._cli(self.A, self.CAST, "--no-effect", "--out", str(path))
        self.assertEqual(rc, 0, err)
        self.assertIn("Both sides compile to the same 2 instructions.", out)
        self.assertNotIn("ASM diff", out)
        self.assertNotIn("Diff:", out)

        doc = json.loads(path.read_text(encoding="utf-8"))
        probe.validate_probe_doc(doc)
        expect = doc["probe"]["expect"]
        self.assertEqual((expect["asm_differs"], expect["asm_same"]), (False, True))
        self.assertIn("same 2 instructions", expect["summary"])
        for text in (expect["summary"], out):
            self.assertIn("The first value of a variable the function uses is not compared.", text)
        self.assertIn("named data", prove.not_compared("x86/borland-5.02"))
        self.assertEqual((doc["symptoms"], doc["patterns"], doc["tags"]), ([], [], ["null-result"]))
        run = probe.verify_probe(doc, self.registry)
        self.assertTrue(run.ok, run.error)
        self.assertEqual([c.name for c in run.checks], ["asm_same"])

        doc["probe"]["source_b"] = self.OTHER
        run = probe.verify_probe(doc, self.registry)
        self.assertFalse(run.ok)
        self.assertEqual(run.error, "")

    def test_flag_only_null_result(self):
        doc = self._prove(self.A, flags="/O2", flags_b="/O2 /GS-")["document"]
        self.assertEqual(doc["probe"]["flags_b"], "/O2 /GS-")
        self.assertIn("has no effect", doc["title"])
        self.assertIn("/GS-", doc["probe"]["expect"]["summary"])
        self.assertTrue(probe.verify_probe(doc, self.registry).ok)
        with self.assertRaisesRegex(ValueError, "different code"):
            self._prove(self.A, flags="/O2", flags_b="/Od")

    def test_label_numbers_do_not_count(self):
        a, b = (f"int probe_fn(int x) {{ if (x) goto done; x; done: return {c}x; }}\n" for c in ("", "(int)"))
        res = self._prove(a, b)
        self.assertEqual(res["meta"]["diff_rows"], 0)
        self.assertTrue(probe.verify_probe(res["document"], self.registry).ok)

    def test_named_tags_are_kept_and_no_pass_is_blamed(self):
        res = self._prove(self.A, self.CAST, add_tags=["register-swap"], title="A cast does not change register allocation or inlining")
        self.assertEqual(res["document"]["symptoms"], ["register-swap"])
        self.assertEqual((res["meta"]["detected_symptoms"], res["meta"]["passes"]), ([], []))
        with self.assertRaisesRegex(ValueError, "not detected"):
            self._prove(self.A, self.CAST, drop_tags=["register-swap"])

    def test_tags_found_in_equal_code_are_not_recorded(self):
        found = {"symptoms": ["register-swap"], "patterns": []}
        with mock.patch.object(prove.pgm, "analyze_playground_asm", return_value=found):
            self.assertEqual(self._prove(self.A, self.OTHER, no_effect=False)["document"]["symptoms"], ["register-swap"])
            self.assertEqual(self._prove(self.A, self.CAST)["document"]["symptoms"], [])

    def test_own_title_and_fix_are_kept(self):
        doc = self._prove(self.A, self.CAST, title="A cast on a sum costs nothing", fix="Leave the cast alone.")["document"]
        self.assertEqual((doc["title"], doc["fix"]), ("A cast on a sum costs nothing", "Leave the cast alone."))

    def _null_doc(self, a, b):
        """A null-result document written by hand, as if --no-effect had accepted the pair."""
        doc = self._prove(self.A, self.CAST)["document"]
        doc["probe"].update(source_a=a, source_b=b)
        return doc

    def test_code_that_differs_behind_equal_instructions_is_refused_and_fails_verification(self):
        for name, a, b in (
            ("stack offsets", "void probe_fn() { char a[8]; char b[24]; take(a); take(b); }\n",
             "void probe_fn() { char a[24]; char b[8]; take(a); take(b); }\n"),
            ("jump target", "int probe_fn(int x) { if (x) goto done; x; done: x; return x; }\n",
             "int probe_fn(int x) { if (x) goto done; x; x; done: return x; }\n"),
            ("catch block", "int probe_fn(int x) { handler_0; return x; }\n", "int probe_fn(int x) { handler_1; return x; }\n"),
            ("name case", "int probe_fn(int x) { return Foo; }\n", "int probe_fn(int x) { return foo; }\n"),
        ):
            with self.subTest(name):
                rc, _out, err = self._cli(a, b, "--no-effect")
                self.assertEqual(rc, 1)
                self.assertIn("instructions shown read the same", err)
                self.assertNotIn("Leave out --no-effect", err)
                run = probe.verify_probe(self._null_doc(a, b), self.registry)
                self.assertEqual((run.ok, run.error, run.asm_differs), (False, "", False))
                rc, _out, err = self._cli(a, b)
                self.assertEqual(rc, 1)
                self.assertNotIn("--no-effect", err)

    def test_renamed_local_is_the_same_code(self):
        res = self._prove("void probe_fn() { char a[8]; take(a); }\n", "void probe_fn() { char other[8]; take(other); }\n")
        self.assertEqual(res["meta"]["diff_rows"], 0)
        self.assertTrue(probe.verify_probe(res["document"], self.registry).ok)

    def test_cli_refusals_write_nothing(self):
        def fn(body):
            return f"int probe_fn(int x) {{ {body} }}\n"

        long_a, long_b = fn("return " + "v" * 200 + "1;"), fn("return " + "v" * 200 + "2;")
        for name, a, b, words in (
            ("differ", self.A, self.OTHER, "different code"),
            ("extra row", self.A, fn("x; return x + 1;"), "different code"),
            ("side a broken", fn("return broken;"), self.A, "compilation failed"),
            ("side b broken", self.A, fn("return broken;"), "compilation failed"),
            ("no such function", self.A, "int elsewhere(int x) { return x + 1; }\n", "not found"),
            ("no instructions", "int probe_fn(int empty) { }\n", "int probe_fn(const int empty) { }\n", "empty instruction list"),
            ("rows cut", fn("repeat_2100(x);"), fn("repeat_2100((int)x);"), "cut short"),
            ("end of a long line", long_a, long_b, "the end of a long line"),
            ("same source and flags", self.A, self.A, "must differ in either source or compiler flags"),
        ):
            with self.subTest(name):
                path = self.root / "refused.json"
                rc, out, err = self._cli(a, b, "--no-effect", "--out", str(path))
                self.assertEqual((rc, out), (1, ""))
                self.assertIn(words, err)
                self.assertFalse(path.exists())

    def test_listing_shorter_than_its_count_is_refused(self):
        # The job store keeps 200 rows while the worker calls a listing complete up to 500.
        rows = ["inc eax"] * 200
        res = {"ok": True, "asm_differs": False, "asm_same": True, "a_instructions": rows, "b_instructions": rows,
               "a_count": 250, "b_count": 250, "a_truncated": False, "b_truncated": False}
        with self.assertRaisesRegex(ValueError, "A=200 of 250.*compile locally"):
            prove.check_no_effect(res, mode="remote")
        prove.check_no_effect(dict(res, a_count=200, b_count=200))

    def test_result_that_does_not_measure_same_code_is_refused(self):
        # A farm worker older than this rule reports the instructions only.
        res = {"asm_differs": False, "a_instructions": ["ret 0"], "b_instructions": ["ret 0"]}
        with self.assertRaisesRegex(ValueError, "compile locally"):
            prove.check_no_effect(res, mode="remote")
        prove.check_no_effect({**res, "asm_same": True}, mode="remote")
        # A difference that shows is named as one, whatever the worker measured.
        with self.assertRaisesRegex(ValueError, "different code .1 differing rows"):
            prove.check_no_effect({**res, "b_instructions": ["ret 4"], "asm_differs": True}, mode="remote")

    def test_advice_without_the_flag_is_one_that_works(self):
        res = {"ok": True, "asm_differs": False, "a_instructions": ["ret 0"], "b_instructions": ["ret 0"]}
        req = prove.pgm.validate_playground_request({"toolchain": self.TC, "symbol": "probe_fn", "flags": "/O2",
                                                     "source_a": self.A, "source_b": self.CAST})
        for extra, words in (({}, "pass --no-effect and --local to"), ({"asm_same": True}, "pass --no-effect to")):
            with self.assertRaisesRegex(ValueError, words):
                prove.build_probe_document(pg_req=req, compile_res={**res, **extra}, mode="remote")

    def test_own_expectations_are_checked_and_written(self):
        res = self._prove(self.A, self.OTHER, no_effect=False)
        self.assertEqual("only shows that A and B differ" in prove.format_prove_report(res), not res["meta"]["says_how"])
        ours, theirs = (next(r[k] for r in res["meta"]["diff"]["rows"] if r["kind"] != "same" and r[k]) for k in "ab")
        good = {"a_contains": ["^" + re.escape(ours) + "$"], "b_contains": ["^" + re.escape(theirs) + "$"]}
        res = self._prove(self.A, self.OTHER, no_effect=False, expect=json.dumps(good))
        got = res["document"]["probe"]["expect"]
        self.assertEqual({k: got[k] for k in ("asm_differs", "a_contains", "b_contains")}, {"asm_differs": True, **good})
        self.assertTrue(res["meta"]["says_how"] and got["summary"].startswith("Checked: a_contains"))
        self.assertTrue(probe.verify_probe(res["document"], self.registry).ok)
        for bad, words in ((json.dumps({"a_contains": ["^no such row$"]}), "does not hold"), ("{}", "names nothing"), ("not json", "neither a JSON object"), ('["x"]', "must be an object"),
                           ('{"a_contians": ["x"]}', "a_contians"), (json.dumps({"a_contains": ["ret"], "b_contains": ["ret"]}), "names nothing")):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, words):
                self._prove(self.A, self.OTHER, no_effect=False, expect=bad)
        with self.assertRaisesRegex(ValueError, "leave out --expect"):
            self._prove(self.A, self.CAST, expect=json.dumps(good))

    def test_the_report_names_a_test_that_proves_little(self):
        res = self._prove(self.A, self.OTHER, no_effect=False)
        res["meta"]["says_how"] = False
        self.assertIn("It would pass for any difference", prove.format_prove_report(res))
        res["meta"]["says_how"] = True
        self.assertNotIn("NOTE:", prove.format_prove_report(res))

    def test_rows_that_only_read_differently_are_no_difference(self):
        req = prove.pgm.validate_playground_request({"toolchain": self.TC, "symbol": "probe_fn", "flags": "/O2",
                                                     "source_a": self.A, "source_b": self.CAST})
        res = {"ok": True, "asm_differs": True, "a_instructions": ["cmp byte ptr _x$[esp-4], -1"], "b_instructions": ["cmp byte ptr _x$[esp-4], 255"]}
        with self.assertRaisesRegex(ValueError, "compile to the same code.*--no-effect"):
            prove.build_probe_document(pg_req=req, compile_res={**res, "asm_same": True}, mode="remote")
        for older in ({}, {"asm_same": False}):      # a worker that does not say so, or found a difference
            doc, _meta = prove.build_probe_document(pg_req=req, compile_res={**res, **older}, mode="remote")
            self.assertTrue(doc["probe"]["expect"]["asm_differs"])

    def test_name_of_a_lambda_is_not_called_a_different_instruction(self):
        a, b = ([f"call ??r<lambda_{h}>@@qebahh@z", "ret 0"] for h in ("67ab", "d80f"))
        with self.assertRaisesRegex(ValueError, "a name the compiler makes up"):
            prove.check_no_effect({"asm_same": False, "asm_differs": True, "a_instructions": a, "b_instructions": b})

    def test_without_the_flag_identical_code_is_refused_and_the_flag_named(self):
        rc, _out, err = self._cli(self.A, self.CAST)
        self.assertEqual(rc, 1)
        self.assertIn("identical assembly", err)
        self.assertIn("--no-effect", err)
        res = self._prove(self.A, self.OTHER, no_effect=False)
        self.assertTrue(res["document"]["probe"]["expect"]["asm_differs"])
        self.assertNotIn("tags", res["document"])
        self.assertIn("Aligned A vs B ASM diff", prove.format_prove_report(res))

    def test_submit_posts_a_null_result_the_checker_confirms(self):
        db_path = self.root / "odl.sqlite3"
        prof = profiles.load_profile("commons")
        conn = store.connect(db_path)
        try:
            store.init_db(conn, prof)
            store.ensure_member(conn, "author", trusted=True, is_admin=True)
            api_key, _ = store.create_api_key(conn, "author", label="prove-test")
            check_key, _ = store.create_api_key(conn, "author", label="checker", is_checker=True)
            conn.commit()
        finally:
            conn.close()
        app = server.LibraryApp(db_path, prof, auth_cfg=web_auth.AuthConfig(dev_login_requested=True, open_membership=True))
        httpd = server.create_server(app, "127.0.0.1", 0)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            submit = ("--no-effect", "--submit", "--url", base, "--model", "test-model")
            with mock.patch.dict(os.environ, {"ODL_API_KEY": ""}):
                rc, _out, err = self._cli(self.A, self.CAST, *submit)
            self.assertEqual(rc, 1)
            self.assertIn("ODL_API_KEY is required", err)
            with mock.patch.dict(os.environ, {"ODL_API_KEY": api_key}):
                rc, _out, _err = self._cli(self.A, self.OTHER, *submit)
                self.assertEqual(rc, 1)
                rc, out, err = self._cli(self.A, self.CAST, *submit)
            self.assertEqual(rc, 0, err)
            self.assertIn("L0001", out)     # the refused run posted nothing
            conn = store.connect(db_path)
            try:
                tags = {r[0] for r in conn.execute("SELECT tag FROM claim_tags WHERE claim_id = 'L0001'")}
                row = conn.execute("SELECT symptoms, patterns FROM claims WHERE id = 'L0001'").fetchone()
            finally:
                conn.close()
            self.assertLessEqual({"null-result", "odl-prove"}, tags)
            self.assertEqual((json.loads(row[0]), json.loads(row[1])), ([], []))
            lines: list[str] = []
            counts = checker.run_once(base, check_key, self.registry, out=lines.append)
            self.assertEqual((counts["checked"], counts["passed"]), (1, 1), lines)
            self.assertTrue(lines[0].startswith("POST"), lines)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
