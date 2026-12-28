"""A probe source may not name a file, however it is written. The compilers disagree on what starts a directive."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from odl import brief, checker, crosscheck, patterns, probe, store, toolchains

CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin") or ""
TAIL = "\nint probe_fn(int a) { return a; }\n"
REFUSED = {
    "after a comment": '/**/ #include "x.h"',
    "after a comment of two lines": '/* a\n*/ #include "x.h"',
    "a comment that a line comment seems to open": '// /*\n/**/ #include "x.h"',
    "a comment that a string seems to open": 'char q[] = "/*";\n#include "x.h"\nchar r[] = "*/";',
    "a comment in the directive": '#/* */include/* */"x.h"',
    "a comment before a listed name": '#include /**/ <stdint.h/../../x.h>',
    "joined lines": '#inc\\\nlude "x.h"',
    "joined lines, CRLF": '#inc\\\r\nlude "x.h"',
    "joined lines, a space after the backslash": '#inc\\ \nlude "x.h"',
    "joined lines as a gap": '#include\\\nX',
    "a lone CR": '// x\r#include "x.h"',
    "a NUL": '#\0include "x.h"',
    "end of file": '\x1a\n#include "x.h"',
    "a digraph": '%:include "x.h"',
    "a trigraph": '??=include "x.h"',
    "a trigraph for a backslash": '#inc??/\nlude "x.h"',
    "a macro name": '#define X <stdint.h>\n#include X',
    "more than the name": '#include <stdint.h> "x.h"',
    "capitals": '#INCLUDE "x.h"',
    "a line marker": '# 1 "x.h"',
    "a line marker with a macro": '#define X "x.h"\n# 2 X',
    "a line marker, the name on the next line": '# 3 /*\n*/ "x.h"',
    "a line marker made of text": '#define S(x) #x\n%: 01 S(x.h)',
    "using": '#using "x.dll"',
    "embed": '/**/#embed "x.h"',
    "include_alias": '#pragma include_alias(<stdint.h>, <x.h>)',
    "include_alias in __pragma": '__pragma(include_alias(<stdint.h>, <x.h>))',
    "include_alias in _Pragma": '_Pragma("include_alias(<stdint.h>, <x.h>)")',
    "include_alias in a macro": '#define A include_alias\n#pragma A(<stdint.h>, <x.h>)',
    "include_alias pasted": '#define A include_##alias\n#pragma A(<stdint.h>, <x.h>)',
    "a macro with the name of a safe pragma": '#define pack include_alias\n#pragma pack(<stdint.h>, <x.h>)',
    "comment pragma": '#pragma /**/ comment(lib, "x.lib")',
    "GCC dependency": '#pragma GCC dependency "x.h"',
    "GCC system_header": '#pragma GCC system_header',
    "clang module": '#pragma clang module import x',
    "__has_include": '#if __has_include("x.h")\n#endif',
    "__has_embed": '#if __has_embed("x.h")\n#endif',
    "_Pragma pasted": '#define P(x) _Pra##gma(x)\nP("GCC dependency \\"x.h\\"")',
    "_Pragma pasted from three parts": '#define P(a, b, c) a##b##c\nP(_P, rag, ma)("GCC dependency \\"x.h\\"")',
    "__has_include pasted": '#define P(x) __has_inc%:%:lude(x)\nint q = P("x.h");',
    "a letter by its number": '_Pr\\u0061gma("GCC dependency \\"x.h\\"")',
    ".incbin": '__asm__(".incbin \\"x.h\\"");',
}
ACCEPTED = (
    "#include <stdint.h>\n#  include <float.h> // FLT_MAX\n\t#include <emmintrin.h>",
    "#pragma pack(push, 1)\nstruct S { char a; int b; };\n#pragma pack(pop)",
    "#pragma intrinsic(memcpy)\n#pragma optimize(\"\", off)\n#pragma warning(disable: 4700)",
    "#pragma GCC optimize(\"O1\")\n#pragma GCC diagnostic ignored \"-Wall\"\n#pragma clang loop unroll(disable)",
    "#define CAT(a, b) a##b\n#define STR(x) #x\nint CAT(va, lue);\nchar s[] = STR(text);",
    "#define TWICE(x) \\\n  ((x) + \\\n   (x))\n#ifdef __cplusplus\nextern \"C\"\n#endif",
    "/* a comment with # 5 in it */\nchar c = '#'; char d[] = \"100%: done, no. 1\";",
    "// see rule #12",
    "// case #1: the \"fast\" path, same as #include \"x.h\"\n#include <stdint.h> /* uint8_t */",
    "#include <stdint.h>\n#pragma pack(1)\n#define PAD(n) char pad##n[4]\nstruct S { PAD(1); PAD(2); };\n#pragma pack()",
    "void report(const char *);\n#define CHECK(line) report(#line)\n#define TEXT(x) \\\n  #x\nint is_line(char c) { return c == '#' ? 1 : 0; }",
    "int g(int a) { __asm__(\"mov r0, #1\"); return a; }",
)


class FilterTests(unittest.TestCase):
    def test_refused(self):
        for name, text in REFUSED.items():
            for source in (text + TAIL, "int before;\r\n" + text + TAIL):
                with self.subTest(name), self.assertRaises(probe.ProbeError):
                    probe.validate_probe_source(source)

    def test_accepted(self):
        for text in ACCEPTED:
            with self.subTest(text[:40]):
                probe.validate_probe_source(text + TAIL)
                probe.validate_probe_source((text + TAIL).replace("\n", "\r\n"))

    def test_borland_pragmas(self):
        def check(text):
            probe.validate_probe_sandbox({"toolchain": "x86/borland-5.02", "symbol": "probe_fn", "flags": "-O2", "source_a": text + TAIL, "source_b": TAIL})

        check("#pragma pack(push, 1)\n#pragma pack(pop)")
        for text in ("// /*\n/**/ #pragma option -ox", 'char q[] = "/*";\n#pragma option -ox', "// x\r#pragma option -ox", "#pragma\\\noption -ox",
                     "#pragma pack(1)\n#pragma startup f", "#define pack option\n#pragma pack -ox"):
            with self.subTest(text), self.assertRaises(probe.ProbeError):
                check(text)

    def test_visual_c_pragmas(self):
        def check(text):
            probe.validate_probe_sandbox({"toolchain": "x86/msvc-13.10", "symbol": "probe_fn", "flags": "/O2", "source_a": text + TAIL, "source_b": TAIL})

        check('#pragma optimize("", off)\n#pragma Warning(disable: 4700)\n#pragma function(memcpy)')
        for text in ('#pragma start_map_region("x.h")', "#pragma made_up"):
            with self.subTest(text), self.assertRaises(probe.ProbeError):
                check(text)

    def test_it_takes_no_long_time(self):
        for text in ("#/*" * 5000, "#" + " " * 15000, "\\" * 15000, "\\" + " " * 15000, "\\\n" * 7000, "%:" * 7000, "#" + "/**/" * 3500):
            start = time.monotonic()
            try:
                probe.validate_probe_source(text)
            except probe.ProbeError:
                pass
            self.assertLess(time.monotonic() - start, 2, text[:10])

    def test_what_the_assembler_would_read(self):
        for text in ('\t.incbin "x"', 'a: .INCLUDE "x"', ".macro z a", "\t.irp a,b", "\t.irpc a,bc", "\t.altmacro", "\t.mri 1",
                     "\t.irep a,b", "\t.irepc a,bc", "\t.rept 9", '\t".inc" "bin" "x"', 'a: ".inc" "bin" "x"', '\tnop; ".mac" /**/ "ro" z x', "\t'\"'", '\t.ascii "a" ".x"'):
            with self.subTest(text), self.assertRaises(probe.ProbeError):
                probe._refuse_asm_files("probe_fn:\n" + text + "\n\tret\n")
        probe._refuse_asm_files('\t.file "side_a.c"\n\t.text\n\t.globl probe_fn\nprobe_fn:\n\tret\n\t.include_dir\n\t.section .note\n')
        probe._refuse_asm_files('\t.section .note.GNU-stack,"",@progbits\n\t.string "it\'s /* \\\\ .x"\n"a b":\n\t.type "a b", @function\n# 1 "side_a.c" 1\n\t.ident "GCC: \\"x\\""\n')

    @unittest.skipUnless(shutil.which("gcc") and shutil.which("objdump"), "needs gcc and objdump")
    def test_the_assembler_is_not_started(self):
        with tempfile.TemporaryDirectory() as td:
            secret = pathlib.Path(td) / "secret"
            secret.write_text("x", encoding="utf-8")
            tc = toolchains.Toolchain(id="x64/gcc", driver="gcc", arch="x64", isa_pack="x64-gcc", compiler="gcc", parser="objdump", disassembler="objdump")
            source = '__asm__(".inc" "bin \\"%s\\"");\n' % secret.as_posix() + "int probe_fn(int a) { return a; }\n"
            probe.validate_probe_source(source)         # the text alone does not show it
            done = probe.compile_ab_preview({"toolchain": "x64/gcc", "symbol": "probe_fn", "flags": "-O2", "source_a": source, "source_b": TAIL}, {"x64/gcc": tc})
            self.assertIn("assembler directive", json.dumps(done))
            commands = []
            run = probe.subprocess.run
            with mock.patch.object(probe.subprocess, "run", side_effect=lambda cmd, **kw: commands.append(cmd) or run(cmd, **kw)):
                done = probe.compile_ab_preview({"toolchain": "x64/gcc", "symbol": "probe_fn", "flags": "-O2", "source_a": TAIL, "source_b": TAIL.replace("return a", "return -a")}, {"x64/gcc": tc})
            self.assertTrue(done["ok"], done)
            compiled = [word for cmd in commands for word in cmd if str(word).endswith((".c", ".cpp"))]
            self.assertEqual(len(compiled), 2)      # once a side; a second compile could give another text

    @unittest.skipUnless(CLANG, "needs clang")
    def test_clang_reads_no_file_for_its_listing(self):
        """Clang runs its own assembler over inline assembly while it writes a listing, unless it is told not to."""
        objdump = shutil.which("llvm-objdump", path=str(pathlib.Path(CLANG).parent)) or shutil.which("llvm-objdump")
        with tempfile.TemporaryDirectory() as td:
            secret = pathlib.Path(td) / "secret"
            secret.write_text("first_line of_it", encoding="utf-8")
            for name in ("bin", "lude"):
                for source in ('__asm__(".inc" "%s \\"%s\\"");\nint probe_fn(int a) { return a; }\n', 'int probe_fn(int a) { __asm__(".\\151nc%s \\"%s\\""); return a; }\n'):
                    for parser in ("gnu", *(["objdump"] if objdump else [])):
                        # As the plain driver of the machine and, where that is another one, for Linux
                        for target in ((), ("--target=x86_64-linux-gnu",), ("--target=aarch64-linux-gnu",)):
                            tc = toolchains.Toolchain(id="x64/clang", driver="clang", arch="x64", isa_pack="x64-gcc", compiler=CLANG,
                                                      parser=parser, disassembler=objdump or "", extra_flags=target)
                            text = source % (name, secret.as_posix())
                            probe.validate_probe_source(text)       # the text alone does not show it
                            done = json.dumps(probe.compile_ab_preview(
                                {"toolchain": "x64/clang", "symbol": "probe_fn", "flags": "-O2", "source_a": text, "source_b": TAIL}, {"x64/clang": tc}))
                            with self.subTest(name=name, parser=parser, target=target):
                                self.assertNotIn("first_line", done)
                                self.assertNotIn("66 69 72 73 74", done)
                                if parser == "objdump":
                                    self.assertIn("assembler directive", done)

    @unittest.skipUnless(CLANG, "needs clang")
    def test_clang_runs_no_asm_block(self):
        """Where Clang makes code for Windows it knows `__asm` blocks, and runs what is in them while it reads the source."""
        body, sources = "int probe_fn(int a) { %s return a; }\n", []
        sources = ["#define Q include\n" + s for s in (
            body % '__asm .Q "%s"\n', body % '__asm { .Q "%s" }', body % '__asm volatileinline ( __asm .Q "%s"\n', "#define A(x) __asm x\n" + body % 'A(.Q "%s")\n',
            "#define P(a, b) a%%:%%:b\n" + body % 'P(__, asm) .Q "%s"\n', "#define M(goto) __asm goto (\"nop\");\n" + body % 'M({.Q "%s"})',
            "int x =\n#define A __asm\n(5);\n" + body % 'A .Q "%s"\n', '#/**/define/**/goto { .Q "%s" }\n' + body % "__asm goto (1);")]
        tc = toolchains.Toolchain(id="x64/clang", driver="clang", arch="x64", isa_pack="x64-gcc", compiler=CLANG, parser="gnu", extra_flags=("--target=x86_64-pc-windows-msvc",))

        def run(source):
            return json.dumps(probe.compile_ab_preview({"toolchain": "x64/clang", "symbol": "probe_fn", "flags": "-O2", "source_a": source, "source_b": TAIL}, {"x64/clang": tc}))

        with tempfile.TemporaryDirectory() as td:
            (pathlib.Path(td) / "there").write_text("first_line of_it", encoding="utf-8")
            for source in sources:
                for name in ("there", "missing"):       # that Clang looked for a file shows in the message about a missing one
                    with self.subTest(source, name=name):
                        self.assertIn("__asm block", run(source % (pathlib.Path(td) / name).as_posix()))
            # What is compiled is the source, not the text that was looked at: in that, this would be a directive
            done = run(f'#define H #\nH include "{(pathlib.Path(td) / "there").as_posix()}"\n' + body % "")
            self.assertIn("compile failed", done)
            self.assertNotIn("first_line", done)
        for text in ('__asm__("nop");', '__asm__ __volatile__ ("" ::: "memory");', "int asm_count = 0;"):
            self.assertNotIn("__asm block", run(body % text))


class SlowThingsTests(unittest.TestCase):
    SLOW = r"^(\w+|\s|[^\w\s])+$(?!\n)\Z\w"

    def test_a_slow_pattern_ends_in_every_thread(self):
        rows = ["mov eax, dword ptr [rcx+8]"] * 12
        asm = probe.CompiledAsm("f", rows, "", "\n".join(rows))
        got = []

        def work():
            try:
                with probe._time_limit(1):
                    probe._eval_expect({"asm_differs": False, "a_contains": [self.SLOW]}, asm, asm)
            except probe.ProbeError as e:
                got.append(str(e))

        start = time.monotonic()
        work()
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(30)
        self.assertEqual(len(got), 2)
        self.assertIn("took longer", got[0])
        self.assertLess(time.monotonic() - start, 20)

    def test_which_patterns_are_matched_here(self):
        text = "\n".join(["mov eax, dword ptr [rcx+8]"] * 60)
        for pattern in ("^mov", r"^mov (e\w\w), .*\[rcx\+8\]$", r"call|jmp|\bret\b", r"^push e[bs][xi]$"):
            self.assertTrue(patterns.is_cheap(pattern, text), pattern)
        for pattern in (self.SLOW, "(a+)+$", r"(?:.*\n)*?mov", r"\s*\s*\s*x", ".*" * 8, "(?s:.*).*", "(?s).*.*"):
            self.assertFalse(patterns.is_cheap(pattern, text), pattern)
        for kind, pattern in (("count", "^mov"), ("find", "zzz"), ("find", r"(?:.*\n){3}")):
            self.assertEqual(patterns.match_apart(kind, pattern, text, 20), patterns.match(kind, pattern, text))

    def test_a_slow_compile_does_not_hold_up_the_next_rule(self):
        tc = toolchains.Toolchain(id="x64/msvc-17.00", driver="msvc", arch="x64", isa_pack="x64-msvc", compiler="cl", version="17.00")
        rules = [{"id": f"L{n}", "title": "t", "isa": "x64-msvc", "probe": {
            "mode": "synthetic", "toolchain": tc.id, "flags": "/O2", "symbol": "probe_fn", "source_a": TAIL, "source_b": TAIL.replace("return a", "return -a"), "expect": {"asm_differs": True}}} for n in (1, 2)]
        posts = []

        def api(url, op, body, key, opener=None):
            posts.append(body)
            return {"ok": True, "pending": rules}

        for error, posted in ((subprocess.TimeoutExpired("cl", 30), 2), (OSError("no disk space"), 0)):
            posts.clear()
            with mock.patch.object(checker, "_api_call", api), mock.patch.object(probe, "_compile_side", side_effect=error):
                done = checker.run_once("http://none", "k", {tc.id: tc}, out=lambda text: None)
            self.assertEqual((len(posts) - 1, done["not_measured"], done["failed"]), (posted, posted, 0))
        self.assertIn("took longer than 30 seconds", probe._too_long(tc, subprocess.TimeoutExpired("cl", 30)))


class SmallFixTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = pathlib.Path(td.name)

    def test_a_toolchains_file_cannot_give_an_edition_the_wrong_name(self):
        (self.dir / "CL.EXE").touch()
        (self.dir / "C2.EXE").touch()
        conf = self.dir / "toolchains.json"

        def load(name, build, version="12.00.8804"):
            conf.write_text(json.dumps([{"id": name, "driver": "msvc", "arch": "x86", "compiler": str(self.dir / "CL.EXE"), "version": version}]), encoding="utf-8")
            with mock.patch.object(toolchains, "_file_build", return_value=build), mock.patch.object(toolchains.sys, "stderr"):
                return toolchains.load_config_file(conf)

        for name, build in (("x86/msvc-6.0-sp5", "12.00.8966"), ("x86/msvc-6.0-sp5pp", "13.00.9044"), ("x86/msvc-6.0", "12.00.8966")):
            self.assertEqual(load(name, build)[name].version, f"12.00.8804 (C2 {build})")
        self.assertEqual(load("x86/msvc-6.0-sp5", "13.00.9044"), {})
        self.assertEqual(load("x86/msvc-6.0-sp5pp", "12.00.8966"), {})
        self.assertEqual(load("x86/msvc-13.10", "13.10.6030", "13.10.6030")["x86/msvc-13.10"].version, "13.10.6030")

    def test_a_compiler_with_a_local_parser_stays_local(self):
        tc = toolchains.Toolchain(id="x86/mine", driver="command", parser="borland", arch="x86", isa_pack="x86-borland", compiler="none")
        self.assertTrue(tc.stays_local)

    def test_a_silent_stop_and_a_refused_flag_say_nothing_about_a_rule(self):
        pr = {"expect": {}}
        for error in (f"MSVC compile failed for side A (exit 50): side_a.cpp ({probe.NO_REASON})",
                      "MSVC compile failed for side A (exit 2): Command line error D2016 : '/Ze' and '/Za' command-line options are incompatible"):
            with self.assertRaises(crosscheck.NotMeasured):
                crosscheck.classify(pr, mock.Mock(not_measured="", error=error))
        run = mock.Mock(not_measured="", error="MSVC compile failed for side A (exit 2): side_a.cpp(1) : error C2143: syntax error")
        self.assertEqual(crosscheck.classify(pr, run)["outcome"], "compile_error")

    def test_names(self):
        self.assertEqual(brief._isa_from_toolchain("x86/bcc32", "base"), "x86-borland")
        self.assertEqual(store._asked_compiler("x86/bcc32"), store._asked_compiler("x86/borland-5.02"))
        self.assertEqual(store._asked_compiler("x86/vc6"), store._asked_compiler("x86/msvc-6.0-sp5"))
        self.assertNotEqual(store._asked_compiler("x86/msvc-6.0-sp5pp"), store._asked_compiler("x86/msvc-6.0-sp5"))


if __name__ == "__main__":
    unittest.main()
