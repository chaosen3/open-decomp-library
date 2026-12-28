"""Clang for 64-bit Windows: its names, its flags, how its output is read, and what a source may not make it do."""
import json
import os
import pathlib
import shutil
import struct
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from odl import brief, matching, playground, probe, toolchains

ID = "x64/clang-msvc-19.1.7"
CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin") or ""
OBJDUMP = (shutil.which("llvm-objdump", path=str(pathlib.Path(CLANG).parent)) or shutil.which("llvm-objdump") or "") if CLANG else ""


def coff(sections, symbols, machine=0x8664, time=0):
    """A COFF object. sections: (name, flags, contents, [(offset, symbol number, type)]); symbols: (name, value, section, storage class)."""
    strings, heads, bodies = b"", b"", b""
    base = 20 + 40 * len(sections)

    def text(name, header=False):
        nonlocal strings
        raw = name.encode()
        if len(raw) <= 8:
            return raw.ljust(8, b"\0")
        at = 4 + len(strings)
        strings += raw + b"\0"
        return f"/{at}".encode().ljust(8, b"\0") if header else struct.pack("<II", 0, at)

    for name, flags, body, relocs in sections:
        at = base + len(bodies)
        many = len(relocs) >= 0xFFFF
        rows = ([(len(relocs) + 1, 0, 0)] if many else []) + relocs
        bodies += body + b"".join(struct.pack("<2IH", *r) for r in rows)
        heads += struct.pack("<8s6I2HI", text(name, True), 0, 0, len(body), at if body else 0, at + len(body) if rows else 0, 0,
                             0xFFFF if many else len(rows), 0, flags | (0x01000000 if many else 0))
    table = b"".join(struct.pack("<8sIhHBB", text(n), value, home, 0, kind, 0) for n, value, home, kind in symbols)
    return struct.pack("<2H3I2H", machine, len(sections), time, base + len(bodies), len(symbols), 0, 0) + heads + bodies + table + struct.pack("<I", 4 + len(strings)) + strings


RDATA, DATA, CODE, BSS = 0x40000040, 0xC0000040, 0x60000020, 0xC0000080


class NameTests(unittest.TestCase):
    def test_every_way_to_name_it(self):
        for text in ("x64/clang-19.1.7-msvc", "x64/clang-19.1.7-win64", "x64/clang-cl-19.1.7", "clang-cl 19.1.7", "clang 19.1.7 msvc x64"):
            self.assertEqual(matching.compiler_id(text), ID, text)
        self.assertEqual(matching.compiler_id("x64/clang-msvc"), "x64/clang-msvc")
        self.assertEqual(matching.compiler_id(ID), ID)
        for text in ("x64/clang", "x64/clang-17", "aarch64/clang", "x64/msvc-19.29"):
            self.assertEqual(matching.compiler_id(text), text)

    def test_it_is_neither_visual_c_nor_clang_for_linux(self):
        self.assertFalse(matching.takes_cl_flags(ID))
        self.assertTrue(matching.takes_cl_flags("x64/msvc-19.29"))
        for other in ("x64/clang", "clang", "x64/msvc-19.29"):
            self.assertFalse(matching.same_toolchain(other, ID), other)

    def test_its_instruction_set_everywhere(self):
        for text in (ID, "x64/clang-msvc", "x64/clang-19.1.7-win64"):
            self.assertEqual(matching.isa_for(matching.parse_toolchain(text)), "x64-msvc")
            self.assertEqual(brief._isa_from_toolchain(text, "base"), "x64-msvc")
            self.assertEqual(playground.isa_for_toolchain(text), "x64-msvc")
        for found in (brief._isa_from_toolchain("x64/clang", "base"), playground.isa_for_toolchain("x64/clang")):
            self.assertEqual(found, "x64-gcc")

    def test_flags(self):
        for flag in ("-Os", "-ffunction-sections", "-fno-math-errno", "-fno-trapping-math", "-funsafe-math-optimizations", "-fapprox-func",
                     "-fms-extensions", "-fms-compatibility", "-fno-jump-tables", "-fmerge-all-constants", "-mno-omit-leaf-frame-pointer", "-std=c++20"):
            self.assertEqual(probe.validate_probe_flags("-O2 " + flag, ID), ["-O2", flag])
        for flag in ("/O2", "-Xclang", "-fplugin=a", "-fprofile-use=a", "--target=x86_64-linux-gnu", "-fintegrated-as", "-Ifoo", "-include a.h", "@args", "-fasm-blocks"):
            with self.subTest(flag), self.assertRaises(probe.ProbeError):
                probe.validate_probe_flags("-O2 " + flag, ID)

    def test_which_of_several_functions_is_meant(self):
        self.assertEqual(probe._name_of("f", ["_Z4halff", "__real@3fc00000", "f"]), "f")
        self.assertEqual(probe._name_of("f", ["_Z4halff", "_Z1ff"]), "_Z1ff")
        self.assertEqual(probe._name_of("run", ["_ZN3Box5rerunEv", "_ZN3Box3runEv"]), "_ZN3Box3runEv")
        self.assertEqual(probe._name_of("f", ["g", "f@@16"]), "f@@16")
        self.assertEqual(probe._name_of("f", ["?half@@YAMM@Z", "?f@@YAMM@Z"]), "?f@@YAMM@Z")
        self.assertEqual(probe._name_of("c", ["__real@3fc00000", "??_C@_05abc@"]), "")


class DiscoveryTests(unittest.TestCase):
    def find(self, version="19.1.7", system="linux", machine="x86_64", which=lambda exe, path=None: exe):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(pathlib.Path, "cwd", return_value=pathlib.Path(td)), \
                mock.patch.object(toolchains, "_discover_msvc_root"), mock.patch.object(toolchains.shutil, "which", side_effect=which), \
                mock.patch.object(toolchains, "_probe_gnu_version", return_value=version), mock.patch.object(toolchains.sys, "platform", system), \
                mock.patch.object(toolchains.platform, "machine", return_value=machine), \
                mock.patch.dict(os.environ, {"ODL_TOOLCHAINS": "", "ODL_MSVC_ROOTS": "", "BORLAND_ROOT": ""}):
            return toolchains.discover_toolchains()

    def test_the_id_says_the_version_that_was_found(self):
        self.assertEqual(self.find()[ID].version, "19.1.7")
        self.assertIn("x64/clang-msvc-21.1.0", self.find("21.1.0"))
        self.assertFalse([k for k in self.find("") if "clang-msvc" in k])

    def test_every_machine_gives_the_same_options(self):
        for system, machine in (("linux", "x86_64"), ("linux", "aarch64"), ("win32", "AMD64"), ("darwin", "arm64")):
            tc = self.find(system=system, machine=machine)[ID]
            self.assertEqual((tc.extra_flags, tc.isa_pack, tc.parser), (toolchains.CLANG_WIN64_FLAGS, "x64-msvc", "objdump"))

    def test_plain_clang_means_linux(self):
        for system, machine, x64, arm in (("linux", "x86_64", False, True), ("linux", "aarch64", True, False), ("win32", "AMD64", True, True), ("darwin", "arm64", True, True)):
            found = self.find(system=system, machine=machine)
            self.assertEqual([bool(found[k].extra_flags) for k in ("x64/clang", "aarch64/clang")], [x64, arm], (system, machine))

    def test_a_disassembler_in_a_folder_with_a_space(self):
        with tempfile.TemporaryDirectory() as td:
            exe = pathlib.Path(td) / "Program Files" / "llvm-objdump.exe"
            exe.parent.mkdir()
            exe.touch()
            tc = toolchains.Toolchain(id=ID, driver="clang", arch="x64", isa_pack="x64-msvc", compiler="clang", disassembler=str(exe))
            self.assertEqual(probe._find_disassembler(tc), [str(exe)])


class ReadingTests(unittest.TestCase):
    """What is compared, shown on text and on objects made here; no compiler is needed."""
    DUMP = """
0000000000000000 <?f@@YAHH@Z>:
       0: 53\tpush\trbx
       1: e8 00 00 00 00\tcall\t0x6 <?f@@YAHH@Z+0x6>
\t\t0000000000000002:  IMAGE_REL_AMD64_REL32\t?work@@YAXH@Z

0000000000000006 <$ehgcr_0_1>:
       6: b8 03 00 00 00\tmov\teax, 0x3
       b: c3\tret

0000000000000010 <?catch$2@?0??f@@YAHH@Z@4HA>:
      10: 83 c1 %s\tadd\tecx, 0x%s
      13: c3\tret

0000000000000020 <?catch$2@?0??other@@YAHH@Z@4HA>:
      20: 83 c1 63\tadd\tecx, 0x63
      23: c3\tret
"""

    def test_a_function_with_handlers(self):
        a, b = (probe.extract_objdump_proc(self.DUMP % (n, n), "f") for n in ("07", "08"))
        self.assertEqual(len(a.instructions), 4)        # $ehgcr_0_1 is a place in the function, not the next one
        self.assertEqual(a.instructions, b.instructions)
        self.assertFalse(probe.same_code(a, b))         # the catch block differs
        self.assertTrue(probe.same_code(a, probe.extract_objdump_proc(self.DUMP % ("07", "07"), "f")))
        self.assertNotIn("0x63", " ".join(a.compare))

    def test_filters_and_finally_blocks(self):
        for name in ("?filt$0@0@f@@", "?fin$0@0@f@@", "?catch$2@?0?f@4HA", "?dtor$4@?0?f@4HA"):
            self.assertTrue(probe._is_part_of(name, "f"), name)
            self.assertFalse(probe._is_part_of(name, "ff"), name)

    def test_a_listing_with_names_in_quotes(self):
        text = '\t.section\t.rdata,"dr"\n__real@3fc00000:\n\t.long\t0x3fc00000\n\t.text\n"?f@@YAHPEAUB@@H@Z":\n\t.seh_proc "?f@@YAHPEAUB@@H@Z"\n# %bb.0:\n' \
               '\tcallq\t*(%rax)\n\tretq\n\t.seh_endproc\n"?g@@YAHXZ":\n\tnop\n'
        asm = probe.extract_gnu_proc(text, "f")
        self.assertEqual((asm.symbol, asm.instructions), ("?f@@YAHPEAUB@@H@Z", ["callq *(%rax)", "retq"]))
        with self.assertRaises(probe.ProbeError):
            probe.extract_gnu_proc(text, "real")        # a constant is not a function

    def test_a_constant_behind_a_relocation(self):
        for kind in ("IMAGE_REL_AMD64_REL32", "dir32", "DISP32", "R_X86_64_PC32"):
            a, b = (probe.extract_objdump_proc(f"00000000 <f>:\n   0:\tf3 0f 59 05 00 00 00 00 \tmulss  xmm0,DWORD PTR ds:0x0\n\t\t\t4: {kind}\t{at}\n   8:\tc3\tret\n", "f")
                    for at in ("__real@3fc00000", "__real@40200000"))
            self.assertEqual(a.instructions[1], b.instructions[1])
            self.assertFalse(probe.same_code(a, b), kind)

    def test_names_the_compiler_numbers_by_file(self):
        """The namespace without a name gets a number made from the path; Clang writes it without zeros in front."""
        def dump(number):
            return probe.extract_objdump_proc(f"00000000 <?f@@YAHXZ>:\n   0:\te8 00 00 00 00\tcall 0x5\n\t\t1: IMAGE_REL_AMD64_REL32\t?k@?A0x{number}@@YAHH@Z\n", "f")

        self.assertTrue(probe.same_code(dump("1234ABCD"), dump("5CD")))

    def test_the_own_name_of_a_function(self):
        """`long` for `int` changes the name of the function, and with it only the names of its handlers."""
        a, b = (probe.extract_objdump_proc((self.DUMP % ("07", "07")).replace("?f@@YAHH@Z", name), "f") for name in ("?f@@YAHH@Z", "?f@@YAHJ@Z"))
        self.assertNotEqual(a.symbol, b.symbol)
        self.assertTrue(probe.same_code(a, b))

    def test_numbers_that_have_a_name(self):
        def listing(value):
            text = f'\t.text\nf:\n.set .Lf$parent, {value}\n\tcallq\t"?k@@YAXXZ" # comment {value}\n\tmovl\t.Lf$parent(%rdx), %eax\n\tretq\n\t.seh_endproc\n'
            return probe.extract_gnu_proc(text, "f")

        self.assertEqual(listing(32).uncompared, "")
        self.assertIn("movl 32(%rdx), %eax", listing(32).compare)
        self.assertFalse(probe.same_code(listing(32), listing(48)))

    def test_the_data_of_a_windows_object(self):
        symbols = [(".rdata", 0, 1, 3), ("table", 0, 1, 2), ("f", 0, 2, 2), ("a_name_of_more_than_eight", 4, 1, 3)]

        def rows(value=17, target=2, time=0, code=b"\xc3", machine=0x8664, **more):
            return probe._coff_data_rows(coff([(".rdata", RDATA, struct.pack("<2I", value, 0), [(4, target, 3)]), (".text", CODE, code, []),
                                               (".drectve", 0x100A00, b" /DEFAULTLIB:x", []), (".bss", BSS, b"", [])], symbols, machine, time, **more))
        same, handlers = rows()
        self.assertFalse(handlers)
        self.assertEqual(rows(time=99, code=b"\x90\xc3")[0], same)      # neither the time nor the code is data
        self.assertNotEqual(rows(value=18)[0], same)
        self.assertNotEqual(rows(target=3)[0], same)
        self.assertEqual(rows(machine=0x14C)[0], same)
        self.assertIn("a_name_of_more_than_eight = .rdata#0+4", same)
        self.assertNotIn("DEFAULTLIB".encode().hex(), " ".join(same))

    def test_handlers_and_many_relocations(self):
        for section, relocs, found in ((".xdata", [], False), (".xdata", [(0, 0, 3)], True), (".gcc_except_table", [], True)):
            data = coff([(section, RDATA, bytes(8), relocs)], [("f", 0, 0, 2)])
            self.assertEqual(probe._coff_data_rows(data)[1], found, section)
        many, _ = probe._coff_data_rows(coff([(".rdata", RDATA, bytes(8), [(4, 0, 3)] * 70000)], [("f", 0, 0, 2)]))
        self.assertEqual(sum(row.endswith(" 3 f") for row in many), 70000)

    def test_an_object_that_cannot_be_read_is_not_called_the_same(self):
        whole = coff([(".rdata", RDATA, bytes(64), [(4, 0, 3)])], [("f", 0, 0, 2)])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "a.o"
            for data in (b"", b"\xcf\xfa\xed\xfe" + bytes(60), whole[:70], whole[:40]):
                path.write_bytes(data)
                asm = probe._add_object_data(probe.CompiledAsm("f", ["lea rax, [rip] .rdata", "ret"], "", "", ["lea rax, [rip] .rdata", "ret"]), path)
                self.assertTrue(asm.uncompared, data[:8])


class SafetyTests(unittest.TestCase):
    BODY = "int probe_fn(int a) { %s return a; }\n"

    def check(self, source, toolchain=ID, flags="-O2"):
        probe.validate_probe_sandbox({"toolchain": toolchain, "symbol": "probe_fn", "flags": flags, "source_a": source, "source_b": self.BODY % ""})

    def test_asm_blocks(self):
        blocks = {
            "a line": self.BODY % '__asm .Q "x"\n', "a block": self.BODY % "__asm { nop }", "another word": self.BODY % "_asm nop\n",
            "a macro": "#define A __asm\n" + self.BODY % "A nop\n", "a macro with the rest": "#define A(x) __asm x\n" + self.BODY % "A(nop)\n",
            "pasted": "#define P(a, b) a##b\n" + self.BODY % "P(__, asm) nop\n", "pasted from three": "#define P(a, b, c) a%:%:b%:%:c\n" + self.BODY % "P(_, _as, m) nop\n",
            "joined lines": self.BODY % "__a\\\nsm nop\n", "a comment between": self.BODY % "__asm/*(*/nop\n", "a word before it": self.BODY % "__asm volatile nop\n",
            "a condition": self.BODY % "__asm\n#if 0\n(\n#endif\nnop\n", "the bracket in a macro": "#define L (\n" + self.BODY % "__asm L nop )\n",
            "a word that is a macro": "#define goto nop //\n" + self.BODY % '__asm goto ("nop");\n', "the same, joined": "#def\\\nine inline nop //\n" + self.BODY % '__asm inline ("nop");\n',
        }
        for name, source in blocks.items():
            with self.subTest(name):
                with self.assertRaises(probe.ProbeError):
                    self.check(source)
                with self.assertRaises(probe.ProbeError):
                    self.check(source, "x64/clang", "-O2 -fms-extensions")
        for text in ('__asm__("nop");', '__asm__ __volatile__ ("" ::: "memory");', "asm\nvolatile (\"nop\");", "int asm_count = 0;"):
            self.check(self.BODY % text)
        self.check(self.BODY % "__asm nop\n", "x64/clang")          # Clang for Linux does not know them
        self.check(self.BODY % "__asm nop\n", "x86/msvc-13.10", "/O2")      # they are what Visual C++ has

    def test_import(self):
        """`import "x.h";` of C++20 tells whether there is such a file."""
        for text in ('import "x.h";', "import <x.h>;", '#define I import\nI "x.h";', '#define H "x.h"\nimport H;', '#define P(a, b) a##b\nP(im, port) "x.h";', 'im\\\nport "x.h";'):
            source = text + "\n" + self.BODY % ""
            for toolchain, flags in ((ID, "-std=c++20 -O2"), ("x64/clang", "-O2 -std=gnu++23"), ("x64/gcc", "-std=c++2a"), ("x64/msvc-19.29", "/O2 /std:c++latest")):
                with self.subTest(text, toolchain=toolchain), self.assertRaises(probe.ProbeError):
                    self.check(source, toolchain, flags)
        self.check("__declspec(dllimport) int import_count;\n" + self.BODY % "", flags="-std=c++20 -O2")
        self.check("int import;\n" + self.BODY % "", flags="-std=c++17 -O2")

    def test_comments_in_a_listing(self):
        for line in ('"?f@@YAHH@Z":                          # @"?f@@YAHH@Z"', "\tcallq\t*%rax                           # it's /* a \\ comment",
                     '\tmovq\t"?x@@3HA"(%rip), %rax            # 8-byte Reload', '\tcallq\t*"??_7B@@6B@"+8(%rip)', '\t.ascii\t"#"'):
            probe._refuse_asm_files(line, "x64")
        hidden = '".inc" "bin" "x"'
        # The GNU assembler runs what follows a line marker, also after a `;`
        for line in ('# 1 "f" 1 ' + hidden, '#1 "f" ' + hidden, '; # 2 "f" 1;' + hidden, "nop;#\t3 '#" + hidden, '.ascii "#" ' + hidden, "'#' " + hidden, "\\# " + hidden, "/* # */ " + hidden):
            with self.subTest(line), self.assertRaises(probe.ProbeError):
                probe._refuse_asm_files(line, "x64")
        for arch in ("aarch64", "arm", ""):                          # there # stands before a number
            with self.assertRaises(probe.ProbeError):
                probe._refuse_asm_files("\tadd x0, x0, #a " + hidden, arch)


@unittest.skipUnless(CLANG and OBJDUMP, "needs clang and llvm-objdump")
class CompileTests(unittest.TestCase):
    HEAD = "void g(const char*); void h(void); void work(int); int other(int);\n"
    TRY = HEAD + "int f(int n) { try { work(n); } catch (%s) { work(%d); return 3; } return n; }"
    SWITCH = "int f(int a) { switch (a) { case 0: return %d; case 1: return 3; case 2: return 44; case 3: return 9; case 4: return 71; } return 0; }"
    PAIRS = [      # (what, source A, source B, flags); each differs in one place
        ("a float", "float f(float x) { return x * 1.5f; }", "float f(float x) { return x * 2.5f; }", "-O2"),
        ("a table", SWITCH % 17, SWITCH % 18, "-O2"),
        ("a string", HEAD + 'void f(void) { g("hello"); }', HEAD + 'void f(void) { g("hellp"); }', "-O2"),
        ("a catch block", TRY % ("int", 7), TRY % ("int", 8), "-O2 -fexceptions"),
        ("what is caught", TRY % ("int", 7), TRY % ("float", 7), "-O2 -fexceptions"),
        ("a filter", HEAD + "int f(int n) { __try { work(n); } __except (n == 5) { return 11; } return 1; }",
         HEAD + "int f(int n) { __try { work(n); } __except (n == 6) { return 11; } return 1; }", "-O2"),
        ("a __finally block", HEAD + "int f(int n) { __try { work(n); } __finally { other(n + 9); } return 1; }",
         HEAD + "int f(int n) { __try { work(n); } __finally { other(n + 8); } return 1; }", "-O2"),
    ]

    def compiler(self, parser="objdump"):
        return toolchains.Toolchain(id=ID, driver="clang", arch="x64", isa_pack="x64-msvc", compiler=CLANG, parser=parser, disassembler=OBJDUMP, extra_flags=toolchains.CLANG_WIN64_FLAGS)

    def compile(self, source, flags, parser):
        with tempfile.TemporaryDirectory() as td:
            return probe._compile_side(self.compiler(parser), source, flags, "f", "side_a", pathlib.Path(td), "cpp" if "try {" in source and "__try" not in source else "c")

    def test_one_difference_is_seen_and_none_is_not(self):
        jobs = [(p, parser) for p in self.PAIRS for parser in ("objdump", "gnu")]
        with ThreadPoolExecutor(4) as pool:
            done = list(pool.map(lambda j: [self.compile(s, j[0][3], j[1]) for s in (j[0][1], j[0][2], j[0][1].replace("(int n)", "(int  n)"))], jobs))
        for (pair, parser), (a, b, again) in zip(jobs, done):
            with self.subTest(pair[0], parser=parser):
                self.assertFalse(probe.same_code(a, b))
                self.assertTrue(probe.same_code(a, again))
                self.assertEqual(a.uncompared, "")

    def test_the_source_reads_no_file(self):
        def result(name, source):
            """What the check before the compile, or else the compile, says."""
            try:
                return json.dumps(name(source))
            except probe.ProbeError as e:
                return str(e)

        def preview(source):
            return probe.compile_ab_preview({"toolchain": ID, "symbol": "probe_fn", "flags": "-O2", "source_a": source, "source_b": SafetyTests.BODY % ""}, {ID: self.compiler()})

        def side(source):       # without the first check
            with tempfile.TemporaryDirectory() as td:
                return probe._compile_side(self.compiler(), source, "-O2", "probe_fn", "side_a", pathlib.Path(td), "c").full_text

        self.assertIn("probe_fn", result(side, SafetyTests.BODY % ""))
        for source in ('__asm .Q "%s"\n', '__asm { .Q "%s" }', '__asm__(".inc" "lude \\"%s\\"");', '__asm__(".\\151ncbin \\"%s\\"");'):
            for name in ("there", "missing"):
                with tempfile.TemporaryDirectory() as td:
                    (pathlib.Path(td) / "there").write_text("first_line of_it", encoding="utf-8")
                    text = "#define Q include\n" + SafetyTests.BODY % (source % (pathlib.Path(td) / name).as_posix())
                    for step in (preview, side):
                        done = result(step, text)
                        with self.subTest(source, name=name, step=step.__name__):
                            self.assertRegex(done, "assembler directive|__asm block")
                            self.assertNotIn("first_line", done)
                            self.assertNotIn("Could not find", done)        # that it looked for the file would show in this


if __name__ == "__main__":
    unittest.main()
