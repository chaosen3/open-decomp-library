"""Clang for 64-bit Windows: its names, its flags, how its output is read, and what a source may not make it do."""
import dataclasses
import json
import os
import pathlib
import shutil
import struct
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from odl import bisect, brief, companion, crosscheck, matching, playground, probe, prove, toolchains

ID = "x64/clang-msvc-19.1.7"
CLANG = shutil.which("clang") or shutil.which("clang", path=r"C:\Program Files\LLVM\bin") or ""
OBJDUMP = (shutil.which("llvm-objdump", path=str(pathlib.Path(CLANG).parent)) or shutil.which("llvm-objdump") or "") if CLANG else ""


def coff(sections, symbols, machine=0x8664, time=0):
    """A COFF object. sections: (name, flags, contents, [(offset, symbol number, type)]); symbols: (name, value, section, storage class[, type])."""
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
    table = b"".join(struct.pack("<8sIhHBB", text(n), value, home, (*of, 0)[0], kind, 0) for n, value, home, kind, *of in symbols)
    return struct.pack("<2H3I2H", machine, len(sections), time, base + len(bodies), len(symbols), 0, 0) + heads + bodies + table + struct.pack("<I", 4 + len(strings)) + strings


RDATA, DATA, CODE, BSS = 0x40000040, 0xC0000040, 0x60000020, 0xC0000080


class NameTests(unittest.TestCase):
    def test_every_way_to_name_it(self):
        for text in ("x64/clang-19.1.7-msvc", "x64/clang-19.1.7-win64", "x64/clang-cl-19.1.7", "clang-cl 19.1.7", "clang 19.1.7 msvc x64", "win64/clang-19.1.7", "win64/clang-msvc-19.1.7"):
            self.assertEqual(matching.compiler_id(text), ID, text)
        self.assertEqual(matching.compiler_id("win64/clang"), "x64/clang-msvc")
        self.assertEqual(matching.compiler_id("win32/clang-cl-19.1.7"), "x86/clang-msvc-19.1.7")
        self.assertEqual(matching.compiler_id("x64/clang-msvc"), "x64/clang-msvc")
        self.assertEqual(matching.compiler_id(ID), ID)
        for text in ("x64/clang", "x64/clang-17", "aarch64/clang", "x64/msvc-19.29"):
            self.assertEqual(matching.compiler_id(text), text)

    def test_it_is_neither_visual_c_nor_clang_for_linux(self):
        self.assertFalse(matching.takes_cl_flags(ID))
        self.assertTrue(matching.takes_cl_flags("x64/msvc-19.29"))
        for other in ("x64/clang", "clang", "x64/msvc-19.29"):
            self.assertFalse(matching.same_toolchain(other, ID), other)

    def test_results_are_stored_under_the_version_that_made_them(self):
        self.assertEqual(matching.recorded_id(ID, "19.1.7"), ID)
        self.assertEqual(matching.recorded_id("x64/clang-msvc", "clang version 19.1.7"), ID)
        with self.assertRaises(ValueError):
            matching.recorded_id(ID, "18.1.8")
        self.assertEqual(matching.recorded_id("x64/clang", "19.1.7"), "x64/clang")

    def test_its_name_on_decomp_me(self):
        for platform, compiler in (("win64", "clang-19.1.7"), ("win64", "clang-cl-19.1.7"), ("x64", "clang-19.1.7-msvc")):
            self.assertEqual(companion.map_decompme_target(platform, compiler), ("x64-msvc", ID))
        self.assertEqual(companion.map_decompme_target("linux", "clang"), ("x64-gcc", "x64/clang"))

    def test_its_instruction_set_everywhere(self):
        self.assertEqual(matching.isa_for(matching.parse_toolchain("x86/clang-msvc-19.1.7")), "x86-msvc")
        self.assertEqual(bisect.resolve_bisect_profile(ID)["isa"], "x64-msvc")
        self.assertEqual(bisect.resolve_bisect_profile("x64/clang")["isa"], "x64-gcc")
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
        self.assertEqual(probe._name_of("run", ["rerun@@8", "run@@16"]), "run@@16")
        self.assertEqual(probe._name_of("f", ["?filt$0@0@?$f@H@@", "??$f@H@@YAHH@Z"]), "??$f@H@@YAHH@Z")       # a filter is no function
        self.assertEqual(probe._name_of("f", ["?filt$0@0@f@@"]), "")
        self.assertEqual(probe._name_of("?filt$0@0@f@@", ["f", "?filt$0@0@f@@"]), "?filt$0@0@f@@")


class DiscoveryTests(unittest.TestCase):
    def find(self, version="19.1.7", system="linux", machine="x86_64", which=lambda exe, path=None: exe, says=lambda *command: "a compiler"):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(pathlib.Path, "cwd", return_value=pathlib.Path(td)), \
                mock.patch.object(toolchains, "_discover_msvc_root"), mock.patch.object(toolchains.shutil, "which", side_effect=which), \
                mock.patch.object(toolchains, "_probe_gnu_version", return_value=version), mock.patch.object(toolchains, "_version_line", side_effect=says), \
                mock.patch.object(toolchains.sys, "platform", system), \
                mock.patch.object(toolchains.platform, "machine", return_value=machine), \
                mock.patch.dict(os.environ, {"ODL_TOOLCHAINS": "", "ODL_MSVC_ROOTS": "", "BORLAND_ROOT": ""}):
            return toolchains.discover_toolchains()

    def test_the_id_says_the_version_that_was_found(self):
        self.assertEqual(self.find()[ID].version, "19.1.7")
        self.assertIn("x64/clang-msvc-21.1.0", self.find("21.1.0"))
        for version in ("", "19", "clang of my own"):
            self.assertFalse([k for k in self.find(version) if "clang-msvc" in k], version)
        for name in ("x64/clang-19.1.7-msvc", "x64/clang-19.1.7-win64", "x64/clang-cl-19.1.7"):
            self.assertEqual(toolchains.resolve_toolchain(name, self.find()).id, ID)

    def test_only_with_the_disassembler_its_rules_are_written_for(self):
        found = self.find(which=lambda exe, path=None: None if exe == "llvm-objdump" else exe)
        self.assertNotIn(ID, found)
        self.assertIn("x64/clang", found)

    def test_clang_under_the_name_of_gcc(self):
        """macOS and llvm-mingw have a `gcc` that is Clang."""
        found = self.find(system="darwin", says=lambda *command: "Apple clang version 19.1.7 (clang-1900)")
        self.assertFalse([k for k, tc in found.items() if tc.driver == "gcc"])
        self.assertNotIn(ID, found)         # Apple has version numbers of its own
        tc = toolchains.Toolchain(id="x64/mine", driver="gcc", arch="x64", isa_pack="x64-gcc", compiler="gcc")
        for said, wanted in (("clang version 19.1.7", True), ("gcc (GCC) 14.2.0", False)):
            with mock.patch.object(toolchains, "_version_line", return_value=said):
                self.assertEqual(toolchains.is_clang(tc), wanted)

    def test_an_installation_of_llvm_that_is_not_on_the_path(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(toolchains.os, "name", "nt"), mock.patch.dict(os.environ, {"ProgramFiles": td}):
            with mock.patch.object(toolchains.shutil, "which", side_effect=lambda exe, path=None: f"{path}|{exe}" if path else None):
                self.assertTrue(toolchains._find_llvm("clang").startswith(td))

    def test_the_options_that_leave_visual_c_out(self):
        self.assertEqual(toolchains.CLANG_WIN64_FLAGS, ("--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.33", "-nostdlibinc", "-D__MM_MALLOC_H"))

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


class RuleTests(unittest.TestCase):
    """What is sent to this compiler and written about it, without the compiler."""
    TC = toolchains.Toolchain(id=ID, driver="clang", arch="x64", isa_pack="x64-msvc", compiler="clang", version="19.1.7")

    def test_the_sections_of_a_new_rule(self):
        doc, _meta = prove.build_probe_document(
            pg_req={"toolchain": ID, "isa_pack": "x64-msvc", "symbol": "probe_fn", "probe": {
                "toolchain": ID, "symbol": "probe_fn", "flags": "-O2", "flags_b": "-O2", "source_a": "int probe_fn(int a) { return a / 4; }", "source_b": "int probe_fn(unsigned a) { return a / 4; }"}},
            compile_res={"ok": True, "compiler_version": "19.1.7", "a_instructions": ["lea eax, [rcx + 3]", "sar eax, 2", "ret"], "b_instructions": ["mov eax, ecx", "shr eax, 2", "ret"]})
        self.assertEqual(doc["sections"], [ID, "x64/clang-msvc"])

    def test_the_first_compile_of_a_cross_check(self):
        for tc, flags in ((self.TC, "-O2"), (toolchains.dataclasses.replace(self.TC, id="x64/msvc-19.29", driver="msvc"), "/O2")):
            with mock.patch.object(crosscheck.probem, "compile_ab_preview", return_value={"ok": True}) as compile_it:
                crosscheck.check_compiler(tc)
            self.assertEqual(compile_it.call_args[0][0]["flags"], flags)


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
        # The other handler may be of a function that was inlined here, so it counts too
        self.assertFalse(probe.same_code(a, probe.extract_objdump_proc((self.DUMP % ("07", "07")).replace("0x63", "0x64"), "f")))

    def test_filters_and_finally_blocks(self):
        for name in ("?filt$0@0@f@@", "?fin$0@0@f@@", "?catch$2@?0?f@4HA", "?dtor$4@?0?f@4HA"):
            self.assertTrue(probe._is_part_of(name, "f"), name)
            self.assertFalse(probe._is_part_of(name, "ff"), name)

    def test_a_listing_with_names_in_quotes(self):
        text = '\t.section\t.rdata,"dr"\n__real@3fc00000:\n\t.long\t0x3fc00000\n\t.text\n"?f@@YAHPEAUB@@H@Z":\n\t.seh_proc "?f@@YAHPEAUB@@H@Z"\n# %bb.0:\n' \
               '\tcallq\t*(%rax)\n\tretq\n\t.seh_endproc\n"?g@@YAHXZ":\n\tnop\n'
        asm = probe.extract_gnu_proc(text, "f")
        self.assertEqual((asm.symbol, asm.instructions), ("?f@@YAHPEAUB@@H@Z", ["callq *(%rax)", "retq"]))
        self.assertEqual(probe.extract_gnu_proc(text.replace("f@@YAHPEAUB", "real@@YAHPEAUB"), "real").symbol, "?real@@YAHPEAUB@@H@Z")      # not the constant

    def test_the_sections_of_a_listing(self):
        """What stands in a section without code is taken for a function only if there is nothing else."""
        code = "\t.long\t1\n%s\nf_two:\n\tnop\n\tretq\n"
        for before in ("\t.data\nf_one:\n" + code % "\t.text", '\t.section\t.rdata,"dr"\nf_one:\n' + code % '\t.section\t.mine,"xr"', "\t.text\n\t.section\t.rodata\nf_one:\n" + code % "\t.previous",
                       "\t.text\n\t.pushsection\t.data\nf_one:\n" + code % "\t.popsection", "\t.section\t__DATA,__const\nf_one:\n" + code % "\t.section\t__TEXT,__text,regular,pure_instructions"):
            with self.subTest(before):
                self.assertEqual(probe.extract_gnu_proc(before, "f_").symbol, "f_two")
        self.assertEqual(probe.extract_gnu_proc("\t.section\t__TEXT,__const\nf_one:\n" + code % "\t.section\t__TEXT,__text,regular,pure_instructions", "f_").symbol, "f_two")
        self.assertEqual(probe.extract_gnu_proc("\t.text\n\t#APP\nf_one:\n\t#NO_APP\nf_two:\n\tretq\n", "f_").symbol, "f_two")      # a label in inline assembly
        self.assertEqual(probe.extract_gnu_proc("\t#APP\n\t.data\n\t#NO_APP\nf:\n\tretq\n", "f").symbol, "f")     # inline assembly left .data on

    def test_the_end_of_a_function(self):
        for end in ("\t.seh_endproc\n\t.p2align 4", '\t.seh_endproc\n"g":', "g:"):
            asm = probe.extract_gnu_proc(f"\t.text\nf:\n\tnop\n$ehgcr_0_1:\n\tretq\n{end}\n\tint3\n", "f")
            self.assertEqual(asm.instructions, ["nop", "retq"], end)
            self.assertNotIn("int3", asm.compare)

    def test_a_label_in_inline_assembly(self):
        dump = "0000000000000000 <f>:\n       0: 90\tnop\n\n0000000000000001 <lab>:\n       1: b8 0%s 00 00 00\tmov\teax, 0x%s\n       6: c3\tret\n\n0000000000000010 <g>:\n      10: c3\tret\n"
        text = "\t.text\nf:\n\t#APP\nlab:\n\tnop\n\t#NO_APP\n\tmovl\t$%s, %%eax\n\tretq\n"
        for a, b in ([probe.extract_objdump_proc(dump % (n, n), "f", {"lab"}) for n in "34"], [probe.extract_gnu_proc(text % n, "f") for n in "34"]):
            self.assertEqual(len(a.instructions), 3)
            self.assertFalse(probe.same_code(a, b))

    def test_the_labels_in_the_code_of_an_object(self):
        symbols = [(".text", 0, 1, 3), ("f", 0, 1, 2, 0x20), ("lab", 1, 1, 3), ("a_label_with_a_long_name", 2, 1, 3), ("table", 0, 2, 2)]
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "a.o"
            path.write_bytes(coff([(".text", CODE, b"\x90\x90\xc3", []), (".rdata", RDATA, bytes(8), [])], symbols))
            self.assertEqual(probe._inline_labels(path) - {".text"}, {"lab", "a_label_with_a_long_name"})
            path.write_bytes(b"\x7fELF")
            self.assertEqual(probe._inline_labels(path), set())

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
        a, b = (probe.extract_gnu_proc(f'\t.text\nf:\n\tcallq\t"?k@?A0x{n}@@YAHH@Z"\n\tretq\n', "f") for n in ("1234ABCD", "5CD"))
        self.assertTrue(probe.same_code(a, b))
        a, b = (probe._coff_data_rows(coff([(".data", DATA, f".?AUE@?A0x{n}@@".encode().ljust(24, b"\0"), [(8, 0, 1)])], [(f"??_R0?AUE@?A0x{n}@@@8", 0, 1, 2)]))[0]
                for n in ("1234ABCD", "87654321"))
        self.assertEqual(a, b)

    def test_the_name_of_the_file(self):
        """It stands in the name of the function that sets up global variables."""
        a, b = (probe._neutral([f".CRT$XCU+0 1 _GLOBAL__sub_I_side_{s}.cpp"], "f") for s in "ab")
        self.assertEqual(a, b)

    def test_the_own_name_of_a_function(self):
        """`long` for `int` changes the name of the function, and with it only the names of its handlers and tables."""
        a, b = (probe.extract_objdump_proc((self.DUMP % ("07", "07")).replace("?work@@YAXH@Z", "$cppxdata$?f@@YAHH@Z").replace("?f@@YAHH@Z", name), "f") for name in ("?f@@YAHH@Z", "?f@@YAHJ@Z"))
        self.assertNotEqual(a.symbol, b.symbol)
        self.assertTrue(probe.same_code(a, b))

    def test_numbers_that_have_a_name(self):
        def listing(value, form=".set .Lf$parent, %s"):
            text = f'\t.text\nf:\n{form % value}\n\tcallq\t"?k@@YAXXZ" # comment {value}\n\tmovl\t.Lf$parent(%rdx), %eax\n\tretq\n\t.seh_endproc\n'
            return probe.extract_gnu_proc(text, "f")

        self.assertEqual(listing(32).uncompared, "")
        self.assertIn("movl 32(%rdx), %eax", listing(32).compare)
        self.assertFalse(probe.same_code(listing(32), listing(48)))
        for form in (".Lf$parent = %s", '.set ".Lf$parent", %s'):       # LLVM 21 writes the first
            self.assertTrue(probe.same_code(listing(32), listing(32, form)), form)

    def test_data_of_its_own_under_a_name_in_quotes(self):
        def listing(value, name='".L__const.?f@@YAXXZ.t"'):
            return probe.extract_gnu_proc(f'\t.text\n"?f@@YAXXZ":\n\tleaq\t{name}(%rip), %rdx\n\tretq\n\t.seh_endproc\n\t.section\t.rdata,"dr"\n{name}:\n\t.long\t{value}\n', "f")

        self.assertFalse(probe.same_code(listing(5), listing(6)))
        self.assertTrue(probe.same_code(listing(5), listing(5, '".L__const.?f@@YAXXZ.u"')))
        a, b = (probe.extract_gnu_proc(f'\t.text\nf:\n\tleaq\t.L.str(%rip), %rcx\n\tretq\n.L.str:\n\t.asciz\t"a\\".L.str\\"{c}"\n', "f") for c in "xy")
        self.assertFalse(probe.same_code(a, b))
        text = '\t.text\nf:\n\tleaq\t.L.str(%rip), %rcx\n\tretq\n.L.str:\n\t.asciz\t".L.str"\n'
        self.assertIn('.asciz".L.str"', probe.extract_gnu_proc(text, "f").compare)       # the text of a string is no name

    def test_the_data_of_a_windows_object(self):
        symbols = [(".rdata", 0, 1, 3), ("table", 0, 1, 2), ("f", 0, 2, 2), ("a_name_of_more_than_eight", 4, 1, 3)]

        def rows(value=17, target=2, time=0, code=b"\xc3", machine=0x8664, **more):
            return probe._coff_data_rows(coff([(".rdata", RDATA, struct.pack("<2I", value, 0), [(4, target, 3)]), (".text", CODE, code, []),
                                               (".drectve", 0x100A00, b" /DEFAULTLIB:x", []), (".bss", BSS, b"", []), (".debug$S", 0x42000040, code, [])], symbols, machine, time, **more))
        same, handlers, constants = rows()
        self.assertEqual(constants, {"table", "a_name_of_more_than_eight"})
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
        many, *_ = probe._coff_data_rows(coff([(".rdata", RDATA, bytes(8), [(4, 0, 3)] * 70000)], [("f", 0, 0, 2)]))
        self.assertEqual(sum(row.endswith(" 3 f") for row in many), 70000)

    def test_an_object_that_cannot_be_read_is_not_called_the_same(self):
        whole = coff([(".rdata", RDATA, bytes(64), [(4, 0, 3)])], [("f", 0, 0, 2)])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "a.o"
            for data in (b"", b"\xcf\xfa\xed\xfe" + bytes(60) + b"__gcc_except_tab", b"what is this", whole[:70], whole[:100], whole[:40]):
                path.write_bytes(data)
                asm = probe._add_object_data(probe.CompiledAsm("f", ["lea rax, [rip] .rdata", "ret"], "", "", ["lea rax, [rip] .rdata", "ret"]), path)
                self.assertEqual(asm.uncompared, "the data of the object file", data[:8])
            for machine in (0x8664, 0x14C):
                path.write_bytes(coff([(".rdata", RDATA, bytes(64), [(4, 0, 3)])], [("f", 0, 0, 2)], machine))
                asm = probe._add_object_data(probe.CompiledAsm("f", ["ret"], "", "", ["ret"], "a constant"), path)
                self.assertEqual((asm.uncompared, asm.compare[1]), ("", "-- data"))
            # The data of a Mach-O object is not read. Code that needs none is complete without it.
            path.write_bytes(b"\xcf\xfa\xed\xfe" + bytes(60))
            for row, complete in (("call 0x5 X86_64_RELOC_BRANCH _k", True), ("mulss xmm0, [rip] X86_64_RELOC_SIGNED __literal4", False), ("lea rdi, [rip] X86_64_RELOC_SIGNED __cstring", False)):
                self.assertEqual(not probe._add_object_data(probe.CompiledAsm("f", [row, "ret"], "", "", [row, "ret"]), path).uncompared, complete, row)


class SafetyTests(unittest.TestCase):
    BODY = "int probe_fn(int a) { %s return a; }\n"

    def check(self, source, toolchain=ID, flags="-O2"):
        probe.validate_probe_sandbox({"toolchain": toolchain, "symbol": "probe_fn", "flags": flags, "source_a": source, "source_b": self.BODY % ""})

    def test_asm_blocks(self):
        """The check looks at the source after its macros are replaced; `CompileTests` has the macros."""
        for text in ("__asm nop", "__asm { nop }", "_asm nop", "__asm__ nop", "asm { nop }", "__asm\n{ nop }", "__asm volatile nop", "__asm volatileinline ( nop", "__asm goto { nop }", "__asm\u00a0nop",
                     '__asm ("nop"); __asm nop'):
            with self.subTest(text), self.assertRaises(probe.ProbeError):
                probe._refuse_asm_blocks(self.BODY % text)
        for text in ('__asm__("nop");', '__asm__ __volatile__ ("" ::: "memory");', "asm\nvolatile (\"nop\");", "asm volatile goto (\"\" :::: l);", "__asm __inline(\"nop\");", "int asm_count = 0, my__asm = 1;"):
            probe._refuse_asm_blocks(self.BODY % text)

    def test_a_header_that_needs_visual_c(self):
        with self.assertRaisesRegex(probe.ProbeError, "intrin.h needs"):
            self.check("#include <intrin.h>\n" + self.BODY % "")
        self.check("#include <immintrin.h>\n" + self.BODY % "")
        self.check("#include <intrin.h>\n" + self.BODY % "", "x64/msvc-19.29", "/O2")

    def test_import(self):
        """`import "x.h";` of C++20 tells whether there is such a file."""
        for text in ('import "x.h";', "import <x.h>;", '#define I import\nI "x.h";', '#define H "x.h"\nimport H;', '#define P(a, b) a##b\nP(im, port) "x.h";', 'im\\\nport "x.h";'):
            source = text + "\n" + self.BODY % ""
            for toolchain, flags in ((ID, "-std=c++20 -O2"), (ID, "-O2 -std='c++20'"), (ID, '-s"td=gnu++20"'), ("x64/clang", "-O2 -std=gnu++23"), ("x64/gcc", "-std=c++2a"), ("x64/msvc-19.29", "/O2 /std:c++latest")):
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
    INNER = HEAD + "unsigned long __cdecl _exception_code(void);\nstatic __forceinline int inner(int n) { __try { work(n); } __except (_exception_code() == %d) { return 11; } return 1; }\n" \
        "int f(int n) { return inner(n) + 3; }"
    PAIRS = [      # (what, source A, source B, flags); each differs in one place
        ("a float", "float f(float x) { return x * 1.5f; }", "float f(float x) { return x * 2.5f; }", "-O2"),
        ("a table", SWITCH % 17, SWITCH % 18, "-O2"),
        ("a string", HEAD + 'void f(void) { g("hello"); }', HEAD + 'void f(void) { g("hellp"); }', "-O2"),
        ("a catch block", TRY % ("int", 7), TRY % ("int", 8), "-O2 -fexceptions"),
        ("what is caught", TRY % ("int", 7), TRY % ("float", 7), "-O2 -fexceptions"),
        ("a filter", HEAD + "int f(int n) { __try { work(n); } __except (n == 5) { return 11; } return 1; }",
         HEAD + "int f(int n) { __try { work(n); } __except (n == 6) { return 11; } return 1; }", "-O2"),
        ("a filter of an inlined function", INNER % 5, INNER % 6, "-O2"),
        ("a local array", HEAD + "void k(int*); void f(void) { int t[40] = {1, 2, 3, 4, 5, 6, 7, 8, 9}; k(t); }", HEAD + "void k(int*); void f(void) { int t[40] = {1, 2, 3, 4, 5, 6, 7, 8, 10}; k(t); }", "-O2"),
        ("after a label in inline assembly", HEAD + 'int f(int n) { __asm__("lab: nop"); return other(n) + 1; }', HEAD + 'int f(int n) { __asm__("lab: nop"); return other(n) + 2; }', "-O2"),
        ("a __finally block", HEAD + "int f(int n) { __try { work(n); } __finally { other(n + 9); } return 1; }",
         HEAD + "int f(int n) { __try { work(n); } __finally { other(n + 8); } return 1; }", "-O2"),
    ]

    def compiler(self, parser="objdump"):
        return toolchains.Toolchain(id=ID, driver="clang", arch="x64", isa_pack="x64-msvc", compiler=CLANG, parser=parser, disassembler=OBJDUMP, extra_flags=toolchains.CLANG_WIN64_FLAGS)

    def compile(self, source, flags, parser):
        with tempfile.TemporaryDirectory() as td:
            return probe._compile_side(self.compiler(parser), source, flags, "f", "side_a", pathlib.Path(td), "cpp" if "try {" in source and "__try" not in source else "c")

    TABLES = [      # data with a name; %d is the last number in it
        "int f(int n) { static const int t[4] = {1, 2, 3, %d}; return t[n & 3]; }",
        "static const float t[4] = {1, 2, 3, %d};\nfloat f(int n) { return t[n & 3]; }",
        "extern const int t[4] = {1, 2, 3, %d};\nint f(int n) { return t[n & 3]; }",
    ]

    def test_a_table_with_a_name(self):
        linux = {"extra_flags": ("--target=x86_64-linux-gnu",), "id": "x64/clang", "isa_pack": "x64-gcc"}
        arm = {"extra_flags": ("--target=aarch64-linux-gnu",), "id": "aarch64/clang", "isa_pack": "aarch64-gcc", "arch": "arm64"}

        def run(job):
            source, other, lang = job
            tc = dataclasses.replace(self.compiler(), **other)
            with tempfile.TemporaryDirectory() as td:
                return [probe._compile_side(tc, s, "-O2", "f", "side_a", pathlib.Path(td), lang) for s in (source % 4, source % 5, source % 4 + "\n")]

        jobs = [(source, other, lang) for source in self.TABLES for other in ({}, linux, arm) for lang in ("c", "cpp")]
        with ThreadPoolExecutor(4) as pool:
            for (source, other, lang), (a, b, again) in zip(jobs, pool.map(run, jobs)):
                with self.subTest(source, compiler=other.get("id", ID), lang=lang):
                    self.assertEqual(a.instructions, b.instructions)
                    self.assertFalse(probe.same_code(a, b))
                    self.assertTrue(probe.same_code(a, again))
        # A table that the function does not use says nothing about it, and neither does the first value of a variable
        for source in ("extern const int t[4] = {1, 2, 3, %d};\nint f(int n) { return n; }", "int t[4] = {1, 2, 3, %d};\nint f(int n) { return t[n & 3]; }"):
            for other in ({}, linux, arm):
                with self.subTest(source, compiler=other.get("id", ID)):
                    a, b, again = run((source, other, "c"))
                    self.assertTrue(probe.same_code(a, b))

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
        body, sources = SafetyTests.BODY, ['__asm__(".inc" "lude \\"%s\\"");', '__asm__(".\\151ncbin \\"%s\\"");']
        sources = [body % s for s in sources] + ["#define Q include\n" + s for s in (
            body % '__asm .Q "%s"\n', body % '__asm { .Q "%s" }', body % '__asm volatileinline ( __asm .Q "%s"\n', "#define A(x) __asm x\n" + body % 'A(.Q "%s")\n',
            "#define P(a, b) a%%:%%:b\n" + body % 'P(__, asm) .Q "%s"\n', "#define L (\n" + body % '__asm { .Q "%s" } L 1);\n', "#define M(goto) __asm goto (\"nop\");\n" + body % 'M({.Q "%s"})',
            "int x =\n#define A __asm\n(5);\n" + body % 'A .Q "%s"\n', '#/**/define/**/goto { .Q "%s" }\n' + body % "__asm goto (1);", '#def\\\nine inline { .Q "%s" }\n' + body % "__asm inline (1);")]
        with tempfile.TemporaryDirectory() as td, ThreadPoolExecutor(4) as pool:
            (pathlib.Path(td) / "there").write_text("first_line of_it", encoding="utf-8")
            jobs = [(source, name, step) for source in sources for name in ("there", "missing") for step in (preview, side)]
            for (source, name, step), done in zip(jobs, pool.map(lambda j: result(j[2], j[0] % (pathlib.Path(td) / j[1]).as_posix()), jobs)):
                with self.subTest(source, name=name, step=step.__name__):
                    self.assertRegex(done, "assembler directive|__asm block")
                    self.assertNotIn("first_line", done)
                    self.assertNotIn("Could not find", done)        # that it looked for the file would show in this
        # The same Clang under the name of gcc
        named_gcc = toolchains.dataclasses.replace(self.compiler(), id="x64/mine", driver="gcc")
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(probe.ProbeError, "__asm block"):
            probe._compile_side(named_gcc, body % "__asm nop\n", "-O2", "probe_fn", "side_a", pathlib.Path(td), "c")
        # What the compiler gets is the source, not the text that was looked at: in that, this would be a directive
        with tempfile.TemporaryDirectory() as td:
            (pathlib.Path(td) / "there.h").write_text("int first_line;", encoding="utf-8")
            done = result(side, f'#define H #\nH include "{(pathlib.Path(td) / "there.h").as_posix()}"\n' + body % "")
            self.assertIn("compile failed", done)
            self.assertNotIn("first_line", done)


if __name__ == "__main__":
    unittest.main()
