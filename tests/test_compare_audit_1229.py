"""Faults an audit of the A/B comparison and of the PDB reader found on 29 December 2026. Every listing here is made up."""
import contextlib
import pathlib
import struct
import tempfile
import unittest
from unittest import mock

from odl import pdb_reader, probe, toolchains


def record(leaf, payload):
    payload += bytes(-len(payload) % 4)
    return struct.pack("<HH", len(payload) + 2, leaf) + payload


def padded(entry):
    fill = -len(entry) % 4
    return entry + bytes(0xF0 + i for i in range(fill, 0, -1))


def rows(*parts):
    return "\n".join([*parts, ""])


def dump(*functions, gnu=False):
    """An x64 disassembly: (name, address, [(address, bytes, text, *relocations)])."""
    out = ["Disassembly of section .text:", ""]
    for name, start, code in functions:
        out.append(f"{start:016x} <{name}>:")
        for at, data, text, *relocs in code:
            out.append(f"{at:8x}: {data} \t{text}")
            out += [f"\t\t{r}" for r in relocs]
        out.append("")
    return "\n".join(out)


def side(text, name="probe_fn", **more):
    return probe.extract_objdump_proc(text, name, **more)


class WhichFunction(unittest.TestCase):
    """Finding 1: `S::probe_fn` before `probe_fn` was compared in its place."""

    def msvc(self, *procs):
        return "_TEXT\tSEGMENT\n" + "".join(f"{n} PROC\n\tmov\teax, {i}\n\tret\t0\n{n} ENDP\n" for i, n in enumerate(procs)) + "_TEXT\tENDS\n"

    def test_a_global_function_comes_first(self):
        one = "?probe_fn@@YAHH@Z"
        for other in ("?probe_fn@S@@QAEHH@Z", "?probe_fn@ns@@YAHH@Z", "??$probe_fn@H@@YAHH@Z", "?my_probe_fn@@YAHH@Z"):
            for order in ((other, one), (one, other)):
                with self.subTest(order):
                    asm = probe.extract_msvc_proc(self.msvc(*order), "probe_fn")
                    self.assertEqual(asm.symbol, one)
                    self.assertIn(f"mov eax, {order.index(one)}", asm.instructions)

    def test_every_way_of_writing_a_name(self):
        for want, others in (("_Z8probe_fni", ["_ZN1S8probe_fnEi", "_ZN2ns8probe_fnEi", "_Z8probe_fnIiET_S0_", "_Z11my_probe_fni"]),
                             ("__Z8probe_fni", ["__ZN1S8probe_fnEi"]), ("_ZL8probe_fni", ["_ZN1S8probe_fnEi"]),
                             ("_ZN12_GLOBAL__N_18probe_fnEi", ["_ZN1S8probe_fnEi"]),
                             ("probe_fn__Fi", ["probe_fn__1SFi", "probe_fn__Q22ns1SFi", "probe_fn_helper__Fi", "my_probe_fn__Fi", "probe_fn<i>__Fi"]),
                             ("_probe_fn", ["?probe_fn@S@@QAEHH@Z"]), ("@probe_fn@8", ["?probe_fn@S@@QAEHH@Z"])):
            for other in others:
                with self.subTest(want=want, other=other):
                    self.assertEqual(probe._name_of("probe_fn", [other, want]), want)
                    self.assertEqual(probe._name_of("probe_fn", [want, other]), want)

    def test_one_inside_a_class_is_found_when_it_is_the_only_one(self):
        for name in ("?probe_fn@S@@QAEHH@Z", "_ZN1S8probe_fnEi", "_ZNK1S8probe_fnEv", "probe_fn__1SFi", "probe_fn__Q22ns1SCFv", "??$probe_fn@H@@YAHH@Z"):
            self.assertEqual(probe._name_of("probe_fn", ["_Z4halff", name]), name)
        for name in ("?probe_fn@S@@QAEHH@Z", "_ZN1S8probe_fnEi", "probe_fn__1SFi"):
            self.assertEqual(probe._name_of("S::probe_fn", ["?probe_fn@T@@QAEHH@Z", "_Z8probe_fni", name]), name)

    def test_several_that_fit_are_refused_by_name(self):
        for names in (["?probe_fn@@YAHM@Z", "?probe_fn@@YAHH@Z"], ["_Z8probe_fnf", "_Z8probe_fni"], ["probe_fn__Ff", "probe_fn__Fi"],
                      ["?probe_fn@S@@QAEHH@Z", "?probe_fn@T@@QAEHH@Z"]):
            with self.subTest(names), self.assertRaises(probe.ProbeError) as why:
                probe._name_of("probe_fn", names)
            for name in names:
                self.assertIn(name, str(why.exception))
                self.assertEqual(probe._name_of(name, names), name)
        with self.assertRaises(probe.ProbeError):
            probe.extract_msvc_proc(self.msvc("?probe_fn@@YAHM@Z", "?probe_fn@@YAHH@Z"), "probe_fn")

    def test_a_part_that_gcc_split_off_is_no_second_one(self):
        self.assertEqual(probe._name_of("f", ["_Z1fi.part.0", "_Z1fi.cold", "_Z1fi"]), "_Z1fi")

    def test_codewarrior_listing(self):
        text = rows("probe_fn_helper__Fi:", "\tli r3, 1", ".endfn", "probe_fn__Fi:", "\tli r3, 2", ".endfn")
        asm = probe.extract_mwcc_proc(text, "probe_fn")
        self.assertEqual((asm.symbol, asm.instructions), ("probe_fn__Fi", ["li r3, 2"]))

    def test_borland_listing(self):
        def listing(*procs):
            return "_TEXT segment\n" + "".join(f"{p}\tproc\tnear\n\tmov eax,{i}\n\tret\n{p}\tendp\n" for i, p in enumerate(procs)) + "_TEXT ends\n"
        self.assertEqual(probe.extract_borland_proc(listing("@S@probe_fn$qqri", "@probe_fn$qqri"), "probe_fn").symbol, "@probe_fn$qqri")
        self.assertEqual(probe.extract_borland_proc(listing("@g$qqri", "@S@probe_fn$qqri"), "probe_fn").symbol, "@S@probe_fn$qqri")
        with self.assertRaisesRegex(probe.ProbeError, "could be any of 2"):
            probe.extract_borland_proc(listing("@probe_fn$qqrf", "@probe_fn$qqri"), "probe_fn")


class WhereItStands(unittest.TestCase):
    """Finding 4: the addresses in a disassembly change with what stands before the function."""

    def at(self, start, *, called="_Z3onei", jump=8, before=()):
        code = [(start, "85 ff", "test\tedi, edi"),
                (start + 2, "74 04", f"je\t{start + jump:#x} <_Z8probe_fni+{jump:#x}>"),
                (start + 4, "e8 00 00 00 00", f"call\t{start + 9:#x} <_Z8probe_fni+0x9>", f"{start + 5:016x}:  R_X86_64_PLT32\t{called}-0x4"),
                (start + 9, "c3", "ret")]
        return dump(*before, ("_Z8probe_fni", start, code))

    def test_a_function_that_moved_is_the_same(self):
        a = side(self.at(0))
        b = side(self.at(0x40, before=[("_Z5otherv", 0, [(0, "c3", "ret")])]))
        self.assertNotEqual(a.instructions, b.instructions)     # what people see stays as it was
        self.assertTrue(probe.same_code(a, b))
        self.assertFalse(probe.code_differs(a, b))

    def test_a_jump_or_a_call_elsewhere_is_not(self):
        a = side(self.at(0))
        for b in (side(self.at(0x40, jump=9)), side(self.at(0x40, called="_Z3twoi"))):
            self.assertFalse(probe.same_code(a, b))
            self.assertTrue(probe.code_differs(a, b))

    def test_filling_after_the_function(self):
        ret = [(0, "31 c0", "xor\teax, eax"), (2, "c3", "ret")]
        fill = [(3, "0f 1f 40 00", "nop\tdword ptr [rax]")]
        after = ("_Z5otherv", 0x10, [(0x10, "c3", "ret")])
        a, b = side(dump(("probe_fn", 0, ret))), side(dump(("probe_fn", 0, ret + fill), after))
        self.assertTrue(probe.same_code(a, b))
        self.assertIn("nop dword ptr [rax]", b.instructions)
        # Without a return before it the code goes on into it, and its size may say that it is no filling.
        on = [(0, "31 c0", "xor\teax, eax")]
        self.assertFalse(probe.same_code(side(dump(("probe_fn", 0, on), after)), side(dump(("probe_fn", 0, on + fill), after))))
        self.assertFalse(probe.same_code(a, side(dump(("probe_fn", 0, ret + fill), after), sizes={"probe_fn": 7})))

    def test_a_jump_into_the_last_rows_keeps_them(self):
        code = [(0, "74 01", "je\t0x3 <probe_fn+0x3>"), (2, "c3", "ret"), (3, "90", "nop")]
        after = ("g", 4, [(4, "c3", "ret")])
        self.assertEqual(side(dump(("probe_fn", 0, code), after)).compare[-1], "nop")

    def test_more_data_in_the_file_is_no_change_of_the_code(self):
        a, b = side(self.at(0)), side(self.at(0x40))
        b.compare.append(".rodata 4 0000c03f")
        self.assertFalse(probe.same_code(a, b))
        self.assertFalse(probe.code_differs(a, b))


class WhichStaticFunction(unittest.TestCase):
    """Finding 10: a call inside a section has no relocation, and the name beside it was left out."""

    def calls(self, name, factor=3, *more):
        return side(dump(("_Z8probe_fni", 0, [(0, "e8 0b 00 00 00", f"call\t0x10 <{name}>"), (5, "c3", "ret")]),
                         (name, 0x10, [(0x10, "6b c7 03", f"imul\teax, edi, {factor:#x}"), (0x13, "c3", "ret")]), *more))

    def test_another_function_is_a_difference(self):
        a, b = self.calls("_ZL2f1i", 3), self.calls("_ZL2f2i", 5)
        self.assertFalse(probe.same_code(a, b))
        self.assertTrue(probe.code_differs(a, b))
        self.assertIn("_zl2f1i", a.instructions[0])

    def test_a_new_name_alone_is_none(self):
        self.assertTrue(probe.same_code(self.calls("_ZL2f1i"), self.calls("_ZL2g1i")))

    def test_it_is_no_new_name_when_the_old_one_is_still_there(self):
        still = ("_ZL2f1i", 0x20, [(0x20, "c3", "ret")])
        self.assertFalse(probe.same_code(self.calls("_ZL2f1i"), self.calls("_ZL2f2i", 3, still)))

    def test_the_address_of_one(self):
        def lea(name):
            return side(dump(("_Z8probe_fnv", 0, [(0, "48 8d 3d 09 00 00 00", f"lea\trdi, [rip + 0x9]        # 0x10 <{name}>"), (7, "c3", "ret")]),
                             (name, 0x10, [(0x10, "c3" if "1" in name else "90", "ret" if "1" in name else "nop")])))

        def absolute(first, second):
            return side(dump(("probe_fn", 0, [(0, "bf 00 00 00 00", "mov\tedi, 0x0", "0000000000000001:  R_X86_64_32\t.text+0x10"), (5, "c3", "ret")]),
                             (first, 0x10, [(0x10, "c3", "ret")]), (second, 0x20, [(0x20, "90", "nop")])))

        self.assertTrue(probe.same_code(lea("_ZL2f1i"), lea("_ZL2f1i")))
        self.assertFalse(probe.same_code(lea("_ZL2f1i"), lea("_ZL2f2i")))
        self.assertTrue(probe.same_code(absolute("f1", "f2"), absolute("f1", "f2")))
        self.assertFalse(probe.same_code(absolute("f1", "f2"), absolute("f2", "f1")))


class Constants(unittest.TestCase):
    """Finding 8: MSVC writes -1 or 65535 for the same two bytes."""

    def same(self, a, b):
        return probe.same_code(*(probe.extract_msvc_proc(f"_TEXT\tSEGMENT\nf PROC\n\t{row}\n\tret\t0\nf ENDP\n_TEXT\tENDS\n", "f") for row in (a, b)))

    def test_two_bytes(self):
        for row in ("mov\tWORD PTR [ecx], %s", "mov\tax, %s", "mov\tr8w, %s", "test\tWORD PTR [ecx], %s"):
            self.assertTrue(self.same(row % "-1", row % "65535"), row)
            self.assertFalse(self.same(row % "-1", row % "65534"), row)
            self.assertFalse(self.same(row % "-1", row % "255"), row)

    def test_where_the_size_or_the_form_may_differ(self):
        for row in ("mov\tDWORD PTR [ecx], %s", "mov\teax, %s", "cmp\tWORD PTR [ecx], %s", "add\tax, %s"):
            self.assertFalse(self.same(row % "-1", row % "65535"), row)


class ConstantsAmongVariables(unittest.TestCase):
    """Finding 3: CodeWarrior for the GameCube puts a constant table in .data, where its values were not compared."""

    def object(self, value):
        names = b"\0.data\0.symtab\0.strtab\0.shstrtab\0"
        strings, symbols = b"\0t\0", b"\0" * 16 + struct.pack(">IIIBBH", 1, 0, 4, 0x11, 0, 1)
        parts = [(names.index(b".data"), 1, 3, struct.pack(">I", value), 0, 0), (names.index(b".symtab"), 2, 0, symbols, 3, 16),
                 (names.index(b".strtab"), 3, 0, strings, 0, 0), (names.index(b".shstrtab"), 3, 0, names, 0, 0)]
        heads, body = b"\0" * 40, b""
        for name, kind, flags, content, link, size in parts:
            heads += struct.pack(">10I", name, kind, flags, 0, 52 + len(body), len(content), link, 1, 4, size)
            body += content
        head = b"\x7fELF\x01\x02\x01" + b"\0" * 9 + struct.pack(">HHIIIIIHHHHHH", 1, 20, 1, 0, 0, 52 + len(body), 0, 52, 0, 0, 40, 5, 4)
        return head + body + heads

    def test_a_changed_value(self):
        text = "00000000 <f>:\n   0:\t80 60 00 00 \tlwz     r3,0(0)\n\t\t\t0: R_PPC_EMB_SDA21\tt\n   4:\t4e 80 00 20 \tblr\n"
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "a.o"

            def one(value, **more):
                path.write_bytes(self.object(value))
                return probe._add_object_data(side(text, "f"), path, **more)

            self.assertTrue(probe.same_code(one(1), one(2)))        # elsewhere this is the first value of a variable
            self.assertFalse(probe.same_code(one(1, const_apart=False), one(2, const_apart=False)))
            self.assertTrue(probe.same_code(one(1, const_apart=False), one(1, const_apart=False)))
            self.assertFalse(probe.code_differs(one(1, const_apart=False), one(2, const_apart=False)))


class Names(unittest.TestCase):
    def test_a_name_with_an_angle_bracket(self):
        """Finding 12: the body of a lambda was read as the end of the function before it."""
        def text(value):
            return dump(("?probe_fn@@YAHH@Z", 0, [(0, "c3", "ret")]),
                        ("??R<lambda_0>@?0??probe_fn@@YAHH@Z@QEBA@H@Z", 0x10, [(0x10, "b8 01 00 00 00", f"mov\teax, {value}"), (0x15, "c3", "ret")]))
        asm = side(text(1))
        self.assertEqual((asm.symbol, asm.instructions), ("?probe_fn@@YAHH@Z", ["ret"]))
        self.assertTrue(probe.same_code(asm, side(text(2))))


class XboxParameters(unittest.TestCase):
    """Finding 9: the Xbox 360 compilers give the place of a parameter in a comment only."""

    def f(self, name, place=132, other="b", second=140):
        return probe.extract_msvc_proc(rows("\t.section .text", "f PROC NEAR", f"\tstw          r3,{name}$(r1)\t\t; {place} ({place:x}h)",
                                            f"\tstw          r4,{other}$(r1)\t\t; {second} ({second:x}h)",
                                            f"\tlbz          r9,{name}$+1(r1)\t\t; {place + 1} ({place + 1:x}h)", "\tblr", "f ENDP"), "f")

    def test_another_name_is_the_same_and_another_place_is_not(self):
        self.assertTrue(probe.same_code(self.f("a"), self.f("count")))
        self.assertTrue(probe.same_code(self.f("a"), self.f("b", other="a")))
        self.assertFalse(probe.same_code(self.f("a"), self.f("a", place=136)))
        self.assertFalse(probe.same_code(self.f("a"), self.f("a", place=140, second=132)))


class PdbTypes(unittest.TestCase):
    """Finding 5: how the types of a PDB are written, and which are left out."""

    def read(self, build, ptr_size=4):
        records = []

        def add(leaf, payload):
            records.append(record(leaf, payload))
            return 0x1000 + len(records) - 1

        def struct_(name, members, size):
            fields = b"".join(padded(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, ti, at) + n.encode() + b"\0") for n, ti, at in members)
            return add(pdb_reader.LF_STRUCTURE, struct.pack("<HHIIIH", len(members), 0, add(pdb_reader.LF_FIELDLIST, fields), 0, 0, size) + name.encode() + b"\0")

        build(add, struct_)
        body = b"".join(records)
        tpi = struct.pack("<IIIII", 20040203, 56, 0x1000, 0x1000 + len(records), len(body)) + b"\0" * 36 + body

        class Msf:
            def read_stream(self, _index, max_bytes=None):
                return tpi

        return {t["name"]: t for t in pdb_reader.read_pdb_types(Msf(), ptr_size=ptr_size)}

    def types_of(self, build, ptr_size=4):
        return {f["name"]: (f["type"], f.get("size")) for f in self.read(build, ptr_size)["Holder"]["fields"]}

    INT, FLOAT, VOID = 0x74, 0x40, 0x03

    def test_arrays_and_functions(self):
        def build(add, struct_):
            def pointer(to, attrs=0x0A, more=b""):
                return add(pdb_reader.LF_POINTER, struct.pack("<II", to, attrs) + more)

            def array(of, size):
                return add(pdb_reader.LF_ARRAY, struct.pack("<IIH", of, 0x75, size) + b"\0")

            def function(result, *args):
                return add(pdb_reader.LF_PROCEDURE, struct.pack("<IBBHI", result, 0, 0, len(args), add(pdb_reader.LF_ARGLIST, struct.pack(f"<I{len(args)}I", len(args), *args))))

            row = array(self.INT, 12)
            callback = pointer(function(self.INT, self.INT, self.FLOAT))
            maker = pointer(function(pointer(function(self.FLOAT, self.FLOAT)), self.INT))
            members = [("m", array(row, 24)), ("row", pointer(row)), ("fp", callback), ("fps", array(callback, 12)), ("maker", maker),
                       ("log", pointer(function(self.VOID, 0x470, 0))), ("fixed", pointer(self.INT, 0x40A))]
            struct_("Holder", [(n, ti, i * 32) for i, (n, ti) in enumerate(members)], 256)
        self.assertEqual({n: t for n, (t, _size) in self.types_of(build).items()}, {
            "m": "int[2][3]", "row": "int(*)[3]", "fp": "int(*)(int, float)", "fps": "int(*[3])(int, float)", "maker": "float(*(*)(int))(float)",
            "log": "void(*)(char*, ...)", "fixed": "int* const"})

    def test_pointers_to_members(self):
        for told in (True, False):      # Visual C++ 2005 gives the kind but no size
            def build(add, struct_, told=told):
                box = struct_("Box", [("a", self.INT, 0)], 4)
                args = add(pdb_reader.LF_ARGLIST, struct.pack("<II", 1, self.INT))
                method = add(pdb_reader.LF_MFUNCTION, struct.pack("<IIIBBHIi", self.INT, box, 0, 0, 0, 1, args, 0))
                data = add(pdb_reader.LF_POINTER, struct.pack("<IIIH", self.INT, 0x4C | told * 4 << 13, box, 1))
                code = add(pdb_reader.LF_POINTER, struct.pack("<IIIH", method, 0x6C | told * 16 << 13, box, 6))
                struct_("Holder", [("d", data, 0), ("f", code, 8), ("p", 0x674, 24)], 32)
            with self.subTest(told=told):
                self.assertEqual(self.types_of(build, 8), {"d": ("int Box::*", 4), "f": ("int(Box::*)(int)", 16), "p": ("int*", None)})

    def test_names_that_differ_in_case_and_short_ones(self):
        def build(add, struct_):
            struct_("node", [("a", self.INT, 0)], 4)
            struct_("Node", [("a", self.INT, 0), ("b", self.INT, 4)], 8)
            v = struct_("V", [("x", self.FLOAT, 0), ("y", self.FLOAT, 4)], 8)
            struct_("Holder", [("dir", add(pdb_reader.LF_ARRAY, struct.pack("<IIH", v, 0x75, 16) + b"\0"), 0)], 16)
        found = self.read(build)
        self.assertEqual({n: found[n]["size"] for n in ("node", "Node", "V")}, {"node": 4, "Node": 8, "V": 8})
        self.assertEqual(found["Holder"]["fields"][0]["type"], "V[2]")

    def test_a_long_enum(self):
        def build(add, _struct):
            fields = b"".join(padded(struct.pack("<HHH", pdb_reader.LF_ENUMERATE, 3, i) + b"K%d\0" % i) for i in range(700))
            add(pdb_reader.LF_ENUM, struct.pack("<HHII", 700, 0, self.INT, add(pdb_reader.LF_FIELDLIST, fields)) + b"Many\0")
        self.assertEqual(len(self.read(build)["Many"]["fields"]), 700)

    def test_a_type_that_refers_to_itself(self):
        def build(add, struct_):
            loop = add(pdb_reader.LF_POINTER, struct.pack("<II", 0x1000, 0x0A))
            args = add(pdb_reader.LF_ARGLIST, struct.pack("<3I", 2, 0x1002, 0x1002))
            struct_("Holder", [("p", loop, 0), ("f", add(pdb_reader.LF_PROCEDURE, struct.pack("<IBBHI", 0x1002, 0, 0, 2, args)), 4)], 8)
        self.assertIn("type_0x1000", self.types_of(build)["p"][0])


class WithACompiler(unittest.TestCase):
    """The same with whatever compilers are here."""

    HELPERS = "static __attribute__((noinline)) int {0}(int a) {{ return a * 3 + 1; }} static __attribute__((noinline)) int two(int a) {{ return a * 5; }} "

    def test_clang(self):
        found = [t for t in toolchains.discover_toolchains().values() if t.id in ("x64/clang", "aarch64/clang")]
        if not found:
            self.skipTest("no clang here")
        # Without a disassembler for the target the listing is compared. It has no code of the other functions, so there a
        # renamed static function is not shown to be the same.
        for tc, listing in [(tc, listing) for tc in found for listing in (False, True)]:
            if not listing and (tc.parser != "objdump" or not probe._find_disassembler(tc)):
                continue
            with (self.subTest(tc.id, listing=listing), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td,
                  mock.patch.object(probe, "_find_disassembler", return_value=[]) if listing else contextlib.nullcontext()):
                def one(source, tag, tc=tc, td=td):
                    return probe._compile_side(tc, source, "-O2", "probe_fn", tag, pathlib.Path(td), lang="cpp")
                a = one(self.HELPERS.format("one") + "int probe_fn(int a) { return one(a) + two(a); }", "side_a")
                renamed = one(self.HELPERS.format("uno") + "int probe_fn(int a) { return uno(a) + two(a); }", "side_b")
                other = one(self.HELPERS.format("one") + "int probe_fn(int a) { return two(a) + two(a + 1); }", "side_b")
                moved = one("int before(int a) { return a / 7; } " + self.HELPERS.format("one") + "int probe_fn(int a) { return one(a) + two(a); }", "side_b")
                self.assertEqual(probe.same_code(a, renamed), not listing)
                self.assertFalse(probe.same_code(a, other))
                self.assertFalse(probe.code_differs(a, moved))


if __name__ == "__main__":
    unittest.main()
