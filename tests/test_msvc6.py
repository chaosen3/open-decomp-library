"""Visual C++ 6.0: the names of its editions, its old listings, and flags a compiler does not know."""
import contextlib
import io
import json
import pathlib
import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

from odl import (bisect, checker, cli, companion, compiler_worker, crosscheck, fingerprint, matching, playground, probe, profiles, prove, server, store,
                 toolchains, wall)

RTM, SP5, PP = "x86/msvc-6.0-rtm", "x86/msvc-6.0-sp5", "x86/msvc-6.0-sp5pp"
UNKNOWN = "x86/msvc-12.00"
#: C2 version of each edition, as cl writes versions
C2 = {"rtm": "12.00.8168", "sp3": "12.00.8447", "sp4": "12.00.8799", "sp5": "12.00.8966", "sp5pp": "13.00.9044", "sp6": "12.00.9782"}
CL = {e: "12.00.8168" if e in ("rtm", "sp3") else "12.00.8804" for e in C2}


def version(edition: str) -> str:
    return f"{CL[edition]} (C2 {C2[edition]})"


class NameTests(unittest.TestCase):
    def test_an_edition_keeps_its_name(self):
        for text, want in (
            (RTM, RTM), (SP5, SP5), (PP, PP), ("x86/msvc-6.0-sp6", "x86/msvc-6.0-sp6"), ("x86/msvc-6.0-sp0", RTM), ("x86/vc6pp5", PP),
            ("VC6 SP5 x86", SP5), ("Visual C++ 6.0 SP5 with the Processor Pack x86", PP), ("msvc6.5pp x86", PP), ("msvc6.6 x86", "x86/msvc-6.0-sp6"),
            ("x86/msvc-6.0-sp5-pp", PP), ("x86/msvc-6.0", UNKNOWN), ("x86/vc6", UNKNOWN), ("msvc6.0 x86", UNKNOWN), (UNKNOWN, UNKNOWN),
            # not Visual C++ 6.0
            ("x86/msvc-2008-sp1", "x86/msvc-2008-sp1"), ("x86/msvc-13.10", "x86/msvc-13.10"), ("x64/msvc-19.29", "x64/msvc-19.29"),
        ):
            with self.subTest(text):
                self.assertEqual(matching.compiler_id(text), want)

    def test_the_c2_build_names_the_edition(self):
        for e in C2:
            for name in (f"x86/msvc-6.0-{e}", "x86/msvc-6.0", "x86/vc6", UNKNOWN):
                with self.subTest(edition=e, name=name):
                    self.assertEqual(matching.recorded_id(name, version(e)), f"x86/msvc-6.0-{e}")

    def test_a_wrong_edition_is_refused(self):
        for name, ver, use in ((SP5, version("sp5pp"), PP), (PP, version("sp5"), SP5), (RTM, version("sp3"), "x86/msvc-6.0-sp3"), (SP5, version("sp6"), "x86/msvc-6.0-sp6"),
                               (SP5, "12.00.8168", RTM), (RTM, "12.00.8804", SP5), ("x86/vc6pp5", version("sp6"), "x86/msvc-6.0-sp6")):
            with self.subTest(name=name, version=ver), self.assertRaisesRegex(ValueError, f"use .*{use}(?![a-z0-9])"):
                matching.recorded_id(name, ver)

    def test_without_a_c2_build_the_name_counts(self):
        for name, ver, want in ((SP5, "12.00.8804", SP5), (PP, "12.00.8804", PP), (RTM, "12.00.8168", RTM), ("x86/vc6pp5", "12.00.8804", PP),
                                ("x86/msvc-6.0", "12.00.8804", UNKNOWN), ("x86/vc6", "12.00.8168", UNKNOWN), (UNKNOWN, "12.00.8804", UNKNOWN)):
            with self.subTest(name=name, version=ver):
                self.assertEqual(matching.recorded_id(name, ver), want)

    def test_a_question_finds_its_edition(self):
        for asked, have, same in ((SP5, SP5, True), (SP5, PP, False), (PP, SP5, False), (RTM, SP5, False), (SP5, UNKNOWN, False),
                                  ("x86/msvc-6.0", SP5, True), ("x86/vc6", RTM, True), ("VC6", PP, True), (UNKNOWN, PP, True), ("x86/msvc-2003", SP5, False)):
            with self.subTest(asked=asked, have=have):
                self.assertIs(matching.same_toolchain(asked, have), same)

    def test_a_rule_for_plain_vc6_is_a_rule_for_sp5(self):
        for rule in ("x86/msvc-6.0", "x86/vc6", UNKNOWN, SP5):
            self.assertTrue(matching.own_compiler(rule, SP5, version("sp5")), rule)
            for e in ("rtm", "sp5pp"):
                self.assertFalse(matching.own_compiler(rule, f"x86/msvc-6.0-{e}", version(e)), (rule, e))
        self.assertTrue(matching.own_compiler(PP, "x86/vc6pp5", version("sp5pp")))
        self.assertFalse(matching.own_compiler(PP, SP5, version("sp5")))


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = pathlib.Path(td.name)

    def vc6(self, folder: str, edition: str, c2_name: str = "C2.EXE") -> pathlib.Path:
        """An installation without a compiler: CL.EXE is empty, C2 has nothing but a version block."""
        root = self.dir / folder
        (root / "Bin").mkdir(parents=True)
        (root / "Include").mkdir()
        (root / "Bin" / "CL.EXE").touch()
        major, minor, build = (int(p) for p in C2.get(edition, edition).split("."))
        block = struct.pack("<2I4H", 0xFEEF04BD, 0x10000, minor, major, 0, build)
        (root / "Bin" / c2_name).write_bytes(b"MZ" + b"\0" * 77 + block + b"\0" * 40)
        return root

    def discover(self, *roots: pathlib.Path, config: str = "") -> dict[str, toolchains.Toolchain]:
        def cl_version(cl: pathlib.Path) -> tuple[str, str]:
            name = cl.parent.parent.name
            return CL.get(name.rpartition("-")[2], "12.00.8804"), "80x86"

        with mock.patch.object(toolchains, "_probe_msvc_version", side_effect=cl_version), mock.patch.object(toolchains.shutil, "which", return_value=None), \
                mock.patch.object(pathlib.Path, "cwd", return_value=self.dir), mock.patch.object(toolchains, "__file__", str(self.dir / "a" / "odl" / "toolchains.py")), mock.patch.dict("os.environ", {"ODL_TOOLCHAINS": "", "ODL_MSVC_ROOTS": ""}):
            found = toolchains.discover_toolchains(config or None, list(roots))
        return {i: t for i, t in found.items() if str(self.dir) in t.compiler}

    def test_each_edition_is_found_under_its_own_name(self):
        roots = [self.vc6(f"vc-{e}", e, "c2.dll" if e == "sp6" else "C2.EXE") for e in C2]
        found = self.discover(*roots)
        self.assertEqual(set(found), {f"x86/msvc-6.0-{e}" for e in C2})
        for e in C2:
            tc = found[f"x86/msvc-6.0-{e}"]
            self.assertEqual(tc.version, version(e))
            self.assertEqual(matching.recorded_id(tc.id, tc.version), tc.id)
            self.assertEqual([pathlib.Path(i).name.lower() for i in tc.include_dirs], ["include"])
            for alias in tc.aliases:
                self.assertEqual(matching.recorded_id(alias, tc.version), tc.id, alias)
        for name, want in (("x86/msvc-6.0", SP5), ("x86/vc6", SP5), (UNKNOWN, SP5), ("x86/vc6pp5", PP)):
            self.assertEqual(toolchains.resolve_toolchain(name, found).id, want, name)

    def test_the_first_of_a_line_stands_for_the_others(self):
        found = self.discover(self.vc6("vc-sp6", "sp6"), self.vc6("vc-sp3", "sp3"))
        for name, want in (("x86/msvc-6.0", "sp6"), (SP5, "sp6"), ("x86/msvc-6.0-sp4", "sp6"), (RTM, "sp3")):
            self.assertEqual(toolchains.resolve_toolchain(name, found).id, f"x86/msvc-6.0-{want}", name)
        self.assertIsNone(toolchains.resolve_toolchain(PP, found))

    def test_plain_vc6_is_never_the_first_release_or_the_processor_pack(self):
        found = self.discover(self.vc6("vc-rtm", "rtm"), self.vc6("vc-sp5pp", "sp5pp"))
        self.assertEqual(set(found), {RTM, PP})
        for name in ("x86/msvc-6.0", "x86/vc6", UNKNOWN, SP5):
            self.assertIsNone(toolchains.resolve_toolchain(name, found), name)

    def test_an_edition_odl_does_not_know(self):
        found = self.discover(self.vc6("vc-odd", "12.00.8500"))
        self.assertEqual({i: t.version for i, t in found.items()}, {UNKNOWN: "12.00.8804 (C2 12.00.8500)"})
        self.assertEqual(toolchains.resolve_toolchain("x86/vc6", found).id, UNKNOWN)
        self.assertIsNone(toolchains.resolve_toolchain(SP5, found))

    def test_a_toolchains_file_with_three_editions_needs_no_other_names(self):
        path = self.dir / "toolchains.json"
        path.write_text(json.dumps({"toolchains": [
            {"id": i, "driver": "msvc", "arch": "x86", "isa_pack": "x86-msvc", "compiler": f"{self.dir}/{i[-4:]}/CL.EXE", "version": v}
            for i, v in ((RTM, "12.00.8168"), (SP5, "12.00.8804"), (PP, "12.00.8804"))]}), encoding="utf-8")
        found = self.discover(config=str(path))
        for name, want in (("x86/msvc-6.0", SP5), ("x86/msvc-6.0-sp6", SP5), ("x86/msvc-6.0-sp3", RTM), (UNKNOWN, SP5), (PP, PP)):
            self.assertEqual(toolchains.resolve_toolchain(name, found).id, want, name)

    def test_capitals_count_on_linux(self):
        real = pathlib.Path.is_file

        def is_file(self, **kw):        # as on a file system where cl.exe and CL.EXE are two files
            return real(self, **kw) and self.name in {p.name for p in self.parent.iterdir()}

        with mock.patch.object(pathlib.Path, "is_file", is_file):
            found = self.discover(self.vc6("vc-sp5", "sp5"))
        self.assertEqual([pathlib.Path(t.compiler).name for t in found.values()], ["CL.EXE"])

    def test_known_folders_are_searched(self):
        for folder, e in (("vc6sp5", "sp5"), ("toolchains/vc6sp5pp", "sp5pp"), ("vc6rtm", "rtm")):
            self.vc6(folder, e)
        with mock.patch.dict(CL, {"vc6rtm": "12.00.8168"}):
            self.assertEqual(set(self.discover()), {RTM, SP5, PP})

    def test_a_c2_without_a_version_block(self):
        root = self.vc6("vc-sp5", "sp5")
        (root / "Bin" / "C2.EXE").write_bytes(b"MZ\xbd\x04\xef\xfe")
        self.assertEqual({i: t.version for i, t in self.discover(root).items()}, {UNKNOWN: "12.00.8804"})


class FlagNameTests(unittest.TestCase):
    def test_flags_of_the_old_compilers(self):
        for tc in (SP5, "x86/vc6", "x86/vc6pp5", "x86/msvc-2003"):
            flags = "/Ow /Gd /Ge /Gf /Gh /Gz /GZ /Gs /Gs4096 /Zp /Zp1 /Zp16 /QIfdiv /QIfdiv- /G6 /Op"
            self.assertEqual(probe.validate_probe_flags(flags, tc), flags.split())
        for flags, tc in (("/Gz1", SP5), ("/Zp3", SP5), ("/Gs12345678", SP5), ("/QIfdivx", SP5), ("/Zi", SP5), ("/Fdx", "x86/vc6"), ("-O2", "x86/vc6"), ("/Gz", "x86/gcc")):
            with self.subTest(flags=flags, tc=tc), self.assertRaises(probe.ProbeError):
                probe.validate_probe_flags(flags, tc)


def old_listing(*rows: str, cpu: str = ".386P", more: str = "") -> str:
    """An invented listing in the form Visual C++ 6.0 writes."""
    return f"\tTITLE\tt.cpp\n\t{cpu}\n_TEXT\tSEGMENT\n_probe_fn PROC NEAR\n" + "".join(f"\t{r}\n" for r in rows) + f"_probe_fn ENDP\n_TEXT\tENDS\n{more}END\n"


class SpellingTests(unittest.TestCase):
    def rows(self, *rows: str, **kw) -> list[str]:
        return probe.extract_msvc_proc(old_listing(*rows, **kw), "probe_fn").instructions

    def test_constants_have_their_later_names(self):
        for old, new in (("4@3fff8000000000000000", "3f800000"), ("8@3fff8000000000000000", "3ff0000000000000"), ("4@bfff8000000000000000", "bf800000"),
                         ("4@3ffbcccccd0000000000", "3dcccccd"), ("8@4000c90fdaa22168c000", "400921fb54442d18"), ("4@00000000000000000000", "00000000"),
                         ("4@80000000000000000000", "80000000"), ("4@3f6a8000000000000000", "00000001"), ("4@7fff8000000000000000", "7f800000"),
                         ("8@ffff8000000000000000", "fff0000000000000")):
            with self.subTest(old):
                self.assertEqual(probe._new_spelling(f"__real@{old}"), f"__real@{new}")
        self.assertEqual(self.rows("fmul\tDWORD PTR __real@4@40008000000000000000"), ["fmul dword ptr __real@40000000"])

    def test_different_constants_stay_different(self):
        names = [f"__real@{size}@{top}{mantissa}" for size in "48" for top in ("3fff", "bfff", "4000") for mantissa in ("8000000000000000", "c000000000000000")]
        self.assertEqual(len({probe._new_spelling(n) for n in names}), len(names))
        # not a number of its size, or not a constant's name
        for name in ("__real@4@43ff8000000000000000", "__real@4@3fff8000000000000000ab", "__real@3f800000", "my__real@4"):
            self.assertEqual(probe._new_spelling(name), name)

    def test_names_in_code(self):
        self.assertEqual(self.rows("mov\teax, DWORD PTR fs:__except_list", "push\tOFFSET FLAT:_table", "mov\tecx, DWORD PTR _?s@?1??probe_fn@@YAHXZ@4HA"),
                         ["mov eax, dword ptr fs:0", "push offset _table", "mov ecx, dword ptr ?s@?1??probe_fn@@yahxz@4ha"])
        # x64 compilers write FLAT to this day, and rules name it
        self.assertEqual(self.rows("lea\trcx, OFFSET FLAT:table", cpu="include listing.inc"), ["lea rcx, offset flat:table"])
        # a function's own underscore is not a static's
        self.assertEqual(self.rows("call\t_take"), ["call _take"])

    def test_the_whole_listing_has_the_later_names_too(self):
        asm = probe.extract_msvc_proc(old_listing("fld\tDWORD PTR __real@4@3fff8000000000000000", more="__real@4@3fff8000000000000000 DD 03f800000r\n"), "probe_fn")
        self.assertNotIn("__real@4@", asm.full_text)
        self.assertIn("__real@3f800000 DD", asm.full_text)

    def test_label_numbers_do_not_make_a_difference(self):
        def side(n: int, *more: str) -> probe.CompiledAsm:
            return probe.extract_msvc_proc(old_listing("test\teax, eax", f"je\tSHORT $L{n}", *more, "inc\teax", f"$L{n}:", "ret\t0"), "probe_fn")

        self.assertTrue(probe.same_code(side(240), side(251)))
        self.assertFalse(probe.same_code(side(240), side(251, "nop")))
        self.assertEqual(probe._neutral_labels(["je $L9", "jmp $L12", "je $L9", "mov eax, $T12"]), ["je $L0", "jmp $L1", "je $L0", "mov eax, $T12"])

    def test_two_labels_are_not_one(self):
        def side(first: int, second: int) -> probe.CompiledAsm:
            return probe.extract_msvc_proc(old_listing(f"je\tSHORT $L{first}", "inc\teax", "$L10:", "inc\teax", f"jmp\tSHORT $L{second}", "$L20:", "ret\t0"), "probe_fn")

        self.assertTrue(probe.same_code(side(10, 20), side(10, 20)))
        self.assertFalse(probe.same_code(side(10, 20), side(20, 10)))


def warned(*flags: str, words: str = "cl : Command line warning D4002 : ignoring unknown option '{}'") -> str:
    return "".join(words.format(f) + "\n" for f in flags)


class LostFlagTests(unittest.TestCase):
    def lost(self, flags: str, printed: str, arch: str = "x86", listing: str = "") -> tuple[str, ...]:
        return probe._lost_flags(printed, flags.split(), arch, listing)

    def test_what_changes_nothing(self):
        for flags, said, arch in (
            ("/O2 /GS-", ("/GS", "/G-"), "x86"),        # as Visual C++ 6.0 says it
            ("/O2 /GS- /GS-", ("/GS", "/G-") * 2, "x86"),
            ("/O2 /GS- /GR-", ("/G-",), "x86"),         # as 2003 says it
            ("/arch:IA32", ("/arch:I", "/arch:A", "/arch:3", "/arch:2"), "x86"), ("/arch:IA32", ("/arch:IA32",), "x86"),
            ("/fp:precise", ("/fp:precise",), "x86"), ("/arch:SSE2", ("/arch:SSE2",), "x64"),
            ("/Zc:threadSafeInit-", ("/Zc:threadSafeInit-",), "x64"), ("/O2", (), "x86"),
        ):
            with self.subTest(flags):
                self.assertEqual(self.lost(flags, warned(*said), arch), ())

    def test_what_matters(self):
        for flags, said, arch in (
            ("/fp:fast", ("/fp:fast",), "x86"), ("/fp:strict", ("/fp:strict",), "x86"), ("/arch:SSE", ("/arch:SSE",), "x86"), ("/arch:SSE2", ("/arch:SSE2",), "x86"),
            ("/arch:IA32", ("/arch:IA32",), "x64"), ("/Ob3", ("/Ob3",), "x64"), ("/Op", ("/Op",), "x86"), ("/arch:AVX2", ("/arch:A", "/arch:V", "/arch:X", "/arch:2"), "x86"),
            ("/Zc:threadSafeInit", ("/Zc:threadSafeInit",), "x64"), ("/GS", ("/GS",), "x86"), ("/std:c++14", ("/std:c++14",), "x64"), ("/utf-8", ("/utf-8",), "x64"),
        ):
            with self.subTest(flags):
                self.assertEqual(self.lost(f"/O2 {flags}", warned(*said), arch), (flags,))

    def test_only_the_dropped_flag_is_named(self):
        self.assertEqual(self.lost("/O2 /GS- /fp:fast /arch:IA32", warned("/GS", "/G-", "/fp:fast", "/arch:IA32")), ("/fp:fast",))
        self.assertEqual(self.lost("/fp:precise /fp:fast", warned("/fp:precise", "/fp:fast")), ("/fp:fast",))

    def test_2003_turns_the_buffer_checks_on(self):
        self.assertEqual(self.lost("/O2 /GS- /GR-", warned("/G-"), listing="mov eax, DWORD PTR ___security_cookie"), ("/GS-",))

    def test_a_flag_read_by_letters_and_partly_obeyed(self):
        """An old compiler obeys the letters that are options of their own and does not report those."""
        self.assertEqual(self.lost("/O2 /arch:SSE2", warned("/arch:S", "/arch:S", "/arch:2")), ("/arch:SSE2",))

    def test_other_warnings_and_other_languages(self):
        words = "cl : Command line warning D9007 : '{}' requires '/Zi or /ZI'; option ignored"
        self.assertEqual(self.lost("/Gm", warned("/Gm", words=words)), ("/Gm",))
        self.assertEqual(self.lost("/Op", warned("/Op", words="cl : Befehlszeile warning D9002 : Unbekannte Option \"{}\" wird ignoriert.")), ("/Op",))
        self.assertEqual(self.lost("/O2 /W4", "side_a.cpp(3) : warning C4002: too many actual parameters for macro '/x'\n"), ())
        self.assertEqual(self.lost("/O2 /TP", warned("/O2", words="cl : Command line warning D4025 : overriding '{}' with '/Od'")), ())


#: A stand-in cl: prints the warnings FAKE_SAYS has for its flags, then writes the rows after "//@" as a listing.
FAKE_CL = r'''
import json, os, re, sys
src = open(sys.argv[-1], encoding="utf-8").read()
for flag in sys.argv[1:-1]:
    for said in json.loads(os.environ["FAKE_SAYS"]).get(flag, ()):
        print("cl : Command line warning D4002 : ignoring unknown option '%s'" % said, file=sys.stderr)
bad = re.search(r"//ERR (.*)", src)
if bad:
    print("side_a.cpp(1) : error " + bad.group(1))
    sys.exit(2)
rows = re.search(r"//@(.*)", src).group(1).split("|")
with open(next(a[3:] for a in sys.argv if a.startswith("/Fa")), "w", encoding="utf-8") as f:
    f.write("\t.386P\n_probe_fn PROC NEAR\n" + "".join("\t%s\n" % r for r in rows) + "_probe_fn ENDP\nEND\n")
'''
SAYS = {"/fp:fast": ["/fp:fast"], "/fp:precise": ["/fp:precise"], "/GS-": ["/GS", "/G-"], "/arch:SSE": ["/arch:SSE"]}


def rule(a: str = "neg eax|ret 0", b: str = "ret 0", flags: str = "/O2", toolchain: str = SP5, **more) -> dict:
    return {"mode": "synthetic", "toolchain": toolchain, "flags": flags, "symbol": "probe_fn", "lang": "cpp",
            "source_a": f"int probe_fn(int a) {{ return a; }} //@{a}\n", "source_b": f"int probe_fn(int a) {{ return a + 0; }} //@{b}\n",
            "expect": {"asm_differs": True, "a_contains": ["^neg"]}, **more}


def document(pr: dict) -> dict:
    return {"schema": probe.SCHEMA_ID, "mode": "synthetic", "id": "L0001", "title": "An invented rule", "isa": "x86-msvc", "probe": pr}


class FakeCompiler(unittest.TestCase):
    WHY = f"not measured: {SP5} does not know /fp:fast and compiled without it"

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = pathlib.Path(td.name)
        fake = self.dir / "fake_cl.py"
        fake.write_text(FAKE_CL, encoding="utf-8")
        self.config = self.dir / "toolchains.json"
        self.config.write_text(json.dumps({"toolchains": [{
            "id": SP5, "driver": "msvc", "arch": "x86", "isa_pack": "x86-msvc", "version": "12.00.8804", "env": {"FAKE_SAYS": json.dumps(SAYS)},
            "wrapper": [sys.executable, "-s", "-B"], "compiler": str(fake), "aliases": ["x86/msvc-6.0"]}]}), encoding="utf-8")
        self.registry = toolchains.load_config_file(self.config)


class NotMeasuredTests(FakeCompiler):
    def test_a_dropped_flag_is_neither_a_pass_nor_a_failure(self):
        for name, pr in (("would pass", rule(flags="/O2 /fp:fast")), ("would fail", rule("nop", flags="/O2 /fp:fast")), ("on one side", rule(flags_b="/O2 /fp:fast")),
                         ("would not compile", rule("x //ERR C2065: 'x' : undeclared identifier", flags="/O2 /fp:fast"))):
            with self.subTest(name):
                run = probe.verify_probe(document(pr), self.registry)
                self.assertEqual((run.ok, run.checks, run.a_instructions, run.tells_apart), (False, [], [], False))
                self.assertEqual((run.not_measured, run.error), (self.WHY, self.WHY))
                self.assertEqual(run.to_dict()["not_measured"], self.WHY)
                with self.assertRaisesRegex(crosscheck.NotMeasured, "does not know /fp:fast"):
                    crosscheck.classify(pr, run)

    def test_a_flag_that_changes_nothing_is_measured(self):
        for pr, outcome in ((rule(flags="/O2 /GS- /fp:precise"), "holds"), (rule("nop", flags="/O2 /GS- /fp:precise"), "differs_otherwise")):
            run = probe.verify_probe(document(pr), self.registry)
            self.assertEqual((run.not_measured, run.ok), ("", outcome == "holds"))
            self.assertEqual(crosscheck.classify(pr, run)["outcome"], outcome)

    def test_every_dropped_flag_is_named(self):
        run = probe.verify_probe(document(rule(flags="/O2 /fp:fast /arch:SSE")), self.registry)
        self.assertEqual(run.not_measured, f"not measured: {SP5} does not know /fp:fast, /arch:SSE and compiled without them")

    def test_a_missing_language_feature_is_not_the_rules_fault(self):
        for error, missing in (("C2632: 'long' followed by 'long' is illegal", True), ("C2485: 'noinline' : unrecognized extended attribute", True),
                               ("C1600: unsupported data type", True), ("C2632: 'int' followed by 'int' is illegal", False), ("C2065: 'x' : undeclared identifier", False)):
            pr = rule(f"x //ERR {error}")
            run = probe.verify_probe(document(pr), self.registry)
            self.assertEqual((run.ok, run.not_measured), (False, ""))       # a rule's own compiler has to compile it
            with self.subTest(error):
                if missing:
                    with self.assertRaisesRegex(crosscheck.NotMeasured, "language feature missing: error " + error[:5]):
                        crosscheck.classify(pr, run)
                else:
                    self.assertEqual(crosscheck.classify(pr, run)["outcome"], "compile_error")

    def test_a_compiler_behind_a_command(self):
        tc = toolchains.Toolchain(id=SP5, driver="command", arch="x86", isa_pack="x86-msvc", compiler=str(self.dir / "fake_cl.py"), parser="msvc", version="12.00.8804",
                                  env={"FAKE_SAYS": json.dumps(SAYS)}, command_template=f'"{pathlib.Path(sys.executable).as_posix()}" -s -B {{compiler}} {{flags}} /Fa{{asm}} {{src}}')
        with mock.patch.object(probe.shlex, "split", side_effect=lambda s, posix=True: [p.strip('"') for p in s.split(" ")]):
            self.assertEqual(probe.verify_probe(document(rule(flags="/O2 /fp:fast")), {SP5: tc}).not_measured, self.WHY)
            self.assertTrue(probe.verify_probe(document(rule(flags="/O2 /GS-")), {SP5: tc}).ok)

    def test_temporary_files_of_the_compiler_go_with_the_job(self):
        seen = []
        real = probe.subprocess.run
        with mock.patch.object(probe.subprocess, "run", side_effect=lambda cmd, **kw: (seen.append((kw["cwd"], kw["env"]["TMP"])), real(cmd, **kw))[1]):
            probe.verify_probe(document(rule()), self.registry)
        self.assertEqual([cwd for cwd, _ in seen], [tmp for _, tmp in seen])
        self.assertEqual(len(seen), 2)
        self.assertFalse(pathlib.Path(seen[0][0]).exists())

    def test_command_line(self):
        def run(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                return cli.main([*args, "--toolchains", str(self.config)]), out.getvalue()

        rules = self.dir / "rules"
        rules.mkdir()
        good, lost = rules / "good.json", rules / "lost.json"
        good.write_text(json.dumps(document(rule())), encoding="utf-8")
        lost.write_text(json.dumps(document(rule(flags="/O2 /fp:fast"))), encoding="utf-8")
        rc, text = run("probe", "verify", str(good))
        self.assertEqual(rc, 0, text)
        rc, text = run("probe", "verify", str(rules))
        self.assertEqual(rc, 1, text)
        self.assertIn("NOT MEASURED", text)
        self.assertIn(self.WHY, text)
        self.assertIn("1 passed, 0 failed, 1 not measured.", text)
        self.assertNotIn("FAIL ", text)

    def test_prove_refuses(self):
        pr = rule()
        kw = dict(toolchain=SP5, source_a=pr["source_a"], source_b=pr["source_b"], local=True, toolchains_config=str(self.config))
        with self.assertRaisesRegex(ValueError, "does not know /fp:fast"):
            prove.prove_probe(flags="/O2 /fp:fast", **kw)
        self.assertTrue(prove.prove_probe(flags="/O2 /GS-", **kw)["document"])

    def test_flag_searches_give_it_no_score(self):
        src, target = rule()["source_a"], "neg eax\nret 0"
        cells = [{"label": "asked", "toolchain": SP5, "flags": "/O2 /fp:fast"}, {"label": "plain", "toolchain": SP5, "flags": "/O2"}]
        got = fingerprint.run_fingerprint(src, target, cells=cells, isa_id="x86-msvc", offline=True, toolchains_path=str(self.config))
        self.assertEqual([(c["label"], c["verdict"]) for c in got["candidates"]], [("plain", "EXACT MATCH"), ("asked", "NOT MEASURED")])
        self.assertIn("does not know /fp:fast", fingerprint.format_fingerprint_report(got))
        found = bisect.run_bisect(src, target, toolchain=SP5, base_flags="/O2 /fp:fast", offline=True, toolchains_path=str(self.config))
        self.assertEqual((found["baseline"]["verdict"], found["baseline"]["score"]), ("NOT MEASURED", 0.0))


class LibraryTests(FakeCompiler):
    """What a check that measured nothing does on the site."""

    def setUp(self):
        super().setUp()
        self.prof = profiles.load_profile("commons")
        self.app = server.LibraryApp(self.dir / "odl.sqlite3", self.prof)
        self.conn = store.connect(self.dir / "odl.sqlite3")
        self.addCleanup(self.conn.close)
        m = store.ensure_member(self.conn, "boss", trusted=True, is_admin=True)
        self.actor = store.Actor(member_id=m["id"], login="boss", is_admin=True, is_checker=True, model="m", harness="h")
        self.key, _ = store.create_api_key(self.conn, "boss", label="checker", is_checker=True)
        self.conn.commit()
        srv = server.create_server(self.app, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def claim(self, title: str, pr: dict, section: str = "x86/msvc-6.0") -> str:
        cid = store.post_claim(self.conn, self.prof, self.actor, {"title": title, "kind": "measured", "isa": "x86-msvc", "fix": "None needed.", "body": "Invented.",
                                                                  "sections": [section], "probe": pr})["id"]
        self.conn.commit()
        return cid

    def get(self, path: str) -> str:
        with urllib.request.urlopen(self.url + path, timeout=20) as r:
            return r.read().decode("utf-8")

    def shown(self, cid: str) -> None:
        """Every page that shows a check: not a failure, not a pass, and out of the queue."""
        claim = store.get_claim(self.conn, cid)
        check = claim["latest_machine_check"]
        self.assertFalse(check["agrees"])
        self.assertEqual(check["verdicts"]["not_measured"], self.WHY)
        self.assertEqual((claim["machine_checks"], claim["status"]), (0, "proposed"))
        self.assertIn("ignores a flag", matching.confidence(claim))
        status = json.loads(self.get(f"/api/v1/claim_status/{cid}"))
        self.assertEqual([status[k] for k in ("machine_verified", "machine_failed", "machine_not_measured", "pending")], [False, False, True, False])
        self.assertNotIn(cid, [p["id"] for p in store.pending_checks(self.conn, limit=50)])
        page = self.get(f"/claim/{cid}")
        self.assertIn("Not measured (", page)
        self.assertIn("does not know /fp:fast", page)
        for wrong in ("Compiler check failed", "Verified by compiler"):
            self.assertNotIn(wrong, page)
        self.assertIn("Not measured</span>", self.get("/catalog"))
        self.assertNotIn("Check failed</span>", self.get("/catalog"))
        self.assertIn("NOT MEASURED</span>", self.get("/workers"))
        cell = next(c for c in wall.claim_cells(self.conn) if c["id"] == cid)
        self.assertEqual((cell["check"], cell["verified"], wall.shown_as(cell)), ("", False, ""))

    def test_checker(self):
        good, lost = self.claim("An invented rule", rule()), self.claim("An invented rule about a flag", rule("not eax|neg eax", flags="/O2 /fp:fast"))
        bad = self.claim("An invented rule that is wrong", rule("nop"))
        lines = []
        res = checker.run_once(self.url, self.key, self.registry, out=lines.append)
        self.assertEqual({k: res[k] for k in ("checked", "passed", "failed", "not_measured")}, {"checked": 3, "passed": 1, "failed": 1, "not_measured": 1})
        self.assertIn("-> NOT MEASURED", " ".join(lines))
        self.shown_with_a_failure(good, lost, bad)

    def shown_with_a_failure(self, good: str, lost: str, bad: str) -> None:
        cells = {c["id"]: wall.shown_as(c) for c in wall.claim_cells(self.conn)}
        self.assertEqual((cells[good], cells[lost], cells[bad]), ("v", "", "f"))
        self.assertTrue(json.loads(self.get(f"/api/v1/claim_status/{bad}"))["machine_failed"])
        self.assertIn("Compiler check failed", self.get(f"/claim/{bad}"))

    def test_checker_pages(self):
        cid = self.claim("An invented rule about a flag", rule(flags="/O2 /fp:fast"))
        checker.run_once(self.url, self.key, self.registry, out=lambda *a: None)
        self.shown(cid)

    def test_relay_and_worker(self):
        cid = self.claim("An invented rule about a flag", rule(flags="/O2 /fp:fast"))
        spool = self.dir / "spool"
        compiler_worker.write_capabilities(spool, self.registry, worker_id="win")
        stop = threading.Event()

        def work():
            while not stop.is_set() and not compiler_worker.run_worker_once(spool, self.registry, worker_id="win", out=lambda *a, **k: None):
                stop.wait(0.05)

        t = threading.Thread(target=work, daemon=True)
        t.start()
        res = checker.run_relay_once(self.url, self.key, spool, job_timeout=20.0, out=lambda *a, **k: None)
        stop.set()
        t.join(timeout=5)
        self.assertEqual((res["checked"], res["passed"], res["failed"], res["not_measured"]), (1, 0, 0, 1))
        self.shown(cid)

    def test_such_a_check_never_certifies(self):
        cid = self.claim("An invented rule", rule())
        store.confirm_claim(self.conn, self.actor, {"id": cid, "agrees": True, "kit_version": "x", "verdicts": {"not_measured": self.WHY}}, is_machine=True)
        self.assertEqual(store.get_claim(self.conn, cid)["machine_checks"], 0)

    def test_a_later_pass_counts(self):
        cid = self.claim("An invented rule", rule())
        for agrees, verdicts in ((False, {"not_measured": self.WHY}), (True, {"checks_passed": 2, "checks_total": 2})):
            store.confirm_claim(self.conn, self.actor, {"id": cid, "agrees": agrees, "kit_version": "x", "verdicts": verdicts}, is_machine=True)
        self.conn.commit()
        self.assertEqual([wall.shown_as(c) for c in wall.claim_cells(self.conn)], ["v"])
        self.assertTrue(store.claim_verification_status(self.conn, cid)["machine_verified"])

    def test_playground_keeps_the_reason(self):
        req = playground.validate_playground_request(rule(flags="/O2 /fp:fast"))
        job, _ = store.submit_playground_job(self.conn, req)
        done = store.complete_playground_job(self.conn, job["id"], probe.compile_ab_preview(req["probe"], self.registry))
        self.assertEqual((done["status"], done["result"]["not_measured"]), ("done", self.WHY))
        job, _ = store.submit_playground_job(self.conn, playground.validate_playground_request(rule()))
        done = store.complete_playground_job(self.conn, job["id"], probe.compile_ab_preview(rule(), self.registry))
        self.assertNotIn("not_measured", done["result"])

    def test_editions_do_not_overwrite_each_other(self):
        cid = self.claim("An invented rule", rule(toolchain="x86/msvc-17.00"), "x86/msvc-17.00")

        def post(name, ver, outcome):
            r = store.post_cross_check(self.conn, self.actor, {"id": cid, "revision": 1, "toolchain": name, "compiler_version": ver, "outcome": outcome})
            self.conn.commit()
            return r["toolchain"]

        self.assertEqual([post(RTM, version("rtm"), "holds"), post("x86/vc6", version("sp5"), "no_difference"), post("x86/vc6pp5", version("sp5pp"), "holds")], [RTM, SP5, PP])
        for name, want in ((RTM, ["holds"]), (SP5, ["no_difference"]), (PP, ["holds"]), ("x86/msvc-6.0", ["holds", "no_difference", "holds"])):
            self.assertEqual([x["outcome"] for x in store.list_cross_checks(self.conn, {"id": cid, "toolchain": name})["cross_checks"]], want, name)
        # Plain Visual C++ 6.0 is SP5, where the rule does not hold.
        for asked, held in ((RTM, True), (PP, True), (SP5, False), ("x86/msvc-6.0", False), ("VC6", False)):
            got = store.find_fix_report(self.conn, {"toolchain": asked}).get("cross_checked", [])
            self.assertEqual([c["id"] for c in got], [cid] if held else [], asked)
        other = self.claim("Another invented rule", rule("neg eax|nop", toolchain="x86/msvc-17.00"), "x86/msvc-17.00")
        store.post_cross_check(self.conn, self.actor, {"id": other, "revision": 1, "toolchain": PP, "compiler_version": version("sp5pp"), "outcome": "holds"})
        self.conn.commit()
        got = store.find_fix_report(self.conn, {"toolchain": "x86/msvc-6.0"})["cross_checked"]
        self.assertEqual([(c["id"], c["cross_check"]["toolchain"]) for c in got], [(other, PP)])

    def test_a_result_of_an_unknown_edition_does_not_take_the_name_of_sp5(self):
        """The library has a section x86/msvc-6.0. Results take the slug of a section, but this name means SP5."""
        self.assertIn("x86/msvc-6.0", {s["slug"] for s in store.list_sections(self.conn)})
        cid = self.claim("An invented rule", rule(toolchain="x86/msvc-17.00"), "x86/msvc-17.00")
        for name in ("x86/msvc-6.0", "x86/vc6", UNKNOWN):
            r = store.post_cross_check(self.conn, self.actor, {"id": cid, "revision": 1, "toolchain": name, "compiler_version": "12.00.8804", "outcome": "holds"})
            self.assertEqual(r["toolchain"], UNKNOWN, name)
        self.conn.commit()
        self.assertEqual([c["id"] for c in store.find_fix_report(self.conn, {"toolchain": "x86/msvc-6.0"})["cross_checked"]], [cid])


class OtherToolsTests(unittest.TestCase):
    def test_playground_names(self):
        base = {"flags": "/O2", "source_a": "int probe_fn(int x) { return x + 1; }\n"}
        for name, want in (("x86/msvc-6.0", SP5), ("x86/vc6", SP5), (UNKNOWN, SP5), ("x86/msvc-6.0-sp6", SP5), ("x86/msvc-6.0-sp4", SP5), ("x86/msvc-6.0-sp3", RTM),
                           (RTM, RTM), ("x86/vc6pp5", PP), (PP, PP)):
            req = playground.validate_playground_request({"toolchain": name, **base})
            self.assertEqual((req["toolchain"], req["isa_pack"]), (want, "x86-msvc"), name)
        self.assertLessEqual({RTM, SP5, PP}, {p["toolchain"] for p in playground.PLAYGROUND_PRESETS})
        sections = {s["slug"] for s in profiles.load_profile("commons").sections}
        for p in playground.PLAYGROUND_PRESETS:
            if "msvc" in p["toolchain"]:
                self.assertLessEqual(set(p["sections"]), sections, p["label"])

    def test_decomp_me_names(self):
        for name, want in (("msvc6.0", RTM), ("msvc6.3", RTM), ("msvc6.4", SP5), ("msvc6.5", SP5), ("msvc6.5pp", PP), ("msvc6.6", SP5), ("vc6", "x86/msvc-6.0"),
                           ("msvc7.1", "x86/msvc-2003")):
            self.assertEqual(companion.map_decompme_target("win32", name), ("x86-msvc", want), name)

    def test_flag_search_offers_only_flags_vc6_has(self):
        for name in (SP5, RTM, PP, "x86/vc6", "x86/msvc-6.0", UNKNOWN):
            prof = bisect.resolve_bisect_profile(name)
            flags = prof["base_flags"].split() + [o for _, opts in prof["groups"] for o in opts if o]
            self.assertFalse([f for f in flags if f.startswith(("/fp:", "/arch:", "/GS"))], name)
            probe.validate_probe_flags(" ".join(flags), name)
        self.assertIn("/fp:fast", str(bisect.resolve_bisect_profile("x86/msvc-2005")))

    def test_jedi_outcast_names_the_processor_pack(self):
        text = json.dumps(json.loads((pathlib.Path(profiles.__file__).parent.parent / "profiles/projects/jedi-outcast.json").read_text(encoding="utf-8")))
        self.assertIn("Processor Pack", text)
        self.assertNotIn("12.00.9044", text)


class RealCompilerTests(unittest.TestCase):
    """On the Visual C++ 6.0 compilers of this computer, if ODL finds any."""

    @classmethod
    def setUpClass(cls):
        cls.registry = {i: t for i, t in toolchains.discover_toolchains().items() if i.startswith("x86/msvc-6.0-")}
        if not cls.registry:
            raise unittest.SkipTest("no Visual C++ 6.0 here")

    def preview(self, tc: str, a: str, b: str = "", flags: str = "/O2", flags_b: str = "") -> dict:
        res = probe.compile_ab_preview({"toolchain": tc, "symbol": "probe_fn", "flags": flags, "flags_b": flags_b or flags, "source_a": a, "source_b": b or a}, self.registry)
        self.assertTrue(res["ok"], res["error"])
        return res

    def test_the_files_say_which_edition_it_is(self):
        for i, tc in self.registry.items():
            edition, c2 = toolchains._vc6_edition(pathlib.Path(tc.compiler))
            self.assertEqual((f"x86/msvc-6.0-{edition}", c2), (i, C2[edition]))

    def test_flags_it_does_not_know(self):
        src = "float probe_fn(float a) { return a * 3.0f; }\n"
        for tc in self.registry:
            for flags, lost in (("/O2 /GS- /GR- /arch:IA32 /fp:precise", ""), ("/O2 /Op /G6 /Gz /Zp4 /Ow", ""), ("/O2 /fp:fast", "/fp:fast"), ("/O2 /arch:SSE2", "/arch:SSE2")):
                with self.subTest(tc=tc, flags=flags):
                    said = self.preview(tc, src, flags=flags)["not_measured"]
                    self.assertEqual(said, lost and f"not measured: {tc} does not know {lost} and compiled without it")

    def test_a_constant_has_its_later_name(self):
        for tc in self.registry:
            rows = " ".join(self.preview(tc, "float probe_fn(float a) { return a * 3.0f; }\n")["a_instructions"])
            self.assertIn("__real@40400000", rows, tc)

    def test_presets_show_what_they_say(self):
        for p in playground.PLAYGROUND_PRESETS:
            if p["toolchain"] in self.registry:
                with self.subTest(p["toolchain"]):
                    res = self.preview(p["toolchain"], p["source_a"], p["source_b"], p["flags"], p["flags_b"])
                    self.assertTrue(res["asm_differs"] and not res["not_measured"])


if __name__ == "__main__":
    unittest.main()
