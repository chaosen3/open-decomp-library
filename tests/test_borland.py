"""Borland C++ 5.02 (`bcc32`): flags, the reader for its `-S` listing, and that it runs for its owner only.

LISTING is what bcc32 5.02 printed for a file invented for this test, shortened. The tests at the end run the compiler itself
where it is found (`BORLAND_ROOT`, a toolchains.json, or toolchains/borland-5.02) and are skipped elsewhere."""
import json
import os
import pathlib
import re
import tempfile
import unittest
from unittest import mock

from odl import bisect, brief, checker, compiler_worker, isa, matching, playground, probe, profiles, store, toolchains

FLAGS = "-5 -O2 -k- -x- -pr -ff -a4"
LISTING = '''\t?debug\tS "sample.cpp"
_TEXT\tsegment dword public use32 'CODE'
@Lamp@$bdtr$qqrv\tproc\tnear
?live1@32:
   ;\t
   ;\tLamp::~Lamp() { show("off; \\"done\\""); }
   ;\t
@4:
\tpush      ebx
\tmov       ebx,eax
\ttest      ebx,ebx
\tje        short @5
\tmov       eax,offset s@
\tcall      @show$qqrpxc
@5:
@7:
\tpop       ebx
\tret 
@Lamp@$bdtr$qqrv\tendp
\talign\t4
@dim$qqrf\tproc\tnear
@11:
\tpush      ebp
\tmov       ebp,esp
\tfld       dword ptr [ebp+8]
\tfmul      dword ptr [@12]
@14:
\tpop       ebp
\tret       4
\talign 4        
@12:
\tdb        0,0,128,62
@dim$qqrf\tendp
@pick$qqri\tproc\tnear
@15:
\tcmp       eax,1
\tja        short @16
\tjmp       dword ptr [@23+4*eax]
@23:
\tdd        @22
\tdd        @21
@22:
\tmov       eax,7
\tret 
@21:
\tcall      @next$qqrv
\tret 
@16:
\txor       eax,eax
\tret 
@pick$qqri\tendp
_TEXT\tends
_DATA\tsegment dword public use32 'DATA'
$mmnbbaia\tlabel\tdword
\tdd\t5
_DATA\tends
_TEXT\tsegment dword public use32 'CODE'
@tally$qqri\tproc\tnear
@31:
\tadd       dword ptr [$mmnbbaia],eax
\tmov       eax,dword ptr [$mmnbbaia]
\tret 
@tally$qqri\tendp
_plain\tproc\tnear
\tmov       eax,offset s@+12
\tret 
_plain\tendp
_TEXT\tends
_DATA\tsegment dword public use32 'DATA'
s@\tlabel\tbyte
\t;\ts@+0:
\tdb\t"off; ",34
\t;\ts@+6:
\tdb\t"done",34,0
\t;\ts@+12:
\tdb\t"ok",0
\talign\t4
_DATA\tends
\t?debug\tD "sample.cpp" 23961 42588
\tend
'''.replace("\n", "\r\n")


def _read(symbol, text=LISTING):
    return probe.extract_borland_proc(text, symbol)


def _probe(**kw):
    return {"mode": "synthetic", "toolchain": "x86/borland-5.02", "flags": FLAGS, "symbol": "probe_fn", "expect": {"asm_differs": True},
            "source_a": "int probe_fn(int x) { return x + 1; }\n", "source_b": "int probe_fn(int x) { return x + 2; }\n", **kw}


class ListingTests(unittest.TestCase):
    def test_names(self):
        for symbol, name in (("Lamp::~Lamp", "@Lamp@$bdtr$qqrv"), ("~Lamp", "@Lamp@$bdtr$qqrv"), ("dim", "@dim$qqrf"),
                             ("@dim$qqrf", "@dim$qqrf"), ("plain", "_plain")):
            self.assertEqual(_read(symbol).symbol, name)
        for proc, name in (("@V@$bctr$qv", "V::V"), ("@ns@In@m$xqi", "ns::In::m"), ("@@Vec@$badd$xqrx3Vec", "Vec::$badd"),
                           ("@cfun", "cfun"), ("sfun", "sfun"), ("@PFUN$QII", "PFUN")):
            self.assertEqual(probe._borland_name(proc), name)
        with self.assertRaisesRegex(probe.ProbeError, "not found"):
            _read("Lamp")                    # the name of the class alone is not a function

    def test_rows_leave_out_source_and_data(self):
        lamp = _read("Lamp::~Lamp")
        self.assertEqual(lamp.instructions[3:6], ["je short @1", "mov eax, offset s@", "call @show$qqrpxc"])
        self.assertNotIn("done\\", lamp.full_text)
        self.assertNotIn("?debug", lamp.full_text)
        self.assertEqual(_read("dim").instructions[-1], "ret 4")
        self.assertEqual(_read("pick").instructions[2], "jmp dword ptr [@2+4*eax]")

    def test_what_same_code_compares(self):
        renumbered = re.sub(r"@(\d+)", lambda m: f"@{int(m[1]) + 100}", LISTING).replace("$mmnbbaia", "$abcdefgh")
        for symbol, old, new in (("dim", "0,0,128,62", "0,0,128,63"), ("pick", "dd        @22", "dd        @21"), ("tally", "dd\t5", "dd\t6"),
                                 ("Lamp::~Lamp", '"done"', '"gone"'), ("plain", '"ok"', '"no"')):
            with self.subTest(symbol=symbol):
                self.assertIn(old, LISTING)
                self.assertTrue(probe.same_code(_read(symbol), _read(symbol, renumbered)))
                self.assertFalse(probe.same_code(_read(symbol), _read(symbol, LISTING.replace(old, new))))
        self.assertTrue(probe.same_code(_read("plain"), _read("plain", LISTING.replace('"done"', '"gone"'))))      # another function's text
        cut = _read("tally", LISTING.replace("$mmnbbaia\tlabel", "$zzzzzzzz\tlabel"))
        self.assertIn("$mmnbbaia", cut.uncompared)
        self.assertFalse(probe.same_code(cut, cut))


class NameAndFlagTests(unittest.TestCase):
    def test_ids(self):
        for name in ("x86/borland-5.02", "x86/borland-5.2", "x86/borland", "x86/bcc32", "Borland C++ 5.02", "bcc32"):
            self.assertEqual(matching.compiler_id(name), "x86/borland-5.02", name)
            self.assertTrue(matching.stays_local(name), name)
        self.assertFalse(matching.same_toolchain("x86/borland-5.02", "x86/msvc-6.0"))
        self.assertEqual(playground.isa_for_toolchain("x86/bcc32"), "x86-borland")
        self.assertEqual(brief._isa_from_toolchain("x86/borland-5.02", "base"), "x86-borland")
        self.assertEqual(isa.load_pack("x86-borland").arch, "x86")
        prof = bisect.resolve_bisect_profile("x86/borland-5.02")
        for flags in [prof["base_flags"], *(f for _, group in prof["groups"] for f in group if f)]:
            probe.validate_probe_flags(flags, "x86/borland-5.02")

    def test_flags_and_pragmas(self):
        probe.validate_probe_flags(FLAGS + " -Od -O1 -Oi -r- -Vt -vi- -RT- -w-par -tWM -N -K", "x86/bcc32")
        for flag in ("-o", "-oa.exe", "-nC:\\x", "-Ix", "-Lx", "-DX=1", "-UX", "-B", "-Ex.exe", "-Tx", "-H", "-H=x.csm", "-lx", "-M", "-S", "-c",
                     "-O3", "-od", "-zCX", "-PCH", "@x", "+x", "/O2", "x.cpp", "-u-"):
            with self.subTest(flag=flag), self.assertRaises(probe.ProbeError):
                probe.validate_probe_flags(flag, "x86/borland-5.02")
        for text in ("#pragma option -Od", "#pragma inline", "  # pragma hdrfile \"x\"", "#pragma /* */ option -H", "#pra\\\ngma option -H",
                     "/* */ #pragma option -H", "const char* s = \"/*\";\n#pragma option -H\nconst char* t = \"*/\";"):
            with self.subTest(text=text), self.assertRaises(probe.ProbeError):
                probe.validate_probe_sandbox(_probe(source_b=text + "\nint probe_fn(int x) { return x; }\n"))
        probe.validate_probe_sandbox(_probe(source_a="#pragma pack(push, 1)\nint probe_fn(int x) { return x; }\n#pragma pack(pop)\n"))


class StaysLocalTests(unittest.TestCase):
    """The licence lets one person use a copy. No server, relay or worker may run it for other people."""

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = pathlib.Path(td.name)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("ODL_SHARED_COMPILERS", None)
        self.tc = toolchains.Toolchain(id="x86/borland-5.02", driver="borland", arch="x86", isa_pack="x86-borland", compiler="none")
        self.gcc = toolchains.Toolchain(id="x64/gcc", driver="gcc", arch="x64", isa_pack="x64-gcc", compiler="none")

    def test_which_compilers(self):
        self.assertTrue(self.tc.stays_local)
        self.assertTrue(self.tc.to_dict()["stays_local"])
        self.assertFalse(self.gcc.stays_local)
        self.assertTrue(toolchains.Toolchain(**{**vars(self.tc), "id": "x86/other-name"}).stays_local)      # the driver counts too
        conf = self.dir / "toolchains.json"
        conf.write_text(json.dumps([{"id": "x64/gcc-own", "driver": "gcc", "arch": "x64", "isa_pack": "x64-gcc", "compiler": "gcc", "private": True}]),
                        encoding="utf-8")
        self.assertTrue(toolchains.load_config_file(conf)["x64/gcc-own"].stays_local)
        os.environ["ODL_SHARED_COMPILERS"] = "x64/gcc, x86/bcc32"
        self.assertFalse(self.tc.stays_local)

    def test_discovery(self):
        for name in ("Bin/bcc32.exe", "INCLUDE/STDDEF.H"):
            (self.dir / name).parent.mkdir()
            (self.dir / name).touch()
        banner = mock.Mock(stdout="Borland C++ 5.2 for Win32 Copyright (c) 1993, 1997 Borland International\n", stderr="")
        os.environ["BORLAND_ROOT"] = str(self.dir)
        with mock.patch.object(toolchains.subprocess, "run", return_value=banner):
            tc = toolchains.discover_toolchains()["x86/borland-5.02"]
        self.assertEqual((tc.version, tc.isa_pack, tc.include_dirs), ("5.02", "x86-borland", (str(self.dir / "INCLUDE"),)))
        self.assertEqual({matching.compiler_id(a) for a in tc.aliases}, {tc.id})

    def test_worker_and_relay(self):
        registry = {t.id: t for t in (self.tc, self.gcc)}
        compiler_worker.write_capabilities(self.dir, registry)
        self.assertNotIn("borland", (self.dir / "capabilities.json").read_text(encoding="utf-8"))
        caps = json.loads((self.dir / "capabilities.json").read_text(encoding="utf-8"))
        caps["toolchains"]["x86/borland-5.02"] = {"driver": "borland"}                                    # an older worker
        caps["toolchains"]["x86/other-name"] = {"driver": "borland"}
        (self.dir / "capabilities.json").write_text(json.dumps(caps), encoding="utf-8")
        self.assertEqual([sorted(t) for _, t in checker._discover_spool_workers(self.dir)], [["x64/gcc"]])
        pending = {"ok": True, "pending": [{"id": "L1", "title": "Invented", "isa": "x86-borland", "probe": _probe()}]}
        with mock.patch.object(checker, "_api_call", return_value=pending), \
                mock.patch.object(checker.probem, "verify_probe", side_effect=probe.ProbeError("not run here")):
            for name, ran in (("", 0), ("x86/borland-5.02", 1)):
                done = checker.run_once("u", "k", registry, dry_run=True, toolchain_filter=name, out=lambda _line: None)
                self.assertEqual((done["checked"], done["skipped"]), (ran, 1 - ran))

    def test_server(self):
        conn = store.connect(str(self.dir / "odl.sqlite3"))
        self.addCleanup(conn.close)
        prof = profiles.load_profile("commons")
        store.init_db(conn, prof)
        member = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
        actor = store.Actor(member_id=member["id"], login="seed", is_admin=True, model="seed", harness="test")
        cid = store.post_claim(conn, prof, actor, {
            "title": "Invented Borland rule", "kind": "measured", "isa": "x86-borland", "fix": "None needed.", "body": "Invented.",
            "sections": ["x86/borland-5.02"], "probe": _probe()})["id"]
        self.assertEqual(store.pending_checks(conn, limit=50), [])
        self.assertEqual([c["id"] for c in store.pending_checks(conn, toolchain="x86/borland-5.02", limit=50)], [cid])
        for toolchain in ("x86/borland-5.02", "x86/bcc32"):
            with self.assertRaisesRegex(store.StoreError, "prove --local") as cm:
                store.submit_playground_job(conn, _probe(toolchain=toolchain, cache_key="k"))
            self.assertEqual(cm.exception.status, 403)


SAME = {"asm_same": True, "asm_differs": False}
BORLAND = toolchains.resolve_toolchain("x86/borland-5.02", toolchains.discover_toolchains())


@unittest.skipUnless(BORLAND, "Borland C++ 5.02 is not here")
class RealCompilerTests(unittest.TestCase):
    def _run(self, **kw):
        doc = {"schema": probe.SCHEMA_ID, "mode": "synthetic", "id": "borland", "title": "Invented", "isa": "x86-borland", "probe": _probe(**kw)}
        return probe.verify_probe(doc, {BORLAND.id: BORLAND})

    def test_version_and_verdicts(self):
        self.assertEqual((BORLAND.version, BORLAND.isa_pack), ("5.02", "x86-borland"))
        run = self._run(expect={"asm_differs": True, "a_contains": ["^inc eax$"], "b_contains": ["^add eax, 2$"]})
        self.assertTrue(run.ok and run.tells_apart, (run.error, run.checks))
        same = {"expect": SAME, "source_b": "/* another line */\nint probe_fn(int y) {\n return 1 + y; }\n"}
        self.assertTrue(self._run(**same).ok)

    def test_a_static_and_a_string_are_compared(self):
        text = 'extern void show(const char*);\nint probe_fn(int x) { static int n = 5; show("a\\0;b"); n += x; return n; }\n'
        for old, new, same in (("n += x", "n = n + x", True), ("n = 5", "n = 6", False), (";b", ";c", False)):
            run = self._run(source_a=text, source_b=text.replace(old, new), expect=SAME)
            self.assertEqual((run.ok, run.error), (same, ""), (old, run.checks))

    def test_a_refusal_shows_the_message(self):
        run = self._run(source_a="int probe_fn(int x) { return y; }\n")
        self.assertFalse(run.ok)
        self.assertIn("Undefined symbol 'y'", run.error)


if __name__ == "__main__":
    unittest.main()
