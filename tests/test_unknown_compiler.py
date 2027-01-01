"""An option refused for a compiler ODL does not know says so in plain words, and a section made before the profile listed it gets its title."""
from __future__ import annotations

import pathlib
import tempfile
import unittest

from odl import probe, profiles, store


class UnknownCompilerTest(unittest.TestCase):
    def test_an_unknown_compiler_is_named_as_unknown(self):
        for toolchain, flags in (("x86/masm-6.15", "/c"), ("masm 6.15", "/c /coff"), ("x86/tasm-5", "-O2 /ml"), ("zork", "-fplugin=x.so")):
            with self.subTest(toolchain=toolchain, flags=flags):
                with self.assertRaises(probe.ProbeError) as e:
                    probe.validate_probe_flags(flags, toolchain)
                text = str(e.exception)
                self.assertIn("does not know the compiler", text)
                self.assertIn(toolchain, text)
                self.assertNotIn("GCC/Clang flag", text)

    def test_known_compilers_are_checked_as_before(self):
        for toolchain, flags in (
            ("x86/msvc-5.0-sp3", "/O2"), ("x86/msvc-4.1", "/O2"), ("x86/msvc-6.0-sp5", "/O2 /G6"), ("x86/vc6", "/O2"),
            ("x86/borland-4.52", "-O2"), ("x86/borland-5.02", "-O2"), ("x64/gcc", "-O2"), ("x64/clang", "-O2"),
            ("x64/clang-msvc-19.1.7", "-O2"), ("x86/mingw-gcc", "-O2"), ("mips/ido-5.3", "-O2"), ("ppc/mwcc-2.4.7", "-O4"),
            ("arm/agbcc", "-O2"), ("mips/psyq-4.4", "-O2"), ("", "-O2"),
            ("x64/mine", "-O2"), ("x86/masm-6.15", "-O2"),      # a name of one's own for a local compiler, with GCC's options
        ):
            with self.subTest(toolchain=toolchain):
                self.assertTrue(probe.validate_probe_flags(flags, toolchain))
        for toolchain, word in (("x64/gcc", "GCC/Clang"), ("", "GCC/Clang"), ("x86/msvc-5.0-sp3", "MSVC"), ("x86/borland-4.52", "Borland")):
            with self.subTest(refused=toolchain):
                with self.assertRaises(probe.ProbeError) as e:
                    probe.validate_probe_flags("-fplugin=x.so" if word != "MSVC" else "/link", toolchain)
                self.assertIn(f"non-allowlisted {word}", str(e.exception))


class SectionTitlesTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.prof = profiles.load_profile("commons")
        self.conn = store.connect(pathlib.Path(td.name) / "odl.sqlite3")
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.prof)
        self.conn.commit()

    def section(self, slug):
        return dict(self.conn.execute("SELECT title, arch, compiler, version, parent_slug, isa_pack FROM sections WHERE slug = ?", (slug,)).fetchone())

    def test_the_profile_names_them(self):
        self.assertEqual(self.section("x86/msvc-6.0-sp5")["title"], "MSVC 6.0 SP5 x86 (cl 12.00)")
        self.assertEqual(self.section("x86/msvc-5.0-sp3")["title"], "MSVC 5.0 SP3 x86 (cl 11.00)")
        self.assertEqual(self.section("x86/borland-4.52"), {
            "title": "Borland C++ 4.52 x86 (bcc32)", "arch": "x86", "compiler": "borland", "version": "4.52", "parent_slug": "", "isa_pack": "x86-borland"})

    def test_a_section_a_rule_made_first_gets_the_title(self):
        # as post_claim leaves a section that the profile did not list yet
        self.conn.execute("UPDATE sections SET title = slug, compiler = '', version = '', parent_slug = '' WHERE slug IN ('x86/msvc-6.0-sp5', 'x86/borland-4.52')")
        self.conn.execute("INSERT INTO search_index(kind, ref_id, title, extra, body) VALUES('section', 'x86/borland-4.52', 'x86/borland-4.52', '', '')")
        self.conn.execute("UPDATE sections SET title = 'Chosen by somebody', version = '9' WHERE slug = 'x86/msvc-5.0-sp3'")
        self.conn.execute(
            "INSERT INTO sections(slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta, created_at) "
            "VALUES('x86/zork-1.0', 'toolchain', 'x86/zork-1.0', 'x86', '', '', 'x86-msvc', '', '{}', '2027-01-01T00:00:00Z')")
        count = self.conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0]
        for _ in range(2):      # the second start changes nothing more
            store.init_db(self.conn, self.prof)
            self.conn.commit()
            self.assertEqual(self.section("x86/msvc-6.0-sp5"), {
                "title": "MSVC 6.0 SP5 x86 (cl 12.00)", "arch": "x86", "compiler": "msvc", "version": "12.00", "parent_slug": "x86/msvc", "isa_pack": "x86-msvc"})
            self.assertEqual(self.section("x86/borland-4.52")["title"], "Borland C++ 4.52 x86 (bcc32)")
            self.assertEqual(self.conn.execute("SELECT title FROM search_index WHERE kind = 'section' AND ref_id = 'x86/borland-4.52'").fetchone()[0], "Borland C++ 4.52 x86 (bcc32)")
            self.assertEqual((self.section("x86/msvc-5.0-sp3")["title"], self.section("x86/msvc-5.0-sp3")["version"]), ("Chosen by somebody", "9"))
            self.assertEqual(self.section("x86/zork-1.0")["title"], "x86/zork-1.0")
            self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0], count)


if __name__ == "__main__":
    unittest.main()
