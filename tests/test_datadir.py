"""The bundled packs and profiles are found in every kind of install (issue 7: `pip install --user` on Windows)."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

from odl import datadir

REPO = pathlib.Path(__file__).resolve().parent.parent
PACKS = sorted(p.stem for p in (REPO / "profiles" / "isa").glob("*.json"))
PROJECTS = sorted(p.stem for p in (REPO / "profiles" / "projects").glob("*.json"))


class InstalledLayouts(unittest.TestCase):
    """Copies the package and its data as pip lays them out, and runs the copy in a Python of its own."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="odl_datadir_")
        self.addCleanup(tmp.cleanup)
        self.base = pathlib.Path(tmp.name).resolve()

    def install(self, site_dir, share_base, record="", share_name="share"):
        """`record`: the way from site-packages to the share folder as RECORD has it; empty for no record."""
        lib = self.base / site_dir
        shutil.copytree(REPO / "odl", lib / "odl", ignore=shutil.ignore_patterns("__pycache__", "static"))
        share = self.base / share_base / share_name / datadir.DISTRIBUTION
        shutil.copytree(REPO / "profiles", share / "profiles")
        info = lib / "open_decomp_library-9.9.9.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {datadir.DISTRIBUTION}\nVersion: 9.9.9\n", encoding="utf-8")
        if record:
            lines = ["odl/__init__.py,,"] + [f"{record}share/{datadir.DISTRIBUTION}/profiles/isa/{p}.json,," for p in PACKS]
            (info / "RECORD").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return lib, share

    def run_odl(self, lib, *args, user_base=None):
        env = {**os.environ, "PYTHONPATH": str(lib), "PYTHONIOENCODING": "utf-8", "PYTHONUSERBASE": str(user_base or self.base / "nobody")}
        env.pop("ODL_ISA_DIR", None)
        work = self.base / "work"
        work.mkdir(exist_ok=True)
        return subprocess.run([sys.executable, "-m", "odl", *args], capture_output=True, text=True, encoding="utf-8",
                              env=env, cwd=work, timeout=60)

    def check(self, lib, **kw):
        for args, names in ((("isa", "list"), PACKS), (("profile", "list"), PROJECTS)):
            r = self.run_odl(lib, *args, **kw)
            self.assertEqual(r.returncode, 0, r.stderr)
            for name in names:
                self.assertIn(name, r.stdout)
        r = self.run_odl(lib, "isa", "show", "x64-msvc", **kw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("x64-msvc", r.stdout)
        (self.base / "work" / "empty.txt").write_text("", encoding="utf-8")
        r = self.run_odl(lib, "diff", "--isa", "x64-msvc", "empty.txt", **kw)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_user_install_on_windows(self):
        lib, _ = self.install("Python315/site-packages", ".", "../../")
        self.check(lib)

    def test_user_install_or_environment_on_linux(self):
        lib, _ = self.install("lib/python3.12/site-packages", ".", "../../../")
        self.check(lib)

    def test_target_folder_whose_record_points_elsewhere(self):
        lib, _ = self.install("t", "t", "../../")
        self.check(lib)

    def test_no_record_falls_back_to_the_user_base(self):
        lib, _ = self.install("Python315/site-packages", "user")
        self.check(lib, user_base=self.base / "user")

    def test_the_record_wins_over_the_other_places(self):
        lib, share = self.install("Python315/site-packages", ".", "../../")
        old = lib / "share" / datadir.DISTRIBUTION / "profiles" / "isa"
        old.mkdir(parents=True)
        self.assertEqual(datadir.find_share(lib).resolve(), share)


class SourceCheckout(unittest.TestCase):
    def test_the_checkout_comes_first(self):
        self.assertEqual(datadir.data_path("profiles", "isa"), REPO / "profiles" / "isa")
        self.assertTrue(datadir.data_path("skills", "odl-decomp", "SKILL.md").is_file())

    def test_nothing_installed_names_the_usual_place(self):
        with tempfile.TemporaryDirectory() as d:
            share = datadir.find_share(pathlib.Path(d))
        self.assertEqual(share.name, datadir.DISTRIBUTION)


if __name__ == "__main__":
    unittest.main()
