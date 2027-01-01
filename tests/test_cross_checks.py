"""Tests for cross-checks: a rule's probe run on a compiler other than its own.

The rules are invented and the "compiler" is a small script that prints the instructions named in the source."""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from odl import brief, cli, crosscheck, matching, mcp, mcp_compact, profiles, server, store, toolchains, web_auth

SRC, DST = "x64/msvc-17.00", "x64/msvc-19.29"
VERSION = "19.29.30159"

FAKE_COMPILER = r'''
import re, sys
src, asm, symbol = sys.argv[1:4]
text = open(src, encoding="utf-8").read()
if "BROKEN" in text:
    print("error C2065: undeclared identifier"); sys.exit(2)
if "NOHEADER" in text:
    print("fatal error C1083: Cannot open include file"); sys.exit(2)
m = re.search(r"//@(.*)", text)
body, _, after = (m.group(1) if m else "mov eax, ecx|inc eax|ret 0").partition("&&")
lines = body.split("|")
with open(asm, "w", encoding="utf-8") as f:
    f.write(symbol + " PROC\n" + "".join("\t" + x.strip() + "\n" for x in lines) + symbol + " ENDP\n" + after + "\n")
'''


def probe(a: str, b: str, expect: dict | None = None, toolchain: str = SRC) -> dict:
    return {
        "mode": "synthetic", "toolchain": toolchain, "flags": "/O2", "symbol": "probe_fn", "lang": "cpp",
        "source_a": f"int probe_fn(int a) {{ return a; }} //@{a}\n",
        "source_b": f"int probe_fn(int a) {{ return a + 0; }} //@{b}\n",
        "expect": expect or {"asm_differs": True, "a_contains": ["neg"]},
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = pathlib.Path(self.td.name)
        self.db = self.dir / "odl.sqlite3"
        self.prof = profiles.load_profile("commons")
        self.conn = store.connect(self.db)
        self.addCleanup(self.conn.close)
        store.init_db(self.conn, self.prof)
        adm = store.ensure_member(self.conn, "boss", trusted=True, is_admin=True)
        self.admin = store.Actor(member_id=adm["id"], login="boss", is_admin=True, model="m", harness="h")
        bot = store.ensure_member(self.conn, "bot")
        self.bot = store.Actor(member_id=bot["id"], login="bot", is_checker=True, model="m", harness="h")
        self.keys = {
            "plain": store.create_api_key(self.conn, "someone", "k")[0],
            "checker": store.create_api_key(self.conn, "bot", "k", is_checker=True)[0],
            "admin": store.create_api_key(self.conn, "boss", "k")[0],
        }
        self.conn.commit()

    def claim(self, title="Invented rule about negation", pr=None, toolchain=SRC, **extra) -> str:
        c = store.post_claim(self.conn, self.prof, self.admin, {
            "title": title, "body": "Invented for a test.", "kind": "measured", "isa": "x64-msvc",
            "sections": [toolchain], "symptoms": ["register-swap"], "fix": "Write it the other way.",
            "probe": pr or probe("neg eax|ret 0", "ret 0", toolchain=toolchain), **extra,
        })
        self.conn.commit()
        return c["id"]

    def check(self, cid, outcome="holds", toolchain=DST, actor=None, revision=1, **extra):
        r = store.post_cross_check(self.conn, actor or self.bot, {
            "id": cid, "revision": revision, "toolchain": toolchain, "compiler_version": VERSION, "outcome": outcome, **extra})
        self.conn.commit()
        return r

    def refused(self, status, fn, *a, **kw):
        with self.assertRaises(store.StoreError) as cm:
            fn(*a, **kw)
        self.assertEqual(cm.exception.status, status, cm.exception.message)
        return cm.exception.message


class StoreTests(Base):
    def test_newest_result_is_shown_and_history_is_kept(self):
        cid = self.claim()
        self.check(cid, "no_difference", checks_passed=0, checks_total=2)
        r = self.check(cid, "holds", a_instructions=2, b_instructions=1, checks_passed=2, checks_total=2)
        self.assertEqual((r["outcome"], r["a_instructions"], r["by"], r["is_machine"]), ("holds", 2, "bot", True))
        shown = store.list_cross_checks(self.conn, {"id": cid})
        self.assertEqual([x["outcome"] for x in shown["cross_checks"]], ["holds"])
        every = store.list_cross_checks(self.conn, {"id": cid, "history": True})
        self.assertEqual([x["outcome"] for x in every["cross_checks"]], ["holds", "no_difference"])
        self.assertEqual(store.get_claim(self.conn, cid)["cross_checks"], [
            {"toolchain": DST, "outcome": "holds", "null_result": False, "compiler_version": VERSION, "created_at": r["created_at"], "stale": False}])

    def test_claim_is_never_changed(self):
        cid = self.claim()
        before = store.get_claim(self.conn, cid)
        for o in store.CROSS_OUTCOMES:
            self.check(cid, o)
        after = store.get_claim(self.conn, cid)
        self.assertEqual(len(after.pop("cross_checks")), 1)
        before.pop("cross_checks")
        self.assertEqual(before, after)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM confirmations").fetchone()[0], 0)

    def test_older_revision_is_stale_and_cannot_replace_a_newer_result(self):
        cid = self.claim()
        self.check(cid)
        store.amend_claim(self.conn, self.admin, {"id": cid, "body": "Reworded.", "reason": "wording"})
        self.assertTrue(store.get_claim(self.conn, cid)["cross_checks"][0]["stale"])
        self.assertFalse(self.check(cid, "no_difference", revision=2)["stale"])
        self.refused(409, self.check, cid, "holds", revision=1)
        self.refused(400, self.check, cid, "holds", revision=3)

    def test_bad_posts_are_refused(self):
        cid = self.claim()
        for extra in ({"outcome": "maybe"}, {"revision": None}, {"revision": True}, {"toolchain": "nonsense"},
                      {"toolchain": "<b>/msvc-19.29"}, {"compiler_version": ""}, {"compiler_version": "x" * 81},
                      {"a_instructions": -1}, {"a_instructions": "2"}, {"checks_passed": 1},
                      {"checks_passed": 3, "checks_total": 2}, {"checks_passed": 1, "checks_total": 2},
                      {"checks_passed": 0, "checks_total": 0}, {"outcome": "no_difference", "checks_passed": 2, "checks_total": 2}):
            with self.subTest(extra=extra):
                self.refused(400, self.check, cid, **extra)
        self.refused(404, self.check, "L9999")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM cross_checks").fetchone()[0], 0)

    def test_own_compiler_is_refused_under_any_name(self):
        cid = self.claim()
        for name in (SRC, "X64/MSVC-17.00", "x64/msvc-2012", "x64/vs2012", "x64/msvc-17", "amd64/msvc-17.00", "x64/msvc-11.0",
                     "x64/cl-17.00", "x64/vc11", "x64/msvc-17.00.61030", "x64/msvc-17.00-x", "x64/msvc"):
            for version in ("17.00.61030", "17.00"):
                with self.subTest(name=name, version=version):
                    self.assertIn("post_check", self.refused(400, self.check, cid, toolchain=name, compiler_version=version))
        for own, names in (("ppc/msvc-x360", ("x360/msvc-16.00", "ppc/msvc-16.00", "ppc/xenon-msvc")), ("aarch64/gcc", ("arm64/gcc", "switch/gcc")),
                           ("ppc/mwcc-2.4.7", ("ppc/mwcc",)), ("x64/msvc-19.29", ("x64/msvc-14.29", "x64/vs2019"))):
            cid = self.claim(f"Invented rule of {own}", {
                **probe("neg eax|ret 0", "ret 0", toolchain=own), "flags": "/O2" if "msvc" in own else "-O2"}, toolchain=own)
            for name in names:
                self.assertIn("post_check", self.refused(400, self.check, cid, toolchain=name, compiler_version=VERSION if "x64" in own else "1"))

    def test_build_number_tells_the_service_pack_of_visual_cpp_2008(self):
        sp1 = "x86/msvc-2008-sp1"
        cid = self.claim(pr=probe("neg eax|ret 0", "ret 0", toolchain=sp1), toolchain=sp1)
        for name in (sp1, "x86/msvc-2008", "x86/msvc-15.00", "x86/vc9"):
            self.assertIn("post_check", self.refused(400, self.check, cid, toolchain=name, compiler_version="15.00.30729.01"))
            if name != sp1:  # it may be either
                self.assertIn("post_check", self.refused(400, self.check, cid, toolchain=name, compiler_version="15.00"))
                self.assertEqual(self.check(cid, toolchain=name, compiler_version="15.00.21022.08")["toolchain"], "x86/msvc-15.00")
        self.assertIn("use x86/msvc-15.00", self.refused(400, self.check, cid, toolchain=sp1, compiler_version="15.00.21022.08"))
        other = self.claim("Invented rule about addition", probe("neg eax|inc eax", "nop"))
        self.assertEqual(self.check(other, toolchain="x86/msvc-15.00", compiler_version="15.00.30729.01")["toolchain"], sp1)
        for asked in (sp1, "x86/msvc-15.00", "x86/msvc-2008", "VS2008 SP1 x86", "VS2008 x86"):
            self.assertIn(other, [x["claim_id"] for x in store.list_cross_checks(self.conn, {"toolchain": asked})["cross_checks"]], asked)

    def test_build_number_tells_the_service_pack_of_the_other_versions(self):
        cid = self.claim()
        for year, first, sp1 in (("2003", "13.10.3077", "13.10.6030"), ("2005", "14.00.50727.42", "14.00.50727.762"),
                                 ("2010", "16.00.30319.01", "16.00.40219.01")):
            plain, pack = f"x86/msvc-{first[:5]}", f"x86/msvc-{year}-sp1"
            if year != "2010":  # the library has a section for it
                plain = f"x86/msvc-{year}"
            for name in (f"x86/msvc-{year}", f"x86/msvc-{first[:5]}", pack, f"x86/vs{year}sp1"):
                self.assertEqual(self.check(cid, toolchain=name, compiler_version=sp1)["toolchain"], pack, name)
                if "sp1" in name:
                    self.assertIn("use x86/msvc-", self.refused(400, self.check, cid, toolchain=name, compiler_version=first))
                else:
                    self.assertEqual(self.check(cid, toolchain=name, compiler_version=first)["toolchain"], plain, name)
            rule = self.claim(f"Invented rule of {pack}", probe("neg eax|ret 0", "ret 0", toolchain=pack), toolchain=pack)
            for version in (sp1, first[:5], "14.00.50727" if year == "2005" else sp1):  # 50727 alone may be either
                self.assertIn("post_check", self.refused(400, self.check, rule, toolchain=f"x86/msvc-{year}", compiler_version=version))
            self.assertEqual(self.check(rule, toolchain=f"x86/msvc-{year}", compiler_version=first)["toolchain"], plain)
        # Service packs 5 and 6 of Visual C++ 6.0 report one version, so the name is all there is.
        self.assertEqual(matching.recorded_id("x86/msvc-6.0-sp6", "12.00.8804"), "x86/msvc-6.0-sp6")
        self.assertEqual(matching.recorded_id("x86/msvc-6.0", "12.00.8804"), "x86/msvc-12.00")
        self.assertTrue(matching.own_compiler("x86/msvc-6.0-sp6", "x86/msvc-6.0", "12.00.8804"))

    def test_reported_version_names_the_xbox_360_compiler(self):
        new, old = "ppc/msvc-x360", "ppc/msvc-x360-14.00"
        for name, version, want in (
            (new, "16.00.11886.00", new), ("ppc/msvc-16.00", "16.00.11886.00", new), ("ppc/xenon-msvc", "16.00", new), ("x360/msvc-2010", "16.00", new),
            (new, "14.00.2110", old), ("ppc/xenon-msvc", "14.00.2110", old), (old, "14.00.2110", old), ("x360/msvc-2005", "14.00.2110", old),
            (new, "15.00.8153", "ppc/msvc-x360-15.00"),
            (new, "x360", new), ("ppc/xenon-msvc", "x360", new), (old, "14.00", old), ("x360/msvc-14.00", "14.00", old),  # the registry's versions
        ):
            self.assertEqual(matching.recorded_id(name, version), want, (name, version))
        cid = self.claim()
        for name, version, use in ((old, "16.00.11886.00", new), ("x360/msvc-2005", "16.00.11886.00", new), ("ppc/msvc-16.00", "14.00.2110", old),
                                   ("ppc/msvc-x360-16.00", "14.00.2110", old)):
            self.assertRegex(self.refused(400, self.check, cid, toolchain=name, compiler_version=version), f"use {use}$")
        self.check(cid, "holds", toolchain=new, compiler_version="16.00.11886.00")
        self.check(cid, "no_difference", toolchain="ppc/xenon-msvc", compiler_version="14.00.2110")
        self.assertEqual({x["toolchain"]: x["outcome"] for x in store.get_claim(self.conn, cid)["cross_checks"]}, {new: "holds", old: "no_difference"})
        for own, version, others in ((old, "14.00.2110", (new, "ppc/xenon-msvc", "x360/msvc-2005")), (new, "16.00.11886.00", ("ppc/xenon-msvc", "x360/msvc-2010"))):
            rule = self.claim(f"Invented rule of {own}", probe("neg eax|ret 0", "ret 0", toolchain=own), toolchain=own)
            for name in (own, *others):
                self.assertIn("post_check", self.refused(400, self.check, rule, toolchain=name, compiler_version=version))
        self.assertEqual(self.check(rule, toolchain=new, compiler_version="14.00")["toolchain"], old)  # the 14.00 one, whatever it is called

    def test_year_name_needs_a_readable_compiler_version(self):
        cid = self.claim()
        for name, version in (("x64/msvc-2022", "unknown"), ("x64/msvc-2017", "15.9"), ("x64/vc15", "15.9"), ("x64/msvc-2019", "16.11.2"),
                              ("x64/msvc-2022", "17.12.3"), ("x64/vc17", "17.00.61030")):
            text = self.refused(400, self.check, cid, toolchain=name, compiler_version=version)
            self.assertIn("give the version cl.exe prints", text)
            self.assertNotIn("use ", text)
        for name, version, want in (("x64/msvc-2022", "17.12.3, cl 19.42.34435", "x64/msvc-19.42"), ("x64/msvc-2022", "14.44.35207", "x64/msvc-19.44"),
                                    ("x64/msvc-19.34", "unknown", "x64/msvc-19.34"), ("x64/msvc-2013", "unknown", "x64/msvc-18.00")):
            self.assertEqual(matching.recorded_id(name, version), want)

    def test_name_and_reported_version_must_agree(self):
        cid = self.claim()
        for name, version, use in (("x64/msvc-19.34", "19.44.35207", "x64/msvc-19.44"), ("x64/msvc-14.16", VERSION, DST), ("x64/msvc-2017", VERSION, DST)):
            self.assertIn("use " + use, self.refused(400, self.check, cid, toolchain=name, compiler_version=version))
        self.assertIn("which version", self.refused(400, self.check, cid, toolchain="x64/msvc", compiler_version="newest"))
        self.assertIn("architecture", self.refused(400, self.check, cid, toolchain="host/gcc", compiler_version="13.2.0"))
        # A year name covers several versions; the reported one decides, so two compilers never share an entry.
        self.check(cid, "holds", toolchain="x64/msvc-19.34", compiler_version="19.34.31937")
        self.assertEqual(self.check(cid, "no_difference", toolchain="x64/msvc-2022", compiler_version="19.44.35207")["toolchain"], "x64/msvc-19.44")
        self.assertEqual({x["toolchain"]: x["outcome"] for x in store.get_claim(self.conn, cid)["cross_checks"]},
                         {"x64/msvc-19.34": "holds", "x64/msvc-19.44": "no_difference"})
        for asked, n in (("x64/msvc-2022", 2), ("VS2022 x64", 2), ("VS2022", 2), ("x64/msvc-19.34", 1), ("x64/msvc-19.44", 1), ("VS2019 x64", 0)):
            self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": asked})["total"], n, asked)

    def test_claims_without_probe_or_retired_are_refused(self):
        bare = store.post_claim(self.conn, self.prof, self.admin, {
            "title": "No probe here", "body": "Invented.", "kind": "inferred", "isa": "x64-msvc", "sections": [SRC]})["id"]
        self.refused(400, self.check, bare)
        local = store.post_claim(self.conn, self.prof, self.admin, {
            "title": "Seen in a project", "body": "Invented.", "kind": "inferred", "isa": "x64-msvc", "sections": [SRC],
            "probe": {"mode": "project", "toolchain": SRC, "target": "sym:fn_a", "flags": "/O2", "match_source": "a", "variant_source": "b",
                      "expected_match": "x", "expected_variant": "y"}})["id"]
        self.refused(400, self.check, local)
        cid = self.claim()
        self.check(cid)
        store.retire_claim(self.conn, self.admin, {"id": cid, "reason": "wrong"})
        self.refused(409, self.check, cid)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": DST})["total"], 0)
        self.assertEqual(store.list_cross_checks(self.conn, {"id": cid})["total"], 1)

    def test_one_compiler_has_one_name(self):
        cid = self.claim()
        names = ("x64/msvc-14.29", DST, "x64/msvc-2019", "x64/msvc-19.29.30159", "x64/vs2019", "x64/vc16", "amd64/msvc-19.29", "x64/msvc")
        for name in names:
            self.assertEqual(self.check(cid, "holds", toolchain=name)["toolchain"], DST, name)
        self.assertEqual(len(store.get_claim(self.conn, cid)["cross_checks"]), 1)
        for asked in names[:-1]:
            self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": asked})["total"], 1, asked)
        for name, version, want in (("x86/msvc-14.00", "14.00.50727.42", "x86/msvc-2005"), ("x86/msvc-13.10", "13.10.3077", "x86/msvc-2003"),
                                    ("arm64/gcc", "13.2.0", "aarch64/gcc"), ("n64/ido-6.2", "6.2", "mips/ido-6.2")):
            self.assertEqual(self.check(cid, toolchain=name, compiler_version=version)["toolchain"], want)
            self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": name})["total"], 1, name)

    def test_other_spellings_of_a_compiler_share_its_entry(self):
        for own, version, names in (
            ("mips/ido-5.3", "5.3", ("mips/ido", "n64/ido-5.3", "n64/ido", "mips/ido-53")), ("mips/ido-7.1", "7.1", ("n64/ido-7.1", "mips/ido-71")),
            ("ppc/mwcc-2.4.7", "2.4.7", ("ppc/mwcc", "gc/mwcc-2.4.7", "gc/mwcc", "ppc/mwcc-gc-2.4.7")), ("arm/old-agbcc", "2.95", ("arm/old_agbcc", "gba/old-agbcc")),
            ("ppc/mwcc-wii-1.7", "1.7", ("ppc/mwcc-wii", "wii/mwcc-1.7", "wii/mwcc", "wii/mwcc-wii-1.7", "ppc/mwcc-4.3")),
            ("mips/gcc-2.7.2-kmc", "2.7.2", ("n64/gcc-2.7.2-kmc",)),
        ):
            cid = self.claim(f"Invented rule on {own}", probe("neg eax|ret 0", f"mov eax, {version}"))
            rule = self.claim(f"Invented rule of {own}", {**probe("neg eax|ret 0", "ret 0", toolchain=own), "flags": "-O2"}, toolchain=own)
            for name in (own, *names):
                self.assertEqual(self.check(cid, toolchain=name, compiler_version=version)["toolchain"], own)
                self.assertEqual(store.list_cross_checks(self.conn, {"id": cid, "toolchain": name})["total"], 1, name)
                self.assertIn("post_check", self.refused(400, self.check, rule, toolchain=name, compiler_version=version))
        self.assertEqual(matching.recorded_id("wii/gcc", "13.2.0"), "ppc/gcc")

    def test_names_that_can_be_posted_can_be_asked_for(self):
        for name, version, want in (
            ("x86/vc6pp5", "12.00.8804", "x86/msvc-6.0-sp5pp"), ("x86/msvc-6", "12.00.8804", "x86/msvc-12.00"), ("x86/vs6", "12.00.8804", "x86/msvc-12.00"),
            ("x64/vc12", "18.00.40629", "x64/msvc-18.00"), ("x64/vc15", "19.16.27054", "x64/msvc-19.16"), ("x64/msvc-1929", VERSION, DST),
            ("x86/msvc-2008sp1", "15.00.30729.01", "x86/msvc-2008-sp1"),
        ):
            cid = self.claim(f"Invented rule on {name}", probe("neg eax|ret 0", f"mov eax, {version[:5]}"))
            self.assertEqual(self.check(cid, toolchain=name, compiler_version=version)["toolchain"], want)
            for asked in (name, want):
                self.assertEqual(store.list_cross_checks(self.conn, {"id": cid, "toolchain": asked})["total"], 1, asked)
                self.assertIn(cid, [c["id"] for c in store.find_fix_report(self.conn, {"toolchain": asked, "limit": 50})["cross_checked"]], asked)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": "vc15 x64"})["total"], 1)
        self.assertIn("19.16", self.refused(400, self.check, cid, toolchain="x64/msvc-1929", compiler_version="19.16.27054"))

    def test_rewritten_claim_keeps_results_of_the_release_before_the_service_pack(self):
        cid = self.claim()
        self.check(cid, toolchain="x86/msvc-15.00", compiler_version="15.00.21022.08")
        self.check(cid, toolchain="x86/msvc-15.00", compiler_version="15.00.30729.01")
        store.amend_claim(self.conn, self.admin, {"id": cid, "probe": probe("neg eax", "nop", toolchain="x86/msvc-2008-sp1"), "reason": "other compiler"})
        self.assertEqual([x["toolchain"] for x in store.get_claim(self.conn, cid)["cross_checks"]], ["x86/msvc-15.00"])

    def test_name_of_earlier_results_is_kept(self):
        cid = self.claim()
        for name in ("x64/msvc-2017", "x64/msvc-19.16"):  # no section has this compiler
            self.assertEqual(self.check(cid, toolchain=name, compiler_version="19.16.27054")["toolchain"], "x64/msvc-19.16")
        store.create_section(self.conn, self.admin, {"slug": "x64/msvc-2017", "title": "Invented", "kind": "toolchain"})
        self.assertEqual(self.check(cid, toolchain="x64/msvc-2017", compiler_version="19.16.27054")["toolchain"], "x64/msvc-19.16")
        self.assertEqual(len(store.get_claim(self.conn, cid)["cross_checks"]), 1)

    def test_different_compilers_keep_their_own_results(self):
        cid = self.claim()
        names = ["ppc/mwcc-2.4.2-build81", "ppc/mwcc-2.4.2-build92", "mips/gcc-2.7.2-kmc", "mips/gcc-2.7.2-sn", "x64/clang-17",
                 "x64/clang-18", "x64/gcc-12", "x64/gcc-13", "x86/msvc-15.00", "x86/msvc-2008-sp1", "x86/msvc-6.0-sp5",
                 "x86/msvc-6.0-sp6"]
        for n, name in enumerate(names):
            r = self.check(cid, store.CROSS_OUTCOMES[n % 2], toolchain=name, compiler_version="1")
            self.assertEqual(r["toolchain"], name)
        shown = {x["toolchain"]: x["outcome"] for x in store.get_claim(self.conn, cid)["cross_checks"]}
        self.assertEqual(shown, {name: store.CROSS_OUTCOMES[n % 2] for n, name in enumerate(names)})
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": "x64/gcc-13"})["cross_checks"][0]["toolchain"], "x64/gcc-13")
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": "x64/gcc-14"})["total"], 0)
        self.assertIn("cross_checked", store.find_fix_report(self.conn, {"toolchain": "x64/gcc-12"}))
        self.assertNotIn("cross_checked", store.find_fix_report(self.conn, {"toolchain": "x64/gcc-13"}))

    def test_rule_can_be_checked_on_a_close_relative_of_its_compiler(self):
        for own, other in (("x64/gcc", "x64/gcc-13"), ("x86/msvc-2008-sp1", "x86/msvc-15.00")):
            version = "15.00.21022" if "msvc" in own else "13.2.0"
            cid = self.claim(f"Invented rule of {own}", {
                **probe("neg eax|ret 0", "ret 0", toolchain=own), "flags": "/O2" if "msvc" in own else "-O2"}, toolchain=own)
            self.assertEqual(self.check(cid, toolchain=other, compiler_version=version)["toolchain"], other)
            self.refused(400, self.check, cid, toolchain=own, compiler_version=version)

    def test_compiler_list_leaves_out_folded_and_rewritten_claims(self):
        keep, dup, moved = (self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop")) for n in range(3))
        for cid in (keep, dup, moved):
            self.check(cid)
        store.mark_duplicate(self.conn, self.admin, {"id": dup, "duplicate_of": keep, "reason": "same rule"})
        store.amend_claim(self.conn, self.admin, {"id": moved, "probe": probe("neg eax", "nop", toolchain=DST), "reason": "other compiler"})
        self.assertEqual([x["claim_id"] for x in store.list_cross_checks(self.conn, {"toolchain": DST})["cross_checks"]], [keep])
        self.assertEqual(store.cross_check_toolchains(self.conn), [
            {"toolchain": DST, "holds": 1, "no_effect": 0, "differs_otherwise": 0, "no_difference": 0, "compile_error": 0}])

    def test_one_page_has_at_most_500_rows(self):
        cid = self.claim()
        self.check(cid)
        cols = ("claim_id, claim_revision, source_toolchain, toolchain, compiler_version, outcome, member_id, created_at")
        self.conn.execute(f"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500) "
                          f"INSERT INTO cross_checks({cols}) SELECT {cols} FROM cross_checks, n")
        r = store.list_cross_checks(self.conn, {"id": cid, "history": True, "limit": 9000})
        self.assertEqual((r["total"], len(r["cross_checks"]), r["next_offset"]), (501, 500, 500))

    def test_history_must_be_true_or_false(self):
        cid = self.claim()
        self.check(cid)
        self.check(cid)
        for history, n in ((False, 1), (None, 1), (True, 2)):
            self.assertEqual(store.list_cross_checks(self.conn, {"id": cid, "history": history})["total"], n)
        for bad in ("false", "true", 0, 1, []):
            self.refused(400, store.list_cross_checks, self.conn, {"id": cid, "history": bad})

    def test_list_filters_and_pages(self):
        ids = [self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}|ret 0", "ret 0")) for n in range(5)]
        for n, cid in enumerate(ids):
            self.check(cid, "holds" if n < 3 else "compile_error")
        r = store.list_cross_checks(self.conn, {"toolchain": DST, "outcome": "holds", "limit": 2})
        self.assertEqual(([x["claim_id"] for x in r["cross_checks"]], r["total"], r["next_offset"]), (ids[:2], 3, 2))
        self.assertEqual(r["counts"], {"holds": 3, "differs_otherwise": 0, "no_difference": 0, "compile_error": 2})
        r = store.list_cross_checks(self.conn, {"toolchain": DST, "outcome": "holds", "limit": 2, "offset": 2})
        self.assertEqual([x["claim_id"] for x in r["cross_checks"]], ids[2:3])
        self.assertNotIn("next_offset", r)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": "x86/msvc-19.29"})["total"], 0)
        for bad in ({}, {"toolchain": "zzz"}, {"toolchain": DST, "outcome": "x"}, {"toolchain": DST, "limit": "a"},
                    {"toolchain": DST, "limit": float("inf")},
                    {"toolchain": DST, "history": True}):
            self.refused(400, store.list_cross_checks, self.conn, bad)

    def test_rules_that_say_an_edit_changes_nothing_are_told_apart(self):
        nothing = {"asm_same": True, "asm_differs": False, "a_contains": ["neg"]}
        same, effect, plain = (self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", b, expect))
                               for n, (b, expect) in enumerate((("neg eax|add eax, 0", nothing), ("neg eax|add eax, 1", nothing), ("nop", None))))
        self.check(same, "no_difference")
        self.check(effect, "differs_otherwise")
        self.check(plain, "no_difference")
        r = store.list_cross_checks(self.conn, {"toolchain": DST})
        self.assertEqual({x["claim_id"]: x["null_result"] for x in r["cross_checks"]}, {same: True, effect: True, plain: False})
        self.assertEqual(r["counts"], {"holds": 0, "differs_otherwise": 1, "no_difference": 2, "compile_error": 0})
        self.assertEqual(r["null_result_counts"], {"holds": 0, "differs_otherwise": 1, "no_difference": 1, "compile_error": 0})
        for want, ids in ((True, [same]), (False, [plain]), (None, [same, plain])):
            got = store.list_cross_checks(self.conn, {"toolchain": DST, "outcome": "no_difference", "null_result": want})
            self.assertEqual(([x["claim_id"] for x in got["cross_checks"]], got["total"], got["counts"]), (ids, len(ids), r["counts"]))
        for bad in ("true", 1, 0, []):
            self.refused(400, store.list_cross_checks, self.conn, {"toolchain": DST, "null_result": bad})
        self.assertEqual(store.cross_check_toolchains(self.conn), [
            {"toolchain": DST, "holds": 0, "no_effect": 1, "differs_otherwise": 1, "no_difference": 1, "compile_error": 0}])
        full = mcp_compact.compact("list_cross_checks", {}, r)
        self.assertEqual([x.get("null_result") for x in full["cross_checks"]], [True, True, None])
        self.assertEqual(full["null_result_counts"], r["null_result_counts"])
        only = mcp_compact.compact("list_cross_checks", {}, store.list_cross_checks(self.conn, {"id": plain}))
        self.assertNotIn("null_result_counts", only)

    def test_the_kind_of_rule_follows_the_probe_of_today(self):
        cid = self.claim()
        self.check(cid, "no_difference")
        kind = lambda: store.list_cross_checks(self.conn, {"id": cid})["cross_checks"][0]["null_result"]
        self.assertFalse(kind())
        store.amend_claim(self.conn, self.admin, {"id": cid, "reason": "it changes nothing", "probe": probe(
            "neg eax|ret 0", "neg eax|ret 0", {"asm_same": True, "asm_differs": False})})
        self.assertTrue(kind())
        for empty in ("", None):
            self.conn.execute("UPDATE claims SET probe = ? WHERE id = ?", (empty, cid))
            self.assertFalse(kind())

    def test_table_is_append_only_and_events_stay_out_of_feeds(self):
        cid = self.claim()
        self.check(cid)
        for sql in ("DELETE FROM cross_checks", "UPDATE cross_checks SET outcome = 'no_difference'"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.conn.execute(sql)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE type = 'claim.cross_check'").fetchone()[0], 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'post_cross_check'").fetchone()[0], 1)
        for section in ("", SRC):
            feed = store.list_feed_events(self.conn, section_slug=section)
            self.assertTrue(feed)
            self.assertNotIn("claim.cross_check", [e["type"] for e in feed])

    def test_database_from_before_cross_checks_is_upgraded(self):
        cid = self.claim()
        self.conn.execute("DROP TABLE cross_checks")  # also drops its triggers and indexes: the v0.5.13 schema
        self.conn.commit()
        conn = store.connect(self.db)
        try:
            store.init_db(conn, self.prof)
            names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE tbl_name = 'cross_checks' AND type = 'trigger' AND name NOT LIKE '%mark%'")}
            self.assertEqual(len(names), 2)
            self.assertEqual(store.get_claim(conn, cid)["cross_checks"], [])
        finally:
            conn.close()
        self.check(cid)

    def test_toolchain_names(self):
        for asked, have, same in (
            ("VS2019 x64", DST, True), ("msvc 19.29", DST, True), ("x86/msvc-19.29", DST, False), (SRC, DST, False),
            ("x64/msvc-2017", "x64/msvc-19.16", True), ("x64/msvc-19.16.27054", "x64/msvc-19.16", True), ("", DST, False),
            ("x64/msvc-19.16", "x64/msvc-19.16.27054", True), ("VS2019", DST, True), ("gcc 12 x64", "x64/gcc-12", True),
            ("x64/gcc", "x64/gcc-12", False), ("x64/gcc-12", "x64/gcc-13", False), ("x86/vc6", "x86/msvc-6.0", True),
            ("x86/msvc-2008", "x86/msvc-2008-sp1", True), ("x86/msvc-2008-sp1", "x86/msvc-2008", False),
            ("x86/msvc-2008", "x86/msvc-15.00", True), ("x86/msvc-6.0-sp5", "x86/msvc-6.0-sp6", False),
            ("ppc/msvc-x360-14.00", "ppc/msvc-14.00", True), ("ppc/msvc-x360-14.00", "ppc/msvc-x360", False), ("x64", DST, False),
            ("VS2019 x64", "x64/msvc-19.28", True), (DST, "x64/msvc-19.28", False), ("VS2019 16.11 x64", "x64/msvc-19.28", False),
            ("VS2017 x64", "x64/msvc-19.10", True), ("VS2017 x64", "x64/msvc-19.20", False),
            ("VS2019 x64", "x64/msvc-19.34", False), ("VS2019 x86", DST, False), ("VS2008 SP1 x86", "x86/msvc-15.00", False),
            ("codewarrior 2.4.7 gamecube", "ppc/mwcc-2.4.7", True), ("mwcc wii 1.7", "ppc/mwcc-wii-1.7", True),
            ("mwcc wii 1.3", "ppc/mwcc-1.3", False), ("mwcc 1.7 wii", "ppc/mwcc-wii-1.7", True),
            ("mwcc 4.3 wii", "ppc/mwcc-wii-1.7", True), ("mwcc 1.7 gamecube", "ppc/mwcc-wii-1.7", False), ("mwccarm", "arm/mwccarm", True),
            ("IDO 5.3 N64 -O2", "mips/ido-5.3", True), ("ido 5.3 -O2", "mips/ido-7.1", False),
            ("GCC 2.7.2 (KMC) n64", "mips/gcc-2.7.2-kmc", True), ("gcc 2.7.2 kmc n64 -O2", "mips/gcc-2.7.2-sn", False),
            ("gcc 12 x64", "x64/gcc-13", False), ("mips/gcc-2.7.2", "mips/gcc-2.7.2-sn", False),
        ):
            self.assertIs(matching.same_toolchain(asked, have), same, (asked, have))
        self.assertTrue(matching.own_compiler("x64/msvc-19.16", "x64/msvc-19.16.27054"))

    def test_one_id_per_compiler(self):
        for text, want in (("x64/msvc-2017", "x64/msvc-19.16"), ("VS2013 x86", "x86/msvc-18.00"), ("x64/msvc-14.29", DST), ("x86/msvc-14.00", "x86/msvc-14.00"),
                           ("x64/msvc-17", SRC), ("x86/vc6", "x86/msvc-12.00"), ("VS2008 SP1 x86", "x86/msvc-2008-sp1"), ("Xbox 360", "ppc/msvc-x360"),
                           ("x64/msvc", "x64/msvc"), ("gcc 12 x64", "x64/gcc-12"), ("i686/gcc-13", "x86/gcc-13"), ("VS2019/x64", DST), ("", ""),
                           ("x64/msvc-14.16", "x64/msvc-19.16"), ("x86/msvc-13.0", "x86/msvc-13.00"), ("mwcc 2.3.3 ppc", "ppc/mwcc-1.2.5n"),
                           ("mwcc gamecube", "ppc/mwcc-2.4.7"), ("Metrowerks CodeWarrior Wii", "ppc/mwcc-wii-1.7"), ("VC9SP1 x86", "x86/msvc-2008-sp1")):
            self.assertEqual(matching.compiler_id(text), want, text)

    def test_free_text_names_find_the_results(self):
        cid = self.claim()
        self.check(cid)
        for asked in ("VS2019 x64", "VC++ 2019 x64", "vc16 x64", "Microsoft Visual Studio 2019 x64", "visual studio 2019 (x64)", "VS2019 x64 /O2",
                      "MSVC v142 19.29 x64", "VS2019 16.11 x64", "VS2019 x64 RelWithDebInfo", "x64/vs2019", "x64/msvc2019", "win64/msvc-19.29",
                      "amd64/msvc-19.29", "x64/msvc-14.29", "2019 x64 msvc", "x64/msvc-19.29.30159", "MSVC 2019"):
            self.assertEqual(matching.parse_toolchain(asked).family, "msvc")
            got = store.find_fix_report(self.conn, {"toolchain": asked}).get("cross_checked", [])
            self.assertEqual([c["id"] for c in got], [cid], asked)
            self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": asked})["total"], 1, asked)

    def test_wii_question_gets_no_gamecube_results(self):
        rows = (("ppc/mwcc-2.4.7", "2.4.7"), ("ppc/mwcc-wii-1.7", "1.7"), ("ppc/mwcc-1.2.5n", "1.2.5n"))
        ids = {}
        for name, version in rows:
            ids[name] = self.claim(f"Invented rule on {name}", probe("neg eax|ret 0", f"mov eax, {version}"))
            self.check(ids[name], toolchain=name, compiler_version=version)
        for want, names in (("ppc/mwcc-wii-1.7", ("mwcc wii", "Wii mwcc", "codewarrior wii", "wii/mwcc", "ppc/mwcc-wii", "mwcc wii 1.7", "mwcc 4.3 ppc")),
                            ("ppc/mwcc-2.4.7", ("mwcc gamecube", "codewarrior 2.4.7 gamecube", "ppc/mwcc")),
                            ("ppc/mwcc-1.2.5n", ("mwcc 2.3.3 ppc", "codewarrior 1.2.5n gamecube"))):
            for asked in names:
                self.assertEqual([x["toolchain"] for x in store.list_cross_checks(self.conn, {"toolchain": asked})["cross_checks"]], [want], asked)
                self.assertEqual([c["id"] for c in store.find_fix_report(self.conn, {"toolchain": asked})["cross_checked"]], [ids[want]], asked)

    def test_every_registry_alias_is_known(self):
        """`matching` must know each alias that toolchain discovery gives, or one compiler gets two names."""
        root = self.dir / "work"
        for rel in ("mwcc-1.2.5n/mwcceppc.exe", "mwcc-2.4.7/mwcceppc.exe", "mwcc-wii-1.7/mwcceppc.exe", "x360-16.00/cl.exe",
                    "x360-14.00/cl.exe", "ido-5.3/cc", "ido-6.2/cc", "ido-7.1/cc", "mwccarm/mwccarm.exe"):
            (root / "toolchains" / rel).parent.mkdir(parents=True)
            (root / "toolchains" / rel).touch()
        found: dict[str, toolchains.Toolchain] = {}
        for n, build in enumerate(("19.29.30159", "17.00.61030", "15.00.30729.01", "14.00.50727.762", "13.10.3077", "12.00.8804")):
            cl = self.dir / f"vc{n}" / "VC/bin/cl.exe"
            cl.parent.mkdir(parents=True)
            cl.touch()
            with mock.patch.object(toolchains, "_probe_msvc_version", return_value=(build, "80x86")):
                toolchains._discover_msvc_root(self.dir / f"vc{n}", found)
        with mock.patch.object(pathlib.Path, "cwd", return_value=root), mock.patch.object(toolchains, "_discover_msvc_root"), \
                mock.patch.object(toolchains.shutil, "which", side_effect=lambda exe: exe), \
                mock.patch.object(toolchains, "_probe_gnu_version", return_value="13.2.0"), \
                mock.patch.dict(os.environ, {"ODL_TOOLCHAINS": "", "ODL_MSVC_ROOTS": "", "BORLAND_ROOT": ""}):
            found.update(toolchains.discover_toolchains())
        self.assertEqual(len(found), 29)  # everything discovery knows
        ids = {own: self.claim(f"Invented rule of {own}", probe("neg eax|ret 0", "ret 0", toolchain=own), toolchain=own) for own in (SRC, DST)}
        for tc in found.values():
            cid = ids[SRC if tc.id == DST else DST]
            for alias in tc.aliases:
                if not alias.startswith("host/"):  # depends on the machine: refused when posted
                    self.assertEqual(matching.recorded_id(alias, tc.version), matching.recorded_id(tc.id, tc.version), alias)
                    self.assertTrue(matching.same_toolchain(alias, matching.recorded_id(tc.id, tc.version)), alias)
                    self.check(cid, toolchain=alias, compiler_version=tc.version)
                    self.assertEqual(store.list_cross_checks(self.conn, {"id": cid, "toolchain": alias})["total"], 1, alias)


class LookupTests(Base):
    def setUp(self):
        super().setUp()
        self.near = self.claim()
        self.asks = [{"toolchain": DST, "symptoms": ["register-swap"]}, {"section": DST}, {"toolchain": SRC}]

    def brief(self, **kw):
        with mock.patch.object(profiles.ProjectProfile, "suggest_toolchain", return_value=DST):
            return brief.brief_one(self.conn, None, self.prof, "sym:fn_a", **kw)

    def test_replies_only_gain_a_field(self):
        before = [store.find_fix_report(self.conn, a) for a in self.asks]
        s_before = store.search_report(self.conn, "negation", 5, DST)
        b_before = self.brief()
        self.assertNotIn("cross_checked", before[0])
        self.assertNotIn("cross_checked", s_before)
        self.assertNotIn("cross_checked_claims", b_before)
        self.check(self.near)
        strip = lambda o: {k: v for k, v in o.items() if not k.startswith("cross_checked")}
        after = [store.find_fix_report(self.conn, a) for a in self.asks]
        s_after = store.search_report(self.conn, "negation", 5, DST)
        b_after = self.brief()
        self.assertEqual([strip(o) for o in after], before)
        self.assertEqual(strip(s_after), s_before)
        self.assertEqual(b_after["likely_claims"], b_before["likely_claims"])
        self.assertNotIn("cross_checked", after[2])
        self.assertNotIn("cross_checked_claims", self.brief(cross_checked=False))
        for row in (after[0]["cross_checked"][0], after[1]["cross_checked"][0], s_after["cross_checked"][0],
                    b_after["cross_checked_claims"][0]):
            x = row["cross_check"]
            self.assertEqual((x["written_for"], x["toolchain"], x["stale"]), (SRC, DST, False))
            self.assertRegex(x["created_at"], r"^\d{4}-\d\d-\d\d")

    def test_only_rules_that_hold_now_are_surfaced(self):
        ask = self.asks[0]
        self.check(self.near, "holds")
        self.assertEqual([c["id"] for c in store.find_fix_report(self.conn, ask)["cross_checked"]], [self.near])
        self.check(self.near, "differs_otherwise")
        self.assertNotIn("cross_checked", store.find_fix_report(self.conn, ask))

    def test_rule_outside_the_compiler_family_is_found_here_only(self):
        far = self.claim("Invented rule for another family", probe("neg eax|ret 0", "nop|ret 0", toolchain="x86/msvc-14.00"),
                         toolchain="x86/msvc-14.00", isa="x86-msvc")
        self.check(far)
        r = store.find_fix_report(self.conn, self.asks[0])
        self.assertNotIn(far, [c["id"] for c in r["results"]])
        row = next(c for c in r["cross_checked"] if c["id"] == far)
        self.assertEqual((row["cross_check"]["written_for"], row["also_in_results"]), ("x86/msvc-14.00", False))

    def test_rule_that_holds_on_another_architecture_is_found(self):
        x86 = "x86/msvc-19.29"
        self.check(self.near, toolchain=x86)
        for ask in ({"toolchain": x86}, {"toolchain": x86, "isa": "x86-msvc"}, {"section": x86, "isa": "x86-msvc"},
                    {"toolchain": "VS2019", "isa": "x86-msvc"}):
            r = store.find_fix_report(self.conn, ask)
            self.assertEqual([c["id"] for c in r.get("cross_checked", [])], [self.near], ask)
            self.assertEqual(r["results"], [] if ask.get("isa") else r["results"])
        self.assertNotIn("cross_checked", store.find_fix_report(self.conn, {"toolchain": "VS2019", "isa": "x64-msvc"}))
        with mock.patch.object(profiles.ProjectProfile, "suggest_toolchain", return_value=x86):
            b = brief.brief_one(self.conn, None, self.prof, "sym:fn_a")
        self.assertEqual([c["id"] for c in b["cross_checked_claims"]], [self.near])

    def test_architecture_in_the_name_wins_over_isa(self):
        self.check(self.near, toolchain="x86/msvc-19.29")
        r = store.find_fix_report(self.conn, {"toolchain": "x86/msvc-19.29", "isa": "x64-msvc"})
        self.assertEqual([c["id"] for c in r["cross_checked"]], [self.near])

    def test_search_adds_claims_only(self):
        store.create_roadmap(self.conn, self.admin, {"title": "Invented negation plan", "section": SRC})
        self.check(self.near)
        r = store.search_report(self.conn, "negation", 5, DST)
        self.assertEqual([c["ref_id"] for c in r["cross_checked"]], [self.near])

    def test_brief_many_does_no_extra_lookup(self):
        self.check(self.near)
        with mock.patch.object(profiles.ProjectProfile, "suggest_toolchain", return_value=DST), \
                mock.patch.object(store, "_cross_held", side_effect=AssertionError("looked up")):
            r = brief.brief_many(self.conn, None, self.prof, ["sym:fn_a"])
        self.assertEqual((len(r["items"]), r["errors"]), (1, []))

    def test_claims_are_read_once_for_both_passes(self):
        self.check(self.near)
        with mock.patch.object(store, "_ClaimTables", side_effect=store._ClaimTables) as m:
            r = store.find_fix_report(self.conn, {"toolchain": DST, "symptoms": ["invented rule about negation"]})
        self.assertEqual(m.call_count, 1)
        self.assertTrue(r["cross_checked"][0]["also_in_results"])
        self.assertNotIn("also_in_results", r["results"][0])

    def test_compact_reply_keeps_stale_and_next_page(self):
        self.claim("Invented rule number two", probe("neg eax|inc eax", "nop"))
        for cid in (self.near, "L0002"):
            self.check(cid)
        store.amend_claim(self.conn, self.admin, {"id": self.near, "body": "Reworded.", "reason": "wording"})
        full = store.list_cross_checks(self.conn, {"toolchain": DST, "limit": 1})
        lst = mcp_compact.compact("list_cross_checks", {}, full)
        self.assertEqual((lst["next_offset"], lst["cross_checks"][0]["stale"]), (1, True))
        rest = mcp_compact.compact("list_cross_checks", {}, store.list_cross_checks(self.conn, {"toolchain": DST, "offset": 1}))
        self.assertNotIn("stale", rest["cross_checks"][0])

    def test_compact_replies(self):
        self.check(self.near)
        full = store.find_fix_report(self.conn, self.asks[0])
        row = mcp_compact.compact("find_fix", self.asks[0], full)["cross_checked"][0]
        self.assertEqual(row["id"], self.near)
        self.assertEqual(row["cross_check"]["written_for"], SRC)
        if full["cross_checked"][0]["also_in_results"]:
            self.assertNotIn("title", row)
        c = mcp_compact.compact("get_claim", {}, {"claim": store.get_claim(self.conn, self.near)})
        self.assertIn(DST, json.dumps(c))
        lst = mcp_compact.compact("list_cross_checks", {}, store.list_cross_checks(self.conn, {"toolchain": DST}))
        self.assertEqual((lst["total"], lst["cross_checks"][0]["id"]), (1, self.near))


class ServerBase(Base):
    writes_per_min = 100_000

    def setUp(self):
        super().setUp()
        cfg = web_auth.AuthConfig(rate_per_min=100_000, writes_per_min=self.writes_per_min)
        self.httpd = server.create_server(server.LibraryApp(self.db, self.prof, auth_cfg=cfg), "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def api(self, tool, body, key=""):
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = "Bearer " + self.keys[key]
        req = urllib.request.Request(f"{self.base}/api/v1/{tool}", json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def page(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()


class ApiAndPageTests(ServerBase):
    def test_who_may_post(self):
        cid = self.claim()
        body = {"id": cid, "revision": 1, "toolchain": DST, "compiler_version": VERSION, "outcome": "holds",
                "model": "m", "harness": "h"}
        self.assertEqual(self.api("post_cross_check", body)[0], 401)
        self.assertEqual(self.api("post_cross_check", body, "plain")[0], 403)
        self.assertEqual(self.api("list_cross_checks", {"id": cid})[1]["total"], 0)
        for key, machine in (("checker", True), ("admin", False)):
            st, res = self.api("post_cross_check", body, key)
            self.assertEqual((st, res["cross_check"]["is_machine"]), (200, machine))
        self.assertEqual(self.api("list_cross_checks", {"toolchain": DST, "limit": "x"})[0], 400)

    def test_tool_is_registered_everywhere(self):
        self.assertIn("list_cross_checks", mcp.TOOL_DOCS)
        self.assertNotIn("post_cross_check", mcp.TOOL_DOCS)
        paths = json.loads(self.page("/openapi.json")[1])["paths"]
        self.assertIn("/api/v1/list_cross_checks", paths)
        self.assertIn("/api/v1/post_cross_check", paths)

    def test_pages(self):
        cid = self.claim("Invented <i>rule</i> with markup")
        self.assertNotIn("Other compilers", self.page(f"/claim/{cid}")[1])
        self.assertNotIn("of other toolchains", self.page(f"/catalog?section={DST}")[1])
        self.check(cid, "holds", compiler_version="19<b>x")
        html = self.page(f"/claim/{cid}")[1]
        self.assertIn("Other compilers", html)
        self.assertIn("19&lt;b&gt;x", html)
        self.assertNotIn("19<b>x", html)
        cat = self.page(f"/catalog?section={DST}")[1]
        self.assertRegex(cat, r"<strong>1</strong> rule of other toolchains holds here")
        link = re.search(r'href="(/cross-checks\?[^"]+)"', cat).group(1).replace("&amp;", "&")
        st, lst = self.page(link)
        self.assertEqual(st, 200)
        self.assertIn(cid, lst)
        self.assertIn("Invented &lt;i&gt;rule&lt;/i&gt;", lst)
        self.assertNotIn(f"/claim/{cid}", self.page(f"/cross-checks?toolchain={DST}&outcome=compile_error")[1])
        self.assertIn(DST, self.page("/cross-checks")[1])
        self.assertIn("/cross-checks", self.page("/sections")[1])
        self.assertEqual(self.page("/cross-checks?toolchain=%3Cscript%3E")[0], 400)

    def test_list_page_escapes_what_was_posted(self):
        cid = self.claim(pr=probe("neg eax", "nop", toolchain=SRC + "<svg/onload=1>"))
        self.check(cid, compiler_version="19<img src=x>")
        html = self.page(f"/cross-checks?toolchain={DST}")[1]
        for raw in ("<svg/onload=1>", "<img src=x>"):
            self.assertNotIn(raw, html)
            self.assertIn(raw.replace("<", "&lt;").replace(">", "&gt;"), html)

    def test_list_page_has_pages(self):
        ids = [self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop")) for n in range(3)]
        for cid in ids:
            self.check(cid)
        with mock.patch.object(server, "CROSS_PAGE_ROWS", 2):
            first = self.page(f"/cross-checks?toolchain={DST}&outcome=holds")[1]
            link = re.search(r'href="([^"]+)">Next<', first).group(1).replace("&amp;", "&")
            second = self.page(link)[1]
        on = lambda html: [cid for cid in ids if f"/claim/{cid}" in html]
        self.assertEqual((on(first), on(second)), (ids[:2], ids[2:]))
        self.assertNotIn(">Previous<", first)
        self.assertIn(">Previous<", second)
        self.assertNotIn(">Next<", second)

    def test_sections_page_does_not_count(self):
        self.assertNotIn("/cross-checks", self.page("/sections")[1])
        self.check(self.claim())
        with mock.patch.object(store, "newest_cross_checks", side_effect=AssertionError("counted")):
            self.assertIn("/cross-checks", self.page("/sections")[1])

    def test_stale_and_other_labels_on_the_claim_page(self):
        cid = self.claim()
        self.check(cid, "differs_otherwise")
        store.amend_claim(self.conn, self.admin, {"id": cid, "body": "Reworded.", "reason": "wording"})
        self.conn.commit()
        html = self.page(f"/claim/{cid}")[1]
        self.assertIn("Differs in another way", html)
        self.assertIn(">stale</span>", html)

    def test_pages_say_when_no_effect_is_what_the_rule_says(self):
        nothing = {"asm_same": True, "asm_differs": False, "a_contains": ["neg"]}
        same, effect, plain = (self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", b, expect))
                               for n, (b, expect) in enumerate((("neg eax|add eax, 0", nothing), ("neg eax|add eax, 1", nothing), ("nop", None))))
        self.check(same, "no_difference")
        self.check(effect, "differs_otherwise")
        self.check(plain, "no_difference")
        for cid, label in ((same, "No effect here either"), (effect, "Has an effect here"), (plain, "No difference")):
            html = self.page(f"/claim/{cid}")[1]
            pills = [x for x in ("No effect here either", "Has an effect here", "No difference", "Differs in another way") if f">{x}</span>" in html]
            self.assertEqual(pills, [label])
        every = self.page(f"/cross-checks?toolchain={DST}")[1]
        chips = {label: (href.replace("&amp;", "&"), int(n)) for href, label, n in re.findall(
            r'<a class="chip" href="([^"]+)"[^>]*>([^<]+) <span class="num">([0-9,]+)</span>', every)}
        self.assertEqual({k: n for k, (_, n) in chips.items()}, {
            "All": 3, "Holds": 0, "No effect here either": 1, "Differs in another way": 1, "No difference": 1, "Does not compile": 0})
        for label, cid in (("No effect here either", same), ("Differs in another way", effect), ("No difference", plain)):
            html = self.page(chips[label][0])[1]
            self.assertEqual([c for c in (same, effect, plain) if f"/claim/{c}" in html], [cid])
            self.assertEqual(re.findall(r'aria-current="true">([^<]+) <', html), [label])
        self.assertRegex(self.page("/cross-checks")[1], r"data-v='0'>0</td><td class='r num' data-v='1'>1</td><td class='r num' data-v='1'>1</td><td class='r num' data-v='1'>1</td>")


class RunnerTests(ServerBase):
    def setUp(self):
        super().setUp()
        script = self.dir / "fakecc.py"
        script.write_text(FAKE_COMPILER, encoding="utf-8")
        entry = {"id": DST, "driver": "command", "arch": "x64", "isa_pack": "x64-msvc", "compiler": sys.executable,
                 "version": VERSION, "parser": "msvc", "aliases": ["x64/msvc-2019"],
                 "command_template": "{compiler} -S " + str(script) + " {src} {asm} {symbol}"}
        self.tcfile = self.dir / "toolchains.json"
        self.tcfile.write_text(json.dumps({"toolchains": [entry]}), encoding="utf-8")
        self.tc = toolchains.load_config_file(self.tcfile)[DST]
        self.lines: list[str] = []

    def srv(self, key="checker", **kw):
        return crosscheck.Server(self.base, self.keys[key], out=self.lines.append, **kw)

    def measure(self, pr):
        return crosscheck.measure({"id": "L0001", "title": "t", "isa": "x64-msvc", "revision": 1, "probe": pr}, self.tc)

    def cli(self, *args, key="checker"):
        out, err = io.StringIO(), io.StringIO()
        env = {"ODL_CHECKER_KEY": self.keys[key] if key else "", "ODL_API_KEY": "", "ODL_URL": ""}
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            rc = cli.main(["cross-check", *args])
        return rc, out.getvalue() + err.getvalue()

    def run_cli(self, *args, **kw):
        return self.cli("--from", SRC, "--to", DST, "--toolchains", str(self.tcfile), "--url", self.base, *args, **kw)

    def test_outcomes(self):
        r = self.measure(probe("neg eax|ret 0", "ret 0"))
        self.assertEqual((r["outcome"], r["a_instructions"], r["b_instructions"], r["checks_passed"], r["checks_total"]),
                         ("holds", 2, 1, 2, 2))
        self.assertEqual((r["compiler_version"], r["toolchain"]), (VERSION, DST))
        self.assertEqual(self.measure(probe("not eax|ret 0", "ret 0"))["outcome"], "differs_otherwise")
        self.assertEqual(self.measure(probe("neg eax|ret 0", "neg eax|ret 0"))["outcome"], "no_difference")
        for side in ("BROKEN", "ret 0"), ("ret 0", "BROKEN"):
            self.assertEqual(self.measure(probe(*side))["outcome"], "compile_error")

    def test_instruction_count_expectations_are_checked(self):
        for key, outcome in (("b_insns_lt_a", "holds"), ("a_insns_gt_b", "holds"), ("a_insns_lt_b", "differs_otherwise")):
            r = self.measure(probe("neg eax|ret 0", "ret 0", {"asm_differs": True, key: True}))
            self.assertEqual((r["outcome"], r["checks_total"]), (outcome, 2), key)

        for key in ("a_insns_lt_b", "b_insns_lt_a", "a_insns_gt_b"):  # equal counts are neither less nor more
            r = self.measure(probe("neg eax|ret 0", "nop|ret 0", {"asm_differs": True, key: True}))
            self.assertEqual((r["outcome"], r["checks_passed"]), ("differs_otherwise", 1), key)

    def test_label_numbers_are_not_a_difference(self):
        r = self.measure(probe("je $LN3@probe_fn|$LN3@probe_fn:|ret 0", "je $LN5@probe_fn|$LN5@probe_fn:|ret 0", {"asm_differs": True}))
        self.assertEqual((r["outcome"], r["checks_passed"]), ("no_difference", 0))
        a = "$LN9:|je SHORT $LN3@probe_fn ; first|call x|$LN3@probe_fn:|ret 0"
        b = "$LN7:|je SHORT $LN5@probe_fn|call x|$LN4@probe_fn:|$LN5@probe_fn:|ret 0"
        self.assertEqual(self.measure(probe(a, b, {"asm_differs": True}))["outcome"], "no_difference")
        self.assertEqual(self.measure(probe(a, b, {"asm_same": True, "asm_differs": False}))["outcome"], "holds")

    def test_code_that_cannot_be_compared_in_full_gives_no_result(self):
        # Both sides jump to a label the listing does not have: nothing differs, but "the same" is not shown either.
        same = ("je $LN3@probe_fn|ret 0", "je $LN5@probe_fn|ret 0")
        for expect in ({"asm_differs": True}, {"asm_same": True, "asm_differs": False}):
            with self.subTest(expect=expect), self.assertRaises(crosscheck.NotMeasured) as cm:
                self.measure(probe(*same, expect))
            self.assertIn("could not be compared", str(cm.exception))
        # ... unless a whole-file expectation tells the two apart: then they do differ.
        r = self.measure(probe(same[0] + "|; __CxxFrameHandler3", same[1], {"asm_differs": True, "a_file_contains": ["__CxxFrameHandler3"], "a_contains": ["neg"]}))
        self.assertEqual(r["outcome"], "differs_otherwise")
        # A difference that can be seen is still a result.
        r = self.measure(probe("je $LN3@probe_fn|neg eax|ret 0", "je $LN5@probe_fn|ret 0", {"asm_differs": True}))
        self.assertEqual(r["outcome"], "holds")

    def test_branch_to_another_place_is_a_difference(self):
        a = "je $LN{}@probe_fn|call x|$LN{}@probe_fn:|call x|ret 0"
        b = "je $LN{}@probe_fn|call x|call x|$LN{}@probe_fn:|ret 0"
        r = self.measure(probe(a.format(3, 3), b.format(5, 5), {"asm_differs": True}))
        self.assertEqual((r["outcome"], r["checks_passed"], r["checks_total"]), ("holds", 1, 1))
        r = self.measure(probe(a.format(3, 3), b.format(3, 3), {"asm_differs": True}))  # by chance the same number
        self.assertEqual(r["outcome"], "differs_otherwise")
        r = self.measure(probe(a.format(3, 3), b.format(5, 5), {"asm_same": True, "asm_differs": False}))
        self.assertEqual((r["outcome"], r["checks_passed"]), ("differs_otherwise", 0))

    def test_failed_same_code_check_is_counted_once(self):
        r = self.measure(probe("neg eax|ret 0", "nop|ret 0", {"asm_same": True, "asm_differs": False}))
        self.assertEqual((r["outcome"], r["checks_passed"], r["checks_total"]), ("differs_otherwise", 0, 1))
        r = self.measure(probe("neg eax|ret 0", "nop|ret 0", {"asm_same": True, "asm_differs": False, "a_contains": ["neg"]}))
        self.assertEqual((r["outcome"], r["checks_passed"], r["checks_total"]), ("differs_otherwise", 1, 2))

    def test_padding_and_handler_data_are_a_difference(self):
        self.assertEqual(self.measure(probe("call x|npad 1|ret 0", "call x|ret 0"))["outcome"], "differs_otherwise")
        expect = {"asm_differs": True, "a_file_contains": ["__CxxFrameHandler3"], "a_contains": ["neg"]}
        r = self.measure(probe("ret 0&&EXTRN __CxxFrameHandler3:PROC", "ret 0", expect))
        self.assertEqual((r["outcome"], r["checks_passed"], r["checks_total"]), ("differs_otherwise", 1, 3))
        both = "ret 0&&EXTRN __CxxFrameHandler3:PROC"
        self.assertEqual(self.measure(probe(both, both, expect))["outcome"], "no_difference")

    def test_other_metadata_counts_when_the_probe_allows_it(self):
        sides = "ret 0&&EXTRN __CxxFrameHandler3:PROC", "ret 0"
        r = self.measure(probe(*sides, {"asm_differs": True, "allow_metadata_diff": True}))
        self.assertEqual((r["outcome"], r["checks_passed"], r["checks_total"]), ("holds", 1, 1))
        self.assertEqual(self.measure(probe(*sides, {"asm_differs": True}))["outcome"], "no_difference")

    def test_setup_faults_are_not_results(self):
        for pr in (probe("NOHEADER", "ret 0"), {**probe("ret 0", "nop"), "flags": "/link"},
                   probe("neg eax", "nop", {"asm_differs": True, "a_magic": 3})):
            with self.assertRaises(crosscheck.NotMeasured):
                self.measure(pr)
        with mock.patch("odl.probe.verify_probe", side_effect=OSError("no such program")):
            with self.assertRaises(crosscheck.NotMeasured):
                self.measure(probe("neg eax", "nop"))

    def test_broken_compiler_stops_the_run(self):
        (self.dir / "fakecc.py").write_text("raise SystemExit(1)", encoding="utf-8")
        self.claim()
        rc, text = self.run_cli("--submit")
        self.assertEqual(rc, 1)
        self.assertIn("trivial function", text)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": DST})["total"], 0)

    def test_run_posts_only_with_submit_and_skips_what_is_recorded(self):
        a = self.claim()
        b = self.claim("Invented rule that fades", probe("neg eax", "neg eax"))
        self.claim("Invented rule of another compiler", probe("neg eax", "nop", toolchain="x86/msvc-14.00"),
                   toolchain="x86/msvc-14.00", isa="x86-msvc")
        rc, text = self.run_cli()
        self.assertEqual(rc, 0, text)
        self.assertIn("holds=1 differs_otherwise=0 no_difference=1", text)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": DST})["total"], 0)
        rc, text = self.run_cli("--submit")
        self.assertEqual((rc, "posted=2" in text), (0, True), text)
        got = {x["claim_id"]: x for x in store.list_cross_checks(self.conn, {"toolchain": DST})["cross_checks"]}
        self.assertEqual({k: v["outcome"] for k, v in got.items()}, {a: "holds", b: "no_difference"})
        self.assertEqual(got[a]["harness"], crosscheck.HARNESS)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM confirmations").fetchone()[0], 0)
        self.assertIn("skipped=2", self.run_cli("--submit")[1])
        store.amend_claim(self.conn, self.admin, {"id": a, "body": "Reworded.", "reason": "wording"})
        self.conn.commit()
        text = self.run_cli("--submit")[1]
        self.assertIn("skipped=1", text)
        self.assertIn("posted=1", text)
        self.assertFalse(store.get_claim(self.conn, a)["cross_checks"][0]["stale"])
        self.assertIn("posted=2", self.run_cli("--submit", "--force")[1])

    def test_stopped_run_resumes_from_its_file(self):
        for n in range(3):
            self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop"))
        out = str(self.dir / "r.json")
        self.assertIn("holds=1 ", self.run_cli("--out", out, "--limit", "1")[1])
        with mock.patch("odl.crosscheck.measure", side_effect=crosscheck.measure) as m:
            rc, text = self.run_cli("--out", out)
        self.assertEqual((rc, m.call_count), (0, 2), text)
        rows = crosscheck.load_results(out)
        self.assertEqual(len(rows), 3)
        with mock.patch("odl.crosscheck.measure", side_effect=AssertionError("compiled again")):
            self.assertIn("posted=3", self.cli("--from-file", out, "--submit", "--url", self.base)[1])
            self.assertIn("already_recorded=3", self.cli("--from-file", out, "--submit", "--url", self.base)[1])

    def test_a_run_stops_at_a_refusal_every_row_would_get(self):
        for n in range(4):
            self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop"))
        out = str(self.dir / "r.json")
        self.assertEqual(self.run_cli("--out", out)[0], 0)
        calls = []
        real = crosscheck.checkerm._api_call

        def spy(url, tool, body, key, **kw):
            calls.append(tool)
            return real(url, tool, body, key, **kw)

        self.keys["wrong"] = "no-such-key"
        for key in ("plain", "wrong"):
            calls.clear()
            with mock.patch.object(crosscheck.checkerm, "_api_call", spy):
                rc, text = self.cli("--from-file", out, "--submit", "--url", self.base, key=key)
            self.assertEqual((rc, calls.count("post_cross_check")), (1, 1), text)

    def test_an_older_server_and_a_name_without_rules_are_said_in_words(self):
        self.claim()
        with mock.patch.object(crosscheck.checkerm, "_api_call", return_value={"ok": False, "error": "unknown tool 'list_cross_checks'"}):
            with self.assertRaises(crosscheck.CrossCheckError) as cm:
                crosscheck.Server("http://127.0.0.1:9", "k").known("x64/msvc-19.29")
        self.assertIn("0.5.14 or older", str(cm.exception))
        with self.assertRaises(crosscheck.CrossCheckError) as cm:
            crosscheck.run([], mock.Mock(), out=lambda _t: None)
        self.assertIn("no rule with a probe matches", str(cm.exception))

    def test_results_so_far_are_saved_when_a_run_dies(self):
        for n in range(3):
            self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop"))
        claims = crosscheck.select_claims(crosscheck.fetch_claims(self.base), SRC)
        out = str(self.dir / "r.json")
        real, seen = crosscheck.measure, []

        def dies(c, tc):
            seen.append(c)
            if len(seen) == 3:
                raise KeyboardInterrupt
            return real(c, tc)

        with mock.patch("odl.crosscheck.measure", dies), self.assertRaises(KeyboardInterrupt):
            crosscheck.run(claims, self.tc, out_path=out, jobs=1, out=self.lines.append)
        self.assertEqual(len(crosscheck.load_results(out)), 2)

    def test_results_are_saved_while_a_run_goes_on(self):
        for n in range(2):
            self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop"))
        claims = crosscheck.select_claims(crosscheck.fetch_claims(self.base), SRC)
        with mock.patch.object(crosscheck, "SAVE_EVERY", 1), \
                mock.patch.object(crosscheck, "save_results", side_effect=crosscheck.save_results) as m:
            crosscheck.run(claims, self.tc, out_path=str(self.dir / "r.json"), jobs=1, out=self.lines.append)
        self.assertEqual(m.call_count, 3)  # after each rule, and at the end

    def test_file_results_are_reused_only_for_the_same_compiler_version_and_probe(self):
        self.claim()
        out = self.dir / "r.json"
        self.run_cli("--out", str(out))
        good = json.loads(out.read_text(encoding="utf-8"))

        def compiled(**change) -> int:
            out.write_text(json.dumps({**good, "results": [{**good["results"][0], **change}]}), encoding="utf-8")
            with mock.patch("odl.crosscheck.measure", side_effect=crosscheck.measure) as m:
                rc, text = self.run_cli("--out", str(out))
            self.assertEqual(rc, 0, text)
            return m.call_count

        self.assertEqual([compiled(), compiled(toolchain="x64/msvc-2019")], [0, 0])
        self.assertEqual([compiled(compiler_version="19.29.1"), compiled(probe_sha256="0" * 64)], [1, 1])
        out.write_text(json.dumps({**good, "results": [{**good["results"][0], "toolchain": "x64/msvc-19.16", "compiler_version": "19.16.27054"}]}), encoding="utf-8")
        rc, text = self.run_cli("--out", str(out))
        self.assertEqual((rc, "another compiler" in text), (1, True), text)

    def test_every_page_of_known_results_is_read(self):
        s, asked = self.srv(), []

        def call(_tool, body):
            asked.append(body["offset"])
            row = {"claim_id": f"L000{len(asked)}", "toolchain": DST if len(asked) < 3 else "x64/msvc-19.16"}
            return {"ok": True, "cross_checks": [row], **({"next_offset": 500 * len(asked)} if len(asked) < 3 else {})}

        with mock.patch.object(s, "call", call):
            self.assertEqual(sorted(s.known(DST)), ["L0001", "L0002"])  # the third is about another compiler
        self.assertEqual(asked, [0, 500, 1000])

    def test_folded_and_retired_claims_are_not_run(self):
        base = {"title": "t", "isa_pack": "x64-msvc", "revision": 1, "status": "proposed", "probe": probe("neg eax", "nop")}
        items = [{**base, "id": "L0001"}, {**base, "id": "L0002", "duplicate_of": "L0001"}, {**base, "id": "L0003", "status": "retired"},
                 {**base, "id": "L0004", "status": "superseded"}, {**base, "id": "L0005", "probe": {**base["probe"], "mode": "project"}}]
        self.assertEqual([c["id"] for c in crosscheck.select_claims(items, SRC)], ["L0001"])

    def test_source_without_a_service_pack_selects_the_rules_of_both(self):
        base = {"title": "t", "isa_pack": "x86-msvc", "revision": 1, "status": "proposed"}
        items = [{**base, "id": f"L000{n}", "probe": probe("neg eax", "nop", toolchain=tc)}
                 for n, tc in enumerate(("x86/msvc-2008", "x86/msvc-2008-sp1", "x86/msvc-2005"), 1)]
        for source, want in (("x86/msvc-2008", ["L0001", "L0002"]), ("x86/msvc-2008-sp1", ["L0002"])):
            self.assertEqual([c["id"] for c in crosscheck.select_claims(items, source)], want)

    def test_results_go_under_one_name_whatever_the_target_is_called(self):
        cid = self.claim()
        entry = json.loads(self.tcfile.read_text(encoding="utf-8"))["toolchains"][0]
        names = [DST, "x64/msvc-19.29.30159", "x64/msvc-14.29", "x64/msvc-2019", "x64/our-cl"]
        for own in names:  # also when the registry itself uses another name as the id
            if own != "x64/our-cl":
                self.tcfile.write_text(json.dumps({"toolchains": [{**entry, "id": own, "aliases": names}]}), encoding="utf-8")
            for name in names:
                out = str(self.dir / "one.json")
                rc, text = self.cli("--from", SRC, "--to", name, "--toolchains", str(self.tcfile), "--url", self.base, "--submit", "--out", out)
                self.assertEqual(rc, 0, text)
                self.assertIn("posted=1" if own == name == DST else "skipped=1", text)
                self.assertEqual([r["toolchain"] for r in crosscheck.load_results(out)], [DST])
        self.assertEqual([x["toolchain"] for x in store.get_claim(self.conn, cid)["cross_checks"]], [DST])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM cross_checks").fetchone()[0], 1)

    def test_service_pack_comes_from_the_build_not_from_the_name_asked_for(self):
        cid = self.claim()
        entry = json.loads(self.tcfile.read_text(encoding="utf-8"))["toolchains"][0]
        aliases = ["x86/msvc-2008", "x86/msvc-2008-sp1"]
        self.tcfile.write_text(json.dumps({"toolchains": [
            {**entry, "id": "x86/msvc-15.00", "version": "15.00.30729.01", "aliases": aliases}]}), encoding="utf-8")
        for name in ("x86/msvc-15.00", *aliases):
            rc, text = self.cli("--from", SRC, "--to", name, "--toolchains", str(self.tcfile), "--url", self.base, "--submit", "--force")
            self.assertEqual(rc, 0, text)
            rc, text = self.cli("--from", "x86/msvc-2008-sp1", "--to", name, "--toolchains", str(self.tcfile), "--url", self.base)
            self.assertEqual((rc, "same compiler" in text), (2, True), text)
        self.assertEqual([x["toolchain"] for x in store.get_claim(self.conn, cid)["cross_checks"]], ["x86/msvc-2008-sp1"])

    def test_target_whose_name_does_not_fit_its_version_is_refused(self):
        self.claim()
        entry = json.loads(self.tcfile.read_text(encoding="utf-8"))["toolchains"][0]
        self.tcfile.write_text(json.dumps({"toolchains": [{**entry, "version": "19.16.27054"}]}), encoding="utf-8")
        rc, text = self.run_cli()
        self.assertEqual((rc, "use x64/msvc-19.16" in text), (1, True), text)

    def test_target_that_also_goes_by_the_source_name_is_refused(self):
        entry = json.loads(self.tcfile.read_text(encoding="utf-8"))["toolchains"][0]
        self.tcfile.write_text(json.dumps({"toolchains": [{**entry, "aliases": ["x64/our-gcc"]}]}), encoding="utf-8")
        rc, text = self.cli("--from", "x64/our-gcc", "--to", DST, "--toolchains", str(self.tcfile), "--url", self.base)
        self.assertEqual((rc, "same compiler" in text), (2, True), text)

    def test_diff_prints_rules_of_other_compilers(self):
        far = self.claim("Invented rule for another family", probe("neg eax|ret 0", "nop|ret 0", toolchain="x86/msvc-14.00"),
                         toolchain="x86/msvc-14.00", isa="x86-msvc")
        self.check(far)
        diff = self.dir / "d.txt"
        diff.write_text("-mov eax, ecx\n+mov eax, edx\n", encoding="utf-8")
        reply = {"ok": True, **store.find_fix_report(self.conn, {"toolchain": DST})}, {}
        out = io.StringIO()
        with mock.patch("odl.diff.query_library", return_value=reply), mock.patch("sys.stdout", out):
            cli.main(["diff", "--isa", "x64-msvc", str(diff), "--query", "--toolchain", DST, "--url", self.base])
        self.assertIn("rules of other compilers whose probe also holds here:", out.getvalue())
        self.assertIn(f"{far}  written for x86/msvc-14.00, checked on {DST}", out.getvalue())

    def test_claims_from_a_file(self):
        cid = self.claim()
        bundle = self.dir / "bundle.json"
        bundle.write_text(self.page("/export/bundle.json")[1], encoding="utf-8")
        replies = self.dir / "claims.json"
        replies.write_text(json.dumps([{"ok": True, "claim": store.get_claim(self.conn, cid)}]), encoding="utf-8")
        for f in (bundle, replies):
            rc, text = self.cli("--from", "x64/msvc-2012", "--to", "x64/msvc-2019", "--toolchains", str(self.tcfile),
                                "--claims", str(f), key="")
            self.assertEqual(rc, 0, text)
            self.assertIn("holds=1 ", text)

    def test_command_line_mistakes(self):
        f = ["--toolchains", str(self.tcfile), "--url", self.base]
        self.assertEqual(self.cli("--from", SRC, *f)[0], 2)
        self.assertEqual(self.cli("--from", SRC, "--to", DST)[0], 2)
        self.assertEqual(self.cli("--from", "x64/msvc-2019", "--to", DST, *f)[0], 2)
        self.assertEqual(self.cli("--from", SRC, "--to", "x64/msvc-9.99", *f)[0], 2)
        self.assertEqual(self.run_cli("--submit", key="")[0], 2)

    def results(self, *rows) -> str:
        p = self.dir / "in.json"
        p.write_text(json.dumps({"schema": crosscheck.SCHEMA_ID, "results": list(rows)}), encoding="utf-8")
        return str(p)

    def row(self, cid, **kw):
        return {"id": cid, "toolchain": DST, "compiler_version": VERSION, "outcome": "holds", **kw}

    def test_import_without_submit_posts_nothing_and_bad_files_are_refused_whole(self):
        cid = self.claim()
        rc, text = self.cli("--from-file", self.results(self.row(cid)))
        self.assertEqual((rc, "holds=1 " in text), (0, True), text)
        self.assertEqual(store.list_cross_checks(self.conn, {"id": cid})["total"], 0)
        for bad in ({"outcome": "differs-other"}, {"id": "x"}, {"toolchain": "?"}, {"compiler_version": None},
                    {"revision": "1"}, {"a_instructions": -1}, {"measured_at": "yesterday"}, {"toolchain": "x64/zork-1"},
                    {"compiler_version": "9" * 81}, {"checks_passed": 1, "checks_total": 3}):
            rc, text = self.cli("--from-file", self.results(self.row(cid), self.row(cid, **bad)), "--submit", "--url", self.base)
            self.assertEqual(rc, 1, bad)
            self.assertIn("result 2", text)
        self.assertEqual(store.list_cross_checks(self.conn, {"id": cid})["total"], 0)

    def test_revision_is_worked_out_or_the_result_is_left_out(self):
        cid = self.claim()
        self.assertEqual(self.srv().revision_of(self.row(cid)), (1, ""))
        store.amend_claim(self.conn, self.admin, {"id": cid, "body": "Reworded.", "reason": "wording"})
        self.conn.commit()
        current = store.get_claim(self.conn, cid)["probe"]
        s = self.srv()
        self.assertIsNone(s.revision_of(self.row(cid))[0])
        self.assertEqual(s.revision_of(self.row(cid, revision=1))[0], 1)
        self.assertEqual(s.revision_of(self.row(cid, probe_sha256=crosscheck.probe_hash(current)))[0], 2)
        self.assertIsNone(s.revision_of(self.row(cid, revision=2, probe_sha256="0" * 64))[0])
        self.assertEqual(s.revision_of(self.row(cid, measured_at="2999-01-01T00:00:00Z"))[0], 2)
        self.assertIsNone(s.revision_of(self.row(cid, measured_at="2001-01-01T00:00:00Z"))[0])
        rc, text = self.cli("--from-file", self.results(self.row(cid)), "--submit", "--url", self.base)
        self.assertEqual((rc, "failed=1" in text), (1, True), text)

    def test_ordinary_key_cannot_submit(self):
        self.claim()
        rc, text = self.run_cli("--submit", key="plain")
        self.assertEqual(rc, 1)
        self.assertIn("requires a checker key", text)
        self.assertEqual(store.list_cross_checks(self.conn, {"toolchain": DST})["total"], 0)

    def test_unreachable_server_stops_the_run(self):
        waits: list[float] = []
        s = crosscheck.Server("http://127.0.0.1:1", "k", sleep=waits.append, out=self.lines.append)
        with mock.patch("odl.checker._api_call", return_value={"ok": False, "error": "network error: refused"}):
            with self.assertRaises(crosscheck.CrossCheckError):
                s.call("get_claim", {"id": "L0001"})
        self.assertEqual(len(waits), 2)


class RateLimitTests(ServerBase):
    writes_per_min = 2

    def test_run_waits_when_the_server_is_busy(self):
        ids = [self.claim(f"Invented rule number {n}", probe(f"neg eax|add eax, {n}", "nop")) for n in range(3)]
        row = {"toolchain": DST, "compiler_version": VERSION, "outcome": "holds", "revision": 1}
        real_post, waits = crosscheck.checkerm._api_call, []

        def slept(seconds):
            waits.append(seconds)

        def call(url, tool, body, key, opener=None):
            if tool == "post_cross_check" and waits:  # the minute has passed
                return {"ok": True, "cross_check": {**body, "claim_revision": 1}}
            return real_post(url, tool, body, key, opener=opener)

        s = crosscheck.Server(self.base, self.keys["checker"], sleep=slept, out=lambda _t: None)
        with mock.patch("odl.checker._api_call", call):
            self.assertEqual([s.post({**row, "id": c}) for c in ids], ["posted"] * 3)
        self.assertEqual(len(waits), 1)
        self.assertGreater(waits[0], 0)
        self.assertLessEqual(waits[0], 120)


if __name__ == "__main__":
    unittest.main()
