"""Tests for what the audit of 29 December 2026 found in `odl diff`, `bisect`, `fingerprint` and the command line."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest

from odl import cli, diff, fingerprint, isa


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Rows(unittest.TestCase):
    def test_instructions_spelled_in_hex_letters_are_kept(self):
        for row in ("fadd f1, f2, f3", "adde r3, r4, r5", "addc r3, r4, r5", "dcbf r0, r3", "abcd d0, d1", "bf lbl_10", "bc 12, 2, lbl_10",
                    "dec eax", "add r3, r4, r5"):
            self.assertEqual(diff._clean_instr(row), row)

    def test_addresses_and_bytes_are_dropped(self):
        for row, want in {
            "0000000000000004: 89 44 24 20        mov         dword ptr [rsp+20h],eax": "mov dword ptr [rsp+0x20],eax",
            "140001000:\t48 8b 41 08 \tmov rax, [rcx+8]": "mov rax, [rcx+8]",
            "00000004  7c 08 02 a6  mflr r0": "mflr r0",
            "   4:\t7c0802a6 \tmflr    r0": "mflr r0",
            "   2:\t4770      \tbx\tlr": "bx lr",
            "  0000a\t83 c0 15\t add\t eax, 21": "add eax, 21",
            ".text:0000000140001004  sub     rsp, 28h": "sub rsp, 0x28",
            ".text:0000000140001000 48 8B 41 08  mov     rax, [rcx+8]": "mov rax, [rcx+8]",
            "0x8001f2c4 lwz r3, 0(r4)": "lwz r3, 0(r4)",
            "deadbeef  nop": "nop",
            "0: cc int3": "int3",
            "and eax, 0FFFFFFFEh": "and eax, 0xfffffffe",
            "mov ah, 1": "mov ah, 1",
        }.items():
            self.assertEqual(diff._clean_instr(row), want, row)

    def test_a_wrong_carry_instruction_is_no_exact_match(self):
        for pack, a, b in (("ppc-mwcc", "addc r3, r4, r5\nblr", "adde r3, r4, r5\nblr"), ("ppc-mwcc", "fadd f1, f1, f2\nblr", "fsub f1, f1, f2\nblr")):
            rows = [fingerprint.parse_target_asm(t, pack) for t in (a, b)]
            self.assertEqual(len(rows[0]), 2)
            self.assertNotIn("MATCH", fingerprint.score_asm_similarity(*rows, pack)["verdict"].replace("NEAR MATCH", ""))

    def test_masm_numbers_give_the_symptoms_of_hex_ones(self):
        pack = isa.load_pack("x64-msvc")
        text = "-sub rsp, 0x28\n+sub rsp, 0x38\n-mov dword ptr [rsp+0x20], eax\n+mov dword ptr [rsp+0x28], eax\n-add eax, 0x15\n+add eax, 0x17\n"
        masm = diff.re.sub(r"0x(\w+)", r"\1h", text)
        self.assertIn("28h", masm)
        self.assertEqual(diff.analyse_diff(masm, pack)["symptoms"], diff.analyse_diff(text, pack)["symptoms"])


class Scores(unittest.TestCase):
    LISTING = """
; Function compile flags: /Ogspy
_TEXT	SEGMENT
x$ = 32
a$ = 80
?probe_fn@@YAHH@Z PROC					; probe_fn, COMDAT
$LN5:
	sub	rsp, 72					; 00000048H
	lea	eax, DWORD PTR [rcx+37]
	mov	DWORD PTR x$[rsp+8], eax
	cmp	eax, 300
	jle	SHORT $LN2@probe_fn
	mulss	xmm0, DWORD PTR __real@40200000
	call	?g@@YAHH@Z				; g
$LN2@probe_fn:
	add	rsp, 72
	ret	0
?probe_fn@@YAHH@Z ENDP
_TEXT	ENDS
"""
    DUMP = """
invented.obj:	file format coff-x86-64

Disassembly of section .text:

0000000000000000 <?probe_fn@@YAHH@Z>:
       0: 48 83 ec 48                  	sub	rsp, 0x48
       4: 8d 41 25                     	lea	eax, [rcx + 0x25]
       7: 89 44 24 28                  	mov	dword ptr [rsp + 0x28], eax
       b: 3d 2c 01 00 00               	cmp	eax, 0x12c
      10: 7e 0d                        	jle	0x1f <?probe_fn@@YAHH@Z+0x1f>
      12: f3 0f 59 05 00 00 00 00      	mulss	xmm0, dword ptr [rip]
		0000000000000016:  IMAGE_REL_AMD64_REL32	__real@40200000
      1a: e8 00 00 00 00               	call	0x1f <?probe_fn@@YAHH@Z+0x1f>
		000000000000001b:  IMAGE_REL_AMD64_REL32	?g@@YAHH@Z
      1f: 48 83 c4 48                  	add	rsp, 0x48
      23: c3                           	ret
"""

    def test_a_disassembly_matches_the_listing_of_the_same_code(self):
        rows = [fingerprint.parse_target_asm(t, "x64-msvc") for t in (self.LISTING, self.DUMP)]
        self.assertEqual([len(r) for r in rows], [9, 9], rows)
        res = fingerprint.score_asm_similarity(rows[1], rows[0], "x64-msvc")
        self.assertEqual((res["score"], res["verdict"]), (100.0, "MATCH"))
        self.assertIn("places on the stack", res["uncompared"])
        other = fingerprint.parse_target_asm(self.DUMP.replace("0x12c", "0x12d"), "x64-msvc")
        self.assertLess(fingerprint.score_asm_similarity(other, rows[0], "x64-msvc")["score"], 100.0)

    def test_it_says_that_names_of_called_functions_are_not_compared(self):
        res = fingerprint.score_asm_similarity(["call f1", "ret"], ["call f2", "ret"], "x64-msvc")
        self.assertEqual((res["verdict"], res["uncompared"]), ("EXACT MATCH", ["names of called functions"]))

    def test_between_two_listings_nothing_else_is_left_out(self):
        for a, b in (("mov dword ptr x$[rsp+8], eax", "mov dword ptr x$[rsp+12], eax"), ("mulss xmm0, dword ptr __real@40200000", "mulss xmm0, dword ptr __real@3f000000"),
                     ("mov eax, dword ptr [rsp+0x20]", "mov eax, dword ptr [rsp+0x28]"), ("jmp rax", "jmp rcx"), ("jl 0x20", "jb 0x20")):
            res = fingerprint.score_asm_similarity([a, "ret"], [b, "ret"], "x64-msvc")
            self.assertLess(res["score"], 100.0, a)
            self.assertEqual(res["uncompared"], [])


class CommandLine(unittest.TestCase):
    DIFF = "-mov eax, dword ptr [rcx+8]\n+mov eax, dword ptr [rcx+16]\n-add eax, 5\n+add eax, 7\n ret\n"

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = pathlib.Path(self._td.name)

    def write(self, name: str, data: bytes) -> str:
        (self.dir / name).write_bytes(data)
        return str(self.dir / name)

    def test_encodings_of_windows_tools(self):
        want = run("diff", self.write("a.txt", self.DIFF.encode()))
        self.assertEqual(want[0], 0)
        self.assertIn("imm-diff", want[1])
        crlf = self.DIFF.replace("\n", "\r\n")
        for name, data in (("bom", b"\xef\xbb\xbf" + self.DIFF.encode()), ("utf16", crlf.encode("utf-16")), ("utf16le", crlf.encode("utf-16-le")),
                           ("utf16be", crlf.encode("utf-16-be"))):
            self.assertEqual(run("diff", self.write(name, data)), want, name)

    def test_input_without_instructions_is_an_error(self):
        for name, data in (("words", b"hello world\nthis is not a diff\n"), ("json", b'{"foo": 1}')):
            code, _out, err = run("diff", self.write(name, data))
            self.assertEqual(code, 1, name)
            self.assertIn("no instructions recognised", err)
        code, _out, err = run("diff", self.write("empty", b""))        # two equal files
        self.assertEqual((code, "empty" in err), (0, True))
        self.assertEqual(run("diff", self.write("same", b" mov eax, 1\n ret\n"))[0], 0)

    def test_wrong_names_give_a_message_and_no_traceback(self):
        bad = self.write("bad.json", b"{")
        good = self.write("t.s", b"ret\n")
        for argv in (["diff", "none.txt"], ["diff", good, "--isa", "none"], ["isa", "show", "none"], ["profile", "show", "none"],
                     ["probe", "verify", "none.json"], ["toolchains", "--toolchains", "none.json"], ["toolchains", "--toolchains", bad],
                     ["bisect", good, "--target", "none.s", "--toolchain", "x64/msvc", "--local"]):
            code, _out, err = run(*argv)
            self.assertEqual(code, 2, argv)
            self.assertTrue(err.strip(), argv)
        code, _out, err = run("probe", "verify", bad)
        self.assertEqual(code, 1)
        self.assertIn("bad.json", err)

    def test_the_name_of_a_missing_source_file_is_not_compiled(self):
        code, _out, err = run("prove", "--local", "--toolchain", "x64/msvc", "--flags", "/O2", "--source-a", "typo.cpp", "--source-b", "int probe_fn();")
        self.assertNotEqual(code, 0)
        self.assertIn("typo.cpp", err)
        self.assertEqual(cli._source_text("int probe_fn(){return 1;}"), "int probe_fn(){return 1;}")

    def test_flags_that_begin_with_a_dash(self):
        self.assertEqual(cli._join_flags(["prove", "--flags", "-O2 -Wall", "--local"]), ["prove", "--flags=-O2 -Wall", "--local"])
        self.assertEqual(cli._join_flags(["prove", "--flags", "--local"]), ["prove", "--flags", "--local"])
        self.assertEqual(cli._join_flags(["prove", "--flags", "/O2"]), ["prove", "--flags", "/O2"])


if __name__ == "__main__":
    unittest.main()
