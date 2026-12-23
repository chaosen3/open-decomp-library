"""`sse-operand-swap` must mean an operand swap, not a register rename (ref/ODL_GAPS, odl 0.5.7 check).

- A commutative SSE row whose registers are simply different ones is a rename: no `sse-operand-swap`.
- A crossed copy before the operation is still found in diffs too long for the whole-stream scan.
- Two values that trade registers and then meet in an unchanged commutative operation are an operand swap.

All listings here are invented for the tests. Python and browser `search.js` must agree on every case.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import unittest

from odl import diff, isa, server

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HEAD = "original                                   | yours\n"


def _row(left: str | None, right: str | None, off: int) -> str:
    mark = " " if left == right else "!"
    tag = f"+0x{off:04x}" if left is not None else "       "
    return f"{mark} {tag}  {left or '':<38} | {right or ''}"


def _listing(rows: list[tuple[str | None, str | None]]) -> str:
    return HEAD + "\n".join(_row(l, r, 4 * k) for k, (l, r) in enumerate(rows)) + "\n"


FILL = [("mov eax, dword ptr [rcx + 0x10]", "mov eax, dword ptr [rcx + 0x10]")] * 230

CASES: dict[str, tuple[str, bool, bool]] = {
    # name: (listing, expect operand-order symptom, expect sse-operand-swap pattern)
    "rename_other_registers": (_listing([
        ("movaps xmm3, xmmword ptr [rdx]", "movaps xmm3, xmmword ptr [rdx]"),
        ("movaps xmm0, xmm2", "movaps xmm0, xmm4"),
        ("addps xmm0, xmm3", "addps xmm0, xmm5"),
        ("ret", "ret"),
    ]), False, False),
    "rename_same_result_register": (_listing([
        ("andps xmm6, xmm11", "andps xmm6, xmm8"),
        ("andps xmm7, xmm11", "andps xmm7, xmm8"),
        ("ret", "ret"),
    ]), False, False),
    "result_register_is_the_other_source": (_listing([
        ("addps xmm1, xmm2", "addps xmm2, xmm5"),
        ("ret", "ret"),
    ]), False, True),
    "long_diff_crossed_copy": (_listing(FILL + [
        ("movaps xmm0, xmm1", "movaps xmm0, xmm9"),
        ("andps xmm0, xmm9", "andps xmm0, xmm1"),
        ("ret", "ret"),
    ]), True, True),
    "long_diff_copy_not_crossed": (_listing(FILL + [
        ("movaps xmm0, xmm1", "movaps xmm0, xmm7"),
        ("andps xmm0, xmm9", "andps xmm0, xmm8"),
        ("ret", "ret"),
    ]), False, False),
    "values_trade_registers": (_listing([
        ("movaps xmm3, xmmword ptr [rcx]", "movaps xmm3, xmmword ptr [rcx]"),
        ("movaps xmm0, xmmword ptr [rdx]", "movaps xmm2, xmmword ptr [rdx]"),
        ("mulps xmm0, xmm3", "mulps xmm2, xmm3"),
        ("movaps xmm2, xmmword ptr [rdx + 0x10]", "movaps xmm0, xmmword ptr [rdx + 0x10]"),
        ("addps xmm2, xmm0", "addps xmm2, xmm0"),
        ("ret", "ret"),
    ]), True, True),
    "trade_with_a_moved_row": (_listing([
        ("movaps xmm0, xmmword ptr [rdx]", "movaps xmm2, xmmword ptr [rdx]"),
        ("mulps xmm0, xmmword ptr [rcx]", None),
        ("subps xmm1, xmmword ptr [rdx + 0x30]", "subps xmm1, xmmword ptr [rdx + 0x30]"),
        (None, "mulps xmm2, xmmword ptr [rcx]"),
        ("movaps xmm2, xmmword ptr [rdx + 0x10]", "movaps xmm0, xmmword ptr [rdx + 0x10]"),
        ("addps xmm2, xmm0", "addps xmm2, xmm0"),
        ("ret", "ret"),
    ]), True, True),
    "trade_undone_by_a_common_write": (_listing([
        ("movaps xmm0, xmmword ptr [rdx]", "movaps xmm2, xmmword ptr [rdx]"),
        ("movaps xmm2, xmmword ptr [rdx + 0x10]", "movaps xmm0, xmmword ptr [rdx + 0x10]"),
        ("movaps xmm2, xmm5", "movaps xmm2, xmm5"),
        ("addps xmm2, xmm0", "addps xmm2, xmm0"),
        ("ret", "ret"),
    ]), False, False),
    "one_sided_change_is_not_a_trade": (_listing([
        ("movaps xmm0, xmmword ptr [rdx]", "movaps xmm0, xmmword ptr [rdx + 0x20]"),
        ("movaps xmm2, xmmword ptr [rdx + 0x10]", "movaps xmm2, xmmword ptr [rdx + 0x10]"),
        ("addps xmm2, xmm0", "addps xmm2, xmm0"),
        ("ret", "ret"),
    ]), False, False),
}


class SseSwapPrecisionTests(unittest.TestCase):
    def test_python(self):
        pack = isa.load_pack("x64-msvc")
        for name, (listing, want_sym, want_pat) in CASES.items():
            with self.subTest(case=name):
                r = diff.analyse_diff(listing, pack)
                self.assertEqual("operand-order" in r["symptoms"], want_sym, r["symptoms"])
                self.assertEqual("sse-operand-swap" in r["patterns"], want_pat, r["patterns"])

    def test_renames_still_read_as_register_swap(self):
        pack = isa.load_pack("x64-msvc")
        for name in ("rename_other_registers", "rename_same_result_register"):
            with self.subTest(case=name):
                self.assertIn("register-swap", diff.analyse_diff(CASES[name][0], pack)["symptoms"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_browser_js_parity(self):
        app_packs = server.LibraryApp.build_isa_packs_json(None)
        packs = app_packs.get("packs", app_packs)
        x64_raw = packs["x64-msvc"] if isinstance(packs, dict) else next(p for p in packs if p["id"] == "x64-msvc")
        js = (
            "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
            "const p=m.hydratePack(i.pack);"
            "console.log(JSON.stringify(i.diffs.map(d=>{const r=m.analyseDiff(d,p);return {s:r.symptoms,p:r.patterns};})));"
        )
        names = list(CASES)
        run = subprocess.run(
            ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
            input=json.dumps({"pack": x64_raw, "diffs": [CASES[n][0] for n in names]}),
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        out = json.loads(run.stdout)
        pack = isa.load_pack("x64-msvc")
        for name, got in zip(names, out):
            with self.subTest(case=name):
                _listing_text, want_sym, want_pat = CASES[name]
                self.assertEqual("operand-order" in got["s"], want_sym, got["s"])
                self.assertEqual("sse-operand-swap" in got["p"], want_pat, got["p"])
                py = diff.analyse_diff(CASES[name][0], pack)
                self.assertEqual(sorted(got["s"]), sorted(py["symptoms"]))
                self.assertEqual(sorted(got["p"]), sorted(py["patterns"]))


if __name__ == "__main__":
    unittest.main()
