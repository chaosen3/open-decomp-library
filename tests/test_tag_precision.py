"""Symptom and pattern tags must name what differs (f4decomp ref/ODL_GAPS, odl 0.5.8 check).

- Globals and named stack slots in compiler listings (`dword ptr g_count`, `$t1[rsp]`) are memory operands.
- A callee-saved register saved to or restored from the stack is not a program store or load.
- `load-order` needs a load, `width-extend` needs one address used at two widths.
- Two registers that trade places are a `register-swap` even when the sides differ in length.

All listings here are invented for the tests. Python and browser `search.js` must agree on every case.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import unittest

from odl import diff, isa, playground, prove, server

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _ab(a: str, b: str) -> str:
    side = lambda mark, text: [f"{mark} {ln.strip()}" for ln in text.strip().splitlines()]
    return "\n".join(["--- side_a", "+++ side_b", *side("-", a), *side("+", b)])


# name: (pack, listing, tags that must be there, tags that must not)
CASES: dict[str, tuple[str, str, set[str], set[str]]] = {
    "same_register_at_another_width": ("x64-msvc", _ab("test al, al\nret 0", "test eax, eax\nret 0"), {"width-extend"}, {"register-swap"}),
    "another_register_at_another_width": ("x64-msvc", _ab("test bl, bl\nret 0", "test edi, edi\nret 0"), {"register-swap"}, set()),
    "minus_two_as_a_mask": ("x64-msvc", _ab("test rdx, -2", "sar rdx, 1"), set(), {"eh-frame"}),
    "minus_two_as_the_state": ("x64-msvc", _ab("mov qword ptr $t1[rsp], -2\nret 0", "ret 0"), {"eh-frame"}, set()),
    "named_global_store_moves": ("x64-msvc", _ab(
        """mov dword ptr ?total@@3ha, edx
           mov dword ptr [rcx], 7
           mov eax, dword ptr ?total@@3ha
           mov dword ptr [rcx+4], eax
           ret 0""",
        """mov dword ptr [rcx], 7
           mov dword ptr total, edx
           mov dword ptr [rcx+4], edx
           ret 0"""), {"store-order"}, {"dead-store", "width-extend"}),
    "named_global_load_crosses_call": ("x64-msvc", _ab(
        """mov ebx, dword ptr ?total@@3ha
           call ?step@@yaxxz
           mov eax, ebx""",
        """call ?step@@yaxxz
           mov eax, dword ptr ?total@@3ha
           nop"""), {"load-order"}, {"dead-store"}),
    "named_stack_temporaries_are_stores": ("x64-msvc", _ab(
        """cmovne ecx, eax
           call ?use@@yaxh@z""",
        """mov dword ptr $t1[rsp], 0
           mov dword ptr $t2[rsp+8], ecx
           jne short $ln2@f
           call ?use@@yaxh@z"""), {"dead-store"}, {"home-slot"}),
    "x86_named_global_store": ("x86-msvc", _ab(
        """mov dword ptr ?total@@3ha, eax
           mov dword ptr [ecx], 7
           ret 0""",
        """mov dword ptr [ecx], 7
           mov dword ptr ?total@@3ha, eax
           ret 0"""), {"store-order"}, {"dead-store"}),
    "one_more_saved_register": ("x64-msvc", _ab(
        """mov qword ptr [rsp+8], rbx
           push rdi
           sub rsp, 32
           mov ebx, r8d
           call ?mix@@yahh@z
           lea ecx, dword ptr [rbx+1]
           mov rbx, qword ptr [rsp+48]
           add rsp, 32
           pop rdi
           ret 0""",
        """sub rsp, 40
           call ?mix@@yahh@z
           lea ecx, dword ptr [r8+1]
           add rsp, 40
           ret 0"""), {"frame-size", "home-slot"}, {"dead-store", "load-order", "width-extend"}),
    "saves_through_a_copy_of_rsp": ("x64-msvc", _ab(
        """mov rax, rsp
           mov qword ptr [rax+8], rbx
           mov qword ptr [rax+16], rsi
           call ?mix@@yahh@z
           lea r11, qword ptr [rsp+64]
           mov rbx, qword ptr [r11+16]
           mov rsi, qword ptr [r11+24]
           ret 0""",
        """push rbx
           call ?mix@@yahh@z
           pop rbx
           ret 0"""), set(), {"dead-store", "load-order"}),
    "store_through_rax_without_a_copy_of_rsp": ("x64-msvc", _ab(
        """mov rax, qword ptr [rcx]
           mov qword ptr [rax+8], rbx
           ret 0""",
        """mov rax, qword ptr [rcx]
           ret 0"""), {"dead-store"}, set()),
    "stack_slot_reused_at_another_width": ("x64-msvc", _ab(
        """mov dword ptr [rbp-65], eax
           ret 0""",
        """mov qword ptr [rbp-65], rax
           ret 0"""), set(), {"width-extend"}),
    "argument_homing_still_counts": ("x64-msvc", _ab(
        """mov qword ptr [rsp+8], rcx
           mov eax, 1
           ret 0""",
        """mov eax, 1
           ret 0"""), {"home-slot", "dead-store"}, set()),
    "calls_without_loads": ("x64-msvc", _ab(
        """test cl, cl
           cmovne r8d, edx
           mov ecx, r8d
           jmp ?f@@ya_nh@z""",
        """test cl, cl
           je short $ln7@f
           mov ecx, edx
           call ?f@@ya_nh@z
           mov ecx, r8d
           call ?f@@ya_nh@z
           ret 0"""), {"tail-call"}, {"load-order"}),
    "same_loads_more_calls_after": ("x64-msvc", _ab(
        """mov eax, dword ptr [rcx]
           call ?f@@yaxxz""",
        """mov eax, dword ptr [rcx]
           call ?f@@yaxxz
           call ?g@@yaxxz"""), set(), {"load-order"}),
    "width_differs_at_one_address": ("x64-msvc", _ab(
        """test byte ptr [rcx+8], 16
           ret 0""",
        """mov eax, dword ptr [rcx+8]
           shr eax, 4
           test al, 1
           ret 0"""), {"width-extend"}, set()),
    "extra_pointer_load_is_not_a_width_change": ("x64-msvc", _ab(
        """mov eax, dword ptr [rcx+8]
           ret 0""",
        """mov rdx, qword ptr [rcx+16]
           mov eax, dword ptr [rdx+8]
           ret 0"""), set(), {"width-extend"}),
    "registers_trade_places_and_one_row_is_added": ("x64-msvc", _ab(
        """mov ebx, dword ptr [rcx+8]
           mov rdi, rcx
           call ?grow@@yaxxz
           mov rax, qword ptr [rdi]
           mov dword ptr [rax+rbx*4], esi
           mov rbx, qword ptr [rsp+48]
           ret 0""",
        """mov edi, dword ptr [rcx+8]
           mov rbx, rcx
           call ?grow@@yaxxz
           mov rcx, qword ptr [rbx]
           mov rbx, qword ptr [rsp+48]
           mov dword ptr [rcx+rdi*4], esi
           mov eax, edi
           ret 0"""), {"register-swap"}, {"load-order"}),
    "jump_to_a_label_is_not_a_tail_call": ("x64-msvc", _ab(
        """test ecx, ecx
           je short $LN8@probe_fn
           mov rbx, qword ptr [rax]
           jmp short $LN9@probe_fn
           mov rbx, rdi
           call ?sink@@YAXPEAX@Z
           ret 0""",
        """test ecx, ecx
           je short $LN13@probe_fn
           mov rbx, qword ptr [rax]
           call ?sink@@YAXPEAX@Z
           ret 0"""), {"branch-layout"}, {"tail-call"}),
    "jump_out_of_the_function_is_a_tail_call": ("x64-msvc", _ab(
        """sub rsp, 40
           call ?sink@@YAXPEAX@Z
           add rsp, 40
           ret 0""",
        """jmp ?sink@@YAXPEAX@Z"""), {"tail-call"}, set()),
    "float_copy_has_no_constant": ("x64-msvc", _ab(
        """movss xmm0, dword ptr [rdx]
           movss dword ptr [rcx], xmm0
           ret 0""",
        """mov eax, dword ptr [rdx]
           mov dword ptr [rcx], eax
           ret 0"""), set(), {"constant-load"}),
    "literal_against_a_named_float": ("x64-msvc", _ab(
        """movss xmm0, dword ptr [rcx]
           mulss xmm0, dword ptr __real@41700000
           ret 0""",
        """movss xmm0, dword ptr ?scale@@3MB
           mulss xmm0, dword ptr [rcx]
           ret 0"""), {"constant-load"}, set()),
    "sign_mask_on_one_side": ("x64-msvc", _ab(
        """xorps xmm0, xmmword ptr __xmm@80000000800000008000000080000000
           ret 0""",
        """xorps xmm0, xmm1
           ret 0"""), {"constant-load"}, set()),
    "one_way_rename_is_not_a_trade": ("x64-msvc", _ab(
        """mov rdi, rcx
           call ?next@@yahxz
           mov rcx, qword ptr [rdi]
           ret 0""",
        """mov rbx, rcx
           call ?next@@yahxz
           mov rcx, qword ptr [rbx]
           nop
           ret 0"""), set(), {"register-swap"}),
}


def _rows(*rows: tuple[str | None, str | None]) -> str:
    out = ["original | yours"]
    for k, (l, r) in enumerate(rows):
        tag = f"+0x{4 * k:04x}" if l is not None else "       "
        out.append(f"{' ' if l == r else '!'} {tag}  {l or '':<38} | {r or ''}")
    return "\n".join(out)


# Listings on which the browser analyser used to disagree with the Python one. Only agreement is checked,
# apart from the one tag each is named for.
PARITY: dict[str, tuple[str, str, str]] = {
    "jump_facing_another_row": ("x64-msvc", _rows(("je 0x20", "mov eax, ecx"), ("ret", "ret")), "branch-layout"),
    "loop_closed_by_a_jump": ("x64-msvc", _rows(
        ("nop", "nop"), ("inc eax", "inc eax"), ("jmp 0x4", "jne 0x4"), ("ret", "ret")), "loop-rotation"),
    "jump_target_past_equal_rows": ("x64-msvc", _rows(
        ("je 0x8", "je 0xc"), ("nop", "nop"), ("inc eax", "inc eax"), ("ret", "ret")), "branch-layout"),
    "one_sided_rows_moved": ("x64-msvc", _rows(
        ("mov dword ptr [rcx], eax", None), ("inc edx", "inc edx"), (None, "mov dword ptr [rcx], eax"), ("ret", "ret")),
        "store-order"),
    "stack_slot_at_another_offset": ("x64-msvc", _rows(
        ("mov eax, dword ptr [rsp+0x30]", "mov eax, dword ptr [rsp+0x38]"), ("ret", "ret")), "home-slot"),
    "vtable_through_rip": ("x64-msvc", _rows(
        ("lea rax, [rip+0x100]", "xor eax, eax"), ("mov qword ptr [rcx], rax", "nop"), ("ret", "ret")), "vtable-store"),
    "different_simd_moves": ("x64-msvc", _rows(
        ("movaps xmm0, xmmword ptr [rcx]", "movups xmm0, xmmword ptr [rcx]"), ("ret", "ret")), "simd-move"),
    "immediate_after_three_operands": ("x64-msvc", _rows(
        ("imul eax, ecx, 0x18", "imul eax, ecx, 0x1c"), ("ret", "ret")), "imm-diff"),
    "nothing_but_length": ("x64-msvc", _ab("nop", "\n".join(["nop"] * 10)), "flags"),
    "ppc_call_count": ("ppc-mwcc", _ab("bl foo\nblr", "bl foo\nbl bar\nblr"), "call-target"),
}


def _tags(res: dict) -> set[str]:
    return set(res["symptoms"]) | set(res["patterns"])


class TagPrecisionTests(unittest.TestCase):
    def test_python(self):
        for name, (pack_id, listing, want, wrong) in CASES.items():
            with self.subTest(case=name):
                got = _tags(diff.analyse_diff(listing, isa.load_pack(pack_id)))
                self.assertEqual(want - got, set(), f"missing; got {sorted(got)}")
                self.assertEqual(wrong & got, set(), f"unwanted; got {sorted(got)}")

    def test_parity_listings_show_what_they_are_named_for(self):
        for name, (pack_id, listing, tag) in PARITY.items():
            with self.subTest(case=name):
                self.assertIn(tag, _tags(diff.analyse_diff(listing, isa.load_pack(pack_id))))

    def test_reason_when_both_sides_tail_call(self):
        pack = isa.load_pack("x64-msvc")
        both = _ab("call ?n@@yahxz\njmp ?e@@yaxh@z", "call ?n@@yahxz\njne short $ln1@f\njmp ?e@@yaxh@z\njmp ?e@@yaxh@z")
        r = diff.analyse_diff(both, pack)
        self.assertIn("tail-call", r["symptoms"])
        self.assertIn("number of tail jumps", r["symptom_reasons"]["tail-call"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_browser_js_agrees(self):
        cases = {n: c[:2] for n, c in [*CASES.items(), *PARITY.items()]}
        packs = server.LibraryApp.build_isa_packs_json(None)
        packs = packs.get("packs", packs)
        by_id = packs if isinstance(packs, dict) else {p["id"]: p for p in packs}
        js = (
            "const m=require(process.argv[1]);const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
            "console.log(JSON.stringify(i.map(c=>{const r=m.analyseDiff(c.d,m.hydratePack(c.p));"
            "return r.symptoms.concat(r.patterns);})));"
        )
        run = subprocess.run(
            ["node", "-e", js, str(REPO_ROOT / "odl" / "static" / "search.js")],
            input=json.dumps([{"p": by_id[p], "d": d} for p, d in cases.values()]),
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        for (name, (pack_id, listing)), got in zip(cases.items(), json.loads(run.stdout)):
            with self.subTest(case=name):
                self.assertEqual(set(got), _tags(diff.analyse_diff(listing, isa.load_pack(pack_id))))


class ProveTagOptionTests(unittest.TestCase):
    A = ["mov eax, dword ptr [rcx]", "mov dword ptr [rcx], eax", "mov dword ptr [rcx+4], 0", "ret 0"]
    B = ["mov eax, dword ptr [rcx]", "mov dword ptr [rcx+4], 0", "mov dword ptr [rcx], eax", "ret 0"]

    def _build(self, **kw):
        req = playground.validate_playground_request({
            "toolchain": "x64/msvc-17.00", "symbol": "probe_fn", "lang": "", "flags": "/O2", "flags_b": "/O2",
            "source_a": "void probe_fn(int* p) { p[1] = 0; }\n", "source_b": "void probe_fn(int* p) { p[0] = 0; }\n", "isa": "",
        })
        res = {"ok": True, "compiler_version": "17.00", "a_instructions": self.A, "b_instructions": self.B}
        return prove.build_probe_document(pg_req=req, compile_res=res, title="t", fix="f", **kw)

    def test_add_and_drop(self):
        doc, meta = self._build(add_tags=["Load-Order", "imm-diff"], drop_tags=["store-order"])
        self.assertEqual(meta["detected_symptoms"], ["store-order"])
        self.assertEqual(doc["symptoms"], ["load-order"])
        self.assertIn("imm-diff", doc["patterns"])
        report = prove.format_prove_report({"document": doc, "meta": meta, "mode": "local"})
        self.assertIn("Detected:  symptoms=['store-order']", report)
        self.assertIn("Tags used: symptoms=['load-order']", report)

    def test_unchanged_by_default(self):
        doc, meta = self._build(add_tags=[""], drop_tags=[""])
        self.assertEqual(doc["symptoms"], meta["detected_symptoms"])
        self.assertNotIn("Tags used", prove.format_prove_report({"document": doc, "meta": meta, "mode": "local"}))

    def test_refusals(self):
        for kw, words in (
            ({"add_tags": ["store-ordr"]}, "unknown tag"),
            ({"drop_tags": ["load-order"]}, "not detected"),
            ({"add_tags": ["store-order"], "drop_tags": ["store-order"]}, "both added and dropped"),
        ):
            with self.subTest(**kw), self.assertRaisesRegex(ValueError, words):
                self._build(**kw)


if __name__ == "__main__":
    unittest.main()
