"""Local zero-leak diff analyzer across ISAs and diff formats.

Reads objdiff JSON, f4check aligned diffs, or unified/side-by-side ASM diffs strictly on the
contributor's machine and emits ONLY fixed symptom/pattern vocabulary words (from the active
ISA pack), identifiers that already exist in the library's own `search_terms` list, and ids of library rules
that name the instructions that differ (that comparison is made here).
No binary bytes, addresses, or disassembly lines ever leave the machine.
"""
from __future__ import annotations

import collections
import dataclasses
import difflib
import json
import math
import os
import re
import urllib.error
import urllib.request
from typing import Any

from . import guard, isa as isam, mnemonics as mnem

USER_AGENT = "open-decomp-library-cli/0.1"
MAX_INPUT = 16 * 1024 * 1024
MAX_PATTERNS_SENT = 4
MAX_TERMS_SENT = 30
MAX_NEAR_SENT = 60

# Generic line-parsing regexes (work across x86, x64, PPC, MIPS, ARM)
# `fadd`, `adde`, `addc`, `dcbf` and `abcd` are instructions, not addresses: without a colon an address has a digit or 8 characters.
_ADDR = re.compile(
    r"^\s*(?:(?:0x)?[0-9a-f]{1,16}h?:|[.\w$]+:(?:0x)?[0-9a-f]{8,16}h?|(?=\S*\d|\S{8})(?:0x)?[0-9a-f]{4,16}h?)\s+", re.I)
# The bytes of the instruction: `48 8b 41 08`, or as words `7c0802a6`, `4770`, `f000 f801`. `bf` alone is a branch (SH-4), and so on.
_BYTES = re.compile(r"^(?!b[acf]\s+[^\s]{3})(?:(?:[0-9a-f]{2}\s+){1,15}|(?=\S*\d)[0-9a-f]{8}\s+|(?=\S*\d)[0-9a-f]{4}\s+(?:[0-9a-f]{4}\s+)?)(?=[a-z])", re.I)
_HEX_H = re.compile(r"(?<![\w$?@.])0*([0-9][0-9a-f]*|0[a-f][0-9a-f]*)h\b", re.I)      # MASM and IDA: 28h, 0FFFFFFFEh
_MNEM = re.compile(r"^[a-z][a-z0-9._]{1,13}\b")
_ORIG_TAG = re.compile(r"^\s*(?:orig(?:inal)?|expected|target|game|exe|left)\s*[:|]\s*", re.I)
_NEW_TAG = re.compile(r"^\s*(?:comp(?:iled)?|yours?|ours?|mine|actual|base|obj|right)\s*[:|]\s*", re.I)
_ROWLINE = re.compile(r"^\s*([!~<>|]?)\s*(?:\+?0x([0-9a-f]+):?)?\s*(.*?)\s*\|\s?(.*?)\s*$", re.I)
_REL_X86 = re.compile(r"^(j[a-z]+)\s+([+-]?)(?:0x)?([0-9a-f]+)$")

# Common bare instructions (no operands)
_BARE_MNEMS = frozenset(
    "ret retn nop leave int3 cdq cqo cwd cbw cwde cdqe pushfq popfq pushfd popfd ud2 pause "
    "blr sc eieio sync isync eret rfe".split()
)

# Identifier extraction (used ONLY to intersect locally with library search_terms)
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.(?:h|hpp|inl|cpp))?")
_MANGLED = re.compile(r"\?{1,2}[A-Za-z_][A-Za-z0-9_@?$]*")
_MANGLED_TYPE = re.compile(r"(?:PEA|PEB|AEA|AEB|PA|PB)[UVW]([A-Za-z_][A-Za-z0-9_]{3,})$")
_SKIP_PREFIX = ("FUN_", "DAT_", "LAB_", "PTR_", "SUB_", "switchD_", "caseD_", "thunk_FUN", "lbl_", "fn_")
_ID_STOP = frozenset("github javascript typescript powershell openai deepseek youtube linkedin".split())
_TYPE_WORD = re.compile(r"^(?:u?int\d+_t|size_t|ptrdiff_t|nullptr_t|(?:static|dynamic|const|reinterpret)_cast)$")


@dataclasses.dataclass
class ParsedDiff:
    format: str                                      # objdiff-json | f4check-json | aligned | unified
    orig: list[str]                                  # canonicalized differing original/target rows
    new: list[str]                                   # canonicalized differing compiled/base rows
    other: str                                       # non-instruction diagnostic text (errors, headers)
    rows: list[tuple[int | None, str | None, str | None]]   # aligned (offset, left, right)
    reloc_mismatches: int = 0
    symbol: str = ""


def _clean_instr(text: str | None) -> str | None:
    """Normalize a single instruction string to lowercase 'mnemonic operands', stripping address/bytes/comments."""
    if not text:
        return None
    raw = str(text).strip()
    if not raw or raw.startswith(("#", ";", "//", "@")):
        return None
    t = raw.split(";", 1)[0]
    t = re.sub(r"\s+(?:#\s|//|@\s).*$", "", t).strip()
    if not t:
        return None
    t = _ADDR.sub("", t)
    t = _BYTES.sub("", t).strip().lower()
    t = _HEX_H.sub(lambda m: hex(int(m[1], 16)), t)
    t = re.sub(r"\s+", " ", t)
    m = _MNEM.match(t)
    if not m:
        return None
    mn = m.group(0)
    rest = t[m.end():].strip()
    if not rest:
        return t if mn in _BARE_MNEMS else None
    if "(" in mn:
        return None
    return t


# A global's decorated name in a compiler listing (`?total@@3HA`); a file-static one is listed as plain `total`.
_LOCAL_LABEL = re.compile(r"^(?:short\s+\S+|\$l\w*(?:@\S*)?|\.l\w+|(?:loc|locret|lab)_[0-9a-f]+)$")
_LABEL_JMP = "jmp $label"  # canonical form of a jump inside the function; a bare `jmp` leaves it
_GLOBAL_NAME = re.compile(r"\?(\w+)@@3[\w@]*")


def canon(row: str | None, pack: isam.IsaPack) -> str | None:
    """Strip display-only noise (spacing, symbol rendering on direct calls/jumps, rip annotation)."""
    if row is None:
        return None
    t = re.sub(r"\[rip[^\]]*\]", "[rip]", row)
    t = re.sub(r"\[[^\]]*\]", lambda m: re.sub(r"\s*([+\-*])\s*", r"\1", m.group(0)), t)
    t = re.sub(r",\s*", ", ", t)
    t = re.sub(r"\s+", " ", t).strip()
    # Canonicalize direct call / jump targets (preserving register/memory indirects and relative offsets)
    if pack.arch in ("x64", "x86"):
        t = _GLOBAL_NAME.sub(r"\1", t)
        m = re.match(r"^(call|jmp) (.+)$", t)
        if m:
            op = m.group(2)
            reg_full = re.compile(r"^(?:" + pack.asm.registers.pattern + r")$", re.I)
            if reg_full.match(op) or re.search(r"\[(?!rip)", op) or (
                m.group(1) == "jmp" and re.match(r"^[+-]?0x[0-9a-f]+$", op)
            ):
                return t
            return _LABEL_JMP if m.group(1) == "jmp" and _LOCAL_LABEL.match(op) else m.group(1)
    elif pack.arch == "ppc":
        if re.match(r"^bl\s+[^\s]+$", t):
            return "bl"
    elif pack.arch == "mips":
        if re.match(r"^jal\s+[^\s]+$", t):
            return "jal"
    elif pack.arch == "arm":
        if re.match(r"^bl\s+[^\s]+$", t):
            return "bl"
    return t


def _cmp_key(row: str | None, pack: isam.IsaPack) -> str | None:
    c = canon(row, pack)
    if c is None:
        return None
    if pack.arch in ("x64", "x86"):
        return re.sub(r"^(j[a-z]+) [+-]?(?:0x)?[0-9a-f]+$", r"\1 T", c)
    if pack.arch in ("ppc", "mips", "arm", "arm64", "sh4", "m68k"):
        if pack.asm.branch_cond.match(c) or pack.asm.branch_uncond.match(c):
            return re.sub(r"\b(?:0x[0-9a-f]+|\.?l_[0-9a-f]+|lbl_[0-9a-f]+|\.?loc_[0-9a-f]+|[0-9a-f]+)$", "T", c)
    return c


def _format_objdiff_side(side: Any) -> tuple[int | None, str | None, str]:
    """Extract (offset, clean_instruction, diff_kind) from an objdiff instruction entry."""
    if side is None:
        return None, None, ""
    if isinstance(side, str):
        return None, _clean_instr(side), ""
    if not isinstance(side, dict):
        return None, None, ""
    off = side.get("offset")
    if off is None:
        off = side.get("address")
    if isinstance(off, str):
        try:
            off = int(off, 0)
        except ValueError:
            off = None
    elif not isinstance(off, int):
        off = None
    diff_kind = str(side.get("diff_kind") or side.get("kind") or "").lower()
    raw_text = side.get("formatted") or side.get("text") or side.get("instruction") or side.get("disasm")
    if isinstance(raw_text, list):
        # decomp.me span list: [{"text": "  0: "}, {"text": "lwz"}, {"text": " r3, 0(r4)"}]
        text: Any = "".join(str(x.get("text") or "") if isinstance(x, dict) else str(x) for x in raw_text)
    else:
        text = raw_text
    if not text:
        mn = side.get("mnemonic") or side.get("opcode") or side.get("op")
        args = side.get("args") if "args" in side else side.get("operands")
        if mn:
            if isinstance(args, list):
                arg_parts = []
                for a in args:
                    if isinstance(a, dict):
                        arg_parts.append(str(a.get("formatted") or a.get("value") or a.get("text") or ""))
                    else:
                        arg_parts.append(str(a))
                arg_s = ", ".join(p for p in arg_parts if p)
                text = f"{mn} {arg_s}".strip()
            elif args:
                text = f"{mn} {args}".strip()
            else:
                text = str(mn)
    return off, _clean_instr(text), diff_kind


def _extract_objdiff_rows(data: Any, pack: isam.IsaPack, symbol: str = "") -> ParsedDiff | None:
    """Parse common objdiff-cli / objdiff-core JSON diff structures."""
    if not isinstance(data, dict):
        return None

    # Check f4check JSON error format first
    if "functions" in data and isinstance(data["functions"], list) and all(
        isinstance(f, dict) and "errors" in f and "instructions" not in f for f in data["functions"]
    ):
        errs = [str(e) for f in data["functions"] for e in (f.get("errors") or [])]
        return ParsedDiff("f4check-json", [], [], "\n".join(errs), [])

    # Locate candidate instruction lists
    sym_name = symbol or str(data.get("symbol") or data.get("name") or "")
    raw_rows: list[tuple[int | None, str | None, str | None, str]] = []
    other_lines: list[str] = []

    def collect_paired(items: list[Any]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            dk = str(item.get("diff_kind") or item.get("kind") or "").lower()
            if "current" in item and "base" in item and "left" not in item:
                # decomp.me diff row: base = target/original, current = contributor's compiled output
                left_obj = item.get("base")
                right_obj = item.get("current")
            else:
                left_obj = item.get("left") if "left" in item else item.get("target", item.get("orig"))
                right_obj = item.get("right") if "right" in item else item.get("base", item.get("compiled"))
            lo, lt, ldk = _format_objdiff_side(left_obj)
            ro, rt, rdk = _format_objdiff_side(right_obj)
            eff_dk = dk or ldk or rdk
            if lt or rt:
                raw_rows.append((lo if lo is not None else ro, lt, rt, eff_dk))

    def collect_two_sided(left_list: list[Any], right_list: list[Any]) -> None:
        n = max(len(left_list), len(right_list))
        for i in range(n):
            lo, lt, ldk = _format_objdiff_side(left_list[i]) if i < len(left_list) else (None, None, "")
            ro, rt, rdk = _format_objdiff_side(right_list[i]) if i < len(right_list) else (None, None, "")
            eff_dk = ldk or rdk
            if lt or rt:
                raw_rows.append((lo if lo is not None else ro, lt, rt, eff_dk))

    def walk_symbol(sym: dict[str, Any]) -> bool:
        nonlocal sym_name
        sname = str(sym.get("name") or sym.get("demangled_name") or "")
        if symbol and symbol.lower() not in sname.lower():
            return False
        if isinstance(sym.get("instructions"), list):
            if not sym_name:
                sym_name = sname
            collect_paired(sym["instructions"])
            return True
        if isinstance(sym.get("left"), dict) and isinstance(sym.get("right"), dict):
            li, ri = sym["left"].get("instructions"), sym["right"].get("instructions")
            if isinstance(li, list) and isinstance(ri, list):
                if not sym_name:
                    sym_name = sname
                collect_two_sided(li, ri)
                return True
        return False

    matched = False
    fmt_name = "objdiff-json"
    if isinstance(data.get("diff_output"), dict) and isinstance(data["diff_output"].get("rows"), list):
        collect_paired(data["diff_output"]["rows"])
        matched = True
        fmt_name = "decompme-json"
    elif isinstance(data.get("instructions"), list):
        collect_paired(data["instructions"])
        matched = True
    elif isinstance(data.get("rows"), list):
        collect_paired(data["rows"])
        matched = True
        if any(isinstance(r, dict) and "current" in r and "base" in r for r in data["rows"]):
            fmt_name = "decompme-json"
    elif isinstance(data.get("left"), dict) and isinstance(data.get("right"), dict):
        li = data["left"].get("instructions") or data["left"].get("rows")
        ri = data["right"].get("instructions") or data["right"].get("rows")
        if isinstance(li, list) and isinstance(ri, list):
            collect_two_sided(li, ri)
            matched = True
    elif isinstance(data.get("symbols"), list):
        for s in data["symbols"]:
            if isinstance(s, dict) and walk_symbol(s):
                matched = True
                if symbol:
                    break
    elif isinstance(data.get("sections"), list):
        for sec in data["sections"]:
            if not isinstance(sec, dict):
                continue
            for s in sec.get("symbols") or []:
                if isinstance(s, dict) and walk_symbol(s):
                    matched = True
                    if symbol:
                        break
            if matched and symbol:
                break

    if not matched:
        return None

    for k in ("errors", "warnings", "notes"):
        if isinstance(data.get(k), list):
            other_lines.extend(str(x) for x in data[k])

    rows: list[tuple[int | None, str | None, str | None]] = []
    orig: list[str] = []
    new: list[str] = []
    reloc_mismatches = 0

    for off, lt, rt, dk in raw_rows:
        rows.append((off, lt, rt))
        if "reloc" in dk:
            reloc_mismatches += 1
        is_explicit_diff = bool(dk) and dk not in ("none", "equal", "match", "same")
        if is_explicit_diff or _cmp_key(lt, pack) != _cmp_key(rt, pack):
            if lt is not None:
                orig.append(canon(lt, pack) or lt)
            if rt is not None:
                new.append(canon(rt, pack) or rt)

    return ParsedDiff(fmt_name, orig, new, "\n".join(other_lines), rows, reloc_mismatches, sym_name)


def decode_text(raw: bytes) -> str:
    """The text of a file as Windows tools write it: PowerShell's `>` made UTF-16, and many editors put a mark in front."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    if raw.count(b"\0", 0, 400) > 40:       # UTF-16 without a mark
        return raw.decode("utf-16-be" if raw[:1] == b"\0" else "utf-16-le", "replace")
    return raw.decode("utf-8-sig", "replace")


def parse_diff(text: str, pack: isam.IsaPack, symbol: str = "") -> ParsedDiff:
    """Parse objdiff JSON, f4check aligned output, or unified/tagged ASM diff text."""
    text = text.replace("\r\n", "\n")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(stripped)
            parsed = _extract_objdiff_rows(data, pack, symbol=symbol)
            if parsed is not None:
                return parsed
        except ValueError:
            pass

    orig: list[str] = []
    new: list[str] = []
    other: list[str] = []
    rows: list[tuple[int | None, str | None, str | None]] = []

    for raw in text.split("\n"):
        line = raw.rstrip()
        if not line.strip():
            continue
        st = line.lstrip()
        if st.startswith(("---", "+++", "@@")):
            other.append(line)
            continue

        side = None
        body = ""
        if _ORIG_TAG.match(st):
            side, body = "o", _ORIG_TAG.sub("", st)
        elif _NEW_TAG.match(st):
            side, body = "n", _NEW_TAG.sub("", st)
        elif st[0] in "-<" and len(st) > 1 and not st.startswith("<-"):
            side, body = "o", st[1:]
        elif st[0] in "+>" and len(st) > 1 and not st.startswith("+0x"):
            side, body = "n", st[1:]
        else:
            m = _ROWLINE.match(line)
            if m:
                lraw, rraw = m.group(3), m.group(4)
                if lraw.lower().startswith(("original", "target", "left")) and rraw.strip().lower() in (
                    "yours", "ours", "compiled", "base", "right"
                ):
                    other.append(line)
                    continue
                lt, rt = _clean_instr(lraw), _clean_instr(rraw)
                if (lt or rt) and (not lraw.strip() or lt) and (not rraw.strip() or rt):
                    off = int(m.group(2), 16) if m.group(2) is not None else None
                    rows.append((off, lt, rt))
                    continue
            parts = re.split(r"\s+(?:!=|<>|=>|->)\s+", st, maxsplit=1)
            if len(parts) == 2:
                il, ir = _clean_instr(parts[0]), _clean_instr(parts[1])
                if il and ir and il != ir:
                    orig.append(canon(il, pack) or il)
                    new.append(canon(ir, pack) or ir)
                    continue
            other.append(line)
            continue

        ins = _clean_instr(body)
        if ins is None:
            other.append(line)
        else:
            c = canon(ins, pack) or ins
            (orig if side == "o" else new).append(c)

    for _off, lt, rt in rows:
        if _cmp_key(lt, pack) != _cmp_key(rt, pack):
            if lt is not None:
                orig.append(canon(lt, pack) or lt)
            if rt is not None:
                new.append(canon(rt, pack) or rt)

    fmt = "aligned" if rows else "unified"
    return ParsedDiff(fmt, orig, new, "\n".join(other), rows)


def _norm_regs(row: str, pack: isam.IsaPack) -> str:
    return pack.asm.registers.sub("R", row)


_COMMUTATIVE = re.compile(
    r"^(?:lea|imul|test|xchg|(?:add|and|or|xor|mul)[bwlq]?|v?(?:add|mul|and|or|xor|min|max)[ps][sd]|v?p(?:add[bwdq]|mul(?:l?[wd]|udq|hw|huw)|and|or|xor)"
    r"|v?u?comis[sd]|addu|multu?|(?:add|mul)\.[sd]|orr|eor|f(?:add|mul)s?|mullw)\b\.?",
    re.I,
)
_SSE_COMM = re.compile(
    r"^v?(?:(?:add|mul|and|or|xor|min|max)[ps][sd]|p(?:add[bwdq]|mul(?:l?[wd]|udq|hw|huw)|and|or|xor))\b",
    re.I,
)
_REG_COPY = re.compile(
    r"^v?(?:mov|movaps|movups|movapd|movupd|movdqa|movdqu|movss|movsd)\s+([^,\[\s]+),\s*([^,\[\s]+)$",
    re.I,
)
_TWO_OP_REG = re.compile(r"^([a-z0-9._]+)\s+([^,\[\s]+),\s*([^,\[\s]+)$", re.I)
_THREE_OP_REG = re.compile(r"^([a-z0-9._]+)\s+([^,\[\s]+),\s*([^,\[\s]+),\s*([^,\[\s]+)$", re.I)
_WRITE_FIRST_REG = re.compile(r"^([a-z0-9._]+)\s+([^,\[\s]+)\s*,", re.I)


def _copy_comm_swaps(a_stream: list[str], b_stream: list[str], pack: isam.IsaPack) -> list[str]:
    """Detect 2-operand destructive copy+commutative-op swaps across sides.

    Matches `movaps xmm0, xmm2; ...; addps xmm0, xmm3` vs `movaps xmm0, xmm3; ...; addps xmm0, xmm2`
    (and GPR equivalents like `mov eax, ecx; add eax, edx` vs `mov eax, edx; add eax, ecx`) even when
    the instructions shift rows. Returns the list of swapped commutative mnemonics.
    """
    reg_full = re.compile(f"^(?:{pack.asm.registers.pattern})$", re.I)

    def _extract(stream: list[str]) -> set[tuple[str, str, str, str]]:
        last_copy: dict[str, str] = {}
        found: set[tuple[str, str, str, str]] = set()
        for r in stream:
            mc = _REG_COPY.match(r)
            if mc:
                dst, src = mc.group(1), mc.group(2)
                if reg_full.match(dst) and reg_full.match(src) and dst != src:
                    last_copy = {k: v for k, v in last_copy.items() if k != dst and v != dst}
                    last_copy[dst] = src
                    continue
            mo = _TWO_OP_REG.match(r)
            if mo and _COMMUTATIVE.match(r):
                op, dst, src2 = mo.group(1), mo.group(2), mo.group(3)
                if reg_full.match(dst) and reg_full.match(src2):
                    src1 = last_copy.get(dst)
                    if src1 and src1 != dst and src1 != src2:
                        found.add((op, dst, src1, src2))
                    last_copy = {k: v for k, v in last_copy.items() if k != dst and v != dst}
                    continue
            mw = _WRITE_FIRST_REG.match(r)
            if mw:
                op, dst = mw.group(1), mw.group(2)
                if op not in _NO_WRITE and reg_full.match(dst):
                    last_copy = {k: v for k, v in last_copy.items() if k != dst and v != dst}
        return found

    sa = _extract(a_stream)
    sb = _extract(b_stream)
    only_a = sa - sb
    only_b = sb - sa
    return [op for (op, dst, a, b) in only_a if (op, dst, b, a) in only_b]


def _pair_copy_comm_swaps(pairs: list[tuple[str, str]], pack: isam.IsaPack) -> list[str]:
    """Row-local form of `_copy_comm_swaps` for diffs too long for the whole-stream scan.

    A differing `op D, X | op D, Y` row is a swap only when one of the three differing rows before it is the
    copy into D with the sources crossed (`mov D, Y | mov D, X`). Returns the swapped commutative mnemonics.
    """
    reg_full = re.compile(f"^(?:{pack.asm.registers.pattern})$", re.I)
    found: list[str] = []
    for k, (l, r) in enumerate(pairs):
        ml, mr = _TWO_OP_REG.match(l), _TWO_OP_REG.match(r)
        if not (ml and mr and _COMMUTATIVE.match(l)) or ml.group(1) != mr.group(1):
            continue
        dst, ls, rs = ml.group(2), ml.group(3), mr.group(3)
        if dst != mr.group(2) or ls == rs or not all(reg_full.match(x) for x in (dst, ls, rs)):
            continue
        for pl, pr in reversed(pairs[max(0, k - 3):k]):
            cl, cr = _REG_COPY.match(pl), _REG_COPY.match(pr)
            if cl and cr and cl.group(1) == cr.group(1) == dst:
                if cl.group(2) == rs and cr.group(2) == ls:
                    found.append(ml.group(1))
                break
    return found


_NO_WRITE = ("cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd")


def _traded_reg_swaps(rows: list, pack: isam.IsaPack) -> list[str]:
    """Detect two values that trade registers and then meet in an unchanged commutative `op A, B`.

    `movaps xmm0, [x]; movaps xmm2, [y]; addps xmm2, xmm0` vs `movaps xmm2, [x]; movaps xmm0, [y]; addps xmm2, xmm0`:
    the addps row is identical, but its operands are swapped. The differing rows before it (back to twelve rows,
    or to a row on both sides that rewrites A or B) must become the other side's rows when A and B are exchanged.
    Returns the commutative mnemonics found.
    """
    reg_full = re.compile(f"^(?:{pack.asm.registers.pattern})$", re.I)
    seq = [
        (canon(l, pack) if l is not None else None, canon(r, pack) if r is not None else None,
         l is not None and r is not None and _cmp_key(l, pack) == _cmp_key(r, pack))
        for _o, l, r in rows
    ]
    found: list[str] = []
    for k, (cl, _cr, same) in enumerate(seq):
        m = _TWO_OP_REG.match(cl) if same and cl else None
        if not m or not _COMMUTATIVE.match(cl):
            continue
        a, b = m.group(2), m.group(3)
        if a == b or not (reg_full.match(a) and reg_full.match(b)):
            continue
        trade = re.compile(rf"\b(?:{re.escape(a)}|{re.escape(b)})\b")
        swap = lambda x: trade.sub(lambda t: b if t.group(0) == a else a, x)
        left: list[str] = []
        right: list[str] = []
        for pl, pr, psame in reversed(seq[max(0, k - 12):k]):
            if psame:
                w = _WRITE_FIRST_REG.match(pl or "")
                if w and w.group(2) in (a, b) and w.group(1) not in _NO_WRITE:
                    break
                continue
            if pl:
                left.append(pl)
            if pr:
                right.append(pr)
        if any(swap(x) != x for x in left) and sorted(swap(x) for x in left) == sorted(right):
            found.append(m.group(1))
    return found


def _sse_row_swap(l: str, r: str, pack: isam.IsaPack) -> bool:
    """True when a paired commutative SSE row differs by an operand swap, not by a register rename.

    Either the same operands in another order, or the result register of one side is the source of the other
    (`addps xmm1, xmm2` / `addps xmm2, xmm5`). `addps xmm0, xmm3` / `addps xmm0, xmm5` is a rename: a swap behind
    the same result register shows in the copy before it, which `_copy_comm_swaps` reads.
    """
    if l == r or not _SSE_COMM.match(l) or l.split(" ")[0] != r.split(" ")[0]:
        return False
    if _operand_swap(l, r):
        return True
    ml, mr = _TWO_OP_REG.match(l), _TWO_OP_REG.match(r)
    if not (ml and mr) or _norm_regs(l, pack) != _norm_regs(r, pack):
        return False
    return ml.group(2) == mr.group(3) or ml.group(3) == mr.group(2)


def _operand_swap(l: str, r: str) -> bool:
    """True when two rows hold the same operands in a different order (`mulss a, b` / `mulss b, a`, `[a+b]` / `[b+a]`)."""
    if l == r or l.split(" ")[0] != r.split(" ")[0]:
        return False
    m3l, m3r = _THREE_OP_REG.match(l), _THREE_OP_REG.match(r)
    if m3l and m3r and _COMMUTATIVE.match(l):
        return m3l.group(2) == m3r.group(2) and m3l.group(3) == m3r.group(4) and m3l.group(4) == m3r.group(3)
    toks = [sorted(re.findall(r"[^\s,+\[\]()]+", x)) for x in (l, r)]
    if toks[0] != toks[1]:
        return False
    outside = [re.sub(r"\[[^\]]*\]", "[]", x) for x in (l, r)]
    inside = [[sorted(m.split("+")) for m in re.findall(r"\[([^\]]*)\]", x)] for x in (l, r)]
    return (outside[0] == outside[1] and inside[0] == inside[1]) or bool(_COMMUTATIVE.match(l))


def _moved(a: list[str], b: list[str], pack: isam.IsaPack) -> list[str]:
    for key in (lambda r: r, lambda r: _norm_regs(r, pack)):
        sm = difflib.SequenceMatcher(None, [key(r) for r in a], [key(r) for r in b], autojunk=False)
        da, db = [], []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag != "equal":
                da += a[i1:i2]
                db += b[j1:j2]
        kb = [key(r) for r in db]
        out = []
        for r in da:
            kr = key(r)
            if kr in kb:
                kb.remove(kr)
                out.append(r)
        if out:
            return out
    return []


_SAVED_REG_ROW = re.compile(
    r"^mov (?:(?:qword ptr )?\[rsp(?:\+\w+)?\], (?:rbx|rbp|rsi|rdi|r1[2-5])"
    r"|(?:rbx|rbp|rsi|rdi|r1[2-5]), (?:qword ptr )?\[rsp(?:\+\w+)?\])$"
)
_WIDE_MEM = re.compile(r"\b(byte|word|dword|qword) ptr ((?:[^\s,\[]*\[[^\]]+\])|[^\s,]+)")


_FRAME_COPY = re.compile(r"\b(?:mov (rax|r11), ?rsp\b|lea (r11), ?(?:qword ptr )?\[rsp)")
_ALIAS_SAVE = re.compile(
    r"^mov (?:(?:qword ptr )?\[(rax|r11)(?:-\w+|\+(?:0x)?(?:8|10|16|18|24|20|32))\], (?:rbx|rbp|rsi|rdi|r1[2-5])"
    r"|(?:rbx|rbp|rsi|rdi|r1[2-5]), (?:qword ptr )?\[(r11)[+-]\w+\])$"
)


def _saved_reg_test(pack: isam.IsaPack, text: str):
    """Return a test for rows that save or restore a Win64 callee-saved register on the stack.

    Those rows are not stores or loads of the source. The compiler also writes them through a copy of rsp
    (`mov rax, rsp; mov [rax+8], rbx`, `lea r11, [rsp+60h]; mov rbx, [r11+10h]`); that form counts only when
    the listing makes such a copy.
    """
    if "home-slot" not in pack.asm.extra_detectors:
        return lambda row: False
    copies = {g for m in _FRAME_COPY.finditer(re.sub(r"[ \t]+", " ", text)) for g in m.groups() if g}

    def saved(row: str) -> bool:
        if _SAVED_REG_ROW.match(row):
            return True
        m = _ALIAS_SAVE.match(row) if copies else None
        return m is not None and (m.group(1) or m.group(2)) in copies

    return saved


def _width_changes(orig: list[str], new: list[str], pack: isam.IsaPack) -> int:
    """Count addresses (registers normalised) that each side uses at a width the other does not.

    A bare stack slot (`[rbp-0x41]`) is left out: the two sides may keep different variables there.
    """
    def widths(rows: list[str]) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for r in rows:
            m = _WIDE_MEM.search(r)
            if m and not re.match(r"\[[re][sb]p\b", m.group(2)):
                out.setdefault(_norm_regs(m.group(2), pack), set()).add(m.group(1))
        return out

    wo, wn = widths(orig), widths(new)
    return sum(1 for k in wo if k in wn and wo[k] - wn[k] and wn[k] - wo[k])


def _reg_family(reg: str) -> str:
    """`ebx`, `bl` -> `rbx`; `r8d` -> `r8`; anything else unchanged."""
    m = re.match(r"^[re]?([abcd])[xlh]$", reg)
    if m:
        return f"r{m.group(1)}x"
    m = re.match(r"^[re]?(si|di|bp|sp)l?$", reg)
    if m:
        return f"r{m.group(1)}"
    m = re.match(r"^(r\d+)[dwb]$", reg)
    return m.group(1) if m else reg


def _same_registers(l: str, r: str, pack: isam.IsaPack) -> bool:
    """Whether two rows name the same registers, at most at another width (`test al, al` and `test eax, eax`)."""
    fams = [[_reg_family(m.group(0).lower()) for m in pack.asm.registers.finditer(x)] for x in (l, r)]
    return fams[0] == fams[1]


def _unaligned_reg_trades(orig: list[str], new: list[str], pack: isam.IsaPack) -> int:
    """Rows in which two registers trade places (x -> y and y -> x), for two listings of different length.

    Rows are lined up on their text with registers normalised (longest common subsequence), and at least four in
    five rows of the shorter side must line up. A one-way rename is not counted: with rows added or removed it says
    nothing on its own.
    """
    if not orig or not new or len(orig) > 200 or len(new) > 200:
        return 0
    ko, kn = [_norm_regs(r, pack) for r in orig], [_norm_regs(r, pack) for r in new]
    best = [[0] * (len(kn) + 1) for _ in range(len(ko) + 1)]
    for i in range(len(ko) - 1, -1, -1):
        for j in range(len(kn) - 1, -1, -1):
            best[i][j] = best[i + 1][j + 1] + 1 if ko[i] == kn[j] else max(best[i + 1][j], best[i][j + 1])
    if 5 * best[0][0] < 4 * min(len(ko), len(kn)):
        return 0
    renames: list[set[tuple[str, str]]] = []
    i = j = 0
    while i < len(ko) and j < len(kn):
        if ko[i] == kn[j]:
            fo = [_reg_family(m.group(0).lower()) for m in pack.asm.registers.finditer(orig[i])]
            fn = [_reg_family(m.group(0).lower()) for m in pack.asm.registers.finditer(new[j])]
            renames.append({(a, b) for a, b in zip(fo, fn) if a != b})
            i, j = i + 1, j + 1
        elif best[i + 1][j] >= best[i][j + 1]:
            i += 1
        else:
            j += 1
    seen = set().union(*renames) if renames else set()
    return sum(1 for row in renames if any((b, a) in seen for a, b in row))


def _parse_slot(row: str, pack: isam.IsaPack) -> tuple[str, int] | None:
    m = pack.asm.stack_slot.search(row)
    if not m:
        return None
    g = m.groups()
    try:
        if len(g) == 3:
            # [rsp +/- off]
            reg, sign, num = g
            return reg.lower(), (-1 if sign == "-" else 1) * int(num, 0)
        if len(g) == 2:
            # off(r1) / off($sp) OR m68k sp@(off)
            a, b = g
            try:
                return b.lower(), int(a, 0)
            except ValueError:
                return a.lower(), int(b, 0)
    except (ValueError, TypeError):
        return None
    return None


def _rel_target_x86(row: str | None, pack: isam.IsaPack) -> int | None:
    m = _REL_X86.match(canon(row, pack) or "")
    if not m:
        return None
    return int(m.group(3), 16) * (-1 if m.group(2) == "-" else 1)


def _analyse_branches(parsed: ParsedDiff, pack: isam.IsaPack, add_sym) -> None:
    rows, orig, new = parsed.rows, parsed.orig, parsed.new
    if rows and pack.arch in ("x64", "x86"):
        offs = {}
        for k, (o, _l, _r) in enumerate(rows):
            if o is not None:
                offs.setdefault(o, k)
        same = [(l is not None and r is not None and _cmp_key(l, pack) == _cmp_key(r, pack)) for _o, l, r in rows]
        anchor, layout, rot = 0, False, False
        for k, (o, l, r) in enumerate(rows):
            if o is not None:
                anchor = o
            cl, cr = canon(l, pack), canon(r, pack)
            if cl and cr:
                ml, mr = _REL_X86.match(cl), _REL_X86.match(cr)
                if (ml and ml.group(1) == "jmp") != (mr and mr.group(1) == "jmp") and cl != cr and (ml or mr):
                    layout = True
                    t = _rel_target_x86(l if ml else r, pack)
                    if t is not None and t <= anchor and (ml or mr).group(1) == "jmp":
                        rot = True
                    continue
                if not (ml and mr):
                    continue
                tl, tr = _rel_target_x86(l, pack), _rel_target_x86(r, pack)
                if ml.group(1) != mr.group(1):
                    layout = True
                elif tl != tr and o is not None:
                    t = offs.get(tl) or next((offs[x] for x in sorted(offs) if x >= tl), None)
                    if (
                        t is not None
                        and all(same[min(k, t):max(k, t) + 1])
                        and not any((a is None) != (b is None) for _x, a, b in rows[:max(k, t) + 1])
                    ):
                        layout = True
                    if (tl < anchor) != (tr < anchor) and abs(tl - tr) > 8:
                        layout = rot = True
            elif (cl is None) != (cr is None):
                c = cl or cr
                m = _REL_X86.match(c)
                if m:
                    layout = True
                    t = _rel_target_x86(l if l else r, pack)
                    if m.group(1) == "jmp" and t is not None and t <= anchor:
                        rot = True
        if layout:
            add_sym("branch-layout", "conditional jumps differ in order or direction")
        if rot:
            add_sym("loop-rotation", "a loop is entered or closed with a different jump")
        return

    bco = [r.split(" ", 1)[0] for r in orig if pack.asm.branch_cond.match(r)]
    bcn = [r.split(" ", 1)[0] for r in new if pack.asm.branch_cond.match(r)]
    buo = [r for r in orig if pack.asm.branch_uncond.match(r)]
    bun = [r for r in new if pack.asm.branch_uncond.match(r)]
    if (bco or bcn) and bco != bcn:
        add_sym("branch-layout", "conditional branches differ in order or direction")
        if orig and new and (bool(pack.asm.branch_uncond.match(orig[0])) != bool(pack.asm.branch_uncond.match(new[0]))):
            tail_side = new if pack.asm.branch_uncond.match(orig[0]) else orig
            if tail_side and pack.asm.branch_cond.match(tail_side[-1]):
                add_sym("loop-rotation", "one side jumps into the loop test while the other ends in a conditional branch")
    elif (bco or bcn) and len(buo) != len(bun):
        add_sym("branch-layout", "unconditional and conditional branch layout differs")


# ---------------------------------------------------------------------------- ISA-specific extra detectors

_BSTORE_X = re.compile(r"^mov (?:byte ptr \[(?!e?r?[sb]p)[^\]]+\], ?\S+|\[(?!e?r?[sb]p)[^\]]+\], ?(?:[abcd]l|[sd]il|r\d+b))$")
_LOCKED_X = re.compile(r"^(?:lock |cmpxchg|xadd |mfence|xchg [^,]*\[|xchg \[)")
_EXT_X = re.compile(r"^(?:movzx|movsx|movsxd|cdqe|cwde|cbw|cdq)\b|^mov (?:[abcd]l|[sd]il|r\d+b|[abcd]x|[sd]i|r\d+w), (?:byte|word) ptr")
_ARITH_X = re.compile(r"^(?:add|sub|shl|imul|inc|dec) ")
_SIMD_X = re.compile(
    r"^v?(?:movaps|movups|movapd|movupd|movdqa|movdqu|movss|movsd|movlps|movhps|movq|movd|movlpd|movhpd|broadcasts[sd]|shufp[sd]|perm[a-z0-9]+) "
)
_VEX_SIMD = re.compile(
    r"^v(?:mov[a-z]+|(?:add|sub|mul|div|min|max|and|or|xor|shuf|unpck|cmp|u?comi)[ps][sd]"
    r"|f(?:n?m(?:add|sub))[0-9]{3}[ps][sd]|p(?:add|sub|mul|and|or|xor|shuf)[a-z0-9]*"
    r"|broadcast[a-z0-9]+|perm[a-z0-9]+|zeroupper)\b"
)
_SSE_LEGACY = re.compile(
    r"^(?:mov(?:aps|ups|apd|upd|dqa|dqu|ss|sd|lps|hps|lpd|hpd)"
    r"|(?:add|sub|mul|div|min|max|and|or|xor|shuf|unpck|cmp|u?comi)[ps][sd]"
    r"|p(?:add|sub|mul|and|or|xor|shuf)[a-z0-9]*)\b"
)
_FMINMAX_X = re.compile(r"^v?(?:min|max)[ps][sd]\b")
_FCOMI_X = re.compile(r"^v?u?comis[sd]\b")
_FMA_X = re.compile(r"^vf(?:n?m(?:add|sub))[0-9]{3}[ps][sd]\b")
_DEC_X = re.compile(r"^dec\s+[a-z0-9]+$")
_SUB1_X = re.compile(r"^sub\s+[a-z0-9]+,\s*(?:1|0x1)$")
_INC_X = re.compile(r"^inc\s+[a-z0-9]+$")
_ADD1_X = re.compile(r"^add\s+[a-z0-9]+,\s*(?:1|0x1)$")
_IMM = re.compile(r"^-?(?:0x[0-9a-f]+|\d+)$")
_XORZ = re.compile(r"^xor ([a-z0-9]+), ?\1$")
_MOVZ = re.compile(r"^mov ([a-z0-9]+), ?(?:0|0x0)$")
_X87 = re.compile(r"^(?:fld|fstp?|faddp?|fsubr?p?|fmulp?|fdivr?p?|fxch|fcomi?p?p?|fucomi?p?p?|fnstsw|fabs|fchs|fild|fistp)\b")
_RET_N = re.compile(r"^ret(?:n)?\s+(?:0x)?([0-9a-f]+)$")


def _det_home_slot(ctx: dict[str, Any]) -> None:
    pack, orig, new, pairs, rows, add_sym = (
        ctx["pack"], ctx["orig"], ctx["new"], ctx["pairs"], ctx["rows"], ctx["add_sym"]
    )
    reg_full = re.compile(pack.asm.registers.pattern + r"$", re.I)

    def is_home(r: str) -> bool:
        s = _parse_slot(r, pack)
        # `t$[rsp+8]` / `$t1[rsp+8]` is an offset into the local `t`, not a home slot.
        if not s or s[0] != "rsp" or not (8 <= s[1] <= 0x20) or not pack.asm.store_ops.match(r) or "xmm" in r or re.search(r"\S\[", r):
            return False
        return reg_full.search(r.rsplit(",", 1)[-1].strip()) is not None

    ho = sorted((_parse_slot(r, pack)[1], r.rsplit(",", 1)[-1].strip()) for r in orig if is_home(r))
    hn = sorted((_parse_slot(r, pack)[1], r.rsplit(",", 1)[-1].strip()) for r in new if is_home(r))
    if (ho or hn) and ho != hn:
        add_sym("home-slot", "Win64 prologue saves to [rsp+8..0x20] differ", max(len(ho), len(hn)))
    elif rows:
        for l, r in pairs:
            sl, sr = _parse_slot(l, pack), _parse_slot(r, pack)
            if sl and sr and sl[0] == sr[0] == "rsp" and sr[1] - sl[1] not in (ctx["frame_delta"], 0):
                add_sym("home-slot", "a Win64 rsp stack slot is at a different offset", 1)
                break


# `mov qword ptr [rsp+32], -2`: the state is stored in the frame. A `test rdx, -2` is no such thing.
_EH_STATE = re.compile(r"\bmov\s[^\n|]*\]\s*,\s*-2\b")


def _det_eh_x64(ctx: dict[str, Any]) -> None:
    low = ctx["low"]
    if "0xfffffffffffffffe" in low or "cxxframehandler" in low or "unwind" in low or _EH_STATE.search(low):
        ctx["add_sym"]("eh-frame", "Win64 exception-handling frame state or handler differs", 2)


def _det_eh_x86(ctx: dict[str, Any]) -> None:
    low = ctx["low"]
    if "fs:[0" in low or "fs:0" in low or "__eh_prolog" in low or "cxxframehandler" in low or "__ehhandler" in low:
        ctx["add_sym"]("eh-frame", "Win32 fs:[0] SEH/C++ EH registration chain differs", 2)


def _det_x87_fpu(ctx: dict[str, Any]) -> None:
    orig, new, add_sym = ctx["orig"], ctx["new"], ctx["add_sym"]
    xo = sum(1 for r in orig if _X87.match(r))
    xn = sum(1 for r in new if _X87.match(r))
    if xo or xn:
        so = sum(1 for r in orig if "xmm" in r)
        sn = sum(1 for r in new if "xmm" in r)
        if (xo > 0) != (xn > 0) and (so > 0 or sn > 0):
            add_sym("x87-fpu-stack", "one side uses x87 FPU stack instructions where the other uses SSE/XMM", xo + xn)
        else:
            add_sym("x87-fpu-stack", "x87 FPU stack instructions (fld/fstp/fxch/fcomip) differ", xo + xn)


def _det_ebp_frame(ctx: dict[str, Any]) -> None:
    orig, new, add_sym = ctx["orig"], ctx["new"], ctx["add_sym"]
    fp = lambda rs: any(r in ("push ebp", "mov ebp, esp", "pop ebp", "leave") for r in rs)
    if fp(orig) != fp(new):
        add_sym("ebp-frame", "an ebp frame pointer is set up on one side only (/Oy FPO mismatch)", 2)


def _det_calling_conv_x86(ctx: dict[str, Any]) -> None:
    orig, new, add_sym = ctx["orig"], ctx["new"], ctx["add_sym"]
    ro = [m.group(1) for r in orig if (m := _RET_N.match(r)) and int(m.group(1), 16) > 0]
    rn = [m.group(1) for r in new if (m := _RET_N.match(r)) and int(m.group(1), 16) > 0]
    plain_o = any(r in ("ret", "retn", "ret 0") for r in orig)
    plain_n = any(r in ("ret", "retn", "ret 0") for r in new)
    if (ro != rn) or ((bool(ro) and plain_n) or (bool(rn) and plain_o)):
        add_sym("calling-conv", "return stack-cleanup immediate (ret N vs ret) differs: check __thiscall/__stdcall/__cdecl", 2)
        return
    # Caller stack cleanup (add esp, N) after call on one side only
    ao = sum(1 for r in orig if re.match(r"^add esp, ", r))
    an = sum(1 for r in new if re.match(r"^add esp, ", r))
    if ao != an and (any(r.startswith("call") for r in orig) or any(r.startswith("call") for r in new)):
        add_sym("calling-conv", "caller stack cleanup (add esp, N) after calls differs: check calling convention", abs(ao - an))


def _det_push_arg_order(ctx: dict[str, Any]) -> None:
    orig, new, add_pat = ctx["orig"], ctx["new"], ctx["add_pat"]
    po = [r for r in orig if r.startswith("push ") and r not in ("push ebp", "push ebx", "push esi", "push edi")]
    pn = [r for r in new if r.startswith("push ") and r not in ("push ebp", "push ebx", "push esi", "push edi")]
    if (po or pn) and po != pn:
        add_pat("push-arg-order", max(len(po), len(pn)), "stack argument pushes differ in count or order")


def _det_vtable_x64(ctx: dict[str, Any]) -> None:
    orig, new, raw, add_pat = ctx["orig"], ctx["new"], ctx["raw"], ctx["add_pat"]
    vt = 0
    for side in (orig, new):
        regs = {m.group(1) for m in (re.match(r"^lea ([a-z0-9]+), \[rip\]$", r) for r in side) if m}
        for r in side:
            m = re.match(r"^mov (?:qword ptr )?\[[^\]]+\], ([a-z0-9]+)$", r)
            if m and m.group(1) in regs:
                vt += 1
    if "??_7" in raw or "vftable" in raw:
        vt += 1
    if vt:
        add_pat("vtable-store", vt, "an address from lea [rip] is stored to memory (a vtable pointer)")


def _det_vtable_x86(ctx: dict[str, Any]) -> None:
    orig, new, raw, add_pat = ctx["orig"], ctx["new"], ctx["raw"], ctx["add_pat"]
    vt = sum(1 for r in orig + new if re.match(r"^mov dword ptr \[[^\]]+\], (?:offset )?(?:\?\?_7|0x[0-9a-f]+)", r))
    if "??_7" in raw or "vftable" in raw:
        vt += 1
    if vt:
        add_pat("vtable-store", vt, "a vtable pointer store differs")


def _det_x86_common_patterns(ctx: dict[str, Any]) -> None:
    orig, new, pairs, raw, pack, add_pat = (
        ctx["orig"], ctx["new"], ctx["pairs"], ctx["raw"], ctx["pack"], ctx["add_pat"]
    )
    cnt = lambda rs, pred: sum(1 for r in rs if pred(r))
    add_pat("byte-store", cnt(orig, _BSTORE_X.match) + cnt(new, _BSTORE_X.match),
            "byte-sized stores through a pointer are among the differing rows")
    ro, rn = cnt(orig, lambda r: r.startswith("ret")), cnt(new, lambda r: r.startswith("ret"))
    pair_rj = sum(1 for l, r in pairs if (l.startswith("ret") and r.startswith("jmp")) or (r.startswith("ret") and l.startswith("jmp")))
    add_pat("return-shape", abs(ro - rn) + pair_rj, "return count or ret versus jump-to-shared-epilogue differs")
    add_pat("lock-prefix", cnt(orig, _LOCKED_X.match) + cnt(new, _LOCKED_X.match) + (1 if re.search(r"interlocked|spinlock", raw) else 0),
            "locked or atomic instructions are among the differing rows")
    add_pat("width-extend", abs(cnt(orig, _EXT_X.match) - cnt(new, _EXT_X.match)) + _width_changes(orig, new, pack)
            + sum(1 for l, r in pairs if l != r and l.split(" ")[0] == r.split(" ")[0]
                  and _norm_regs(l, pack) == _norm_regs(r, pack) and _same_registers(l, r, pack)),
            "movzx / movsx differs, or one address or register is used at a different width")

    def _calls_before_loads(rs: list[str]) -> list[int]:
        out, calls = [], 0
        for r in rs:
            if pack.asm.call_ops.match(r):
                calls += 1
            elif pack.asm.load_ops.match(r) and not ctx["saved"](r):
                out.append(calls)
        return out

    lp_o, lp_n = _calls_before_loads(orig), _calls_before_loads(new)
    if lp_o != lp_n and any(pack.asm.call_ops.match(r) for r in orig + new):
        ctx["add_sym"]("load-order", "memory load count or load-vs-call placement differs across calls (aliasing/reload)", max(1, abs(len(lp_o) - len(lp_n))))
    cmov_o = [r.split(" ", 1)[0] for r in orig if r.startswith("cmov")]
    cmov_n = [r.split(" ", 1)[0] for r in new if r.startswith("cmov")]
    cmov_w = abs(len(cmov_o) - len(cmov_n))
    fm_o, fm_n = cnt(orig, _FMINMAX_X.match), cnt(new, _FMINMAX_X.match)
    fc_o, fc_n = cnt(orig, _FCOMI_X.match), cnt(new, _FCOMI_X.match)
    jc_o, jc_n = cnt(orig, pack.asm.branch_cond.match), cnt(new, pack.asm.branch_cond.match)
    fmin_branch = (
        abs(fm_o - fm_n)
        if ((fm_o > fm_n and fc_n > fc_o and jc_n > jc_o) or (fm_n > fm_o and fc_o > fc_n and jc_o > jc_n))
        else 0
    )
    add_pat("cmov-vs-branch", cmov_w + fmin_branch,
            "cmov or branchless minss/maxss differs from conditional branches")
    zer = sum(1 for l, r in pairs if (_XORZ.match(l) and _MOVZ.match(r)) or (_XORZ.match(r) and _MOVZ.match(l)))
    add_pat("zero-idiom", zer, "xor reg, reg on one side and mov reg, 0 on the other")
    imm = 0
    for l, r in pairs:
        a, b = l.split(" ", 1), r.split(" ", 1)
        if len(a) == 2 and len(b) == 2 and a[0] == b[0] and a[0] not in ("call", "jmp") and not a[0].startswith("j") and not pack.asm.frame_ops.match(l):
            xa, xb = a[1].rsplit(",", 1), b[1].rsplit(",", 1)
            if len(xa) == 2 and len(xb) == 2 and xa[0] == xb[0] and _IMM.match(xa[1].strip()) and _IMM.match(xb[1].strip()):
                if xa[1].strip() != xb[1].strip() and int(xa[1], 0) != 0 and int(xb[1], 0) != 0:
                    imm += 1
    add_pat("imm-diff", imm, "the same instruction with a different immediate value")
    dco, dcn = cnt(orig, lambda r: r == "call"), cnt(new, lambda r: r == "call")
    imo, imn = cnt(orig, lambda r: r.startswith("call ") and "[" in r), cnt(new, lambda r: r.startswith("call ") and "[" in r)
    iro, irn = cnt(orig, lambda r: r.startswith("call ") and "[" not in r), cnt(new, lambda r: r.startswith("call ") and "[" not in r)
    add_pat("call-target", abs(dco - dcn) + abs(imo - imn) + abs(iro - irn),
            "the number or kind (direct, indirect register, indirect memory) of calls differs")
    to, tn = cnt(orig, lambda r: r.startswith("test ")), cnt(new, lambda r: r.startswith("test "))
    po, pn = cnt(orig, lambda r: r.startswith("cmp ")), cnt(new, lambda r: r.startswith("cmp "))
    swapped = sum(
        1 for l, r in pairs
        if re.match(r"^(?:cmp|test|v?u?comis[sd]) ", l) and l.split(" ")[0] == r.split(" ")[0] and ", " in l
        and ", ".join(reversed(l.split(" ", 1)[1].split(", "))) == r.split(" ", 1)[1] and l != r
    )
    fcomp_minmax = (
        abs(fc_o - fc_n)
        if ((fc_o > fc_n and fm_n > fm_o) or (fc_n > fc_o and fm_o > fm_n))
        else 0
    )
    add_pat("compare-form", swapped + fcomp_minmax + (min(abs(to - tn), abs(po - pn)) if (to - tn) * (po - pn) < 0 else 0),
            "test versus cmp, comiss/ucomiss vs minss/maxss, or compare operands swapped")
    pp = lambda rs: [r for r in rs if r.startswith(("push ", "pop "))]
    so_, sn_ = pp(orig), pp(new)
    if so_ != sn_ and sorted(so_) == sorted(sn_):
        add_pat("save-order", len(so_), "callee-saved registers are saved or restored in a different order")
    go = [r.split(" ", 1)[0] for r in orig if _SIMD_X.match(r)]
    gn = [r.split(" ", 1)[0] for r in new if _SIMD_X.match(r)]
    kinds = set(go) ^ set(gn)
    vex_o, vex_n = cnt(orig, _VEX_SIMD.match), cnt(new, _VEX_SIMD.match)
    sse_o, sse_n = cnt(orig, _SSE_LEGACY.match), cnt(new, _SSE_LEGACY.match)
    fma_o, fma_n = cnt(orig, _FMA_X.match), cnt(new, _FMA_X.match)
    vex_mismatch = abs(vex_o - vex_n) if ((vex_o > 0) != (vex_n > 0) and (sse_o > 0 or sse_n > 0)) else 0
    fma_mismatch = abs(fma_o - fma_n) if ((fma_o > 0) != (fma_n > 0)) else 0
    if vex_mismatch:
        ctx["add_sym"]("flags", "one side uses AVX/VEX/FMA instructions while the other uses legacy SSE (/arch:AVX2 mismatch)", vex_mismatch)
    elif fma_mismatch:
        ctx["add_sym"]("flags", "one side contracts multiply-add into FMA (vfmadd/vfmsub) while the other does not (/fp:fast or /arch:AVX2)", fma_mismatch)
    add_pat("simd-move", sum(go.count(k) + gn.count(k) for k in kinds) + vex_mismatch + fma_mismatch, "different SSE/AVX move or VEX/FMA vector encodings are used")
    sse_sw = sum(1 for l, r in pairs if _sse_row_swap(l, r, pack))
    # Also detect memory-folded commutative SSE swaps:
    # e.g. `movaps xmm0, [m]; mulps xmm0, xmm1` vs `mulps xmm1, [m]`
    _is_mem_op = lambda r: ("[" in r or " ptr " in r)
    sse_mem_o = {r.split(" ")[0] for r in orig if _SSE_COMM.match(r) and _is_mem_op(r)}
    sse_reg_o = {r.split(" ")[0] for r in orig if _SSE_COMM.match(r) and not _is_mem_op(r)}
    sse_mem_n = {r.split(" ")[0] for r in new if _SSE_COMM.match(r) and _is_mem_op(r)}
    sse_reg_n = {r.split(" ")[0] for r in new if _SSE_COMM.match(r) and not _is_mem_op(r)}
    fold_ops = (sse_mem_o & sse_reg_n) | (sse_mem_n & sse_reg_o)
    if fold_ops:
        sse_sw += len(fold_ops)
        ctx["add_sym"](
            "operand-order",
            "a commutative SSE operation folds memory directly on one side while loading first on the other",
            2 * len(fold_ops) + 1,
        )
    # Also detect moved-row swapped commutative SSE instructions (e.g. swapped addps shifted by a row)
    if len(orig) <= 50 and len(new) <= 50:
        orig_set, new_set = set(orig), set(new)
        u_orig = [r for r in orig if r not in new_set and _SSE_COMM.match(r)]
        u_new = [r for r in new if r not in orig_set and _SSE_COMM.match(r)]
        moved_sse = sum(1 for lo in u_orig if any(_operand_swap(lo, rn) for rn in u_new))
        if moved_sse:
            sse_sw += moved_sse
    copy_swaps = ctx.get("copy_comm_swaps") or []
    sse_sw += sum(1 for op in copy_swaps if _SSE_COMM.match(op))
    add_pat("sse-operand-swap", sse_sw, "commutative SSE/XMM instructions (addps/mulps/andps/addss/mulss) have swapped or memory-folded operands")
    lo, ln = cnt(orig, lambda r: r.startswith("lea ")), cnt(new, lambda r: r.startswith("lea "))
    ao, an = cnt(orig, _ARITH_X.match), cnt(new, _ARITH_X.match)
    lea_w = abs(lo - ln) if ((lo < ln and ao > an) or (ln < lo and an > ao)) else 0
    dec_o, dec_n = cnt(orig, _DEC_X.match), cnt(new, _DEC_X.match)
    sub1_o, sub1_n = cnt(orig, _SUB1_X.match), cnt(new, _SUB1_X.match)
    inc_o, inc_n = cnt(orig, _INC_X.match), cnt(new, _INC_X.match)
    add1_o, add1_n = cnt(orig, _ADD1_X.match), cnt(new, _ADD1_X.match)
    step_w = 0
    if (dec_o > dec_n and sub1_n > sub1_o) or (dec_n > dec_o and sub1_o > sub1_n):
        step_w += max(abs(dec_o - dec_n), abs(sub1_o - sub1_n))
    if (inc_o > inc_n and add1_n > add1_o) or (inc_n > inc_o and add1_o > add1_n):
        step_w += max(abs(inc_o - inc_n), abs(add1_o - add1_n))
    if lea_w + step_w:
        add_pat("lea-arith", lea_w + step_w, "lea on one side where the other uses add, sub, shl, or imul, or sub/add 1 vs dec/inc")


def _det_ppc_mwcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    cr = sum(1 for r in both if re.search(r"\b(?:cr[0-7]|cror|crxor|crand|mfcr)\b", r))
    if cr:
        add_sym("cr-ops", "PowerPC condition register operations or CR field choices differ", cr)
    rlw = sum(1 for r in both if re.match(r"^(?:rlwinm|rlwimi|clrlwi|extrwi|insrwi|slwi|srwi)\b", r))
    if rlw:
        add_sym("rlwinm-mask", "PowerPC rotate/mask (rlwinm/clrlwi/extrwi) instructions differ", rlw)
    sda = sum(1 for r in both if "@sda21" in r or "(r2)" in r or "(r13)" in r)
    if sda:
        add_sym("sdata2-reloc", "small-data area (@sda21 / r2 / r13) loads differ", sda)
    ep = sum(1 for r in both if re.search(r"_restgpr|_savegpr|\blmw\b|\bstmw\b", r))
    if ep:
        add_pat("epilogue-restore", ep, "PowerPC GPR save/restore helpers or lmw/stmw differ")
    ps = sum(1 for r in both if re.match(r"^psq?_[a-z]+\b", r))
    if ps:
        add_pat("paired-singles", ps, "Gekko/Broadway paired-single instructions differ")
    ro, rn = sum(1 for r in orig if r.startswith("blr")), sum(1 for r in new if r.startswith("blr"))
    if ro != rn:
        add_pat("return-shape", abs(ro - rn), "the number of blr returns differs")
    co, cn = sum(1 for r in orig if r.startswith("bl")), sum(1 for r in new if r.startswith("bl"))
    if co != cn:
        add_pat("call-target", abs(co - cn), "the number of bl calls differs")


def _det_mips_ido(ctx: dict[str, Any]) -> None:
    orig, new, rows, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["rows"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    gp = sum(1 for r in both if "$gp" in r or "%gp_rel" in r or "%hi(" in r or "%lo(" in r)
    if gp:
        add_sym("gp-reloc", "MIPS $gp or %hi/%lo address materialization differs", gp)
    fp = sum(1 for r in both if re.search(r"\$f\d+|\bmtc1\b|\bmfc1\b|\bcvt\.", r))
    if fp:
        add_sym("float-regalloc", "MIPS floating-point registers or conversions differ", fp)
    # Delay slot: a branch followed immediately by nop on one side only
    ds = 0
    for i in range(len(rows) - 1):
        _o, l, r = rows[i]
        _o2, l2, r2 = rows[i + 1]
        if (l and re.match(r"^(?:b|j)", l)) or (r and re.match(r"^(?:b|j)", r)):
            if (l2 == "nop") != (r2 == "nop"):
                ds += 1
    if ds or (sum(1 for r in orig if r == "nop") != sum(1 for r in new if r == "nop")):
        add_sym("delay-slot", "branch delay-slot instruction or nop padding differs", max(1, ds))
    co, cn = sum(1 for r in orig if r.startswith("jal")), sum(1 for r in new if r.startswith("jal"))
    if co != cn:
        add_pat("call-target", abs(co - cn), "the number of jal calls differs")


def _det_arm_gcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    # Thumb vs ARM mode indicators
    to = sum(1 for r in orig if re.match(r"^(?:adds|subs|movs|lsls|lsrs|asrs|push|pop)\b", r))
    tn = sum(1 for r in new if re.match(r"^(?:adds|subs|movs|lsls|lsrs|asrs|push|pop)\b", r))
    ao = sum(1 for r in orig if re.match(r"^(?:stmfd|ldmfd|stmia|ldmia|mov\s+pc,\s*lr)\b", r))
    an = sum(1 for r in new if re.match(r"^(?:stmfd|ldmfd|stmia|ldmia|mov\s+pc,\s*lr)\b", r))
    if (to != tn and (ao != an or (to == 0) != (tn == 0))):
        add_sym("thumb-mode", "Thumb 16-bit vs ARM 32-bit instruction encoding differs (-mthumb vs -marm)", abs(to - tn) + abs(ao - an))
    lp = sum(1 for r in both if "[pc," in r or re.match(r"^(?:movw|movt)\b", r))
    if lp:
        add_sym("literal-pool", "PC-relative literal pool loads (ldr [pc, #off]) differ", lp)
    ce = sum(1 for r in both if re.match(r"^(?:mov|add|sub|orr|and|ldr|str)(?:eq|ne|lt|le|gt|ge|hi|ls|cs|cc)\b|^it[te]{0,3}\b", r))
    if ce:
        add_sym("arm-cond-exec", "ARM predicated/conditional instructions differ from branches", ce)
    pp = sum(1 for r in both if re.match(r"^(?:push|pop|stmfd|ldmfd|stm|ldm)\b", r))
    if pp:
        add_pat("push-pop-regs", pp, "callee-saved push/pop or stm/ldm register lists differ")
    sh = sum(1 for r in both if re.search(r"\b(?:lsl|lsr|asr|ror)s?\b", r))
    if sh:
        add_pat("barrel-shift", sh, "ARM shift or barrel-shifter operands differ")
    wx = sum(1 for r in both if re.match(r"^(?:ldrs?[bh]|[us]xt[bh])\b", r))
    if wx:
        add_pat("width-extend", wx, "ldrb/ldrsb, ldrh/ldrsh, or uxt/sxt extension differs")
    co, cn = sum(1 for r in orig if r.startswith("bl")), sum(1 for r in new if r.startswith("bl"))
    if co != cn:
        add_pat("call-target", abs(co - cn), "the number of bl/blx calls differs")


def _det_mips_gcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    sd = sum(1 for r in both if "$gp" in r or "%gp_rel" in r)
    if sd:
        add_sym("small-data-g", "MIPS small-data (-G threshold) $gp addressing differs", sd)
    hl = sum(1 for r in both if re.match(r"^(?:multu?|divu?|mflo|mfhi|mul)\b", r))
    if hl:
        add_sym("hi-lo-mul", "MIPS HI/LO multiply/divide (mult/mflo/div) differs", hl)
    wx = sum(1 for r in both if re.match(r"^(?:lbu|lb|lhu|lh|seb|seh)\b", r))
    if wx:
        add_pat("width-extend", wx, "MIPS byte/halfword signed vs unsigned load extension differs")


def _det_rbp_frame(ctx: dict[str, Any]) -> None:
    orig, new, add_sym = ctx["orig"], ctx["new"], ctx["add_sym"]
    has_fp = lambda rs: any(r in ("push rbp", "mov rbp, rsp", "pop rbp", "leave") for r in rs)
    if has_fp(orig) != has_fp(new):
        add_sym("rbp-frame", "an rbp frame pointer is emitted on one side only (-fno-omit-frame-pointer)", 2)


def _det_red_zone(ctx: dict[str, Any]) -> None:
    orig, new, add_sym = ctx["orig"], ctx["new"], ctx["add_sym"]
    has_rz = lambda rs: any(re.search(r"\[rsp\s*-", r) for r in rs)
    if has_rz(orig) != has_rz(new):
        add_sym("red-zone", "SysV negative [rsp-N] red-zone access appears on one side only (-mno-red-zone)", 2)


def _det_aarch64_gcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    ap = sum(1 for r in both if re.match(r"^(?:adrp|movz|movk)\b", r))
    if ap:
        add_sym("adrp-literal", "AArch64 ADRP page-relative or movz/movk constant materialization differs", ap)
    cs = sum(1 for r in both if re.match(r"^(?:csel|csinc|csinv|csneg|cset|csetm)\b", r))
    if cs:
        add_sym("csel-vs-branch", "AArch64 conditional select (csel/cset) vs branch differs", cs)
    has_fp = lambda rs: any(re.search(r"\bstp\s+x29,\s*x30\b|\bmov\s+x29,\s*sp\b", r) for r in rs)
    if has_fp(orig) != has_fp(new):
        add_sym("stp-ldp-frame", "AArch64 x29/x30 frame-pointer stp/ldp setup differs (-fno-omit-frame-pointer)", 2)
    wx = sum(1 for r in both if re.match(r"^(?:[us]xt[bhw]|ldrs?[bhw])\b", r))
    if wx:
        add_pat("width-extend", wx, "AArch64 uxt/sxt or ldrsb/ldrsh/ldrsw width extension differs")
    cb = sum(1 for r in both if re.match(r"^(?:cbn?z|tbn?z)\b", r))
    if cb:
        add_pat("cbz-branch", cb, "AArch64 cbz/cbnz/tbz/tbnz branch encoding differs")
    fp = sum(1 for r in both if re.match(r"^(?:fmadd|fmsub|fnmadd|fadd|fmul|fdiv|fmov|scvtf|fcvtzs)\b", r))
    if fp:
        add_pat("simd-neon", fp, "AArch64 floating-point / NEON ops differ")


def _det_sh4_gcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    ds = sum(1 for r in both if re.match(r"^(?:bf/s|bt/s|nop)\b", r))
    if ds:
        add_sym("delay-slot", "SH-4 branch delay-slot scheduling (bf/s, bt/s, nop) differs", ds)
    pc = sum(1 for r in both if re.search(r"mov\.[lw]\s+.*(?:pc|<)", r) or re.match(r"^fldi[01]\b", r))
    if pc:
        add_sym("pc-pool", "SH-4 PC-relative constant pool load differs", pc)
    tb = sum(1 for r in both if re.match(r"^(?:cmp/|tst|movt)\b", r))
    if tb:
        add_sym("t-bit-cmp", "SH-4 T-bit comparison or movt materialization differs", tb)
    wx = sum(1 for r in both if re.match(r"^ext[su]\.[bw]\b", r))
    if wx:
        add_pat("width-extend", wx, "SH-4 extu/exts byte/word extension differs")
    pr = sum(1 for r in both if re.search(r"\b(?:sts\.l\s+pr|lds\.l\s+.*pr)\b", r))
    if pr:
        add_pat("pr-save", pr, "SH-4 link register (pr) save/restore differs")
    fp = sum(1 for r in both if re.match(r"^(?:fmov|fmac|fadd|fmul|fdiv|fsub|fldi[01])\b", r))
    if fp:
        add_pat("fpu-fpscr", fp, "SH-4 FPU instructions or precision mode differ")


def _det_m68k_gcc(ctx: dict[str, Any]) -> None:
    orig, new, add_sym, add_pat = ctx["orig"], ctx["new"], ctx["add_sym"], ctx["add_pat"]
    both = orig + new
    has_link = lambda rs: any(re.match(r"^(?:linkw?|unlk)\b", r) for r in rs)
    if has_link(orig) != has_link(new):
        add_sym("link-frame", "M68k linkw %fp / unlk %fp frame-pointer setup differs", 2)
    ad = sum(1 for r in both if re.match(r"^(?:movea[wl]?|lea)\b", r))
    if ad:
        add_sym("addr-vs-data-reg", "M68k address vs data register moves (movea/lea) differ", ad)
    mq = sum(1 for r in both if re.match(r"^(?:moveq|addq[bwl]?|subq[bwl]?)\b", r))
    if mq:
        add_sym("moveq-quick", "M68k quick immediate encoding (moveq/addq/subq) differs", mq)
    mm = sum(1 for r in both if re.match(r"^movem[wl]?\b", r))
    if mm:
        add_pat("movem-save", mm, "M68k movem callee-saved register mask differs")
    wx = sum(1 for r in both if re.match(r"^extb?[wl]\b", r))
    if wx:
        add_pat("width-extend", wx, "M68k extw/extl/extbl sign extension differs")
    sm = sum(1 for r in both if re.match(r"^(?:[al]s[rl][bwl]?|mul[su][wl]?)\b", r))
    if sm:
        add_pat("shift-mul", sm, "M68k shift vs multiply instruction choice differs")


EXTRA_DETECTORS = {
    "home-slot": _det_home_slot,
    "eh-frame-x64": _det_eh_x64,
    "eh-frame-x86": _det_eh_x86,
    "x87-fpu-stack": _det_x87_fpu,
    "ebp-frame": _det_ebp_frame,
    "rbp-frame": _det_rbp_frame,
    "red-zone": _det_red_zone,
    "calling-conv-x86": _det_calling_conv_x86,
    "push-arg-order": _det_push_arg_order,
    "x86-common-patterns": _det_x86_common_patterns,
    "vtable-store-x64": _det_vtable_x64,
    "vtable-store-x86": _det_vtable_x86,
    "ppc-mwcc-patterns": _det_ppc_mwcc,
    "mips-ido-patterns": _det_mips_ido,
    "mips-gcc-patterns": _det_mips_gcc,
    "arm-gcc-patterns": _det_arm_gcc,
    "aarch64-gcc-patterns": _det_aarch64_gcc,
    "sh4-gcc-patterns": _det_sh4_gcc,
    "m68k-gcc-patterns": _det_m68k_gcc,
}


# ---------------------------------------------------------------------------- identifier extraction (local only)

def ident_ok(tok: str) -> bool:
    if len(tok) < 4 or tok.startswith(_SKIP_PREFIX) or re.fullmatch(r"[0-9A-Fa-f_]+", tok):
        return False
    if tok.lower() in _ID_STOP or _TYPE_WORD.match(tok):
        return False
    if re.search(r"\.(?:h|hpp|inl|cpp)$", tok):
        return True
    return bool(re.search(r"[a-z][A-Z]|[A-Z]{2}[a-z]|[A-Za-z0-9]_[A-Za-z0-9]", tok))


def term_key(tok: str) -> str:
    return re.sub(r"\.(?:h|hpp|inl|cpp)$", "", tok.lower())


def identifiers_of(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for m in _MANGLED.finditer(text):
        s = re.sub(r"^\?+(?:_[0-9A-Z]+)?", "", m.group(0))
        head = s.split("@@", 1)[0]
        for p in head.split("@"):
            if len(p) >= 4 and not p.startswith(_SKIP_PREFIX) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", p):
                k = term_key(p)
                out[k] = out.get(k, 0) + 1
        for c in s.split("@"):
            tm = _MANGLED_TYPE.search(c)
            if tm and not tm.group(1).startswith(_SKIP_PREFIX):
                k = term_key(tm.group(1))
                out[k] = out.get(k, 0) + 1
    for m in re.finditer(r"__imp_([A-Za-z_][A-Za-z0-9_]{3,})", text):
        k = term_key(m.group(1))
        out[k] = out.get(k, 0) + 1
    for m in _IDENT.finditer(text):
        if ident_ok(m.group(0)):
            k = term_key(m.group(0))
            out[k] = out.get(k, 0) + 1
    return out


# ---------------------------------------------------------------------------- main local analyzer

def analyse_diff(text: str, pack: isam.IsaPack, symbol: str = "") -> dict[str, Any]:
    """Run strictly local analysis on diff text and return fixed vocabulary features + reasons."""
    parsed = parse_diff(text, pack, symbol=symbol)
    orig, new, other, rows = parsed.orig, parsed.new, parsed.other, parsed.rows
    low = (other + "\n" + "\n".join(orig + new)).lower()
    raw = "\n".join([l for _o, l, _r in rows if l] + [r for _o, _l, r in rows if r] + orig + new + [other]).lower()

    if rows:
        pairs = [(canon(l, pack), canon(r, pack)) for _o, l, r in rows
                 if l is not None and r is not None and _cmp_key(l, pack) != _cmp_key(r, pack)]
        blank = (sum(1 for _o, l, r in rows if l is not None and r is None)
                 - sum(1 for _o, l, r in rows if l is None and r is not None))
    else:
        pairs = list(zip(orig, new)) if len(orig) == len(new) else []
        blank = 0

    sym_why: dict[str, str] = {}
    sym_sup: dict[str, int] = {}
    pat_why: dict[str, str] = {}
    pat_sup: dict[str, int] = {}
    valid_syms = set(pack.symptom_ids)
    valid_pats = set(pack.pattern_ids)

    def add_sym(sym: str, why: str, weight: int = 1) -> None:
        if sym not in valid_syms:
            return
        if sym not in sym_why:
            sym_why[sym] = why
        sym_sup[sym] = max(sym_sup.get(sym, 0), max(1, weight))

    def add_pat(pat: str, weight: int, why: str) -> None:
        if weight > 0 and pat in valid_pats and pat not in pat_why:
            pat_why[pat] = why
            pat_sup[pat] = weight

    # 1. Universal frame-size & stack-layout checks
    fo = {r for r in orig if pack.asm.frame_ops.match(r)}
    fn = {r for r in new if pack.asm.frame_ops.match(r)}
    frame_delta = 0
    for l, r in pairs:
        if pack.asm.frame_ops.match(l) and pack.asm.frame_ops.match(r) and l.split(" ")[0] == r.split(" ")[0]:
            try:
                frame_delta = int(r.rsplit(",", 1)[-1].strip(), 0) - int(l.rsplit(",", 1)[-1].strip(), 0)
            except ValueError:
                pass
    if (fo or fn) and fo != fn:
        add_sym("frame-size", "stack frame allocation amounts differ", len(fo | fn))
    elif rows:
        fpo = any(pack.asm.fp_setup.match(r) for r in orig)
        fpn = any(pack.asm.fp_setup.match(r) for r in new)
        if fpo != fpn:
            add_sym("frame-size", "a frame pointer is set up on one side only", 1)

    for l, r in pairs:
        sl, sr = _parse_slot(l, pack), _parse_slot(r, pack)
        if sl and sr and sl[0] == sr[0] and (sr[1] - sl[1]) not in (frame_delta, 0) and l.split(" ")[0] == r.split(" ")[0]:
            add_sym("stack-layout", "a stack slot is placed at a different offset", 1)
            break

    # 2. Universal register swap & commutative operand order
    rswaps = sum(
        1 for l, r in pairs
        if l != r and l.split(" ")[0] == r.split(" ")[0] and _norm_regs(l, pack) == _norm_regs(r, pack)
        and not _same_registers(l, r, pack)
    )
    full_o = [canon(l, pack) for _o, l, _r in rows if l is not None] if rows else orig
    full_n = [canon(r, pack) for _o, _l, r in rows if r is not None] if rows else new
    copy_swaps = (_copy_comm_swaps(full_o, full_n, pack) if (len(full_o) <= 200 and len(full_n) <= 200)
                  else _pair_copy_comm_swaps(pairs, pack))
    traded = _traded_reg_swaps(rows, pack) if rows else []
    oswaps = sum(1 for l, r in pairs if _operand_swap(l, r))
    if not oswaps and len(orig) <= 50 and len(new) <= 50:
        orig_set, new_set = set(orig), set(new)
        u_orig = [r for r in orig if r not in new_set]
        u_new = [r for r in new if r not in orig_set]
        oswaps = sum(1 for lo in u_orig if any(_operand_swap(lo, rn) for rn in u_new))
    if oswaps:
        add_sym("operand-order", "same instruction and operands, but the operands are in a different order", 2 * oswaps + 1)
    elif copy_swaps:
        add_sym(
            "operand-order",
            "a 2-operand destructive copy+commutative-op sequence swaps its two input registers",
            2 * len(copy_swaps) + 1,
        )
    elif traded:
        add_sym(
            "operand-order",
            "two values trade registers before an unchanged commutative operation, so its operands are swapped",
            2 * len(traded) + 1,
        )
    copy_swaps = copy_swaps + traded
    if rswaps > oswaps:
        add_sym("register-swap", "same mnemonics and structure, only the registers differ", 2 * (rswaps - oswaps))
    elif rswaps and not oswaps:
        add_sym("register-swap", "same mnemonics and structure, only the registers differ", 2 * rswaps)
    elif not rows and len(orig) != len(new):
        trades = _unaligned_reg_trades(orig, new, pack)
        if trades:
            add_sym("register-swap", "two registers trade places in rows that are otherwise the same", 2 * trades)

    # 3. Universal store-order & load-order
    mv = _moved(orig, new, pack) if orig and new and len(orig) + len(new) <= 50 else []
    if rows and len(orig) + len(new) <= 50:
        lo = [canon(l, pack) for _o, l, r in rows if l is not None and r is None]
        ro = [canon(r, pack) for _o, l, r in rows if l is None and r is not None]
        if lo and ro:
            # A row only on the left here and only on the right elsewhere has moved past the rows between.
            left = list(ro)
            crossed = [r for r in lo if r in left and (left.remove(r) or True)]
            mv += crossed or _moved(lo, ro, pack)
    saved = _saved_reg_test(pack, raw)
    mv = [r for r in mv if not saved(r)]
    st_mv = [r for r in mv if pack.asm.store_ops.match(r)]
    ld_mv = [r for r in mv if pack.asm.load_ops.match(r) and not pack.asm.store_ops.match(r)]
    if st_mv:
        add_sym("store-order", "the same stores to memory appear in a different order", len(st_mv))
    if ld_mv:
        add_sym("load-order", "the same loads from memory appear in a different order", len(ld_mv))

    # 4. Constant-pool / literal loads
    co = sorted(_norm_regs(r, pack) for r in orig if pack.asm.const_load.search(r))
    cn = sorted(_norm_regs(r, pack) for r in new if pack.asm.const_load.search(r))
    if co != cn:
        add_sym("constant-load", "constant-pool or literal loads differ", abs(len(co) - len(cn)) + 1)

    # 5. Tail-call detection
    tail = False
    if orig and new:
        leaves = lambda r: pack.asm.branch_uncond.match(r) and not _REL_X86.match(r) and r != _LABEL_JMP
        jo = [r for r in orig if leaves(r)]
        jn = [r for r in new if leaves(r)]
        has_co = any(pack.asm.call_ops.match(r) for r in orig)
        has_cn = any(pack.asm.call_ops.match(r) for r in new)
        has_ro = any(pack.asm.ret_ops.match(r) for r in orig[-3:])
        has_rn = any(pack.asm.ret_ops.match(r) for r in new[-3:])
        ends = lambda r: pack.asm.branch_uncond.match(r) and r != _LABEL_JMP
        legacy = (ends(orig[-1]) and has_cn and has_rn) or (
            ends(new[-1]) and has_co and has_ro
        )
        if legacy or (len(jo) != len(jn) and ((jo and has_cn) or (jn and has_co))):
            tail = True
            add_sym("tail-call", "the number of tail jumps differs" if jo and jn and not legacy
                    else "one side tail-calls (jump) while the other emits call + return", 2)

    # 6. Extent & unresolved symbol / relocation mismatch
    if "extent differs" in low:
        add_sym("extent", "the checker reports the function extent differs", 2)
    elif blank:
        add_sym("extent", "rows are present on one side only", abs(blank))

    if parsed.reloc_mismatches > 0 or "unresolved original symbol" in low or "relocation target differs" in low:
        add_sym("unresolved-symbol", "a relocation target or original symbol mismatches", max(1, parsed.reloc_mismatches))

    # 7. Branch layout & loop rotation
    _analyse_branches(parsed, pack, add_sym)

    # 8. Dead store & inlining
    so_all = [r for r in orig if pack.asm.store_ops.match(r) and not saved(r)]
    sn_all = [r for r in new if pack.asm.store_ops.match(r) and not saved(r)]
    if (orig and new or rows) and len(so_all) != len(sn_all) and not tail:
        add_sym("dead-store", "one side has memory stores the other lacks", abs(len(so_all) - len(sn_all)))

    call_o = sum(1 for r in orig if pack.asm.call_ops.match(r))
    call_n = sum(1 for r in new if pack.asm.call_ops.match(r))
    if call_o != call_n and abs(len(orig) - len(new)) >= 4 and not tail:
        add_sym("inlining", "call count and instruction count diverge in opposite directions: check inlining", abs(call_o - call_n) + 1)

    # 9. Flags
    if re.search(r"__security_c|__chkstk|_rtc_|__gshandler|__stack_chk", low):
        add_sym("flags", "stack-protection or runtime-check code differs: check compiler flags", 2)

    # 10. ISA-pack extra detectors
    ctx = {
        "pack": pack,
        "parsed": parsed,
        "orig": orig,
        "new": new,
        "other": other,
        "rows": rows,
        "pairs": pairs,
        "low": low,
        "raw": raw,
        "frame_delta": frame_delta,
        "copy_comm_swaps": copy_swaps,
        "saved": saved,
        "add_sym": add_sym,
        "add_pat": add_pat,
    }
    for det_name in pack.asm.extra_detectors:
        fn = EXTRA_DETECTORS.get(det_name)
        if fn:
            fn(ctx)

    if not sym_why and abs(len(orig) - len(new)) >= 8:
        add_sym("flags", "instruction counts differ widely with no other pattern: check compiler flags", 1)

    sym_order = {s: i for i, s in enumerate(pack.symptom_ids)}
    pat_order = {p: i for i, p in enumerate(pack.pattern_ids)}
    ordered_syms = sorted(sym_why, key=lambda s: (-sym_sup[s], sym_order[s]))
    ordered_pats = sorted(pat_why, key=lambda p: (-pat_sup[p], pat_order[p]))

    return {
        "isa": pack.id,
        "arch": pack.arch,
        "format": parsed.format,
        "symbol": parsed.symbol,
        "diff_rows": {"orig": len(orig), "new": len(new), "aligned": len(rows)},
        "symptoms": ordered_syms,
        "symptom_reasons": {s: sym_why[s] for s in ordered_syms},
        "patterns": ordered_pats,
        "pattern_reasons": {p: pat_why[p] for p in ordered_pats},
        "instructions": _instructions_that_differ(orig, new, pack),
        "identifiers": identifiers_of(text),
    }


def _instructions_that_differ(orig: list[str], new: list[str], pack: isam.IsaPack) -> list[str]:
    """Names of the instructions one side has more of than the other."""
    count = [collections.Counter(m for r in side for m in [mnem.mnemonic(r.split(" ", 1)[0], pack.arch)] if m) for side in (orig, new)]
    return sorted((count[0] - count[1]).keys() | (count[1] - count[0]).keys())


def near_by_instructions(ops: list[str], index: dict[str, Any]) -> dict[str, float]:
    """The rules whose text names the instructions that differ, best first: id and how much of the difference it names, 0 to 1.

    Worked out here, so that the names of the instructions need not be sent. `index` is what the library's
    `instruction_words` gives. A rare instruction counts for more than `mov`."""
    rules = [r for r in index.get("rules") or [] if isinstance(r, list) and len(r) == 3]
    texts = [(str(i), set(str(head).split()), set(str(body).split())) for i, head, body in rules]
    n = len(texts)
    weight = {}
    for op in ops:
        df = sum(1 for _i, head, body in texts if op in head or op in body)
        if df:
            weight[op] = max(0.05, math.log(n / df) / math.log(n + 1))
    total = sum(weight.values())
    out: dict[str, float] = {}
    for i, head, body in texts:
        got = sum(w if op in head else 0.5 * w for op, w in weight.items() if op in head or op in body)
        if got:
            out[i] = max(out.get(i, 0.0), round(got / total, 3))
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_NEAR_SENT])


def build_wire_query(
    features: dict[str, Any],
    pack: isam.IsaPack,
    known_terms: set[str] | None = None,
    toolchain: str = "",
) -> dict[str, Any]:
    """Build the ONLY payload permitted to leave the machine: fixed vocab words + matched library terms."""
    valid_syms = set(pack.symptom_ids)
    valid_pats = set(pack.pattern_ids)
    syms = [s for s in features.get("symptoms") or [] if s in valid_syms]
    pats = [p for p in features.get("patterns") or [] if p in valid_pats][:MAX_PATTERNS_SENT]
    idents = features.get("identifiers") or {}
    terms: list[str] = []
    if known_terms:
        hit = [k for k in idents if k in known_terms]
        terms = sorted(hit, key=lambda k: (-idents[k], k))[:MAX_TERMS_SENT]

    payload: dict[str, Any] = {"isa": pack.id, "symptoms": syms, "patterns": pats, "terms": terms}
    if toolchain:
        payload["toolchain"] = toolchain
    # Seatbelt: verify serialized wire payload contains no bytes, listings, or secrets
    guard.check_content(json.dumps(payload), "wire_query")
    return payload


def _post_json(url: str, tool: str, body: dict[str, Any], key: str, opener=None) -> dict[str, Any]:
    opener = opener or urllib.request.urlopen
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/" + tool,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with opener(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode("utf-8"))
        except ValueError:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except (urllib.error.URLError, OSError) as e:
        return {"ok": False, "error": f"could not reach library: {getattr(e, 'reason', e)}"}


def query_library(
    features: dict[str, Any],
    pack: isam.IsaPack,
    url: str,
    key: str = "",
    toolchain: str = "",
    use_terms: bool = True,
    opener=None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Query a Library server's `find_fix` using strictly zero-leak vocabulary + intersected terms.

    The instructions that differ are compared with the rules on this machine (`near_by_instructions`); what is sent of
    that is the ids of the rules that name them."""
    known: set[str] | None = None
    if use_terms:
        tr = _post_json(url, "search_terms", {}, key, opener=opener)
        if tr.get("ok"):
            known = {t["term"] for t in tr.get("terms") or [] if isinstance(t, dict) and isinstance(t.get("term"), str)}
    q = build_wire_query(features, pack, known_terms=known, toolchain=toolchain)
    if features.get("instructions"):
        ix = _post_json(url, "instruction_words", {"isa": pack.id, "toolchain": toolchain}, key, opener=opener)
        near = near_by_instructions(features["instructions"], ix) if ix.get("ok") else {}      # an older library has no such table
        if near:
            q["near"] = near
    q["limit"] = 10
    return _post_json(url, "find_fix", q, key, opener=opener), q
