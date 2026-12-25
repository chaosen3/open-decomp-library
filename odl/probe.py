"""Clean-room synthetic compiler probe schema, ASM extractor, and verifier.

A synthetic probe proves a compiler codegen rule using two tiny, self-contained, clean-room
C/C++ sources (or two flag sets on one source) compiled directly against the target compiler.
No copyrighted game binaries or listings are ever needed or allowed.
"""
from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import pathlib
import re
import shlex
import signal
import struct
import subprocess
import tempfile
import threading
from typing import Any, Callable

from . import guard, isa as isam, toolchains as tcm

SCHEMA_ID = "odl.probe.v1"
MAX_SOURCE_BYTES = 16 * 1024
MAX_FLAGS_LEN = 256
MAX_FLAG_TOKENS = 20
COMPILE_TIMEOUT = 30

# Strict compiler sandbox allowlists (defense-in-depth against untrusted probe submissions)
SAFE_SYSTEM_HEADERS = frozenset({
    "stdint.h", "stddef.h", "stdbool.h", "limits.h", "float.h",
    "intrin.h", "xmmintrin.h", "emmintrin.h", "immintrin.h",
})
_FORBIDDEN_DIRECTIVE = re.compile(
    r"^\s*#\s*(?:include_next|import|embed|line|ident|sccs)\b",
    re.I | re.M,
)
_ANY_INCLUDE = re.compile(r"^\s*#\s*include\b(.*)$", re.I | re.M)
_SAFE_ANGLE_INCLUDE = re.compile(r"^\s*<([a-z0-9_]+\.h)>\s*(?://.*)?$", re.I)
_FORBIDDEN_PRAGMA = re.compile(
    r"^\s*#\s*pragma\s+(?:comment|include_alias|GCC\s+system_header|clang\s+module)\b",
    re.I | re.M,
)
_FORBIDDEN_FLAG_CHARS = re.compile(r"[`$;&|><\r\n\\]|\.\.|/(?:etc|proc|dev|sys|root|home)\b", re.I)
_MSVC_SAFE_FLAG = re.compile(
    r"^/(?:O[12abdgipstxy0-9-]+|G[RrFASLYXyw34567B]-?|EH[ascr]+|M[DTL]d?|fp:(?:precise|fast|strict|except-?)"
    r"|arch:(?:IA32|SSE|SSE2|AVX|AVX2)|Zc:[a-zA-Z0-9_-]+|J|W[0-4]|Za|Ze|TP|TC|favor:(?:blend|AMD64|INTEL64)"
    r"|Q(?:VMX128|fast_transcendentals|presched|nopresched|Ifist))$"
)
_GNU_SAFE_FLAG = re.compile(
    r"^-(?:O[0123szg]|g0|std=[a-z0-9+]+|G[0-9]{0,3}"
    r"|m(?:thumb|arm|ips[1-4]|4(?:-single(?:-only)?|-nofpu)?|[23]|[lb]|680[0246]0|(?:no-)?short|32|rtd|regparm=[0-3]"
    r"|fpmath=(?:sse|387)|general-regs-only"
    r"|cpu=[a-z0-9_+-]+|arch=[a-z0-9_+-]+|tune=[a-z0-9_+-]+|abi=[a-z0-9]+|float-abi=[a-z]+"
    r"|(?:no-)?(?:red-zone|abicalls|pic|pie|sse2?|avx2?|fma|long-calls|interwork)|branch-cost=[0-9]{1,2})"
    r"|f(?:no-)?(?:omit-frame-pointer|fast-math|reciprocal-math|strict-aliasing|pic|PIC|pie|PIE"
    r"|fp-contract=(?:fast|on|off)"
    r"|inline(?:-[a-z-]+)?|unroll-loops|if-conversion2?|optimize-sibling-calls|signed-char|unsigned-char"
    r"|exceptions|rtti|stack-protector(?:-[a-z]+)?|short-enums|common|tree-[a-z0-9-]+|reorder-blocks"
    r"|schedule-insns2?|gcse|peephole2?))$"
)
_MWCC_SAFE_FLAG = re.compile(
    r"^-(?:O[0-4](?:,[ps])?|proc|fp|fp_contract|inline|ipa|use_lmw_stmw|sdata2?|sym|str|RTTI|Cpp_exceptions|enum|schedule|peephole|opt)$"
)
_MWCC_SAFE_VAL = re.compile(
    r"^(?:gekko|broadway|750|generic|hard|soft|fmadd|on|off|auto|none|all|min|int|file|function|program|reuse|readonly|pool|[0-9]{1,3})$"
)
_IDO_SAFE_FLAG = re.compile(
    r"^-(?:O[0-3]?|g0|mips[1-3]|G|non_shared|KPIC|signed|unsigned|Xcpluscomm|fullwarn)$"
)
_AGBCC_SAFE_FLAG = re.compile(
    r"^-(?:O[0-2]?|g0|mthumb-interwork|mthumb|f(?:hex-asm|short-enums|signed-char|unsigned-char"
    r"|(?:no-)?(?:omit-frame-pointer|peephole|unroll-loops|cse-follow-jumps|strength-reduce))|W[a-z-]+)$"
)
_SAFE_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_:~<>]{0,127}$")


def validate_probe_source(src: str, field: str = "source") -> None:
    """Enforce standalone clean-room probe source restrictions (blocks arbitrary #include/#embed)."""
    text = str(src or "")
    if len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ProbeError(f"{field} exceeds maximum {MAX_SOURCE_BYTES} bytes")
    if _FORBIDDEN_DIRECTIVE.search(text):
        raise ProbeError(f"{field} contains a forbidden preprocessor directive (#embed/#import/#include_next/#line)")
    if _FORBIDDEN_PRAGMA.search(text):
        raise ProbeError(f"{field} contains a forbidden #pragma directive")
    for m in _ANY_INCLUDE.finditer(text):
        rest = m.group(1)
        sm = _SAFE_ANGLE_INCLUDE.match(rest)
        if not sm or sm.group(1).lower() not in SAFE_SYSTEM_HEADERS:
            raise ProbeError(
                f"{field} may only #include allowlisted standard/intrinsic headers "
                f"({', '.join(sorted(SAFE_SYSTEM_HEADERS))}); got #include{rest.strip()[:40]!r}"
            )


def validate_probe_flags(flags: str, toolchain: str, field: str = "flags") -> list[str]:
    """Strictly allowlist compiler flags per toolchain family to block plugin/path/output escapes."""
    raw = str(flags or "").strip()
    if not raw:
        raise ProbeError(f"{field} must not be empty")
    if len(raw) > MAX_FLAGS_LEN:
        raise ProbeError(f"{field} exceeds maximum {MAX_FLAGS_LEN} characters")
    if _FORBIDDEN_FLAG_CHARS.search(raw):
        raise ProbeError(f"{field} contains forbidden characters or path references")
    is_msvc = "msvc" in (toolchain or "").lower()
    is_mwcc = "mwcc" in (toolchain or "").lower()
    is_ido = "ido" in (toolchain or "").lower()
    is_agbcc = "agbcc" in (toolchain or "").lower()
    try:
        tokens = shlex.split(raw, posix=(not is_msvc))
    except ValueError as e:
        raise ProbeError(f"{field} could not be tokenized: {e}") from e
    if not tokens or len(tokens) > MAX_FLAG_TOKENS:
        raise ProbeError(f"{field} must contain between 1 and {MAX_FLAG_TOKENS} flag tokens")

    prev = ""
    for tok in tokens:
        if len(tok) > 48 or tok.startswith("@"):
            raise ProbeError(f"{field} rejected unsafe flag token {tok!r}")
        if is_msvc:
            if not _MSVC_SAFE_FLAG.match(tok):
                raise ProbeError(f"{field} rejected non-allowlisted MSVC flag {tok!r}")
        elif is_mwcc:
            if not (_MWCC_SAFE_FLAG.match(tok) or (prev.startswith("-") and _MWCC_SAFE_VAL.match(tok))):
                raise ProbeError(f"{field} rejected non-allowlisted MWCC flag {tok!r}")
        elif is_ido:
            if not (_IDO_SAFE_FLAG.match(tok) or (prev == "-G" and re.fullmatch(r"[0-9]{1,3}", tok))):
                raise ProbeError(f"{field} rejected non-allowlisted IDO flag {tok!r}")
        elif is_agbcc:
            if not _AGBCC_SAFE_FLAG.match(tok):
                raise ProbeError(f"{field} rejected non-allowlisted agbcc flag {tok!r}")
        else:
            if not (_GNU_SAFE_FLAG.match(tok) or (prev == "-G" and re.fullmatch(r"[0-9]{1,3}", tok))):
                raise ProbeError(f"{field} rejected non-allowlisted GCC/Clang flag {tok!r}")
        prev = tok
    return tokens


def validate_probe_sandbox(pr: dict[str, Any]) -> None:
    """Validate symbol, sources, and compiler flags against strict sandbox allowlists."""
    tc = str(pr.get("toolchain") or "").strip()
    sym = str(pr.get("symbol") or "").strip()
    if not _SAFE_SYMBOL.match(sym):
        raise ProbeError(f"probe.symbol contains invalid characters: {sym!r}")
    validate_probe_source(str(pr.get("source_a") or ""), "probe.source_a")
    if pr.get("source_b") is not None:
        validate_probe_source(str(pr.get("source_b") or ""), "probe.source_b")
    validate_probe_flags(str(pr.get("flags") or ""), tc, "probe.flags")
    if pr.get("flags_b"):
        validate_probe_flags(str(pr.get("flags_b") or ""), tc, "probe.flags_b")


def _starts_shared_server(tc: Any) -> bool:
    """True for a toolchain that runs under Wine (or Proton).

    The first Wine process of a prefix starts that prefix's `wineserver`, and the server inherits the resource limits
    of the process that started it. It then serves every other Wine process of the prefix, also those of other
    tools, and outlives the compile. Limits meant for one compile must therefore never be set on such a process."""
    if tc is None:
        return False
    for tok in (*getattr(tc, "wrapper", ()), getattr(tc, "compiler", "")):
        name = str(tok).replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name.startswith(("wine", "proton")):
            return True
    return False


def _posix_rlimit_preexec(tc: Any = None):
    """Apply per-process POSIX resource caps inside Linux compiler sandboxes (no-op on Windows).

    None for a toolchain that runs under Wine (see `_starts_shared_server`): there the compile timeout is the limit."""
    if os.name != "posix" or _starts_shared_server(tc):
        return None
    try:
        import resource
    except ImportError:
        return None

    def _apply() -> None:
        # Cap CPU time (25s), max output file size (16 MB), and open file descriptors (128)
        for lim, soft, hard in (
            (resource.RLIMIT_CPU, 25, 28),
            (resource.RLIMIT_FSIZE, 16 * 1024 * 1024, 16 * 1024 * 1024),
            (resource.RLIMIT_NOFILE, 128, 128),
        ):
            try:
                cur_s, cur_h = resource.getrlimit(lim)
                if cur_h != resource.RLIM_INFINITY:
                    hard = min(hard, cur_h)
                    soft = min(soft, hard)
                resource.setrlimit(lim, (soft, hard))
            except (ValueError, OSError):
                pass

    return _apply


def _sanitize_error(msg: str, work: pathlib.Path | None = None) -> str:
    """Strip temporary workdir paths from compiler diagnostics before storing or returning them."""
    out = str(msg or "")
    if work is not None:
        out = out.replace(str(work), "<sandbox>")
    out = re.sub(r"/tmp/odl_probe_[A-Za-z0-9_]+", "<sandbox>", out)
    return out.strip()[:600]

# MSVC MASM listing parser (/FA)
_MSVC_PROC = re.compile(r"^([^\s;]+)\s+PROC\b")
_MSVC_ENDP = re.compile(r"^([^\s;]+)\s+ENDP\b")
_MSVC_LABEL = re.compile(r"^\$[A-Za-z0-9_@?]+:")
_MSVC_DIRECTIVE = re.compile(
    r"^(?:PUBLIC|EXTRN|INCLUDELIB|TITLE|include|\.model|\.[3456]86|(?:\.xmm)|\.ppc|\.code|\.pdata|\.xdata|\.xbld[^\s]*|\.align|\.globl|_TEXT|CONST|_DATA|_BSS|"
    r"pdata|xdata|voltbl|END|ALIGN|NPAD|ORG|SEGMENT|ENDS|FLAT|ASSUME|OPTION|;)\b",
    re.I,
)
_MSVC_DATA = re.compile(r"^(?:DB|DW|DD|DQ|REAL4|REAL8|BYTE|WORD|DWORD|QWORD)\b", re.I)

# GCC/Clang -S parser (handles trailing `// @sym` or `# @sym` comments emitted by Clang)
_GNU_LABEL = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$@]*):\s*(?:(?://|#|;).*)?$")
# GNU objdump / llvm-objdump `-d -r` parser
_OBJDUMP_FUNC = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
_OBJDUMP_INSN = re.compile(
    r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*|[0-9a-fA-F]{4}(?:\s+[0-9a-fA-F]{4})*|[0-9a-fA-F]{8})\s+([a-zA-Z_.].+?)\s*$"
)
_OBJDUMP_RELOC = re.compile(r"^\s*[0-9a-fA-F]+:\s+(R_[A-Z0-9_]+)\s+(.+?)\s*$")
# CodeWarrior PowerPC (`mwcceppc -S` / `-dis`) parser
_MWCC_FUNC = re.compile(r"^(?:Hunk:\s+Kind=HUNK_GLOBAL_CODE\s+Name=\"([^\"]+)\"|([A-Za-z_.$][A-Za-z0-9_.$@]*):)\s*$")
_MWCC_DIS_INSN = re.compile(r"^[0-9a-fA-F]{8}:\s+[0-9a-fA-F]{8}\s+(.+?)\s*$")


class ProbeError(ValueError):
    """Raised when a synthetic probe JSON fails schema or clean-room validation."""


@dataclasses.dataclass
class CompiledAsm:
    symbol: str
    instructions: list[str]
    raw_listing: str
    full_text: str
    compare: list[str] | None = None    # the rows `same_code` compares: the function, its handlers and their tables
    uncompared: str = ""                # a part that belongs to the function but is not in `compare`


@dataclasses.dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclasses.dataclass
class ProbeRun:
    ok: bool
    probe_id: str
    title: str
    toolchain: str
    compiler_version: str
    symbol: str
    asm_differs: bool
    a_instructions: list[str]
    b_instructions: list[str]
    checks: list[CheckResult]
    error: str = ""
    a_asm: CompiledAsm | None = None  # full listings, for callers in this process only (never in to_dict)
    b_asm: CompiledAsm | None = None
    tells_apart: bool = False         # the test passed, and fails with A and B swapped (see tells_apart())

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "probe_id": self.probe_id,
            "title": self.title,
            "toolchain": self.toolchain,
            "compiler_version": self.compiler_version,
            "symbol": self.symbol,
            "asm_differs": self.asm_differs,
            "a_count": len(self.a_instructions),
            "b_count": len(self.b_instructions),
            "checks": [dataclasses.asdict(c) for c in self.checks],
            "error": self.error,
        }


def validate_sides(pr: dict[str, Any]) -> tuple[str, str]:
    """The two sources of a probe. Refuses sources that are too long, and sides with the same source and flags."""
    src_a = str(pr["source_a"])
    src_b = str(pr.get("source_b") if pr.get("source_b") is not None else src_a)
    flags_a = str(pr["flags"]).strip()
    flags_b = str(pr.get("flags_b") or flags_a).strip()
    if len(src_a.encode("utf-8")) > MAX_SOURCE_BYTES or len(src_b.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ProbeError(f"probe sources must be at most {MAX_SOURCE_BYTES} bytes each")
    if src_a.strip() == src_b.strip() and flags_a == flags_b:
        raise ProbeError("probe A and B must differ in either source or compiler flags")
    return src_a, src_b


def validate_probe_doc(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate probe schema, controlled A/B contrast, ISA vocabulary, and clean-room seatbelts."""
    if not isinstance(doc, dict):
        raise ProbeError("probe document must be a JSON object")
    if doc.get("schema") != SCHEMA_ID:
        raise ProbeError(f"unsupported schema {doc.get('schema')!r}; expected {SCHEMA_ID!r}")
    if doc.get("mode") != "synthetic":
        raise ProbeError("only mode='synthetic' probes are verified by the synthetic probe runner")

    for req in ("id", "title", "isa", "probe"):
        if not doc.get(req):
            raise ProbeError(f"missing required top-level field {req!r}")

    isa_pack = isam.load_pack(doc["isa"])
    valid_syms = set(isa_pack.symptom_ids)
    valid_pats = set(isa_pack.pattern_ids)
    for s in doc.get("symptoms") or []:
        if s not in valid_syms:
            raise ProbeError(f"symptom {s!r} is not in ISA pack {isa_pack.id!r}")
    for p in doc.get("patterns") or []:
        if p not in valid_pats:
            raise ProbeError(f"pattern {p!r} is not in ISA pack {isa_pack.id!r}")

    pr = doc["probe"]
    if not isinstance(pr, dict):
        raise ProbeError("'probe' must be an object")
    for req in ("toolchain", "flags", "symbol", "source_a", "expect"):
        if not pr.get(req):
            raise ProbeError(f"probe missing required field {req!r}")

    src_a, src_b = validate_sides(pr)
    validate_expect(pr["expect"])

    # Strict compiler sandbox allowlists (headers, directives, flags, symbol name)
    validate_probe_sandbox(pr)

    # Clean-room & secret guard on every prose and source field
    for field, val in (
        ("title", doc.get("title")),
        ("fix", doc.get("fix")),
        ("notes", doc.get("notes")),
        ("body", doc.get("body")),
        ("tags", " ".join(str(t) for t in doc.get("tags") or [])),
        ("source_a", src_a),
        ("source_b", src_b),
        ("expect.summary", pr["expect"].get("summary")),
    ):
        try:
            guard.check_content(val, field)
        except guard.GuardRefusal as e:
            raise ProbeError(str(e)) from e

    return doc


_LENGTHS = re.compile(r"^([ab])_insns_(lt|gt)_([ab])$")
#: Every condition `expect` can hold.
EXPECT_KEYS = frozenset({
    "summary", "asm_same", "asm_differs", "allow_metadata_diff", "a_insns_lt_b", "a_insns_gt_b", "b_insns_lt_a", "b_insns_gt_a",
    *(f"{s}{f}_{op}" for s in "ab" for f in ("", "_file") for op in ("contains", "absent")),
    *(f"{s}_{k}" for s in "ab" for k in ("min_count", "max_count", "order")),
})


#: Limits on `expect`. The largest in 1,992 public rules: 70 characters, 17 patterns, a count of 8.
MAX_PATTERN_CHARS, MAX_PATTERNS, MAX_COUNT = 300, 64, 1_000_000
#: Seconds the conditions of one probe may take. A pattern such as (a+)+$ can run for years.
EXPECT_SECONDS = 10.0


def validate_expect(expect: Any) -> None:
    """Refuse an `expect` that cannot be evaluated as written: an unknown condition, a value of the wrong type, a bad pattern."""
    if not isinstance(expect, dict):
        raise ProbeError("probe.expect must be an object")
    unknown = sorted(str(k) for k in expect if k not in EXPECT_KEYS)
    if unknown:      # a condition nobody evaluates would look like a passed one
        raise ProbeError(f"probe.expect has no condition {', '.join(unknown)[:200]!r}. Known: {', '.join(sorted(EXPECT_KEYS))}")
    for key, val in expect.items():
        if key == "summary":
            if not isinstance(val, str):
                raise ProbeError("expect.summary must be text")
            continue
        if key.endswith(("_contains", "_absent", "_order")):
            if val is not None and not isinstance(val, list):      # (text would be tested letter by letter)
                raise ProbeError(f"expect.{key} must be a list of patterns, for example [\"^cmov\"]")
            pats = val or []
        elif key.endswith("_count"):
            if val is not None and not isinstance(val, dict):
                raise ProbeError(f"expect.{key} must be an object of pattern and number, for example {{\"^call\": 2}}")
            pats = list(val or {})
            if any(type(n) is not int or not 0 <= n <= MAX_COUNT for n in (val or {}).values()):
                raise ProbeError(f"expect.{key}: every number must be a whole number from 0 to {MAX_COUNT}")
        else:
            if not isinstance(val, bool):
                raise ProbeError(f"expect.{key} must be true or false")
            continue
        if len(pats) > MAX_PATTERNS:
            raise ProbeError(f"expect.{key} has {len(pats)} patterns; at most {MAX_PATTERNS} are allowed")
        for pat in pats:
            if not isinstance(pat, str) or not pat or len(pat) > MAX_PATTERN_CHARS:
                raise ProbeError(f"expect.{key}: every pattern must be text of 1 to {MAX_PATTERN_CHARS} characters")
            try:
                re.compile(pat, re.I | re.M)
            except (re.error, OverflowError, RecursionError) as e:
                raise ProbeError(f"expect.{key}: {pat[:80]!r} is not a valid pattern: {e}") from e
    if expect.get("asm_same") and expect.get("asm_differs", True):
        raise ProbeError("expect.asm_same (measured null result) requires \"asm_differs\": false")


def says_how(expect: Any) -> bool:
    """Whether `expect` names something that could tell A from B, or a null result, judged from its words alone.

    False means that the test only shows that the two sides differ: it passes whatever the difference is, also when the
    claim's words about it are wrong. The same pattern asked of both sides tells nothing. `tells_apart` measures it."""
    if not isinstance(expect, dict):
        return False
    if expect.get("asm_same") or any(expect.get(k) for k in expect if _LENGTHS.match(k)):
        return True
    ops = [k[2:] for k in EXPECT_KEYS if k.startswith("a_") and not _LENGTHS.match(k)]
    return any((expect.get(f"a_{op}") or None) != (expect.get(f"b_{op}") or None) for op in ops)


def _symbol_matches(proc_name: str, wanted: str) -> bool:
    """Match plain C names, x86 `_name` / `@name@N`, and MSVC C++ mangled `?name@@...`."""
    p = proc_name.strip()
    w = wanted.strip()
    if p == w or p == "_" + w or p.startswith("@" + w + "@") or p.startswith("_" + w + "@"):
        return True
    if p.startswith("?"):
        # e.g. ?skip_empty@@... or ?foo@Bar@@...
        head = p[1:].split("@@", 1)[0]
        parts = head.split("@")
        if parts and parts[0] == w:
            return True
        if "::" in w:
            w_parts = list(reversed(w.split("::")))
            if parts[:len(w_parts)] == w_parts:
                return True
    return False


_NAME_TOKEN = re.compile(r"'[^']*'|[^\s,\[\]()+*:#'-]+")
_MSVC_EQUATE = re.compile(r"^(\S+)\s*=\s*(-?\d+)$")
_MSVC_COMPARED_DIRECTIVE = re.compile(r"^NPAD\b", re.I)
_MSVC_CODE_PART = re.compile(r"(?:'[^']*'|[^;'])*")     # up to a comment; a string may hold a semicolon
_MSVC_SEGMENT = re.compile(r"^(\S+)\s+(SEGMENT|ENDS)\b")
_MSVC_ITEM = re.compile(r"^([^\s;]+)\s+((?:D[BDWQT]|REAL[48])\b.*)$")
# x64 names of a handler of `fn`: ?catch$0@?0??fn@@YAHH@Z@4HA, or fn$catch$0 for an extern "C" function.
_MSVC_FUNCLET = re.compile(r"^\?([A-Za-z_]+)\$\d+@\?(?:\d|[A-P]+@)\?(.+)@4HA$|^([^$]+)\$([A-Za-z_]+)\$\d+$")
_MSVC_PRIVATE = re.compile(r"^(?:\$|__\$?[A-Za-z]+\$)")     # $unwind$fn, $LN4@fn, $T123, __ehfuncinfo$fn
_MSVC_ANON_NAMESPACE = re.compile(r"\?A0x[0-9a-f]{8}\b", re.I)
_GNU_COMPARED_DIRECTIVE = re.compile(
    r"^\.(?:[248]?byte|short|hword|half|word|long|quad|p2align|b?align|[us]leb128|string\w*|ascii|asciz|zero|skip|space|octa"
    r"|single|float|double|cfi_lsda|cfi_personality|personality\w*|handlerdata)\b"
)
_GNU_LOCAL = re.compile(r"^(?:\.L|\$L|GCC_except_table)")
_MEM_OPERAND = re.compile(r"(?:(?<![^\s,:])(-?\d+))?\[([\w*+-]+)\]")
# A jump whose target comes from a table, as the disassemblers print it. A return is not one.
_TABLE_JUMP = re.compile(
    r"^(?:bctr\b|jr\s+(?!\$?(?:ra|31)\b)|(?:notrack\s+)?jmp\s+(?:\*|\w+ ptr\b|\[|%?(?:r[a-z0-9]{1,3}|e(?:[abcd]x|[sd]i|bp))$|%?pc@|@)|braf\b|br\s+x\d"
    r"|(?:mov|ldr|add)\S*\s+pc,|tb[bh]\b)",
    re.I,
)
_QUOTED = re.compile(r"""('[^']*(?:'|$)|"(?:\\.|[^"\\])*(?:"|\\?$))""")
_UNNAMED_DATA = re.compile(r"^(?:@\d+|\.(?!text)|\$?L[A-Z]*\d)")      # @15, .rodata+0x10, .LC0


def _norm_row(code: str) -> str:
    return re.sub(r",\s*", ", ", re.sub(r"\s+", " ", code).strip())


def _outside_quotes(change: Callable[[str], str], row: str) -> str:
    """Apply `change` to a listing row but not to the text in quotes: string literals may differ in one space only."""
    return "".join(part if i % 2 else change(part) for i, part in enumerate(_QUOTED.split(row)))


def _fold_mem(m: re.Match[str]) -> str:
    """Write `32[rsp+8]` as `[rsp+40]`."""
    total, regs = int(m.group(1) or 0), ""
    for term in re.findall(r"[+-]?[^+-]+", m.group(2)):
        if re.fullmatch(r"[+-]?\d+", term):
            total += int(term)
        else:
            regs += term
    return f"[{regs}{total:+d}]" if total else f"[{regs or 0}]"


#: An x86 instruction on one byte with a constant. The constant is stored in one byte, so -1 and 255 are the same code.
_BYTE_CONSTANT = re.compile(
    r"^((?:cmp|mov|test|and|or|xor|add|sub|adc|sbb)\s+(?:byte ptr\s[^,]+|[abcd][lh]|[sd]il|[sb]pl|r(?:8|9|1[0-5])b)\s*,\s*)(-?\d{1,3})$", re.I
)


def _compare_form(rows: list[str], labels: dict[str, int]) -> list[str]:
    """Rewrite listing rows so that equal rows mean equal code: a label becomes the number of the row it stands before."""
    return [_NAME_TOKEN.sub(lambda m: f"@{labels[m.group(0)]}" if m.group(0) in labels else m.group(0), r) for r in rows]


@dataclasses.dataclass
class _Block:
    """A function or a data item of an MSVC listing."""

    name: str
    segment: str = ""
    is_code: bool = False
    rows: list[str] = dataclasses.field(default_factory=list)
    labels: dict[str, int] = dataclasses.field(default_factory=dict)
    equates: dict[str, str] = dataclasses.field(default_factory=dict)


def _msvc_blocks(lines: list[str]) -> list[_Block]:
    out: list[_Block] = []
    cur: _Block | None = None
    in_proc = False
    segment = ""
    equates: dict[str, str] = {}
    for raw in lines:
        m = _MSVC_CODE_PART.match(raw)
        end = m.end() if m else 0
        code = (raw if raw[end:end + 1] == "'" else raw[:end]).strip()
        if not code:
            continue
        if m := _MSVC_PROC.match(code):
            cur, in_proc = _Block(m.group(1), segment, True, equates=equates), True
            out.append(cur)
            equates = {}
        elif _MSVC_ENDP.match(code):
            in_proc = False     # the Xbox 360 compilers write handler code after it, so the block stays open
        elif m := _MSVC_SEGMENT.match(code):
            # x86 puts handler code of another segment inside the function.
            if not in_proc:
                cur, segment = None, m.group(1) if m.group(2) == "SEGMENT" else ""
        elif m := _MSVC_EQUATE.match(code):
            if not in_proc:
                cur = None
            name, value = m.groups()
            known = cur.equates if cur else equates
            known[name] = value if known.get(name, value) == value else ""    # two offsets: ambiguous
        elif not in_proc and (m := _MSVC_ITEM.match(code)):
            cur = _Block(m.group(1), segment, rows=[_outside_quotes(_norm_row, m.group(2))])
            out.append(cur)
        elif cur is None:
            continue
        elif cur.is_code and (_MSVC_LABEL.match(code) or code.endswith(":")):
            name, _, rest = code.partition(":")
            cur.labels[name] = len(cur.rows)
            if rest.strip():
                cur.rows.append(_outside_quotes(_norm_row, rest))
        elif _MSVC_DATA.match(code) or _MSVC_COMPARED_DIRECTIVE.match(code):
            cur.rows.append(_outside_quotes(_norm_row, code))
        elif _MSVC_DIRECTIVE.match(code):
            if not in_proc and not code.upper().startswith(("ORG", "ALIGN")):
                cur = None
        elif cur.is_code and ("=" not in code or re.match(r"^[a-z]+\s+", code, re.I)):
            cur.rows.append(_outside_quotes(_norm_row, code))
    return out


def _msvc_compare(lines: list[str], symbol: str) -> tuple[list[str], str]:
    """The rows of function `symbol` (its full name) and of all that belongs to it, and what could not be compared.

    x64 writes a catch block, an exception filter and a cleanup as functions of their own, and every target describes
    them in tables. Those are found by name and by following references, so that each name can be replaced by its place.
    """
    named: dict[str, list[_Block]] = {}
    for b in _msvc_blocks(lines):
        same_name = named.setdefault(b.name, [])
        if b not in same_name:      # cl 19 lists handlers twice
            same_name.append(b)
    if not named.get(symbol):
        return [], f"`{symbol}`"

    def owned_by(name: str) -> bool:
        m = _MSVC_FUNCLET.match(name)
        return bool(m) and symbol in (m.group(2), m.group(3))

    code_names = [symbol, *(n for n, bs in named.items() if bs[0].is_code and owned_by(n))]
    roots = [n for n in named if n.startswith("$pdata$") and re.sub(r"^\$pdata\$(?:\d+\$)?", "", n) in code_names]
    queue = [named[symbol][0]]
    place: dict[str, int] = {symbol: 0}
    labels: dict[str, str] = {}
    short: dict[str, set[str]] = {}     # a handler calls the function's label $LN12@fn by the name $LN12@catch$0
    missing: list[str] = []

    def add(name: str) -> int:
        if name not in place:
            place[name] = len(queue)
            queue.extend(named[name])
        return place[name]

    for n in [*code_names[1:], *roots]:
        add(n)
    for i, b in enumerate(queue):
        for name, row in b.labels.items():
            labels[name] = f"@{i}.{row}"
            short.setdefault(name.split("@", 1)[0], set()).add(labels[name])

    def resolve(b: _Block, token: str) -> str:
        name = token.strip("|")
        if name.startswith("'"):
            return token
        if name in b.equates:
            if not b.equates[name]:
                missing.append(name)
            return b.equates[name]
        if name in labels:
            return labels[name]
        if name in place:
            return f"&{place[name]}"
        private = _MSVC_PRIVATE.match(name) and name != "$"
        found = named.get(name)
        if found and (private or _MSVC_FUNCLET.match(name) or found[0].segment.lstrip(".").startswith("xdata")):
            return f"&{add(name)}"
        places = short.get(name.split("@", 1)[0], set()) if private else set()
        if len(places) == 1:
            return next(iter(places))
        if private or _MSVC_FUNCLET.match(name) or (found and found[0].segment.lstrip(".") == "text$x" and symbol in name):
            missing.append(name)
        return _MSVC_ANON_NAMESPACE.sub("?A0x", token)

    out: list[str] = []
    for b in queue:     # grows while references are followed
        kind = _MSVC_FUNCLET.match(b.name)
        out.append(f"-- {kind.group(1) or kind.group(4) if kind else 'code' if b.is_code else 'data'}")
        rows = [_NAME_TOKEN.sub(lambda m: resolve(b, m.group(0)), r) for r in b.rows]
        out += [_outside_quotes(lambda text: _MEM_OPERAND.sub(_fold_mem, text), r) for r in rows]
    return out, f"`{missing[0]}`" if missing else ""


def extract_msvc_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from an MSVC `/FA` listing."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []

    for raw in lines:
        stripped = raw.strip()
        if not in_proc:
            m = _MSVC_PROC.match(stripped)
            if m and _symbol_matches(m.group(1), symbol):
                in_proc = True
                found_name = m.group(1)
                raw_block.append(raw)
            continue

        raw_block.append(raw)
        em = _MSVC_ENDP.match(stripped)
        if em or re.match(r"^_TEXT\s+ENDS\b", stripped, re.I):
            break

        # Strip comments
        code = raw.split(";", 1)[0].strip()
        if not code:
            continue
        if _MSVC_LABEL.match(code) or code.endswith(":"):
            continue
        if _MSVC_DIRECTIVE.match(code) or _MSVC_DATA.match(code):
            continue
        if "=" in code and not re.match(r"^[a-z]+\s+", code, re.I):
            continue
        instrs.append(_norm_row(code).lower())

    if not found_name:
        available = [m.group(1) for ln in lines if (m := _MSVC_PROC.match(ln.strip()))]
        raise ProbeError(f"symbol {symbol!r} not found in MSVC /FA listing (found: {available[:10]})")

    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text, *_msvc_compare(lines, found_name))


def _gnu_compare(lines: list[str], symbol: str) -> tuple[list[str], str]:
    """As `_msvc_compare`, for a GCC/Clang `-S` listing: the function, its `.cold` part and the unnamed data they refer to."""
    parts: dict[str, tuple[list[str], dict[str, int]]] = {}     # by first label: rows, and the labels among them
    section, cur, in_code = "", None, False
    for raw in lines:
        code = raw.strip()
        if '"' not in code:
            code = re.sub(r"(?:^|\s+)[#@](?:\s.*|$)", "", code.split("//", 1)[0]).strip()      # @: ARM
        m = _GNU_LABEL.match(code)
        if m:
            name = m.group(1)
            local = bool(_GNU_LOCAL.match(name)) or name.startswith(".")
            constants = not in_code and re.search(r"\.str|\.cst|literal", section)      # one item each
            if cur is None or constants or not local or name.startswith("GCC_except_table"):
                cur, in_code = parts.setdefault(name, ([], {})), not local
            cur[1][name] = len(cur[0])
        elif re.match(r"^\.(?:section|text|data|bss|rodata|previous|popsection)\b", code):
            section = code
            if not in_code:
                cur = None      # a jump table in another section may stand inside the function
        elif code.startswith((".cfi_endproc", ".size ")):
            cur, in_code = None, False
        elif cur is not None and code and (not code.startswith(".") or _GNU_COMPARED_DIRECTIVE.match(code)):
            cur[0].append(_outside_quotes(_norm_row, code))

    queue = [n for n in parts if n == symbol or re.fullmatch(re.escape(symbol) + r"\.cold(?:\.\d+)?", n)]
    owner = {label: name for name, (_rows, labels) in parts.items() for label in labels}
    missing: list[str] = []

    def resolve(m: re.Match[str]) -> str:
        token = m.group(0)
        name, at, rest = token.partition("@")
        home = owner.get(name)
        if home is None or not (_GNU_LOCAL.match(name) or name.startswith(".") or home in queue):
            if _GNU_LOCAL.match(name) or name.startswith(symbol + ".cold"):
                missing.append(name)
            return token
        if home not in queue:
            queue.append(home)
        return f"@{queue.index(home)}.{parts[home][1][name]}{at}{rest}"

    out: list[str] = []
    for name in queue:      # grows while references are followed
        out.append("-- part")
        out += [r if '"' in r else _NAME_TOKEN.sub(resolve, r) for r in parts[name][0]]
    return out, f"`{missing[0]}`" if missing else ""


def extract_gnu_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from a GCC/Clang `-S` listing."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []

    for raw in lines:
        stripped = raw.strip()
        if not in_proc:
            m = _GNU_LABEL.match(stripped)
            if m and (_symbol_matches(m.group(1), symbol) or symbol in m.group(1)):
                in_proc = True
                found_name = m.group(1)
                raw_block.append(raw)
            continue

        if stripped.startswith(".cfi_endproc") or stripped.startswith(".size "):
            raw_block.append(raw)
            break
        if _GNU_LABEL.match(stripped) and not stripped.startswith("."):
            break
        raw_block.append(raw)
        code = stripped.split("//", 1)[0]
        code = re.sub(r"(?:^|\s+)#(?:\s.*|$)", "", code).strip()
        if not code or code.startswith(".") or code.endswith(":"):
            continue
        instrs.append(_norm_row(code).lower())

    if not found_name:
        raise ProbeError(f"symbol {symbol!r} not found in GNU/Clang assembly listing")

    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text, *_gnu_compare(lines, found_name))


def extract_objdump_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from GNU `objdump -d -r` or `llvm-objdump -d -r`."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []
    rows: list[str] = []
    targets: list[str] = []

    for raw in lines:
        fm = _OBJDUMP_FUNC.match(raw.strip())
        if fm:
            if in_proc:
                break
            if _symbol_matches(fm.group(1), symbol) or symbol in fm.group(1):
                in_proc = True
                found_name = fm.group(1)
                raw_block.append(raw)
            continue
        if not in_proc:
            continue
        if not raw.strip():
            continue
        raw_block.append(raw)
        rm = _OBJDUMP_RELOC.match(raw)
        if rm and instrs:
            rtype, target = rm.group(1).upper(), rm.group(2).strip()
            rows[-1] += f" {rtype} {target}"
            targets.append(target)
            if "SDA21" in rtype and "@sda21(r2)" not in instrs[-1]:
                instrs[-1] = f"{instrs[-1]} {target}@sda21(r2)".strip()
            elif "GPREL" in rtype and "$gp" not in instrs[-1]:
                instrs[-1] = f"{instrs[-1]} {target}($gp)".strip()
            elif target and target.lower() not in instrs[-1]:
                instrs[-1] = f"{instrs[-1]} {target.lower()}".strip()
            continue
        im = _OBJDUMP_INSN.match(raw)
        if im:
            body = im.group(1).split(";", 1)[0]
            body = re.sub(r"\s+(?://|@\s|#\s|!\s).*$", "", body).strip()
            body = re.sub(r"\s+<[^>]+>$", "", body).strip()
            if not body:
                continue
            rows.append(_norm_row(body))
            instrs.append(rows[-1].lower())

    if not found_name:
        available = [m.group(1) for ln in lines if (m := _OBJDUMP_FUNC.match(ln.strip()))]
        raise ProbeError(f"symbol {symbol!r} not found in objdump output (found: {available[:10]})")
    # Jump targets are already addresses here, so there are no labels to place.
    asm = CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text, rows)
    if any(_TABLE_JUMP.match(r) for r in rows):
        asm.uncompared = "a jump table"
    elif any(_UNNAMED_DATA.match(t) for t in targets):
        asm.uncompared = "a constant"
    if not found_name.endswith(".cold") and any(t.startswith((f"{found_name}.cold", ".text.unlikely")) for t in targets):
        if f"<{found_name}.cold>:" in asm_text:
            cold = extract_objdump_proc(asm_text, f"{found_name}.cold")
            asm.compare = [*rows, "-- cold", *(cold.compare or [])]
            asm.uncompared = asm.uncompared or cold.uncompared
        else:
            asm.uncompared = "a part of the function in another section"
    return asm


def extract_mwcc_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions from CodeWarrior PPC (`mwcceppc -S` or `-dis`) output."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []
    rows: list[str] = []
    labels: dict[str, int] = {}

    for raw in lines:
        stripped = raw.strip()
        fm = _MWCC_FUNC.match(stripped)
        if fm:
            cand = fm.group(1) or fm.group(2) or ""
            if in_proc and not cand.startswith("."):
                break
            if not in_proc and (_symbol_matches(cand, symbol) or symbol in cand):
                in_proc = True
                found_name = cand
                raw_block.append(raw)
            elif in_proc:
                labels[cand] = len(rows)
            continue
        if not in_proc:
            continue
        if stripped.startswith(".endfn") or stripped.startswith("Hunk:"):
            break
        raw_block.append(raw)
        dm = _MWCC_DIS_INSN.match(stripped)
        if dm:
            body = dm.group(1).split(";", 1)[0].strip()
        else:
            body = stripped.split("#", 1)[0].split(";", 1)[0].strip()
            if not body or body.startswith(".") or body.endswith(":"):
                if body.endswith(":"):
                    labels[body[:-1]] = len(rows)
                continue
        if not body:
            continue
        rows.append(_norm_row(body))
        instrs.append(rows[-1].lower())

    if not found_name:
        raise ProbeError(f"symbol {symbol!r} not found in MWCC assembly listing")
    uncompared = ""
    if any(_TABLE_JUMP.match(r) for r in rows):
        uncompared = "a jump table"
    elif any(n not in labels for r in rows for n in re.findall(r"(?<![\w$])@\d+", r)):
        uncompared = "a constant"
    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text, _compare_form(rows, labels), uncompared)


def _extract_by_parser(parser_name: str, asm_text: str, symbol: str) -> CompiledAsm:
    p = (parser_name or "gnu").lower()
    if p == "msvc":
        return extract_msvc_proc(asm_text, symbol)
    if p == "objdump":
        return extract_objdump_proc(asm_text, symbol)
    if p == "mwcc":
        return extract_mwcc_proc(asm_text, symbol)
    return extract_gnu_proc(asm_text, symbol)


def _find_disassembler(tc: tcm.Toolchain) -> list[str]:
    if tc.disassembler:
        return shlex.split(tc.disassembler, posix=(os.name != "nt"))
    if tc.arch == "mips":
        cands = ("llvm-objdump", "mipsel-linux-gnu-objdump", "mips-linux-gnu-objdump", "objdump")
    elif tc.arch == "arm":
        cands = ("llvm-objdump", "arm-none-eabi-objdump", "objdump")
    elif tc.arch == "arm64":
        cands = ("aarch64-linux-gnu-objdump", "llvm-objdump", "objdump")
    elif tc.arch == "sh4":
        cands = ("sh4-linux-gnu-objdump", "objdump")
    elif tc.arch == "m68k":
        cands = ("m68k-linux-gnu-objdump", "objdump")
    elif tc.arch == "x86":
        cands = ("i686-w64-mingw32-objdump", "llvm-objdump", "objdump")
    elif tc.arch == "ppc":
        cands = ("powerpc-eabi-objdump", "powerpc-linux-gnu-objdump", "llvm-objdump", "objdump")
    else:
        cands = ("llvm-objdump", "x86_64-linux-gnu-objdump", "objdump")
    for exe in cands:
        found = tcm.shutil.which(exe)
        if found:
            return [found]
    return []


def _objdump_extra_args(dis_cmd: list[str], tc: tcm.Toolchain) -> list[str]:
    if tc.arch not in ("x64", "x86"):
        return []
    exe_name = pathlib.Path(dis_cmd[-1]).name.lower() if dis_cmd else ""
    if "llvm-objdump" in exe_name:
        return ["--x86-asm-syntax=intel"]
    return ["-M", "intel"]


def _elf_data_rows(data: bytes) -> tuple[list[str], bool]:
    """The data sections of an ELF object with their relocations and symbols, and whether it holds exception tables."""
    wide, end = data[4] == 2, "<" if data[5] == 1 else ">"
    shoff, = struct.unpack_from(end + ("Q" if wide else "I"), data, 40 if wide else 32)
    shsize, count, names_at = struct.unpack_from(end + "3H", data, 58 if wide else 46)
    heads = [struct.unpack_from(end + ("2I4Q2I2Q" if wide else "10I"), data, shoff + i * shsize) for i in range(count)]

    def body(h: tuple[int, ...]) -> bytes:
        return b"" if h[1] == 8 else data[h[4]:h[4] + h[5]]     # 8: a section without contents

    def text(table: int, at: int) -> str:
        raw = body(heads[table])
        return raw[at:raw.index(b"\0", at)].decode("utf-8", "replace")

    names = [text(names_at, h[0]) for h in heads]
    kept = {i for i, h in enumerate(heads) if h[1] in (1, 8) and h[2] & 2 and not h[2] & 4}     # loaded, not code
    rows = [f"{names[i]} {heads[i][5]} {body(heads[i]).hex()}" for i in sorted(kept)]
    for h in heads:
        if h[1] == 2:       # symbols
            for at in range(0, h[5], h[9]):
                if wide:
                    name, _info, _other, home, value, _size = struct.unpack_from(end + "IBBHQQ", body(h), at)
                else:
                    name, value, _size, _info, _other, home = struct.unpack_from(end + "IIIBBH", body(h), at)
                if home in kept:
                    rows.append(f"{text(h[6], name)} = {names[home]}+{value}")
        elif h[1] in (4, 9) and h[7] in kept:       # relocations of a kept section
            symtab = heads[h[6]]
            for at in range(0, h[5], h[9]):
                entry = struct.unpack_from(end + ("Q" if wide else "I") * (h[9] // (8 if wide else 4)), body(h), at)
                sym = entry[1] >> (32 if wide else 8)
                sym_name, = struct.unpack_from(end + "I", body(symtab), sym * symtab[9])
                kind = entry[1] & (0xFFFFFFFF if wide else 0xFF)
                home, = struct.unpack_from(end + "H", body(symtab), sym * symtab[9] + (6 if wide else 14))
                label = text(symtab[6], sym_name) or (names[home] if home < count else str(home))
                rows.append(f"{names[h[7]]}+{entry[0]} {kind} {label} {entry[2:]}")
    return rows, any(re.match(r"^(?:extab|\.gcc_except_table)", n) for n in names)


def _add_object_data(asm: CompiledAsm, obj_path: pathlib.Path) -> CompiledAsm:
    """Complete a disassembly, which shows code only, with the data of the object file it was made from.

    Which bytes belong to this function is not worked out: when it needs any, all of the file's data is compared.
    """
    try:
        data = obj_path.read_bytes()
        if data[:4] != b"\x7fELF":
            if b".gcc_except" in data:
                asm.uncompared = "the exception tables"
            return asm
        rows, has_handlers = _elf_data_rows(data)
    except (OSError, struct.error, IndexError, ValueError, ZeroDivisionError):
        asm.uncompared = "the data of the object file"
        return asm
    if has_handlers or asm.uncompared in ("a jump table", "a constant"):
        asm.compare = [*(asm.compare or []), "-- data", *rows]
        asm.uncompared = ""
    return asm


def _compile_side(
    tc: tcm.Toolchain,
    source: str,
    flags: str,
    symbol: str,
    tag: str,
    work: pathlib.Path,
    lang: str = "",
) -> CompiledAsm:
    if lang == "c":
        ext = ".c"
    elif lang == "cpp":
        ext = ".cpp"
    elif tc.driver in ("ido", "agbcc"):
        ext = ".c"
    elif tc.driver in ("gcc", "clang") and not tc.compiler.lower().endswith(("++", "++.exe")):
        ext = ".c"
    else:
        ext = ".cpp"
    src_path = work / f"{tag}{ext}"
    asm_path = work / f"{tag}.asm"
    obj_path = work / f"{tag}.o" if tc.driver != "msvc" else work / f"{tag}.obj"
    src_path.write_text(source, encoding="utf-8", newline="\n")

    flag_tokens = list(tc.extra_flags) + validate_probe_flags(flags, tc.id, "flags")
    env = os.environ.copy()
    env.update(tc.env)
    wrap = list(tc.wrapper)
    run_kw: dict[str, Any] = {
        "cwd": str(work),
        "env": env,
        "capture_output": True,
        "text": True,
        "errors": "replace",
        "timeout": COMPILE_TIMEOUT,
    }
    preexec = _posix_rlimit_preexec(tc)
    if preexec is not None:
        run_kw["preexec_fn"] = preexec

    if tc.driver == "msvc":
        cl_dir = pathlib.Path(tc.compiler).parent
        extra_paths = [str(cl_dir), str(cl_dir.parent)]
        env["PATH"] = os.pathsep.join(extra_paths + ([env["PATH"]] if env.get("PATH") else []))
        if tc.include_dirs:
            prev = env.get("INCLUDE", "")
            # Always use Windows ';' separator so cl.exe works under wibo/Wine on Linux too
            env["INCLUDE"] = ";".join(list(tc.include_dirs) + ([prev] if prev else []))
        # Pass relative paths (cwd=work) so cl.exe under wibo/Wine on Linux never mistakes '/tmp/...' for a flag
        cmd = [
            *wrap, tc.compiler, "/nologo", "/c", "/FA",
            f"/Fa{asm_path.name}", f"/Fo{obj_path.name}",
            *flag_tokens,
            src_path.name,
        ]
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0 or not asm_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"MSVC compile failed for {tag} (exit {p.returncode}): {msg}")
        return extract_msvc_proc(asm_path.read_text(encoding="utf-8", errors="replace"), symbol)

    if tc.driver in ("gcc", "clang"):
        if tc.parser == "objdump":
            dis = _find_disassembler(tc)
            if dis:
                cmd = [*wrap, tc.compiler, "-c", *flag_tokens, "-o", obj_path.name, src_path.name]
                p = subprocess.run(cmd, **run_kw)
                if p.returncode != 0 or not obj_path.is_file():
                    msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
                    raise ProbeError(f"{tc.driver} compile failed for {tag} (exit {p.returncode}): {msg}")
                dargs = _objdump_extra_args(dis, tc)
                dp = subprocess.run([*dis, "-d", "-r", *dargs, obj_path.name], **run_kw)
                if dp.returncode != 0 or not dp.stdout.strip():
                    raise ProbeError(f"{tc.driver} disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
                return _add_object_data(extract_objdump_proc(dp.stdout, symbol), obj_path)
        cmd = [*wrap, tc.compiler, "-S", "-o", str(asm_path), *flag_tokens, str(src_path)]
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0 or not asm_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"{tc.driver} compile failed for {tag} (exit {p.returncode}): {msg}")
        return extract_gnu_proc(asm_path.read_text(encoding="utf-8", errors="replace"), symbol)

    if tc.driver == "mwcc":
        # CodeWarrior PPC / ARM: compile to ELF object + disassemble with configured objdump (or `-dis`)
        proc_flags = ["-proc", "gekko"] if (tc.arch == "ppc" and "-proc" not in flag_tokens) else []
        cmd = [*wrap, tc.compiler, "-c", *proc_flags, *flag_tokens, "-o", obj_path.name, src_path.name]
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0 or not obj_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"MWCC compile failed for {tag} (exit {p.returncode}): {msg}")
        dis = _find_disassembler(tc)
        if dis:
            dp = subprocess.run([*dis, "-d", "-r", obj_path.name], **run_kw)
            if dp.returncode == 0 and dp.stdout.strip():
                return _add_object_data(extract_objdump_proc(dp.stdout, symbol), obj_path)
        # Fallback: CodeWarrior built-in disassembler `-dis`
        dp = subprocess.run([*wrap, tc.compiler, "-dis", obj_path.name], **run_kw)
        if dp.returncode != 0:
            raise ProbeError(f"MWCC disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
        return _add_object_data(extract_mwcc_proc(dp.stdout, symbol), obj_path)

    if tc.driver == "agbcc":
        # GBA pret/agbcc (GCC 2.95 Thumb C compiler): optional cpp -> agbcc -> arm-none-eabi-as -> objdump
        in_file = src_path.name
        arm_gcc = tcm.shutil.which("arm-none-eabi-gcc")
        if arm_gcc:
            pre_path = work / f"{tag}.i"
            pp = subprocess.run([arm_gcc, "-E", "-nostdinc", "-P", src_path.name, "-o", pre_path.name], **run_kw)
            if pp.returncode == 0 and pre_path.is_file():
                in_file = pre_path.name
        cmd = [*wrap, tc.compiler, *flag_tokens, in_file, "-o", asm_path.name]
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0 or not asm_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"agbcc compile failed for {tag} (exit {p.returncode}): {msg}")
        arm_as = tcm.shutil.which("arm-none-eabi-as")
        dis = _find_disassembler(tc)
        if arm_as and dis:
            ap = subprocess.run([arm_as, "-mcpu=arm7tdmi", "-mthumb-interwork", asm_path.name, "-o", obj_path.name], **run_kw)
            if ap.returncode != 0 or not obj_path.is_file():
                msg = _sanitize_error((ap.stdout or "") + "\n" + (ap.stderr or ""), work)
                raise ProbeError(f"agbcc assemble failed for {tag} (exit {ap.returncode}): {msg}")
            dp = subprocess.run([*dis, "-d", "-r", obj_path.name], **run_kw)
            if dp.returncode != 0 or not dp.stdout.strip():
                raise ProbeError(f"agbcc disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
            return _add_object_data(extract_objdump_proc(dp.stdout, symbol), obj_path)
        return extract_gnu_proc(asm_path.read_text(encoding="utf-8", errors="replace"), symbol)

    if tc.driver == "ido":
        # SGI IDO 5.3 MIPS: compile `.c` -> `.o` then disassemble with objdump/llvm-objdump `-d -r`
        cmd = [*wrap, tc.compiler, "-c", *flag_tokens, "-o", obj_path.name, src_path.name]
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0 or not obj_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"IDO compile failed for {tag} (exit {p.returncode}): {msg}")
        dis = _find_disassembler(tc)
        if not dis:
            raise ProbeError("IDO driver requires objdump or llvm-objdump (set toolchain.disassembler or install binutils/llvm)")
        dp = subprocess.run([*dis, "-d", "-r", obj_path.name], **run_kw)
        if dp.returncode != 0 or not dp.stdout.strip():
            raise ProbeError(f"IDO disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
        return _add_object_data(extract_objdump_proc(dp.stdout, symbol), obj_path)

    if tc.driver == "command":
        if not tc.command_template:
            raise ProbeError(f"toolchain {tc.id!r} uses driver='command' without command_template")
        rendered = tc.command_template.format(
            compiler=tc.compiler,
            src=str(src_path),
            asm=str(asm_path),
            obj=str(obj_path),
            flags=" ".join(flag_tokens),
            symbol=symbol,
        )
        cmd = shlex.split(rendered, posix=(os.name != "nt"))
        p = subprocess.run(cmd, **run_kw)
        if p.returncode != 0:
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"command driver failed for {tag} (exit {p.returncode}): {msg}")
        text = asm_path.read_text(encoding="utf-8", errors="replace") if asm_path.is_file() else (p.stdout or "")
        asm = _extract_by_parser(tc.parser or "objdump", text, symbol)
        return _add_object_data(asm, obj_path) if (tc.parser or "objdump") in ("objdump", "mwcc") else asm

    raise ProbeError(f"unsupported toolchain driver {tc.driver!r}")


_MSVC_LABEL_REF = re.compile(r"\$[A-Za-z]+\d+@[A-Za-z0-9_@?$]+")


def _neutral_labels(instructions: list[str]) -> list[str]:
    """Rename MSVC `$LN12@fn` labels by first use, so an extra inlined call cannot fake a difference."""
    seen: dict[str, str] = {}
    return [_MSVC_LABEL_REF.sub(lambda m: seen.setdefault(m.group(0), f"$L{len(seen)}"), i) for i in instructions]


def _unsigned_bytes(rows: list[str]) -> list[str]:
    return [_BYTE_CONSTANT.sub(lambda m: m[1] + (str(int(m[2]) % 256) if -128 <= int(m[2]) <= 255 else m[2]), r) for r in rows]


def same_code(a_asm: CompiledAsm, b_asm: CompiledAsm) -> bool:
    """True only when two compiled functions are shown to be the same code.

    Compared, each in full:
    - the instructions, with stack offsets, the place every jump goes to, padding, and the case of names;
    - code of the function that is listed apart from it: catch blocks, exception filters, `__finally` blocks, cleanups, a
      GCC `.cold` part;
    - its tables: switch jump and index tables, and the exception tables (try blocks, catch types, filters, unwind data);
    - constants the compiler names itself: float constants, string literals (to the letter), and the like.

    Not compared:
    - the contents of data with a name of its own, such as a `static const` table. Only the reference to it is;
    - other functions, also those it calls or whose address it takes, in the same source or not;
    - names of labels and of locals on the stack, and numbers the compiler puts in names. These may differ;
    - the sign of a constant stored in one byte: MSVC prints `-1` for one source and `255` for another.

    False means "not shown to be the same", not "different". It is also the answer when a part listed above is not in the
    compiler's output (`CompiledAsm.uncompared` names it), or when an argument was not made from a compiler's output.
    """
    if a_asm.compare is None or b_asm.compare is None or a_asm.uncompared or b_asm.uncompared:
        return False
    return a_asm.compare == b_asm.compare or _unsigned_bytes(a_asm.compare) == _unsigned_bytes(b_asm.compare)


_same_code = same_code      # the name before it was public


@contextlib.contextmanager
def _time_limit(seconds: float):
    """Stop the block after `seconds`, where the system can: the farm's Linux workers, and any Linux or Mac main thread."""
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, frame):
        raise ProbeError(f"the conditions of probe.expect took longer than {seconds:g} seconds; use simpler patterns")

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def tells_apart(expect: dict[str, Any], a: CompiledAsm, b: CompiledAsm) -> bool:
    """Whether a test that passed for A and B fails with the two sides swapped.

    One that passes both ways ("A has a test instruction", when B has one too) only shows that A and B differ. A null
    result has no sides to tell apart."""
    return bool(expect.get("asm_same")) or not _eval_expect(expect, b, a)[0]


def _eval_expect(expect: dict[str, Any], a: CompiledAsm, b: CompiledAsm) -> tuple[bool, list[CheckResult]]:
    checks: list[CheckResult] = []
    a_text = "\n".join(a.instructions)
    b_text = "\n".join(b.instructions)
    asm_differs = a.instructions != b.instructions or a.full_text.strip() != b.full_text.strip()

    if expect.get("asm_same"):
        # Null result: the edit is measured to change nothing (label numbers and names of locals do not count).
        checks.append(CheckResult(
            "asm_same", same_code(a, b), f"A={len(a.instructions)} insns, B={len(b.instructions)} insns",
        ))
    elif expect.get("asm_differs", True):
        # Rows that read differently are no difference when they are shown to be the same code (label numbers, -1 for 255).
        passed = a.instructions != b.instructions and not same_code(a, b)
        if not passed and expect.get("allow_metadata_diff"):
            passed = asm_differs
        checks.append(CheckResult(
            "asm_differs",
            passed,
            f"A={len(a.instructions)} insns, B={len(b.instructions)} insns",
        ))

    def check_patterns(side_name: str, text: str, patterns: list[str], want_present: bool) -> None:
        for pat in patterns:
            rx = re.compile(pat, re.I | re.M)
            hit = bool(rx.search(text))
            ok = hit if want_present else (not hit)
            op = "contains" if want_present else "absent"
            checks.append(CheckResult(
                f"{side_name}_{op}:{pat}",
                ok,
                f"{'matched' if hit else 'not found'} in {side_name}",
            ))

    check_patterns("a", a_text, expect.get("a_contains") or [], True)
    check_patterns("a", a_text, expect.get("a_absent") or [], False)
    check_patterns("b", b_text, expect.get("b_contains") or [], True)
    check_patterns("b", b_text, expect.get("b_absent") or [], False)

    # Full-file assertions (for unwind / pdata / xdata / EH handler directives outside PROC body)
    check_patterns("a_file", a.full_text, expect.get("a_file_contains") or [], True)
    check_patterns("a_file", a.full_text, expect.get("a_file_absent") or [], False)
    check_patterns("b_file", b.full_text, expect.get("b_file_contains") or [], True)
    check_patterns("b_file", b.full_text, expect.get("b_file_absent") or [], False)

    # Pattern count comparisons (e.g. compare jump/store/instruction counts between A and B)
    for key, text, mode in (
        ("a_min_count", a_text, "min"),
        ("a_max_count", a_text, "max"),
        ("b_min_count", b_text, "min"),
        ("b_max_count", b_text, "max"),
    ):
        for pat, bound in (expect.get(key) or {}).items():
            n = len(re.findall(pat, text, re.I | re.M))
            ok = (n >= bound) if mode == "min" else (n <= bound)
            checks.append(CheckResult(f"{key}:{pat}", ok, f"count={n}, bound={bound}"))

    # Which side is shorter: a_insns_lt_b, a_insns_gt_b, b_insns_lt_a, b_insns_gt_a
    for key, want in expect.items():
        m = _LENGTHS.match(key)
        if m and want:
            n = {"a": len(a.instructions), "b": len(b.instructions)}
            left, right = n[m[1]], n[m[3]]
            checks.append(CheckResult(key, left < right if m[2] == "lt" else left > right, f"A={n['a']} insns, B={n['b']} insns"))

    # Relative pattern order assertion: a_order / b_order = [regex1, regex2, ...]
    for key, text in (("a_order", a_text), ("b_order", b_text)):
        seq = expect.get(key) or []
        if seq:
            pos = -1
            ok = True
            positions = []
            for pat in seq:
                m = re.search(pat, text[pos + 1:], re.I | re.M)
                if not m:
                    ok = False
                    positions.append(-1)
                    break
                pos = pos + 1 + m.start()
                positions.append(pos)
            checks.append(CheckResult(f"{key}", ok, f"offsets={positions}"))

    all_ok = all(c.passed for c in checks) and bool(checks)
    return all_ok, checks


def verify_probe(doc: dict[str, Any], registry: dict[str, tcm.Toolchain]) -> ProbeRun:
    """Validate, compile both A and B sides cleanly in a temp directory, and evaluate assertions."""
    validate_probe_doc(doc)
    pr = doc["probe"]
    tc_name = str(pr["toolchain"])
    tc = tcm.resolve_toolchain(tc_name, registry)
    if tc is None:
        return ProbeRun(
            ok=False,
            probe_id=doc["id"],
            title=doc["title"],
            toolchain=tc_name,
            compiler_version="",
            symbol=pr["symbol"],
            asm_differs=False,
            a_instructions=[],
            b_instructions=[],
            checks=[],
            error=f"toolchain {tc_name!r} not found (available: {sorted(registry)})",
        )

    src_a = str(pr["source_a"])
    src_b = str(pr.get("source_b") if pr.get("source_b") is not None else src_a)
    flags_a = str(pr["flags"]).strip()
    flags_b = str(pr.get("flags_b") or flags_a).strip()
    symbol = str(pr["symbol"]).strip()
    lang = str(pr.get("lang") or "").strip().lower()

    try:
        with tempfile.TemporaryDirectory(prefix="odl_probe_", ignore_cleanup_errors=True) as td:
            work = pathlib.Path(td)
            a_asm = _compile_side(tc, src_a, flags_a, symbol, "side_a", work, lang=lang)
            b_asm = _compile_side(tc, src_b, flags_b, symbol, "side_b", work, lang=lang)
    except ProbeError as e:
        return ProbeRun(
            ok=False,
            probe_id=doc["id"],
            title=doc["title"],
            toolchain=tc.id,
            compiler_version=tc.version,
            symbol=symbol,
            asm_differs=False,
            a_instructions=[],
            b_instructions=[],
            checks=[],
            error=str(e),
        )

    try:
        with _time_limit(EXPECT_SECONDS):
            all_ok, checks = _eval_expect(pr["expect"], a_asm, b_asm)
            apart = all_ok and tells_apart(pr["expect"], a_asm, b_asm)
    except ProbeError as e:
        return ProbeRun(ok=False, probe_id=doc["id"], title=doc["title"], toolchain=tc.id, compiler_version=tc.version, symbol=symbol,
                        asm_differs=(a_asm.instructions != b_asm.instructions), a_instructions=a_asm.instructions,
                        b_instructions=b_asm.instructions, checks=[], error=str(e), a_asm=a_asm, b_asm=b_asm)
    return ProbeRun(
        ok=all_ok,
        tells_apart=apart,
        probe_id=doc["id"],
        title=doc["title"],
        toolchain=tc.id,
        compiler_version=tc.version,
        symbol=symbol,
        asm_differs=(a_asm.instructions != b_asm.instructions),
        a_instructions=a_asm.instructions,
        b_instructions=b_asm.instructions,
        checks=checks,
        a_asm=a_asm,
        b_asm=b_asm,
    )


def compile_ab_preview(
    pr: dict[str, Any],
    registry: dict[str, tcm.Toolchain],
    *,
    max_source_bytes: int = 4096,
    max_instructions: int = 500,
) -> dict[str, Any]:
    """Compile a strictly sandboxed clean-room A/B snippet pair and return sanitized ASM lists."""
    import time as _time

    t0 = _time.monotonic()
    if not isinstance(pr, dict):
        raise ProbeError("playground probe must be a JSON object")
    validate_probe_sandbox(pr)
    src_a = str(pr.get("source_a") or "")
    src_b = str(pr.get("source_b") if pr.get("source_b") is not None else src_a)
    if not src_b.strip():
        src_b = src_a
    if len(src_a.encode("utf-8")) > max_source_bytes or len(src_b.encode("utf-8")) > max_source_bytes:
        raise ProbeError(f"playground source exceeds {max_source_bytes} bytes")

    tc_name = str(pr.get("toolchain") or "").strip()
    symbol = str(pr.get("symbol") or "probe_fn").strip()
    flags_a = str(pr.get("flags") or "").strip()
    flags_b = str(pr.get("flags_b") or flags_a).strip()
    lang = str(pr.get("lang") or "").strip().lower()

    tc = tcm.resolve_toolchain(tc_name, registry)
    if tc is None:
        return {
            "ok": False,
            "toolchain": tc_name,
            "driver": "",
            "compiler_version": "",
            "symbol": symbol,
            "asm_differs": False,
            "a_instructions": [],
            "b_instructions": [],
            "a_count": 0,
            "b_count": 0,
            "a_truncated": False,
            "b_truncated": False,
            "elapsed_ms": int((_time.monotonic() - t0) * 1000),
            "error": f"toolchain {tc_name!r} not installed on this worker",
        }

    try:
        with tempfile.TemporaryDirectory(prefix="odl_probe_", ignore_cleanup_errors=True) as td:
            work = pathlib.Path(td)
            a_asm = _compile_side(tc, src_a, flags_a, symbol, "side_a", work, lang=lang)
            if src_b == src_a and flags_b == flags_a:
                b_asm = a_asm
            else:
                b_asm = _compile_side(tc, src_b, flags_b, symbol, "side_b", work, lang=lang)
    except ProbeError as e:
        return {
            "ok": False,
            "toolchain": tc.id,
            "driver": tc.driver,
            "compiler_version": tc.version,
            "symbol": symbol,
            "asm_differs": False,
            "a_instructions": [],
            "b_instructions": [],
            "a_count": 0,
            "b_count": 0,
            "a_truncated": False,
            "b_truncated": False,
            "elapsed_ms": int((_time.monotonic() - t0) * 1000),
            "error": _sanitize_error(str(e)),
        }

    a_clean = [ln[:180] for ln in a_asm.instructions[:max_instructions]]
    b_clean = [ln[:180] for ln in b_asm.instructions[:max_instructions]]
    return {
        "ok": True,
        "toolchain": tc.id,
        "driver": tc.driver,
        "compiler_version": tc.version,
        "symbol": symbol,
        "asm_differs": (a_asm.instructions != b_asm.instructions),
        "asm_same": same_code(a_asm, b_asm),
        "a_instructions": a_clean,
        "b_instructions": b_clean,
        "a_count": len(a_asm.instructions),
        "b_count": len(b_asm.instructions),
        "a_truncated": len(a_asm.instructions) > max_instructions,
        "b_truncated": len(b_asm.instructions) > max_instructions,
        "elapsed_ms": int((_time.monotonic() - t0) * 1000),
        "error": "",
    }


def load_probe_files(target: str | pathlib.Path) -> list[pathlib.Path]:
    p = pathlib.Path(target)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted(p.rglob("*.json"))
    raise FileNotFoundError(f"probe path not found: {target}")
