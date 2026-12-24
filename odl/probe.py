"""Clean-room synthetic compiler probe schema, ASM extractor, and verifier.

A synthetic probe proves a compiler codegen rule using two tiny, self-contained, clean-room
C/C++ sources (or two flag sets on one source) compiled directly against the target compiler.
No copyrighted game binaries or listings are ever needed or allowed.
"""
from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import shlex
import subprocess
import tempfile
from typing import Any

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
    r"|Q(?:VMX128|fast_transcendentals|presched|nopresched))$"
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

    src_a = str(pr["source_a"])
    src_b = str(pr.get("source_b") if pr.get("source_b") is not None else src_a)
    flags_a = str(pr["flags"]).strip()
    flags_b = str(pr.get("flags_b") or flags_a).strip()

    if len(src_a.encode("utf-8")) > MAX_SOURCE_BYTES or len(src_b.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ProbeError(f"probe sources must be at most {MAX_SOURCE_BYTES} bytes each")
    if src_a.strip() == src_b.strip() and flags_a == flags_b:
        raise ProbeError("probe A and B must differ in either source or compiler flags")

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
        ("expect.summary", (pr.get("expect") or {}).get("summary")),
    ):
        try:
            guard.check_content(val, field)
        except guard.GuardRefusal as e:
            raise ProbeError(str(e)) from e

    expect = pr["expect"]
    if not isinstance(expect, dict):
        raise ProbeError("probe.expect must be an object")
    if expect.get("asm_same") and expect.get("asm_differs", True):
        raise ProbeError("expect.asm_same (measured null result) requires \"asm_differs\": false")
    return doc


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
        norm = re.sub(r"\s+", " ", code).strip().lower()
        norm = re.sub(r",\s*", ", ", norm)
        instrs.append(norm)

    if not found_name:
        available = [m.group(1) for ln in lines if (m := _MSVC_PROC.match(ln.strip()))]
        raise ProbeError(f"symbol {symbol!r} not found in MSVC /FA listing (found: {available[:10]})")

    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text)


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
        norm = re.sub(r"\s+", " ", code).strip().lower()
        norm = re.sub(r",\s*", ", ", norm)
        instrs.append(norm)

    if not found_name:
        raise ProbeError(f"symbol {symbol!r} not found in GNU/Clang assembly listing")

    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text)


def extract_objdump_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from GNU `objdump -d -r` or `llvm-objdump -d -r`."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []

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
            norm = re.sub(r"\s+", " ", body).strip().lower()
            norm = re.sub(r",\s*", ", ", norm)
            instrs.append(norm)

    if not found_name:
        available = [m.group(1) for ln in lines if (m := _OBJDUMP_FUNC.match(ln.strip()))]
        raise ProbeError(f"symbol {symbol!r} not found in objdump output (found: {available[:10]})")
    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text)


def extract_mwcc_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions from CodeWarrior PPC (`mwcceppc -S` or `-dis`) output."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = ""
    raw_block: list[str] = []
    instrs: list[str] = []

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
                continue
        if not body:
            continue
        norm = re.sub(r"\s+", " ", body).strip().lower()
        norm = re.sub(r",\s*", ", ", norm)
        instrs.append(norm)

    if not found_name:
        raise ProbeError(f"symbol {symbol!r} not found in MWCC assembly listing")
    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text)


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
                return extract_objdump_proc(dp.stdout, symbol)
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
                return extract_objdump_proc(dp.stdout, symbol)
        # Fallback: CodeWarrior built-in disassembler `-dis`
        dp = subprocess.run([*wrap, tc.compiler, "-dis", obj_path.name], **run_kw)
        if dp.returncode != 0:
            raise ProbeError(f"MWCC disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
        return extract_mwcc_proc(dp.stdout, symbol)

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
            return extract_objdump_proc(dp.stdout, symbol)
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
        return extract_objdump_proc(dp.stdout, symbol)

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
        return _extract_by_parser(tc.parser or "objdump", text, symbol)

    raise ProbeError(f"unsupported toolchain driver {tc.driver!r}")


_MSVC_LABEL_REF = re.compile(r"\$[A-Za-z]+\d+@[A-Za-z0-9_@?$]+")


def _neutral_labels(instructions: list[str]) -> list[str]:
    """Rename MSVC `$LN12@fn` labels by first use, so an extra inlined call cannot fake a difference."""
    seen: dict[str, str] = {}
    return [_MSVC_LABEL_REF.sub(lambda m: seen.setdefault(m.group(0), f"$L{len(seen)}"), i) for i in instructions]


def _eval_expect(expect: dict[str, Any], a: CompiledAsm, b: CompiledAsm) -> tuple[bool, list[CheckResult]]:
    checks: list[CheckResult] = []
    a_text = "\n".join(a.instructions)
    b_text = "\n".join(b.instructions)
    asm_differs = a.instructions != b.instructions or a.full_text.strip() != b.full_text.strip()

    if expect.get("asm_same"):
        # Null result: the edit is measured to change nothing (labels carry compiler-internal counters).
        na, nb = _neutral_labels(a.instructions), _neutral_labels(b.instructions)
        checks.append(CheckResult("asm_same", na == nb, f"A={len(na)} insns, B={len(nb)} insns"))
    elif expect.get("asm_differs", True):
        passed = a.instructions != b.instructions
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

    all_ok, checks = _eval_expect(pr["expect"], a_asm, b_asm)
    return ProbeRun(
        ok=all_ok,
        probe_id=doc["id"],
        title=doc["title"],
        toolchain=tc.id,
        compiler_version=tc.version,
        symbol=symbol,
        asm_differs=(a_asm.instructions != b_asm.instructions),
        a_instructions=a_asm.instructions,
        b_instructions=b_asm.instructions,
        checks=checks,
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
