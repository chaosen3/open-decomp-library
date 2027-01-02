"""Clean-room synthetic compiler probe schema, ASM extractor, and verifier.

A synthetic probe proves a compiler codegen rule using two tiny, self-contained, clean-room
C/C++ sources (or two flag sets on one source) compiled directly against the target compiler.
No copyrighted game binaries or listings are ever needed or allowed.
"""
from __future__ import annotations

import collections
import contextlib
import dataclasses
import json
import math
import os
import pathlib
import re
import shlex
import signal
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Iterable

from . import guard, isa as isam, matching as matchm, patterns, toolchains as tcm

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
_FORBIDDEN_DIRECTIVES = frozenset({"include_next", "import", "using", "embed", "line", "ident", "sccs"})
_SAFE_ANGLE_INCLUDE = re.compile(r"[ \t]*<([a-z0-9_]+\.h)>[ \t]*(?://.*|/\*(?:[^*]|\*(?!/))*\*/[ \t]*)?", re.I)
_FORBIDDEN_PRAGMAS = frozenset({"comment", "hdrstop", "hdrfile", "precompile_target", "start_map_region", "stop_map_region"})
#: For Visual C++, also for the Xbox 360. Its other pragmas could name a file, or do nothing for a listing.
_MSVC_SAFE_PRAGMAS = frozenset({
    "alloc_text", "auto_inline", "bitfield_order", "bss_seg", "check_stack", "code_seg", "conform", "const_seg", "data_seg", "detect_mismatch",
    "endregion", "execution_character_set", "fenv_access", "float_control", "fp_contract", "function", "init_seg", "inline_depth",
    "inline_recursion", "intrinsic", "loop", "message", "ms_struct", "omp", "once", "optimize", "pack", "pointers_to_members", "pop_macro",
    "push_macro", "region", "runtime_checks", "section", "stdc", "strict_gs_check", "vtordisp", "warning",
})
_SAFE_VENDOR_PRAGMAS = {
    "gcc": frozenset({"optimize", "push_options", "pop_options", "reset_options", "target", "diagnostic", "ivdep", "unroll", "visibility"}),
    "clang": frozenset({"optimize", "loop", "diagnostic", "fp", "attribute"}),
}
#: Words that let a source name a file, or ask whether one exists, wherever they stand (also inside a macro).
_FORBIDDEN_WORDS = re.compile(r"\b(?:include_alias|pch_preprocess|system_header|__has_include\w*|__has_embed|_Pragma|__pragma)\b|\.inc(?:bin|lude)\b", re.I)
#: Of these, the words that ## could put together from parts.
_PASTED_WORDS = ("include_alias", "pch_preprocess", "system_header", "__has_include", "__has_include_next", "__has_embed", "_pragma", "__pragma")
#: A character of the ordinary alphabet written as \\u005f or \\N{LOW LINE}.
_SPELLED_OUT = re.compile(r"\\(?:u00[0-9][0-9a-f]|U000000[0-9][0-9a-f]|[ux]\{|N\{)", re.I)
_LINE_PARTS = re.compile(r"[\r\n]|\*/|#|%:|[!-~]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")
_ASCII_WORD = re.compile(r"\w+", re.A)
#: Assembler directives that read a file, repeat text, or can put another directive together from parts.
_ASM_READS_FILE = re.compile(r"\.(?:incbin|include|macro|altmacro|irpc?|irepc?|rept?|mri)\b", re.I)
#: An inline assembly word that no `(` follows, but for the words that may stand between them.
_ASM_BLOCK = re.compile(r"\b(?:_?asm|__asm(?:__)?)\b(?!\s*(?:(?:(?:__)?volatile(?:__)?|(?:__)?inline(?:__)?|goto)\b\s*)*\()", re.ASCII)
_ASM_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"|/\*|\S')
_KNOWS_IMPORT = re.compile(r"[-/]+std[=:](?:c|gnu)\+\+(?!(?:98|03|0x|11|1y|14|1z|17)\b)", re.I)       # C++20 or newer
_FORBIDDEN_FLAG_CHARS = re.compile(r"[`$;&|><\r\n\\]|\.\.|/(?:etc|proc|dev|sys|root|home)\b", re.I)
_MSVC_SAFE_FLAG = re.compile(
    r"^/(?:O[12abdgipstwxy0-9-]+|G[RrFASLYXyw34567BdefhzZ]-?|Gs\d{0,7}|Zp(?:1|2|4|8|16)?|EH[ascr]+|M[DTL]d?|fp:(?:precise|fast|strict|except-?)"
    r"|arch:(?:IA32|SSE|SSE2|AVX|AVX2)|Zc:[a-zA-Z0-9_-]+|J|W[0-4]|Za|Ze|TP|TC|std:c\+\+1[47]|utf-8|favor:(?:blend|AMD64|INTEL64)"
    r"|Q(?:VMX128|fast_transcendentals|presched|nopresched|Ifist|Ifdiv-?))$"
)
_GNU_SAFE_FLAG = re.compile(
    r"^-(?:O[0123szg]|g0|std=[a-z0-9+]+|G[0-9]{0,3}"
    r"|m(?:thumb|arm|ips[1-4]|4(?:-single(?:-only)?|-nofpu)?|[23]|[lb]|680[0246]0|(?:no-)?short|32|rtd|regparm=[0-3]"
    r"|fpmath=(?:sse|387)|general-regs-only"
    r"|cpu=[a-z0-9_+-]+|arch=[a-z0-9_+-]+|tune=[a-z0-9_+-]+|abi=[a-z0-9]+|float-abi=[a-z]+|(?:no-)?omit-leaf-frame-pointer"
    r"|(?:no-)?(?:red-zone|abicalls|pic|pie|sse2?|avx2?|fma|long-calls|interwork)|branch-cost=[0-9]{1,2})"
    r"|f(?:no-)?(?:omit-frame-pointer|fast-math|reciprocal-math|strict-aliasing|pic|PIC|pie|PIE"
    r"|fp-contract=(?:fast|on|off)"
    r"|inline(?:-[a-z-]+)?|unroll-loops|if-conversion2?|optimize-sibling-calls|signed-char|unsigned-char"
    r"|exceptions|rtti|stack-protector(?:-[a-z]+)?|short-enums|common|tree-[a-z0-9-]+|reorder-blocks|function-sections"
    r"|math-errno|trapping-math|unsafe-math-optimizations|approx-func|ms-extensions|ms-compatibility|jump-tables|merge-all-constants"
    r"|schedule-insns2?|gcse|peephole2?))$"
)
_MWCC_SAFE_FLAG = re.compile(
    r"^-(?:O[0-4](?:,[ps])?|proc|fp|fp_contract|inline|ipa|use_lmw_stmw|sdata2?|sym|str|RTTI|Cpp_exceptions|enum|schedule|peephole|opt"
    r"|common|char|func_align)$"
)
_MWCC_SAFE_VAL = re.compile(
    r"^(?:gekko|broadway|750|generic|hard(?:ware)?|soft(?:ware)?|fmadd|on|off|none|all|min|int|file|function|program|signed|unsigned|[0-9]{1,3}"
    r"|(?:no)?(?:auto|deferred|smart)(?:,(?:no)?(?:auto|deferred|smart)){0,2}"
    r"|(?:no)?(?:reuse|pool|readonly)(?:,(?:no)?(?:reuse|pool|readonly)){0,2})$"
)
_IDO_SAFE_FLAG = re.compile(
    r"^-(?:O[0-3]?|g[0-3]?|mips[1-3]|32|G|Olimit|non_shared|KPIC|signed|unsigned|Xcpluscomm|X?fullwarn|Wab,-r4300_mul)$"
)
_AGBCC_SAFE_FLAG = re.compile(
    r"^-(?:O[0-2]?|g0|mthumb-interwork|mthumb|f(?:hex-asm|short-enums|signed-char|unsigned-char"
    r"|prologue-bugfix|(?:no-)?(?:omit-frame-pointer|peephole|unroll-loops|cse-follow-jumps|strength-reduce))|W[a-z-]+)$"
)
# Switches of bcc32 5.02. Left out: all that name a file, folder, macro, segment or program, or start the assembler.
_BORLAND_SAFE_FLAG = re.compile(
    r"^-(?:[3-6]|O(?:[12dxst]|-?[abcegilmpvzSTW])?|a(?:-|1|2|4|8|16)?|(?:[bdfkpvyNKAPG]|ff|vi|RT|x[dp]?)-?|fp|r[-d]?|p[crs]|A[TKU]"
    r"|V(?:[01FCacdeptv]|m[vpmsd])?|Jgd?x?|w(?:-|pro|-?[a-z]{3})?|t?W[MEC]?)$"
)
#: `#pragma option`, `hdrfile`, `inline` and others set such switches from the source, so only these are let through.
_BORLAND_SAFE_PRAGMA = frozenset({"pack", "warn", "argsused", "intrinsic", "saveregs", "message", "anon_struct"})
_SAFE_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_:~<>]{0,127}$")


def _next_word(text: str, at: int) -> tuple[str, int]:
    """The word after `at` on this line, past comments and everything else that is no word, and where it ends."""
    while at < len(text) and text[at] not in "\n#" and not text.startswith("%:", at):
        if text.startswith("/*", at):
            at = text.find("*/", at + 2) + 2
            if at < 2:
                break
        elif m := _ASCII_WORD.match(text, at):
            return m[0], m.end()
        else:
            at += 1
    return "", at


def _readings(src: str) -> list[str]:
    """The source in each way a compiler may read a line that ends in a backslash: not joined, joined, or (Borland C++)
    with a gap between the words; with spaces after the backslash or not; with a lone CR as a line end or not."""
    ends = (r"\\\r?\n", r"\\(?:\r\n?|\n)", r"\\[ \t\f\v]*\r?\n", r"\\[ \t\f\v]*(?:\r\n?|\n)")
    return list(dict.fromkeys((src, *(re.sub(end, gap, src) for end in ends for gap in ("", " ")))))


def _directives(src: str) -> list[tuple[str, str, int]]:
    """(word after a `#`, the reading it stands in, where it ends) for all that some compiler may take as a directive.

    Where a comment or a string starts depends on what came before, and the compilers do not agree on that. So this does
    not ask: a `#` counts if there is nothing but blanks between it and the last line end, or the last end of a comment."""
    found = []
    for text in _readings(src):
        first = True        # nothing on this line yet
        for m in _LINE_PARTS.finditer(text):
            if m[0] in ("#", "%:") and first:
                word, end = _next_word(text, m.end())
                if word:
                    found.append((word, text, end))
            first = m[0] in ("\r", "\n", "*/")
    return found


def _can_be_pasted(word: str, parts: set[str]) -> bool:
    """Whether ## can make `word` out of two or more of `parts`."""
    ends = {0}
    for at in range(1, len(word) + 1):
        if any(word[start:at] in parts for start in ends if at - start < len(word)):
            ends.add(at)
    return len(word) in ends


def validate_probe_source(src: str, field: str = "source") -> None:
    """Enforce standalone clean-room probe source restrictions: nothing in a source may name a file, but for the listed headers."""
    text = str(src or "")
    if len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ProbeError(f"{field} exceeds maximum {MAX_SOURCE_BYTES} bytes")
    if _CONTROL_CHARS.search(text):
        raise ProbeError(f"{field} contains a control character")
    if "??=" in text or "??/" in text:
        raise ProbeError(f"{field} contains a trigraph for '#' or a backslash; write the character itself")
    directives = _directives(text)
    for reading in _readings(text):
        if m := _FORBIDDEN_WORDS.search(reading):
            raise ProbeError(f"{field} may not contain {m[0]!r}, which can name a file"
                             + ("; write #pragma instead" if m[0].lower().endswith("pragma") else ""))
    defined = {_next_word(t, end)[0] for word, t, end in directives if word == "define"}
    if _SPELLED_OUT.search(text):
        raise ProbeError(f"{field} spells out an ordinary character by its number or name; write the character itself")
    if "##" in text or "%:%:" in text:
        parts = {w.lower() for reading in _readings(text) for w in _ASCII_WORD.findall(reading)}
        if made := next((w for w in _PASTED_WORDS if _can_be_pasted(w, parts)), ""):
            raise ProbeError(f"{field} has ## and the parts of {made!r}, which can name a file; rename one of the parts")
    for word, reading, end in directives:
        name = word.lower()
        rest = re.split(r"[\r\n]", reading[end:], maxsplit=1)[0]
        if name in _FORBIDDEN_DIRECTIVES:
            raise ProbeError(f"{field} contains a forbidden preprocessor directive (#{word})")
        if name[0].isdigit():       # GCC and CodeWarrior print lines of the file that such a line names
            raise ProbeError(f"{field} has a line that starts with '#{word}', which a compiler can read as a #line directive")
        if name == "pragma":
            first, at = _next_word(reading, end)
            second = _next_word(reading, at)[0].lower()
            safe = _SAFE_VENDOR_PRAGMAS.get(first.lower())
            if first in defined or first.lower() in _FORBIDDEN_PRAGMAS or (safe is not None and second not in safe):
                raise ProbeError(f"{field} contains a forbidden #pragma directive ({first} {second})".replace(" )", ")"))
        if name == "include":
            sm = _SAFE_ANGLE_INCLUDE.fullmatch(rest)
            if not sm or sm.group(1).lower() not in SAFE_SYSTEM_HEADERS:
                raise ProbeError(
                    f"{field} may only #include allowlisted standard/intrinsic headers "
                    f"({', '.join(sorted(SAFE_SYSTEM_HEADERS))}); got #include{rest.strip()[:40]!r}"
                )


def _refuse_asm_blocks(expanded: str) -> None:
    """Refuse `__asm { ... }` and `__asm ...` as Visual C++ has them. `expanded` is the source with its macros replaced.

    Clang has them for Windows and with -fms-extensions, and carries out the directives in them (`.include`) while it reads
    the source, so its output comes too late to be looked at. `__asm__("...")` is only copied into the listing."""
    if _ASM_BLOCK.search(expanded):
        raise ProbeError("the source has an __asm block, which can read a file with this compiler; write __asm__(\"...\")")


def _refuse_import(source: str, field: str = "source") -> None:
    """Refuse the word `import` of C++20. `import "x.h";` does not show the file, but the message says whether there is one.
    A macro may give the word or the name of the file, so what follows the word does not matter."""
    readings = _readings(source)
    parts = {w for t in readings for w in _ASCII_WORD.findall(t)} if "##" in source or "%:%:" in source else set()
    if _can_be_pasted("import", parts) or any(re.search(r"\bimport\b", t) for t in readings):
        raise ProbeError(f"{field} may not contain the word 'import' with C++20 or newer (in a comment as well): it can name a file")


def _asm_code_of(line: str) -> str:
    """The line without its `#` comment, if it ends in one. Only for x86, where `#` starts a comment anywhere but in a string.
    A line with a line marker (`# 1 "a.c" 1`) is left whole: the GNU assembler runs what follows it."""
    for m in _ASM_TOKENS.finditer(line):
        if m[0] == "#":
            return line[:m.start()] if re.match(r"#[ \t]*(?:[A-Za-z@%\"-]|$)", line[m.start():]) else line
        if m[0] in ('"', "\\", "'", "/*"):        # what follows may not be what it looks like
            break
    return line


def _refuse_asm_files(asm_text: str, arch: str = "") -> None:
    """Refuse compiler output that would make the assembler read a file. Inline assembly, section names and labels get
    into it as they are.

    The GNU assembler also takes a directive's name in quotes, and joins strings that follow each other. So a string may
    only stand where an operand does. Outside strings, `\\`, `'` and `/*` are refused: they could hide where one starts."""
    if m := _ASM_READS_FILE.search(asm_text):
        raise ProbeError(f"the assembler directive {m[0]!r} is not allowed in a probe")
    for line in re.split(r"[\r\n]", asm_text):
        if arch in ("x64", "x86"):
            line = _asm_code_of(line)
        if '"' not in line and "\\" not in line and "'" not in line and "/*" not in line:
            continue
        before = ""
        for m in _ASM_TOKENS.finditer(line):
            token = m[0]
            operand, label = before.isalnum() or before in tuple("_,(=*$+-"), line[m.end():m.end() + 1] == ":"
            if token in ('"', "\\", "'", "/*") or (len(token) > 1 and not (operand or label)):
                raise ProbeError(f"assembly with {token[:40]!r} in this place is not allowed in a probe: {line.strip()[:80]!r}")
            before = token[-1]


def validate_probe_flags(flags: str, toolchain: str, field: str = "flags") -> list[str]:
    """Strictly allowlist compiler flags per toolchain family to block plugin/path/output escapes."""
    raw = str(flags or "").strip()
    if not raw:
        raise ProbeError(f"{field} must not be empty")
    if len(raw) > MAX_FLAGS_LEN:
        raise ProbeError(f"{field} exceeds maximum {MAX_FLAGS_LEN} characters")
    if _FORBIDDEN_FLAG_CHARS.search(raw):
        raise ProbeError(f"{field} contains forbidden characters or path references")
    family = matchm.parse_toolchain(toolchain).family
    is_msvc = not family.startswith("clang") and bool(re.search(r"msvc|(?:^|/)v[cs]\d", (toolchain or "").lower()))      # x86/vc6 as well
    is_mwcc = "mwcc" in (toolchain or "").lower()
    is_ido = "ido" in (toolchain or "").lower()
    is_agbcc = "agbcc" in (toolchain or "").lower()
    is_borland = family == "borland"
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
            if not (_IDO_SAFE_FLAG.match(tok) or (prev == "-G" and re.fullmatch(r"[0-9]{1,3}", tok))
                    or (prev == "-Olimit" and re.fullmatch(r"[0-9]{1,5}", tok))):
                raise ProbeError(f"{field} rejected non-allowlisted IDO flag {tok!r}")
        elif is_agbcc:
            if not _AGBCC_SAFE_FLAG.match(tok):
                raise ProbeError(f"{field} rejected non-allowlisted agbcc flag {tok!r}")
        elif is_borland:
            if not _BORLAND_SAFE_FLAG.match(tok):
                raise ProbeError(f"{field} rejected non-allowlisted Borland C++ flag {tok!r}")
        else:
            if not (_GNU_SAFE_FLAG.match(tok) or (prev == "-G" and re.fullmatch(r"[0-9]{1,3}", tok))):
                if not family and (toolchain or "").strip():
                    # A name of one's own for a local compiler is allowed, and its options are held against those of GCC.
                    # Say so: the refusal below alone reads as if the compiler had been taken for GCC.
                    raise ProbeError(
                        f"{field} rejected {tok!r}: ODL does not know the compiler {str(toolchain)[:60]!r} and holds its options "
                        "against those of GCC and Clang. It knows Visual C++, Clang, GCC, MinGW, CodeWarrior, IDO, agbcc and "
                        "Borland C++. An assembler (MASM) is not supported."
                    )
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
    family = matchm.parse_toolchain(tc).family
    safe = {"borland": _BORLAND_SAFE_PRAGMA, "msvc": _MSVC_SAFE_PRAGMAS, "xenon": _MSVC_SAFE_PRAGMAS}.get(family)
    for side in ("source_a", "source_b") if safe else ():
        for word, text, end in _directives(str(pr.get(side) or "")):
            name = _next_word(text, end)[0] if word.lower() == "pragma" else "pack"
            if (name if family == "borland" else name.lower()) not in safe:
                raise ProbeError(f"probe.{side}: #pragma {name} is not allowed for " + (
                    "Borland C++; put compiler switches in the flags" if family == "borland" else f"Visual C++. Allowed: {', '.join(sorted(safe))}"))
    flags = validate_probe_flags(str(pr.get("flags") or ""), tc, "probe.flags")
    if pr.get("flags_b"):
        flags = flags + validate_probe_flags(str(pr.get("flags_b") or ""), tc, "probe.flags_b")
    for side in ("source_a", "source_b"):
        source = str(pr.get(side) or "")
        if any(_KNOWS_IMPORT.match(f) for f in flags):
            _refuse_import(source, f"probe.{side}")
        if family == "clang-msvc" and re.search(r"<\s*intrin\.h\s*>", source):
            raise ProbeError(f"probe.{side}: intrin.h needs the headers of Visual C++ with this compiler; use immintrin.h, or __asm__(\"...\")")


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
        # Cap CPU time (25s), max output file size (16 MB), open file descriptors (128), and memory where no emulator needs it
        native = getattr(tc, "driver", "") in ("gcc", "clang", "agbcc") and not tc.wrapper
        for lim, soft, hard in (
            *(((resource.RLIMIT_AS, 2 << 30, 2 << 30),) if native else ()),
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
_GNU_LABEL = re.compile(r"^(\"[^\"\\]+\"|[A-Za-z_.$][A-Za-z0-9_.$@]*):\s*(?:(?://|#|;).*)?$")
_GNU_COMMENT_AFTER_QUOTES = re.compile(r'((?:[^"]|"(?:[^"\\]|\\.)*")*?)\s[#@](?:\s.*)?$')
_GNU_SECTION = re.compile(r"^\.(?:(?:push)?section\s+(\"[^\"]*\"|[^\s,]+)(.*)|(text|data|bss|rodata)\b.*|(previous|popsection)\b.*)$")
# GNU objdump / llvm-objdump `-d -r` parser
_OBJDUMP_FUNC = re.compile(r"^[0-9a-fA-F]+\s+<(.+)>:\s*$")        # (<??R<lambda_0>@@QEBAHH@Z>: is one name)
_OBJDUMP_SECTION = re.compile(r"^Disassembly of section (.+):\s*$")
_OBJDUMP_INSN = re.compile(
    r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*|[0-9a-fA-F]{4}(?:\s+[0-9a-fA-F]{4})*|[0-9a-fA-F]{8})\s+([a-zA-Z_.].+?)\s*$"
)
# (GNU objdump names those of a 32-bit Windows object dir32, DISP32 and so on)
_OBJDUMP_RELOC = re.compile(r"^\s*[0-9a-fA-F]+:\s+((?:R|IMAGE_REL)_[A-Za-z0-9_]+|dir32(?:nb)?|rva32|secrel32|secidx|DISP(?:8|16|32))\s+(.+?)\s*$")
# CodeWarrior PowerPC (`mwcceppc -S` / `-dis`) parser
_MWCC_FUNC = re.compile(r"^(?:Hunk:\s+Kind=HUNK_GLOBAL_CODE\s+Name=\"([^\"]+)\"|([A-Za-z_.$][A-Za-z0-9_.$@]*):)\s*$")
_MWCC_DIS_INSN = re.compile(r"^[0-9a-fA-F]{8}:\s+[0-9a-fA-F]{8}\s+(.+?)\s*$")


class ProbeError(ValueError):
    """Raised when a synthetic probe JSON fails schema or clean-room validation."""

    ignored: tuple[str, ...] = ()       # on a failed compile: flags that matter and that the compiler dropped


@dataclasses.dataclass
class CompiledAsm:
    symbol: str
    instructions: list[str]
    raw_listing: str
    full_text: str
    compare: list[str] | None = None    # the rows `same_code` compares: the function, its handlers and their tables
    uncompared: str = ""                # a part that belongs to the function but is not in `compare`
    ignored: tuple[str, ...] = ()       # flags that matter and that the compiler dropped (see `_lost_flags`)
    # Of a disassembly only: the rows of the function itself in the form `compare` has, those of the other functions in the
    # file (what a call to one of them means), and the data of the file when these refer to data without a name.
    code: list[str] | None = None
    near: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    data: list[str] | None = None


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
    not_measured: str = ""            # why this run says nothing about the probe: neither a pass nor a failure (`ok` is False)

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
            "not_measured": self.not_measured,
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
    if p == w or p == "_" + w or p.startswith("@" + w + "@") or p.startswith("_" + w + "@") or re.fullmatch(re.escape(w) + r"@@\d+", p):
        return True     # (name@@16: __vectorcall)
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


def _itanium_path(name: str) -> tuple[list[str], bool] | None:
    """`["Box", "get"]` for `_ZN3Box3getEv`, and whether the function itself is a template. None: not read."""
    m = re.match(r"_?_Z(L?)(N[rVK]*[RO]?)?", name)
    if not m:
        return None
    at, path, args = m.end(), [], False

    def word(at: int) -> tuple[str, int] | None:
        d = re.compile(r"\d+").match(name, at)
        return (name[d.end():d.end() + int(d[0])], d.end() + int(d[0])) if d else None

    while at < len(name):
        if name[at] == "L":
            at += 1
        elif w := word(at):
            path.append(w[0])
            at, args = w[1], False
        elif name[at] == "I" and path:       # template arguments, up to their E
            depth, at, args = 1, at + 1, True
            while depth and at < len(name):
                if w := re.compile(r"L[a-z]n?\d+E").match(name, at):       # a number
                    at = w.end()
                    continue
                if w := word(at):
                    at = w[1]
                    continue
                depth += {"I": 1, "N": 1, "X": 1, "J": 1, "F": 1, "L": 1, "E": -1}.get(name[at], 0)
                at += 1
            if not m[2]:
                break
        elif m[2] and name[at] == "E":
            break
        elif m[2]:
            return None         # a constructor, an operator, a shortened name
        else:
            break
        if not m[2] and path and name[at:at + 1] != "I":
            break
    return (path, args) if path else None


def _codewarrior_path(name: str) -> tuple[list[str], bool] | None:
    """`["Box", "get"]` for CodeWarrior's `get__3BoxFv`, `["f"]` for `f__Fi`."""
    for cut in re.finditer(r"(?<=[^_])__(?=[FQ\d])", name):
        at, path = cut.end(), []
        if q := re.compile(r"Q(\d)").match(name, at):
            at = q.end()
        while d := re.compile(r"\d+").match(name, at):
            path.append(name[d.end():d.end() + int(d[0])])
            at = d.end() + int(d[0])
        if len(path) == (int(q[1]) if q else min(len(path), 1)) and re.compile(r"[CV]*F").match(name, at):
            own = name[:cut.start()]
            return [*path, re.sub(r"<.*>$", "", own)], own.endswith(">")
    return None


def _path_of(name: str) -> tuple[list[str], bool] | None:
    """The namespaces and classes a mangled function name stands in and its own name, and whether it is a template."""
    if name.startswith("?"):
        parts = name[1:].split("@@", 1)[0].split("@")
        if parts[0].startswith("?$"):       # (what follows are its arguments, and then perhaps a class)
            return [parts[0][2:]], True
        path, args = parts[::-1], False
    else:
        found = _itanium_path(name) or _codewarrior_path(name)
        if not found:
            return None
        path, args = found
    return [p for p in path if not re.match(r"\?A0x|_GLOBAL__N_|@unnamed@", p)], args


def _only(symbol: str, fits: list[str]) -> str:
    """The one of `fits`; the parts GCC and Clang split off a function (`f.cold`, `f.part.0`) do not count beside it."""
    fits = list(dict.fromkeys(fits))
    if len(fits) > 1:
        fits = [n for n in fits if not re.search(r"\.cold(?:\.\d+)?$", n)] or fits
        fits = [n for n in fits if not any(n.startswith(f"{o}.") for o in fits)]
    if len(fits) > 1:
        raise ProbeError(f"symbol {symbol!r} could be any of {len(fits)} functions here: {', '.join(fits[:10])}. "
                         "Give the full name of one of them as the symbol, or rename the others")
    return fits[0] if fits else ""


def _name_of(symbol: str, names: Iterable[str]) -> str:
    """The one of `names` that means `symbol`; "" for none. An exact name comes first, then a function outside every class
    and namespace, then one inside or a template, and a part of a name last: `f` is not taken for `_Z4halff`,
    `__real@3fc00000` or `Box::f` when there is an `f`. A handler is only meant by its full name.

    When several fit equally well, nobody can say which was meant, and it is a ProbeError that names them."""
    known = [n for n in names if n == symbol or not (_HANDLER.match(n) or _MSVC_FUNCLET.match(n))]
    if symbol in known:
        return symbol
    want = symbol.split("::")
    paths = {n: _path_of(n) for n in known}
    itanium = re.compile(rf"_?_Z(?:N\w*?)?(?<!\d){len(symbol)}{re.escape(symbol)}")
    return (_only(symbol, [n for n in known if (paths[n] == (want, False) if paths[n] else _symbol_matches(n, symbol))])
            or _only(symbol, [n for n in known if paths[n] and paths[n][0][-len(want):] == want or not paths[n] and itanium.match(n)])
            or _only(symbol, [n for n in known if symbol in n and not re.match(r"__(?:real|xmm|ymm|zmm)@|\?\?_C@", n)]))


def _neutral(rows: list[str], symbol: str) -> list[str]:
    """Rows without two names that say nothing about the code. The decorated name of the function itself has the types of
    the parameters in it, and stands in the names of its handlers and exception tables: `int` for `long` would seem to
    change those. The name of the source file stands in the name of the function that sets up global variables."""
    rows = [re.sub(r"side_[ab](?=\.c(?:pp)?\b)", "side", r) for r in rows]
    return [r.replace(symbol, "<itself>") for r in rows] if symbol.startswith("?") else rows


def _is_part_of(name: str, symbol: str) -> bool:
    """Whether the function `name` is a catch block, a filter or a cleanup of the function `symbol` (its full name)."""
    if m := _MSVC_FUNCLET.match(name):
        return symbol in (m.group(2), m.group(3))
    m = _CLANG_SEH_PART.match(name)
    return bool(m) and m.group(1).split("@@", 1)[0] == symbol.removeprefix("?").split("@@", 1)[0]


_NAME_TOKEN = re.compile(r"'[^']*'|[^\s,\[\]()+*:#'-]+")
_ROW_NAME = re.compile(r'"((?:[^"\\]|\\.)*)"|' + _NAME_TOKEN.pattern.replace("#'-", "#'\"-"))
# Inline assembly in a listing stands between #APP and #NO_APP. A label there starts no function.
_GNU_APP = re.compile(r"^(?:#|//|@|;)\s*(NO_)?APP$")
_MSVC_EQUATE = re.compile(r"^(\S+)\s*=\s*(-?\d+)$")
# The Xbox 360 compilers write a parameter as `stw r3,a$+4(r1)  ; 136 (88h)` and give its place in the comment only.
_XENON_HOME = re.compile(r"(?<![^\s,])([^\s,;()+]+\$)(?:\+([0-9a-f]+)(h?))?\(r\d+\)\s*;\s*(\d+) \([0-9a-f]+h\)", re.I)
_MSVC_COMPARED_DIRECTIVE = re.compile(r"^NPAD\b", re.I)
_MSVC_CODE_PART = re.compile(r"(?:'[^']*'|[^;'])*")     # up to a comment; a string may hold a semicolon
_MSVC_SEGMENT = re.compile(r"^(\S+)\s+(SEGMENT|ENDS)\b")
# The Xbox 360 compilers write only the name for what is no COMDAT.
_XENON_SECTION = re.compile(r"^\.(?:rdata|data|bss|code)$")
_MSVC_READ_ONLY = re.compile(r"^(?:CONST|[._]?rdata(?:\$\w*)?)(?: shared)?$", re.I)
_MSVC_ITEM = re.compile(r"^([^\s;]+)\s+((?:D[BDWQT]|REAL[48])\b.*)$")
# x64 names of a handler of `fn`: ?catch$0@?0??fn@@YAHH@Z@4HA, or fn$catch$0 for an extern "C" function.
_MSVC_FUNCLET = re.compile(r"^\?([A-Za-z_]+)\$\d+@\?(?:\d|[A-P]+@)\?(.+)@4HA$|^([^$]+)\$([A-Za-z_]+)\$\d+$")
_MSVC_PRIVATE = re.compile(r"^(?:\$|__\$?[A-Za-z]+\$)")     # $unwind$fn, $LN4@fn, $T123, __ehfuncinfo$fn
_MSVC_ANON_NAMESPACE = re.compile(r"\?A0x[0-9a-f]{1,8}\b", re.I)      # Clang writes no zeros in front
_GNU_COMPARED_DIRECTIVE = re.compile(
    r"^\.(?:[248]?byte|short|hword|half|word|long|quad|p2align|b?align|[us]leb128|string\w*|ascii|asciz|zero|skip|space|octa"
    r"|single|float|double|cfi_lsda|cfi_personality|personality\w*|handlerdata)\b"
)
_GNU_READ_ONLY = re.compile(r"\.rodata\b|\.rdata\b|\.data\.rel\.ro\b|\b__const\b")
_GNU_LOCAL = re.compile(r"^(?:\.L|\$L|\$ehgcr_|GCC_except_table)")
_MEM_OPERAND = re.compile(r"(?:(?<![^\s,:])(-?\d+))?\[([\w*+-]+)\]")
# A jump whose target comes from a table, as the disassemblers print it. A return is not one.
_TABLE_JUMP = re.compile(
    r"^(?:bctr\b|jr\s+(?!\$?(?:ra|31)\b)|(?:notrack\s+)?jmp\s+(?:\*|\w+ ptr\b|\[|%?(?:r[a-z0-9]{1,3}|e(?:[abcd]x|[sd]i|bp))$|%?pc@|@)|braf\b|br\s+x\d"
    r"|(?:mov|ldr|add)\S*\s+pc,|tb[bh]\b)",
    re.I,
)
_QUOTED = re.compile(r"""('[^']*(?:'|$)|"(?:\\.|[^"\\])*(?:"|\\?$))""")
_UNNAMED_DATA = re.compile(r"^(?:@\d+|\.(?!text)|\$?L[A-Z]*\d)")      # @15, .rodata+0x10, .LC0
# Clang's names for catch blocks, cleanups, filters and __finally blocks
_HANDLER = re.compile(r"^\?(?:catch|dtor|filt|fin)\$\d+@")
# ... the last two for `fn`: ?filt$0@0@fn@@
_CLANG_SEH_PART = re.compile(r"^\?(?:filt|fin)\$\d+@0@(.+)$")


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


#: The same for two bytes, but only of instructions that have a single form for it: `cmp` and `add` also have a short one
#: for a small number, so there -1 and 65535 need not be the same bytes.
_WORD_CONSTANT = re.compile(r"^((?:mov|test)\s+(?:word ptr\s[^,]+|[abcd]x|[sd]i|[sb]p|r(?:8|9|1[0-5])w)\s*,\s*)(-?\d{1,5})$", re.I)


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
    gaps: dict[int, str] = dataclasses.field(default_factory=dict, compare=False)      # zeros and padding before a row


def _msvc_blocks(lines: list[str]) -> list[_Block]:
    out: list[_Block] = []
    cur: _Block | None = None
    in_proc = False
    segment = ""
    equates: dict[str, str] = {}
    listed: set[str] = set()
    for raw in lines:
        m = _MSVC_CODE_PART.match(raw)
        end = m.end() if m else 0
        code = (raw if raw[end:end + 1] == "'" else raw[:end]).strip()
        if not code:
            continue
        if in_proc and cur and (m := _XENON_HOME.search(raw)) and m[1] not in listed:
            value = str(int(m[4]) - int(m[2] or "0", 16 if m[3] else 10))
            cur.equates[m[1]] = value if cur.equates.get(m[1], value) == value else ""
        if m := _MSVC_PROC.match(code):
            cur, in_proc = _Block(m.group(1), segment, True, equates=equates), True
            out.append(cur)
            equates, listed = {}, set(equates)
        elif _MSVC_ENDP.match(code):
            in_proc = False     # the Xbox 360 compilers write handler code after it, so the block stays open
        elif m := _MSVC_SEGMENT.match(code):
            # x86 puts handler code of another segment inside the function.
            if not in_proc:
                cur, segment = None, m.group(1) if m.group(2) == "SEGMENT" else ""
        elif not in_proc and _XENON_SECTION.match(code):
            cur, segment = None, f"{code} shared"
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
            if not in_proc and code.upper().startswith("ORG"):
                cur.gaps[len(cur.rows)] = f"{cur.gaps.get(len(cur.rows), '')} {_norm_row(code)}".strip()
            elif not in_proc and not code.upper().startswith("ALIGN"):
                cur = None
        elif cur.is_code and ("=" not in code or re.match(r"^[a-z]+\s+", code, re.I)):
            cur.rows.append(_outside_quotes(_norm_row, code))
    return out


def _msvc_compare(lines: list[str], symbol: str) -> tuple[list[str], str]:
    """The rows of function `symbol` (its full name) and of all that belongs to it, and what could not be compared.

    x64 writes a catch block, an exception filter and a cleanup as functions of their own, and every target describes
    them in tables. Those are found by name and by following references, so that each name can be replaced by its place.
    A constant with a name of its own keeps that name, and its contents follow. The first value of a variable is no part of
    the code that uses it.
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
    constants: set[str] = set()

    def follow(name: str) -> None:
        """Compare the contents of `name` too, if it is a constant. The Xbox 360 compilers reach one constant of a section
        through the address of another, so there all of that section counts."""
        home = next((b.segment for b in named[name] if not b.is_code and _MSVC_READ_ONLY.match(b.segment)), "")
        for n in ([n for n, bs in named.items() if bs[0].segment == home] if home.endswith("shared") else [name] if home else []):
            if n not in constants and n not in place:
                constants.add(n)
                queue.extend(named[n])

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
        if found:
            follow(name)
        return _MSVC_ANON_NAMESPACE.sub("?A0x", token)

    out: list[str] = []
    for b in queue:     # grows while references are followed
        kind = _MSVC_FUNCLET.match(b.name)
        rows = b.rows
        if b.name in constants:
            out.append("-- constant " + ("" if _MSVC_PRIVATE.match(b.name) else _MSVC_ANON_NAMESPACE.sub("?A0x", b.name)))
            rows = [r for i, row in enumerate([*rows, ""]) for r in (b.gaps.get(i), row) if r]
        else:
            out.append(f"-- {kind.group(1) or kind.group(4) if kind else 'code' if b.is_code else 'data'}")
        rows = [_NAME_TOKEN.sub(lambda m: resolve(b, m.group(0)), r) for r in rows]
        out += [_outside_quotes(lambda text: _MEM_OPERAND.sub(_fold_mem, text), r) for r in rows]
    return out, f"`{missing[0]}`" if missing else ""


_OLD_REAL = re.compile(r"__real@([48])@([0-9a-f]{4})([0-9a-f]{16})(?![0-9a-z])", re.I)
_OLD_STATIC = re.compile(r"(?<![\w$@?])_(?=\?[\w$]+@\?(?:\d|[A-P]+@)\?\?)")


def _new_real(m: re.Match[str]) -> str:
    """The later name of a Visual C++ 6.0 constant. Its old name is the size and the value as an 80-bit number."""
    size, top, mantissa = int(m[1]), int(m[2], 16), int(m[3], 16)
    exponent = top & 0x7FFF
    try:
        value = math.inf if exponent == 0x7FFF and not mantissa << 1 & (1 << 64) - 1 else math.ldexp(mantissa, exponent - 16383 - 63)
        raw = struct.pack(">f" if size == 4 else ">d", -value if top & 0x8000 else value)
    except OverflowError:       # not a number of this size: leave it as it is
        return m[0]
    return "__real@" + raw.hex()


def _new_spelling(asm_text: str) -> str:
    """An old listing with the names later compilers use for the same things, so that one rule can be read on both.

    `__real@4@3fff8000000000000000` is `__real@3f800000`, a local static `_?s@?1??f@@4HA` is `?s@?1??f@@4HA`,
    `fs:__except_list` is `fs:0`, and x86 code has `OFFSET x` for `OFFSET FLAT:x`. Each name still stands for one thing
    only: a float and a double constant, or two statics, keep different names."""
    text = _OLD_STATIC.sub("", _OLD_REAL.sub(_new_real, asm_text)).replace("fs:__except_list", "fs:0")
    if "OFFSET FLAT:" in text and re.search(r"^\s*\.[3-6]86P?\s*$", text, re.M):      # (x64 compilers still write FLAT)
        text = text.replace("OFFSET FLAT:", "OFFSET ")
    return text


def extract_msvc_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from an MSVC `/FA` listing."""
    asm_text = _new_spelling(asm_text)
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    available = [m.group(1) for ln in lines if (m := _MSVC_PROC.match(ln.strip()))]
    found_name = _name_of(symbol, available)
    raw_block: list[str] = []
    instrs: list[str] = []

    for raw in lines:
        stripped = raw.strip()
        if not in_proc:
            m = _MSVC_PROC.match(stripped)
            if m and m.group(1) == found_name:
                in_proc = True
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
        raise ProbeError(f"symbol {symbol!r} not found in MSVC /FA listing (found: {available[:10]})")

    return CompiledAsm(found_name, instrs, "\n".join(raw_block), asm_text, *_msvc_compare(lines, found_name))


def _gnu_compare(lines: list[str], symbol: str) -> tuple[list[str], str]:
    """As `_msvc_compare`, for a GCC/Clang `-S` listing: the function, its `.cold` part, and the constants and unnamed data they refer to."""
    constants: set[str] = set()     # with a name of their own
    parts: dict[str, tuple[list[str], dict[str, int]]] = {}     # by first label: rows, and the labels among them
    values: dict[str, str] = {}     # of names that stand for a number: .set .Lf$parent_frame_offset, 32
    section, cur, in_code, app = "", None, False, False
    for raw in lines:
        code = raw.strip()
        if m := _GNU_APP.match(code):
            app = not m[1]
        if '"' not in code:
            code = re.sub(r"(?:^|\s+)[#@](?:\s.*|$)", "", code.split("//", 1)[0]).strip()      # @: ARM
        elif m := _GNU_COMMENT_AFTER_QUOTES.match(code):
            code = m[1].strip()
        if m := re.match(r'(?:\.set\s+)?"?(\.L[^"\s,=]+)"?\s*[,=]\s*(-?\w+)$', code):        # .Lx = 32 since LLVM 21
            values[m[1]] = m[2]
        m = _GNU_LABEL.match(code)
        if m and not (app and in_code):
            name = m.group(1).strip('"')
            local = bool(_GNU_LOCAL.match(name)) or name.startswith(".")
            pooled = not in_code and re.search(r"\.str|\.cst|literal", section)      # one item each
            if cur is None or pooled or not local or name.startswith("GCC_except_table"):
                cur, in_code = parts.setdefault(name, ([], {})), not local
            if not local and _GNU_READ_ONLY.search(section):
                constants.add(name)
            cur[1][name] = len(cur[0])
        elif re.match(r"^\.(?:section|text|data|bss|rodata|previous|popsection)\b", code):
            section = code
            if not in_code:
                cur = None      # a jump table in another section may stand inside the function
        elif code.startswith((".cfi_endproc", ".size ", ".seh_endproc")):
            cur, in_code = None, False
        elif cur is not None and code and (not code.startswith(".") or _GNU_COMPARED_DIRECTIVE.match(code)):
            cur[0].append(_outside_quotes(_norm_row, code))

    queue = [n for n in parts if n == symbol or re.fullmatch(re.escape(symbol) + r"\.cold(?:\.\d+)?", n)]
    # (for Windows: also the handlers, and the exception tables $cppxdata$fn, $handlerMap$0$fn and so on)
    queue += [n for n in parts if _is_part_of(n, symbol) or re.fullmatch(r"\$[A-Za-z]\w*\$(?:\d+\$)?" + re.escape(symbol), n)]
    owner = {label: name for name, (_rows, labels) in parts.items() for label in labels}
    missing: list[str] = []

    def resolve(m: re.Match[str]) -> str:
        token = m.group(0)
        quoted = m.group(1)
        name, at, rest = (quoted, "", "") if quoted is not None else token.partition("@")
        home = owner.get(name)
        if home is None and name.lstrip("$") in values:
            return values[name.lstrip("$")] + at + rest
        if name in constants:       # it keeps its name, and its contents follow
            if home not in queue:
                queue.append(home)
            return token
        if home is None or not (_GNU_LOCAL.match(name) or name.startswith(".") or _HANDLER.match(name) or home in queue):
            if _GNU_LOCAL.match(name) or name.startswith(symbol + ".cold"):
                missing.append(name)
            return token
        if home not in queue:
            queue.append(home)
        return f"@{queue.index(home)}.{parts[home][1][name]}{at}{rest}"

    out: list[str] = []
    for name in queue:      # grows while references are followed
        out.append(f"-- constant {name}" if name in constants else "-- part")
        out += [r if re.match(r"\.(?:ascii|asciz|string)", r) else _MSVC_ANON_NAMESPACE.sub("?A0x", _ROW_NAME.sub(resolve, r)) for r in parts[name][0]]
    return _neutral(out, symbol), f"`{missing[0]}`" if missing else ""


def _gnu_functions(lines: list[str]) -> tuple[list[str], list[str]]:
    """The labels of a GCC/Clang `-S` listing that stand in a section with code: those outside inline assembly, and the others."""
    out: list[str] = []
    inline: list[str] = []
    code, before, stack, app = True, True, [], False
    for raw in lines:
        line = raw.strip()
        if m := _GNU_APP.match(line):
            app = not m[1]
        elif m := _GNU_SECTION.match(line):
            now = code
            if line.startswith(".pushsection"):
                stack.append(code)
            if m[4]:
                code = before if m[4] == "previous" or not stack else stack.pop()
            else:
                name, more = (m[3] or m[1].strip('"')).lower(), m[2] or ""      # Mach-O: __TEXT,__text,regular,...
                flags = re.match(r'\s*,\s*"([^"]*)"', more)
                code = "__text" in more if name.startswith("__") else "text" in name or bool(flags and "x" in flags[1])
            before = now
        elif code and (m := _GNU_LABEL.match(line)):
            (inline if app else out).append(m[1].strip('"'))
    return out, inline


def extract_gnu_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from a GCC/Clang `-S` listing."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    raw_block: list[str] = []
    instrs: list[str] = []
    outside, inline = _gnu_functions(lines)
    found_name = _name_of(symbol, outside) or _name_of(symbol, inline)
    if not found_name:      # inline assembly may leave the section another one than the listing shows
        found_name = _name_of(symbol, [m[1].strip('"') for ln in lines if (m := _GNU_LABEL.match(ln.strip()))])
    app = False

    for raw in lines:
        stripped = raw.strip()
        if m := _GNU_APP.match(stripped):
            app = not m[1]
            continue
        if not in_proc:
            m = _GNU_LABEL.match(stripped)
            if m and found_name and m.group(1).strip('"') == found_name:
                in_proc = True
                raw_block.append(raw)
            continue

        if stripped.startswith((".cfi_endproc", ".size ", ".seh_endproc")):
            raw_block.append(raw)
            break
        if _GNU_LABEL.match(stripped) and not app and not stripped.startswith((".", '".', "$")):      # $ehgcr_0_1: a place in a function with handlers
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


# In the compared rows of a disassembly: a place in another function of the file, `call <<_ZL2f1i>>`.
_NEAR = re.compile(r"<<(.+?)>>(?!>)")
_OBJDUMP_PLACE = re.compile(r"^(.*?[\s,])(?:0x)?([0-9a-f]+)\s+<(.+?)(?:\+0x([0-9a-f]+))?>$", re.I)
# Relocations of a field that counts from its own place. What such an instruction shows is that place, until it is linked.
_PC_RELATIVE = re.compile(r"PC\d|PCREL|PLT|REL(?:32|24|14)|CALL|JUMP|BR\d|DISP|WPN|IND12W|PREL_LO", re.I)
_PAGE_RELATIVE = re.compile(r"PG_HI21")
_PADDING_ROW = re.compile(r"^(?:(?:data16 |cs )*nop[wl]?\b.*|xchg ax, ax|int3|udf #0x0|udf #0|\.(?:long|word|short|byte) (?:0x)?0+)$", re.I)
_NO_WAY_ON = re.compile(r"^(?:ret[nq]?\b|jmp\b|ud2\b|b(?:\.n)?(?=\s)|br\b|blr\b|bctr\b|bx lr\b|rfi\b)", re.I)


@dataclasses.dataclass
class _Disassembled:
    """A function of a disassembly: an address, the text shown, and the relocations for each instruction."""

    name: str
    start: int
    section: int
    raw: list[str] = dataclasses.field(default_factory=list)
    insns: list[tuple[int, str, list[tuple[int, str, str]]]] = dataclasses.field(default_factory=list)
    end: int = 1 << 64
    rip: dict[int, str] = dataclasses.field(default_factory=dict)       # the place `[rip + 0x9]` means, by instruction


def _disassembled(lines: list[str], inside: set[str]) -> tuple[list[_Disassembled], list[str]]:
    """The functions of a disassembly in their order, and the names of its sections by number."""
    out: list[_Disassembled] = []
    sections: list[str] = [""]
    open_ = False
    for raw in lines:
        line = raw.strip()
        if m := _OBJDUMP_SECTION.match(line):
            sections.append(m[1])
            open_ = False
        elif m := _OBJDUMP_FUNC.match(line):
            if not (open_ and (m[1].startswith("$") or m[1] in inside)):       # $ehgcr_0_1: a place in a function with handlers
                at = int(line.split(None, 1)[0], 16)
                if out and out[-1].section == len(sections) - 1:
                    out[-1].end = at if at >= out[-1].start else out[-1].end
                out.append(_Disassembled(m[1], at, len(sections) - 1))
                open_ = True
            out[-1].raw.append(raw)
        elif open_ and line:
            out[-1].raw.append(raw)
            if (m := _OBJDUMP_RELOC.match(raw)) and out[-1].insns:
                out[-1].insns[-1][2].append((int(line.split(":", 1)[0], 16), m[1].upper(), m[2].strip()))
            elif not m and (m := _OBJDUMP_INSN.match(raw)):
                body = m[1].split(";", 1)[0]
                body = re.sub(r"\s+(?://|@\s|#\s|!\s).*$", "", body).strip()
                if re.sub(r"\s+<.+>$", "", body).strip():
                    if "[rip" in body and (place := re.search(r"#\s+(?:0x)?[0-9a-f]+ <(.+)>\s*$", m[1])):
                        out[-1].rip[len(out[-1].insns)] = place[1]
                    out[-1].insns.append((int(line.split(":", 1)[0], 16), body, []))
    return out, sections


def _code_rows(f: _Disassembled, functions: list[_Disassembled], sections: list[str], size: int) -> tuple[list[str], dict[int, str], str]:
    """The rows of `f` so that equal rows mean equal code wherever the function stands in its section: a place in it counts
    from its start, one in another function has that function's name, and what fills the room after it is left out.

    Also the names of the functions that instructions without a name of their own refer to, by the number of the
    instruction, and what could not be told."""
    def home(section: int, at: int) -> str:
        """The function that holds an address, and the place in it."""
        g = next((g for g in functions if g.section == section and g.start <= at < g.end), None)
        return "" if g is None else g.name + (f"+{at - g.start:#x}" if at > g.start else "")

    rows: list[str] = []
    near: dict[int, str] = {}
    unknown = ""
    reached = {0}
    for i, (at, body, relocs) in enumerate(f.insns):
        m = _OBJDUMP_PLACE.match(body)
        following = f.insns[i + 1][0] if i + 1 < len(f.insns) else f.end
        if m is None:
            row = re.sub(r"\s+<.+>$", "", body)
            to = f.rip.get(i, "")
            if to and not relocs and to.split("+0x")[0] != f.name and any(g.name == to.split("+0x")[0] for g in functions):
                near[i] = to
                row = re.sub(r"\[rip[^\]]*\]", lambda _m, to=to: f"[rip <<{to}>>]", row)
        elif any(_PAGE_RELATIVE.search(kind) for _at, kind, _to in relocs):
            row = m[1].rstrip(" ,")
        elif relocs and not any(_PC_RELATIVE.search(kind) for _at, kind, _to in relocs):
            row = m[1] + m[2]
            if any(to in sections for _at, _kind, to in relocs) and m[3] != f.name:      # MIPS `jal` to a static function
                near[i] = m[3] + (f"+0x{m[4]}" if m[4] else "")
                row = f"{m[1]}<<{near[i]}>>"
        else:
            place = int(m[2], 16)
            if relocs or f.start <= place < f.end:
                row = f"{m[1]}@{place - f.start:+#x}"
                if not relocs:
                    reached.add(place - f.start)
            elif any(g.name == m[3] for g in functions):
                near[i] = m[3] + (f"+0x{m[4]}" if m[4] else "")
                row = f"{m[1]}<<{near[i]}>>"
            else:
                row = m[1] + m[2]
        row = _norm_row(row)
        for where, kind, to in relocs:
            to = _MSVC_ANON_NAMESPACE.sub("?A0x", to)
            s = re.match(r"^(.+?)([+-]0x[0-9a-f]+)?$", to)
            homes = [n for n, name in enumerate(sections) if n and s and name == s[1]]
            if homes and not (m and i in near):       # a place in a section of code: what stands there?
                place = int(s[2] or "0", 16) + (following - where if re.fullmatch(r"R_X86_64_(?:PC|PLT)32", kind) else 0)
                name = home(homes[0], place) if len(homes) == 1 else ""
                if len(homes) > 1:
                    unknown = "the address of a function"
                elif name:
                    near[i] = name
                    to = f"<<{name}>>" if name.split("+0x")[0] != f.name else f"@{place - f.start:+#x}"
            row += f" {kind} {to}"
        rows.append(row)

    offsets = [at - f.start for at, _body, _relocs in f.insns]
    last = len(rows)
    while last and not f.insns[last - 1][2] and _PADDING_ROW.match(rows[last - 1]) and offsets[last - 1] not in reached - {0}:
        if size and offsets[last - 1] < size:
            break
        last -= 1
    if not size and last < len(rows) and not (f.end < 1 << 64 and last and _NO_WAY_ON.match(rows[last - 1])):
        last = len(rows)        # nobody says where it ends, and it may go on into these
    return rows[:last], near, unknown


def extract_objdump_proc(asm_text: str, symbol: str, labels: Iterable[str] = (), sizes: dict[str, int] | None = None) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from GNU `objdump -d -r` or `llvm-objdump -d -r`.

    The disassembly does not tell a label in inline assembly from the next function; `labels` are the known ones. Nor does it
    tell the end of a function from what fills the room after it; `sizes` are the known sizes of functions."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    names = [m.group(1) for ln in lines if (m := _OBJDUMP_FUNC.match(ln.strip()))]
    inside = set(labels)
    found_name = _name_of(symbol, [n for n in names if n not in inside]) or _name_of(symbol, names)
    if not found_name:
        raise ProbeError(f"symbol {symbol!r} not found in objdump output (found: {names[:10]})")
    functions, sections = _disassembled(lines, inside - {found_name})
    f = next(g for g in functions if g.name == found_name)
    rows, near, unknown = _code_rows(f, functions, sections, (sizes or {}).get(found_name, 0))

    instrs: list[str] = []
    for i, (_at, body, relocs) in enumerate(f.insns):
        text = _norm_row(re.sub(r"\s+<.+>$", "", body)).lower()
        for _at, rtype, to in relocs:
            target = _MSVC_ANON_NAMESPACE.sub("?A0x", to)
            if "SDA21" in rtype and "@sda21(r2)" not in text:
                text = f"{text} {target}@sda21(r2)".strip()
            elif "GPREL" in rtype and "$gp" not in text:
                text = f"{text} {target}($gp)".strip()
            elif target and target.lower() not in text:
                text = f"{text} {target.lower()}".strip()
        if near.get(i, f.name).split("+0x")[0] != f.name:
            text = f"{text} {near[i].lower()}"
        instrs.append(text)
    targets = [_MSVC_ANON_NAMESPACE.sub("?A0x", to) for _at, _body, relocs in f.insns for _r, _kind, to in relocs]

    asm = CompiledAsm(found_name, instrs, "\n".join(f.raw), asm_text, rows)
    asm.uncompared = unknown
    if any(_TABLE_JUMP.match(r) for r in rows):
        asm.uncompared = "a jump table"
    elif any(_UNNAMED_DATA.match(t) for t in targets):
        asm.uncompared = "a constant"
    if not found_name.endswith(".cold") and any(t.startswith((f"{found_name}.cold", ".text.unlikely")) for t in targets):
        if f"<{found_name}.cold>:" in asm_text:
            cold = extract_objdump_proc(asm_text, f"{found_name}.cold", (), sizes)
            asm.compare = [*rows, "-- cold", *(cold.compare or [])]
            asm.uncompared = asm.uncompared or cold.uncompared
        else:
            asm.uncompared = "a part of the function in another section"
    # (the constants of a function are named .LCPI<number of the function>_0, .LCPI.._1 and so on)
    asm.code = [re.sub(r"\.LCPI\d+_", ".LCPI_", r) for r in _neutral(rows, found_name)]
    for g in functions:
        if g.name not in (found_name, *asm.near):
            asm.near[g.name] = _code_rows(g, functions, sections, (sizes or {}).get(g.name, 0))[0]
    # A handler has the name of the function it was written in, and that may be one inlined here. So as with the data of
    # the file, all of them are compared.
    for name in dict.fromkeys(names) if not _HANDLER.match(found_name) else ():
        if _HANDLER.match(name):
            part = extract_objdump_proc(asm_text, name, labels, sizes)
            asm.compare = [*(asm.compare or []), "-- handler", *(part.compare or [])]
            asm.uncompared = asm.uncompared or part.uncompared
    asm.compare = _neutral(asm.compare or [], found_name)
    return asm


def extract_mwcc_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions from CodeWarrior PPC (`mwcceppc -S` or `-dis`) output."""
    lines = asm_text.replace("\r\n", "\n").splitlines()
    in_proc = False
    found_name = _name_of(symbol, [m[1] or m[2] for ln in lines if (m := _MWCC_FUNC.match(ln.strip())) and (m[1] or m[2])[0] != "."])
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
            if not in_proc and found_name and cand == found_name:
                in_proc = True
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


# Borland C++ `bcc32 -S` listing parser. On 5.02 the listing was compared with the object file for 165 functions under 18
# sets of flags: same instructions, operands, jump targets, tables and constants. Not in the listing: which of two
# encodings an instruction has, and, under -O1 and -Od, how many bytes `align` adds before the constants of a function.
_BORLAND_PROC = re.compile(r"^(\S+) (proc|endp)\b")
_BORLAND_ITEM = re.compile(r"^(\S+) (label|segment|ends)\b")
_BORLAND_LABEL = re.compile(r"^(@\d+):$")
_BORLAND_DATA = re.compile(r"^(?:d[bwdqt]|align)\b")
_BORLAND_PRIVATE = re.compile(r"^(?:\$[a-z]{8}$|@_\$)")       # $ilhkcaia: a static of a function; @_$ECTF$@fn: its handler tables
_BORLAND_STRING = re.compile(r"(?<![\w@$])s@(?:\+(\d+))?(?![\w@$])")


def _borland_name(proc: str) -> str:
    """`V::f` for `@V@f$qqri`, `V::V` for `@V@$bctr$qv`, and the plain name of an extern "C" function. No parameters."""
    if "$" not in proc and not proc.startswith("@@"):
        return proc[1:] if proc[:1] in ("_", "@") else proc     # _f: __cdecl; @f: __fastcall; f: __stdcall and __pascal
    path = re.split(r"\$[xw]*q", proc, maxsplit=1, flags=re.I)[0].strip("@").split("@")
    if len(path) > 1 and path[-1] in ("$bctr", "$bdtr"):
        path[-1] = ("~" if path[-1] == "$bdtr" else "") + path[-2]
    return "::".join(path)


def _borland_strings(rows: list[str]) -> bytes:
    """The bytes of the string pool. A quote is never inside quotes there; the compiler writes it as 34."""
    out = bytearray()
    for text, number in re.findall(r'"([^"]*)"|(\d+)', "\n".join(r[2:] for r in rows if r.startswith("db"))):
        out += bytes([int(number) % 256]) if number else text.encode("latin-1", "replace")
    return bytes(out)


def extract_borland_proc(asm_text: str, symbol: str) -> CompiledAsm:
    """Extract normalized instructions for `symbol` from a Borland C++ `-S` listing.

    The compiler copies the source into the listing as comments, and the time of the source file. Both are left out, also of
    the text that `a_file_contains` and the like read. Lines end at a line feed only: a form feed can be source text."""
    lines = [ln.rstrip() for ln in asm_text.split("\n")]
    lines = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith((";", "?"))]
    blocks: dict[str, _Block] = {}
    cur: _Block | None = None
    for raw in lines:
        code = _outside_quotes(_norm_row, raw)
        if m := _BORLAND_PROC.match(code):
            cur = blocks.setdefault(m[1], _Block(m[1], is_code=True)) if m[2] == "proc" else None
        elif (m := _BORLAND_ITEM.match(code)) and not (cur and cur.is_code):
            cur = blocks.setdefault(m[1], _Block(m[1])) if m[2] == "label" else None
        elif cur and (m := _BORLAND_LABEL.match(code)):
            cur.labels[m[1]] = len(cur.rows)
        elif cur and (cur.is_code or not code.startswith("align")):
            cur.rows.append(code)

    procs = {b.name: _borland_name(b.name) for b in blocks.values() if b.is_code}
    found = (symbol if symbol in procs else _only(symbol, [p for p, name in procs.items() if name == symbol])
             or _only(symbol, [p for p, name in procs.items() if f"::{name}".endswith(f"::{symbol}")])
             or _only(symbol, [p for p, name in procs.items() if name == symbol.upper()]))      # __pascal
    if not found:
        raise ProbeError(f"symbol {symbol!r} not found in Borland C++ -S listing (found: {list(procs.values())[:10]})")

    queue = [found]
    owner = {label: b.name for b in blocks.values() for label in b.labels}
    pool = _borland_strings(blocks["s@"].rows) if "s@" in blocks else b""
    starts = {int(m[1] or 0) for ln in lines for m in _BORLAND_STRING.finditer(ln)}
    missing: list[str] = []

    def place(m: re.Match[str]) -> str:
        """A label, a table or a static of the function by its place, so that made-up names do not count."""
        name = m[0]
        home = owner.get(name, name)
        if home not in blocks or not (home in queue or _BORLAND_PRIVATE.match(home)):
            if name in owner or re.fullmatch(r"@\d+", name) or _BORLAND_PRIVATE.match(name):
                missing.append(name)
            return name
        if home not in queue:
            queue.append(home)
        return f"&{queue.index(home)}.{blocks[home].labels.get(name, 0)}"

    def string(m: re.Match[str]) -> str:
        """The text at this place of the pool: up to a zero byte with another string, or nothing, after it."""
        at = int(m[1] or 0)
        end = next((e for e in sorted(starts) if e > at and pool[e - 1] == 0), len(pool))
        return f"string {pool[at:end]!r}"

    compare: list[str] = []
    for name in queue:      # grows while references are followed
        compare.append("-- code" if blocks[name].is_code else "-- data")
        compare += [_BORLAND_STRING.sub(string, _NAME_TOKEN.sub(place, r)) for r in blocks[name].rows]

    number: dict[str, str] = {}     # labels are numbered through the file; here from @1 in each function
    begin = next(i for i, ln in enumerate(lines) if ln.split()[:2] == [found, "proc"])
    end = next(i for i, ln in enumerate(lines) if i > begin and ln.split()[1:2] == ["endp"])
    return CompiledAsm(
        found,
        [re.sub(r"(?<![\w@$])@\d+(?![\w@$])", lambda m: number.setdefault(m[0], f"@{len(number) + 1}"), r).lower()
         for r in blocks[found].rows if not _BORLAND_DATA.match(r)],
        "\n".join(lines[begin:end + 1]), "\n".join(lines), compare, f"`{missing[0]}`" if missing else "",
    )


def _extract_by_parser(parser_name: str, asm_text: str, symbol: str) -> CompiledAsm:
    p = (parser_name or "gnu").lower()
    if p == "msvc":
        return extract_msvc_proc(asm_text, symbol)
    if p == "objdump":
        return extract_objdump_proc(asm_text, symbol)
    if p == "mwcc":
        return extract_mwcc_proc(asm_text, symbol)
    if p == "borland":
        return extract_borland_proc(asm_text, symbol)
    return extract_gnu_proc(asm_text, symbol)


def _find_disassembler(tc: tcm.Toolchain) -> list[str]:
    if tc.disassembler:
        if os.path.isfile(tc.disassembler):     # a path with a space in it, not a command with arguments
            return [tc.disassembler]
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


def _elf_functions(data: bytes) -> dict[str, tuple[int, int, int]]:
    """The section, start and size of each function of an ELF object. One whose name stands for two is left out."""
    wide, end = data[4] == 2, "<" if data[5] == 1 else ">"
    shoff, = struct.unpack_from(end + ("Q" if wide else "I"), data, 40 if wide else 32)
    shsize, count = struct.unpack_from(end + "2H", data, 58 if wide else 46)
    heads = [struct.unpack_from(end + ("2I4Q2I2Q" if wide else "10I"), data, shoff + i * shsize) for i in range(count)]
    out: dict[str, tuple[int, int, int]] = {}
    twice: set[str] = set()
    for h in heads:
        for at in range(h[4], h[4] + h[5], h[9]) if h[1] == 2 else ():
            if wide:
                name, info, _other, home, value, size = struct.unpack_from(end + "IBBHQQ", data, at)
            else:
                name, value, size, info, _other, home = struct.unpack_from(end + "3I2BH", data, at)
            if name and info & 15 == 2 and home < count:
                start = heads[h[6]][4] + name
                text = data[start:data.index(b"\0", start)].decode("utf-8", "replace")
                if text in out:
                    twice.add(text)
                out[text] = (home, value, size)
    return {n: v for n, v in out.items() if n not in twice}


def _function_sizes(obj_path: pathlib.Path) -> dict[str, int]:
    """What an ELF object says about the size of its functions. (COFF says nothing.)"""
    try:
        data = obj_path.read_bytes()
        return {n: size for n, (_home, _at, size) in _elf_functions(data).items()} if data[:4] == b"\x7fELF" else {}
    except (OSError, struct.error, LookupError, ValueError):
        return {}       # `_add_object_data` says that the file cannot be read


# Relocations with an addend, by machine: those of an address, and those of a distance from their own place.
_ELF_ADDRESS = {62: ((1, 10, 11), (2, 4, 24)), 183: ((257, 258), (260, 261)), 20: ((1,), (26,))}      # x64, ARM64, PowerPC


def _elf_data_rows(data: bytes, symbol: str = "", const_apart: bool = True) -> tuple[list[str], bool, set[str]]:
    """The data sections of an ELF object with their relocations and symbols, whether it holds exception tables, and the names
    of its constants. The first value of a variable is no part of the code of a function that uses it; a constant is.

    `const_apart`: whether the compiler puts constants in sections of their own. If not, nobody can tell them from variables,
    and all that has a value counts. A place in the code is given by the function it is in, or from the start of `symbol`."""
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
    constants: set[str] = set()
    functions = _elf_functions(data)
    address, distance = _ELF_ADDRESS.get(struct.unpack_from(end + "H", data, 18)[0], ((), ()))

    def in_code(home: int, kind: int, value: int, addend: int) -> str:
        """Which code an entry of a table points to, if it says so with the place in a section."""
        at = value + addend
        if kind in distance and functions.get(symbol, (-1,))[0] == home:
            return f"@{at - functions[symbol][1]:+#x}"
        if kind in address:
            for name, (where, start, size) in functions.items():
                if where == home and start <= at < start + max(size, 1):
                    return f"<<{name}{f'+{at - start:#x}' if at > start else ''}>>"
        return ""

    for h in heads:
        if h[1] == 2:       # symbols
            for at in range(0, h[5], h[9]):
                if wide:
                    name, _info, _other, home, value, _size = struct.unpack_from(end + "IBBHQQ", body(h), at)
                else:
                    name, value, _size, _info, _other, home = struct.unpack_from(end + "IIIBBH", body(h), at)
                if home in kept:
                    rows.append(f"{text(h[6], name)} = {names[home]}+{value}")
                    if name and (not heads[home][2] & 1 or names[home].startswith(".data.rel.ro") or not const_apart and heads[home][1] == 1):
                        constants.add(text(h[6], name))
        elif h[1] in (4, 9) and h[7] in kept:       # relocations of a kept section
            symtab = heads[h[6]]
            for at in range(0, h[5], h[9]):
                entry = struct.unpack_from(end + ("Q" if wide else "I") * (h[9] // (8 if wide else 4)), body(h), at)
                sym = entry[1] >> (32 if wide else 8)
                sym_name, = struct.unpack_from(end + "I", body(symtab), sym * symtab[9])
                kind = entry[1] & (0xFFFFFFFF if wide else 0xFF)
                home, = struct.unpack_from(end + "H", body(symtab), sym * symtab[9] + (6 if wide else 14))
                label = text(symtab[6], sym_name)
                if not label and len(entry) > 2 and home < count and heads[home][2] & 4:       # code
                    value, = struct.unpack_from(end + ("Q" if wide else "I"), body(symtab), sym * symtab[9] + (8 if wide else 4))
                    signed = entry[2] - (1 << (64 if wide else 32)) if entry[2] >> (63 if wide else 31) else entry[2]
                    if place := in_code(home, kind, value, signed):
                        rows.append(f"{names[h[7]]}+{entry[0]} {kind} {place}")
                        continue
                label = label or (names[home] if home < count else str(home))
                rows.append(f"{names[h[7]]}+{entry[0]} {kind} {label} {entry[2:]}")
    return rows, any(re.match(r"^(?:extab|\.gcc_except_table)", n) for n in names), constants


def _coff_data_rows(data: bytes) -> tuple[list[str], bool, set[str]]:
    """As `_elf_data_rows`, for a COFF object: Clang's for Windows, and MinGW's."""
    _machine, count, _time, symbols_at, n_symbols, optional = struct.unpack_from("<2H3IH", data)
    strings_at = symbols_at + 18 * n_symbols

    def text(raw: bytes) -> str:
        """A name: in place, or by its offset in the string table (after four zero bytes, or as /123)."""
        at = struct.unpack("<I", raw[4:])[0] if raw[:4] == bytes(4) else int(raw[1:].rstrip(b"\0")) if raw[:1] == b"/" else -1
        if at < 0:
            return raw.rstrip(b"\0").decode("utf-8", "replace")
        return data[strings_at + at:data.index(b"\0", strings_at + at)].decode("utf-8", "replace")

    heads = [struct.unpack_from("<8s6I2HI", data, 20 + optional + 40 * i) for i in range(count)]
    names = [text(h[0]) for h in heads]
    # Data, with contents (0x40) or without (0x80): not code, nor what the linker drops (messages, lists, debug information)
    kept = [i for i, h in enumerate(heads) if h[9] & 0xC0 and not h[9] & (0x20000000 | 0x02000000 | 0xA20)]
    place = {i: f"{names[i]}#{n}" for n, i in enumerate(kept)}      # several sections may have one name
    symbols: dict[int, str] = {}
    named: list[str] = []
    constants: set[str] = set()
    at = 0
    while at < n_symbols:
        raw, value, home, _type, kind, extra = struct.unpack_from("<8sIhHBB", data, symbols_at + 18 * at)
        name = _MSVC_ANON_NAMESPACE.sub("?A0x", text(raw))
        whole = kind == 3 and value == 0 and 0 < home <= count and name == names[home - 1]      # stands for its section
        symbols[at] = place.get(home - 1, name) if whole else name
        if home - 1 in place and not whole:
            named.append(f"{name} = {place[home - 1]}+{value}")
            if not heads[home - 1][9] & 0x80000000:     # read-only
                constants.add(name)
        at += 1 + extra
    rows: list[str] = []
    handlers = any(n.startswith(".gcc_except_table") for n in names)
    for i in kept:
        _name, _vsize, _vaddr, size, body_at, relocs_at, _lines, n_relocs, _n_lines, flags = heads[i]
        body = data[body_at:body_at + size] if body_at else b""
        if body_at and len(body) != size:
            raise ValueError("cut off")
        if body_at:     # .?AUE@?A0x12345678@@, the name of a type that is caught
            body = re.sub(rb"\?A0x[0-9a-fA-F]{1,8}(?=@)", b"?A0x", body)
            size = len(body)
        rows.append(f"{place[i]} {size} {flags & 0xF0F00000:x} {body.hex()}")
        first = 0
        if flags & 0x01000000 and n_relocs == 0xFFFF:       # more than fit: the first one holds their number
            n_relocs, first = struct.unpack_from("<I", data, relocs_at)[0], 1
        for r in range(first, n_relocs):
            offset, symbol, kind = struct.unpack_from("<2IH", data, relocs_at + 10 * r)
            rows.append(f"{place[i]}+{offset} {kind} {symbols[symbol]}")
        handlers = handlers or (n_relocs > 0 and names[i].startswith(".xdata"))     # unwind data alone refers to nothing
    return rows + named, handlers, constants


def _inline_labels(obj_path: pathlib.Path) -> set[str]:
    """The symbols in the code of an ELF or COFF object that are no functions: labels in inline assembly."""
    out: set[str] = set()
    try:
        data = obj_path.read_bytes()
        if data[:4] == b"\x7fELF":
            wide, end = data[4] == 2, "<" if data[5] == 1 else ">"
            shoff, = struct.unpack_from(end + ("Q" if wide else "I"), data, 40 if wide else 32)
            shsize, count = struct.unpack_from(end + "2H", data, 58 if wide else 46)
            heads = [struct.unpack_from(end + ("2I4Q2I2Q" if wide else "10I"), data, shoff + i * shsize) for i in range(count)]
            for h in heads:
                for at in range(h[4], h[4] + h[5], h[9]) if h[1] == 2 else ():      # symbols
                    if wide:
                        name, info, _other, home = struct.unpack_from(end + "IBBH", data, at)
                    else:
                        name, _value, _size, info, _other, home = struct.unpack_from(end + "3I2BH", data, at)
                    if name and info & 15 == 0 and home < count and heads[home][2] & 4:     # no type, in code
                        start = heads[h[6]][4] + name
                        out.add(data[start:data.index(b"\0", start)].decode("utf-8", "replace"))
        elif data[:2] in (b"\x64\x86", b"\x4c\x01"):
            _machine, count, _time, symbols_at, n_symbols, optional = struct.unpack_from("<2H3IH", data)
            code = [struct.unpack_from("<I", data, 20 + optional + 40 * i + 36)[0] & 0x20 for i in range(count)]
            at = 0
            while at < n_symbols:
                raw, _value, home, kind, _class, extra = struct.unpack_from("<8sIhHBB", data, symbols_at + 18 * at)
                if 0 < home <= count and code[home - 1] and kind != 0x20:
                    start = symbols_at + 18 * n_symbols + struct.unpack("<I", raw[4:])[0]
                    out.add((data[start:data.index(b"\0", start)] if raw[:4] == bytes(4) else raw.rstrip(b"\0")).decode("utf-8", "replace"))
                at += 1 + extra
    except (OSError, struct.error, LookupError, ValueError):
        pass        # `_add_object_data` says that the file cannot be read
    return out


def _named_in(rows: list[str]) -> set[str]:
    """Every word in the rows of a disassembly that can be a name, also without an offset (`t-0x4`) or a part (`t@ha`)."""
    words = {w for r in rows for w in re.findall(r"[^\s,\[\]()]+", r)}
    return words | {re.sub(r"(?:[-+]0x[0-9a-f]+)?(?:@(?:ha|h|l|sda21))?(?:[-+]0x[0-9a-f]+)?$", "", w) for w in words}


def _add_object_data(asm: CompiledAsm, obj_path: pathlib.Path, const_apart: bool = True) -> CompiledAsm:
    """Complete a disassembly, which shows code only, with the data of the object file it was made from.

    Which bytes belong to this function is not worked out: when it needs any, all of the file's data is compared.
    `const_apart`: see `_elf_data_rows`.
    """
    try:
        data = obj_path.read_bytes()
        if data[:4] == b"\x7fELF":
            rows, has_handlers, constants = _elf_data_rows(data, asm.symbol, const_apart)
        elif data[:2] in (b"\x64\x86", b"\x4c\x01"):      # x64 and x86
            rows, has_handlers, constants = _coff_data_rows(data)
        elif (data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and b"__gcc_except_tab" not in data and not asm.uncompared
              and all("_RELOC_" not in r or "_RELOC_BRANCH" in r for r in asm.compare or [])):
            return asm      # Mach-O, of which the data is not read: complete only for code that names nothing but what it calls
        else:
            raise ValueError("another kind of object file")
    except (OSError, struct.error, LookupError, ValueError, ZeroDivisionError):
        asm.uncompared = "the data of the object file"
        return asm
    rows = asm.data = _neutral(rows, asm.symbol)
    if (has_handlers or asm.uncompared in ("a jump table", "a constant")
            or not _named_in(asm.compare or []).isdisjoint(_neutral(sorted(constants), asm.symbol))):
        asm.compare = [*(asm.compare or []), "-- data", *rows]
        asm.uncompared = ""
    return asm


# cl compiles without a flag it does not know, and without one it cannot use here: "warning D9002 : ignoring unknown option
# '/Op'", "warning D9007 : '/Gm' requires '/Zi'; option ignored". Visual C++ 2003 and older call these D4002 and D4007.
_IGNORED_FLAG = re.compile(r"\bD[49]00[27]\b[^\n]*?(?<![\w/-])([/-][^\s'\"\u00ab\u00bb\u201c\u201d\u201e]+)")


# An error of cl, in any language. Under wibo some errors of Visual C++ 6.0's C2 end the compile and are never printed.
_MSVC_ERROR = re.compile(r"\b(?:C[1237]\d{3}|D[28]\d{3})\b")
NO_REASON = "the compiler stopped and gave no reason"


def _nothing_lost(flag: str, arch: str) -> bool:
    """Whether a compiler that does not know `flag` makes the same code without it."""
    return (
        flag == "/GS-"                      # no buffer checks: a compiler without the flag cannot make any
        or flag == "/Zc:threadSafeInit-"    # no locks around local statics: the same
        or flag == "/fp:precise"            # the default of every compiler that knows it; a probe without it is measured too
        or (flag == "/arch:IA32" and arch == "x86")     # x87 code: what every compiler before 2012 makes by default
        or (flag == "/arch:SSE2" and arch == "x64")     # x64 code always uses SSE2
        or bool(re.fullmatch(r"/(?:nologo|wd\d+|diagnostics:\w+|errorReport:\w+)", flag))      # about messages only
    )


def _lost_flags(printed: str, flags: list[str], arch: str, listing: str) -> tuple[str, ...]:
    """Those of `flags` that matter and that the compiler dropped, from what it printed.

    Visual C++ 2003 and older read some flags letter by letter. They report `/arch:IA32` as `/arch:I`, `/arch:A`, `/arch:3`
    and `/arch:2`; a letter that is an option of its own is obeyed and not reported. So a flag is dropped whole only if all
    its letters are reported. 2003 reads `/GS-` as `/GS` and an unknown `/G-`: that turns the buffer checks on."""
    said = collections.Counter("/" + m[1][1:] for m in _IGNORED_FLAG.finditer(printed))
    if not said:
        return ()
    given = collections.Counter("/" + f[1:] for f in flags if f[:1] in ("/", "-"))
    whole: dict[str, bool] = {}

    def letters(flag: str) -> list[collections.Counter[str]]:
        """What the compiler would report for `flag` read by letters, for each place where that may start."""
        starts = {len(r) - 1 for r in said if len(r) < len(flag) and flag.startswith(r[:-1]) and r[-1] in flag[len(r) - 1:]}
        return [collections.Counter([flag[:n] + c for c in flag[n:]] * given[flag]) for n in sorted(starts, reverse=True)]

    for f in given:
        if said[f]:
            whole[f] = True
            said -= {f: said[f]}
    for f in given:
        for want in letters(f) if f not in whole else ():
            if all(said[r] >= n for r, n in want.items()):
                whole[f] = True
                said -= want
                break
    # Every version knows /GR-, so a /G- that is left belongs to another flag.
    for f in sorted(given, key=lambda f: {"/GS-": 0, "/GR-": 2}.get(f, 1)):
        for want in letters(f) if f not in whole else ():
            if want & said:
                whole[f] = False
                said -= want
                break
    lost = [f for f in given if f in whole and not (whole[f] and _nothing_lost(f, arch))]
    if whole.get("/GS-") is False and "__security_cookie" not in listing:
        lost.remove("/GS-")
    return (*lost, *(r for r in said if not _nothing_lost(r, arch)))


def _why_not_measured(tc: tcm.Toolchain, ignored: Iterable[str]) -> str:
    """The reason in words, for flags `_lost_flags` gave; "" for none."""
    flags = list(dict.fromkeys(ignored))
    said = ["reads /GS- as /GS and added buffer checks"] if "/GS-" in flags else []
    other = [f for f in flags if f != "/GS-"]
    said += [f"does not know {', '.join(other)} and compiled without {'it' if len(other) == 1 else 'them'}"] if other else []
    return f"not measured: {tc.id} {' and '.join(said)}" if said else ""


def _too_long(tc: tcm.Toolchain, e: subprocess.TimeoutExpired) -> str:
    return f"not measured: {tc.id} took longer than {e.timeout:g} seconds"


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
        env["TMP"] = str(work)      # wibo leaves cl's temporary files behind when a header is missing
        # Pass relative paths (cwd=work) so cl.exe under wibo/Wine on Linux never mistakes '/tmp/...' for a flag
        cmd = [
            *wrap, tc.compiler, "/nologo", "/c", "/FA",
            f"/Fa{asm_path.name}", f"/Fo{obj_path.name}",
            *flag_tokens,
            src_path.name,
        ]
        p = subprocess.run(cmd, **run_kw)
        printed = (p.stdout or "") + "\n" + (p.stderr or "")
        listing = ""
        try:
            if p.returncode != 0 or not asm_path.is_file():
                why = "" if _MSVC_ERROR.search(printed) else f" ({NO_REASON})"
                raise ProbeError(f"MSVC compile failed for {tag} (exit {p.returncode}): {_sanitize_error(printed, work)}{why}")
            listing = asm_path.read_text(encoding="utf-8", errors="replace")
            asm = extract_msvc_proc(listing, symbol)
        except ProbeError as e:
            e.ignored = _lost_flags(printed, flag_tokens, tc.id.split("/")[0], listing)
            raise
        asm.ignored = _lost_flags(printed, flag_tokens, tc.id.split("/")[0], listing)
        return asm

    if tc.driver in ("gcc", "clang"):
        if tcm.is_clang(tc):
            # Without this, clang runs its own assembler over inline assembly even when it only writes a listing, and so
            # reads the files that `.include` and `.incbin` name before `_refuse_asm_files` can see them.
            flag_tokens.append("-fno-integrated-as")
            # The text without macros is only looked at. If it were compiled, a `#` that a macro gives would start a directive.
            expanded = work / f"{tag}.i"
            p = subprocess.run([*wrap, tc.compiler, "-E", "-P", *flag_tokens, "-o", expanded.name, src_path.name], **run_kw)
            if p.returncode != 0 or not expanded.is_file():
                raise ProbeError(f"{tc.driver} compile failed for {tag} (exit {p.returncode}): {_sanitize_error((p.stdout or '') + chr(10) + (p.stderr or ''), work)}")
            _refuse_asm_blocks(expanded.read_text(encoding="utf-8", errors="replace"))
        if tc.parser == "objdump":
            dis = _find_disassembler(tc)
            if dis:
                p = subprocess.run([*wrap, tc.compiler, "-S", *flag_tokens, "-o", asm_path.name, src_path.name], **run_kw)
                if p.returncode == 0 and asm_path.is_file():
                    # Assemble the text that was looked at: with __TIME__ in the source a second compile can give another.
                    _refuse_asm_files(asm_path.read_text(encoding="utf-8", errors="replace"), tc.arch)
                    own_as = [f for f in flag_tokens if f != "-fno-integrated-as"]      # clang's; it needs no other program
                    p = subprocess.run([*wrap, tc.compiler, "-c", *own_as, "-o", obj_path.name, "-x", "assembler", asm_path.name], **run_kw)
                if p.returncode != 0 or not obj_path.is_file():
                    msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
                    raise ProbeError(f"{tc.driver} compile failed for {tag} (exit {p.returncode}): {msg}")
                dargs = _objdump_extra_args(dis, tc)
                dp = subprocess.run([*dis, "-d", "-r", *dargs, obj_path.name], **run_kw)
                if dp.returncode != 0 or not dp.stdout.strip():
                    raise ProbeError(f"{tc.driver} disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
                return _add_object_data(extract_objdump_proc(dp.stdout, symbol, _inline_labels(obj_path), _function_sizes(obj_path)), obj_path)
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
        # The GameCube compilers put `extern const int t[]` in .data, among the variables. Those for the Wii do not.
        const_apart = "wii" in tc.id
        dis = _find_disassembler(tc)
        if dis:
            dp = subprocess.run([*dis, "-d", "-r", obj_path.name], **run_kw)
            if dp.returncode == 0 and dp.stdout.strip():
                return _add_object_data(extract_objdump_proc(dp.stdout, symbol, (), _function_sizes(obj_path)), obj_path, const_apart)
        # Fallback: CodeWarrior built-in disassembler `-dis`
        dp = subprocess.run([*wrap, tc.compiler, "-dis", obj_path.name], **run_kw)
        if dp.returncode != 0:
            raise ProbeError(f"MWCC disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
        return _add_object_data(extract_mwcc_proc(dp.stdout, symbol), obj_path, const_apart)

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
            _refuse_asm_files(asm_path.read_text(encoding="utf-8", errors="replace"), tc.arch)
            ap = subprocess.run([arm_as, "-mcpu=arm7tdmi", "-mthumb-interwork", asm_path.name, "-o", obj_path.name], **run_kw)
            if ap.returncode != 0 or not obj_path.is_file():
                msg = _sanitize_error((ap.stdout or "") + "\n" + (ap.stderr or ""), work)
                raise ProbeError(f"agbcc assemble failed for {tag} (exit {ap.returncode}): {msg}")
            dp = subprocess.run([*dis, "-d", "-r", obj_path.name], **run_kw)
            if dp.returncode != 0 or not dp.stdout.strip():
                raise ProbeError(f"agbcc disassemble failed for {tag}: {_sanitize_error(dp.stderr or dp.stdout, work)[:400]}")
            return _add_object_data(extract_objdump_proc(dp.stdout, symbol, (), _function_sizes(obj_path)), obj_path)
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
        return _add_object_data(extract_objdump_proc(dp.stdout, symbol, (), _function_sizes(obj_path)), obj_path)

    if tc.driver == "borland":
        cmd = [*wrap, tc.compiler, "-S", *(f"-I{d}" for d in tc.include_dirs), *flag_tokens, f"-o{asm_path.name}", src_path.name]
        p = subprocess.run(cmd, **run_kw)       # it prints its messages on stdout
        if p.returncode != 0 or not asm_path.is_file():
            msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
            raise ProbeError(f"Borland C++ compile failed for {tag} (exit {p.returncode}): {msg}")
        return extract_borland_proc(asm_path.read_bytes().decode("latin-1"), symbol)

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
        text = asm_path.read_text(encoding="utf-8", errors="replace") if asm_path.is_file() else (p.stdout or "")
        ignored = _lost_flags(f"{p.stdout}\n{p.stderr}", flag_tokens, tc.id.split("/")[0], text) if tc.parser == "msvc" else ()
        try:
            if p.returncode != 0:
                msg = _sanitize_error((p.stdout or "") + "\n" + (p.stderr or ""), work)
                raise ProbeError(f"command driver failed for {tag} (exit {p.returncode}): {msg}")
            asm = _extract_by_parser(tc.parser or "objdump", text, symbol)
        except ProbeError as e:
            e.ignored = ignored
            raise
        asm.ignored = ignored
        return _add_object_data(asm, obj_path) if (tc.parser or "objdump") in ("objdump", "mwcc") else asm

    raise ProbeError(f"unsupported toolchain driver {tc.driver!r}")


_MSVC_LABEL_REF = re.compile(r"\$[A-Za-z]+\d+@[A-Za-z0-9_@?$]+|\$L\d+\b")


def _neutral_labels(instructions: list[str]) -> list[str]:
    """Rename MSVC labels (`$LN12@fn`, before 2005 `$L12`) by first use, so an extra inlined call cannot fake a difference."""
    seen: dict[str, str] = {}
    return [_MSVC_LABEL_REF.sub(lambda m: seen.setdefault(m.group(0), f"$L{len(seen)}"), i) for i in instructions]


def _unsigned_bytes(rows: list[str]) -> list[str]:
    """The constants of one and of two bytes without a sign."""
    rows = [_BYTE_CONSTANT.sub(lambda m: m[1] + (str(int(m[2]) % 256) if -128 <= int(m[2]) <= 255 else m[2]), r) for r in rows]
    return [_WORD_CONSTANT.sub(lambda m: m[1] + (str(int(m[2]) % 65536) if -32768 <= int(m[2]) <= 65535 else m[2]), r) for r in rows]


def same_code(a_asm: CompiledAsm, b_asm: CompiledAsm) -> bool:
    """True only when two compiled functions are shown to be the same code.

    Compared, each in full:
    - the instructions, with stack offsets, the place every jump goes to, padding, and the case of names;
    - code of the function that is listed apart from it: catch blocks, exception filters, `__finally` blocks, cleanups, a
      GCC `.cold` part;
    - its tables: switch jump and index tables, and the exception tables (try blocks, catch types, filters, unwind data);
    - constants: tables such as `static const int t[]`, float constants, string literals (to the letter), virtual function
      tables, and what those refer to.

    Not compared:
    - the first value of a variable. It is no part of the code that uses it. (Where it has no name in the compiler's output
      it is compared all the same, and the GameCube compilers put constants among the variables, so there both are.) Borland
      C++ does not say which data is constant, so there no data with a name is compared;
    - other functions, also those it calls or whose address it takes, in the same source or not. Which function that is does
      count, by its name. In a disassembly a static function may have another name if its code is the same (`_same_rows`);
    - where the function stands in the file, and what fills the room after it;
    - names of labels and of locals on the stack, and numbers the compiler puts in names. These may differ;
    - the sign of a constant stored in one or two bytes: MSVC prints `-1` for one source and `255` for another.

    False means "not shown to be the same", not "different". It is also the answer when a part listed above is not in the
    compiler's output (`CompiledAsm.uncompared` names it), or when an argument was not made from a compiler's output.
    """
    if a_asm.compare is None or b_asm.compare is None or a_asm.uncompared or b_asm.uncompared:
        return False
    return bool(_same_rows(a_asm.compare, b_asm.compare, a_asm, b_asm))


_same_code = same_code      # the name before it was public


def _same_rows(a_rows: list[str], b_rows: list[str], a: CompiledAsm, b: CompiledAsm) -> bool | None:
    """Whether two lists of compared rows are the same code. None: it cannot be told.

    They are when they read the same. In a disassembly the name of another function of the file may differ too, if that
    function was only renamed: neither file has one of the other name, and both have the same code. (A function of the same
    name on both sides is taken for the same one, as everywhere: other functions are not compared.)"""
    a_rows, b_rows = _unsigned_bytes(a_rows), _unsigned_bytes(b_rows)
    if a_rows == b_rows:
        return True
    renamed: dict[str, str] = {}

    def renames(x_rows: list[str], y_rows: list[str]) -> list[tuple[str, str]] | None:
        if len(x_rows) != len(y_rows):
            return None
        out = []
        for x, y in zip(x_rows, y_rows):
            if x != y:
                if _NEAR.sub("", x) != _NEAR.sub("", y):
                    return None
                for one, two in zip(_NEAR.findall(x), _NEAR.findall(y)):
                    (one, _, at), (two, _, there) = one.partition("+0x"), two.partition("+0x")
                    if at != there:
                        return None
                    out.append((one, two))
            else:
                out += [(n, n) for n in (t.partition("+0x")[0] for t in _NEAR.findall(x))]
        return out

    todo = renames(a_rows, b_rows)
    known = True
    while todo:
        one, two = todo.pop()
        if renamed.get(one, two) != two or any(v == two and k != one for k, v in renamed.items()):
            return False
        if one in renamed or one == two:
            renamed[one] = two
            continue
        renamed[one] = two
        if one in b.near or two in a.near or one not in a.near or two not in b.near:
            return False
        more = renames(_unsigned_bytes(a.near[one]), _unsigned_bytes(b.near[two]))
        if more is None:
            return False
        todo += more
        if any(_TABLE_JUMP.match(r) or re.search(r" (?:R|IMAGE_REL)_\w+ [.@$]", r) for r in a.near[one]):
            known = known and a.data is not None and a.data == b.data       # its constants have no name
    if todo is None:
        return False
    return True if known else None


def code_differs(a: CompiledAsm, b: CompiledAsm) -> bool:
    """Whether the instructions of A and B differ, and are shown to. Neither this nor `same_code` holds where it cannot be told.

    The rows of a disassembly show addresses, which change when something before the function does. Those are no difference."""
    if a.code is None or b.code is None:
        return a.instructions != b.instructions and not same_code(a, b)
    return a.instructions != b.instructions and _same_rows(a.code, b.code, a, b) is False


_LIMIT = threading.local()
_TOO_SLOW = f"the conditions of probe.expect took longer than {EXPECT_SECONDS:g} seconds; use simpler patterns"


def _match(kind: str, pattern: str, text: str) -> int:
    """`patterns.match` within the time that `_time_limit` set for this thread, if it did."""
    until = getattr(_LIMIT, "until", None)
    if until is None or patterns.is_cheap(pattern, text):
        return patterns.match(kind, pattern, text)
    try:
        return patterns.match_apart(kind, pattern, text, until - time.monotonic())
    except subprocess.TimeoutExpired as e:
        raise ProbeError(_TOO_SLOW) from e
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        raise ProbeError(f"the pattern {pattern[:80]!r} of probe.expect could not be matched: {type(e).__name__}") from e


@contextlib.contextmanager
def _time_limit(seconds: float):
    """Stop the matches of the block after `seconds`: with an alarm, in the main thread on Linux and Mac; elsewhere by
    matching what could take long in a process of its own (see `_match`)."""
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        _LIMIT.until = time.monotonic() + seconds
        try:
            yield
        finally:
            _LIMIT.until = None
        return

    def stop(signum, frame):
        raise ProbeError(_TOO_SLOW)

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _reads_differently(a: CompiledAsm, b: CompiledAsm) -> bool:
    """Whether the instructions shown differ in more than the addresses of a disassembly."""
    return a.instructions != b.instructions if a.code is None or b.code is None else code_differs(a, b)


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
        passed = code_differs(a, b)
        if not passed and expect.get("allow_metadata_diff"):
            passed = asm_differs
        checks.append(CheckResult(
            "asm_differs",
            passed,
            f"A={len(a.instructions)} insns, B={len(b.instructions)} insns",
        ))

    def check_patterns(side_name: str, text: str, patterns: list[str], want_present: bool) -> None:
        for pat in patterns:
            hit = _match("find", pat, text) >= 0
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
            n = _match("count", pat, text)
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
                at = _match("find", pat, text[pos + 1:])
                if at < 0:
                    ok = False
                    positions.append(-1)
                    break
                pos = pos + 1 + at
                positions.append(pos)
            checks.append(CheckResult(f"{key}", ok, f"offsets={positions}"))

    all_ok = all(c.passed for c in checks) and bool(checks)
    return all_ok, checks


def verify_probe(doc: dict[str, Any], registry: dict[str, tcm.Toolchain]) -> ProbeRun:
    """Validate, compile both A and B sides cleanly in a temp directory, and evaluate assertions.

    When the compiler dropped a flag that matters, the result is `not_measured`: it compiled something else than was asked."""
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
        why = _why_not_measured(tc, a_asm.ignored + b_asm.ignored)
        error = why
    except subprocess.TimeoutExpired as e:
        why = error = _too_long(tc, e)
    except ProbeError as e:
        why = _why_not_measured(tc, e.ignored)
        error = why or str(e)
    if error:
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
            error=error,
            not_measured=why,
        )

    try:
        with _time_limit(EXPECT_SECONDS):
            all_ok, checks = _eval_expect(pr["expect"], a_asm, b_asm)
            apart = all_ok and tells_apart(pr["expect"], a_asm, b_asm)
    except ProbeError as e:
        return ProbeRun(ok=False, probe_id=doc["id"], title=doc["title"], toolchain=tc.id, compiler_version=tc.version, symbol=symbol,
                        asm_differs=_reads_differently(a_asm, b_asm), a_instructions=a_asm.instructions,
                        b_instructions=b_asm.instructions, checks=[], error=str(e), a_asm=a_asm, b_asm=b_asm)
    return ProbeRun(
        ok=all_ok,
        tells_apart=apart,
        probe_id=doc["id"],
        title=doc["title"],
        toolchain=tc.id,
        compiler_version=tc.version,
        symbol=symbol,
        asm_differs=_reads_differently(a_asm, b_asm),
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
    except (ProbeError, subprocess.TimeoutExpired) as e:
        slow = _too_long(tc, e) if isinstance(e, subprocess.TimeoutExpired) else ""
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
            "error": slow or _sanitize_error(str(e)),
            "not_measured": slow or _why_not_measured(tc, e.ignored),
        }

    a_clean = [ln[:180] for ln in a_asm.instructions[:max_instructions]]
    b_clean = [ln[:180] for ln in b_asm.instructions[:max_instructions]]
    return {
        "ok": True,
        "toolchain": tc.id,
        "driver": tc.driver,
        "compiler_version": tc.version,
        "symbol": symbol,
        "asm_differs": _reads_differently(a_asm, b_asm),
        "asm_same": same_code(a_asm, b_asm),
        "a_instructions": a_clean,
        "b_instructions": b_clean,
        "a_count": len(a_asm.instructions),
        "b_count": len(b_asm.instructions),
        "a_truncated": len(a_asm.instructions) > max_instructions,
        "b_truncated": len(b_asm.instructions) > max_instructions,
        "elapsed_ms": int((_time.monotonic() - t0) * 1000),
        "error": "",
        "not_measured": _why_not_measured(tc, a_asm.ignored + b_asm.ignored),
    }


def load_probe_files(target: str | pathlib.Path) -> list[pathlib.Path]:
    p = pathlib.Path(target)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted(p.rglob("*.json"))
    raise FileNotFoundError(f"probe path not found: {target}")
