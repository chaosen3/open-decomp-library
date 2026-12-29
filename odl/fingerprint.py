"""Zero-Leak Compiler & Flag Fingerprinter (`odl fingerprint`).

Identifies which compiler version and optimization flags produced a target assembly
sequence WITHOUT EVER uploading the target assembly:
  1. Compiles a clean-room synthetic C/C++ snippet across a family of `(toolchain, flags)`
     cells — either remotely via `/api/v1/playground_matrix` on an air-gapped ODL farm
     or completely offline via locally discovered toolchains (`--offline`).
  2. Parses and scores the user's target assembly STRICTLY LOCALLY against each compiled
     cell using both exact normalized instruction similarity and register-invariant
     mnemonic-shape similarity.
  3. Ranks the closest `(compiler, version, flags)` candidates with diff-row counts.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from . import diff as diffm, guard as guardm, isa as isam, playground as pgm, probe as probem, toolchains as tcm

# Curated multi-compiler & flag sweep suites for automated compiler fingerprinting
FINGERPRINT_SUITES: dict[str, dict[str, Any]] = {
    "x86-msvc": {
        "id": "x86-msvc",
        "isa": "x86-msvc",
        "title": "Win32 x86 MSVC Family & Flag Sweep (2003 -> 2012)",
        "cells": [
            {"label": "VC 2003 /O2", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "VC 2003 /O2 /Op", "toolchain": "x86/msvc-2003", "flags": "/O2 /Op /GS- /Oy /GR-"},
            {"label": "VC 2003 /O2 /arch:SSE", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR- /arch:SSE"},
            {"label": "VC 2003 /O2 /Oy-", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy- /GR-"},
            {"label": "MSVC 2005 /O2", "toolchain": "x86/msvc-2005", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "MSVC 2005 /O2 /arch:SSE2", "toolchain": "x86/msvc-2005", "flags": "/O2 /GS- /Oy /GR- /arch:SSE2"},
            {"label": "MSVC 2008 SP1 /O2 /fp:precise", "toolchain": "x86/msvc-2008-sp1", "flags": "/O2 /GS- /Oy /GR- /fp:precise"},
            {"label": "MSVC 2008 SP1 /O2 /fp:fast", "toolchain": "x86/msvc-2008-sp1", "flags": "/O2 /GS- /Oy /GR- /fp:fast"},
            {"label": "MSVC 2012 x86 /O2", "toolchain": "x86/msvc-17.00", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "MSVC 2012 x86 /O1", "toolchain": "x86/msvc-17.00", "flags": "/O1 /GS- /Oy /GR-"},
        ],
    },
    "x64-msvc": {
        "id": "x64-msvc",
        "isa": "x64-msvc",
        "title": "Win64 x64 MSVC 2012 Flag Sweep (Fallout 4)",
        "cells": [
            {"label": "MSVC 2012 x64 /O2 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR /fp:precise"},
            {"label": "MSVC 2012 x64 /O2 /fp:fast", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR /fp:fast"},
            {"label": "MSVC 2012 x64 /O1 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O1 /GS- /GR /fp:precise"},
            {"label": "MSVC 2012 x64 /O2 /Ob1", "toolchain": "x64/msvc-17.00", "flags": "/O2 /Ob1 /GS- /GR /fp:precise"},
            {"label": "MSVC 2012 x64 /O2 /GS", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS /GR /fp:precise"},
            {"label": "MSVC 2012 x64 /O2 /EHsc", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR /EHsc /fp:precise"},
            {"label": "MSVC 2012 x64 /O2 /arch:AVX", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR /fp:fast /arch:AVX"},
        ],
    },
    "x64-msvc-modern": {
        "id": "x64-msvc-modern",
        "isa": "x64-msvc",
        "title": "Win64 x64 MSVC Cross-Gen Sweep (2012 17.00 / 2017 19.16 / 2019 19.29)",
        "cells": [
            {"label": "MSVC 2012 (17.00) /O2 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2012 (17.00) /O2 /fp:fast", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR- /fp:fast"},
            {"label": "MSVC 2017 (19.16) /O2 /fp:precise", "toolchain": "x64/msvc-19.16", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2017 (19.16) /O2 /fp:fast", "toolchain": "x64/msvc-19.16", "flags": "/O2 /GS- /GR- /fp:fast"},
            {"label": "MSVC 2017 (19.16) /O2 /arch:AVX2", "toolchain": "x64/msvc-19.16", "flags": "/O2 /GS- /GR- /fp:precise /arch:AVX2"},
            {"label": "MSVC 2019 (19.29) /O2 /fp:precise", "toolchain": "x64/msvc-19.29", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2019 (19.29) /O2 /fp:fast", "toolchain": "x64/msvc-19.29", "flags": "/O2 /GS- /GR- /fp:fast"},
            {"label": "MSVC 2019 (19.29) /O2 /Ob3 /fp:fast", "toolchain": "x64/msvc-19.29", "flags": "/O2 /Ob3 /GS- /GR- /fp:fast"},
            {"label": "MSVC 2019 (19.29) /O2 /arch:AVX2", "toolchain": "x64/msvc-19.29", "flags": "/O2 /GS- /GR- /fp:precise /arch:AVX2"},
        ],
    },
    "ppc-mwcc": {
        "id": "ppc-mwcc",
        "isa": "ppc-mwcc",
        "title": "PowerPC Console Sweep (MWCC GC/Wii + Xbox 360 Xenon)",
        "cells": [
            {"label": "GC 1.2.5n -O4,p fmadd", "toolchain": "ppc/mwcc-1.2.5n", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "GC 2.4.7 -O4,p fmadd", "toolchain": "ppc/mwcc-2.4.7", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "GC 2.4.7 -O4,p no-fmadd", "toolchain": "ppc/mwcc-2.4.7", "flags": "-O4,p -fp hard -fp_contract off"},
            {"label": "GC 2.4.7 -O4,s lmw/stmw", "toolchain": "ppc/mwcc-2.4.7", "flags": "-O4,s -fp hard -use_lmw_stmw on"},
            {"label": "Wii 1.7 -O4,p fmadd", "toolchain": "ppc/mwcc-wii-1.7", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "Wii 1.7 -O4,p no-fmadd", "toolchain": "ppc/mwcc-wii-1.7", "flags": "-O4,p -fp hard -fp_contract off"},
            {"label": "X360 14.00 /O2 /fp:fast", "toolchain": "ppc/msvc-x360-14.00", "flags": "/O2 /fp:fast"},
            {"label": "X360 16.00 /O2 /fp:fast", "toolchain": "ppc/msvc-x360", "flags": "/O2 /fp:fast"},
        ],
    },
    "mips-ido": {
        "id": "mips-ido",
        "isa": "mips-ido",
        "title": "MIPS N64 & PS1/PS2 Sweep (SGI IDO 5.3 / 7.1 + MIPS GCC)",
        "cells": [
            {"label": "IDO 5.3 -O0 -mips2", "toolchain": "mips/ido-5.3", "flags": "-O0 -mips2 -non_shared"},
            {"label": "IDO 5.3 -O1 -mips2", "toolchain": "mips/ido-5.3", "flags": "-O1 -mips2 -non_shared"},
            {"label": "IDO 5.3 -O2 -mips2", "toolchain": "mips/ido-5.3", "flags": "-O2 -mips2 -non_shared"},
            {"label": "IDO 7.1 -O0 -mips2", "toolchain": "mips/ido-7.1", "flags": "-O0 -mips2 -non_shared"},
            {"label": "IDO 7.1 -O1 -mips2", "toolchain": "mips/ido-7.1", "flags": "-O1 -mips2 -non_shared"},
            {"label": "IDO 7.1 -O2 -mips2", "toolchain": "mips/ido-7.1", "flags": "-O2 -mips2 -non_shared"},
            {"label": "MIPS32 GCC -O2", "toolchain": "mips/gcc", "flags": "-O2 -mno-abicalls -fno-pic"},
        ],
    },
    "arm-gcc": {
        "id": "arm-gcc",
        "isa": "arm-gcc",
        "title": "GBA / ARM32 Sweep (pret/agbcc + arm-none-eabi-gcc)",
        "cells": [
            {"label": "GBA agbcc -O0", "toolchain": "arm/agbcc", "flags": "-O0 -mthumb-interwork"},
            {"label": "GBA agbcc -O1", "toolchain": "arm/agbcc", "flags": "-O1 -mthumb-interwork"},
            {"label": "GBA agbcc -O2", "toolchain": "arm/agbcc", "flags": "-O2 -mthumb-interwork"},
            {"label": "ARM GCC -O1 -mthumb", "toolchain": "arm/gcc", "flags": "-O1 -mcpu=arm7tdmi -mthumb"},
            {"label": "ARM GCC -O2 -mthumb", "toolchain": "arm/gcc", "flags": "-O2 -mcpu=arm7tdmi -mthumb"},
            {"label": "ARM GCC -O2 -marm", "toolchain": "arm/gcc", "flags": "-O2 -mcpu=arm7tdmi -marm"},
            {"label": "ARM GCC -Os -mthumb", "toolchain": "arm/gcc", "flags": "-Os -mcpu=arm7tdmi -mthumb"},
        ],
    },
    "x64-gcc": {
        "id": "x64-gcc",
        "isa": "x64-gcc",
        "title": "SysV AMD64 GCC vs Clang Flag Sweep",
        "cells": [
            {"label": "GCC -O1", "toolchain": "x64/gcc", "flags": "-O1"},
            {"label": "GCC -O2", "toolchain": "x64/gcc", "flags": "-O2"},
            {"label": "GCC -O3", "toolchain": "x64/gcc", "flags": "-O3"},
            {"label": "GCC -Os", "toolchain": "x64/gcc", "flags": "-Os"},
            {"label": "GCC -O2 -ffast-math", "toolchain": "x64/gcc", "flags": "-O2 -ffast-math"},
            {"label": "Clang -O1", "toolchain": "x64/clang", "flags": "-O1"},
            {"label": "Clang -O2", "toolchain": "x64/clang", "flags": "-O2"},
            {"label": "Clang -O2 -ffast-math", "toolchain": "x64/clang", "flags": "-O2 -ffast-math"},
        ],
    },
    "aarch64-gcc": {
        "id": "aarch64-gcc",
        "isa": "aarch64-gcc",
        "title": "AArch64 (Switch / ARM64) Clang vs GCC Sweep",
        "cells": [
            {"label": "AArch64 Clang -O1", "toolchain": "aarch64/clang", "flags": "-O1"},
            {"label": "AArch64 Clang -O2", "toolchain": "aarch64/clang", "flags": "-O2"},
            {"label": "AArch64 Clang -Os", "toolchain": "aarch64/clang", "flags": "-Os"},
            {"label": "AArch64 Clang -O2 -ffast-math", "toolchain": "aarch64/clang", "flags": "-O2 -ffast-math"},
            {"label": "AArch64 GCC -O1", "toolchain": "aarch64/gcc", "flags": "-O1"},
            {"label": "AArch64 GCC -O2", "toolchain": "aarch64/gcc", "flags": "-O2"},
            {"label": "AArch64 GCC -O2 -ffast-math", "toolchain": "aarch64/gcc", "flags": "-O2 -ffast-math"},
        ],
    },
}

_MNEM_RX = re.compile(r"^\s*(?:lock\s+|rep[a-z]*\s+)?([a-z][a-z0-9._]*)", re.I)


def list_suites() -> list[dict[str, Any]]:
    return [
        {"id": s["id"], "isa": s["isa"], "title": s["title"], "cell_count": len(s["cells"])}
        for s in FINGERPRINT_SUITES.values()
    ]


# Rows of an MSVC listing that begin with a name: `_TEXT SEGMENT`, `f PROC`, `x$ = 32`, `__real@40200000 DD 040200000r`.
_LISTING_ONLY = re.compile(
    r"^\S+\s+(?:SEGMENT|ENDS|PROC|ENDP|D[BDWQT]\s|REAL[48]\s|=\s|EQU\s)|^(?:PUBLIC|EXTRN|COMM|END|ASSUME|ALIGN|TITLE|include(?:lib)?)\b", re.I)
_DUMP_ONLY = re.compile(r"^(?:\S+:\s+file format|Disassembly of|Dump of|File Type|Summary$|Microsoft \(R\)|Copyright|LINK :|[0-9A-F]+ \.\w)|:\s+IMAGE_REL_|<.*>:$", re.I)


def parse_target_asm(text: str, isa_id: str = "base") -> list[str]:
    """Normalize local target assembly lines strictly on the user's machine."""
    try:
        pack = isam.load_pack(isa_id)
    except FileNotFoundError:
        pack = isam.load_pack("base")
    x86 = pack.arch in ("x64", "x86")
    out: list[str] = []
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s or s.endswith(":") or s.startswith((";", "#", "//", "@", "---", "+++")) or re.match(r"^\.(?!\w+:[0-9a-fA-F]{8})", s):
            continue
        code = s.split(";", 1)[0].strip()
        if x86 and (_LISTING_ONLY.match(code) or probem._MSVC_DIRECTIVE.match(code) or probem._MSVC_DATA.match(code)
                    or _DUMP_ONLY.match(code)):
            continue        # what a compiler's listing or a dump holds beside the instructions
        cleaned = diffm._clean_instr(s)
        if not cleaned:
            continue
        c = diffm.canon(cleaned, pack) or cleaned
        out.append(c)
    return out


_LISTED_SLOT = re.compile(r"([\w$?@.]+)\[(\w+)([+-]\d+)?\]")
_NUMBER = re.compile(r"(?<![\w$?@.])0x([0-9a-f]+)\b")
_JUMP = re.compile(r"^(j[a-z]+|loop\w*)(?: (?:short )?([^\s\[]+)(?: <.*>)?)?$")


def _score_form(rows: list[str]) -> list[str]:
    """Rows without what the compiler's listing and a disassembler write differently for the same instruction."""
    out = []
    for r in rows:
        r = _NUMBER.sub(lambda m: str(int(m[1], 16)), r)
        r = re.sub(r"^lea (\S+) (?:\w+ ptr )?", r"lea \1 ", r)
        r = re.sub(r"^ret 0$", "ret", r)
        out.append(re.sub(r"^((?:sar|shr|shl|sal|rol|ror) [^,]+)$", r"\1, 1", r))
    return out


def _as_disassembled(rows: list[str], pack: isam.IsaPack) -> list[str]:
    """Rows without the names a disassembly does not have: of places in the function, on the stack and in the data."""
    out = []
    for r in rows:
        m = _JUMP.match(r)
        if m and not (m[2] and pack.asm.registers.fullmatch(m[2])):
            r = f"{m[1]} T"
        r = _LISTED_SLOT.sub(r"[\2+SLOT]", r)
        r = re.sub(r"\[([er][sb]p)[+-](?:\d+)\]", r"[\1+SLOT]", r)
        r = re.sub(r"\[[er][sb]p\]", lambda m: m[0][:-1] + "+SLOT]", r)
        out.append(re.sub(r"\bptr (?:(?:flat:)?[$?@_a-z][\w$?@.]*(?:[+-]\d+)?|\[rip\]|(?:[c-gs]s:)?\[?\d+\]?)(?=$|,)", "ptr DATA", r))
    return out


def _is_disassembly(rows: list[str]) -> bool:
    """Whether the jumps go to numbers, as a disassembler prints them, or the data has no names."""
    return any(re.match(r"^j[a-z]+ [+-]?(?:0x)?[0-9a-f]+(?: <.*>)?$", r) or "[rip" in r for r in rows)


def _mnem_seq(insns: list[str]) -> list[str]:
    out: list[str] = []
    for ln in insns:
        m = _MNEM_RX.match(ln)
        if m:
            out.append(m.group(1).lower())
    return out


def score_asm_similarity(target_insns: list[str], cand_insns: list[str], isa_id: str = "base") -> dict[str, Any]:
    """Score similarity between local target ASM and a compiled candidate cell (0-100)."""
    try:
        pack = isam.load_pack(isa_id)
    except FileNotFoundError:
        pack = isam.load_pack("base")

    t_norm = [diffm.canon(diffm._clean_instr(x) or x.strip().lower(), pack) or x.strip().lower() for x in target_insns if x.strip()]
    c_norm = [diffm.canon(diffm._clean_instr(x) or x.strip().lower(), pack) or x.strip().lower() for x in cand_insns if x.strip()]

    uncompared = ["names of called functions"] if any(re.match(r"^(?:call|bl|jal)$", r) for r in t_norm) else []
    if pack.arch in ("x64", "x86"):
        t_norm, c_norm = _score_form(t_norm), _score_form(c_norm)
        if t_norm != c_norm and _is_disassembly(t_norm) != _is_disassembly(c_norm):
            t_norm, c_norm = _as_disassembled(t_norm, pack), _as_disassembled(c_norm, pack)
            uncompared += ["jump targets", "places on the stack", "names of data"]

    if not t_norm or not c_norm:
        return {
            "score": 0.0,
            "exact_pct": 0.0,
            "mnemonic_pct": 0.0,
            "length_pct": 0.0,
            "diff_rows": max(len(t_norm), len(c_norm)),
            "verdict": "DIVERGENT",
            "uncompared": uncompared,
        }

    exact_ratio = difflib.SequenceMatcher(None, t_norm, c_norm, autojunk=False).ratio()
    t_mn = _mnem_seq(t_norm)
    c_mn = _mnem_seq(c_norm)
    mnem_ratio = difflib.SequenceMatcher(None, t_mn, c_mn, autojunk=False).ratio() if (t_mn and c_mn) else 0.0
    len_ratio = min(len(t_norm), len(c_norm)) / max(len(t_norm), len(c_norm))
    diff_rows = pgm.align_asm_diff(t_norm, c_norm)["diff_rows"]

    if t_norm == c_norm:
        score = 100.0
    else:
        score = round(100.0 * (0.55 * exact_ratio + 0.35 * mnem_ratio + 0.10 * len_ratio), 1)
        if score >= 100.0:
            score = 99.9

    if score >= 100.0:
        verdict = "MATCH" if len(uncompared) > 1 else "EXACT MATCH"
    elif score >= 85.0:
        verdict = "NEAR MATCH"
    elif score >= 65.0:
        verdict = "CLOSE SHAPE"
    else:
        verdict = "DIVERGENT"

    return {
        "score": score,
        "exact_pct": round(100.0 * exact_ratio, 1),
        "mnemonic_pct": round(100.0 * mnem_ratio, 1),
        "length_pct": round(100.0 * len_ratio, 1),
        "diff_rows": diff_rows,
        "verdict": verdict,
        "uncompared": uncompared,
    }


def _http_json(url: str, payload: dict[str, Any] | None = None, *, api_key: str = "", opener=None) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": "open-decomp-library-fingerprint/0.3"}
    if api_key:
        hdrs["Authorization"] = f"Bearer {api_key}"
    data = None
    method = "GET"
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    fn = opener or urllib.request.urlopen
    with fn(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def _compile_cells_remote(
    source: str,
    symbol: str,
    lang: str,
    cells: list[dict[str, str]],
    url: str,
    *,
    api_key: str = "",
    poll_timeout: float = 90.0,
    opener=None,
) -> list[dict[str, Any]]:
    """Fan out clean-room snippet cells via /api/v1/playground_matrix (ZERO target ASM sent)."""
    base = url.rstrip("/")
    compiled: list[dict[str, Any]] = []
    # Matrix API caps at 8 cells per batch; chunk automatically
    chunk_sz = pgm.MATRIX_MAX_CELLS
    for start in range(0, len(cells), chunk_sz):
        batch = cells[start:start + chunk_sz]
        if len(batch) == 1:
            # Pad with duplicate only if single trailing cell, or call playground_compile directly
            c0 = batch[0]
            sub = _http_json(f"{base}/api/v1/playground_compile", {
                "toolchain": c0["toolchain"], "symbol": symbol, "lang": lang,
                "flags": c0["flags"], "flags_b": c0["flags"],
                "source_a": source, "source_b": source,
            }, api_key=api_key, opener=opener)
            job = sub.get("job") or {}
            jid = job.get("id", "")
            deadline = time.monotonic() + poll_timeout
            while job.get("status") in ("queued", "running") and time.monotonic() < deadline:
                time.sleep(0.6)
                job = (_http_json(f"{base}/api/v1/playground_job/{jid}", api_key=api_key, opener=opener)).get("job") or job
            compiled.append({
                "label": c0["label"], "toolchain": c0["toolchain"], "flags": c0["flags"],
                "status": job.get("status", "error"), "result": job.get("result") or {},
            })
            continue

        sub = _http_json(f"{base}/api/v1/playground_matrix", {
            "title": f"Fingerprint batch {start // chunk_sz + 1}",
            "symbol": symbol,
            "lang": lang,
            "source": source,
            "cells": batch,
        }, api_key=api_key, opener=opener)
        mx = sub.get("matrix") or {}
        mid = mx.get("id", "")
        deadline = time.monotonic() + poll_timeout
        while mx.get("status") in ("queued", "running") and time.monotonic() < deadline:
            time.sleep(0.7)
            mx = (_http_json(f"{base}/api/v1/playground_matrix/{mid}", api_key=api_key, opener=opener)).get("matrix") or mx
        for cell in mx.get("cells") or []:
            compiled.append({
                "label": cell.get("label") or cell.get("toolchain"),
                "toolchain": cell.get("toolchain", ""),
                "flags": cell.get("flags", ""),
                "status": cell.get("status", "error"),
                "result": cell.get("result") or {},
            })
    return compiled


def _compile_cells_offline(
    source: str,
    symbol: str,
    lang: str,
    cells: list[dict[str, str]],
    *,
    toolchains_path: str | None = None,
) -> list[dict[str, Any]]:
    reg = tcm.discover_toolchains(config_path=toolchains_path)
    out: list[dict[str, Any]] = []
    for c in cells:
        pr = {
            "toolchain": c["toolchain"],
            "symbol": symbol,
            "lang": lang,
            "flags": c["flags"],
            "flags_b": c["flags"],
            "source_a": source,
            "source_b": source,
        }
        try:
            res = probem.compile_ab_preview(pr, reg)
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        out.append({
            "label": c["label"],
            "toolchain": c["toolchain"],
            "flags": c["flags"],
            "status": "done" if res.get("ok") else "error",
            "result": res,
        })
    return out


def run_fingerprint(
    source: str,
    target_asm_text: str,
    *,
    symbol: str = "probe_fn",
    lang: str = "",
    suite_id: str = "x86-msvc",
    cells: list[dict[str, str]] | None = None,
    isa_id: str = "",
    url: str = "",
    api_key: str = "",
    offline: bool | None = None,
    remote: bool = False,
    toolchains_path: str | None = None,
    opener=None,
) -> dict[str, Any]:
    """Compile clean-room snippet across candidate compilers/flags and score strictly locally.

    Defaults to local-first when `offline is None` and `remote is False`: if every cell's toolchain is
    installed locally, compiles strictly offline without sending source over the network.
    """
    if offline is True and remote:
        raise ValueError("cannot specify both --local/--offline and --remote")
    if cells is None:
        if suite_id not in FINGERPRINT_SUITES:
            raise ValueError(f"unknown fingerprint suite {suite_id!r} (available: {', '.join(sorted(FINGERPRINT_SUITES))})")
        suite = FINGERPRINT_SUITES[suite_id]
        cells = list(suite["cells"])
        eff_isa = isa_id or suite["isa"]
    else:
        eff_isa = isa_id or pgm.isa_for_toolchain(cells[0]["toolchain"] if cells else "base")

    target_insns = parse_target_asm(target_asm_text, eff_isa)
    if not target_insns:
        raise ValueError("target assembly contained zero parseable instructions")

    missing_local: list[str] = []
    if offline is True:
        use_offline = True
    elif remote or offline is False or opener is not None:
        use_offline = False
    else:
        reg = tcm.discover_toolchains(config_path=toolchains_path)
        missing_local = sorted({c["toolchain"] for c in cells if not tcm.resolve_toolchain(c["toolchain"], reg)})
        if not missing_local:
            use_offline = True
        else:
            base = (url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").rstrip("/")
            raise RuntimeError(
                f"missing local toolchain(s) ({', '.join(missing_local)}) (checked CWD, parent dirs, PATH, and ODL_TOOLCHAINS). "
                f"Pass --remote to compile this clean-room snippet on {base} (target ASM stays local), or --toolchains <path>."
            )

    if use_offline:
        compiled = _compile_cells_offline(source, symbol, lang, cells, toolchains_path=toolchains_path)
    else:
        guardm.check_content(source, "source")
        base = (url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").rstrip("/")
        if opener is None:
            print(f"[odl fingerprint] compiling clean-room snippet on remote farm {base} (target ASM stays local)", file=sys.stderr)
        key = api_key or os.environ.get("ODL_API_KEY", "").strip()
        compiled = _compile_cells_remote(source, symbol, lang, cells, base, api_key=key, opener=opener)

    ranked: list[dict[str, Any]] = []
    for c in compiled:
        res = c.get("result") or {}
        unmeasured = str(res.get("not_measured") or "")      # a flag was dropped: this is the code of other flags
        if c.get("status") == "done" and res.get("ok") and not unmeasured:
            cand_insns = list(res.get("a_instructions") or [])
            sc = score_asm_similarity(target_insns, cand_insns, eff_isa)
            ranked.append({
                "label": c["label"],
                "toolchain": res.get("toolchain") or c["toolchain"],
                "compiler_version": res.get("compiler_version") or "",
                "flags": c["flags"],
                "status": "done",
                "insn_count": len(cand_insns),
                "a_instructions": cand_insns,
                **sc,
            })
        else:
            ranked.append({
                "label": c["label"],
                "toolchain": c["toolchain"],
                "compiler_version": "",
                "flags": c["flags"],
                "status": "error",
                "insn_count": 0,
                "score": -1.0,
                "exact_pct": 0.0,
                "mnemonic_pct": 0.0,
                "length_pct": 0.0,
                "diff_rows": len(target_insns),
                "verdict": "NOT MEASURED" if unmeasured else "ERROR",
                "error": str(res.get("error") or unmeasured or "compile failed"),
            })

    ranked.sort(key=lambda r: (-r["score"], r["diff_rows"], r["label"]))
    return {
        "suite": suite_id if cells is not None else "custom",
        "isa": eff_isa,
        "symbol": symbol,
        "target_insn_count": len(target_insns),
        "target_instructions": target_insns,
        "mode": "offline" if use_offline else "remote-zero-leak",
        "zero_leak": True,
        "candidates": ranked,
        "best": ranked[0] if ranked and ranked[0]["status"] == "done" else None,
    }


def format_fingerprint_report(res: dict[str, Any], *, top: int = 10, show_diff: bool = False) -> str:
    lines = [
        f"ODL Zero-Leak Compiler & Flag Fingerprinter ({res['mode']} · ISA={res['isa']} · target={res['target_insn_count']} insns)",
        "  Zero target assembly bytes left this machine.",
        "",
        f"  {'RANK':<5} {'SCORE':>6}  {'EXACT':>6}  {'MNEM':>6}  {'DIFF':>4}  {'VERDICT':<12}  COMPILER / FLAGS",
        "  " + "-" * 86,
    ]
    cands = (res.get("candidates") or [])[:max(1, top)]
    for i, c in enumerate(cands, 1):
        if c["status"] != "done":
            lines.append(f"  #{i:<4}    ERR       -       -     -  {c['verdict']:<12}  {c['label']} ({c.get('error','')[:90]})")
            continue
        ver = f" {c['compiler_version']}" if c.get("compiler_version") else ""
        lines.append(
            f"  #{i:<4} {c['score']:5.1f}%  {c['exact_pct']:5.1f}%  {c['mnemonic_pct']:5.1f}%  {c['diff_rows']:>4}  "
            f"{c['verdict']:<12}  {c['label']} [{c['toolchain']}{ver}]  {c['flags']}"
        )
    best = res.get("best")
    if best and best.get("uncompared"):
        lines.append(f"\n  Not compared: {', '.join(best['uncompared'])}.")
    if show_diff and best and best.get("a_instructions"):
        diff = pgm.align_asm_diff(res["target_instructions"], best["a_instructions"])
        lines.append(f"\nBest candidate diff vs local target ({best['label']} · {best['score']:.1f}%):")
        for r in diff["rows"]:
            mark = " " if r["kind"] == "same" else ("!" if r["kind"] == "changed" else ("-" if r["kind"] == "only_a" else "+"))
            lines.append(f"  {mark} {r['a']:<40} | {r['b']}")
    return "\n".join(lines)
