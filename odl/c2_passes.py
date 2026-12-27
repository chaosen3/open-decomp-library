"""Clean-room Visual C++ Backend (`c2.dll`) Compiler-Pass Index.

Links empirically verified MSVC x86/x64 claims in ODL to the corresponding backend compiler
passes, `.obj` translation units, and Microsoft published PDB symbol entry points in
`/facts?project=msvc2012-c2` (from NoahBPeterson/MSVC-2012-Decomp `data/functions.csv`).

The functions and object files below are those of the 2012 x64 back end (17.00.61030). Other versions
lack some of them, so a claim shows only what `odl.c2_functions` found in its own compiler: the
listed functions it has, and those that take the place of the others. The summaries name no
function, because they are shown for every version.

Strictly clean-room: symbol names, `.obj` unit names, and virtual addresses only —
zero binary bytes, zero disassembly, zero Microsoft source code.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any

from . import c2_functions as c2fm


@dataclasses.dataclass(frozen=True)
class C2Pass:
    id: str
    title: str
    stage: str
    summary: str
    units: tuple[str, ...]
    anchor_symbols: tuple[tuple[str, str, str], ...]   # (va, clean_name, unit)
    symptoms: tuple[str, ...]
    patterns: tuple[str, ...]
    keywords: tuple[str, ...]                          # case-insensitive regexes on title/fix/body
    msvc_eras: str = "Visual C++ 2005 to 2019 (`c2.dll`)"


# All 12 core MSVC backend passes verified directly against msvc2012-c2.sqlite3 (10,326 MS-PDB symbols)
C2_PASSES: tuple[C2Pass, ...] = (
    C2Pass(
        id="regalloc-ncolor",
        title="Register Coloring & Spills",
        stage="Allocation",
        summary="Graph-coloring register allocator. Governs register choice, spill insertion, live-range splitting, and callee-saved push/pop order. Visual C++ 2005 and 2008 have only the older allocator (`color.obj`); 2012 and later have a newer one (`ncolor.obj`) beside it.",
        units=("ncolor.obj", "color.obj", "interf.obj", "globregs.obj"),
        anchor_symbols=(
            ("0x10066390", "NColor", "ncolor.obj"),
            ("0x1006cfa0", "NColPostspill", "ncolor.obj"),
            ("0x100ca950", "NColSpillAllocatedReg", "ncolor.obj"),
            ("0x101bbb10", "Spillcosts", "color.obj"),
        ),
        symptoms=("register-swap",),
        patterns=("save-order",),
        keywords=(r"\bregalloc\b", r"\bspill", r"\bcoloring\b", r"\bregister\s+(?:swap|choice|alloc)"),
        msvc_eras="Visual C++ 2005 to 2019 (`color.obj`), 2012 to 2019 (`ncolor.obj`)",
    ),
    C2Pass(
        id="stackpack-frame",
        title="Stack Frame Packing, Home Space & Security Cookies",
        stage="Frame & ABI",
        summary="Packs local stack slots by liveness, allocates Win64 32-byte parameter home space, places `/GS` security cookies, and toggles `/Oy` frame-pointer omission.",
        units=("stackpack.obj", "mdmisc.obj", "mdmiscw.obj", "unwindmd.obj"),
        anchor_symbols=(
            ("0x100e1b40", "StackPack::ColorStackElements", "stackpack.obj"),
            ("0x10091ff0", "StackPack::StkAllocateSecurityCookie", "stackpack.obj"),
            ("0x10065930", "NColAttemptToReuseParamHome", "ncolor.obj"),
            ("0x1008fa80", "MdmUsesParamHomeLocations", "mdmisc.obj"),
            ("0x1006c4c0", "MdmCalculateFrameInfo", "mdmisc.obj"),
        ),
        symptoms=("home-slot", "frame-size", "stack-layout", "ebp-frame"),
        patterns=(),
        keywords=(r"\bhome[\s_-]?slot", r"__security_cookie", r"/GS-?", r"/Oy-?", r"\bleave\b", r"\bframe\s+pointer", r"stack\s+slot"),
    ),
    C2Pass(
        id="eh-unwind",
        title="C++ Exception Handling, State Numbering & SEH",
        stage="Exceptions",
        summary="Assigns C++ EH state numbers, lowers destructor unwind actions, and emits Win64 `__CxxFrameHandler3` (FH3, through 19.16) / `__CxxFrameHandler4` (FH4, default in 19.29) or Win32 `fs:[0]` SEH chains under `/EHsc`.",
        units=("ehexcept.obj", "sehgenw.obj", "ip-except.obj", "unwindmd.obj"),
        anchor_symbols=(
            ("0x1010a020", "EhStateNumbering", "ehexcept.obj"),
            ("0x10225080", "postprocess_CxxEH", "ehexcept.obj"),
            ("0x100457c0", "EhMakeFunclet", "ehexcept.obj"),
            ("0x100bc630", "canon_OPDTORACTION", "ehexcept.obj"),
        ),
        symptoms=("eh-frame",),
        patterns=(),
        keywords=(r"/EHsc", r"__CxxFrameHandler[34]?", r"\bfh[34]\b", r"__ehhandler", r"\bfs:\[?0\]?", r"\bunwind\b", r"state-slot"),
    ),
    C2Pass(
        id="question-cmov",
        title="Conditional Select, CMOV & SetCC Lowering",
        stage="Control Flow",
        summary="Converts simple `if`/ternary expressions into branchless `cmov`, `setcc`, `sbb`, or (MSVC 19.00 and later) scalar `minss`/`maxss` clamp sequences.",
        units=("question.obj", "ssa_alias.obj"),
        anchor_symbols=(
            ("0x100468b0", "QuesTryCMovPattern", "question.obj"),
            ("0x10045940", "QuesTrySetCCPattern", "question.obj"),
            ("0x10045180", "QuesTrySBBPattern", "question.obj"),
            ("0x1009bd50", "SsaSearchCmovs", "ssa_alias.obj"),
        ),
        symptoms=(),
        patterns=("cmov-vs-branch", "compare-form"),
        keywords=(r"\bcmov", r"\bsetcc\b", r"\bternary\b", r"branchless", r"\bv?(?:min|max)s[sd]\b"),
    ),
    C2Pass(
        id="sched-storecombine",
        title="Instruction Scheduling & Store Combining",
        stage="Scheduling",
        summary="Orders memory loads, stores, and ALU ops by their dependencies. Visual C++ 2012 and later also merge adjacent stores of constants into wider ones, in 2019 up to a whole XMM register.",
        units=("sched.obj", "storecombine.obj"),
        anchor_symbols=(
            ("0x100bf7e0", "Schedule", "sched.obj"),
            ("0x100e5600", "SchSelectInstrs", "sched.obj"),
            ("0x1007e0e0", "PpSsaBlockSIMD", "storecombine.obj"),
        ),
        symptoms=("store-order", "load-order"),
        patterns=("byte-store",),
        keywords=(r"store[\s_-]*order", r"load[\s_-]*order", r"store[\s_-]*combin", r"\bvolatile\b", r"\bschedul"),
    ),
    C2Pass(
        id="inline-ltcg",
        title="Inlining & Whole-Program LTCG",
        stage="Interprocedural",
        summary="Evaluates `/Ob1` / `/Ob2` / `/Ob3` (MSVC 19.2x) inline heuristics, copies inlined bodies into the caller, emits guarded speculative devirtualization in MSVC 19.29, and drives `/GL` cross-TU optimizations.",
        units=("inline.obj", "ptinl.obj", "pogoinline.obj", "ltcg.obj"),
        anchor_symbols=(
            ("0x100bba70", "GetInlineCandidates", "inline.obj"),
            ("0x100ba7b0", "InlineInlinee", "inline.obj"),
            ("0x1004b210", "PtInlMakeInlineeCopy", "ptinl.obj"),
            ("0x10060930", "ActualsToFormals", "inline.obj"),
        ),
        symptoms=("inlining",),
        patterns=("call-target",),
        keywords=(r"/Ob[0123]", r"\binlin(?:e|ed|ing)\b", r"\b__forceinline\b", r"\bltcg\b", r"speculative\s+devirt", r"devirtualiz"),
    ),
    C2Pass(
        id="switch-lowering",
        title="Switch Jump-Table & Compare-Tree Lowering",
        stage="Control Flow",
        summary="Decides whether a `switch` lowers to an indexed indirect jump table (`jmp DWORD PTR [reg*4]`) or a balanced `cmp`/`je`/`jg` decision tree.",
        units=("fg.obj", "lower.obj", "switch.obj"),
        anchor_symbols=(
            ("0x1011b380", "FgLowerSwitches", "fg.obj"),
            ("0x10155030", "LoSwitch", "lower.obj"),
            ("0x101e6490", "SwNoDefPossibleCollapseCount", "switch.obj"),
        ),
        symptoms=(),
        patterns=(),
        keywords=(r"\bjump[\s_-]*table\b", r"\bswitch\b", r"case\s+labels?", r"jmp\s+dword\s+ptr"),
    ),
    C2Pass(
        id="tail-epilogue",
        title="Tail-Call & Common-Tail Merging",
        stage="Control Flow",
        summary="Converts eligible forwarding calls into sibling tail jumps and merges identical function exits into a shared epilogue.",
        units=("fgopt.obj", "ssapeeps.obj", "misc.obj"),
        anchor_symbols=(
            ("0x100b4e10", "FgDoCommonTailMerge", "fgopt.obj"),
            ("0x100b4d10", "FgTryCommonTailMerge", "fgopt.obj"),
            ("0x10081c60", "PpSsaIsTailMergeCand", "ssapeeps.obj"),
            ("0x1016d460", "MscCollectRegsKilledByTailcall", "misc.obj"),
        ),
        symptoms=("tail-call", "branch-layout"),
        patterns=("return-shape",),
        keywords=(r"\btail[\s_-]*call", r"\btail[\s_-]*jump", r"shared\s+epilogue", r"early\s+return"),
    ),
    C2Pass(
        id="loop-strength",
        title="Loop Rotation, Unrolling & Strength Reduction",
        stage="Loops",
        summary="Transforms top-tested loops into bottom-tested rotated loops, hoists loop invariants, unrolls loops with a fixed trip count, and turns scaled struct-stride indexing into additive pointer walks.",
        units=("lur.obj", "globlopt.obj", "lg.obj", "globopt.obj"),
        anchor_symbols=(
            ("0x1015e900", "LoptStrengthReduce", "globlopt.obj"),
            ("0x1004a8c0", "LurTryStrengthReduceVar", "lur.obj"),
            ("0x100866b0", "LurUnroll", "lur.obj"),
            ("0x100483b0", "LgDontDupLoopTest", "lg.obj"),
            ("0x10157220", "LoptHoistFinalValues", "globlopt.obj"),
        ),
        symptoms=("loop-rotation",),
        patterns=(),
        keywords=(r"strength[\s_-]*reduc", r"stride", r"countdown\s+loop", r"loop\s+bound", r"post-?decrement", r"unroll", r"\bfixed[\s_-]*trip"),
    ),
    C2Pass(
        id="ssa-peeps-dse",
        title="SSA Peepholes, Alias Analysis & Dead-Store Elimination",
        stage="Optimization",
        summary="Eliminates dead stores, folds redundant moves/zero-idioms/widths, reassociates distributive arithmetic and writes `sub 1` for `dec` (MSVC 19.00 and later), and determines whether memory loads can stay cached across calls.",
        units=("ssapeeps.obj", "ssapeepscommon.obj", "peeps.obj", "ssa_alias.obj", "globopt.obj"),
        anchor_symbols=(
            ("0x1007ce80", "SsaPeeps", "ssapeeps.obj"),
            ("0x1007cec0", "PpSsaDeadStores", "ssapeepscommon.obj"),
            ("0x1009cb80", "GoptDeadStores", "globopt.obj"),
            ("0x1005b4e0", "SsaOptIsAliasedRenameCandidate", "ssa_alias.obj"),
            ("0x1013f110", "CleanSsaMdIsRedundantLoad", "ssapeeps.obj"),
        ),
        symptoms=("dead-store",),
        patterns=("zero-idiom", "width-extend", "lea-arith", "imm-diff"),
        keywords=(r"\bdead[\s_-]*store", r"\bmovzx\b", r"\bmovsx\b", r"\bxor\s+e?ax", r"/O1\b", r"push\s+imm", r"\bRVO\b", r"\bNRVO\b", r"reassociat"),
    ),
    C2Pass(
        id="float-simd",
        title="Floating-Point Folding, Constants & Auto-Vectorization",
        stage="Float & SIMD",
        summary="Controls `/fp:fast` vs `/fp:precise` algebraic folding, `.rdata` float/double literal pooling, x87 vs `/arch:SSE2` vs `/arch:AVX2` VEX/FMA lowering, and (Visual C++ 2012 and later) SIMD auto-vectorization.",
        units=("optimize.obj", "misc.obj", "vect.obj", "vect_dd.obj"),
        anchor_symbols=(
            ("0x10061bc0", "OptApplyFloatArith", "optimize.obj"),
            ("0x100f40b0", "MscAddFloatConstSsr", "misc.obj"),
            ("0x10173ff0", "VECT_GenSIMDInstructions", "vect.obj"),
            ("0x10068180", "MscIsFloatOrVectorConstant", "misc.obj"),
        ),
        symptoms=("x87-fpu-stack", "constant-load"),
        patterns=("simd-move",),
        keywords=(r"/fp:(?:fast|precise)", r"/arch:(?:SSE|SSE2|AVX2?|IA32)", r"\bx87\b", r"\b__m128\b", r"\bv?mulss\b", r"\bv?movaps\b", r"\bvfmadd\w*\b", r"\bymm\d+\b", r"float\s+literal"),
    ),
    C2Pass(
        id="lowering-intrinsics",
        title="Tuple Lowering, Calling Conventions, Div/Pow2 & Intrinsics",
        stage="Lowering",
        summary="Lowers high-level ops to x86/x64 tuples, handles signed power-of-two division, calling conventions (`__thiscall`/`__fastcall`/`__stdcall`, `/Gr`, sret), vtable stores, and `_Interlocked*` / `memcpy` intrinsics.",
        units=("lower.obj", "lowerw.obj", "cgintrin.obj", "cg.obj"),
        anchor_symbols=(
            ("0x10146070", "LoLowerTuple", "lower.obj"),
            ("0x1014d5f0", "LoDivOrRemByPow2", "lower.obj"),
            ("0x10151f20", "CgiLowerIntrin", "cgintrin.obj"),
            ("0x10152e80", "CgiMemcpy", "cgintrin.obj"),
            ("0x101f27f0", "WvmChangeToInterlocked", "lowerw.obj"),
        ),
        symptoms=("calling-conv",),
        patterns=("push-arg-order", "lock-prefix", "vtable-store"),
        keywords=(r"\b__fastcall\b", r"\b__thiscall\b", r"\b__stdcall\b", r"/Gr\b", r"\bsret\b", r"\bvftable\b", r"\bvptr\b", r"Interlocked", r"power-of-two", r"\bcdq\b", r"\bPOD\b"),
    ),
)

_COMPILED_KW: dict[str, tuple[re.Pattern[str], ...]] = {
    p.id: tuple(re.compile(rx, re.I) for rx in p.keywords)
    for p in C2_PASSES
}


def is_msvc_claim(claim: dict[str, Any]) -> bool:
    """Return True if a claim applies to an x86/x64 MSVC toolchain (excluding PPC/X360/GCC/Clang/MinGW)."""
    secs = [str(s).lower() for s in (claim.get("sections") or ())]
    isa = str(claim.get("isa_pack") or "").lower()
    if any(s.startswith(("x64/msvc", "x86/msvc")) or s == "mw/c2-backend" for s in secs):
        return True
    if any(s.startswith(("ppc/", "x360/")) for s in secs) or isa == "ppc-mwcc":
        return False
    pr = claim.get("probe")
    if isinstance(pr, dict):
        tc = str(pr.get("toolchain") or "").lower()
        if tc.startswith(("x64/msvc", "x86/msvc")):
            return True
        if tc:
            return False
    if any(any(tok in s for tok in ("mingw", "gcc", "clang", "mwcc", "ido")) for s in secs):
        return False
    return isa in ("x64-msvc", "x86-msvc")


def match_claim_passes(claim: dict[str, Any], *, max_passes: int = 3) -> list[dict[str, Any]]:
    """Return the most relevant `c2.dll` backend compiler passes for an MSVC claim.

    Functions and object files are those of the claim's own compiler (see `c2_functions.in_compiler`).
    """
    if not is_msvc_claim(claim):
        return []
    own = c2fm.compiler_of(claim)
    c_syms = set(str(s).lower() for s in (claim.get("symptoms") or ()))
    c_pats = set(str(p).lower() for p in (claim.get("patterns") or ()))
    hay = " ".join([
        str(claim.get("title") or ""),
        str(claim.get("fix") or ""),
        " ".join(str(t) for t in (claim.get("tags") or ())),
        str(claim.get("body") or "")[:600],
    ])

    scored: list[tuple[int, int, C2Pass, list[str]]] = []
    for idx, p in enumerate(C2_PASSES):
        score = 0
        reasons: list[str] = []
        sym_hits = [s for s in p.symptoms if s in c_syms]
        pat_hits = [x for x in p.patterns if x in c_pats]
        if sym_hits:
            score += 4 * len(sym_hits)
            reasons.extend(f"symptom:{s}" for s in sym_hits)
        if pat_hits:
            score += 3 * len(pat_hits)
            reasons.extend(f"pattern:{x}" for x in pat_hits)
        kw_hits = sum(1 for rx in _COMPILED_KW[p.id] if rx.search(hay))
        if kw_hits:
            score += 2 * min(3, kw_hits)
            if not reasons:
                reasons.append("codegen-match")
        if score > 0:
            scored.append((score, -idx, p, reasons))

    scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
    out: list[dict[str, Any]] = []
    for score, _neg, p, reasons in scored[: max(1, max_passes)]:
        out.append({
            "id": p.id,
            "title": p.title,
            "stage": p.stage,
            "summary": p.summary,
            "msvc_eras": p.msvc_eras,
            **c2fm.in_compiler(p.anchor_symbols, p.units, own),
            "score": score,
            "reasons": reasons[:4],
        })
    return out


def claim_passes(claim: dict[str, Any]) -> dict[str, Any]:
    """The API answer for one claim: its compiler (empty when that is not Visual C++) and the passes that match it."""
    own = c2fm.compiler_of(claim) if is_msvc_claim(claim) else None
    return {
        "target": own.build if own else "",
        "compiler": own.label if own else "",
        "claim_id": claim["id"],
        "title": claim["title"],
        "passes": match_claim_passes(claim, max_passes=5),
    }


def reference_functions(p: Any) -> list[dict[str, str]]:
    """Every function listed for an MSVC pass, with the versions that have it (for the pages about passes)."""
    return [
        {"va": va, "name": nm, "unit": u, "href": f"/fn/{va}?project={c2fm.FACTS_PROJECT}",
         "versions": c2fm.function_versions(nm)}
        for va, nm, u in p.anchor_symbols
    ]


def reference_units(p: Any) -> list[dict[str, str]]:
    return [{**u, "versions": c2fm.unit_versions(u["unit"])} for u in c2fm.unit_links(p.units, c2fm.REFERENCE)]


def build_pass_index(claims: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the full `c2.dll` compiler-pass catalog populated with matching live ODL claims."""
    pass_claims: dict[str, list[dict[str, Any]]] = {p.id: [] for p in C2_PASSES}
    linked_claim_ids: set[str] = set()

    for c in claims:
        matched = match_claim_passes(c, max_passes=2)
        if not matched:
            continue
        linked_claim_ids.add(c["id"])
        mc = c.get("latest_machine_check")
        is_ver = bool(mc and mc.get("agrees"))
        brief_c = {
            "id": c["id"],
            "title": c["title"],
            "isa_pack": c.get("isa_pack", ""),
            "verified": is_ver,
            "sections": list(c.get("sections") or ()),
            "href": f"/claim/{c['id']}",
        }
        for mp in matched:
            pass_claims[mp["id"]].append(brief_c)

    passes_out: list[dict[str, Any]] = []
    for p in C2_PASSES:
        clist = pass_claims[p.id]
        passes_out.append({
            "id": p.id,
            "title": p.title,
            "stage": p.stage,
            "summary": p.summary,
            "msvc_eras": p.msvc_eras,
            "units": reference_units(p),
            "anchor_symbols": reference_functions(p),
            "stand_ins": c2fm.stand_ins(p.anchor_symbols),
            "symptoms": list(p.symptoms),
            "patterns": list(p.patterns),
            "claim_count": len(clist),
            "claims": clist,
        })

    return {
        "target": "c2.dll 17.00.61030",
        "functions_from": c2fm.REFERENCE,
        "functions_checked_in": c2fm.checked_compilers(),
        "project": "msvc2012-c2",
        "upstream": "NoahBPeterson/MSVC-2012-Decomp",
        "pass_count": len(passes_out),
        "linked_claims": len(linked_claim_ids),
        "passes": passes_out,
    }
