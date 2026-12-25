"""Multi-Compiler Backend Pass Atlas for The Open Decompilation Library.

Generalizes the `c2.dll` compiler-pass index (`odl.c2_passes`) across all major
compiler families supported by ODL:
  - `msvc`     — Visual C++ 2003–2012 x86/x64 (`c2.dll`, linked to 10,326 MS-PDB symbols)
  - `xenon`    — Xbox 360 Xenon PowerPC MSVC (`c2.dll` PPC / VMX128)
  - `mwcc`     — Metrowerks CodeWarrior PowerPC (`mwcc` GameCube & Wii)
  - `ido`      — SGI IDO MIPS (`cfe` / `uopt` / `ugen` / `as1`, N64 5.3–7.1)
  - `agbcc`    — GBA `pret/agbcc` & `old_agbcc` (GCC 2.95 ARM7TDMI Thumb RTL)
  - `gcc-llvm` — Modern GCC & LLVM/Clang (x86, x64, ARM, AArch64, MIPS, PPC, SH-4, M68k)

Strictly clean-room: compiler architecture documentation, public flag semantics,
open-source pass names, and public MS-PDB symbol entry points only — zero binary
bytes, zero retail disassembly, zero proprietary source code.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any

from . import c2_passes as c2pm


@dataclasses.dataclass(frozen=True)
class CompilerFamily:
    id: str
    name: str
    short_name: str
    question_title: str
    subtitle: str
    eras: str
    provenance: str
    facts_project: str = ""
    default_tpl: str = ""


@dataclasses.dataclass(frozen=True)
class CompilerPass:
    id: str
    family: str
    title: str
    stage: str
    summary: str
    eras: str
    units: tuple[str, ...]
    anchor_symbols: tuple[tuple[str, str, str], ...]   # (va, clean_name, unit)
    flags: tuple[str, ...]
    symptoms: tuple[str, ...]
    patterns: tuple[str, ...]
    keywords: tuple[str, ...]


FAMILIES: tuple[CompilerFamily, ...] = (
    CompilerFamily(
        id="msvc",
        name="MSVC c2.dll (x86 / x64)",
        short_name="MSVC c2.dll",
        question_title="Why Did MSVC Do That?",
        subtitle="Visual C++ 2003–2019 (13.10–19.29) x86/x64 backend passes cross-linked to public Microsoft PDB symbols (`c2.dll 17.00.61030`).",
        eras="MSVC 7.1 (2003) – 19.29 (2019)",
        provenance="Public Microsoft PDB metadata via NoahBPeterson/MSVC-2012-Decomp (`msvc2012-c2`).",
        facts_project="msvc2012-c2",
        default_tpl="x64/msvc-17.00",
    ),
    CompilerFamily(
        id="xenon",
        name="Xbox 360 Xenon MSVC (PPC)",
        short_name="Xenon MSVC",
        question_title="Why Did Xenon MSVC Do That?",
        subtitle="Xbox 360 XDK PowerPC MSVC backend (`c2.dll` PPC): VMX128 vectorization, 64-bit GPR ABI, and Xenon scheduling.",
        eras="XDK MSVC 14.00 (2005) – 16.00 (2010)",
        provenance="Clean-room empirical probes verified on Xenon MSVC 14.00 & 16.00 + public XDK ABI documentation.",
        default_tpl="ppc/msvc-x360",
    ),
    CompilerFamily(
        id="mwcc",
        name="CodeWarrior PPC (mwcc)",
        short_name="CodeWarrior mwcc",
        question_title="Why Did CodeWarrior Do That?",
        subtitle="Metrowerks CodeWarrior PowerPC backend passes governing GameCube and Wii codegen (`mwcc` 1.2.5n – 4.3).",
        eras="MWCC GC 1.2.5n – 2.4.7 / Wii 1.0 – 1.7",
        provenance="Clean-room empirical probes verified on MWCC 1.2.5n, 2.4.7, and Wii 1.7 + public EABI documentation.",
        default_tpl="ppc/mwcc-2.4.7",
    ),
    CompilerFamily(
        id="ido",
        name="SGI IDO MIPS (cfe / uopt / ugen / as1)",
        short_name="SGI IDO MIPS",
        question_title="Why Did SGI IDO Do That?",
        subtitle="MIPSpro / SGI IDO multi-binary pipeline (`cfe` front-end, `uopt` global optimizer, `ugen` lowering, `as1` scheduler) for N64.",
        eras="SGI IDO 5.3 · 6.2 · 7.1 (MIPS I–III)",
        provenance="Clean-room empirical probes verified on SGI IDO 5.3 & 7.1 + public MIPSpro / IRIX compiler manuals.",
        default_tpl="mips/ido-5.3",
    ),
    CompilerFamily(
        id="agbcc",
        name="GBA agbcc (GCC 2.95 ARM7TDMI)",
        short_name="GBA agbcc",
        question_title="Why Did agbcc Do That?",
        subtitle="GNU CC 2.95 ARM7TDMI Thumb RTL pipeline (`pret/agbcc` & `old_agbcc`): narrow shift-extension, low-reg reload, and literal pools.",
        eras="GCC 2.95 / pret agbcc & old_agbcc (GBA)",
        provenance="Open-source GPLv2 `pret/agbcc` RTL passes verified live via clean-room GBA Thumb probes.",
        default_tpl="arm/agbcc",
    ),
    CompilerFamily(
        id="gcc-llvm",
        name="Modern GCC & LLVM / Clang",
        short_name="GCC & Clang",
        question_title="Why Did GCC / Clang Do That?",
        subtitle="GIMPLE / RTL (GCC) and LLVM IR / SelectionDAG (Clang) optimization passes across x86, x64, ARM, AArch64, MIPS, PPC, SH-4, and M68k.",
        eras="GCC 12–14 · Clang/LLVM 16–19 · MinGW-w64",
        provenance="Open-source GCC & LLVM pass pipelines verified live across 9+ cross-compiler targets.",
        default_tpl="x64/gcc",
    ),
)

FAMILY_BY_ID: dict[str, CompilerFamily] = {f.id: f for f in FAMILIES}

# Infer key flags per c2.dll pass for display in the unified atlas
_C2_PASS_FLAGS: dict[str, tuple[str, ...]] = {
    "regalloc-ncolor": ("/O2", "/Ox", "/Og"),
    "stackpack-frame": ("/GS", "/GS-", "/Oy", "/Oy-"),
    "eh-unwind": ("/EHsc", "/EHa", "/GR"),
    "question-cmov": ("/O2", "/O1", "/arch:SSE2"),
    "sched-storecombine": ("/O2", "/Ot", "/Os"),
    "inline-ltcg": ("/Ob0", "/Ob1", "/Ob2", "/Ob3", "/GL"),
    "switch-lowering": ("/O2", "/Os", "/O1"),
    "tail-epilogue": ("/O2", "/Gy"),
    "loop-strength": ("/O2", "/Ot", "/Os"),
    "ssa-peeps-dse": ("/O2", "/O1", "/Og"),
    "float-simd": ("/fp:fast", "/fp:precise", "/arch:SSE", "/arch:SSE2", "/arch:AVX2", "/arch:IA32"),
    "lowering-intrinsics": ("/Oi", "/Gr", "/Gz", "/Gd"),
}


def _c2_to_compiler_passes() -> list[CompilerPass]:
    out: list[CompilerPass] = []
    for p in c2pm.C2_PASSES:
        out.append(CompilerPass(
            id=p.id,
            family="msvc",
            title=p.title,
            stage=p.stage,
            summary=p.summary,
            eras=p.msvc_eras,
            units=p.units,
            anchor_symbols=p.anchor_symbols,
            flags=_C2_PASS_FLAGS.get(p.id, ("/O2",)),
            symptoms=p.symptoms,
            patterns=p.patterns,
            keywords=p.keywords,
        ))
    return out


_NON_MSVC_PASSES: tuple[CompilerPass, ...] = (
    # ---- Xbox 360 Xenon MSVC (PPC) ----
    CompilerPass(
        id="xenon-vmx128-fp",
        family="xenon",
        title="VMX128 Vector Lowering, FMA & Single-Precision Float",
        stage="Float & SIMD",
        summary="Lowers `__vector4` / XMVector intrinsics to Xenon VMX128 (`vmaddfp`, `vperm`, `lvx`/`stvx`) and controls scalar `fmadds`/`fadds` vs `frsp` rounding under `/fp:fast` vs `/fp:precise`.",
        eras="Xbox 360 XDK MSVC 14.00 – 16.00",
        units=("vect.obj", "optimize.obj", "lower.obj"),
        anchor_symbols=(),
        flags=("/fp:fast", "/fp:precise", "/QVMX128", "/O2"),
        symptoms=("constant-load",),
        patterns=("simd-move",),
        keywords=(r"\bvmx128\b", r"\bfmadds?\b", r"\bfrsp\b", r"\b__vector4\b", r"/fp:(?:fast|precise)", r"\bfadds?\b", r"\bfmuls?\b"),
    ),
    CompilerPass(
        id="xenon-ppc-abi",
        family="xenon",
        title="Xenon PowerPC ABI, 64-bit GPRs, Shifts & Intrinsics",
        stage="Lowering",
        summary="Implements Xbox 360 PowerPC calling conventions (`r3`–`r10` args, `f1`–`f13` floats, 32-bit pointers in 64-bit GPRs), `rlwinm`/`srawi` sign-extension, `lwarx`/`stwcx.` atomics, and `/Oi` intrinsics.",
        eras="Xbox 360 XDK MSVC 14.00 – 16.00",
        units=("lower.obj", "cgintrin.obj", "mdmisc.obj"),
        anchor_symbols=(),
        flags=("/O2", "/Oi", "/Oy", "/GS-"),
        symptoms=("calling-conv", "frame-size", "stack-layout"),
        patterns=("width-extend", "lock-prefix", "vtable-store", "return-shape"),
        keywords=(r"\brlwinm\b", r"\bsrawi\b", r"\blwarx\b", r"\bstwcx", r"\bmflr\b", r"\bmtlr\b", r"\bblr\b", r"\bextsb\b", r"\bextsh\b", r"\bclrlwi\b"),
    ),
    CompilerPass(
        id="xenon-cfg-regalloc",
        family="xenon",
        title="Xenon Branch Prediction, Select (`fsel`) & Out-of-Line Prologues",
        stage="Control Flow",
        summary="Lowers float ternary clamps to branchless `fsel`, manages `isel`/branch layout, inlines under `/Ob1`/`/Ob2`, and emits `__savegprlr_*` / `__restgprlr_*` out-of-line save/restore helpers under `/Os` or high register pressure.",
        eras="Xbox 360 XDK MSVC 14.00 – 16.00",
        units=("ncolor.obj", "question.obj", "fgopt.obj", "inline.obj"),
        anchor_symbols=(),
        flags=("/O2", "/Os", "/Ob1", "/Ob2", "/EHsc"),
        symptoms=("register-swap", "inlining", "branch-layout", "tail-call", "loop-rotation"),
        patterns=("cmov-vs-branch", "save-order", "call-target", "compare-form"),
        keywords=(r"\bfsel\b", r"\b__savegpr", r"\b__restgpr", r"\bmtctr\b", r"\bbdnz\b", r"\binlin", r"\btail", r"\bswitch\b", r"\bbranch"),
    ),
    # ---- CodeWarrior PowerPC (mwcc) ----
    CompilerPass(
        id="mwcc-fmadd-fp",
        family="mwcc",
        title="FP Contraction (`fmadds`), `frsp` Rounding & Paired-Singles",
        stage="Float & SIMD",
        summary="Controls PowerPC fused multiply-add contraction (`fmadds`/`fnmsubs`) via `-fp fmadd` vs `-fp hard`, explicit single-precision `frsp` narrowing, and float-to-int `fctiwz` stack-temp sequences.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("FPContraction", "PPCFloatLower", "PairedSingles"),
        anchor_symbols=(),
        flags=("-fp hard", "-fp fmadd", "-fp_contract on/off", "-O4,p"),
        symptoms=("constant-load",),
        patterns=("simd-move",),
        keywords=(r"\bfmadds?\b", r"\bfnmsubs?\b", r"\bfrsp\b", r"\bfctiwz\b", r"\bfmr\b", r"\bfadds?\b", r"-fp\b", r"fp_contract", r"float\s+to\s+int"),
    ),
    CompilerPass(
        id="mwcc-sdata2-pool",
        family="mwcc",
        title="Small-Data Pooling (`.sdata` / `.sdata2`, `%r2` / `%r13` SDA)",
        stage="Data & Constants",
        summary="Routes small globals and float/double constants into `%r13`-relative `.sdata` or `%r2`-relative `.sdata2` according to `-sdata N` / `-sdata2 N`, replacing `lis`/`addi` pairs with single-instruction `lfs f1, sym@sda21(r0)` loads.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("SDAPooling", "ConstPool"),
        anchor_symbols=(),
        flags=("-sdata 8", "-sdata2 8", "-sdata 0", "-sdata2 0", "-pool on"),
        symptoms=("constant-load",),
        patterns=("imm-diff",),
        keywords=(r"\bsdata2?\b", r"@sda21", r"\blis\b", r"\bpool\b", r"\br2\b", r"\br13\b", r"float\s+constant", r"small\s+data"),
    ),
    CompilerPass(
        id="mwcc-regalloc-prolog",
        family="mwcc",
        title="GPR/FPR Coloring, `lmw`/`stmw` & `_savegpr` Frame Emission",
        stage="Allocation",
        summary="Allocates PowerPC `r3–r31` / `f1–f31`, chooses between inline `stw` sequences, `stmw`/`lmw` (`-use_lmw_stmw on`), and out-of-line `_savegpr_N` / `_restgpr_N` helpers (`-O4,s`), and orders callee-saved registers.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("Coloring", "PrologueEpilogue", "StackFrame"),
        anchor_symbols=(),
        flags=("-O4,p", "-O4,s", "-use_lmw_stmw on", "-schedule on"),
        symptoms=("register-swap", "frame-size", "stack-layout"),
        patterns=("save-order",),
        keywords=(r"\blmw\b", r"\bstmw\b", r"_savegpr", r"_restgpr", r"\bstwu\b", r"\bmflr\b", r"\bregalloc\b", r"\bprologue\b", r"\bcallee-?saved\b"),
    ),
    CompilerPass(
        id="mwcc-inliner-ipa",
        family="mwcc",
        title="Inlining Heuristics (`-inline auto/deferred`) & Interprocedural Opts",
        stage="Interprocedural",
        summary="Evaluates `-inline on`, `-inline auto`, `-inline deferred`, and `-ipa file` budgets; deferred inlining alters declaration-order expansion and local temporary lifetimes in C++ methods.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("Inliner", "IPA", "DeadCodeElim"),
        anchor_symbols=(),
        flags=("-inline on", "-inline auto", "-inline deferred", "-inline off", "-ipa file"),
        symptoms=("inlining", "dead-store"),
        patterns=("call-target", "vtable-store"),
        keywords=(r"-inline", r"\binlin(?:e|ed|ing)\b", r"\bdeferred\b", r"-ipa\b", r"\bvirtual\b", r"\bvtable\b", r"\bbl\b"),
    ),
    CompilerPass(
        id="mwcc-bitfield-rlwinm",
        family="mwcc",
        title="PowerPC Rotate-Mask (`rlwinm` / `rlwimi`), Sign-Ext & Strength Reduction",
        stage="Lowering",
        summary="Folds bitfields, masking, unsigned clamping, and shifts into single PowerPC `rlwinm`/`rlwimi`/`clrlwi`/`extrwi` instructions, and lowers signed division by powers of two into `srawi` + `addze`.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("PPCLower", "BitfieldLower", "Peephole"),
        anchor_symbols=(),
        flags=("-O4,p", "-O2", "-O0", "-char signed/unsigned"),
        symptoms=("calling-conv", "store-order", "load-order"),
        patterns=("width-extend", "zero-idiom", "lea-arith", "byte-store"),
        keywords=(r"\brlwinm\b", r"\brlwimi\b", r"\bclrlwi\b", r"\bextrwi\b", r"\bsrawi\b", r"\baddze\b", r"\bextsb\b", r"\bextsh\b", r"\bbitfield\b", r"power-of-two"),
    ),
    CompilerPass(
        id="mwcc-cfg-switch",
        family="mwcc",
        title="Counted Loops (`mtctr`/`bdnz`), CR Ops & Switch Lowering",
        stage="Control Flow",
        summary="Converts counted loops into hardware CTR loops (`mtctr` / `bdnz`), lowers `switch` blocks to jump tables (`bctr`) vs binary compare trees, and folds boolean checks into `cntlzw` + `rlwinm`.",
        eras="MWCC GC 1.2.5n – 2.4.7 · Wii 1.0 – 1.7",
        units=("LoopOpt", "SwitchLower", "BranchOpt"),
        anchor_symbols=(),
        flags=("-O4,p", "-O4,s", "-O1", "-opt speed/space"),
        symptoms=("loop-rotation", "branch-layout", "tail-call"),
        patterns=("cmov-vs-branch", "compare-form", "return-shape"),
        keywords=(r"\bmtctr\b", r"\bbdnz\b", r"\bcntlzw\b", r"\bbctr\b", r"\bswitch\b", r"jump[\s_-]*table", r"\bloop\b", r"\bbranch", r"\btail"),
    ),
    # ---- SGI IDO MIPS (N64) ----
    CompilerPass(
        id="ido-cfe-promote",
        family="ido",
        title="cfe Front-End Float/Double Promotion & K&R Argument Widening",
        stage="Front End",
        summary="IDO's C front end (`cfe`) defaults unsuffixed float literals (`1.0`) to `double`, inserting `cvt.d.s` / `add.d` / `cvt.s.d` unless suffixed (`1.0f`) or compiled with `-float`. Also controls `s32` vs `f32` prototype promotions.",
        eras="SGI IDO 5.3 · 6.2 · 7.1",
        units=("cfe",),
        anchor_symbols=(),
        flags=("-O2", "-float", "-mips2", "-Xcpluscomm"),
        symptoms=("constant-load",),
        patterns=("width-extend",),
        keywords=(r"\bcvt\.d\.s\b", r"\bcvt\.s\.d\b", r"\badd\.d\b", r"\bmul\.d\b", r"\badd\.s\b", r"\blwc1\b", r"\bldc1\b", r"float\s+literal", r"double\s+promot"),
    ),
    CompilerPass(
        id="ido-uopt-hoist",
        family="ido",
        title="uopt Global Optimizer, Loop Hoisting & Redundant Load Elimination",
        stage="Optimization",
        summary="IDO's `uopt` performs global CSE, dead-store elimination, loop-invariant code motion, and strength reduction at `-O2`/`-O3` (skipped at `-O1`). Sensitive to local temporary lifetimes, `volatile`, and fake-match pointer casts.",
        eras="SGI IDO 5.3 · 6.2 · 7.1",
        units=("uopt",),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-O3", "-g3"),
        symptoms=("loop-rotation", "dead-store", "load-order", "store-order", "register-swap"),
        patterns=("zero-idiom", "imm-diff"),
        keywords=(r"\buopt\b", r"-O[123]\b", r"\bhoist", r"\bvolatile\b", r"\bloop\b", r"\bcse\b", r"dead[\s_-]*store", r"temp(?:orary)?"),
    ),
    CompilerPass(
        id="ido-ugen-mips",
        family="ido",
        title="ugen MIPS Lowering, `-G` Small-Data `$gp` & Stack Frames",
        stage="Lowering",
        summary="Translates U-Code into MIPS instructions (`ugen`): decides `$gp`-relative vs `lui`/`addiu` addressing via `-G 0` / `-G 8`, allocates MIPS O32 stack frames (`addiu $sp, $sp, -N`), and handles `div`/`mult` + `mflo`/`mfhi`.",
        eras="SGI IDO 5.3 · 6.2 · 7.1",
        units=("ugen",),
        anchor_symbols=(),
        flags=("-G 0", "-G 8", "-mips1", "-mips2", "-mips3", "-non_shared"),
        symptoms=("frame-size", "stack-layout", "calling-conv"),
        patterns=("save-order", "width-extend", "byte-store", "return-shape"),
        keywords=(r"\bugen\b", r"-G\s*[0-9]+", r"\$gp\b", r"\blui\b", r"\baddiu\b", r"\bmult\b", r"\bmflo\b", r"\bsra\b", r"\bstack\b", r"\bo32\b"),
    ),
    CompilerPass(
        id="ido-as1-delayslot",
        family="ido",
        title="as1 Delay-Slot Scheduler, Branch Likely & Pipeline NOPs",
        stage="Scheduling",
        summary="IDO's `as1` reorders instructions into MIPS branch delay slots, selects `beql`/`bnel` (branch-likely) on `-mips2`, and inserts load-delay `nop` slots under `-mips1`.",
        eras="SGI IDO 5.3 · 6.2 · 7.1",
        units=("as1",),
        anchor_symbols=(),
        flags=("-mips1", "-mips2", "-O2", "-O1"),
        symptoms=("branch-layout", "load-order", "store-order"),
        patterns=("compare-form",),
        keywords=(r"\bas1\b", r"delay[\s_-]*slot", r"\bbeql\b", r"\bbnel\b", r"\bnop\b", r"-mips[123]\b", r"branch[\s_-]*likely", r"\bschedul"),
    ),
    CompilerPass(
        id="ido-switch-jump",
        family="ido",
        title="IDO Switch Jump-Table (`.rodata` `jr $at`) vs Compare Chains",
        stage="Control Flow",
        summary="Chooses between `.rodata` jump-table dispatch (`sltiu` + `sll` + `lw` + `jr`) and cascading `beq`/`slti` comparisons based on case density, range, and optimization level.",
        eras="SGI IDO 5.3 · 6.2 · 7.1",
        units=("ugen", "uopt"),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-g"),
        symptoms=("branch-layout",),
        patterns=("cmov-vs-branch", "compare-form"),
        keywords=(r"\bswitch\b", r"jump[\s_-]*table", r"\bjr\b", r"\bsltiu\b", r"case\s+labels?", r"rodata"),
    ),
    # ---- GBA pret/agbcc (GCC 2.95 ARM7TDMI Thumb RTL) ----
    CompilerPass(
        id="agbcc-thumb-ext",
        family="agbcc",
        title="thumb.md Narrow Integer Shift-Extension (`lsl #24` / `asr #24`)",
        stage="Lowering",
        summary="ARMv4T Thumb lacks `sxtb`/`sxth`/`uxtb`/`uxth`, so `thumb.md` widens `s8`/`u8`/`s16`/`u16` arithmetic via paired `lsl rN, rN, #24` + `asr`/`lsr rN, rN, #24` shifts (often eliminated by promoting loop variables to `s32`/`u32`).",
        eras="GBA pret/agbcc & old_agbcc (GCC 2.95)",
        units=("thumb.md", "expr.c", "optabs.c"),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-mthumb-interwork"),
        symptoms=("calling-conv",),
        patterns=("width-extend", "byte-store"),
        keywords=(r"\blsl\b", r"\basr\b", r"\blsr\b", r"#24\b", r"#16\b", r"\bldrb\b", r"\bldrh\b", r"\blds[bh]\b", r"sign[\s_-]*ext", r"zero[\s_-]*ext", r"narrow"),
    ),
    CompilerPass(
        id="agbcc-cse-loop",
        family="agbcc",
        title="GCC 2.95 RTL `cse` / `loop` Invariant Hoisting & Pointer Walks",
        stage="Optimization",
        summary="GCC 2.95's `cse.c` and `loop.c` hoist invariant expressions, convert indexed loops to pointer increments, and react strongly to `s32` vs `u32` counters and declaration order in `agbcc` vs `old_agbcc`.",
        eras="GBA pret/agbcc & old_agbcc (GCC 2.95)",
        units=("cse.c", "loop.c", "flow.c"),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-O0", "-fhex-asm"),
        symptoms=("loop-rotation", "dead-store", "load-order", "store-order"),
        patterns=("zero-idiom", "imm-diff"),
        keywords=(r"\bloop\b", r"\bcse\b", r"\bhoist", r"\binvariant\b", r"\bcountdown\b", r"\bpointer\b", r"agbcc"),
    ),
    CompilerPass(
        id="agbcc-reload-frame",
        family="agbcc",
        title="Thumb Low-Register `local-alloc` / `reload` & `r7` Frame Pointers",
        stage="Allocation",
        summary="Thumb ALU ops can only address `r0–r7`, forcing `local-alloc.c` / `reload.c` to spill to `sp` or stash into high regs (`r8–r11`). `-fomit-frame-pointer` frees `r7` and eliminates `push {r7, lr}` / `mov r7, sp` setup.",
        eras="GBA pret/agbcc & old_agbcc (GCC 2.95)",
        units=("local-alloc.c", "global.c", "reload.c", "thumb.c"),
        anchor_symbols=(),
        flags=("-O2", "-fomit-frame-pointer", "-fno-omit-frame-pointer"),
        symptoms=("register-swap", "frame-size", "stack-layout", "ebp-frame"),
        patterns=("save-order",),
        keywords=(r"\br7\b", r"frame[\s_-]*pointer", r"\bpush\b", r"\bpop\b", r"\breload\b", r"\bspill", r"\br8\b", r"\bmov\s+r7,\s*sp"),
    ),
    CompilerPass(
        id="agbcc-combine-arith",
        family="agbcc",
        title="RTL `combine` Shift/Add Folding & Multiply-by-Constant Lowering",
        stage="Peephole",
        summary="Combines adjacent Thumb RTL instructions into `add`/`sub` immediates, shifts (`lsl`/`asr`), and `mul` vs shift-add expansions; governs signed division-by-power-of-two bias sequences.",
        eras="GBA pret/agbcc & old_agbcc (GCC 2.95)",
        units=("combine.c", "expmed.c"),
        anchor_symbols=(),
        flags=("-O2", "-O1"),
        symptoms=("branch-layout",),
        patterns=("lea-arith", "cmov-vs-branch", "compare-form"),
        keywords=(r"\bcombine\b", r"\bmul\b", r"\bshift\b", r"power-of-two", r"\bneg\b", r"\bcmp\b", r"\bsubs?\b"),
    ),
    CompilerPass(
        id="agbcc-final-litpool",
        family="agbcc",
        title="Thumb PC-Relative Literal Pools (`.pool` / `ldr rN, [pc, #imm]`) & Branches",
        stage="Emission",
        summary="Places 32-bit constants and global symbol addresses in nearby `.pool` islands reachable by `ldr rN, [pc, #imm]` (`thumb_reorg`) and chooses between inline `mov` + `lsl` construction vs pool loads.",
        eras="GBA pret/agbcc & old_agbcc (GCC 2.95)",
        units=("thumb.c", "final.c"),
        anchor_symbols=(),
        flags=("-O2", "-mthumb-interwork"),
        symptoms=("constant-load", "inlining", "tail-call"),
        patterns=("call-target", "return-shape"),
        keywords=(r"\b\.pool\b", r"literal[\s_-]*pool", r"\[pc,", r"\bldr\b", r"\bbl\b", r"\bbx\b", r"\binlin"),
    ),
    # ---- Modern GCC & LLVM/Clang ----
    CompilerPass(
        id="gcc-llvm-alg-fp",
        family="gcc-llvm",
        title="GIMPLE / InstCombine Float Reassociation, FMA & Constant Folding",
        stage="Float & SIMD",
        summary="Controls `-ffast-math` / `-fno-math-errno` / `-ffp-contract=fast` algebraic reassociation, reciprocal multiplication, FMA contraction (`fmadd`/`vfmadd`), and IEEE-754 strict ordering across GCC GIMPLE and LLVM InstCombine.",
        eras="GCC 12–14 · Clang/LLVM 16–19",
        units=("match.pd", "tree-ssa-reassoc.cc", "InstCombine", "DAGCombiner"),
        anchor_symbols=(),
        flags=("-O2", "-O3", "-ffast-math", "-ffp-contract=fast", "-fno-math-errno"),
        symptoms=("constant-load", "x87-fpu-stack"),
        patterns=("simd-move",),
        keywords=(r"-ffast-math", r"\bfmadd\b", r"\bfma\b", r"\bmulss\b", r"\baddss\b", r"\bfmul\b", r"\bfadd\b", r"\breciprocal\b", r"float", r"double"),
    ),
    CompilerPass(
        id="gcc-llvm-ifcvt",
        family="gcc-llvm",
        title="If-Conversion (`cmov` / `csel`), Bit-Hacks & Switch Lowering",
        stage="Control Flow",
        summary="Converts short diamonds into branchless `cmov` (x86/x64), `csel`/`cset` (AArch64), conditional execution (ARM), or `movn`/`movt` (MIPS), and lowers dense switches to jump tables vs lookup tables.",
        eras="GCC 12–14 · Clang/LLVM 16–19",
        units=("ifcvt.cc", "tree-switch-conversion.cc", "SimplifyCFG", "EarlyIfConversion"),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-Os", "-fno-if-conversion"),
        symptoms=("branch-layout",),
        patterns=("cmov-vs-branch", "compare-form", "lea-arith"),
        keywords=(r"\bcmov", r"\bcsel\b", r"\bcset\b", r"\bbranchless\b", r"\bswitch\b", r"jump[\s_-]*table", r"\bternary\b", r"\bmin\b", r"\bmax\b", r"\babs\b"),
    ),
    CompilerPass(
        id="gcc-llvm-sibcall",
        family="gcc-llvm",
        title="SIBCALL Tail-Call Optimization, Inlining & Tail Merging",
        stage="Control Flow",
        summary="Turns eligible tail calls into direct jumps (`jmp`/`b`/`jr`, `-foptimize-sibling-calls`), inlines callees under `-O2`/`-O3` vs `-fno-inline`, and folds duplicate epilogues (`tail-merge` / `BranchFolding`).",
        eras="GCC 12–14 · Clang/LLVM 16–19",
        units=("calls.cc", "ipa-inline.cc", "TailCallElim", "Inliner"),
        anchor_symbols=(),
        flags=("-O2", "-O3", "-Os", "-fno-optimize-sibling-calls", "-fno-inline"),
        symptoms=("tail-call", "inlining"),
        patterns=("call-target", "return-shape"),
        keywords=(r"\btail[\s_-]*call", r"\bsibcall\b", r"\binlin(?:e|ed|ing)\b", r"\bjmp\b", r"\bepilogue\b", r"sibling"),
    ),
    CompilerPass(
        id="gcc-llvm-frame-abi",
        family="gcc-llvm",
        title="Prologue/Epilogue, `-fomit-frame-pointer` & Target ABI Lowering",
        stage="Frame & ABI",
        summary="Governs SysV / Win32 / AAPCS / MIPS / SH-4 / M68k calling conventions, `-fomit-frame-pointer` vs `-fno-omit-frame-pointer` (`rbp`/`ebp`/`x29`/`a6`/`r14`), stack alignment, and struct sret vs register returns.",
        eras="GCC 12–14 · Clang/LLVM 16–19 · MinGW-w64",
        units=("function.cc", "pro_and_epilogue", "PrologEpilogInserter"),
        anchor_symbols=(),
        flags=("-fomit-frame-pointer", "-fno-omit-frame-pointer", "-Os", "-O2", "-mregparm"),
        symptoms=("frame-size", "stack-layout", "ebp-frame", "calling-conv", "eh-frame"),
        patterns=("save-order", "push-arg-order", "vtable-store"),
        keywords=(r"frame[\s_-]*pointer", r"\blink\b", r"\bunlk\b", r"\bstp\s+x29", r"\bpush\s+%?[re]bp", r"\bsret\b", r"\bcalling\s+conv", r"\b__fastcall\b", r"\b__stdcall\b", r"\bvtable\b"),
    ),
    CompilerPass(
        id="gcc-llvm-load-ext",
        family="gcc-llvm",
        title="Narrow Load/Extend, Alias Analysis (`restrict`), `volatile` & DSE",
        stage="Optimization",
        summary="Controls zero/sign-extending loads (`movzx`/`movsx`/`ldrb`/`ldrsb`/`lbu`/`lb`/`ext.b`), `__restrict` alias disambiguation, `volatile` barrier ordering, dead-store elimination, and signed power-of-two division.",
        eras="GCC 12–14 · Clang/LLVM 16–19",
        units=("tree-ssa-dse.cc", "tree-ssa-alias.cc", "DeadStoreElimination", "BasicAA"),
        anchor_symbols=(),
        flags=("-O2", "-O1", "-fstrict-aliasing", "-fno-strict-aliasing"),
        symptoms=("dead-store", "load-order", "store-order", "register-swap"),
        patterns=("width-extend", "zero-idiom", "byte-store", "lock-prefix", "imm-diff"),
        keywords=(r"\brestrict\b", r"\bvolatile\b", r"\balias", r"dead[\s_-]*store", r"\bmovzx\b", r"\bmovsx\b", r"\buxtb\b", r"\bsxtb\b", r"\bextu?\.?[bw]\b", r"\blbu?\b", r"unsigned", r"signed"),
    ),
    CompilerPass(
        id="gcc-llvm-loop-vec",
        family="gcc-llvm",
        title="Loop Unrolling, Induction Strength Reduction & Auto-Vectorization",
        stage="Loops",
        summary="Transforms counted loops via IVOPTS strength reduction, `-funroll-loops`, and `-ftree-vectorize` (`-O3` SIMD SSE/NEON vectorization) plus `memcpy`/`memset` idiom recognition.",
        eras="GCC 12–14 · Clang/LLVM 16–19",
        units=("tree-ssa-loop-ivopts.cc", "tree-vect-loop.cc", "LoopVectorize", "LoopUnroll"),
        anchor_symbols=(),
        flags=("-O3", "-O2", "-Os", "-funroll-loops", "-fno-tree-vectorize"),
        symptoms=("loop-rotation",),
        patterns=("simd-move",),
        keywords=(r"\bunroll", r"\bvectoriz", r"\bsimd\b", r"\bneon\b", r"strength[\s_-]*reduc", r"\bmemcpy\b", r"\bmemset\b", r"\bloop\b", r"\bstride\b", r"-O3\b"),
    ),
)

ALL_PASSES: tuple[CompilerPass, ...] = tuple(_c2_to_compiler_passes()) + _NON_MSVC_PASSES
PASS_BY_ID: dict[str, CompilerPass] = {p.id: p for p in ALL_PASSES}
PASSES_BY_FAMILY: dict[str, tuple[CompilerPass, ...]] = {
    f.id: tuple(p for p in ALL_PASSES if p.family == f.id)
    for f in FAMILIES
}
_COMPILED_KW: dict[str, tuple[re.Pattern[str], ...]] = {
    p.id: tuple(re.compile(rx, re.I) for rx in p.keywords)
    for p in ALL_PASSES
}


def detect_claim_family(claim: dict[str, Any]) -> str | None:
    """Identify which compiler backend family a claim or synthetic playground probe belongs to."""
    secs = [str(s).lower() for s in (claim.get("sections") or ())]
    isa = str(claim.get("isa_pack") or "").lower()
    tc = ""
    pr = claim.get("probe")
    if isinstance(pr, dict):
        tc = str(pr.get("toolchain") or "").lower()

    # Check explicit probe toolchain first (most accurate)
    if tc:
        if tc.startswith(("ppc/msvc-x360", "x360/msvc")):
            return "xenon"
        if tc.startswith(("x64/msvc", "x86/msvc")):
            return "msvc"
        if tc.startswith("ppc/mwcc"):
            return "mwcc"
        if tc.startswith("mips/ido"):
            return "ido"
        if tc.startswith(("arm/agbcc", "arm/old-agbcc")):
            return "agbcc"
        if any(k in tc for k in ("gcc", "clang", "mingw")):
            return "gcc-llvm"

    # Next check sections
    if any(s.startswith(("ppc/msvc-x360", "x360/msvc")) for s in secs):
        return "xenon"
    if any(s.startswith(("x64/msvc", "x86/msvc")) or s == "mw/c2-backend" for s in secs):
        return "msvc"
    if any(s.startswith("ppc/mwcc") or "mwcc" in s for s in secs):
        return "mwcc"
    if any(s.startswith("mips/ido") or "/ido" in s for s in secs):
        return "ido"
    if any("agbcc" in s for s in secs):
        return "agbcc"
    if any(any(k in s for k in ("gcc", "clang", "mingw", "llvm")) for s in secs):
        return "gcc-llvm"

    # Fallback to ISA pack
    if isa in ("x64-msvc", "x86-msvc"):
        return "msvc"
    if isa == "ppc-mwcc":
        return "mwcc"
    if isa == "mips-ido":
        return "ido"
    if isa in ("x64-gcc", "x86-gcc", "arm-gcc", "aarch64-gcc", "mips-gcc", "ppc-gcc", "sh4-gcc", "m68k-gcc"):
        return "gcc-llvm"
    return None


def _serialize_pass_hit(p: CompilerPass, *, score: int, reasons: list[str]) -> dict[str, Any]:
    fam = FAMILY_BY_ID[p.family]
    units_out = []
    for u in p.units:
        if fam.facts_project:
            units_out.append({"unit": u, "href": f"/facts?project={fam.facts_project}&unit={u}"})
        else:
            units_out.append({"unit": u, "href": ""})
    anchors_out = [
        {
            "va": va,
            "name": nm,
            "unit": u,
            "href": f"/fn/{va}?project={fam.facts_project}" if fam.facts_project else "",
        }
        for va, nm, u in p.anchor_symbols
    ]
    return {
        "id": p.id,
        "family": p.family,
        "family_name": fam.name,
        "family_short": fam.short_name,
        "question_title": fam.question_title,
        "title": p.title,
        "stage": p.stage,
        "summary": p.summary,
        "eras": p.eras,
        "flags": list(p.flags),
        "units": list(p.units),
        "unit_links": units_out,
        "anchor_symbols": anchors_out,
        "href": f"/passes#{p.id}",
        "c2_href": f"/c2-passes#{p.id}" if p.family == "msvc" else "",
        "score": score,
        "reasons": reasons[:4],
    }


def match_claim_passes(claim: dict[str, Any], *, max_passes: int = 3) -> list[dict[str, Any]]:
    """Return the most relevant backend compiler passes for any ODL claim or playground job."""
    fam_id = detect_claim_family(claim)
    if not fam_id or fam_id not in PASSES_BY_FAMILY:
        return []
    candidates = PASSES_BY_FAMILY[fam_id]

    c_syms = set(str(s).lower() for s in (claim.get("symptoms") or ()))
    c_pats = set(str(p).lower() for p in (claim.get("patterns") or ()))
    pr = claim.get("probe") if isinstance(claim.get("probe"), dict) else {}
    hay = " ".join([
        str(claim.get("title") or ""),
        str(claim.get("fix") or ""),
        " ".join(str(t) for t in (claim.get("tags") or ())),
        str(pr.get("flags") or ""),
        str(pr.get("flags_b") or ""),
        str(claim.get("body") or "")[:600],
    ])

    scored: list[tuple[int, int, CompilerPass, list[str]]] = []
    for idx, p in enumerate(candidates):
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
    return [
        _serialize_pass_hit(p, score=score, reasons=reasons)
        for score, _neg, p, reasons in scored[: max(1, max_passes)]
    ]


def build_pass_atlas(
    claims: list[dict[str, Any]],
    *,
    family: str = "",
    pass_id: str = "",
    max_claims_per_pass: int = 0,
) -> dict[str, Any]:
    """Build the multi-compiler backend pass atlas populated with matching live ODL claims."""
    fam_filter = family.strip().lower()
    pid_filter = pass_id.strip().lower()

    pass_claims: dict[str, list[dict[str, Any]]] = {p.id: [] for p in ALL_PASSES}
    linked_by_family: dict[str, set[str]] = {f.id: set() for f in FAMILIES}
    all_linked: set[str] = set()

    for c in claims:
        matched = match_claim_passes(c, max_passes=2)
        if not matched:
            continue
        all_linked.add(c["id"])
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
            linked_by_family[mp["family"]].add(c["id"])

    families_out: list[dict[str, Any]] = []
    for f in FAMILIES:
        f_passes = PASSES_BY_FAMILY[f.id]
        families_out.append({
            "id": f.id,
            "name": f.name,
            "short_name": f.short_name,
            "question_title": f.question_title,
            "subtitle": f.subtitle,
            "eras": f.eras,
            "provenance": f.provenance,
            "facts_project": f.facts_project,
            "default_tpl": f.default_tpl,
            "pass_count": len(f_passes),
            "linked_claims": len(linked_by_family[f.id]),
        })

    passes_out: list[dict[str, Any]] = []
    for p in ALL_PASSES:
        if fam_filter and p.family != fam_filter:
            continue
        if pid_filter and p.id != pid_filter:
            continue
        fam = FAMILY_BY_ID[p.family]
        clist = pass_claims[p.id]
        shown_claims = clist[:max_claims_per_pass] if (max_claims_per_pass > 0 and not pid_filter) else clist
        passes_out.append({
            "id": p.id,
            "family": p.family,
            "family_name": fam.name,
            "family_short": fam.short_name,
            "title": p.title,
            "stage": p.stage,
            "summary": p.summary,
            "eras": p.eras,
            "flags": list(p.flags),
            "units": [
                {"unit": u, "href": f"/facts?project={fam.facts_project}&unit={u}" if fam.facts_project else ""}
                for u in p.units
            ],
            "anchor_symbols": [
                {
                    "va": va,
                    "name": nm,
                    "unit": u,
                    "href": f"/fn/{va}?project={fam.facts_project}" if fam.facts_project else "",
                }
                for va, nm, u in p.anchor_symbols
            ],
            "symptoms": list(p.symptoms),
            "patterns": list(p.patterns),
            "claim_count": len(clist),
            "claims": shown_claims,
            "href": f"/passes#{p.id}",
        })

    return {
        "family_filter": fam_filter,
        "family_count": len(FAMILIES),
        "total_passes": len(ALL_PASSES),
        "pass_count": len(passes_out),
        "linked_claims": len(linked_by_family[fam_filter]) if fam_filter in linked_by_family else len(all_linked),
        "total_linked_claims": len(all_linked),
        "families": families_out,
        "passes": passes_out,
    }
