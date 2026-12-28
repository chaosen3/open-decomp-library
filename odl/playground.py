"""Clean-room Interactive A/B Compiler Playground engine.

Handles strictly clean-room A/B compiler experiments routed over the air-gapped `/spool`
farm: curated presets for all 16 live compilers, SHA-256 compile cache keys, aligned
side-by-side assembly diffing, automatic ISA symptom/pattern detection, and one-click
assertion synthesis for promoting experiments into verified ODL claims.

SECURITY INVARIANT: Zero network imports, zero compiler execution here; all compilation
runs strictly inside air-gapped `odl-compiler` / `odl-compiler-win` containers.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
from typing import Any

from . import diff as diffm, guard, isa as isam, matching as matchm, probe as probem

PLAYGROUND_MAX_SOURCE = 4096
PLAYGROUND_MAX_INSTRUCTIONS = 200
MATRIX_MAX_CELLS = 8

TOOLCHAIN_ISA_MAP: dict[str, str] = {
    "x64/msvc-17.00": "x64-msvc",
    "x64/msvc-19.00": "x64-msvc",
    "x64/msvc-19.16": "x64-msvc",
    "x64/msvc-2017": "x64-msvc",
    "x64/vc15": "x64-msvc",
    "x64/msvc-19.29": "x64-msvc",
    "x64/msvc-2019": "x64-msvc",
    "x64/vc16": "x64-msvc",
    "x64/msvc": "x64-msvc",
    "x86/msvc-17.00": "x86-msvc",
    "x86/msvc-2008-sp1": "x86-msvc",
    "x86/msvc-15.00": "x86-msvc",
    "x86/msvc-2005": "x86-msvc",
    "x86/msvc-14.00": "x86-msvc",
    "x86/msvc-2003": "x86-msvc",
    "x86/msvc-13.10": "x86-msvc",
    "x86/msvc-6.0": "x86-msvc",
    "x86/msvc-12.00": "x86-msvc",
    "x86/mingw-gcc": "x86-msvc",
    "x86/gcc": "x86-msvc",
    "x86/i686-gcc": "x86-msvc",
    "ppc/mwcc-1.2.5n": "ppc-mwcc",
    "ppc/mwcc-2.4.7": "ppc-mwcc",
    "ppc/mwcc-wii-1.7": "ppc-mwcc",
    "ppc/mwcc-4.3": "ppc-mwcc",
    "ppc/mwcc": "ppc-mwcc",
    "ppc/gcc": "ppc-mwcc",
    "ppc/powerpc-gcc": "ppc-mwcc",
    "ppc/msvc-x360": "ppc-mwcc",
    "ppc/msvc-16.00": "ppc-mwcc",
    "x360/msvc-16.00": "ppc-mwcc",
    "ppc/msvc-x360-14.00": "ppc-mwcc",
    "x360/msvc-14.00": "ppc-mwcc",
    "mips/ido-5.3": "mips-ido",
    "mips/ido-6.2": "mips-ido",
    "mips/ido-62": "mips-ido",
    "n64/ido-6.2": "mips-ido",
    "mips/ido-7.1": "mips-ido",
    "mips/ido-71": "mips-ido",
    "n64/ido-7.1": "mips-ido",
    "mips/ido": "mips-ido",
    "arm/gcc": "arm-gcc",
    "arm/agbcc": "arm-gcc",
    "gba/agbcc": "arm-gcc",
    "arm/old-agbcc": "arm-gcc",
    "gba/old-agbcc": "arm-gcc",
    "aarch64/clang": "aarch64-gcc",
    "aarch64/gcc": "aarch64-gcc",
    "mips/gcc": "mips-gcc",
    "mips/ee-gcc": "mips-gcc",
    "sh4/gcc": "sh4-gcc",
    "m68k/gcc": "m68k-gcc",
    "x64/gcc": "x64-gcc",
    "x64/clang": "x64-gcc",
}

TOOLCHAIN_ALIASES: dict[str, str] = {
    "x64/msvc-2017": "x64/msvc-19.16",
    "x64/vc15": "x64/msvc-19.16",
    "x64/msvc-15.9": "x64/msvc-19.16",
    "x64/msvc-2019": "x64/msvc-19.29",
    "x64/vc16": "x64/msvc-19.29",
    "x64/msvc-16.11": "x64/msvc-19.29",
    "x86/msvc-13.10": "x86/msvc-2003",
    "x86/msvc-14.00": "x86/msvc-2005",
    "x86/msvc-15.00": "x86/msvc-2008-sp1",
    # Visual C++ 6.0: the farm runs three editions. SP3 compiles as the first release does, SP4 and SP6 as SP5 does.
    "x86/msvc-6.0": "x86/msvc-6.0-sp5",
    "x86/msvc-12.00": "x86/msvc-6.0-sp5",
    "x86/vc6": "x86/msvc-6.0-sp5",
    "x86/msvc-6.0-sp3": "x86/msvc-6.0-rtm",
    "x86/msvc-6.0-sp4": "x86/msvc-6.0-sp5",
    "x86/msvc-6.0-sp6": "x86/msvc-6.0-sp5",
    "x86/vc6pp5": "x86/msvc-6.0-sp5pp",
    "ppc/mwcc-4.3": "ppc/mwcc-wii-1.7",
    "ppc/mwcc-wii": "ppc/mwcc-wii-1.7",
    "ppc/mwcc-2.3.3": "ppc/mwcc-1.2.5n",
    "x360/msvc-16.00": "ppc/msvc-x360",
    "ppc/msvc-16.00": "ppc/msvc-x360",
    "x360/msvc-14.00": "ppc/msvc-x360-14.00",
    "mips/ido-62": "mips/ido-6.2",
    "n64/ido-6.2": "mips/ido-6.2",
    "mips/ido-71": "mips/ido-7.1",
    "n64/ido-7.1": "mips/ido-7.1",
    "gba/agbcc": "arm/agbcc",
    "arm/gba-agbcc": "arm/agbcc",
    "gba/old-agbcc": "arm/old-agbcc",
    "arm/gba-old-agbcc": "arm/old-agbcc",
    "ppc/powerpc-gcc": "ppc/gcc",
    "x86/i686-gcc": "x86/gcc",
    "x86/bcc32": "x86/borland-5.02",
    "x86/borland": "x86/borland-5.02",
    "x86/borland-5.2": "x86/borland-5.02",
}

# Verified clean-room starter presets covering all 20 live air-gapped compilers on the Pi 5 farm
PLAYGROUND_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "toolchain": "x64/msvc-17.00",
        "label": "MSVC 2012 x64 (Fallout 4)",
        "group": "Windows MSVC",
        "isa": "x64-msvc",
        "sections": ["x64/msvc-17.00", "x64/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /GR /fp:fast",
        "flags_b": "/O2 /GS- /GR /fp:fast",
        "summary": "Signed x / 4 emits cdq/sar bias sequence whereas unsigned x / 4 emits a single shr.",
        "source_a": "int probe_fn(int x) {\n    return x / 4;\n}\n",
        "source_b": "unsigned int probe_fn(unsigned int x) {\n    return x / 4;\n}\n",
    },
    {
        "toolchain": "x64/msvc-19.16",
        "label": "MSVC 2017 x64 (cl 19.16 / VS 15.9)",
        "group": "Windows MSVC",
        "isa": "x64-msvc",
        "sections": ["x64/msvc-19.16", "x64/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /fp:precise",
        "flags_b": "/O2 /GS- /fp:fast",
        "summary": "MSVC 19.16 lowers (b < a) ? b : a to minss xmm1, xmm0 + movaps under /fp:precise and collapses to minss xmm0, xmm1 under /fp:fast.",
        "source_a": "extern \"C\" float probe_fn(float a, float b) {\n    return (b < a) ? b : a;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x64/msvc-19.29",
        "label": "MSVC 2019 x64 (cl 19.29 / VS 16.11)",
        "group": "Windows MSVC",
        "isa": "x64-msvc",
        "sections": ["x64/msvc-19.29", "x64/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /GR-",
        "flags_b": "/O2 /GS- /GR- /arch:AVX2",
        "summary": "/arch:AVX2 emits 3-operand VEX scalar ops (vmulss/vaddss/vsubss) and eliminates SSE2 destructive-operand movaps copies on MSVC 19.29.",
        "source_a": "extern \"C\" float probe_fn(float a, float b, float c, float d) {\n    float x = a * b + c;\n    float y = a * c - d;\n    return x * y + b * d;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-17.00",
        "label": "MSVC 2012 x86 (c2.dll)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-17.00", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /Oy",
        "flags_b": "/O2 /GS- /Oy-",
        "summary": "/Oy omits the ebp frame pointer whereas /Oy- emits push ebp; mov ebp, esp.",
        "source_a": "extern int ext_call(int x);\nint probe_fn(int x) {\n    return ext_call(x + 1) + 2;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-2008-sp1",
        "label": "MSVC 2008 SP1 (Spore / FNV)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-2008-sp1", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /Oy /fp:fast",
        "flags_b": "/O2 /GS- /Oy /fp:precise",
        "summary": "/fp:fast folds chained float multiplies into one fmul while /fp:precise keeps two.",
        "source_a": "float probe_fn(float x) {\n    return x * 2.0f * 3.0f;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-2005",
        "label": "MSVC 2005 SP1 (Fallout 3 / NWN2)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-2005", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /Oy",
        "flags_b": "/O2 /GS- /Oy /arch:SSE2",
        "summary": "Default x87 fld/fmul/fadd vs /arch:SSE2 scalar mulss/addss on MSVC 2005.",
        "source_a": "float probe_fn(float a, float b) {\n    return a * b + 1.0f;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-2003",
        "label": "VC .NET 2003 (Oblivion / RW4)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-2003", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /GS- /Oy /arch:SSE",
        "flags_b": "/O2 /GS- /Oy",
        "summary": "/arch:SSE emits scalar mulss into float* out while default uses x87 fld/fmul.",
        "source_a": "void probe_fn(float* out, float a, float b) {\n    *out = a * b;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-6.0-rtm",
        "label": "VC 6.0 (first release, SP3)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-6.0", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2",
        "flags_b": "/O2",
        "summary": "Joining two bytes with | loads them straight into cl and ch; joining them with + gives a shl and an add.",
        "source_a": "int probe_fn(unsigned char* p) {\n    return p[0] | (p[1] << 8);\n}\n",
        "source_b": "int probe_fn(unsigned char* p) {\n    return p[0] + (p[1] << 8);\n}\n",
    },
    {
        "toolchain": "x86/msvc-6.0-sp5",
        "label": "VC 6.0 SP5 (also SP4, SP6)",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-6.0", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2 /Op",
        "flags_b": "/O2",
        "summary": "/Op stores a float local and loads it again (fstp / fld); without /Op the value stays on the x87 stack.",
        "source_a": "void probe_fn(float* out, float a, float b, float c) {\n    float t = a * b;\n    *out = t + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/msvc-6.0-sp5pp",
        "label": "VC 6.0 SP5 + Processor Pack",
        "group": "Windows MSVC",
        "isa": "x86-msvc",
        "sections": ["x86/msvc-6.0", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "/O2",
        "flags_b": "/O2",
        "summary": "Choosing between 7 and 9 gives setne and a scaled lea; between 7 and 12 it gives neg, sbb, and, add. VC 6.0 without the Processor Pack uses neg / sbb for both.",
        "source_a": "int probe_fn(int x) {\n    return x == 0 ? 7 : 9;\n}\n",
        "source_b": "int probe_fn(int x) {\n    return x == 0 ? 7 : 12;\n}\n",
    },
    {
        "toolchain": "x86/mingw-gcc",
        "label": "MinGW Win32 x86 GCC",
        "group": "Windows GCC",
        "isa": "x86-msvc",
        "sections": ["x86/mingw-gcc", "x86/msvc"],
        "symbol": "probe_fn",
        "flags": "-O2 -fno-omit-frame-pointer",
        "flags_b": "-O2 -fomit-frame-pointer",
        "summary": "-fno-omit-frame-pointer emits push ebp / mov ebp, esp on Win32 MinGW.",
        "source_a": "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "ppc/mwcc-1.2.5n",
        "label": "CodeWarrior GC 1.2.5n (Melee / Pikmin)",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/mwcc-1.2.5n"],
        "symbol": "probe_fn",
        "flags": "-O4,p -fp hard",
        "flags_b": "-O4,p -fp hard",
        "summary": "Signed x / 4 emits srawi + addze whereas unsigned x / 4 emits rlwinm on GC MWCC 1.2.5n.",
        "source_a": "int probe_fn(int x) {\n    return x / 4;\n}\n",
        "source_b": "unsigned int probe_fn(unsigned int x) {\n    return x / 4;\n}\n",
    },
    {
        "toolchain": "ppc/mwcc-2.4.7",
        "label": "CodeWarrior PPC 2.4.7 (GameCube)",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/mwcc-2.4.7"],
        "symbol": "probe_fn",
        "flags": "-O4,p -fp hard -fp_contract on",
        "flags_b": "-O4,p -fp hard -fp_contract off",
        "summary": "-fp_contract on fuses fmadds while -fp_contract off emits fmuls + fadds.",
        "source_a": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "ppc/mwcc-wii-1.7",
        "label": "CodeWarrior Wii 1.7 (Mario Galaxy / MKWii)",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/mwcc-wii-1.7"],
        "symbol": "probe_fn",
        "flags": "-O4,p -fp hard -fp_contract on",
        "flags_b": "-O4,p -fp hard -fp_contract off",
        "summary": "-fp_contract on fuses fmadds while -fp_contract off keeps separate fmuls + fadds on Wii MWCC 1.7.",
        "source_a": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "ppc/msvc-x360",
        "label": "Xbox 360 Xenon MSVC 16.00 (F3 / FNV / Halo)",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/msvc-x360"],
        "symbol": "probe_fn",
        "flags": "/O2 /fp:fast",
        "flags_b": "/O2 /fp:precise",
        "summary": "/fp:fast fuses a*b+c into a single fmadds while /fp:precise emits separate fmuls + fadds on Xenon MSVC 16.00.",
        "source_a": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "ppc/msvc-x360-14.00",
        "label": "Xbox 360 Xenon MSVC 14.00 (Oblivion X360)",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/msvc-x360-14.00"],
        "symbol": "probe_fn",
        "flags": "/O2 /fp:fast",
        "flags_b": "/O2 /fp:precise",
        "summary": "/fp:fast fuses a*b+c into fmadds while /fp:precise emits fmuls + fadds on Launch X360 MSVC 14.00.",
        "source_a": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "mips/ido-5.3",
        "label": "SGI IDO 5.3 MIPS (N64 · SM64)",
        "group": "Console",
        "isa": "mips-ido",
        "sections": ["mips/ido-5.3"],
        "symbol": "probe_fn",
        "flags": "-O2 -mips2 -non_shared",
        "flags_b": "-O2 -mips2 -non_shared",
        "summary": "unsigned char emits lbu while signed char emits lb on SGI IDO 5.3.",
        "source_a": "int probe_fn(const unsigned char* p) {\n    return p[2];\n}\n",
        "source_b": "int probe_fn(const signed char* p) {\n    return p[2];\n}\n",
    },
    {
        "toolchain": "mips/ido-7.1",
        "label": "SGI IDO 7.1 MIPS (N64 · OoT / MM)",
        "group": "Console",
        "isa": "mips-ido",
        "sections": ["mips/ido-7.1"],
        "symbol": "probe_fn",
        "flags": "-O2 -mips2 -non_shared",
        "flags_b": "-O2 -mips2 -non_shared",
        "summary": "2.0f keeps single-precision mul.s while 2.0 promotes via cvt.d.s / mul.d / cvt.s.d on SGI IDO 7.1.",
        "source_a": "float probe_fn(float x) {\n    return x * 2.0f;\n}\n",
        "source_b": "float probe_fn(float x) {\n    return x * 2.0;\n}\n",
    },
    {
        "toolchain": "arm/agbcc",
        "label": "GBA agbcc Thumb C (Pokémon / Zelda)",
        "group": "Console",
        "isa": "arm-gcc",
        "sections": ["arm/agbcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -mthumb-interwork",
        "flags_b": "-O2 -mthumb-interwork",
        "summary": "signed char emits lsl/asr sign extension while unsigned char uses bare ldrb on GBA agbcc.",
        "source_a": "int probe_fn(const unsigned char* p) {\n    return p[1];\n}\n",
        "source_b": "int probe_fn(const signed char* p) {\n    return p[1];\n}\n",
    },
    {
        "toolchain": "arm/gcc",
        "label": "ARM / Thumb GCC (GBA / NDS)",
        "group": "Console",
        "isa": "arm-gcc",
        "sections": ["arm/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -mcpu=arm7tdmi -mthumb",
        "flags_b": "-O2 -mcpu=arm7tdmi -marm",
        "summary": "-mthumb emits 16-bit flag-setting adds/lsls while -marm emits barrel-shifted add.",
        "source_a": "int probe_fn(int x, int y) {\n    return (x << 2) + y;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "aarch64/clang",
        "label": "AArch64 Clang / LLVM (Switch)",
        "group": "Console",
        "isa": "aarch64-gcc",
        "sections": ["aarch64/clang"],
        "symbol": "probe_fn",
        "flags": "-O2 -fno-omit-frame-pointer",
        "flags_b": "-O2 -fomit-frame-pointer",
        "summary": "-fno-omit-frame-pointer emits stp x29, x30 frame setup on AArch64 Clang.",
        "source_a": "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "aarch64/gcc",
        "label": "AArch64 GCC (ARM64)",
        "group": "Console",
        "isa": "aarch64-gcc",
        "sections": ["aarch64/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2",
        "flags_b": "-O2",
        "summary": "Signed right shift emits asr while unsigned right shift emits lsr on AArch64.",
        "source_a": "int probe_fn(int x) {\n    return x >> 3;\n}\n",
        "source_b": "unsigned int probe_fn(unsigned int x) {\n    return x >> 3;\n}\n",
    },
    {
        "toolchain": "mips/gcc",
        "label": "MIPS32 LE GCC (PS1 / PS2)",
        "group": "Console",
        "isa": "mips-gcc",
        "sections": ["mips/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -mno-abicalls -fno-pic",
        "flags_b": "-O2 -mno-abicalls -fno-pic",
        "summary": "Signed right shift emits sra while unsigned right shift emits srl on MIPS32.",
        "source_a": "int probe_fn(int x) {\n    return x >> 3;\n}\n",
        "source_b": "unsigned int probe_fn(unsigned int x) {\n    return x >> 3;\n}\n",
    },
    {
        "toolchain": "sh4/gcc",
        "label": "SuperH SH-4 GCC (Dreamcast)",
        "group": "Console",
        "isa": "sh4-gcc",
        "sections": ["sh4/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -m4",
        "flags_b": "-O2 -m4",
        "summary": "Unsigned char widens with extu.b while signed char sign-extends with exts.b.",
        "source_a": "int probe_fn(unsigned char x) {\n    return x + 1;\n}\n",
        "source_b": "int probe_fn(signed char x) {\n    return x + 1;\n}\n",
    },
    {
        "toolchain": "m68k/gcc",
        "label": "Motorola 68000 GCC (Mega Drive)",
        "group": "Console",
        "isa": "m68k-gcc",
        "sections": ["m68k/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -m68000 -fno-omit-frame-pointer",
        "flags_b": "-O2 -m68000 -fomit-frame-pointer",
        "summary": "-fno-omit-frame-pointer emits linkw %fp / unlk %fp on M68k.",
        "source_a": "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x64/gcc",
        "label": "SysV AMD64 GCC",
        "group": "Desktop GCC/Clang",
        "isa": "x64-gcc",
        "sections": ["x64/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -fno-omit-frame-pointer",
        "flags_b": "-O2 -fomit-frame-pointer",
        "summary": "-fno-omit-frame-pointer emits push rbp / mov rbp, rsp on x64 GCC.",
        "source_a": "extern int ext_fn(int x);\nint probe_fn(int x) {\n    return ext_fn(x + 1) + 2;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x64/clang",
        "label": "SysV AMD64 Clang / LLVM",
        "group": "Desktop GCC/Clang",
        "isa": "x64-gcc",
        "sections": ["x64/clang"],
        "symbol": "probe_fn",
        "flags": "-O2 -ffast-math",
        "flags_b": "-O2 -fno-fast-math",
        "summary": "-ffast-math folds x / 3.0f to mulss while default math emits divss.",
        "source_a": "float probe_fn(float x) {\n    return x / 3.0f;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "x86/gcc",
        "label": "IA-32 x86 Linux/ELF GCC",
        "group": "Desktop GCC/Clang",
        "isa": "x86-msvc",
        "sections": ["x86/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -mfpmath=sse -msse2",
        "flags_b": "-O2 -mfpmath=387",
        "summary": "-mfpmath=sse -msse2 emits scalar mulss/addss whereas -mfpmath=387 emits x87 flds/fmuls/fadds.",
        "source_a": "float probe_fn(float a, float b) {\n    return a * b + 1.0f;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "ppc/gcc",
        "label": "PowerPC32 BE GCC",
        "group": "Console",
        "isa": "ppc-mwcc",
        "sections": ["ppc/gcc"],
        "symbol": "probe_fn",
        "flags": "-O2 -ffp-contract=fast",
        "flags_b": "-O2 -ffp-contract=off",
        "summary": "-ffp-contract=fast fuses a*b+c into PowerPC fmadds whereas -ffp-contract=off emits fmuls + fadds.",
        "source_a": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "mips/ido-6.2",
        "label": "SGI IDO 6.2 MIPS (N64 Mid-Era)",
        "group": "Console",
        "isa": "mips-ido",
        "sections": ["mips/ido-6.2"],
        "symbol": "probe_fn",
        "lang": "c",
        "flags": "-O2 -mips2 -non_shared",
        "flags_b": "-O1 -mips2 -non_shared",
        "summary": "IDO 6.2 -O2 enables uopt register scheduling & delay-slot fill vs -O1.",
        "source_a": "int probe_fn(const int* p, int n) {\n    int s = 0;\n    int i;\n    for (i = 0; i < n; i++) s += p[i];\n    return s;\n}\n",
        "source_b": "",
    },
    {
        "toolchain": "arm/old-agbcc",
        "label": "GBA old_agbcc (Early GCC 2.95)",
        "group": "Console",
        "isa": "arm-gcc",
        "sections": ["arm/old-agbcc"],
        "symbol": "probe_fn",
        "lang": "c",
        "flags": "-O2 -mthumb-interwork",
        "flags_b": "-O2 -mthumb-interwork",
        "summary": "Early GBA old_agbcc widens signed char via Thumb lsl #24 + asr #24 whereas unsigned char uses lsr #24.",
        "source_a": "int probe_fn(signed char x) {\n    return x;\n}\n",
        "source_b": "int probe_fn(unsigned char x) {\n    return x;\n}\n",
    },
)

_MNEM_RE = re.compile(r"^\s*(?:lock\s+|rep[a-z]*\s+)?([a-z][a-z0-9._]*)", re.I)


def isa_for_toolchain(toolchain: str) -> str:
    low = (toolchain or "").strip().lower()
    if low in TOOLCHAIN_ISA_MAP:
        return TOOLCHAIN_ISA_MAP[low]
    if low.startswith("x64/msvc"):
        return "x64-msvc"
    family = matchm.parse_toolchain(low).family
    if family == "borland":
        return "x86-borland"
    if family == "clang-msvc" and low.startswith("x64/"):
        return "x64-msvc"
    if low.startswith("x86/"):
        return "x86-msvc"
    if low.startswith("ppc/"):
        return "ppc-mwcc"
    if low.startswith("mips/ido"):
        return "mips-ido"
    if low.startswith("mips/"):
        return "mips-gcc"
    if low.startswith("aarch64/"):
        return "aarch64-gcc"
    if low.startswith("arm/"):
        return "arm-gcc"
    if low.startswith("sh4/"):
        return "sh4-gcc"
    if low.startswith("m68k/"):
        return "m68k-gcc"
    if low.startswith("x64/"):
        return "x64-gcc"
    return "base"


def validate_playground_request(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a clean-room Playground A/B compile request."""
    if not isinstance(data, dict):
        raise ValueError("request must be a JSON object")

    raw_tc = str(data.get("toolchain") or "").strip().lower()
    toolchain = TOOLCHAIN_ALIASES.get(raw_tc, raw_tc)
    if not toolchain or len(toolchain) > 64 or not re.match(r"^[a-z0-9][a-z0-9._/-]{1,63}$", toolchain):
        raise ValueError("invalid or missing toolchain slug")

    symbol = str(data.get("symbol") or "probe_fn").strip()
    lang = str(data.get("lang") or "").strip().lower()
    if lang not in ("", "c", "cpp"):
        raise ValueError("lang must be '', 'c', or 'cpp'")

    flags = str(data.get("flags") or "").strip()
    flags_b = str(data.get("flags_b") or "").strip() or flags
    source_a = str(data.get("source_a") or "")
    source_b_raw = str(data.get("source_b") or "")
    source_b = source_b_raw if source_b_raw.strip() else source_a

    if not source_a.strip():
        raise ValueError("source_a must not be empty")
    if len(source_a.encode("utf-8")) > PLAYGROUND_MAX_SOURCE:
        raise ValueError(f"source_a exceeds playground limit ({PLAYGROUND_MAX_SOURCE} bytes)")
    if len(source_b.encode("utf-8")) > PLAYGROUND_MAX_SOURCE:
        raise ValueError(f"source_b exceeds playground limit ({PLAYGROUND_MAX_SOURCE} bytes)")

    # Clean-room content guard (blocks secrets, hex dumps, pasted retail disassembly)
    for fname, val in (
        ("symbol", symbol),
        ("flags", flags),
        ("flags_b", flags_b),
        ("source_a", source_a),
        ("source_b", source_b),
    ):
        guard.check_content(val, field=fname)

    probe_payload: dict[str, Any] = {
        "toolchain": toolchain,
        "symbol": symbol,
        "flags": flags,
        "flags_b": flags_b,
        "source_a": source_a,
        "source_b": source_b,
    }
    if lang:
        probe_payload["lang"] = lang

    # Strict compiler sandbox validation (allowlisted headers, flags, symbol)
    probem.validate_probe_sandbox(probe_payload)

    isa_req = str(data.get("isa") or "").strip().lower()
    isa_id = isa_req if (isa_req and isa_req in isam.list_packs()) else isa_for_toolchain(toolchain)

    canon = json.dumps(probe_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cache_key = hashlib.sha256(b"3:" + canon).hexdigest()[:32]      # raise the number when results come to say something else
    return {
        "toolchain": toolchain,
        "isa_pack": isa_id,
        "symbol": symbol,
        "cache_key": cache_key,
        "probe": probe_payload,
    }


def align_asm_diff(a_insns: list[str], b_insns: list[str]) -> dict[str, Any]:
    """Compute a side-by-side aligned A vs B instruction diff using difflib."""
    rows: list[dict[str, Any]] = []
    sm = difflib.SequenceMatcher(None, a_insns, b_insns, autojunk=False)
    same_n = 0
    diff_n = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                rows.append({"kind": "same", "ai": i1 + k + 1, "a": a_insns[i1 + k], "bi": j1 + k + 1, "b": b_insns[j1 + k]})
                same_n += 1
        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for k in range(span):
                ai = (i1 + k + 1) if (i1 + k < i2) else None
                bi = (j1 + k + 1) if (j1 + k < j2) else None
                la = a_insns[i1 + k] if ai is not None else ""
                lb = b_insns[j1 + k] if bi is not None else ""
                kind = "changed" if (ai is not None and bi is not None) else ("only_a" if ai is not None else "only_b")
                rows.append({"kind": kind, "ai": ai, "a": la, "bi": bi, "b": lb})
                diff_n += 1
        elif tag == "delete":
            for k in range(i1, i2):
                rows.append({"kind": "only_a", "ai": k + 1, "a": a_insns[k], "bi": None, "b": ""})
                diff_n += 1
        elif tag == "insert":
            for k in range(j1, j2):
                rows.append({"kind": "only_b", "ai": None, "a": "", "bi": k + 1, "b": b_insns[k]})
                diff_n += 1
    return {"rows": rows, "same_rows": same_n, "diff_rows": diff_n}


def _extract_mnemonics(insns: list[str]) -> list[str]:
    out: list[str] = []
    for ln in insns:
        m = _MNEM_RE.match(ln)
        if m:
            tok = m.group(1).lower()
            if tok not in out:
                out.append(tok)
    return out


def suggest_assertions(a_insns: list[str], b_insns: list[str]) -> dict[str, list[str]]:
    """Suggest crisp clean-room probe regex assertions from A-vs-B mnemonic differences."""
    if not a_insns or not b_insns or a_insns == b_insns:
        return {"a_contains": [], "b_contains": [], "a_absent": [], "b_absent": []}
    ma = _extract_mnemonics(a_insns)
    mb = _extract_mnemonics(b_insns)
    set_a, set_b = set(ma), set(mb)
    only_a = [m for m in ma if m not in set_b]
    only_b = [m for m in mb if m not in set_a]

    def _rx(mnem: str) -> str:
        esc = re.escape(mnem)
        return rf"\b{esc}\b" if re.match(r"^[a-z0-9_]+$", mnem) else esc

    a_has = [_rx(m) for m in only_a[:2]]
    b_has = [_rx(m) for m in only_b[:2]]
    a_lacks = [_rx(m) for m in only_b[:1]] if only_b else []
    b_lacks = [_rx(m) for m in only_a[:1]] if only_a else []
    return {
        "a_contains": a_has,
        "b_contains": b_has,
        "a_absent": a_lacks,
        "b_absent": b_lacks,
    }


def analyze_playground_asm(isa_id: str, a_insns: list[str], b_insns: list[str]) -> dict[str, Any]:
    """Run local zero-leak ISA symptom/pattern detection on the compiled A-vs-B diff."""
    if not a_insns and not b_insns:
        return {"symptoms": [], "patterns": [], "reasons": []}
    try:
        pack = isam.load_pack(isa_id)
    except FileNotFoundError:
        pack = isam.load_pack("base")
    diff_lines = ["--- side_a", "+++ side_b"]
    diff_lines.extend(f"- {ln}" for ln in a_insns)
    diff_lines.extend(f"+ {ln}" for ln in b_insns)
    feats = diffm.analyse_diff("\n".join(diff_lines), pack)
    reasons = [f"{k}: {v}" for k, v in (feats.get("symptom_reasons") or {}).items()]
    reasons.extend(f"{k}: {v}" for k, v in (feats.get("pattern_reasons") or {}).items())
    return {
        "symptoms": list(feats.get("symptoms") or []),
        "patterns": list(feats.get("patterns") or []),
        "reasons": reasons[:8],
    }


# ---------------------------------------------------------------------------
# Multi-Compiler Matrix & Flag Bisector (v0.2.0)
# ---------------------------------------------------------------------------

MATRIX_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "id": "msvc-x86-timeline",
        "label": "MSVC x86 Timeline (2003 -> 2012)",
        "kind": "compiler-matrix",
        "description": "Compare 10 years of Win32 MSVC codegen across Oblivion/JKA (2003), Fallout 3 (2005), Spore/FNV (2008 SP1), and c2.dll (2012).",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "float probe_fn(float a, float b, float c) {\n    float t = a * b;\n    return t + c;\n}\n",
        "cells": [
            {"label": "VC .NET 2003", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "MSVC 2005 SP1", "toolchain": "x86/msvc-2005", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "MSVC 2008 SP1", "toolchain": "x86/msvc-2008-sp1", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "MSVC 2012 x86", "toolchain": "x86/msvc-17.00", "flags": "/O2 /GS- /Oy /GR-"},
        ],
    },
    {
        "id": "msvc-6.0-editions",
        "label": "VC 6.0 Editions (first release, SP5, Processor Pack)",
        "kind": "compiler-matrix",
        "description": "The Processor Pack replaces the code generator of VC 6.0. Compare it with plain SP5, with the first release and with VC .NET 2003.",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "int probe_fn(int x) {\n    return x == 0 ? 7 : 9;\n}\n",
        "cells": [
            {"label": "VC 6.0", "toolchain": "x86/msvc-6.0-rtm", "flags": "/O2"},
            {"label": "VC 6.0 SP5", "toolchain": "x86/msvc-6.0-sp5", "flags": "/O2"},
            {"label": "VC 6.0 SP5 + PP", "toolchain": "x86/msvc-6.0-sp5pp", "flags": "/O2"},
            {"label": "VC .NET 2003", "toolchain": "x86/msvc-2003", "flags": "/O2"},
        ],
    },
    {
        "id": "msvc-2003-flag-bisect",
        "label": "VC 2003 Flag Bisector (JKA / Oblivion)",
        "kind": "flag-bisector",
        "description": "Sweep classic VC7 flags (/O2, /Op x87 round-trips, /Oy-, /arch:SSE, /O1) to pinpoint the exact flag transition.",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "void probe_fn(float* out, float a, float b, float c) {\n    float t = a * b;\n    *out = t + c;\n}\n",
        "cells": [
            {"label": "/O2 default", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR-"},
            {"label": "/O2 /Op (MP FP)", "toolchain": "x86/msvc-2003", "flags": "/O2 /Op /GS- /Oy /GR-"},
            {"label": "/O2 /Oy- (EBP)", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy- /GR-"},
            {"label": "/O2 /arch:SSE", "toolchain": "x86/msvc-2003", "flags": "/O2 /GS- /Oy /GR- /arch:SSE"},
            {"label": "/O1 (min size)", "toolchain": "x86/msvc-2003", "flags": "/O1 /GS- /Oy /GR-"},
        ],
    },
    {
        "id": "msvc-x64-flag-bisect",
        "label": "MSVC 2012 x64 Flag Bisector (Fallout 4)",
        "kind": "flag-bisector",
        "description": "Bisect Fallout 4 MSVC 2012 x64 switches (/fp:precise vs /fp:fast, /Ob1 vs /Ob2, /O1 vs /O2).",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "static float sq(float x) {\n    return x * x;\n}\nfloat probe_fn(float x) {\n    return sq(x) * 2.0f * 3.0f;\n}\n",
        "cells": [
            {"label": "/O2 /Ob1 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O2 /Ob1 /GS- /GR /fp:precise"},
            {"label": "/O2 /Ob2 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O2 /Ob2 /GS- /GR /fp:precise"},
            {"label": "/O2 /Ob2 /fp:fast", "toolchain": "x64/msvc-17.00", "flags": "/O2 /Ob2 /GS- /GR /fp:fast"},
            {"label": "/O1 /fp:precise", "toolchain": "x64/msvc-17.00", "flags": "/O1 /GS- /GR /fp:precise"},
        ],
    },
    {
        "id": "msvc-x64-modern-timeline",
        "label": "MSVC x64 Modern Timeline (2012 -> 2019 / AVX2)",
        "kind": "compiler-matrix",
        "description": "Compare Win64 MSVC codegen across VS 2012 (17.00), VS 2017 (19.16), and VS 2019 (19.29 + /arch:AVX2).",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "extern \"C\" float probe_fn(float a, float b, float c, float d) {\n    float x = a * b + c;\n    float y = a * c - d;\n    return x * y + b * d;\n}\n",
        "cells": [
            {"label": "MSVC 2012 (17.00)", "toolchain": "x64/msvc-17.00", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2017 (19.16)", "toolchain": "x64/msvc-19.16", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2019 (19.29)", "toolchain": "x64/msvc-19.29", "flags": "/O2 /GS- /GR- /fp:precise"},
            {"label": "MSVC 2019 (/arch:AVX2)", "toolchain": "x64/msvc-19.29", "flags": "/O2 /GS- /GR- /fp:precise /arch:AVX2"},
        ],
    },
    {
        "id": "mwcc-ppc-timeline",
        "label": "MWCC PowerPC Matrix (GC 1.2.5n -> Wii 1.7)",
        "kind": "compiler-matrix",
        "description": "Compare GameCube 1.2.5n, GameCube 2.4.7, and Wii 1.7 CodeWarrior codegen with -fp_contract on/off.",
        "symbol": "probe_fn",
        "lang": "c",
        "source": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "cells": [
            {"label": "GC 1.2.5n (fmadd)", "toolchain": "ppc/mwcc-1.2.5n", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "GC 2.4.7 (fmadd)", "toolchain": "ppc/mwcc-2.4.7", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "Wii 1.7 (fmadd)", "toolchain": "ppc/mwcc-wii-1.7", "flags": "-O4,p -fp hard -fp_contract on"},
            {"label": "Wii 1.7 (no fmadd)", "toolchain": "ppc/mwcc-wii-1.7", "flags": "-O4,p -fp hard -fp_contract off"},
        ],
    },
    {
        "id": "x360-timeline",
        "label": "Xbox 360 Xenon Matrix (14.00 -> 16.00)",
        "kind": "compiler-matrix",
        "description": "Compare Launch Xbox 360 MSVC 14.00 (Oblivion) vs 16.00 (F3/FNV/Halo) across /fp:precise and /fp:fast.",
        "symbol": "probe_fn",
        "lang": "cpp",
        "source": "float probe_fn(float a, float b, float c) {\n    return a * b + c;\n}\n",
        "cells": [
            {"label": "X360 14.00 /fp:precise", "toolchain": "ppc/msvc-x360-14.00", "flags": "/O2 /fp:precise"},
            {"label": "X360 14.00 /fp:fast", "toolchain": "ppc/msvc-x360-14.00", "flags": "/O2 /fp:fast"},
            {"label": "X360 16.00 /fp:precise", "toolchain": "ppc/msvc-x360", "flags": "/O2 /fp:precise"},
            {"label": "X360 16.00 /fp:fast", "toolchain": "ppc/msvc-x360", "flags": "/O2 /fp:fast"},
        ],
    },
    {
        "id": "x64-gcc-clang-sweep",
        "label": "x64 GCC vs Clang Flag Sweep",
        "kind": "compiler-matrix",
        "description": "Sweep -O1, -O2, and -O2 -ffast-math across open-source SysV AMD64 GCC and Clang.",
        "symbol": "probe_fn",
        "lang": "c",
        "source": "float probe_fn(float x) {\n    return x / 3.0f;\n}\n",
        "cells": [
            {"label": "GCC -O1", "toolchain": "x64/gcc", "flags": "-O1"},
            {"label": "GCC -O2", "toolchain": "x64/gcc", "flags": "-O2"},
            {"label": "GCC -O2 -ffast-math", "toolchain": "x64/gcc", "flags": "-O2 -ffast-math"},
            {"label": "Clang -O1", "toolchain": "x64/clang", "flags": "-O1"},
            {"label": "Clang -O2", "toolchain": "x64/clang", "flags": "-O2"},
            {"label": "Clang -O2 -ffast-math", "toolchain": "x64/clang", "flags": "-O2 -ffast-math"},
        ],
    },
    {
        "id": "n64-ido-timeline",
        "label": "N64 SGI IDO Matrix (5.3 -> 6.2 -> 7.1)",
        "kind": "compiler-matrix",
        "description": "Compare SM64 (SGI IDO 5.3), Mid-Era (IDO 6.2), and OoT / Majora's Mask (IDO 7.1) across -O1 and -O2.",
        "symbol": "probe_fn",
        "lang": "c",
        "source": "int probe_fn(int a, int b) {\n    int s = a + b;\n    return s * 4;\n}\n",
        "cells": [
            {"label": "IDO 5.3 -O1", "toolchain": "mips/ido-5.3", "flags": "-O1 -mips2 -non_shared"},
            {"label": "IDO 5.3 -O2", "toolchain": "mips/ido-5.3", "flags": "-O2 -mips2 -non_shared"},
            {"label": "IDO 6.2 -O2", "toolchain": "mips/ido-6.2", "flags": "-O2 -mips2 -non_shared"},
            {"label": "IDO 7.1 -O1", "toolchain": "mips/ido-7.1", "flags": "-O1 -mips2 -non_shared"},
            {"label": "IDO 7.1 -O2", "toolchain": "mips/ido-7.1", "flags": "-O2 -mips2 -non_shared"},
        ],
    },
    {
        "id": "gba-agbcc-vs-gcc",
        "label": "GBA old_agbcc / agbcc vs ARM GCC 14",
        "kind": "compiler-matrix",
        "description": "Compare early GBA old_agbcc, standard GBA agbcc (-O1, -O2), and modern arm-none-eabi-gcc (-mthumb, -marm).",
        "symbol": "probe_fn",
        "lang": "c",
        "source": "int probe_fn(const signed char* p, int n) {\n    int acc = 0;\n    int i;\n    for (i = 0; i < n; i++) acc += p[i];\n    return acc;\n}\n",
        "cells": [
            {"label": "old_agbcc -O2", "toolchain": "arm/old-agbcc", "flags": "-O2 -mthumb-interwork"},
            {"label": "agbcc -O1", "toolchain": "arm/agbcc", "flags": "-O1 -mthumb-interwork"},
            {"label": "agbcc -O2", "toolchain": "arm/agbcc", "flags": "-O2 -mthumb-interwork"},
            {"label": "ARM GCC 14 -mthumb", "toolchain": "arm/gcc", "flags": "-O2 -mcpu=arm7tdmi -mthumb"},
            {"label": "ARM GCC 14 -marm", "toolchain": "arm/gcc", "flags": "-O2 -mcpu=arm7tdmi -marm"},
        ],
    },
)


def validate_matrix_request(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a Multi-Compiler Matrix or Flag Bisector request."""
    if not isinstance(data, dict):
        raise ValueError("matrix request must be a JSON object")

    source = str(data.get("source") or data.get("source_a") or "")
    if not source.strip():
        raise ValueError("matrix source must not be empty")
    if len(source.encode("utf-8")) > PLAYGROUND_MAX_SOURCE:
        raise ValueError(f"source exceeds playground limit ({PLAYGROUND_MAX_SOURCE} bytes)")

    symbol = str(data.get("symbol") or "probe_fn").strip()
    lang = str(data.get("lang") or "").strip().lower()
    if lang not in ("", "c", "cpp"):
        raise ValueError("lang must be '', 'c', or 'cpp'")
    title = str(data.get("title") or "").strip()[:120]
    if title:
        guard.check_content(title, field="title")
    mode = str(data.get("mode") or "matrix").strip().lower()
    if mode not in ("matrix", "bisect", "compiler-matrix", "flag-bisector"):
        mode = "matrix"

    raw_cells = data.get("cells")
    if not isinstance(raw_cells, list) or len(raw_cells) < 2:
        raise ValueError("matrix requires at least 2 cells")
    if len(raw_cells) > MATRIX_MAX_CELLS:
        raise ValueError(f"matrix supports at most {MATRIX_MAX_CELLS} cells per run")

    validated_cells: list[dict[str, Any]] = []
    for idx, rc in enumerate(raw_cells):
        if not isinstance(rc, dict):
            raise ValueError(f"cell #{idx + 1} must be an object")
        tc = str(rc.get("toolchain") or "").strip()
        flags = str(rc.get("flags") or "").strip()
        label = str(rc.get("label") or f"{tc} {flags}".strip() or f"Cell {idx + 1}").strip()[:80]
        guard.check_content(label, field=f"cells[{idx}].label")
        pg_req = validate_playground_request({
            "toolchain": tc,
            "symbol": symbol,
            "lang": lang,
            "flags": flags,
            "flags_b": flags,
            "source_a": source,
            "source_b": source,
        })
        validated_cells.append({
            "index": idx,
            "label": label,
            "toolchain": pg_req["toolchain"],
            "flags": flags,
            "isa_pack": pg_req["isa_pack"],
            "pg_req": pg_req,
        })

    return {
        "mode": mode,
        "title": title,
        "symbol": symbol,
        "lang": lang,
        "source": source,
        "cells": validated_cells,
    }


def summarize_matrix(cells: list[dict[str, Any]]) -> dict[str, Any]:
    """Group identical compiled ASM cells and detect exact adjacent divergence boundaries."""
    groups: list[dict[str, Any]] = []
    sig_to_gid: dict[str, str] = {}
    cell_groups: dict[int, str] = {}
    base_insns: list[str] | None = None
    baseline_diffs: dict[int, int] = {}

    for idx, c in enumerate(cells):
        res = c.get("result") or {}
        if c.get("status") != "done" or not res.get("ok"):
            continue
        insns = list(res.get("a_instructions") or [])
        sig = hashlib.sha256("\n".join(insns).encode("utf-8")).hexdigest()[:16]
        if sig not in sig_to_gid:
            gid = chr(ord("A") + len(groups)) if len(groups) < 26 else f"G{len(groups) + 1}"
            sig_to_gid[sig] = gid
            groups.append({
                "group": gid,
                "signature": sig,
                "insn_count": len(insns),
                "members": [],
                "toolchains": [],
            })
        gid = sig_to_gid[sig]
        cell_groups[idx] = gid
        for g in groups:
            if g["group"] == gid:
                g["members"].append(idx)
                tc = str(c.get("toolchain") or "")
                if tc and tc not in g["toolchains"]:
                    g["toolchains"].append(tc)
                break
        if base_insns is None:
            base_insns = insns
            baseline_diffs[idx] = 0
        else:
            d = align_asm_diff(base_insns, insns)
            baseline_diffs[idx] = int(d["diff_rows"])

    transitions: list[dict[str, Any]] = []
    prev_done: tuple[int, dict[str, Any], list[str]] | None = None
    for idx, c in enumerate(cells):
        res = c.get("result") or {}
        if c.get("status") != "done" or not res.get("ok"):
            continue
        insns = list(res.get("a_instructions") or [])
        if prev_done is not None:
            p_idx, p_cell, p_insns = prev_done
            if p_insns != insns:
                diff = align_asm_diff(p_insns, insns)
                first_change = next((r for r in diff["rows"] if r["kind"] != "same"), None)
                isa_id = str(c.get("isa_pack") or p_cell.get("isa_pack") or "base")
                ana = analyze_playground_asm(isa_id, p_insns, insns)
                transitions.append({
                    "from_index": p_idx,
                    "to_index": idx,
                    "from_label": p_cell.get("label") or p_cell.get("toolchain"),
                    "to_label": c.get("label") or c.get("toolchain"),
                    "from_group": cell_groups.get(p_idx, ""),
                    "to_group": cell_groups.get(idx, ""),
                    "diff_rows": diff["diff_rows"],
                    "first_a": (first_change or {}).get("a", ""),
                    "first_b": (first_change or {}).get("b", ""),
                    "symptoms": ana["symptoms"],
                    "patterns": ana["patterns"],
                })
        prev_done = (idx, c, insns)

    done_n = sum(1 for c in cells if c.get("status") == "done")
    err_n = sum(1 for c in cells if c.get("status") == "error")
    return {
        "total_cells": len(cells),
        "done_cells": done_n,
        "error_cells": err_n,
        "unique_outputs": len(groups),
        "all_identical": (done_n >= 2 and len(groups) == 1),
        "groups": groups,
        "cell_groups": {str(k): v for k, v in cell_groups.items()},
        "baseline_diff_rows": {str(k): v for k, v in baseline_diffs.items()},
        "transitions": transitions,
    }
