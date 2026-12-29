"""Shared query understanding for `find_fix` and `search_library` (stdlib only).

People and agents ask in their own words ("operand order swapped", "msvc 17.00 x64"). This module turns those words
into the library's vocabulary: toolchain sections, symptom / pattern IDs, and the informative words worth scoring.
"""
from __future__ import annotations

import dataclasses
import functools
import math
import os
import re
import sys
from typing import Any, Iterable

from . import isa as isam

# ---------------------------------------------------------------------------- words

STOP_WORDS = frozenset(
    "a an and any are as at be been but by can cannot could did do does for from get gets got had has have how i if in "
    "into is it its me my no not of off on one only or our out should so some than that the their them then there these "
    "they this to too two up us was we were what when where which while who why will with without would you your "
    # words of the telling, not of the code: "mine has ...", "the original doesn't ..."
    "mine yours ours theirs me doesn don didn isn aren wasn won original expected somehow though although because "
    "already always never really just like looks see seem seems write writes written matter matters help helps "
    "thing things whether tried try trying nothing anything everything anyway".split()
)
# Words that appear in most codegen claims or most questions. They may support a match but never make one.
GENERIC_WORDS = frozenset(
    "after again another assembly asm before bad base both bug byte bytes call case change changed changes code compile "
    "compiled compiler compilers cpp decomp decompile decompilation differ difference different differs each earlier "
    "emit emits even every extra first fix function functions generated gives incorrect instead instruction "
    "instructions issue keep last later look make match matched matching mismatch missing more moved move "
    "msvc need new next old order orders other output place problem problems register registers same second shift "
    "shifted shifts side simple source still swap swapped swaps target use used uses using value values "
    "variable variables versus vs wrong x64 x86".split()
)
_SYNONYMS = (
    ("temporary", "temp", "temporaries"),
    ("numbering", "numbered", "symbol-numbering"),
    ("spill", "spilled", "home-slot"),
    ("inline", "inlined", "inlining", "forceinline"),
    ("destructor", "dtor"),
    ("constructor", "ctor"),
    ("exception", "unwind", "ehsc", "eh-frame"),
    ("vtable", "vftable", "vptr"),
    ("prologue", "frame", "epilogue"),
    ("ternary", "cmov"),
    ("cookie", "gs"),
    ("argument", "parameter", "param"),
    ("initialiser", "initializer", "initialised", "initialized"),
)


def stem(word: str) -> str:
    """Light suffix stripping, enough to join swap/swapped/swapping and slot/slots."""
    w = word.lower()
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    for suf in ("ing", "ed", "es", "s"):
        if w.endswith(suf) and len(w) - len(suf) >= 3 and not w.endswith("ss"):
            w = w[: -len(suf)]
            break
    if len(w) > 3 and w[-1] == w[-2] and w[-1] not in "lsz":
        w = w[:-1]
    return w[:-1] if len(w) > 3 and w.endswith("e") else w


_SYN_BY_STEM: dict[str, frozenset[str]] = {}
for _grp in _SYNONYMS:
    _set = frozenset(stem(w) for w in _grp)
    for _w in _set:
        _SYN_BY_STEM[_w] = _SYN_BY_STEM.get(_w, frozenset()) | _set
_GENERIC_STEMS = frozenset(stem(w) for w in GENERIC_WORDS)


def raw_words(text: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9_]{2,}", text or "")


@functools.lru_cache(maxsize=8192)
def stems_of(text: str) -> frozenset[str]:
    """The stems of a text. Kept: every question is compared with the same few thousand rules."""
    return frozenset(sys.intern(stem(w)) for w in raw_words(text))


def query_stems(text: str) -> tuple[list[str], list[str]]:
    """Split a question into (informative stems, generic stems); stop words are dropped."""
    info: list[str] = []
    generic: list[str] = []
    for w in raw_words(text):
        if w.lower() in STOP_WORDS:
            continue
        s = stem(w)
        bucket = generic if s in _GENERIC_STEMS else info
        if s not in bucket:
            bucket.append(s)
    return info, generic


def variants(s: str) -> frozenset[str]:
    return _SYN_BY_STEM.get(s, frozenset()) | {s}


_RAW_BY_STEM: dict[str, frozenset[str]] = {}
for _grp in _SYNONYMS:
    for _w in _grp:
        _RAW_BY_STEM[stem(_w)] = _RAW_BY_STEM.get(stem(_w), frozenset()) | frozenset(_grp)


def fts_terms(text: str) -> list[str]:
    """Whole words for the FTS5 candidate query (its own Porter stemmer joins the endings)."""
    out: set[str] = set()
    for w in raw_words(text):
        if w.lower() not in STOP_WORDS and stem(w) not in _GENERIC_STEMS:
            out |= {w.lower()} | _RAW_BY_STEM.get(stem(w), frozenset())
    return sorted(out)


@dataclasses.dataclass(frozen=True)
class TextMatch:
    ok: bool
    coverage: float
    matched: tuple[str, ...]


#: A word that at most this share of the rules has is enough by itself: "bswap" names its rule.
RARE_SHARE = 0.02
#: The part of a question's weight that a rule must hold.
MIN_COVERAGE = 0.4
_GENERIC_WEIGHT = 0.05


@dataclasses.dataclass(frozen=True)
class WordWeights:
    """How much each informative word of a question tells: 1 for a word of one rule, near 0 for a word of all of them."""
    weight: dict[str, float]
    share: dict[str, float]


def word_weights(info: Iterable[str], hays: Iterable[frozenset[str] | set[str]]) -> WordWeights:
    hays = list(hays)
    n = len(hays) or 1
    weight, share = {}, {}
    for s in dict.fromkeys(info):
        v = variants(s)
        df = sum(1 for h in hays if not v.isdisjoint(h))
        # A word no rule has may be the point of the question ("aesenc"), or a word nobody else would use.
        weight[s] = max(0.05, math.log(n / df) / math.log(n + 1)) if df else 0.7
        share[s] = df / n
    return WordWeights(weight, share)


def text_match(info: list[str], generic: list[str], hay: frozenset[str] | set[str], weights: WordWeights | None = None) -> TextMatch:
    """Score one phrase against a claim's stems. Generic words alone never count as a match.

    With `weights` a rare word counts for more than a common one, which is what a question to the library needs."""
    if weights is not None:
        hit = [s for s in info if variants(s) & hay]
        g_hit = [s for s in generic if variants(s) & hay]
        total = sum(weights.weight[s] for s in info) + _GENERIC_WEIGHT * len(generic)
        cov = (sum(weights.weight[s] for s in hit) + _GENERIC_WEIGHT * len(g_hit)) / total if total else 0.0
        rare = any(weights.share[s] <= RARE_SHARE for s in hit)
        if len(info) >= 2:
            ok = cov >= MIN_COVERAGE and (len(hit) >= 2 or rare)
        else:
            ok = bool(hit) and (rare or len(g_hit) == len(generic))
        return TextMatch(ok, round(cov, 3), tuple(hit + g_hit))
    hit = [s for s in info if variants(s) & hay]
    g_hit = [s for s in generic if variants(s) & hay]
    total = len(info) + 0.25 * len(generic)
    cov = (len(hit) + 0.25 * len(g_hit)) / total if total else 0.0
    need = 2 if len(info) >= 2 else 1
    # A single informative word is only trusted when the whole phrase is present ("operand order", not "operand").
    ok = bool(info) and len(hit) >= need and cov >= (0.6 if len(info) >= 2 else 0.99)
    return TextMatch(ok, round(cov, 3), tuple(hit + g_hit))


# ---------------------------------------------------------------------------- toolchains

_ARCH = (
    ("aarch64", r"aarch64|arm64|switch"),
    ("x64", r"x64|amd64|x86[-_]64|win64"),
    ("x86", r"x86|i[36]86|ia32|win32"),
    ("ppc", r"ppc|powerpc|gekko|broadway|gamecube|gc(?=/\d)|wii|x360|xbox ?360|xenon"),
    ("mips", r"mips|n64|psx|psyq|ps1|ps2"),
    ("sh4", r"sh4|sh-4|dreamcast"),
    ("m68k", r"m68k|68k|68000"),
    ("arm", r"arm|gba|nds|3ds|thumb"),
)
_FAMILY = (
    ("xenon", r"x360|xbox ?360|xenon"),
    ("mwcc", r"mwcc\w*|codewarrior|metrowerks|(?:gc|wii)/\d[\w.]*"),
    ("ido", r"ido"),
    ("old-agbcc", r"old[-_]agbcc"),
    ("agbcc", r"agbcc"),
    ("mingw", r"mingw\w*"),
    ("borland", r"borland|bcc(?:32)?|c\+\+ ?builder"),
    ("clang", r"clang|llvm"),
    ("msvc", r"msvc\d*(?:\.\d)?|cl(?:\.exe)?|visual ?(?:c\+\+|studio)|vc\+\+|vc\d+(?:\.\d)?|vs ?\d+|v1[0-4][0-5]|\.net ?200[23]"),
    ("gcc", r"gcc|g\+\+|gnu|psyq"),
)
_MSVC_VERSION = (
    ("19.34", r"19\.34(?:\.\d+)*|(?:vs ?|msvc ?)?2022|vc17|v143"),
    ("19.29", r"19\.29(?:\.\d+)*|(?:vs ?|msvc ?)?2019|vc16|16\.11|v142"),
    ("19.16", r"19\.16(?:\.\d+)*|(?:vs ?|msvc ?)?2017|vc15|15\.9|v141"),
    ("19.00", r"19\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2015|vc14|v140"),
    ("17.00", r"17\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2012|vc11|11\.0|v110"),
    ("16.00", r"16\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2010|vc10|v100"),
    ("15.00", r"15\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2008|vc9"),
    ("14.00", r"14\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2005|vc8"),
    ("13.10", r"13\.1\d*(?:\.\d+)*|(?:vs ?|msvc ?|\.net ?)?2003|(?:ms)?vc7\.?1?"),
    ("12.00", r"12\.0\d*(?:\.\d+)*|vc6|6\.0"),
)


# Visual C++ 6.0 names that stand in one word: decomp.me's msvc6.5pp, and vc6pp5
_VC6_WORDS = (
    (re.compile(r"(?<![a-z0-9.])(?:msvc|vc)-?6\.([3-6])(pp)?(?![a-z0-9.])"), r"msvc-6.0-sp\1\2"),
    (re.compile(r"(?<![a-z0-9.])(?:msvc|vc)6\.0(?![a-z0-9.])"), "msvc-6.0"),
    (re.compile(r"(?<![a-z0-9.])v[cs]6-?pp5?(?![a-z0-9.])"), "msvc-6.0-sp5pp"),
)


def _vc6_words(t: str) -> str:
    for rx, name in _VC6_WORDS:
        t = rx.sub(name, t)
    return t


def _word(rx: str) -> str:
    return rf"(?<![A-Za-z0-9.])(?:{rx})(?![A-Za-z0-9.])"


@dataclasses.dataclass(frozen=True)
class ToolchainId:
    arch: str = ""
    family: str = ""
    version: str = ""

    def __bool__(self) -> bool:
        return bool(self.family or self.arch)


_CL_BUILD = re.compile(r"(?<![a-z0-9.])1[2-9]\.\d\d\.\d{4,5}(?:\.\d+)?(?![a-z0-9.])")


@functools.lru_cache(maxsize=1024)
def parse_toolchain(text: str) -> ToolchainId:
    """Read arch / compiler family / version from a section slug or free text ("msvc 17.00 x64", "VS2012 x64")."""
    t = _vc6_words((text or "").strip().lower())
    if not t or t.startswith("mw/"):
        return ToolchainId()
    t = re.sub(r"(?<![a-z0-9])(ido|gcc)(?=\d+\.\d)", r"\1 ", t)      # ido5.3, gcc2.8.1
    arch = next((a for a, rx in _ARCH if re.search(_word(rx), t)), "")
    fam = next((f for f, rx in _FAMILY if re.search(_word(rx), t)), "")
    if not fam and _CL_BUILD.search(t):
        fam = "msvc"      # the number cl prints, alone: 17.00.61030
    if fam == "clang" and re.search(_word(r"clang-cl|msvc|win(?:32|64|dows)"), t):
        fam = "clang-msvc"      # Clang for Windows: another ABI, and other names, than Clang for Linux
    ver = ""
    if fam == "msvc":
        ver = next((v for v, rx in _MSVC_VERSION if re.search(_word(rx), t)), "")
    if fam and not ver:
        # Remove the arch word and take the remaining version-like token (2.4.7, 1.2.5n, wii-1.7, 2022)
        rest = re.sub(_word("|".join(rx for _a, rx in _ARCH)), " ", t)
        m = re.search(r"(?<![a-z0-9.])(\d{4}|\d+(?:\.\d+)+[a-z]?)(?![0-9.])", rest)
        ver = m.group(1) if m else ""
        if fam == "msvc":      # toolset 14.29 is cl 19.29, Visual C++ 9.0 is cl 15.00
            ver = _cl_version(ver) or ver
    if fam == "msvc" and ver in ("12.00", "13.10"):
        arch = arch or "x86"      # these have no other target here
    if fam == "borland":
        arch, ver = arch or "x86", "5.02" if ver == "5.2" else ver      # the compiler of Borland C++ 5.02 calls itself 5.2
    return ToolchainId(arch, fam, ver)


def takes_cl_flags(toolchain: str) -> bool:
    """Whether a compiler takes its options as cl does (/O2), and not as GCC and Clang do (-O2)."""
    return parse_toolchain(toolchain).family in ("msvc", "xenon")


#: Compilers whose licence lets one person use a copy, and not share it with others.
_LOCAL_FAMILIES = frozenset({"borland"})


def stays_local(toolchain: str, driver: str = "") -> bool:
    """Whether a compiler is only for the person who owns it: ODL then does not offer it in the Playground, does not list
    it as part of a farm, and does not give it other people's probes. The server, the relay and the worker all ask here.

    `ODL_SHARED_COMPILERS` (ids with commas between them) lifts this for the compilers it names, where that is set."""
    if not _LOCAL_FAMILIES & {driver, parse_toolchain(toolchain).family}:
        return False
    return compiler_id(toolchain) not in {compiler_id(x) for x in os.environ.get("ODL_SHARED_COMPILERS", "").split(",")}


def _same_product(a: ToolchainId, b: ToolchainId) -> bool:
    if a.family != "msvc" or not (a.version.startswith("19.") and b.version.startswith("19.")):
        return False
    x, y = (int(v.split(".")[1]) for v in (a.version, b.version))
    return any(lo <= x <= hi and lo <= y <= hi for lo, hi in _MSVC_RANGES.values())


def toolchain_tier(asked: ToolchainId, sections: Iterable[str]) -> int:
    """3 = asked version, 2 = claim filed for the whole compiler family, or another version of the same product (19.34 and
    19.38 are both VS2022), 1 = another version, 0 = another compiler.

    Nearly every claim is filed under its version and under the plain family: then the version is what it was measured on."""
    best = 0
    seen = versioned = plain = False
    for sec in sections:
        have = parse_toolchain(sec)
        if not have:
            continue
        seen = True
        if asked.arch and have.arch != asked.arch:
            continue
        if asked.family and have.family != asked.family:
            continue
        if have.version == asked.version:
            return 3
        if not asked.version or have.version and _same_product(asked, have):
            best = 2
        elif have.version:
            versioned = True
        else:
            plain = True
    if not best:
        best = 1 if versioned else 2 if plain else 0
    # Claims filed only under middleware carry no toolchain; the ISA filter decides for them.
    return best if seen else 1


# ---------------------------------------------------------------------------- one name per compiler

# Product names of a Visual C++ version. `parse_toolchain` knows most of them; these are the ones it leaves as they are
# (2005 to 2010 only for the Xbox 360 compiler).
_MSVC_NAMES = {
    "2017": "19.16", "vc15": "19.16", "2013": "18.00", "vc12": "18.00", "2010": "16.00", "2008": "15.00", "2005": "14.00",
    "2002": "13.00", "10.0": "16.00", "9.0": "15.00", "8.0": "14.00", "7.1": "13.10", "vs6": "12.00", "msvc-6": "12.00",
}
_MSVC_PRODUCTS = {"12.00": "6.0", "13.10": "2003", "14.00": "2005", "15.00": "2008", "16.00": "2010", "17.00": "2012", "18.00": "2013"}
# Products that shipped several compiler versions: 19.<from> to 19.<to>
_MSVC_RANGES = {"2017": (10, 19), "vc15": (10, 19), "2019": (20, 29), "vc16": (20, 29), "2022": (30, 49), "vc17": (30, 49)}
# Editions of Visual C++ 6.0. cl prints one version for several of them, so the build of its code generator (C2) tells them
# apart. The plain name (x86/msvc-6.0, x86/vc6) means SP5. x86/msvc-12.00 is the name of results whose edition is not known.
VC6_EDITIONS = {"8168": "rtm", "8447": "sp3", "8799": "sp4", "8966": "sp5", "9044": "sp5pp", "9782": "sp6"}
VC6_UNKNOWN, VC6_PLAIN = "x86/msvc-12.00", "x86/msvc-6.0-sp5"
_VC6_CL = {"8168": ("rtm", "sp3"), "8804": ("sp4", "sp5", "sp5pp", "sp6")}
_VC6_C2 = re.compile(r"\bC2 1[23]\.00?\.(\d+)", re.I)      # (that of the Processor Pack is 13.00.9044)
_PROCESSOR_PACK = re.compile(r"(?<=sp\d)pp\d?(?![a-z0-9])|(?<![a-z0-9])(?:pp\d?|processor[ -]?pack)(?![a-z0-9])")
# Clang for Windows by its other names: x64/clang-19.1.7-msvc, x64/clang-19.1.7-win64, x64/clang-cl-19.1.7
_CLANG_WINDOWS = re.compile(r"(x64|x86|aarch64)/(?:clang-(?:cl|msvc)(?:-(\d+(?:\.\d+)*))?|clang-(?:(\d+(?:\.\d+)*)-)?(?:msvc|win(?:32|64|dows)))")
_EDITION = re.compile(r"-(?:sp\d(?:pp)?|rtm)$")      # what a name says beyond the version
_ARCH_NAMES = {
    "amd64": "x64", "win64": "x64", "x86_64": "x64", "x86-64": "x64", "i386": "x86", "i686": "x86", "ia32": "x86", "win32": "x86",
    "arm64": "aarch64", "powerpc": "ppc", "gc": "ppc", "wii": "ppc", "n64": "mips",
}
# Other names of the compilers `toolchains.discover_toolchains` finds (a test compares the two lists)
_REGISTRY_ALIASES = {
    "ppc/mwcc": "ppc/mwcc-2.4.7", "ppc/mwcc-gc-2.4.7": "ppc/mwcc-2.4.7", "ppc/mwcc-2.3.3": "ppc/mwcc-1.2.5n", "ppc/mwcc-gc-1.2.5n": "ppc/mwcc-1.2.5n",
    "ppc/mwcc-4.3": "ppc/mwcc-wii-1.7", "ppc/mwcc-wii-4.3": "ppc/mwcc-wii-1.7", "ppc/mwcc-wii": "ppc/mwcc-wii-1.7",
    "arm/mwcc-nds": "arm/mwccarm",
    "mips/ido": "mips/ido-5.3", "mips/ido-53": "mips/ido-5.3", "mips/ido-62": "mips/ido-6.2", "mips/ido-71": "mips/ido-7.1",
    "arm/arm-none-eabi-gcc": "arm/gcc", "switch/gcc": "aarch64/gcc", "switch/clang": "aarch64/clang",
    "mips/mipsel-gcc": "mips/gcc", "mips/ee-gcc": "mips/gcc", "mips/psyq": "mips/gcc",
    "ppc/powerpc-gcc": "ppc/gcc", "ppc/linux-gcc": "ppc/gcc", "x86/i686-gcc": "x86/gcc", "x86/linux-gcc": "x86/gcc",
    "sh4/dreamcast-gcc": "sh4/gcc", "sh/gcc": "sh4/gcc", "m68k/megadrive-gcc": "m68k/gcc", "m68k/genesis-gcc": "m68k/gcc",
    "x86/mingw": "x86/mingw-gcc", "x86/mingw-gcc-3x": "x86/mingw-gcc",
    "x64/linux-gcc": "x64/gcc", "x64/llvm-clang": "x64/clang",
    "arm/gba-agbcc": "arm/agbcc", "gba/agbcc": "arm/agbcc", "arm/gba-old-agbcc": "arm/old-agbcc", "gba/old-agbcc": "arm/old-agbcc",
    "arm/old_agbcc": "arm/old-agbcc",
}


def _cl_version(v: str) -> str:
    """Compiler version (19.29) from a product name, a toolset version (14.29), _MSC_VER (1929), or a full build number."""
    v = re.sub(r"^(1[2-9])(\d\d)$", r"\1.\2", v)
    m = re.match(r"(\d+)\.(\d+)", v)
    if v in _MSVC_NAMES or not m:
        return _MSVC_NAMES.get(v, "")
    # Toolsets 14.10 and later ship cl 19.10 and later; cl 14.00 is Visual C++ 2005.
    major = "19" if m.group(1) == "14" and int(m.group(2)) >= 10 else m.group(1)
    return f"{major}.{int(m.group(2)):02d}"


def _open_product(t: str) -> str:
    """The product in a name that shipped several compiler versions (VS2022), unless the exact version is there too."""
    m = re.search(r"(?<![\d.])(?:2017|2019|2022|vc15|vc16|vc17)(?![\d.])", t)
    return m.group(0) if m and not re.search(r"\d\d\.\d|(?<![a-z0-9])sp[ -]?\d", t) else ""


def _is_id(t: str) -> bool:
    """`arch/name`, not free text such as "VS2019/x64" or "gcc 12"."""
    return bool(re.fullmatch(r"[a-z0-9_-]+/\S+", t)) and not parse_toolchain(t.split("/")[0]).family


@functools.lru_cache(maxsize=1024)
def compiler_id(text: str) -> str:
    """One name per compiler, for a toolchain id or free text: x64/msvc-2019, VS2019 x64 and x64/msvc-14.29 all give
    x64/msvc-19.29.

    A Visual C++ compiler is its architecture, its version (19.29, never the build number) and its service pack if named.
    Visual C++ 6.0 also has -rtm (no service pack) and -sp5pp (with the Processor Pack, another code generator).
    For other compilers everything in the name counts, so gcc-12 and gcc-13, or gcc-2.7.2-kmc and gcc-2.7.2-sn, stay apart.
    """
    t = _vc6_words(re.sub(r"(?<=\d)sp(?=\d)", "-sp", (text or "").strip().lower()))  # vs2008sp1
    if not t:
        return ""
    is_id = _is_id(t)
    if is_id:
        arch, name = t.split("/", 1)
        if arch == "wii":  # its compiler is ppc/mwcc-wii-1.7; ppc/mwcc-1.7 would be a GameCube one
            name = re.sub(r"^mwcc(?=-|$)(?!-wii)", "mwcc-wii", name)
        if arch in ("win64", "win32") and "msvc" not in name:
            name = re.sub(r"^clang(?!-cl)(?=-|$)", "clang-msvc", name)
        t = f"{_ARCH_NAMES.get(arch, arch)}/{name}"
        t = _REGISTRY_ALIASES.get(t, t)
    tc = parse_toolchain(t)
    arch = t.split("/")[0] if is_id else tc.arch
    if tc.family == "xenon" or (tc.family == "msvc" and arch == "ppc"):  # the Xbox 360 compiler
        ver = _cl_version(tc.version)
        return "ppc/msvc-x360" + (f"-{ver}" if ver not in ("", "16.00") else "")
    if tc.family == "msvc":
        ver = tc.version
        if not ver:
            m = (re.search(r"(?<!\d)(2002|2013|2017)(?!\d)", t) or re.search(r"(?<![a-z0-9])(vc1[25]|vs6|msvc-6)(?![a-z0-9.])", t)
                 or (is_id and re.search(r"/(?:msvc|cl)-(1[24-8])$", t)))
            ver = m.group(1) if m else ""
            ver += ".00" if len(ver) == 2 else ""  # msvc-17: cl 17.00
        ver = _cl_version(ver)
        sp = re.search(r"(?<![a-z0-9])sp[ -]?(\d)(?!\d)", t)
        if ver == "12.00":
            pack = _PROCESSOR_PACK.search(t)
            if pack or (sp and sp.group(1) != "0"):
                return f"{arch}/msvc-6.0-sp{sp.group(1) if sp else 5}{'pp' if pack else ''}"
            if sp or re.search(r"(?<![a-z0-9])rtm(?![a-z0-9])", t):
                return f"{arch}/msvc-6.0-rtm"
        if ver and sp:
            return f"{arch}/msvc-{_MSVC_PRODUCTS.get(ver, ver)}-sp{sp.group(1)}"
        return f"{arch}/msvc" + (f"-{ver}" if ver else "")
    if tc.family == "clang-msvc":
        if not is_id:
            return f"{arch or 'x64'}/clang-msvc" + (f"-{tc.version}" if tc.version else "")
        if m := _CLANG_WINDOWS.fullmatch(t):
            return f"{m[1]}/clang-msvc" + (f"-{m[2] or m[3]}" if m[2] or m[3] else "")
    if tc.family == "borland" and (not is_id or tc.version in ("", "5.02")):
        return f"{arch or tc.arch}/borland-{tc.version or '5.02'}"
    if not is_id:
        words = re.findall(r"[^\s/_(),-]+", re.sub(_word("|".join(rx for _a, rx in _ARCH)), " ", t))
        rest = [w for w in words if w not in ("mwcc", "codewarrior", "metrowerks")]
        if len(rest) < len(words):  # Metrowerks: "wii" is not only the machine, it names another compiler
            words = ["mwcc", *(["wii"] if re.search(_word("wii|broadway"), t) else []), *rest]
        t = f"{arch}/" + "-".join(words)
    return _REGISTRY_ALIASES.get(t, t)


def same_toolchain(asked: str, have: str) -> bool:
    """Whether a question about `asked` means the compiler `have`.

    What the question leaves open matches anything: no architecture, no service pack, or a product that shipped several
    versions (VS2022). Free text may also hold words that say nothing about the compiler ("VS2019 x64 /O2")."""
    t = (asked or "").strip().lower()
    a, h = compiler_id(t), compiler_id(have)
    if not a.strip("/"):
        return False

    def fits(x: str) -> bool:
        return x == a or (a.startswith("/") and x.endswith(a))

    if fits(h) or fits(compiler_id(_EDITION.sub("", h))):
        return True
    p, q = parse_toolchain(t), parse_toolchain(h)
    if p.family != q.family or (a.split("/")[0] and p.arch != q.arch):
        return False
    if p.family == "msvc":
        product = _open_product(t)
        if not product:
            return False
        low, high = _MSVC_RANGES[product]
        return q.version.startswith("19.") and low <= int(q.version[3:5]) <= high
    if _is_id(t) or not p.version or p.version != q.version or ("mwcc-wii" in a and "mwcc-wii" not in h):
        return False
    extra = set(h.split("/", 1)[1].split("-")) - {q.family, q.version}  # kmc in gcc-2.7.2-kmc
    return extra <= set(re.findall(r"[a-z0-9.+]+", t))


_CL_BUILD = re.compile(r"(?<![\d.])(1[2-9]\.\d\d)(?:\.(\d+(?:\.\d+)?))?")
# Build number of service pack 1. Visual C++ 6.0 is not here: its service packs 5 and 6 report the same one.
_SP1_BUILDS = {"13.10": "6030", "14.00": "50727.762", "15.00": "30729", "16.00": "40219"}


def _reported(version: str) -> list[tuple[str, str]]:
    """(cl version, build number or "") for each cl version in the text a compiler reports."""
    return [(_cl_version(m.group(1)), m.group(2) or "") for m in _CL_BUILD.finditer(version)]


def _is_sp1(ver: str, build: str) -> bool | None:
    """Whether a build of a Visual C++ version is its service pack 1; None when the number does not tell."""
    sp1 = _SP1_BUILDS.get(ver)
    if not sp1 or not build or sp1.startswith(build + "."):
        return None
    return f"{build}.".startswith(sp1 + ".")


def _vc6_recorded(toolchain: str, name: str, build: str, version: str) -> str:
    """`recorded_id` for a Visual C++ 6.0: `name` with its edition, from the C2 build if `version` has it ("12.00.8804 (C2
    12.00.8966)"). Without it the edition is the one named, as far as the cl build allows, or stays unknown."""
    arch, named = name.split("/")[0], (_EDITION.search(name) or [""])[0].lstrip("-")
    m = _VC6_C2.search(version)
    real = VC6_EDITIONS.get(m.group(1), "") if m else ""
    may_be = (real,) if real else _VC6_CL.get(build, ()) if named in VC6_EDITIONS.values() else ()
    # The C2 of the Processor Pack is one file, whichever service pack lies under it.
    if named and may_be and named not in may_be and not (named.endswith("pp") and "sp5pp" in may_be):
        raise ValueError(f"{toolchain} is not the compiler that reports version {version}; "
                         f"use {' or '.join(f'{arch}/msvc-6.0-{e}' for e in may_be)}")
    edition = named or real
    return f"{arch}/msvc-6.0-{edition}" if edition else f"{arch}/msvc-12.00"


def recorded_id(toolchain: str, version: str = "") -> str:
    """The one name results of a compiler are stored under, from any of its names and the version it reports.

    Raises ValueError when the version of a Visual C++ or Xbox 360 compiler is missing, or is not the one the name says."""
    name = compiler_id(toolchain)
    family = parse_toolchain(name).family
    if family == "clang-msvc" and (m := re.search(r"\d+(?:\.\d+)+", version)):
        asked = parse_toolchain(name).version
        if asked not in ("", m[0]):
            raise ValueError(f"{toolchain} is not the compiler that reports version {version}; use {name.replace(asked, m[0])}")
        return name if asked else f"{name}-{m[0]}"
    if family not in ("msvc", "xenon"):
        return name
    arch, _, rest = name.partition("/")
    found, asked = _reported(version), toolchain.strip().lower()
    if _open_product(asked):
        found = [x for x in found if x[0].startswith("19.")]
        if not found:
            raise ValueError(f"{toolchain} has several compiler versions and {version!r} does not say which; "
                             "give the version cl.exe prints, such as 19.29.30159")
    if not found:
        if rest == "msvc":
            raise ValueError(f"{toolchain} does not say which version; use an id such as {arch}/msvc-19.29")
        return name
    ver, build = found[0]
    actual = compiler_id(f"{'x360' if family == 'xenon' else arch}/msvc-{ver}")
    if family == "xenon":  # ppc/msvc-x360 and ppc/xenon-msvc leave the version open
        fits = name == actual or not _cl_version(parse_toolchain(asked).version)
    else:
        fits = rest == "msvc" or same_toolchain(toolchain, actual) or compiler_id(_EDITION.sub("", name)) == actual
        if fits and ver == "12.00":
            return _vc6_recorded(toolchain, name, build, version)
    sp, sp1 = _EDITION.search(name), _is_sp1(ver, build)
    if fits and sp1 is None:
        return name if sp else actual
    real = compiler_id(f"{arch}/msvc-{ver}-sp1") if sp1 else actual
    if not fits or (sp and name != real):
        raise ValueError(f"{toolchain} is not the compiler that reports version {version}; use {real}")
    return real


def own_compiler(rule: str, toolchain: str, version: str = "") -> bool:
    """Whether `toolchain` (which reports `version`) is, or may be, the compiler a rule was written for: a result on it
    says nothing new. When the build number does not tell, x86/msvc-2008 may be the compiler of an x86/msvc-2008-sp1 rule.
    A rule for plain x86/msvc-6.0 was written for SP5."""
    try:
        name = recorded_id(toolchain, version)
    except ValueError:
        return False
    if compiler_id(rule) == VC6_UNKNOWN:
        rule = VC6_PLAIN
    ver, build = next(iter(_reported(version)), ("", ""))
    return same_toolchain(rule, name) or (_is_sp1(ver, build) is None and same_toolchain(name, rule))


_ISA_FOR = {
    ("x64", "msvc"): "x64-msvc", ("x86", "msvc"): "x86-msvc", ("x64", "gcc"): "x64-gcc", ("x64", "clang"): "x64-gcc",
    ("x64", "clang-msvc"): "x64-msvc", ("x86", "clang-msvc"): "x86-msvc",
    ("x86", "gcc"): "x86-msvc", ("x86", "mingw"): "x86-msvc", ("ppc", "mwcc"): "ppc-mwcc", ("ppc", "xenon"): "ppc-mwcc",
    ("ppc", "gcc"): "ppc-mwcc", ("mips", "ido"): "mips-ido", ("mips", "gcc"): "mips-gcc", ("sh4", "gcc"): "sh4-gcc",
    ("m68k", "gcc"): "m68k-gcc", ("arm", "gcc"): "arm-gcc", ("arm", "agbcc"): "arm-gcc", ("arm", "old-agbcc"): "arm-gcc",
    ("aarch64", "gcc"): "aarch64-gcc", ("aarch64", "clang"): "aarch64-gcc", ("x86", "borland"): "x86-borland",
}


def isa_for(tc: ToolchainId) -> str:
    return _ISA_FOR.get((tc.arch, tc.family), "")


# ---------------------------------------------------------------------------- symptoms and patterns

@functools.lru_cache(maxsize=32)
def _pack(pack_id: str) -> isam.IsaPack:
    return isam.load_pack(pack_id)


@functools.lru_cache(maxsize=1)
def _all_vocab() -> tuple[frozenset[str], frozenset[str]]:
    syms: set[str] = set()
    pats: set[str] = set()
    for pid in isam.list_packs():
        syms.update(_pack(pid).symptom_ids)
        pats.update(_pack(pid).pattern_ids)
    return frozenset(syms), frozenset(pats)


@functools.lru_cache(maxsize=1)
def _pass_aliases() -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    from . import passes as passm
    return {p.id: (p.symptoms, p.patterns) for p in passm.ALL_PASSES}


@dataclasses.dataclass(frozen=True)
class Asked:
    """One phrase from the caller and what it was understood as."""
    phrase: str
    exact: bool
    symptoms: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()


def understand(phrase: str, isa: str = "") -> Asked:
    """Map a vocabulary ID, a compiler-pass ID, or plain words to symptom and pattern IDs."""
    raw = str(phrase or "").strip().lower()
    slug = re.sub(r"[\s_]+", "-", raw)
    all_syms, all_pats = _all_vocab()
    if slug in all_syms or slug in all_pats:
        return Asked(raw, True, (slug,) if slug in all_syms else (), (slug,) if slug in all_pats else ())
    if slug in _pass_aliases():
        s, p = _pass_aliases()[slug]
        return Asked(raw, False, tuple(s), tuple(p))
    packs = [isa] if isa in isam.list_packs() else list(isam.list_packs())
    words = raw.replace("-", " ")
    syms: list[str] = []
    pats: list[str] = []
    for pid in packs:
        syms += [s for s in isam.infer_symptom_scores(_pack(pid), words) if s not in syms]
        pats += [p for p in isam.infer_pattern_scores(_pack(pid), words) if p not in pats]
    if not syms and not pats and stem("register") in query_stems(words)[1] and not query_stems(words)[0]:
        syms = ["register-swap"]  # "registers are different", "wrong register"
    return Asked(raw, False, tuple(syms), tuple(pats))


@functools.lru_cache(maxsize=4096)
def about(isa: str, title: str, body: str, fix: str) -> frozenset[str]:
    """Symptoms a claim's own words talk about."""
    if isa not in isam.list_packs():
        return frozenset()
    return frozenset(isam.infer_symptom_scores(_pack(isa), title, None, body, fix))


def vocabulary(isa: str = "") -> list[str]:
    return list(_pack(isa if isa in isam.list_packs() else "base").symptom_ids)


def confidence(claim: dict[str, Any]) -> str:
    """One short phrase for how far a claim can be trusted."""
    mc = claim.get("latest_machine_check") or {}
    parts = [str(claim.get("kind") or "unrated")]
    if mc:
        unmeasured = isinstance(mc.get("verdicts"), dict) and mc["verdicts"].get("not_measured")
        parts.append("compiler-checked" if mc.get("agrees") else
                     "not checked: its compiler ignores a flag of the test" if unmeasured else "FAILED its last compiler check")
    res = claim.get("results") or {}
    if res.get("matched"):
        parts.append(f"matched {res['matched']}x")
    return ", ".join(parts)
