"""Shared query understanding for `find_fix` and `search_library` (stdlib only).

People and agents ask in their own words ("operand order swapped", "msvc 17.00 x64"). This module turns those words
into the library's vocabulary: toolchain sections, symptom / pattern IDs, and the informative words worth scoring.
"""
from __future__ import annotations

import dataclasses
import functools
import re
from typing import Any, Iterable

from . import isa as isam

# ---------------------------------------------------------------------------- words

STOP_WORDS = frozenset(
    "a an and any are as at be been but by can cannot could did do does for from get gets got had has have how i if in "
    "into is it its me my no not of off on one only or our out should so some than that the their them then there these "
    "they this to too two up us was we were what when where which while who why will with without would you your".split()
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


def stems_of(text: str) -> set[str]:
    return {stem(w) for w in raw_words(text)}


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


def text_match(info: list[str], generic: list[str], hay: set[str]) -> TextMatch:
    """Score one phrase against a claim's stems. Generic words alone never count as a match."""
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
    ("ppc", r"ppc|powerpc|gekko|broadway|gamecube|wii|x360|xbox ?360|xenon"),
    ("mips", r"mips|n64|psx|ps1|ps2"),
    ("sh4", r"sh4|sh-4|dreamcast"),
    ("m68k", r"m68k|68k|68000"),
    ("arm", r"arm|gba|nds|3ds|thumb"),
)
_FAMILY = (
    ("xenon", r"x360|xbox ?360|xenon"),
    ("mwcc", r"mwcc\w*|codewarrior|metrowerks"),
    ("ido", r"ido"),
    ("old-agbcc", r"old[-_]agbcc"),
    ("agbcc", r"agbcc"),
    ("mingw", r"mingw\w*"),
    ("clang", r"clang|llvm"),
    ("msvc", r"msvc\d*|cl|visual ?(?:c\+\+|studio)|vc\+\+|vc\d+|vs ?\d+"),
    ("gcc", r"gcc|g\+\+|gnu"),
)
_MSVC_VERSION = (
    ("19.34", r"19\.34(?:\.\d+)*|(?:vs ?|msvc ?)?2022|vc17"),
    ("19.29", r"19\.29(?:\.\d+)*|(?:vs ?|msvc ?)?2019|vc16|16\.11"),
    ("19.16", r"19\.1[0-6](?:\.\d+)*|(?:vs ?|msvc ?)?2017|vc15|15\.9"),
    ("19.00", r"19\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2015|vc14"),
    ("17.00", r"17\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2012|vc11|11\.0"),
    ("16.00", r"16\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2010|vc10"),
    ("15.00", r"15\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2008|vc9"),
    ("14.00", r"14\.0\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2005|vc8"),
    ("13.10", r"13\.1\d*(?:\.\d+)*|(?:vs ?|msvc ?)?2003|vc7\.?1?"),
    ("12.00", r"12\.0\d*(?:\.\d+)*|vc6|6\.0"),
)


def _word(rx: str) -> str:
    return rf"(?<![A-Za-z0-9.])(?:{rx})(?![A-Za-z0-9.])"


@dataclasses.dataclass(frozen=True)
class ToolchainId:
    arch: str = ""
    family: str = ""
    version: str = ""

    def __bool__(self) -> bool:
        return bool(self.family or self.arch)


@functools.lru_cache(maxsize=1024)
def parse_toolchain(text: str) -> ToolchainId:
    """Read arch / compiler family / version from a section slug or free text ("msvc 17.00 x64", "VS2012 x64")."""
    t = (text or "").strip().lower()
    if not t or t.startswith("mw/"):
        return ToolchainId()
    arch = next((a for a, rx in _ARCH if re.search(_word(rx), t)), "")
    fam = next((f for f, rx in _FAMILY if re.search(_word(rx), t)), "")
    ver = ""
    if fam == "msvc":
        ver = next((v for v, rx in _MSVC_VERSION if re.search(_word(rx), t)), "")
    if fam and not ver:
        # Remove the arch word and take the remaining version-like token (2.4.7, 1.2.5n, wii-1.7, 2022)
        rest = re.sub(_word("|".join(rx for _a, rx in _ARCH)), " ", t)
        m = re.search(r"(?<![a-z0-9.])(\d{4}|\d+(?:\.\d+)+[a-z]?)(?![0-9.])", rest)
        ver = m.group(1) if m else ""
    return ToolchainId(arch, fam, ver)


def toolchain_tier(asked: ToolchainId, sections: Iterable[str]) -> int:
    """3 = asked version, 2 = claim filed for the whole compiler family, 1 = another version, 0 = another compiler."""
    best = 0
    seen = False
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
        best = max(best, 2 if not have.version or not asked.version else 1)
    # Claims filed only under middleware carry no toolchain; the ISA filter decides for them.
    return best if seen else 1


_ISA_FOR = {
    ("x64", "msvc"): "x64-msvc", ("x86", "msvc"): "x86-msvc", ("x64", "gcc"): "x64-gcc", ("x64", "clang"): "x64-gcc",
    ("x86", "gcc"): "x86-msvc", ("x86", "mingw"): "x86-msvc", ("ppc", "mwcc"): "ppc-mwcc", ("ppc", "xenon"): "ppc-mwcc",
    ("ppc", "gcc"): "ppc-mwcc", ("mips", "ido"): "mips-ido", ("mips", "gcc"): "mips-gcc", ("sh4", "gcc"): "sh4-gcc",
    ("m68k", "gcc"): "m68k-gcc", ("arm", "gcc"): "arm-gcc", ("arm", "agbcc"): "arm-gcc", ("arm", "old-agbcc"): "arm-gcc",
    ("aarch64", "gcc"): "aarch64-gcc", ("aarch64", "clang"): "aarch64-gcc",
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
        parts.append("compiler-checked" if mc.get("agrees") else "FAILED its last compiler check")
    res = claim.get("results") or {}
    if res.get("matched"):
        parts.append(f"matched {res['matched']}x")
    return ", ".join(parts)
