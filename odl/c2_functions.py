"""Which c2.dll functions exist in which Visual C++ back end.

`odl.c2_passes` lists functions and object files for each MSVC compiler step. Those lists were made
from the 2012 x64 back end, and other versions lack some of the functions, so a rule about another
compiler must not show them. This module holds, for every back end whose public symbol file was
read, the listed functions that exist there with their own address and object file.

`STAND_INS` names what takes the place of a listed function in a back end without it.

Source: the public c2.pdb of each compiler on Microsoft's symbol server, matched to its c2.dll by
id. Names, object files, and addresses only. Visual C++ 6.0 and 2003 have no public symbol file.

To rebuild the table (one folder per compiler, named like x86_msvc-2005, each with c2.dll and c2.pdb):

    python -m odl.c2_functions FOLDER
"""
from __future__ import annotations

import pathlib
import re
import struct
import sys
from typing import Any, NamedTuple

from . import matching
from .c2_function_table import TABLE

REFERENCE = "x64/msvc-17.00"          # the back end the lists in c2_passes were made from
FACTS_PROJECT = "msvc2012-c2"         # its function pages; no other back end has any

LABELS: dict[str, str] = {
    "x86/msvc-6.0": "Visual C++ 6.0 x86",
    "x86/msvc-2003": "Visual C++ 2003 x86",
    "x86/msvc-2005": "Visual C++ 2005 x86",
    "x86/msvc-2008-sp1": "Visual C++ 2008 SP1 x86",
    "x86/msvc-17.00": "Visual C++ 2012 x86",
    "x64/msvc-17.00": "Visual C++ 2012 x64",
    "x86/msvc-19.00": "Visual C++ 2015 x86",
    "x64/msvc-19.00": "Visual C++ 2015 x64",
    "x86/msvc-19.16": "Visual C++ 2017 x86",
    "x64/msvc-19.16": "Visual C++ 2017 x64",
    "x86/msvc-19.29": "Visual C++ 2019 x86",
    "x64/msvc-19.29": "Visual C++ 2019 x64",
}
_YEARS = {tc: re.search(r"\b(20\d\d)\b", LABELS[tc]).group(1) for tc in TABLE}
_ALL_YEARS = sorted(set(_YEARS.values()))
_X64_YEARS = {y for tc, y in _YEARS.items() if tc.startswith("x64/")}
_EDITION = re.compile(r"-(?:sp\d(?:pp)?|rtm)$")


def _version_id(name: str) -> str:
    """One name per compiler version, service packs left out: x86/msvc-2008-sp1 and x86/msvc-2008 are x86/msvc-15.00."""
    return matching.compiler_id(_EDITION.sub("", matching.compiler_id(name)))


_BY_ID = {_version_id(tc): tc for tc in LABELS}


class StandIn(NamedTuple):
    """A function that takes the place of a listed one in some back ends."""
    name: str
    unit: str
    relation: str                   # with the listed function's name for {}
    toolchains: tuple[str, ...]


# Found by comparing the code, callers, and callees of the back ends, not by similar names. A listed
# function that is missing from a back end and has no entry here has nothing in its place there.
_OLD = ("x86/msvc-2005", "x86/msvc-2008-sp1")
_X86 = (*_OLD, "x86/msvc-17.00", "x86/msvc-19.00", "x86/msvc-19.16", "x86/msvc-19.29")
_RENAMED, _LATER = "{} under another name", "the later {}"
_INCLUDES, _INSTEAD = "includes {}", "does the job of {}"
STAND_INS: dict[str, tuple[StandIn, ...]] = {
    "NColor": (StandIn("Color", "color.obj", f"{_INSTEAD}, another algorithm", _OLD),),
    "NColPostspill": (StandIn("CmdPostspill", "colormd.obj", f"{_INSTEAD}, for constants only", _OLD),),
    "NColSpillAllocatedReg": (StandIn("SpillReg", "colormd.obj", f"{_INSTEAD}, for constants only", _OLD),),
    "StackPack::ColorStackElements": (StandIn("ColorStackElements", "stack.obj", _LATER, _OLD),),
    "StackPack::StkAllocateSecurityCookie": (StandIn("StkAllocateSecurityCookie", "stack.obj", _LATER, _OLD),),
    "MdmCalculateFrameInfo": (StandIn("MdmInsertEntryExit", "mdmisc.obj", "includes the frame-size sum of {}", _X86[:3]),),
    "QuesTryCMovPattern": (StandIn("LoTryCMOVBlock", "finlower.obj", f"{_INSTEAD}, only with /arch:SSE or higher", _OLD),),
    "QuesTrySetCCPattern": (StandIn("FindSetccPattern", "question.obj", _RENAMED, _X86),),
    "QuesTrySBBPattern": (StandIn("FindSbbPattern", "question.obj", _RENAMED, _X86),),
    "LoSwitch": (StandIn("LoSetOpcode", "lower.obj", _INCLUDES, _X86),),
    "MscCollectRegsKilledByTailcall": (StandIn("PpCallRetToJmp", "peeps.obj", f"{_INSTEAD}, together with MscCollectUsedRegs", _OLD),),
    "SsaPeeps": (StandIn("LateGlobalOptimize", "lglobopt.obj", f"{_INCLUDES}, without store combining", _OLD),),
    "GoptDeadStores": (StandIn("GdfRemoveDeadStores", "globdf.obj", _INSTEAD, _OLD),),
    "MscIsFloatOrVectorConstant": (StandIn("IsFloatConstant", "lowerflt.obj", f"{_INSTEAD}, for scalar constants only", _OLD),),
    "LoDivOrRemByPow2": (StandIn("LoDivide", "lower.obj", f"{_INCLUDES} for a division", _X86),
                         StandIn("LoRemainder", "lower.obj", f"{_INCLUDES} for a remainder by a negative divisor", _X86),
                         StandIn("CgiFinalLowerHardIntrin", "cgintrin.obj", f"{_INSTEAD} for a remainder by a positive divisor", _X86)),
    "CgiLowerIntrin": (StandIn("gen_intrin", "cgintrin.obj", _RENAMED, _X86[:5]),
                       StandIn("CgiGenIntrin", "cgintrin.obj", _RENAMED, _X86[5:])),
    "CgiMemcpy": (StandIn("do_blkmov", "cgintrin.obj", f"{_INSTEAD}, also for memset", _X86),),
}


class Compiler(NamedTuple):
    """The compiler whose functions a claim shows."""
    toolchain: str          # a key of LABELS, or the claim's own name for a version not listed there
    named: bool = True      # False: the claim names no version, so this is the 2012 back end of its architecture

    @property
    def label(self) -> str:
        return LABELS.get(self.toolchain, self.toolchain)

    @property
    def build(self) -> str:
        """The file read, such as "c2.dll 14.00.50727.762"; without a number when there is no symbol file."""
        return f"c2.dll {TABLE[self.toolchain]['version']}" if self.toolchain in TABLE else "c2.dll"


def compiler_of(claim: dict[str, Any]) -> Compiler:
    """The compiler an MSVC claim is about: its probe's, else its first section that names a version."""
    pr = claim.get("probe")
    slugs = [str(pr.get("toolchain") or "")] if isinstance(pr, dict) else []
    slugs += [str(s) for s in claim.get("sections") or ()]
    arch = ""
    for slug in slugs:
        cid = _version_id(slug)
        if not re.match(r"x(?:86|64)/msvc(?:-|$)", cid):
            continue
        if "-" in cid:
            return Compiler(_BY_ID.get(cid, cid))
        arch = arch or cid[:3]
    arch = arch or str(claim.get("isa_pack") or "").lower()[:3]
    return Compiler("x86/msvc-17.00" if arch == "x86" else REFERENCE, named=False)


def checked_compilers() -> list[dict[str, str]]:
    return [{"toolchain": tc, "label": LABELS[tc], "version": row["version"]} for tc, row in TABLE.items()]


def source_note(own: Compiler) -> str:
    """Where the function names shown for a claim come from."""
    if own.toolchain not in TABLE:
        return f"No public symbol file was read for {own.label}, so no function names are shown."
    note = f"Function names, addresses, and object files are those of {own.label} ({own.build})."
    return note if own.named else note + " The claim names no compiler version."


def in_compiler(anchors: tuple[tuple[str, str, str], ...], units: tuple[str, ...], own: Compiler) -> dict[str, Any]:
    """The listed functions and object files that exist in one compiler, and what takes the place of the others.

    `relation` is empty for a listed function. For a stand-in it says what that is to the listed one.
    `functions_known` is False when no symbol file of that compiler was read. Then both lists are empty.
    """
    row = TABLE.get(own.toolchain)
    if row is None:
        return {"functions_from": "", "functions_known": False, "anchor_symbols": [], "units": [],
                "functions_note": source_note(own)}
    found = []
    for _va, name, _unit in anchors:
        if name in row["functions"]:
            va, unit = row["functions"][name].split()
            found.append({"va": va, "name": name, "unit": unit, "relation": "",
                          "href": f"/fn/{va}?project={FACTS_PROJECT}" if own.toolchain == REFERENCE else ""})
        for s in STAND_INS.get(name, ()):
            if own.toolchain in s.toolchains:
                va, unit = row["stand_ins"][s.name].split()
                found.append({"va": va, "name": s.name, "unit": unit, "relation": s.relation.format(name), "href": ""})
    note = source_note(own) if found else (
        f"None of the functions listed for this step exist in {own.label} ({own.build}).")
    have = set(row["units"].split())
    own_units = [u for u in units if u in have] + [s["unit"] for s in found if s["relation"]]
    return {"functions_from": own.toolchain, "functions_known": True, "anchor_symbols": found,
            "units": list(dict.fromkeys(own_units)), "functions_note": note}


def unit_links(units: list[str] | tuple[str, ...], functions_from: str) -> list[dict[str, str]]:
    linked = functions_from == REFERENCE
    return [{"unit": u, "href": f"/facts?project={FACTS_PROJECT}&unit={u}" if linked else ""} for u in units]


def _span(years: set[str]) -> str:
    """Years as text: a run of read versions is "2012 to 2019", anything else is listed. 2010 and 2013 were not read."""
    ys = sorted(years)
    if len(ys) == 1:
        return ys[0]
    i = _ALL_YEARS.index(ys[0])
    return f"{ys[0]} to {ys[-1]}" if _ALL_YEARS[i:i + len(ys)] == ys else ", ".join(ys)


def _where(compilers: list[str]) -> str:
    x86 = {_YEARS[tc] for tc in compilers if tc.startswith("x86/")}
    x64 = {_YEARS[tc] for tc in compilers if tc.startswith("x64/")}
    if x86 & _X64_YEARS == x64:       # the same wherever both kinds were read
        return _span(x86 | x64)
    if not x86:
        return f"{_span(x64)}, x64 only"
    if not x64:
        return f"{_span(x86)}, x86 only"
    return f"x86 {_span(x86)}, x64 {_span(x64)}"


def function_versions(name: str) -> str:
    return _where([tc for tc in TABLE if name in TABLE[tc]["functions"]])


def stand_ins(anchors: tuple[tuple[str, str, str], ...]) -> list[dict[str, str]]:
    """What takes the place of the functions of one step in other versions, without addresses."""
    return [{"name": s.name, "unit": s.unit, "relation": s.relation.format(name), "versions": _where(list(s.toolchains))}
            for _va, name, _unit in anchors for s in STAND_INS.get(name, ())]


def unit_versions(unit: str) -> str:
    return _where([tc for tc in TABLE if unit in TABLE[tc]["units"].split()])


# ---- rebuilding the table ------------------------------------------------------------------------

def _dll_facts(dll: pathlib.Path) -> tuple[int, str]:
    """Preferred image base and file version of a PE file."""
    b = dll.read_bytes()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if struct.unpack_from("<H", b, pe + 24)[0] == 0x10B:
        base = struct.unpack_from("<I", b, pe + 52)[0]
    else:
        base = struct.unpack_from("<Q", b, pe + 48)[0]
    ms, ls = struct.unpack_from("<II", b, b.index(struct.pack("<I", 0xFEEF04BD)) + 8)
    return base, f"{ms >> 16}.{ms & 0xFFFF:02d}.{ls >> 16}" + (f".{ls & 0xFFFF}" if ls & 0xFFFF else "")


def read_compiler(folder: pathlib.Path, names: dict[str, str], units: set[str]) -> dict[str, Any]:
    """The table row of one compiler. `names` maps each listed function to its reference object file."""
    from . import importers, pdb_reader
    base, version = _dll_facts(folder / "c2.dll")
    found: dict[str, list[tuple[int, str]]] = {}
    present: set[str] = set()
    for f in pdb_reader.read_pdb_symbols(str(folder / "c2.pdb"), image_base=base)["functions"]:
        unit = re.split(r"[\\/]", f["unit"] or "")[-1].lower()
        present.add(unit)
        raw = f.get("decorated_hint") or f["raw_name"]
        # 2005 and older C object files decorate __fastcall names as @Name@12
        name = importers._msvc_clean_name(raw)[0] if raw.startswith("?") else re.sub(r"^[@_]|@\d+$", "", f["raw_name"])
        if name in names:
            found.setdefault(name, []).append((f["va"], unit))
    functions = {}
    for name, unit in names.items():
        hits = sorted(set(found.get(name, ())), key=lambda h: (h[1] != unit, h[0]))
        if hits:
            functions[name] = f"{hits[0][0]:#x} {hits[0][1]}"
    return {"version": version, "units": " ".join(sorted(units & present)), "functions": functions}


def main(argv: list[str]) -> int:
    from . import c2_passes
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    names = {nm: unit for p in c2_passes.C2_PASSES for _va, nm, unit in p.anchor_symbols}
    units = {u for p in c2_passes.C2_PASSES for u in p.units}
    out = ['"""Generated by `python -m odl.c2_functions FOLDER`; see odl/c2_functions.py. Do not edit by hand."""', "", "TABLE = {"]
    folders = {d.name.replace("_", "/", 1): d for d in pathlib.Path(argv[0]).iterdir() if d.is_dir()}
    for tc in (t for t in LABELS if t in folders):
        others = {s.name: s.unit for ss in STAND_INS.values() for s in ss if tc in s.toolchains}
        row = read_compiler(folders[tc], {**names, **others}, units)
        out += [f'    "{tc}": {{', f'        "version": "{row["version"]}",', f'        "units": "{row["units"]}",', '        "functions": {']
        out += [f'            "{nm}": "{where}",' for nm, where in row["functions"].items() if nm in names]
        out += ["        },", '        "stand_ins": {']
        out += [f'            "{nm}": "{where}",' for nm, where in row["functions"].items() if nm in others]
        out += ["        },", "    },"]
    table = pathlib.Path(__file__).with_name("c2_function_table.py")
    table.write_text("\n".join([*out, "}", ""]), encoding="utf-8", newline="\n")
    print(f"{table}: {len(out)} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
