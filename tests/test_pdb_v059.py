"""Tests for v0.5.9 PDB reader & header upgrades (MIT algorithms adapted from camden-smallwood/pdb-decompiler):

1. Pre-IPI safety (`has_ipi_stream`), per-unit compiler versions/flags/defines (`S_COMPILE2`,
   `S_COMPILE2_ST`, `S_COMPILE3`, `S_ENVBLOCK`, IPI `S_BUILDINFO`), and DBI source file fallback.
2. DBI Section Contributions (`SC_VER60` & `SC_VER2`): link-order units, global data ownership,
   and ICF/COMDAT `kept_by` resolution.
3. TPI anonymous aggregate inlining (`<unnamed-type-*>`, `is_anonymous_type_name`).
4. Anonymous union & nested struct reconstruction + bitfield gap preservation in `facts.generate_cpp_header`.
"""
from __future__ import annotations

import pathlib
import struct
import tempfile
import unittest

from odl import facts, importers, pdb_reader


def _pack_cv_rec(rectyp: int, payload: bytes) -> bytes:
    pad = (-len(payload)) % 4
    body = payload + (b"\x00" * pad)
    return struct.pack("<HH", len(body) + 2, rectyp) + body


def _pack_msf7(path: pathlib.Path, streams: list[bytes]) -> None:
    bs = 4096
    next_blk = 3
    stream_blocks: list[list[int]] = []
    block_payloads: dict[int, bytes] = {}
    for data in streams:
        if not data:
            stream_blocks.append([])
            continue
        nb = (len(data) + bs - 1) // bs
        blks = list(range(next_blk, next_blk + nb))
        next_blk += nb
        stream_blocks.append(blks)
        for i, blk in enumerate(blks):
            chunk = data[i * bs:(i + 1) * bs]
            block_payloads[blk] = chunk + b"\x00" * (bs - len(chunk))

    dir_buf = bytearray(struct.pack("<I", len(streams)))
    for data in streams:
        dir_buf.extend(struct.pack("<I", len(data)))
    for blks in stream_blocks:
        for b in blks:
            dir_buf.extend(struct.pack("<I", b))
    dir_bytes = bytes(dir_buf)
    dir_blk = next_blk
    next_blk += 1
    block_payloads[dir_blk] = dir_bytes + b"\x00" * (bs - len(dir_bytes))

    bmap_blk = next_blk
    next_blk += 1
    bmap_raw = struct.pack("<I", dir_blk)
    block_payloads[bmap_blk] = bmap_raw + b"\x00" * (bs - len(bmap_raw))

    super_raw = pdb_reader.MSF7_MAGIC + struct.pack("<IIIIII", bs, 1, next_blk, len(dir_bytes), 0, bmap_blk)
    block_payloads[0] = super_raw + b"\x00" * (bs - len(super_raw))

    out = bytearray(next_blk * bs)
    for blk, chunk in block_payloads.items():
        out[blk * bs:(blk + 1) * bs] = chunk
    path.write_bytes(bytes(out))


def _build_pdb_info_stream(feature_sigs: list[int]) -> bytes:
    # Minimal valid Stream 1: 28B header + names_sz(4)=0 + HashTable(count=0, cap=0, pres=0, del=0) + features
    buf = bytearray(28)
    buf += struct.pack("<I", 0)  # names_sz
    buf += struct.pack("<IIII", 0, 0, 0, 0)  # count, cap, pres_words, del_words
    for sig in feature_sigs:
        buf += struct.pack("<I", sig)
    return bytes(buf)


def _build_ipi_stream(cwd: str, cl_exe: str, src: str, pdb_name: str, cmd_parts: list[str]) -> tuple[bytes, int]:
    recs: list[bytes] = []

    def add(leaf: int, payload: bytes) -> int:
        ti = 0x1000 + len(recs)
        recs.append(_pack_cv_rec(leaf, payload))
        return ti

    ti_cwd = add(pdb_reader.LF_STRING_ID, struct.pack("<I", 0) + cwd.encode("utf-8") + b"\x00")
    ti_cl = add(pdb_reader.LF_STRING_ID, struct.pack("<I", 0) + cl_exe.encode("utf-8") + b"\x00")
    ti_src = add(pdb_reader.LF_STRING_ID, struct.pack("<I", 0) + src.encode("utf-8") + b"\x00")
    ti_pdb = add(pdb_reader.LF_STRING_ID, struct.pack("<I", 0) + pdb_name.encode("utf-8") + b"\x00")
    sub_ids = [add(pdb_reader.LF_STRING_ID, struct.pack("<I", 0) + p.encode("utf-8") + b"\x00") for p in cmd_parts[:-1]]
    if sub_ids:
        ti_sublist = add(pdb_reader.LF_SUBSTR_LIST, struct.pack(f"<I{len(sub_ids)}I", len(sub_ids), *sub_ids))
    else:
        ti_sublist = 0
    ti_cmd = add(pdb_reader.LF_STRING_ID, struct.pack("<I", ti_sublist) + cmd_parts[-1].encode("utf-8") + b"\x00")
    ti_bi = add(pdb_reader.LF_BUILDINFO, struct.pack("<H5I", 5, ti_cwd, ti_cl, ti_src, ti_pdb, ti_cmd))
    body = b"".join(recs)
    hdr = struct.pack("<IIIII", 20040203, 56, 0x1000, 0x1000 + len(recs), len(body)) + (b"\x00" * 36)
    return hdr + body, ti_bi


def _build_mod_entry(sym_stream: int, sym_bytes: int, mod_name: str, obj_name: str) -> bytes:
    hdr = bytearray(64)
    struct.pack_into("<H", hdr, 34, sym_stream)
    struct.pack_into("<I", hdr, 36, sym_bytes)
    entry = bytes(hdr) + mod_name.encode("utf-8") + b"\x00" + obj_name.encode("utf-8") + b"\x00"
    entry += b"\x00" * ((-len(entry)) % 4)
    return entry


def _build_dbi_file_info(mod_files: list[list[str]]) -> bytes:
    n_mod = len(mod_files)
    counts = [len(fl) for fl in mod_files]
    names = bytearray()
    offsets: list[int] = []
    for fl in mod_files:
        for f in fl:
            offsets.append(len(names))
            names.extend(f.encode("utf-8") + b"\x00")
    buf = bytearray(struct.pack("<HH", n_mod, sum(counts) & 0xFFFF))
    buf += struct.pack(f"<{n_mod}H", *([0] * n_mod))
    buf += struct.pack(f"<{n_mod}H", *counts)
    buf += struct.pack(f"<{len(offsets)}I", *offsets)
    buf += names
    return bytes(buf)


def _pad_fl(entry: bytes) -> bytes:
    rem = len(entry) % 4
    if not rem:
        return entry
    pad = 4 - rem
    return entry + bytes([0xF0 + pad]) + b"\x00" * (pad - 1)


def _build_tpi_with_anon_union() -> bytes:
    """Build TPI with named struct `VariantBox` containing `<unnamed-type-data>` union at +0x4."""
    recs: list[bytes] = []

    def add(leaf: int, payload: bytes) -> int:
        ti = 0x1000 + len(recs)
        recs.append(_pack_cv_rec(leaf, payload))
        return ti

    # 0x1000: FieldList for `<unnamed-type-data>` union: int i @0, float f @0, double d @0
    fl_u = bytearray()
    fl_u += _pad_fl(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, 0x0074, 0) + b"i\x00")
    fl_u += _pad_fl(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, 0x0040, 0) + b"f\x00")
    fl_u += _pad_fl(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, 0x0041, 0) + b"d\x00")
    ti_fl_u = add(pdb_reader.LF_FIELDLIST, bytes(fl_u))

    # 0x1001: Anonymous union `VariantBox::<unnamed-type-data>` (size 8)
    ti_anon_u = add(
        pdb_reader.LF_UNION,
        struct.pack("<HHIH", 3, 0, ti_fl_u, 8) + b"VariantBox::<unnamed-type-data>\x00",
    )

    # 0x1002: FieldList for VariantBox: int tag @0, <unnamed-type-data> data @8 (8-byte aligned)
    fl_box = bytearray()
    fl_box += _pad_fl(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, 0x0074, 0) + b"tag\x00")
    fl_box += _pad_fl(struct.pack("<HHIH", pdb_reader.LF_MEMBER, 3, ti_anon_u, 8) + b"data\x00")
    ti_fl_box = add(pdb_reader.LF_FIELDLIST, bytes(fl_box))

    # 0x1003: VariantBox (size 0x10)
    add(pdb_reader.LF_STRUCTURE, struct.pack("<HHIIIH", 2, 0, ti_fl_box, 0, 0, 0x10) + b"VariantBox\x00")

    body = b"".join(recs)
    hdr = struct.pack("<IIIII", 20040203, 56, 0x1000, 0x1000 + len(recs), len(body)) + (b"\x00" * 36)
    return hdr + body


class PdbV059Tests(unittest.TestCase):
    def test_is_anonymous_type_name(self):
        self.assertTrue(pdb_reader.is_anonymous_type_name("<unnamed-tag>"))
        self.assertTrue(pdb_reader.is_anonymous_type_name("VariantBox::<unnamed-type-data>"))
        self.assertTrue(pdb_reader.is_anonymous_type_name("Foo::Bar::__unnamed"))
        self.assertFalse(pdb_reader.is_anonymous_type_name("hkArray<<unnamed-tag>>"))
        self.assertFalse(pdb_reader.is_anonymous_type_name("NiNode"))

    def test_legacy_x360_compile2_envblock_pre_ipi_safety_and_dbi_sources(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pdb_p = root / "xdk_legacy.pdb"
            db_p = root / "xdk_legacy.sqlite3"

            sec1 = b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", 0x40000, 0x10000, 0x40000, 0x400, 0, 0, 0, 0, 0x60000020)
            sec2 = b".data\x00\x00\x00" + struct.pack("<IIIIIIHHI", 0x10000, 0x50000, 0x10000, 0x40400, 0, 0, 0, 0, 0xC0000040)

            # Stream 4 deliberately holds non-IPI `/names`-like junk; Stream 1 has NO IPI feature signature
            stream1 = _build_pdb_info_stream([])
            bogus_stream4 = b"\xef\xfe\xfe\xef\x01\x00\x00\x00" + b"C:\\xdk\\foo.cpp\x00" * 8

            # Module 0: S_COMPILE2 with Xbox 360 switches + path flags that must be stripped
            cmd_env = (
                b"cwd\0Z:\\src\\game\0"
                b'cmd\0-QVMX128 -callcap /O2 /fp:fast -DXBOX=1 /D _RELEASE /I"C:\\XDK\\inc" /Fo"C:\\obj\\phys.obj"\0'
                b"src\0physics.cpp\0\0"
            )
            comp2_pay = struct.pack("<IHHHHHHH", 0, 0x01F2, 14, 0, 21107, 14, 0, 21107) + b"XDK C/C++\0" + cmd_env
            p0 = struct.pack("<IIIIIIIIHB", 0, 0, 0, 0x60, 0, 0, 0x1000, 0x100, 1, 0) + b"PhysStep\x00"
            mod0_syms = struct.pack("<I", 4) + _pack_cv_rec(pdb_reader.S_COMPILE2, comp2_pay) + _pack_cv_rec(pdb_reader.S_GPROC32, p0)

            # Module 1: S_ENVBLOCK without `src`, falling back to DBI file info list
            env_pay = b"\x00" + b"cmd\0/O1 /GS- -DNO_RTTI\0\0"
            p1 = struct.pack("<IIIIIIIIHB", 0, 0, 0, 0x30, 0, 0, 0x1000, 0x200, 1, 0) + b"AudioTick\x00"
            mod1_syms = struct.pack("<I", 4) + _pack_cv_rec(pdb_reader.S_ENVBLOCK, env_pay) + _pack_cv_rec(pdb_reader.S_GPROC32, p1)

            mod_info = (
                _build_mod_entry(6, len(mod0_syms), "C:\\obj\\phys.obj", "C:\\lib\\game.lib")
                + _build_mod_entry(7, len(mod1_syms), "C:\\obj\\audio.obj", "C:\\lib\\game.lib")
            )
            src_info = _build_dbi_file_info([
                ["Z:\\src\\game\\physics.cpp", "Z:\\src\\game\\physics.h"],
                ["Z:\\src\\audio\\audio.h", "Z:\\src\\audio\\audio.cpp"],
            ])
            opt_dbg = struct.pack("<11H", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 5, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)
            dbi_hdr = struct.pack(
                "<iIIHHHHHHiiiiiIiiHHI",
                -1, 19990903, 1, 0xFFFF, 0, 0xFFFF,
                0, 0xFFFF, 0,
                len(mod_info), 0, 0, len(src_info),
                0, 0, len(opt_dbg), 0,
                0, 0x01F2, 0,
            )
            dbi = dbi_hdr + mod_info + src_info + opt_dbg

            # Streams: 0=old, 1=info, 2=TPI, 3=DBI, 4=bogus /names, 5=SectionHdr, 6=Mod0, 7=Mod1
            _pack_msf7(pdb_p, [b"", stream1, b"", dbi, bogus_stream4, sec1 + sec2, mod0_syms, mod1_syms])

            parsed = pdb_reader.read_pdb_symbols(pdb_p)
            self.assertFalse(parsed["has_ipi"])
            self.assertEqual(parsed["default_toolchain"], "ppc/msvc-x360-14.00")
            self.assertEqual([u["unit"] for u in parsed["units"]], ["phys.obj", "audio.obj"])
            u0, u1 = parsed["units"]
            self.assertEqual(u0["toolchain"], "ppc/msvc-x360-14.00")
            self.assertEqual(u0["flags"], ["-QVMX128", "-callcap", "/O2", "/fp:fast"])
            self.assertEqual(u0["defines"], ["XBOX=1", "_RELEASE"])
            self.assertEqual(u0["source_file"], "physics.cpp")
            self.assertEqual(u1["flags"], ["/O1", "/GS-"])
            self.assertEqual(u1["defines"], ["NO_RTTI"])
            self.assertEqual(u1["source_file"], "Z:\\src\\audio\\audio.cpp")

            # Verify importer writes flags/defines/toolchain into read-only facts_units
            importers.import_pdb(pdb_p, db_p, project_name="xdk-test")
            lu = facts.lookup_unit(db_p, "phys.obj")
            self.assertEqual(lu["unit"]["toolchain"], "ppc/msvc-x360-14.00")
            self.assertEqual(lu["unit"]["flags"], ["-QVMX128", "-callcap", "/O2", "/fp:fast"])
            self.assertEqual(lu["unit"]["defines"], ["XBOX=1", "_RELEASE"])

    def test_ipi_buildinfo_section_contributions_icf_and_global_owner(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pdb_p = root / "modern_x64.pdb"
            db_p = root / "modern_x64.sqlite3"

            sec1 = b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", 0x40000, 0x10000, 0x40000, 0x400, 0, 0, 0, 0, 0x60000020)
            sec2 = b".data\x00\x00\x00" + struct.pack("<IIIIIIHHI", 0x10000, 0x50000, 0x10000, 0x40400, 0, 0, 0, 0, 0xC0000040)

            stream1 = _build_pdb_info_stream([20091201])  # VC110 IPI signature
            ipi_bytes, ti_bi = _build_ipi_stream(
                "C:\\f4", "cl.exe", "NiNode.cpp", "f4.pdb",
                ["/O2 /GS-", "/EHsc /GR -DNDEBUG /I\"C:\\SDK\\inc\""],
            )
            tpi_bytes = _build_tpi_with_anon_union()

            # Module 0 (`dup.obj`) appears FIRST in DBI but holds an ICF-folded copy of VA 0x140010100
            p_dup = struct.pack("<IIIIIIIIHB", 0, 0, 0, 0x40, 0, 0, 0x1000, 0x100, 1, 0) + b"SharedFoldedFn\x00"
            mod0_syms = struct.pack("<I", 4) + _pack_cv_rec(pdb_reader.S_GPROC32, p_dup)

            # Module 1 (`owner.obj`) owns 0x140010100 in Section Contributions + has S_COMPILE3 + S_BUILDINFO
            comp3_pay = struct.pack("<IHHHHHHHHH", 0, 0x8664, 17, 0, 61030, 0, 17, 0, 61030, 0) + b"Microsoft (R) Optimizing Compiler\0"
            bi_pay = struct.pack("<I", ti_bi)
            p_own = struct.pack("<IIIIIIIIHB", 0, 0, 0, 0x40, 0, 0, 0x1000, 0x100, 1, 0) + b"NiNode::Update\x00"
            mod1_syms = (
                struct.pack("<I", 4)
                + _pack_cv_rec(pdb_reader.S_COMPILE3, comp3_pay)
                + _pack_cv_rec(pdb_reader.S_BUILDINFO, bi_pay)
                + _pack_cv_rec(pdb_reader.S_GPROC32, p_own)
            )

            # Global stream: data symbol in .data+0x40 (owned by mod1 via Section Contributions)
            g_dat = struct.pack("<IIH", 0x0074, 0x40, 2) + b"g_pNodeRoot\x00"
            sym_recs = _pack_cv_rec(pdb_reader.S_GDATA32, g_dat)

            mod_info = (
                _build_mod_entry(6, len(mod0_syms), "C:\\obj\\dup.obj", "C:\\obj\\dup.obj")
                + _build_mod_entry(7, len(mod1_syms), "C:\\obj\\owner.obj", "C:\\obj\\owner.obj")
            )
            # Section Contributions V2 (32-byte entries):
            # - .text+0x100..+0x140 owned by imod=1 (owner.obj)
            # - .data+0x000..+0x100 owned by imod=1 (owner.obj)
            sec_con = (
                struct.pack("<I", pdb_reader.SC_VER2)
                + struct.pack("<HHiiIHHIII", 1, 0, 0x100, 0x40, 0x60000020, 1, 0, 0, 0, 0)
                + struct.pack("<HHiiIHHIII", 2, 0, 0x000, 0x100, 0xC0000040, 1, 0, 0, 0, 0)
            )
            opt_dbg = struct.pack("<11H", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 5, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)
            dbi_hdr = struct.pack(
                "<iIIHHHHHHiiiiiIiiHHI",
                -1, 19990903, 1, 0xFFFF, 0, 0xFFFF,
                0, 8, 0,
                len(mod_info), len(sec_con), 0, 0,
                0, 0, len(opt_dbg), 0,
                0, 0x8664, 0,
            )
            dbi = dbi_hdr + mod_info + sec_con + opt_dbg

            # Streams: 0=old, 1=info, 2=TPI, 3=DBI, 4=IPI, 5=SectionHdr, 6=Mod0, 7=Mod1, 8=SymRecs
            _pack_msf7(pdb_p, [b"", stream1, tpi_bytes, dbi, ipi_bytes, sec1 + sec2, mod0_syms, mod1_syms, sym_recs])

            parsed = pdb_reader.read_pdb_symbols(pdb_p)
            self.assertTrue(parsed["has_ipi"])
            self.assertEqual(parsed["default_toolchain"], "x64/msvc-17.00")

            # ICF owner `owner.obj` must win over earlier folded `dup.obj`!
            self.assertEqual(len(parsed["functions"]), 1)
            fn = parsed["functions"][0]
            self.assertEqual(fn["raw_name"], "NiNode::Update")
            self.assertEqual(fn["unit"], "owner.obj")
            self.assertEqual(fn["toolchain"], "x64/msvc-17.00")

            # Global `g_pNodeRoot` attributed to `owner.obj` via Section Contributions (not `.data`)
            self.assertEqual(len(parsed["globals"]), 1)
            self.assertEqual(parsed["globals"][0]["unit"], "owner.obj")

            # IPI `LF_BUILDINFO` + `LF_SUBSTR_LIST` recovered flags/defines/source
            u_own = [u for u in parsed["units"] if u["unit"] == "owner.obj"][0]
            self.assertEqual(u_own["source_file"], "NiNode.cpp")
            self.assertEqual(u_own["flags"], ["/O2", "/GS-", "/EHsc", "/GR"])
            self.assertEqual(u_own["defines"], ["NDEBUG"])

            # Anonymous inline union `VariantBox::data` extracted & rendered cleanly in facts_header
            importers.import_pdb(pdb_p, db_p, project_name="modern-x64")
            hdr = facts.generate_cpp_header(db_p, "VariantBox", project="modern-x64")["header_cpp"]
            self.assertIn("union {", hdr)
            self.assertIn("} data;", hdr)
            self.assertIn("double d;", hdr)
            self.assertIn('static_assert(sizeof(VariantBox) == 0x10', hdr)
            self.assertIn('static_assert(offsetof(VariantBox, data) == 0x8', hdr)
            self.assertNotIn("offsetof(VariantBox, i)", hdr)

    def test_header_anonymous_unions_nested_structs_and_bitfields(self):
        with tempfile.TemporaryDirectory() as td:
            db_p = pathlib.Path(td) / "layouts.sqlite3"
            facts.build_facts_db(
                db_p,
                meta={"source": "unit-test", "profile": "test-x64", "credit": "arch=x64"},
                functions=[],
                types=[
                    # 1. Simple anonymous union inside a struct
                    {
                        "name": "TaggedVal",
                        "kind": "struct",
                        "size": 0x10,
                        "fields": [
                            {"offset": "0x0", "type": "int", "name": "tag"},
                            {"offset": "0x4", "type": "float", "name": "fVal"},
                            {"offset": "0x4", "type": "unsigned int", "name": "uVal"},
                            {"offset": "0x8", "type": "unsigned __int64", "name": "tail"},
                        ],
                    },
                    # 2. Offset-sorted vector union: `struct { x, y, z, w; }` overlapped with `float v[4]`
                    {
                        "name": "Vec4Union",
                        "kind": "struct",
                        "size": 0x10,
                        "fields": [
                            {"offset": "0x0", "type": "float", "name": "x"},
                            {"offset": "0x0", "type": "float[4]", "name": "v"},
                            {"offset": "0x4", "type": "float", "name": "y"},
                            {"offset": "0x8", "type": "float", "name": "z"},
                            {"offset": "0xc", "type": "float", "name": "w"},
                        ],
                    },
                    # 3. Non-overlapping bitfields with a bit gap (NOT a union!)
                    {
                        "name": "FlagWord",
                        "kind": "struct",
                        "size": 0x8,
                        "fields": [
                            {"offset": "0x0", "type": "unsigned int:1 @0", "name": "active"},
                            {"offset": "0x0", "type": "unsigned int:3 @1", "name": "mode"},
                            {"offset": "0x0", "type": "unsigned int:4 @8", "name": "prio"},
                            {"offset": "0x4", "type": "int", "name": "count"},
                        ],
                    },
                    # 4. Bitfield group overlapped by a raw integer -> union { raw; struct { bitfields }; }
                    {
                        "name": "RawAndBits",
                        "kind": "struct",
                        "size": 0x4,
                        "fields": [
                            {"offset": "0x0", "type": "unsigned int", "name": "raw"},
                            {"offset": "0x0", "type": "unsigned int:1 @0", "name": "dirty"},
                            {"offset": "0x0", "type": "unsigned int:7 @1", "name": "layer"},
                        ],
                    },
                    # 5. Top-level `kind="union"` containing a multi-field struct branch
                    {
                        "name": "TopVecUnion",
                        "kind": "union",
                        "size": 0x10,
                        "fields": [
                            {"offset": "0x0", "type": "float[4]", "name": "q"},
                            {"offset": "0x0", "type": "float", "name": "x"},
                            {"offset": "0x4", "type": "float", "name": "y"},
                            {"offset": "0x8", "type": "float", "name": "z"},
                            {"offset": "0xc", "type": "float", "name": "w"},
                        ],
                    },
                ],
            )

            # 1. TaggedVal
            h1 = facts.generate_cpp_header(db_p, "TaggedVal", project="test-x64")["header_cpp"]
            self.assertIn("union {  // +0x4..+0x8", h1)
            self.assertIn("float fVal;", h1)
            self.assertIn("unsigned int uVal;", h1)
            self.assertNotIn("pad_0x8", h1)
            self.assertIn('static_assert(sizeof(TaggedVal) == 0x10', h1)
            self.assertIn('static_assert(offsetof(TaggedVal, tail) == 0x8', h1)

            # 2. Vec4Union
            h2 = facts.generate_cpp_header(db_p, "Vec4Union", project="test-x64")["header_cpp"]
            self.assertIn("union {  // +0x0..+0x10", h2)
            self.assertIn("struct {", h2)
            self.assertIn("float v[4];", h2)
            self.assertIn("float w;", h2)
            self.assertNotIn("pad_0x", h2)
            self.assertIn('static_assert(sizeof(Vec4Union) == 0x10', h2)
            self.assertIn('static_assert(offsetof(Vec4Union, w) == 0xC', h2)

            # 3. FlagWord (flat bitfields, no spurious union, preserves bit gap 4..7)
            h3 = facts.generate_cpp_header(db_p, "FlagWord", project="test-x64")["header_cpp"]
            self.assertNotIn("union {", h3)
            self.assertIn("unsigned int active : 1;", h3)
            self.assertIn("unsigned int mode : 3;", h3)
            self.assertIn("unsigned int : 4;", h3)
            self.assertIn("unsigned int prio : 4;", h3)
            self.assertNotIn("offsetof(FlagWord, active)", h3)
            self.assertIn('static_assert(offsetof(FlagWord, count) == 0x4', h3)

            # 4. RawAndBits
            h4 = facts.generate_cpp_header(db_p, "RawAndBits", project="test-x64")["header_cpp"]
            self.assertIn("union {  // +0x0..+0x4", h4)
            self.assertIn("unsigned int raw;", h4)
            self.assertIn("struct {", h4)
            self.assertIn("unsigned int dirty : 1;", h4)
            self.assertIn("unsigned int layer : 7;", h4)
            self.assertIn('static_assert(sizeof(RawAndBits) == 0x4', h4)

            # 5. TopVecUnion
            h5 = facts.generate_cpp_header(db_p, "TopVecUnion", project="test-x64")["header_cpp"]
            self.assertIn("union TopVecUnion {", h5)
            self.assertIn("float q[4];", h5)
            self.assertIn("struct {", h5)
            self.assertIn("float w;", h5)
            self.assertIn('static_assert(sizeof(TopVecUnion) == 0x10', h5)


if __name__ == "__main__":
    unittest.main()
