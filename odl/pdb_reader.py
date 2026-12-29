"""Pure-Python zero-dependency Microsoft PDB (MSF 7.0) symbol & unit reader.

Strictly for **Layer 2 local/private** `facts.sqlite3` generation on the user's own
machine (`odl import-facts --format pdb`). Extracts ONLY clean-room symbol metadata
(function names, addresses, byte sizes, `.obj` translation units, and named globals) —
never binary bytes, disassembly, or source text.

Supports Win32 (`i386`), Win64 (`AMD64`), and Xbox 360 Xenon (`0x01F2` / PowerPC) PDBs
using Python's standard library only (`struct`, `pathlib`).
"""
from __future__ import annotations

import array
import bisect
import collections
import pathlib
import struct
from typing import Any

MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"

# CodeView symbol record type constants (Microsoft CV / LLVM PDB specification)
S_COMPILE2_ST = 0x1013
S_LDATA32 = 0x110C
S_GDATA32 = 0x110D
S_PUB32 = 0x110E
S_LPROC32 = 0x110F
S_GPROC32 = 0x1110
S_COMPILE2 = 0x1116
S_COMPILE3 = 0x113C
S_ENVBLOCK = 0x113D
S_LPROC32_ID = 0x1146
S_GPROC32_ID = 0x1147
S_BUILDINFO = 0x114C
S_LPROC32_DPC = 0x1155
S_LPROC32_DPC_ID = 0x1156

_PROC_RECTYPS = frozenset({S_LPROC32, S_GPROC32, S_LPROC32_ID, S_GPROC32_ID, S_LPROC32_DPC, S_LPROC32_DPC_ID})
_DATA_RECTYPS = frozenset({S_LDATA32, S_GDATA32})
_COMPILE_RECTYPS = frozenset({S_COMPILE2_ST, S_COMPILE2, S_COMPILE3, S_ENVBLOCK})

# CodeView IPI (Stream 4) record leaves for build metadata
LF_BUILDINFO = 0x1603
LF_SUBSTR_LIST = 0x1604
LF_STRING_ID = 0x1605

# DBI Section Contribution substream version signatures
SC_VER60 = 0xF12EBA2D   # 0xEFFE0000 + 19970605 (28-byte entries)
SC_VER2 = 0xF13151E4    # 0xEFFE0000 + 20140516 (32-byte entries)

# PDB Info stream feature signatures indicating Stream 4 is a true IPI stream
# (Pre-IPI VC7.x / XDK PDBs can store `/names` in Stream 4 instead — clean-room
# safety check adapted from MIT `camden-smallwood/pdb-decompiler` `src/legacy.rs`.)
_IPI_FEATURE_SIGNATURES = frozenset({20091201, 20140508})

_SOURCE_FILE_EXTS = (".cpp", ".cxx", ".cc", ".c", ".c++", ".mm", ".m", ".s", ".asm")
_PATH_SWITCH_PREFIXES = (
    "i", "fo", "fd", "fp", "fa", "fi", "fr", "fu", "fe", "fm", "ai", "doc",
    "imsvc", "external:i", "showincludes",
)

# CodeView TPI (Stream 2) type leaf constants
LF_MODIFIER = 0x1001
LF_POINTER = 0x1002
LF_PROCEDURE = 0x1008
LF_MFUNCTION = 0x1009
LF_ARGLIST = 0x1201
LF_FIELDLIST = 0x1203
LF_BITFIELD = 0x1205
LF_BCLASS = 0x1400
LF_VBCLASS = 0x1401
LF_IVBCLASS = 0x1402
LF_INDEX = 0x1404
LF_VFUNCTAB = 0x1409
LF_VFUNCOFF = 0x140C
LF_ENUMERATE = 0x1502
LF_ARRAY = 0x1503
LF_CLASS = 0x1504
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_ENUM = 0x1507
LF_MEMBER = 0x150D
LF_STMEMBER = 0x150E
LF_METHOD = 0x150F
LF_NESTTYPE = 0x1510
LF_ONEMETHOD = 0x1511
LF_NESTTYPEEX = 0x1512
LF_INTERFACE = 0x1519
LF_CLASS2 = 0x1608
LF_STRUCTURE2 = 0x1609
LF_UNION2 = 0x160A
LF_INTERFACE2 = 0x160B

_CV_SIMPLE_BASE: dict[int, str] = {
    0x00: "",
    0x03: "void",
    0x08: "HRESULT",
    0x10: "signed char",
    0x11: "short",
    0x12: "long",
    0x13: "__int64",
    0x20: "unsigned char",
    0x21: "unsigned short",
    0x22: "unsigned long",
    0x23: "unsigned __int64",
    0x30: "bool",
    0x31: "bool16",
    0x32: "bool32",
    0x33: "bool64",
    0x40: "float",
    0x41: "double",
    0x42: "long double",
    0x70: "char",
    0x71: "wchar_t",
    0x72: "short",
    0x73: "unsigned short",
    0x74: "int",
    0x75: "unsigned int",
    0x76: "__int64",
    0x77: "unsigned __int64",
    0x7A: "char16_t",
    0x7B: "char32_t",
}

# The size of a pointer to a data member (kinds 1 to 4) or to a member function (5 to 8), for 32 and for 64 bits. It depends on
# the class: one base, several, virtual ones, or not known.
_MEMBER_POINTER_SIZES = (
    {1: 4, 2: 4, 3: 8, 4: 12, 5: 4, 6: 8, 7: 12, 8: 16},
    {1: 4, 2: 4, 3: 8, 4: 12, 5: 8, 6: 16, 7: 16, 8: 24},
)

_AGGREGATE_LEAVES = frozenset({
    LF_CLASS, LF_STRUCTURE, LF_UNION, LF_INTERFACE,
    LF_CLASS2, LF_STRUCTURE2, LF_UNION2, LF_INTERFACE2,
})

# PE COFF Machine IDs -> (default_image_base, default_toolchain, arch_name)
MACHINE_DEFAULTS: dict[int, tuple[int, str, str]] = {
    0x014C: (0x00400000, "x86/msvc", "x86"),
    0x8664: (0x140000000, "x64/msvc", "x64"),
    0x01F2: (0x82000000, "ppc/msvc-x360", "ppc"),     # Xbox 360 Xenon PowerPC
    0x01F0: (0x82000000, "ppc/msvc-x360", "ppc"),     # PowerPC LE
    0x01C0: (0x00400000, "arm/msvc", "arm"),
    0xAA64: (0x140000000, "aarch64/msvc", "arm64"),
}


class PdbError(ValueError):
    """Raised when a file is not a valid MSF 7.0 PDB or cannot be parsed."""


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _read_cstr(buf: bytes | memoryview, offset: int) -> tuple[str, int]:
    """Read a NUL-terminated UTF-8/latin-1 string starting at `offset`, returning `(text, next_offset)`."""
    raw = bytes(buf) if isinstance(buf, memoryview) else buf
    end = raw.find(b"\x00", offset)
    if end < 0:
        return raw[offset:].decode("utf-8", errors="replace"), len(raw)
    return raw[offset:end].decode("utf-8", errors="replace"), end + 1


class MsfFile:
    """Lazy random-access reader for Microsoft MSF 7.0 container streams (PDB files)."""

    def __init__(self, path: str | pathlib.Path):
        self.path = pathlib.Path(path)
        self._fp = self.path.open("rb")
        try:
            self._init_directory()
        except Exception:
            self._fp.close()
            raise

    def close(self) -> None:
        self._fp.close()

    def __enter__(self) -> "MsfFile":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _read_blocks(self, block_indices: list[int], total_size: int) -> bytes:
        if total_size <= 0 or not block_indices:
            return b""
        bs = self.block_size
        out = bytearray()
        rem = total_size
        for blk in block_indices:
            if rem <= 0:
                break
            self._fp.seek(blk * bs)
            take = bs if rem >= bs else rem
            chunk = self._fp.read(take)
            if len(chunk) < take:
                chunk += b"\x00" * (take - len(chunk))
            out.extend(chunk)
            rem -= take
        return bytes(out)

    def _init_directory(self) -> None:
        hdr = self._fp.read(56)
        if len(hdr) < 56 or hdr[:32] != MSF7_MAGIC:
            raise PdbError(f"{self.path.name}: not a Microsoft MSF 7.00 PDB file")
        bs, _fpm, num_blocks, dir_bytes, _unk, block_map_addr = struct.unpack_from("<IIIIII", hdr, 32)
        if bs < 512 or bs > 65536 or (bs & (bs - 1)) != 0:
            raise PdbError(f"{self.path.name}: invalid MSF block size {bs}")
        self.block_size = bs
        self.num_blocks = num_blocks

        num_dir_blocks = (dir_bytes + bs - 1) // bs
        self._fp.seek(block_map_addr * bs)
        map_raw = self._fp.read(num_dir_blocks * 4)
        if len(map_raw) < num_dir_blocks * 4:
            raise PdbError(f"{self.path.name}: truncated MSF directory block map")
        dir_blocks = list(struct.unpack(f"<{num_dir_blocks}I", map_raw))
        dir_data = self._read_blocks(dir_blocks, dir_bytes)
        if len(dir_data) < 4:
            raise PdbError(f"{self.path.name}: empty MSF stream directory")

        (num_streams,) = struct.unpack_from("<I", dir_data, 0)
        off = 4
        if off + num_streams * 4 > len(dir_data):
            raise PdbError(f"{self.path.name}: truncated stream size table")
        sizes = list(struct.unpack_from(f"<{num_streams}I", dir_data, off))
        off += num_streams * 4

        self.stream_sizes: list[int] = sizes
        self.stream_blocks: list[list[int]] = []
        for sz in sizes:
            if sz == 0 or sz == 0xFFFFFFFF:
                self.stream_blocks.append([])
                continue
            nb = (sz + bs - 1) // bs
            if off + nb * 4 > len(dir_data):
                raise PdbError(f"{self.path.name}: truncated stream block list")
            blks = list(struct.unpack_from(f"<{nb}I", dir_data, off))
            off += nb * 4
            self.stream_blocks.append(blks)

    def stream_size(self, idx: int) -> int:
        if idx < 0 or idx >= len(self.stream_sizes):
            return 0
        sz = self.stream_sizes[idx]
        return 0 if sz == 0xFFFFFFFF else sz

    def read_stream(self, idx: int, max_bytes: int | None = None) -> bytes:
        sz = self.stream_size(idx)
        if sz <= 0:
            return b""
        want = min(sz, max_bytes) if max_bytes is not None else sz
        return self._read_blocks(self.stream_blocks[idx], want)


def _parse_section_headers(raw: bytes) -> list[dict[str, Any]]:
    """Parse COFF 40-byte IMAGE_SECTION_HEADER entries (1-based segment index = list index + 1)."""
    out: list[dict[str, Any]] = []
    n = len(raw) // 40
    for i in range(n):
        base = i * 40
        name = raw[base:base + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        vsize, vaddr, _rsize, _rptr = struct.unpack_from("<IIII", raw, base + 8)
        (chars,) = struct.unpack_from("<I", raw, base + 36)
        is_code = bool(chars & 0x20000020) or name.lower() in (".text", "text", ".code", ".init")
        out.append({"name": name, "vsize": vsize, "vaddr": vaddr, "chars": chars, "is_code": is_code})
    return out


def _short_unit_name(mod_name: str) -> str:
    """Turn `D:\\build\\release\\obj\\NiNode.obj` into a clean portable `NiNode.obj`."""
    s = (mod_name or "").replace("\\", "/").strip()
    if not s:
        return ""
    if "/" in s:
        return s.rsplit("/", 1)[-1]
    return s


def _iter_cv_records(buf: bytes, start: int = 0, limit: int | None = None):
    """Yield `(rectyp, payload_bytes)` for CodeView records in `buf[start:limit]`."""
    end = min(len(buf), limit) if limit is not None else len(buf)
    pos = start
    while pos + 4 <= end:
        reclen, rectyp = struct.unpack_from("<HH", buf, pos)
        if reclen < 2:
            break
        rec_end = pos + 2 + reclen
        if rec_end > end:
            break
        yield rectyp, buf[pos + 4:rec_end]
        pos = rec_end


_SIMPLE_SIZES: dict[int, int] = {
    0x10: 1, 0x20: 1, 0x30: 1, 0x70: 1,
    0x11: 2, 0x21: 2, 0x31: 2, 0x71: 2, 0x72: 2, 0x73: 2, 0x7A: 2,
    0x08: 4, 0x12: 4, 0x22: 4, 0x32: 4, 0x40: 4, 0x74: 4, 0x75: 4, 0x7B: 4,
    0x13: 8, 0x23: 8, 0x33: 8, 0x41: 8, 0x76: 8, 0x77: 8,
}


def _read_cv_num(buf: bytes, pos: int, end: int) -> tuple[int, int]:
    """Decode a CodeView numeric leaf at `buf[pos:end]`, returning `(value, next_pos)`."""
    if pos + 2 > end:
        return 0, end
    val = struct.unpack_from("<H", buf, pos)[0]
    pos += 2
    if val < 0x8000:
        return val, pos
    if val == 0x8000 and pos + 1 <= end:      # LF_CHAR
        return struct.unpack_from("<b", buf, pos)[0], pos + 1
    if val == 0x8001 and pos + 2 <= end:      # LF_SHORT
        return struct.unpack_from("<h", buf, pos)[0], pos + 2
    if val == 0x8002 and pos + 2 <= end:      # LF_USHORT
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if val == 0x8003 and pos + 4 <= end:      # LF_LONG
        return struct.unpack_from("<i", buf, pos)[0], pos + 4
    if val == 0x8004 and pos + 4 <= end:      # LF_ULONG
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    if val == 0x8009 and pos + 8 <= end:      # LF_QUADWORD
        return struct.unpack_from("<q", buf, pos)[0], pos + 8
    if val == 0x800A and pos + 8 <= end:      # LF_UQUADWORD
        return struct.unpack_from("<Q", buf, pos)[0], pos + 8
    # Float/other numeric leaves (skip known widths safely)
    skip = {0x8005: 4, 0x8006: 8, 0x8007: 10, 0x8008: 16, 0x800B: 6, 0x800C: 8, 0x800D: 16}.get(val, 0)
    return 0, min(end, pos + skip)


def _read_cstr_bounded(buf: bytes, pos: int, end: int) -> tuple[str, int]:
    if pos >= end:
        return "", end
    nul = buf.find(b"\x00", pos, end)
    if nul < 0:
        return buf[pos:end].decode("utf-8", errors="replace"), end
    return buf[pos:nul].decode("utf-8", errors="replace"), nul + 1


def _parse_aggregate_header(
    buf: bytes, leaf: int, p: int, end: int
) -> tuple[int, int, int, str] | None:
    """Parse an LF_CLASS/STRUCTURE/UNION/INTERFACE (v1 or v2) header -> `(props, field_ti, size, name)`."""
    if leaf in (LF_CLASS, LF_STRUCTURE, LF_INTERFACE):
        if p + 16 > end:
            return None
        _cnt, props, field_ti, _drv, _vsh = struct.unpack_from("<HHIII", buf, p)
        sz, np = _read_cv_num(buf, p + 16, end)
        name, _ = _read_cstr_bounded(buf, np, end)
        return props, field_ti, int(sz), name.strip()
    if leaf == LF_UNION:
        if p + 8 > end:
            return None
        _cnt, props, field_ti = struct.unpack_from("<HHI", buf, p)
        sz, np = _read_cv_num(buf, p + 8, end)
        name, _ = _read_cstr_bounded(buf, np, end)
        return props, field_ti, int(sz), name.strip()
    if leaf in (LF_CLASS2, LF_STRUCTURE2, LF_INTERFACE2):
        if p + 16 > end:
            return None
        props, field_ti, _drv, _vsh = struct.unpack_from("<IIII", buf, p)
        _cnt, np = _read_cv_num(buf, p + 16, end)
        sz, np2 = _read_cv_num(buf, np, end)
        name, _ = _read_cstr_bounded(buf, np2, end)
        return props, field_ti, int(sz), name.strip()
    if leaf == LF_UNION2:
        if p + 8 > end:
            return None
        props, field_ti = struct.unpack_from("<II", buf, p)
        _cnt, np = _read_cv_num(buf, p + 8, end)
        sz, np2 = _read_cv_num(buf, np, end)
        name, _ = _read_cstr_bounded(buf, np2, end)
        return props, field_ti, int(sz), name.strip()
    return None


def is_anonymous_type_name(name: str) -> bool:
    """Return True when a type's own final `::` component is an MSVC anonymous placeholder
    (`<unnamed-tag>`, `<unnamed-type-*>`, `__unnamed`), ignoring placeholders nested inside
    template arguments such as `hkArray<<unnamed-tag>>`.

    Algorithm adapted from MIT `camden-smallwood/pdb-decompiler` (`src/cpp/class.rs`).
    """
    last = (name or "").rsplit("::", 1)[-1].strip()
    return last.startswith(("<unnamed", "__unnamed"))


def _is_useful_type_name(name: str) -> bool:
    if not name:
        return False
    if name[0] in ("<", "`", "$", "?"):
        return False
    if is_anonymous_type_name(name) or "<lambda" in name or "anonymous-namespace" in name or "`anonymous" in name:
        return False
    # Skip deeply nested STL/template boilerplate to keep large UE5/C++20 PDB indexes compact and crisp
    if "<" in name and len(name) > 120:
        return False
    if name.startswith(("std::_", "__std_", "_Detail::", "boost::detail::")):
        return False
    return True


def has_ipi_stream(msf: MsfFile) -> bool:
    """Check PDB Info Stream (Stream 1) feature signatures before treating Stream 4 as IPI.

    Pre-IPI PDBs (VC 7.x, Xbox 360 XDK) may store `/names` in Stream 4; reading it as IPI
    produces garbage. Feature signatures follow the serialized named-stream hash table.
    Clean-room port from MIT `camden-smallwood/pdb-decompiler` (`src/legacy.rs`).
    """
    info = msf.read_stream(1)
    if len(info) < 32:
        return False
    names_sz = struct.unpack_from("<I", info, 28)[0]
    pos = 32 + names_sz
    if pos + 8 > len(info):
        return False
    count = struct.unpack_from("<I", info, pos)[0]
    pos += 8  # count, capacity
    for _ in range(2):
        if pos + 4 > len(info):
            return False
        words = struct.unpack_from("<I", info, pos)[0]
        pos += 4 + words * 4
    pos += count * 8
    if pos > len(info) or (len(info) - pos) % 4 != 0:
        return False
    for off in range(pos, len(info), 4):
        sig = struct.unpack_from("<I", info, off)[0]
        if sig in _IPI_FEATURE_SIGNATURES:
            return True
    return False


def _read_ipi_build_infos(msf: MsfFile) -> dict[int, dict[str, str]]:
    """Read `LF_BUILDINFO` -> `{cwd, cl, src, pdb, cmd}` from IPI Stream 4 (when validated by `has_ipi_stream`)."""
    ipi = msf.read_stream(4)
    if len(ipi) < 56:
        return {}
    _ver, hdr_sz, ti_begin, _ti_end, rec_bytes = struct.unpack_from("<IIIII", ipi, 0)
    if hdr_sz < 56 or hdr_sz >= len(ipi) or rec_bytes <= 0:
        return {}
    rec_limit = min(len(ipi), hdr_sz + rec_bytes)

    string_ids: dict[int, tuple[int, str]] = {}
    substr_lists: dict[int, list[int]] = {}
    build_raw: dict[int, list[int]] = {}

    pos = hdr_sz
    ti_cur = ti_begin
    while pos + 4 <= rec_limit:
        reclen, leaf = struct.unpack_from("<HH", ipi, pos)
        if reclen < 2:
            break
        rec_end = pos + 2 + reclen
        if rec_end > rec_limit:
            break
        pay = pos + 4
        if leaf == LF_STRING_ID and pay + 4 <= rec_end:
            sub_id = struct.unpack_from("<I", ipi, pay)[0]
            txt, _ = _read_cstr_bounded(ipi, pay + 4, rec_end)
            string_ids[ti_cur] = (sub_id, txt)
        elif leaf == LF_SUBSTR_LIST and pay + 4 <= rec_end:
            cnt = struct.unpack_from("<I", ipi, pay)[0]
            if pay + 4 + cnt * 4 <= rec_end:
                substr_lists[ti_cur] = list(struct.unpack_from(f"<{cnt}I", ipi, pay + 4))
        elif leaf == LF_BUILDINFO and pay + 2 <= rec_end:
            cnt = struct.unpack_from("<H", ipi, pay)[0]
            if pay + 2 + cnt * 4 <= rec_end:
                build_raw[ti_cur] = list(struct.unpack_from(f"<{cnt}I", ipi, pay + 2))
        pos = rec_end
        ti_cur += 1

    if not build_raw:
        return {}

    resolved_cache: dict[int, str] = {}

    def resolve_str(tid: int, depth: int = 0) -> str:
        if tid == 0 or depth > 8:
            return ""
        if tid in resolved_cache:
            return resolved_cache[tid]
        entry = string_ids.get(tid)
        if entry is None:
            return ""
        sub_id, text = entry
        parts: list[str] = []
        if sub_id and sub_id in substr_lists:
            for child in substr_lists[sub_id]:
                ch_s = resolve_str(child, depth + 1)
                if ch_s:
                    parts.append(ch_s)
        if text:
            parts.append(text)
        out = ""
        for part in parts:
            if not out:
                out = part
            elif out.endswith((" ", "\\", "/")) or part.startswith(" "):
                out += part
            else:
                out += " " + part
        resolved_cache[tid] = out
        return out

    out_builds: dict[int, dict[str, str]] = {}
    for bid, arg_ids in build_raw.items():
        keys = ("cwd", "src") if len(arg_ids) == 2 else ("cwd", "cl", "src", "pdb", "cmd")
        bdict: dict[str, str] = {}
        for k, aid in zip(keys, arg_ids):
            val = resolve_str(aid).strip()
            if val:
                bdict[k] = val
        if bdict:
            out_builds[bid] = bdict
    return out_builds


def _parse_kv_pairs(buf: bytes, start: int) -> dict[str, str]:
    """Parse NUL-terminated `key\\0value\\0...\\0` build environment pairs (`S_COMPILE2` / `S_ENVBLOCK`)."""
    out: dict[str, str] = {}
    pos = start
    n = len(buf)
    while pos < n and buf[pos] != 0:
        nul_k = buf.find(b"\x00", pos)
        if nul_k < 0:
            break
        key = buf[pos:nul_k].decode("utf-8", errors="replace").strip()
        pos = nul_k + 1
        if pos > n:
            break
        nul_v = buf.find(b"\x00", pos)
        if nul_v < 0:
            break
        val = buf[pos:nul_v].decode("utf-8", errors="replace").strip()
        pos = nul_v + 1
        if key:
            out[key] = val
    return out


def _parse_compile_record(rectyp: int, pay: bytes) -> tuple[dict[str, Any] | None, dict[str, str]]:
    """Parse `S_COMPILE2`, `S_COMPILE2_ST`, `S_COMPILE3`, or `S_ENVBLOCK` payload (after rectyp).

    Preserves historical and Xbox 360 / XDK compiler switches verbatim in the returned build env dict.
    """
    if rectyp == S_COMPILE2 and len(pay) >= 19:
        _flags, _mach, fe_maj, fe_min, fe_bld, be_maj, be_min, be_bld = struct.unpack_from("<IHHHHHHH", pay, 0)
        ver_str, next_p = _read_cstr(pay, 18)
        env = _parse_kv_pairs(pay, next_p)
        comp = {
            "name": ver_str.strip(),
            "frontend": (fe_maj, fe_min, fe_bld, 0),
            "backend": (be_maj, be_min, be_bld, 0),
        }
        return comp, env
    if rectyp == S_COMPILE2_ST and len(pay) >= 19:
        _flags, _mach, fe_maj, fe_min, fe_bld, be_maj, be_min, be_bld = struct.unpack_from("<IHHHHHHH", pay, 0)
        slen = pay[18]
        if 19 + slen > len(pay):
            return None, {}
        ver_str = pay[19:19 + slen].decode("utf-8", errors="replace").strip()
        env = _parse_kv_pairs(pay, 19 + slen)
        comp = {
            "name": ver_str,
            "frontend": (fe_maj, fe_min, fe_bld, 0),
            "backend": (be_maj, be_min, be_bld, 0),
        }
        return comp, env
    if rectyp == S_COMPILE3 and len(pay) >= 23:
        _flags, _mach, fe_maj, fe_min, fe_bld, fe_qfe, be_maj, be_min, be_bld, be_qfe = struct.unpack_from("<IHHHHHHHHH", pay, 0)
        ver_str, _ = _read_cstr(pay, 22)
        comp = {
            "name": ver_str.strip(),
            "frontend": (fe_maj, fe_min, fe_bld, fe_qfe),
            "backend": (be_maj, be_min, be_bld, be_qfe),
        }
        return comp, {}
    if rectyp == S_ENVBLOCK and len(pay) >= 2:
        return None, _parse_kv_pairs(pay, 1)
    return None, {}


def _format_version(ver: tuple[int, int, int, int]) -> str:
    maj, minor, build, qfe = ver
    return f"{maj}.{minor:02d}.{build}.{qfe}" if qfe else f"{maj}.{minor:02d}.{build}"


def _infer_msvc_toolchain(arch: str, compiler: dict[str, Any] | None, default_tc: str) -> str:
    """Map an MSVC PDB `S_COMPILE2`/`S_COMPILE3` version tuple to an ODL toolchain slug."""
    if not compiler:
        return default_tc
    fe = compiler.get("frontend") or (0, 0, 0, 0)
    be = compiler.get("backend") or (0, 0, 0, 0)
    maj, minor, _bld, _qfe = fe if fe[0] > 0 else be
    if maj <= 0:
        return default_tc
    if arch == "ppc":
        if maj == 14:
            return "ppc/msvc-x360-14.00"
        return "ppc/msvc-x360"
    if arch == "x86":
        if maj == 13:
            return "x86/msvc-2003"
        if maj == 14:
            return "x86/msvc-2005"
        if maj == 15:
            return "x86/msvc-2008-sp1"
        if maj == 17:
            return "x86/msvc-17.00"
        return "x86/msvc"
    if arch == "x64":
        if maj == 17:
            return "x64/msvc-17.00"
        if maj == 19:
            if minor == 0:
                return "x64/msvc-19.00"
            if 10 <= minor <= 19:
                return "x64/msvc-19.16"
            if 20 <= minor <= 29:
                return "x64/msvc-19.29"
        return "x64/msvc"
    return default_tc


def _tokenize_win_cmd(cmd: str) -> list[str]:
    """Quote-aware Windows/MSVC command-line tokenizer (treats `\\` as path separator, not escape)."""
    toks: list[str] = []
    cur: list[str] = []
    in_q = False
    for ch in cmd or "":
        if ch == '"':
            in_q = not in_q
        elif ch.isspace() and not in_q:
            if cur:
                toks.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        toks.append("".join(cur))
    return toks


def _split_msvc_cmd(cmd: str) -> tuple[list[str], list[str]]:
    """Split a PDB build command string into clean-room `(flags, defines)`.

    Preserves desktop & target-specific switches verbatim (e.g. `-QVMX128`, `-callcap`, `/O2`,
    `/fp:fast`) while filtering machine-local path switches (`/I`, `/Fo`, `/Fd`, `/Fp`, etc.).
    """
    toks = _tokenize_win_cmd(cmd)
    flags: list[str] = []
    defines: list[str] = []
    seen_f: set[str] = set()
    seen_d: set[str] = set()
    i = 0
    n = len(toks)
    while i < n:
        tok = toks[i].strip()
        i += 1
        if not tok:
            continue
        if tok[0] not in ("-", "/"):
            continue
        body = tok[1:]
        if not body:
            continue
        low = body.lower()
        # Separate `-D` / `/D` preprocessor defines
        if body == "D":
            if i < n:
                dval = toks[i].strip()
                i += 1
                if dval and dval not in seen_d:
                    seen_d.add(dval)
                    defines.append(dval)
            continue
        if body[0] == "D" and len(body) > 1:
            dval = body[1:]
            if dval not in seen_d:
                seen_d.add(dval)
                defines.append(dval)
            continue
        # Skip switches that carry machine-local filesystem paths (prevent leaking build paths)
        if low in ("i", "fi", "fu", "ai", "imsvc", "external:i"):
            if i < n and not toks[i].startswith(("-", "/")):
                i += 1
            continue
        if any(low.startswith(pfx) for pfx in _PATH_SWITCH_PREFIXES):
            # Guard against short prefixes matching real codegen flags like `-fp:fast` vs `-Fp...`
            if low.startswith("fp:"):
                pass  # keep `/fp:fast`, `/fp:precise`, `/fp:strict`!
            elif low.startswith("f") and len(body) >= 2 and body[1] in ("o", "d", "p", "a", "i", "r", "R", "e", "m", "U"):
                continue
            elif low.startswith(("i", "ai", "doc", "imsvc", "external:i", "showincludes")):
                if low == "i" or body[0] == "I" or low.startswith(("ai", "doc", "imsvc", "external:i", "showincludes")):
                    continue
        # Drop any flag embedding an absolute drive path or UNC path
        if ":\\" in tok or ":/" in tok or tok.startswith(("\\\\", "//")):
            continue
        if tok not in seen_f:
            seen_f.add(tok)
            flags.append(tok)
    return flags, defines


def _parse_section_contributions(
    dbi: bytes,
    start: int,
    size: int,
    seg_off_to_va,
) -> tuple[list[int], list[tuple[int, int, int]]]:
    """Parse DBI Section Contributions (`SC_VER60` 28B or `SC_VER2` 32B) into a binary-searchable
    `(starts, entries)` index where each entry is `(va_start, va_end, mod_index)`.
    """
    if size < 4 or start + size > len(dbi):
        return [], []
    ver = struct.unpack_from("<I", dbi, start)[0]
    if ver == SC_VER60:
        stride = 28
    elif ver == SC_VER2:
        stride = 32
    else:
        return [], []
    entries: list[tuple[int, int, int]] = []
    pos = start + 4
    end = start + size
    while pos + stride <= end:
        isect, _pad1, off, sz, _chars, imod = struct.unpack_from("<HHiiIH", dbi, pos)
        pos += stride
        if isect == 0 or sz <= 0 or imod == 0xFFFF:
            continue
        va_start, _sec, _is_code = seg_off_to_va(isect, off)
        entries.append((va_start, va_start + sz, imod))
    entries.sort(key=lambda e: (e[0], -e[1]))
    # Deduplicate/compact exact-start overlaps while preserving first valid interval for bisect
    starts = [e[0] for e in entries]
    return starts, entries


def _parse_dbi_source_files(dbi: bytes, start: int, size: int) -> list[list[str]]:
    """Parse DBI File Info substream (module -> source/header file paths), independent of `/names`.

    Sums per-module 16-bit counts directly to avoid 16-bit total overflow.
    Clean-room port from MIT `camden-smallwood/pdb-decompiler` (`src/legacy.rs`).
    """
    if size < 4 or start + size > len(dbi):
        return []
    data = dbi[start:start + size]
    modules = struct.unpack_from("<H", data, 0)[0]
    counts_off = 4 + modules * 2
    offsets_off = 4 + modules * 4
    if offsets_off > len(data):
        return []
    counts = list(struct.unpack_from(f"<{modules}H", data, counts_off))
    total_refs = sum(counts)
    names_off = offsets_off + total_refs * 4
    if names_off > len(data):
        return []
    result: list[list[str]] = []
    cursor = offsets_off
    for cnt in counts:
        files: list[str] = []
        for _ in range(cnt):
            rel = struct.unpack_from("<I", data, cursor)[0]
            cursor += 4
            abs_off = names_off + rel
            if abs_off < len(data):
                fn, _ = _read_cstr_bounded(data, abs_off, len(data))
                if fn:
                    files.append(fn)
        result.append(files)
    return result


def _file_stem_low(path: str) -> str:
    base = (path or "").replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[0].lower() if "." in base else base.lower()


def _is_source_path(path: str) -> bool:
    low = (path or "").lower()
    return low.endswith(_SOURCE_FILE_EXTS)


def read_pdb_types(msf: MsfFile, *, ptr_size: int = 4) -> list[dict[str, Any]]:
    """Extract clean-room C++ class/struct/union layouts (sizes, bases, member offsets & types) from TPI Stream 2."""
    tpi = msf.read_stream(2)
    if len(tpi) < 56:
        return []
    _ver, hdr_sz, ti_begin, _ti_end, rec_bytes = struct.unpack_from("<IIIII", tpi, 0)
    if hdr_sz < 56 or hdr_sz >= len(tpi) or rec_bytes <= 0:
        return []
    rec_limit = min(len(tpi), hdr_sz + rec_bytes)

    # Pass 1: compact offset/length/leaf table for all TPI records (low RAM even on 1.8 GB PDBs)
    rec_starts = array.array("I")
    rec_ends = array.array("I")
    rec_leaves = array.array("H")

    # Best complete definition per type name (`Node` and `node` are two): name -> (ti, kind, size, field_ti, name)
    defs: dict[str, tuple[int, str, int, int, str]] = {}
    # Anonymous aggregate definitions (`<unnamed-tag>`, `<unnamed-type-*>`) for inline field expansion
    anon_by_ti: dict[int, tuple[str, int, int]] = {}
    anon_by_name: dict[str, int] = {}
    # Best complete enum definition: name -> (ti, utype_ti, field_ti, name)
    enum_defs: dict[str, tuple[int, int, int, str]] = {}

    pos = hdr_sz
    ti_cur = ti_begin
    while pos + 4 <= rec_limit:
        reclen, leaf = struct.unpack_from("<HH", tpi, pos)
        if reclen < 2:
            break
        rec_end = pos + 2 + reclen
        if rec_end > rec_limit:
            break
        pay_start = pos + 4
        rec_starts.append(pay_start)
        rec_ends.append(rec_end)
        rec_leaves.append(leaf)

        if leaf in _AGGREGATE_LEAVES:
            parsed = _parse_aggregate_header(tpi, leaf, pay_start, rec_end)
            if parsed is not None:
                props, field_ti, sz, name = parsed
                is_fwd = bool(props & 0x0080)
                kind = (
                    "union" if leaf in (LF_UNION, LF_UNION2)
                    else ("class" if leaf in (LF_CLASS, LF_CLASS2, LF_INTERFACE, LF_INTERFACE2) else "struct")
                )
                if not is_fwd and is_anonymous_type_name(name) and field_ti:
                    anon_by_ti[ti_cur] = (kind, sz, field_ti)
                    if name:
                        anon_by_name[name] = ti_cur
                elif not is_fwd and _is_useful_type_name(name):
                    prev = defs.get(name)
                    if prev is None or (prev[3] == 0 and field_ti != 0) or (field_ti != 0 and sz > prev[2]):
                        defs[name] = (ti_cur, kind, sz, field_ti, name)
        elif leaf == LF_ENUM and pay_start + 12 <= rec_end:
            _ecnt, eprops, utype_ti, efield_ti = struct.unpack_from("<HHII", tpi, pay_start)
            if not (eprops & 0x0080) and efield_ti:
                ename, _ = _read_cstr_bounded(tpi, pay_start + 12, rec_end)
                ename = ename.strip()
                if _is_useful_type_name(ename):
                    if ename not in enum_defs:
                        enum_defs[ename] = (ti_cur, utype_ti, efield_ti, ename)

        pos = rec_end
        ti_cur += 1

    if not defs and not enum_defs:
        return []

    n_recs = len(rec_starts)
    name_cache: dict[int, str] = {}
    size_cache: dict[int, int] = {}

    def _simple_type_info(ti: int) -> tuple[str, int]:
        base = _CV_SIMPLE_BASE.get(ti & 0xFF, f"type_0x{ti & 0xFF:x}")
        pmode = (ti >> 8) & 0xF
        if pmode:
            ps = 8 if pmode == 6 else (4 if pmode == 4 else ptr_size)
            return (f"{base}*" if base else "void*"), ps
        return (base or "void"), _SIMPLE_SIZES.get(ti & 0xFF, 0)

    def record(ti: int) -> tuple[int, int, int]:
        """The leaf, start and end of a record; a leaf of 0 for a type index without one."""
        idx = ti - ti_begin
        return (rec_leaves[idx], rec_starts[idx], rec_ends[idx]) if 0 <= idx < n_recs else (0, 0, 0)

    def type_size(ti: int) -> int:
        """The size of a type in bytes; 0 when it has none or it is not known."""
        if ti < ti_begin:
            return _simple_type_info(ti)[1]
        if ti in size_cache:
            return size_cache[ti]
        size_cache[ti] = 0      # (a damaged file may have a type that refers to itself)
        leaf, p, end = record(ti)
        size = 0
        if leaf in (LF_MODIFIER, LF_BITFIELD) and p + 6 <= end:
            size = type_size(struct.unpack_from("<I", tpi, p)[0])
        elif leaf == LF_POINTER and p + 8 <= end:
            attrs = struct.unpack_from("<I", tpi, p + 4)[0]
            size = (attrs >> 13) & 0x3F
            if not size and attrs >> 5 & 7 in (2, 3):       # to a member (before Visual C++ 2008 only its kind is given)
                kind = struct.unpack_from("<H", tpi, p + 12)[0] if p + 14 <= end else 0
                size = _MEMBER_POINTER_SIZES[ptr_size == 8].get(kind, 0)
            elif not size:
                size = ptr_size
        elif leaf == LF_ARRAY and p + 8 <= end:
            size = int(_read_cv_num(tpi, p + 8, end)[0])
        elif leaf == LF_ENUM and p + 12 <= end:
            size = type_size(struct.unpack_from("<I", tpi, p + 4)[0])
        elif leaf in _AGGREGATE_LEAVES and (parsed := _parse_aggregate_header(tpi, leaf, p, end)) is not None:
            size = parsed[2] if parsed[2] > 0 else defs.get(parsed[3], (0, "", 0))[2]
        size_cache[ti] = size
        return size

    spelling: set[int] = set()

    def behind_modifiers(ti: int) -> int:
        """The leaf of a type without its const and volatile."""
        for _ in range(8):
            leaf, p, end = record(ti)
            if leaf != LF_MODIFIER or p + 6 > end:
                return leaf
            ti = struct.unpack_from("<I", tpi, p)[0]
        return 0

    def parameters(ti: int) -> str:
        leaf, p, end = record(ti)
        if leaf != LF_ARGLIST or p + 4 > end:
            return f"type_0x{ti:x}"
        count = min(struct.unpack_from("<I", tpi, p)[0], (end - p - 4) // 4)
        args = struct.unpack_from(f"<{count}I", tpi, p + 4)
        return ", ".join(resolve_type(a) if a else "..." for a in args)

    def resolve_type(ti: int, inner: str = "") -> str:
        """The type as C++ writes it, around `inner`: `int[2][3]`, `int(*)(float)`, `int(*)[3]`, `int Box::*`.

        The calling convention of a function is not in it."""
        if ti < ti_begin:
            return _simple_type_info(ti)[0] + inner
        if not inner and ti in name_cache:
            return name_cache[ti]
        unknown = f"type_0x{ti:x}{inner}"
        if ti in spelling or len(spelling) > 32:
            return unknown
        leaf, p, end = record(ti)
        res = unknown
        spelling.add(ti)
        try:
            if leaf == LF_MODIFIER and p + 6 <= end:
                mod_ti, attr = struct.unpack_from("<IH", tpi, p)
                words = [w for bit, w in ((1, "const"), (2, "volatile")) if attr & bit]
                if behind_modifiers(mod_ti) == LF_POINTER or mod_ti < ti_begin and mod_ti >> 8 & 0xF:
                    res = resolve_type(mod_ti, "".join(f" {w}" for w in words) + inner)
                else:
                    res = "".join(f"{w} " for w in words) + resolve_type(mod_ti, inner)
            elif leaf == LF_POINTER and p + 8 <= end:
                ref_ti, attrs = struct.unpack_from("<II", tpi, p)
                pmode = (attrs >> 5) & 0x7
                sym = "&" if pmode == 1 else ("&&" if pmode == 4 else "*")
                grouped = behind_modifiers(ref_ti) in (LF_ARRAY, LF_PROCEDURE, LF_MFUNCTION)
                if pmode in (2, 3) and p + 12 <= end:       # to a member
                    sym = f"{'' if grouped else ' '}{resolve_type(struct.unpack_from('<I', tpi, p + 8)[0])}::*"
                sym += (" const" if attrs & 0x400 else "") + inner
                res = resolve_type(ref_ti, f"({sym})" if grouped else sym)
            elif leaf == LF_ARRAY and p + 8 <= end:
                elem_ti = struct.unpack_from("<I", tpi, p)[0]
                byte_sz, esz = type_size(ti), type_size(elem_ti)
                if esz > 0 and byte_sz > 0 and byte_sz % esz == 0:
                    dim = f"[{byte_sz // esz}]"
                else:
                    dim = f"[{byte_sz}B]" if byte_sz > 0 else "[]"
                res = resolve_type(elem_ti, inner + dim)
            elif leaf == LF_BITFIELD and p + 6 <= end:
                base_ti, blen, bpos = struct.unpack_from("<IBB", tpi, p)
                res = f"{resolve_type(base_ti)}:{blen} @{bpos}"
            elif leaf == LF_PROCEDURE and p + 12 <= end:
                res = resolve_type(struct.unpack_from("<I", tpi, p)[0], f"{inner}({parameters(struct.unpack_from('<I', tpi, p + 8)[0])})")
            elif leaf == LF_MFUNCTION and p + 20 <= end:
                rv_ti, _class, this_ti = struct.unpack_from("<III", tpi, p)
                tleaf, tp, tend = record(this_ti)
                of = record(struct.unpack_from("<I", tpi, tp)[0]) if tleaf == LF_POINTER and tp + 8 <= tend else (0, 0, 0)
                const = of[0] == LF_MODIFIER and of[1] + 6 <= of[2] and struct.unpack_from("<H", tpi, of[1] + 4)[0] & 1
                res = resolve_type(rv_ti, f"{inner}({parameters(struct.unpack_from('<I', tpi, p + 16)[0])}){' const' if const else ''}")
            elif leaf == LF_ENUM and p + 12 <= end:
                ename, _ = _read_cstr_bounded(tpi, p + 12, end)
                res = (ename.strip() or f"enum_0x{ti:x}") + inner
            elif leaf in _AGGREGATE_LEAVES:
                parsed = _parse_aggregate_header(tpi, leaf, p, end)
                if parsed is not None:
                    res = (parsed[3] or f"struct_0x{ti:x}") + inner
        finally:
            spelling.discard(ti)
        if len(res) > 4000:     # (nor may one grow without end)
            res = unknown
        if not inner:
            name_cache[ti] = res
        return res

    def _resolve_anon_aggregate(ti: int) -> tuple[str, int, int] | None:
        cur = ti
        for _ in range(4):
            if cur < ti_begin:
                return None
            if cur in anon_by_ti:
                return anon_by_ti[cur]
            idx = cur - ti_begin
            if idx < 0 or idx >= n_recs:
                return None
            leaf = rec_leaves[idx]
            p = rec_starts[idx]
            end = rec_ends[idx]
            if leaf == LF_MODIFIER and p + 6 <= end:
                cur = struct.unpack_from("<I", tpi, p)[0]
                continue
            if leaf in _AGGREGATE_LEAVES:
                parsed = _parse_aggregate_header(tpi, leaf, p, end)
                if parsed is not None:
                    _props, _fl, _sz, nm = parsed
                    if nm in anon_by_name and anon_by_name[nm] in anon_by_ti:
                        return anon_by_ti[anon_by_name[nm]]
            return None
        return None

    def parse_fieldlist(root_ti: int, *, inline_depth: int = 0) -> tuple[list[str], list[dict[str, Any]], int]:
        bases: list[str] = []
        fields: list[tuple[int, int, dict[str, Any]]] = []
        method_count = 0
        visited: set[int] = set()
        order = 0

        def walk(fl_ti: int) -> None:
            nonlocal method_count, order
            if not fl_ti or fl_ti < ti_begin or fl_ti in visited:
                return
            visited.add(fl_ti)
            idx = fl_ti - ti_begin
            if idx < 0 or idx >= n_recs or rec_leaves[idx] != LF_FIELDLIST:
                return
            p = rec_starts[idx]
            end = rec_ends[idx]
            while p + 2 <= end:
                b = tpi[p]
                if b >= 0xF0:
                    pad = b & 0x0F
                    p += pad if pad > 0 else 1
                    continue
                sub = struct.unpack_from("<H", tpi, p)[0]
                p += 2
                if sub == LF_INDEX and p + 6 <= end:
                    _pad, cont_ti = struct.unpack_from("<HI", tpi, p)
                    p += 6
                    walk(cont_ti)
                elif sub == LF_BCLASS and p + 6 <= end:
                    _attr, base_ti = struct.unpack_from("<HI", tpi, p)
                    off, p = _read_cv_num(tpi, p + 6, end)
                    bnm = resolve_type(base_ti)
                    bases.append(f"{bnm} (+0x{off:x})" if off else bnm)
                elif sub in (LF_VBCLASS, LF_IVBCLASS) and p + 10 <= end:
                    _attr, base_ti, _vbptr = struct.unpack_from("<HII", tpi, p)
                    _vbp, p = _read_cv_num(tpi, p + 10, end)
                    _vbi, p = _read_cv_num(tpi, p, end)
                    bases.append(f"virtual {resolve_type(base_ti)}")
                elif sub == LF_VFUNCTAB and p + 6 <= end:
                    p += 6
                elif sub == LF_VFUNCOFF and p + 10 <= end:
                    p += 10
                elif sub == LF_MEMBER and p + 6 <= end:
                    _attr, mem_ti = struct.unpack_from("<HI", tpi, p)
                    off, p = _read_cv_num(tpi, p + 6, end)
                    mname, p = _read_cstr_bounded(tpi, p, end)
                    mname = mname.strip()
                    anon = _resolve_anon_aggregate(mem_ti) if inline_depth < 4 else None
                    if anon is not None:
                        akind, asz, afield_ti = anon
                        _ab, afields, _am = parse_fieldlist(afield_ti, inline_depth=inline_depth + 1)
                        if afields:
                            disp_kind = "union" if akind == "union" else "struct"
                            entry: dict[str, Any] = {
                                "offset": f"0x{int(off):x}",
                                "type": disp_kind,
                                "name": "" if is_anonymous_type_name(mname) else mname,
                                "size": int(asz),
                                "inline": {
                                    "kind": disp_kind,
                                    "size": int(asz),
                                    "fields": afields,
                                },
                            }
                            fields.append((int(off), order, entry))
                            order += 1
                            continue
                    if mname:
                        mtype = resolve_type(mem_ti)
                        entry = {"offset": f"0x{int(off):x}", "type": mtype, "name": mname}
                        if "::*" in mtype and type_size(mem_ti) > 0:
                            entry["size"] = type_size(mem_ti)       # its type does not say it
                        fields.append((int(off), order, entry))
                        order += 1
                elif sub == LF_STMEMBER and p + 6 <= end:
                    _, p = _read_cstr_bounded(tpi, p + 6, end)
                elif sub == LF_METHOD and p + 6 <= end:
                    cnt, _mlist = struct.unpack_from("<HI", tpi, p)
                    method_count += int(cnt)
                    _, p = _read_cstr_bounded(tpi, p + 6, end)
                elif sub == LF_ONEMETHOD and p + 6 <= end:
                    attr, _mti = struct.unpack_from("<HI", tpi, p)
                    p += 6
                    if ((attr >> 2) & 0x7) in (4, 6):
                        p += 4  # introducing virtual vbaseoff
                    method_count += 1
                    _, p = _read_cstr_bounded(tpi, p, end)
                elif sub in (LF_NESTTYPE, LF_NESTTYPEEX) and p + 6 <= end:
                    _, p = _read_cstr_bounded(tpi, p + 6, end)
                elif sub == LF_ENUMERATE and p + 2 <= end:
                    _val, p = _read_cv_num(tpi, p + 2, end)
                    _, p = _read_cstr_bounded(tpi, p, end)
                else:
                    # Unknown sub-record: stop safely for this fieldlist chunk
                    break

        walk(root_ti)
        fields.sort(key=lambda item: (item[0], item[1]))
        return bases, [f[2] for f in fields], method_count

    def parse_enum_fieldlist(root_ti: int, *, max_items: int = 65536) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        visited: set[int] = set()

        def walk_enum(fl_ti: int) -> None:
            if not fl_ti or fl_ti < ti_begin or fl_ti in visited or len(items) >= max_items:
                return
            visited.add(fl_ti)
            idx = fl_ti - ti_begin
            if idx < 0 or idx >= n_recs or rec_leaves[idx] != LF_FIELDLIST:
                return
            p = rec_starts[idx]
            end = rec_ends[idx]
            while p + 2 <= end and len(items) < max_items:
                b = tpi[p]
                if b >= 0xF0:
                    pad = b & 0x0F
                    p += pad if pad > 0 else 1
                    continue
                sub = struct.unpack_from("<H", tpi, p)[0]
                p += 2
                if sub == LF_INDEX and p + 6 <= end:
                    _pad, cont_ti = struct.unpack_from("<HI", tpi, p)
                    p += 6
                    walk_enum(cont_ti)
                elif sub == LF_ENUMERATE and p + 2 <= end:
                    val, p = _read_cv_num(tpi, p + 2, end)
                    ename, p = _read_cstr_bounded(tpi, p, end)
                    ename = ename.strip()
                    if ename:
                        items.append({"offset": str(int(val)), "type": "enumerator", "name": ename})
                else:
                    break

        walk_enum(root_ti)
        return items

    out: list[dict[str, Any]] = []
    for _ti, kind, sz, field_ti, name in sorted(defs.values(), key=lambda x: (x[4].lower(), x[4])):
        bases, fields, mcnt = parse_fieldlist(field_ti) if field_ti else ([], [], 0)
        # Keep structs/classes that carry real layout info (fields, bases, or non-zero size)
        if not fields and not bases and sz <= 0:
            continue
        out.append({
            "name": name,
            "kind": kind,
            "size": sz,
            "bases": bases,
            "fields": fields,
            "method_count": mcnt or None,
        })
    for _ti, utype_ti, efield_ti, ename in sorted(enum_defs.values(), key=lambda x: (x[3].lower(), x[3])):
        if ename in defs:
            continue
        enumerators = parse_enum_fieldlist(efield_ti)
        if not enumerators:
            continue
        uname = resolve_type(utype_ti)
        usz = type_size(utype_ti) or 4
        out.append({
            "name": ename,
            "kind": "enum",
            "size": usz,
            "bases": [uname],
            "fields": enumerators,
            "method_count": None,
        })
    return out


def read_pdb_symbols(
    pdb_path: str | pathlib.Path,
    *,
    image_base: int | None = None,
    include_module_procs: bool = True,
    include_types: bool = True,
) -> dict[str, Any]:
    """Extract clean-room function, unit, and global symbol metadata from an MSF 7.0 PDB file."""
    with MsfFile(pdb_path) as msf:
        dbi = msf.read_stream(3)
        if len(dbi) < 64:
            raise PdbError(f"{pathlib.Path(pdb_path).name}: missing or truncated DBI stream (stream 3)")

        (
            _ver_sig, _ver_hdr, _age, _global_idx, _build_no, _pub_idx,
            _pdb_dll_ver, sym_rec_stream, _pdb_dll_rbld,
            mod_info_sz, sec_con_sz, sec_map_sz, src_info_sz,
            type_srv_sz, _mfc_idx, opt_dbg_sz, ec_sz,
            _flags, machine, _pad,
        ) = struct.unpack_from("<iIIHHHHHHiiiiiIiiHHI", dbi, 0)

        def_base, def_tc, arch = MACHINE_DEFAULTS.get(machine, (0x00400000, "x86/msvc", "x86"))
        base_va = def_base if image_base is None else int(image_base)

        # Optional Debug Header -> Section Headers (0-based index 5 = SectionHdr, index 10 = SectionHdrOrig)
        opt_off = 64 + mod_info_sz + sec_con_sz + sec_map_sz + src_info_sz + type_srv_sz + ec_sz
        sections: list[dict[str, Any]] = []
        if opt_dbg_sz >= 12 and opt_off + opt_dbg_sz <= len(dbi):
            cnt = opt_dbg_sz // 2
            dbg_streams = struct.unpack_from(f"<{cnt}H", dbi, opt_off)
            sec_stream = dbg_streams[5] if len(dbg_streams) > 5 else 0xFFFF
            if sec_stream == 0xFFFF and len(dbg_streams) > 10:
                sec_stream = dbg_streams[10]
            if sec_stream != 0xFFFF and sec_stream < len(msf.stream_sizes):
                sections = _parse_section_headers(msf.read_stream(sec_stream))

        def seg_off_to_va(seg: int, off: int) -> tuple[int, str, bool]:
            if 1 <= seg <= len(sections):
                sc = sections[seg - 1]
                return base_va + sc["vaddr"] + off, sc["name"], sc["is_code"]
            # Fallback when no PE section headers exist in PDB
            return base_va + (seg << 16) + off, f"seg{seg}", (seg == 1)

        # Pre-IPI safety: check Stream 1 feature signatures before touching Stream 4 as IPI
        pdb_has_ipi = has_ipi_stream(msf)
        ipi_builds = _read_ipi_build_infos(msf) if pdb_has_ipi else {}

        # DBI Section Contributions -> VA-to-owning-module lookup (global ownership + ICF `kept_by`)
        sc_starts, sc_entries = _parse_section_contributions(dbi, 64 + mod_info_sz, sec_con_sz, seg_off_to_va)

        def owner_mod_of(va: int) -> int | None:
            if not sc_starts:
                return None
            idx = bisect.bisect_right(sc_starts, va) - 1
            if idx >= 0 and va < sc_entries[idx][1]:
                return sc_entries[idx][2]
            return None

        # DBI File Info substream (module -> source/header list, independent of `/names`)
        dbi_src_off = 64 + mod_info_sz + sec_con_sz + sec_map_sz
        dbi_mod_files = _parse_dbi_source_files(dbi, dbi_src_off, src_info_sz)

        # Pass 1: parse all Module Info headers in exact DBI link order
        mod_descriptors: list[dict[str, Any]] = []
        units_map: dict[str, dict[str, Any]] = {}
        pos = 64
        mod_end = min(len(dbi), 64 + mod_info_sz)
        while pos + 64 <= mod_end:
            mod_idx = len(mod_descriptors)
            mod_sym_stream = struct.unpack_from("<H", dbi, pos + 34)[0]
            sym_byte_size = struct.unpack_from("<I", dbi, pos + 36)[0]
            mod_name, next_p = _read_cstr(dbi, pos + 64)
            obj_name, next_p = _read_cstr(dbi, next_p)
            pos = _align4(next_p)

            unit_short = _short_unit_name(mod_name) or _short_unit_name(obj_name) or f"module_{mod_idx}.obj"
            lib_short = _short_unit_name(obj_name) or unit_short
            mod_descriptors.append({
                "index": mod_idx,
                "unit": unit_short,
                "module": lib_short,
                "mod_name": mod_name,
                "obj_name": obj_name,
                "sym_stream": mod_sym_stream,
                "sym_bytes": sym_byte_size,
            })
            if unit_short not in units_map:
                units_map[unit_short] = {
                    "unit": unit_short,
                    "module": lib_short,
                    "source_file": mod_name if mod_name else "",
                    "toolchain": def_tc,
                    "compiler": "",
                    "flags": [],
                    "defines": [],
                    "link_index": mod_idx,
                    "function_count": 0,
                }

        def unit_for_mod(mod_idx: int | None) -> str:
            if mod_idx is not None and 0 <= mod_idx < len(mod_descriptors):
                return mod_descriptors[mod_idx]["unit"]
            return ""

        # Pass 2: walk each module's symbol stream for compiler/build env, S_GPROC32/S_LPROC32, and local data
        fn_by_va: dict[int, dict[str, Any]] = {}
        glob_by_va: dict[int, dict[str, Any]] = {}
        tc_votes: collections.Counter[str] = collections.Counter()

        for desc in mod_descriptors:
            mod_idx = desc["index"]
            unit_short = desc["unit"]
            mod_sym_stream = desc["sym_stream"]
            sym_byte_size = desc["sym_bytes"]
            u_entry = units_map[unit_short]

            comp_info: dict[str, Any] | None = None
            build_env: dict[str, str] = {}

            if mod_sym_stream != 0xFFFF and sym_byte_size > 4:
                mraw = msf.read_stream(mod_sym_stream, max_bytes=sym_byte_size)
                if len(mraw) > 4:
                    for rectyp, pay in _iter_cv_records(mraw, start=4, limit=sym_byte_size):
                        if rectyp in _COMPILE_RECTYPS:
                            c_rec, env_rec = _parse_compile_record(rectyp, pay)
                            if c_rec and comp_info is None:
                                comp_info = c_rec
                            for k, v in env_rec.items():
                                if v:
                                    build_env.setdefault(k, v)
                        elif rectyp == S_BUILDINFO and len(pay) >= 4 and ipi_builds:
                            bid = struct.unpack_from("<I", pay, 0)[0]
                            for k, v in (ipi_builds.get(bid) or {}).items():
                                if v:
                                    build_env.setdefault(k, v)
                        elif include_module_procs and rectyp in _PROC_RECTYPS and len(pay) >= 36:
                            # pParent(4), pEnd(4), pNext(4), len(4), dbgStart(4), dbgEnd(4), type(4), off(4), seg(2), flags(1), name...
                            code_len = struct.unpack_from("<I", pay, 12)[0]
                            off_val, seg_val = struct.unpack_from("<IH", pay, 28)
                            nm, _ = _read_cstr(pay, 35)
                            nm = nm.strip()
                            if not nm or seg_val == 0:
                                continue
                            va, sec_name, _is_code = seg_off_to_va(seg_val, off_val)
                            owner_idx = owner_mod_of(va)
                            is_owner = (owner_idx is None or owner_idx == mod_idx)
                            kept_by = unit_for_mod(owner_idx) if (owner_idx is not None and owner_idx != mod_idx) else ""
                            prev = fn_by_va.get(va)
                            take = False
                            if prev is None:
                                take = True
                            elif is_owner and not prev.get("_is_owner", True):
                                # True section-contribution owner always beats an ICF/COMDAT-folded duplicate
                                take = True
                            elif is_owner == prev.get("_is_owner", True) and not prev["size"] and code_len:
                                take = True
                            if take:
                                fn_by_va[va] = {
                                    "va": va,
                                    "size": int(code_len),
                                    "raw_name": nm,
                                    "unit": unit_short if is_owner else (kept_by or unit_short),
                                    "section": sec_name,
                                    "is_global": rectyp in (S_GPROC32, S_GPROC32_ID),
                                    "kept_by": kept_by,
                                    "_is_owner": is_owner,
                                }
                        elif include_module_procs and rectyp in _DATA_RECTYPS and len(pay) >= 11:
                            off_val, seg_val = struct.unpack_from("<IH", pay, 4)
                            nm, _ = _read_cstr(pay, 10)
                            nm = nm.strip()
                            if nm and seg_val > 0:
                                va, sec_name, is_code = seg_off_to_va(seg_val, off_val)
                                if not is_code and va not in glob_by_va:
                                    owner_u = unit_for_mod(owner_mod_of(va)) or unit_short
                                    glob_by_va[va] = {
                                        "va": va,
                                        "raw_name": nm,
                                        "section": sec_name,
                                        "unit": owner_u,
                                    }

            # Apply discovered per-unit compiler version, toolchain, flags, defines, and real source file
            if comp_info:
                u_tc = _infer_msvc_toolchain(arch, comp_info, def_tc)
                if u_entry["toolchain"] == def_tc:
                    u_entry["toolchain"] = u_tc
                if u_tc != def_tc:
                    tc_votes[u_tc] += 1
                fe_s = _format_version(comp_info["frontend"])
                cname = comp_info.get("name") or ""
                if not u_entry["compiler"]:
                    u_entry["compiler"] = f"{fe_s} ({cname})" if cname else fe_s
            cmd_str = build_env.get("cmd") or ""
            if cmd_str and not u_entry["flags"] and not u_entry["defines"]:
                u_flags, u_defs = _split_msvc_cmd(cmd_str)
                u_entry["flags"] = u_flags
                u_entry["defines"] = u_defs
            src_cand = (build_env.get("src") or "").strip()
            if src_cand:
                u_entry["source_file"] = src_cand
            elif mod_idx < len(dbi_mod_files) and dbi_mod_files[mod_idx]:
                # Fallback to DBI source-file list (pre-IPI / XDK PDBs without S_ENVBLOCK `src`)
                srcs = [f for f in dbi_mod_files[mod_idx] if _is_source_path(f)]
                obj_stem = _file_stem_low(desc["mod_name"] or unit_short)
                named = [f for f in srcs if _file_stem_low(f) == obj_stem]
                if len(named) == 1:
                    u_entry["source_file"] = named[0]
                elif not named and len(srcs) == 1:
                    u_entry["source_file"] = srcs[0]

        # Parse Global Symbol Record Stream (S_PUB32 + S_GDATA32/S_LDATA32) to fill any public functions/globals
        if sym_rec_stream != 0xFFFF and sym_rec_stream < len(msf.stream_sizes):
            sraw = msf.read_stream(sym_rec_stream)
            for rectyp, pay in _iter_cv_records(sraw, start=0):
                if rectyp == S_PUB32 and len(pay) >= 11:
                    pub_flags, off_val, seg_val = struct.unpack_from("<IIH", pay, 0)
                    nm, _ = _read_cstr(pay, 10)
                    nm = nm.strip()
                    if not nm or seg_val == 0:
                        continue
                    va, sec_name, is_code = seg_off_to_va(seg_val, off_val)
                    owner_u = unit_for_mod(owner_mod_of(va))
                    is_fn = bool(pub_flags & 0x00000002) or bool(pub_flags & 0x00000001) or is_code
                    if is_fn:
                        if va not in fn_by_va:
                            fn_by_va[va] = {
                                "va": va,
                                "size": 0,
                                "raw_name": nm,
                                "unit": owner_u or sec_name or "public",
                                "section": sec_name,
                                "is_global": True,
                                "kept_by": "",
                            }
                        elif not fn_by_va[va]["raw_name"].startswith("?") and nm.startswith("?"):
                            # Keep decorated name as extra metadata when module proc gave plain name
                            fn_by_va[va]["decorated_hint"] = nm
                    elif va not in glob_by_va:
                        glob_by_va[va] = {
                            "va": va,
                            "raw_name": nm,
                            "section": sec_name,
                            "unit": owner_u or sec_name or "public",
                        }
                elif rectyp in _DATA_RECTYPS and len(pay) >= 11:
                    off_val, seg_val = struct.unpack_from("<IH", pay, 4)
                    nm, _ = _read_cstr(pay, 10)
                    nm = nm.strip()
                    if nm and seg_val > 0:
                        va, sec_name, is_code = seg_off_to_va(seg_val, off_val)
                        if not is_code and va not in glob_by_va:
                            owner_u = unit_for_mod(owner_mod_of(va))
                            glob_by_va[va] = {
                                "va": va,
                                "raw_name": nm,
                                "section": sec_name,
                                "unit": owner_u or sec_name or "data",
                            }

        # Recompute exact per-unit function counts & attach per-unit toolchain to functions
        for fn in fn_by_va.values():
            fn.pop("_is_owner", None)
            u_obj = units_map.get(fn["unit"])
            if u_obj is not None:
                u_obj["function_count"] += 1
                fn["toolchain"] = u_obj["toolchain"]
            else:
                fn["toolchain"] = def_tc

        dominant_tc = tc_votes.most_common(1)[0][0] if tc_votes else def_tc

        types_list: list[dict[str, Any]] = []
        if include_types:
            ptr_sz = 8 if arch in ("x64", "arm64") else 4
            types_list = read_pdb_types(msf, ptr_size=ptr_sz)

        units_ordered = [
            u for u in sorted(units_map.values(), key=lambda x: x["link_index"])
            if u["function_count"] > 0 or u["flags"] or u["defines"]
        ]

        return {
            "path": str(pdb_path),
            "machine": machine,
            "arch": arch,
            "default_toolchain": dominant_tc,
            "has_ipi": pdb_has_ipi,
            "image_base": base_va,
            "sections": sections,
            "functions": sorted(fn_by_va.values(), key=lambda r: r["va"]),
            "globals": sorted(glob_by_va.values(), key=lambda r: r["va"]),
            "units": units_ordered,
            "types": types_list,
        }
