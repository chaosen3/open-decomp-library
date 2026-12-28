"""Compiler toolchain registry and local auto-discovery (stdlib only).

Supports:
- Explicit JSON registry via `ODL_TOOLCHAINS` env var or `--toolchains path/to/toolchains.json`
- Automatic discovery of local MSVC installations (x64, x86, ARM) and PATH compilers (clang++, g++)
- Zero hardcoded user paths so the repository stays completely portable.
"""
from __future__ import annotations

import dataclasses
import functools
import json
import os
import pathlib
import platform
import re
import shutil
import struct
import subprocess
import sys
from typing import Any

from . import matching as matchm


@dataclasses.dataclass(frozen=True)
class Toolchain:
    id: str                         # e.g. 'x64/msvc-17.00', 'x86/msvc-2008-sp1', 'ppc/mwcc-2.4.7', 'mips/ido-5.3'
    driver: str                     # 'msvc' | 'gcc' | 'clang' | 'mwcc' | 'ido' | 'borland' | 'command'
    arch: str                       # 'x64' | 'x86' | 'arm' | 'arm64' | 'ppc' | 'mips'
    isa_pack: str                   # 'x64-msvc' | 'x86-msvc' | 'ppc-mwcc' | 'mips-ido' | 'base'
    compiler: str                   # executable path
    include_dirs: tuple[str, ...] = ()
    env: dict[str, str] = dataclasses.field(default_factory=dict)
    command_template: str = ""      # optional for driver='command'
    version: str = ""
    aliases: tuple[str, ...] = ()
    wrapper: tuple[str, ...] = ()   # optional prefix command, e.g. ['wibo'] or ['wine'] or ['wsl', '--']
    disassembler: str = ""          # optional objdump / llvm-objdump path for ELF object drivers (ido/mwcc/gcc/clang)
    parser: str = ""                # optional ASM parser override: 'msvc' | 'gnu' | 'mwcc' | 'objdump'
    extra_flags: tuple[str, ...] = ()  # always prepended compiler flags (e.g. '--target=x86_64-linux-gnu')
    private: bool = False           # keep any compiler to yourself, as `stays_local` does for Borland's

    @property
    def stays_local(self) -> bool:
        """Whether this compiler is not for other people's probes (see `matching.stays_local`)."""
        return self.private or any(matchm.stays_local(name, kind) for name in (self.id, *self.aliases) for kind in (self.driver, self.parser))

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id,
            "driver": self.driver,
            "arch": self.arch,
            "isa_pack": self.isa_pack,
            "compiler": self.compiler,
            "include_dirs": list(self.include_dirs),
            "version": self.version,
            "aliases": list(self.aliases),
        }
        if self.wrapper:
            d["wrapper"] = list(self.wrapper)
        if self.disassembler:
            d["disassembler"] = self.disassembler
        if self.parser:
            d["parser"] = self.parser
        if self.extra_flags:
            d["extra_flags"] = list(self.extra_flags)
        if self.stays_local:
            d["stays_local"] = True
        return d


def shareable(registry: dict[str, Toolchain]) -> dict[str, Toolchain]:
    """The compilers of a registry that may run other people's probes."""
    return {tid: tc for tid, tc in registry.items() if not tc.stays_local}


def _find_llvm(name: str) -> str:
    """A program of LLVM: on PATH, else where its installer for Windows puts it (it does not add that to PATH by itself)."""
    found = shutil.which(name)
    if not found and os.name == "nt" and os.environ.get("ProgramFiles"):
        found = shutil.which(name, path=str(pathlib.Path(os.environ["ProgramFiles"]) / "LLVM" / "bin"))
    return found or ""


#: Always given to Clang for 64-bit Windows, so that every machine makes the same code. Without the last three it would act as
#: the Visual C++ it finds installed, and use that one's headers. (Its own xmmintrin.h needs stdlib.h for _mm_malloc only.)
CLANG_WIN64_FLAGS = ("--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.33", "-nostdlibinc", "-D__MM_MALLOC_H")


@functools.lru_cache(maxsize=256)
def _version_line(*command: str) -> str:
    """What a compiler says about itself, in its first line."""
    try:
        p = subprocess.run([*command, "--version"], capture_output=True, text=True, errors="replace", timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return ((p.stdout or "") + (p.stderr or "")).strip().split("\n", 1)[0]


def is_clang(tc: Toolchain) -> bool:
    """Whether a compiler is Clang, also one that is called gcc: `gcc` on macOS, and that of llvm-mingw."""
    return tc.driver == "clang" or (tc.driver == "gcc" and "clang version" in _version_line(*tc.wrapper, tc.compiler))


def _probe_gnu_version(exe: str) -> str:
    """Capture a short compiler version string from `gcc --version` or `clang --version`."""
    first = _version_line(exe)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", first) or re.search(r"\)\s+(\d+(?:-[a-z0-9.]+)?)", first, re.I)
    return m.group(1) if m else first[:40]


def _probe_msvc_version(cl_path: pathlib.Path) -> tuple[str, str]:
    """Run `cl.exe` with no args to capture its version string and target arch banner."""
    try:
        p = subprocess.run(
            [str(cl_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        out = (p.stderr or "") + "\n" + (p.stdout or "")
        first = next((ln.strip() for ln in out.splitlines() if "Version" in ln), "")
        m = re.search(r"Version\s+(\d+\.\d+(?:\.\d+(?:\.\d+)?)?)\s+for\s+([A-Za-z0-9_/-]+)", first)
        if m:
            return m.group(1), m.group(2).lower()
        return first[:80], ""
    except OSError:
        return "", ""


def _file_build(path: pathlib.Path) -> str:
    """The version of a Windows program file as cl writes it (12.00.8966), from the file's version block."""
    try:
        data = path.read_bytes()
        at = data.index(b"\xbd\x04\xef\xfe")       # VS_FIXEDFILEINFO: signature, structure version, file version
        minor, major, _revision, build = struct.unpack_from("<4H", data, at + 8)
    except (OSError, ValueError, struct.error):
        return ""
    return f"{major}.{minor:02d}.{build}"


def _vc6_edition(cl_path: pathlib.Path) -> tuple[str, str]:
    """(edition, C2 version) of a Visual C++ 6.0, such as ("sp5", "12.00.8966"); "" for what the files do not say."""
    try:
        c2 = next(p for p in sorted(cl_path.parent.iterdir()) if p.name.lower() in ("c2.exe", "c2.dll"))
    except (OSError, StopIteration):
        return "", ""
    build = _file_build(c2)
    return matchm.VC6_EDITIONS.get(build.rpartition(".")[2], ""), build


def _with_vc6_edition(entry: dict[str, Any]) -> dict[str, Any] | None:
    """An entry of a toolchains file, with the build of its C2 in the version if it is a Visual C++ 6.0. None, and a
    message, if it goes by the name of another edition: its results would be stored under the wrong compiler."""
    edition, c2 = _vc6_edition(pathlib.Path(entry["compiler"]))
    if not (edition or c2.startswith("12.00.")):        # the C2 of the Processor Pack calls itself 13.00
        return entry
    cl = str(entry.get("version") or _file_build(pathlib.Path(entry["compiler"])) or "12.00")
    version = f"{cl.split(' (C2')[0]} (C2 {c2})"
    try:
        matchm.recorded_id(entry["id"], version)
    except ValueError as e:
        print(f"toolchains file: {entry['id']} is left out: {e}", file=sys.stderr)
        return None
    return {**entry, "version": version}


# Editions of Visual C++ 6.0 that gave the same code for every rule of the library. The first one found stands for the
# others of its line. The first line also answers to the plain names, which mean SP5.
_VC6_SAME = (("sp5", "sp6", "sp4"), ("rtm", "sp3"))


def _name_vc6(out: dict[str, Toolchain]) -> None:
    """Give the names of Visual C++ 6.0 that no compiler has yet to the one that stands for them."""
    taken = {n.lower() for tc in out.values() for n in (tc.id, *tc.aliases)}
    for line in _VC6_SAME:
        names = [f"x86/msvc-6.0-{e}" for e in line]
        ids = list(names)
        if line[0] == "sp5":
            ids.append("x86/msvc-12.00")        # an edition ODL does not know
            names = [*(names if any(n in out for n in names) else ()), "x86/msvc-6.0", "x86/vc6", "x86/msvc-12.00", "x86/msvc-12.00.8804"]
        tc = next((out[i] for i in ids if i in out), None)
        if tc:
            out[tc.id] = dataclasses.replace(tc, aliases=(*tc.aliases, *(n for n in names if n not in taken)))


def _probe_borland_version(cmd: list[str]) -> str:
    """The version `bcc32` prints when it is started without a file. Borland C++ 5.02 prints 5.2, and is called 5.02 here."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"Borland C\+\+ (\d+\.\d+(?:\.\d+)?)", (p.stdout or "") + (p.stderr or ""))
    return "" if not m else "5.02" if m.group(1) == "5.2" else m.group(1)


def _discover_borland_root(root: pathlib.Path, out: dict[str, Toolchain]) -> None:
    """Borland C++ in a folder laid out as on its disc: BIN and INCLUDE."""
    found = {p.name.lower(): p for p in root.iterdir()} if root.is_dir() else {}
    exe = next((p for p in found["bin"].iterdir() if p.name.lower() == "bcc32.exe"), None) if "bin" in found else None
    ver = _probe_borland_version([str(exe)]) if exe else ""
    if ver and f"x86/borland-{ver}" not in out:
        out[f"x86/borland-{ver}"] = Toolchain(
            id=f"x86/borland-{ver}", driver="borland", arch="x86", isa_pack="x86-borland", compiler=str(exe), version=ver,
            include_dirs=(str(found["include"]),) if "include" in found else (),
            aliases=("x86/borland-5.2", "x86/borland", "x86/bcc32") if ver == "5.02" else (),
        )


def _version_sort_key(name: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", name)]
    return tuple(nums) if nums else (0,)


def _winsdk10_include_dirs(sdk_root: pathlib.Path) -> list[str]:
    inc_base = sdk_root / "Include"
    if not inc_base.is_dir():
        return []
    pref_ver = os.environ.get("WINSDK_VERSION", "").strip()
    ver_dirs: list[pathlib.Path] = []
    if pref_ver and (inc_base / pref_ver).is_dir():
        ver_dirs.append(inc_base / pref_ver)
    else:
        ver_dirs = sorted(
            (d for d in inc_base.iterdir() if d.is_dir()),
            key=lambda d: _version_sort_key(d.name),
            reverse=True,
        )
    out: list[str] = []
    for vd in ver_dirs[:1]:
        for sub in ("ucrt", "shared", "um"):
            cand = vd / sub
            if cand.is_dir():
                out.append(str(cand))
    return out


def _vc_include_dirs(cl_path: pathlib.Path, *, include_ucrt: bool = False) -> tuple[str, ...]:
    """Find VC/include and adjacent SDK include dirs relative to a discovered cl.exe."""
    inc: list[str] = []
    cur = cl_path.parent
    for _ in range(6):
        for cand in (cur / "include", cur / "Include", cur / "VC" / "include", cur / "SDK" / "Include"):
            if cand.is_dir() and str(cand).lower() not in (i.lower() for i in inc):
                inc.append(str(cand))
        if cur.parent == cur:
            break
        cur = cur.parent
    if include_ucrt:
        # The C runtime headers of cl 19 come with the Windows 10 SDK. One SDK is taken: the one named by hand, one kept
        # beside the compiler, the one of a developer prompt, or the installed one (under "Program Files (x86)").
        env = [os.environ.get(k, "").strip() for k in ("WINSDK_ROOT", "WindowsSdkDir")]
        up = list(cl_path.parents)
        places = [*env[:1], *(p / "Windows Kits" / "10" for p in up), *env[1:], *(p / "Program Files (x86)" / "Windows Kits" / "10" for p in up)]
        for place in places:
            dirs = _winsdk10_include_dirs(pathlib.Path(place)) if str(place) else []
            if dirs:
                inc.extend(d for d in dirs if d not in inc)
                break
    return tuple(inc)


def _register_msvc_cl(
    cl: pathlib.Path,
    arch: str,
    isa_pack: str,
    out: dict[str, Toolchain],
    *,
    modern: bool = False,
) -> None:
    ver, banner_arch = _probe_msvc_version(cl)
    if not ver:
        # Skip compilers that fail to start in the current environment
        return
    parts = ver.split(".")
    major_minor = ".".join(parts[:2]) if len(parts) >= 2 else ver
    maj = int(parts[0]) if parts and parts[0].isdigit() else 0
    minor = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1
    eff_arch = (
        "x64" if ("x64" in banner_arch or "amd64" in banner_arch)
        else ("arm64" if "arm64" in banner_arch
              else ("x86" if ("80x86" in banner_arch or "x86" in banner_arch) else arch))
    )
    eff_isa = "x64-msvc" if eff_arch == "x64" else ("x86-msvc" if eff_arch == "x86" else isa_pack)
    tid = f"{eff_arch}/msvc-{major_minor}"
    aliases = [f"{eff_arch}/msvc-{ver}"]
    if tid == "x86/msvc-12.00":
        edition, c2 = _vc6_edition(cl)
        tid = f"x86/msvc-6.0-{edition}" if edition else tid
        ver += f" (C2 {c2})" if c2 else ""
        aliases = ["x86/vc6pp5"] if edition == "sp5pp" else []      # the other names: _name_vc6
    if tid in out:
        return
    if maj == 19:
        if minor == 0:
            aliases.extend([f"{eff_arch}/msvc-2015", f"{eff_arch}/vc14"])
        elif 10 <= minor <= 19:
            aliases.extend([f"{eff_arch}/msvc-2017", f"{eff_arch}/msvc-15.9", f"{eff_arch}/vc15"])
            if eff_arch == "x64":
                aliases.append("msvc-2017")
        elif 20 <= minor <= 29:
            aliases.extend([f"{eff_arch}/msvc-2019", f"{eff_arch}/msvc-16.11", f"{eff_arch}/vc16"])
            if eff_arch == "x64":
                aliases.append("msvc-2019")
        elif minor >= 30:
            aliases.extend([f"{eff_arch}/msvc-2022", f"{eff_arch}/vc17"])
            if eff_arch == "x64":
                aliases.append("msvc-2022")
    elif major_minor == "17.00":
        aliases.append(f"{eff_arch}/msvc-2012")
    elif major_minor == "15.00":
        aliases.extend([f"{eff_arch}/msvc-2008", f"{eff_arch}/msvc-2008-sp1"])
    elif major_minor == "14.00":
        aliases.append(f"{eff_arch}/msvc-2005")
    elif major_minor == "13.10":
        aliases.append(f"{eff_arch}/msvc-2003")
    dedup_aliases = tuple(dict.fromkeys(a for a in aliases if a != tid))
    out[tid] = Toolchain(
        id=tid,
        driver="msvc",
        arch=eff_arch,
        isa_pack=eff_isa,
        compiler=str(cl),
        include_dirs=_vc_include_dirs(cl, include_ucrt=(modern or maj >= 19)),
        version=ver,
        aliases=dedup_aliases,
    )


def _find_cl(cl: pathlib.Path) -> pathlib.Path | None:
    """`cl`, or the same file as CL.EXE: Visual C++ 6.0 has it in capitals, and Linux tells the two apart."""
    return next((p for p in (cl, cl.with_name("CL.EXE")) if p.is_file()), None)


def _discover_msvc_root(root: pathlib.Path, out: dict[str, Toolchain]) -> None:
    if not root.is_dir():
        return
    # Standard VC/bin layouts across Visual C++ 6.0, the VC 2003 Toolkit..VS2015
    candidates = [
        ("x64", "x64-msvc", "VC/bin/x86_amd64/cl.exe"),
        ("x64", "x64-msvc", "VC/bin/amd64/cl.exe"),
        ("x64", "x64-msvc", "VC/Bin/x86_x64/cl.exe"),
        ("x86", "x86-msvc", "VC/bin/cl.exe"),
        ("x86", "x86-msvc", "VC/Bin/cl.exe"),
        ("x86", "x86-msvc", "bin/cl.exe"),
        ("x86", "x86-msvc", "Bin/cl.exe"),
        ("x86", "x86-msvc", "VC98/bin/cl.exe"),
        ("x86", "x86-msvc", "VC98/Bin/cl.exe"),
        ("arm", "base", "VC/bin/x86_arm/cl.exe"),
    ]
    vc_bases = [root]
    for sub in (
        root / "Program Files" / "Microsoft Visual Studio 11.0",
        root / "Program Files (x86)" / "Microsoft Visual Studio 11.0",
        root / "Program Files" / "Microsoft Visual Studio 9.0",
        root / "Program Files (x86)" / "Microsoft Visual Studio 9.0",
        root / "Program Files" / "Microsoft Visual Studio 8",
    ):
        if sub.is_dir():
            vc_bases.append(sub)

    for base in vc_bases:
        for arch, isa_pack, rel in candidates:
            if cl := _find_cl(base / rel):
                _register_msvc_cl(cl, arch, isa_pack, out, modern=False)

    # Modern VS 2017/2019/2022+ layout: VC/Tools/MSVC/<14.xx.*>/bin/Host{x64,x86}/{x64,x86,arm64,arm}/cl.exe
    modern_toolsets: list[pathlib.Path] = []
    if (root / "bin" / "Hostx64").is_dir() or (root / "bin" / "Hostx86").is_dir():
        modern_toolsets.append(root)

    edition_roots: list[pathlib.Path] = [root]
    for ed in ("BuildTools", "Community", "Professional", "Enterprise"):
        cand = root / ed
        if cand.is_dir():
            edition_roots.append(cand)
    for yr in ("2017", "2019", "2022"):
        yr_dir = root / yr
        if yr_dir.is_dir():
            for ed in ("BuildTools", "Community", "Professional", "Enterprise"):
                cand = yr_dir / ed
                if cand.is_dir():
                    edition_roots.append(cand)

    for er in edition_roots:
        msvc_base = er / "VC" / "Tools" / "MSVC"
        if not msvc_base.is_dir():
            continue
        for ts_dir in sorted(
            (d for d in msvc_base.iterdir() if d.is_dir()),
            key=lambda d: _version_sort_key(d.name),
            reverse=True,
        ):
            if ts_dir not in modern_toolsets:
                modern_toolsets.append(ts_dir)

    modern_candidates = [
        ("x64", "x64-msvc", "bin/Hostx64/x64/cl.exe"),
        ("x64", "x64-msvc", "bin/Hostx86/x64/cl.exe"),
        ("x86", "x86-msvc", "bin/Hostx64/x86/cl.exe"),
        ("x86", "x86-msvc", "bin/Hostx86/x86/cl.exe"),
        ("arm64", "base", "bin/Hostx64/arm64/cl.exe"),
        ("arm64", "base", "bin/Hostx86/arm64/cl.exe"),
        ("arm", "base", "bin/Hostx64/arm/cl.exe"),
        ("arm", "base", "bin/Hostx86/arm/cl.exe"),
    ]
    for ts_dir in modern_toolsets:
        for arch, isa_pack, rel in modern_candidates:
            cl = ts_dir / rel
            if not cl.is_file():
                continue
            _register_msvc_cl(cl, arch, isa_pack, out, modern=True)


def load_config_file(path: str | pathlib.Path) -> dict[str, Toolchain]:
    raw = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    items = raw.get("toolchains", raw) if isinstance(raw, dict) else raw
    out: dict[str, Toolchain] = {}
    for entry in items:
        if entry["driver"] == "borland" and not entry.get("version"):
            entry = {**entry, "version": _probe_borland_version([*(entry.get("wrapper") or ()), entry["compiler"]])}
        if entry["driver"] == "msvc" and (entry.get("version") or "12.00").startswith("12.00") and matchm.compiler_id(entry["id"]).startswith("x86/msvc-"):
            entry = _with_vc6_edition(entry)
            if entry is None:
                continue
        tc = Toolchain(
            id=entry["id"],
            driver=entry["driver"],
            arch=entry.get("arch", "x64"),
            isa_pack=entry.get("isa_pack", "base"),
            compiler=entry["compiler"],
            include_dirs=tuple(entry.get("include_dirs") or ()),
            env=dict(entry.get("env") or {}),
            command_template=entry.get("command_template", ""),
            version=entry.get("version", ""),
            aliases=tuple(entry.get("aliases") or ()),
            wrapper=tuple(entry.get("wrapper") or ()),
            disassembler=entry.get("disassembler", ""),
            parser=entry.get("parser", ""),
            extra_flags=tuple(entry.get("extra_flags") or ()),
            private=bool(entry.get("private")),
        )
        out[tc.id] = tc
    return out


def discover_toolchains(config_path: str | pathlib.Path | None = None,
                        search_roots: list[str | pathlib.Path] | None = None) -> dict[str, Toolchain]:
    """Return {toolchain_id: Toolchain} from explicit config + local discovery."""
    out: dict[str, Toolchain] = {}

    cfg = config_path or os.environ.get("ODL_TOOLCHAINS", "").strip()
    if cfg and pathlib.Path(cfg).is_file():
        out.update(load_config_file(cfg))

    roots: list[pathlib.Path] = [pathlib.Path(r) for r in (search_roots or [])]
    env_roots = os.environ.get("ODL_MSVC_ROOTS", "").strip()
    if env_roots:
        for part in env_roots.split(os.pathsep):
            if part.strip():
                p = pathlib.Path(part.strip())
                if p not in roots:
                    roots.append(p)
    for env_key in ("VCToolsInstallDir", "VCINSTALLDIR"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            p = pathlib.Path(raw)
            if p.is_dir() and p not in roots:
                roots.append(p)
    for env_key, raw in sorted(os.environ.items()):
        if re.fullmatch(r"MSVC_[A-Z0-9_]+_ROOT", env_key) and raw.strip():
            p = pathlib.Path(raw.strip())
            if p.is_dir() and p not in roots:
                roots.append(p)

    # Walk CWD and up to 5 ancestor directories plus repo root/parent for conventional portable toolchain folders
    # (so running from subfolders such as work/<addr>/ still discovers project-root vs2012/ and toolchains/)
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    anchors: list[pathlib.Path] = []
    cur = pathlib.Path.cwd().resolve()
    for _ in range(6):
        if cur not in anchors:
            anchors.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for extra in (repo_root, repo_root.parent):
        if extra not in anchors:
            anchors.append(extra)
    for anchor in anchors:
        for folder in (
            "vs2022", "vs2019", "vs2017", "vs2015",
            "msvc-19.29", "msvc-19.16",
            "vs2012", "vs2008", "vc9sp1", "vs2005", "vs2003", "vc71tk",
            "toolchains/vs2019", "toolchains/vs2017",
            "toolchains/msvc-19.29", "toolchains/msvc-19.16",
            "toolchains/vc9sp1", "toolchains/vc71tk",
            *(f"{place}vc6{e}" for place in ("", "toolchains/") for e in ("", "pp5", "rtm", "sp3", "sp4", "sp5", "sp5pp", "sp6")),
            "ext/spore-decomp/work/toolchain/vc9sp1", "ext/spore-decomp/work/toolchain/vc71tk",
        ):
            cand = anchor / folder
            if cand.is_dir() and cand not in roots:
                roots.append(cand)
        # Conventional MWCC PPC, Xbox 360 Xenon MSVC & SGI IDO portable paths
        for tid, drv, arch, pack, rels, aliases in (
            (
                "ppc/mwcc-1.2.5n", "mwcc", "ppc", "ppc-mwcc",
                ("toolchains/mwcc-1.2.5n/mwcceppc.exe", "toolchains/mwcc-pack/GC/1.2.5n/mwcceppc.exe"),
                ("ppc/mwcc-2.3.3", "ppc/mwcc-gc-1.2.5n"),
            ),
            (
                "ppc/mwcc-2.4.7", "mwcc", "ppc", "ppc-mwcc",
                ("toolchains/mwcc-2.4.7/mwcceppc.exe", "toolchains/mwcc/mwcceppc.exe", "mwcc/mwcceppc.exe"),
                ("ppc/mwcc",),
            ),
            (
                "ppc/mwcc-wii-1.7", "mwcc", "ppc", "ppc-mwcc",
                ("toolchains/mwcc-wii-1.7/mwcceppc.exe", "toolchains/mwcc-pack/Wii/1.7/mwcceppc.exe"),
                ("ppc/mwcc-4.3", "ppc/mwcc-wii"),
            ),
            (
                "ppc/msvc-x360", "msvc", "ppc", "ppc-mwcc",
                ("toolchains/x360-16.00/cl.exe", "toolchains/mwcc-pack/X360/16.00.11886.00/cl.exe"),
                ("ppc/msvc-16.00", "x360/msvc-16.00", "ppc/xenon-msvc"),
            ),
            (
                "ppc/msvc-x360-14.00", "msvc", "ppc", "ppc-mwcc",
                ("toolchains/x360-14.00/cl.exe", "toolchains/mwcc-pack/X360/14.00.2110/cl.exe"),
                ("ppc/msvc-14.00", "x360/msvc-14.00"),
            ),
            (
                "mips/ido-5.3", "ido", "mips", "mips-ido",
                ("toolchains/ido-5.3/cc", "toolchains/ido-5.3/cc.exe", "ido-5.3/cc"),
                ("mips/ido",),
            ),
            (
                "mips/ido-6.2", "ido", "mips", "mips-ido",
                ("toolchains/ido-6.2/cc", "toolchains/ido-6.2/cc.exe", "ido-6.2/cc"),
                ("mips/ido-62", "n64/ido-6.2"),
            ),
            (
                "mips/ido-7.1", "ido", "mips", "mips-ido",
                ("toolchains/ido-7.1/cc", "toolchains/ido-7.1/cc.exe", "ido-7.1/cc"),
                ("mips/ido-71", "n64/ido-7.1"),
            ),
            (
                "arm/mwccarm", "mwcc", "arm", "arm-gcc",
                ("toolchains/mwccarm/mwccarm.exe", "mwccarm/mwccarm.exe"),
                ("arm/mwcc-nds",),
            ),
        ):
            if tid in out:
                continue
            for rel in rels:
                exe = anchor / rel
                if exe.is_file():
                    dis_path = ""
                    if arch == "ppc" and drv == "mwcc":
                        for drel in (
                            "toolchains/ppc-binutils/powerpc-eabi-objdump.exe",
                            "toolchains/ppc-binutils/powerpc-eabi-objdump",
                        ):
                            dp = anchor / drel
                            if dp.is_file():
                                dis_path = str(dp)
                                break
                    out[tid] = Toolchain(
                        id=tid, driver=drv, arch=arch, isa_pack=pack,
                        compiler=str(exe), version=tid.split("-")[-1], aliases=aliases,
                        disassembler=dis_path,
                    )
                    break

    for r in roots:
        _discover_msvc_root(r, out)
    _name_vc6(out)

    named = os.environ.get("BORLAND_ROOT", "").strip()
    for r in [*([pathlib.Path(named)] if named else []), *(a / "toolchains" / "borland-5.02" for a in anchors)]:
        _discover_borland_root(r, out)

    # Check PATH for cross-compilers and native GCC/Clang (works on both arm64 Pi 5 checker and x86_64 hosts)
    llvm_obj = _find_llvm("llvm-objdump")
    host_mach = platform.machine().lower()
    is_x64_host = host_mach in ("x86_64", "amd64")
    is_arm64_host = host_mach in ("aarch64", "arm64")
    # Clang without --target makes code for the system it runs on; x64/clang and aarch64/clang mean Linux
    is_linux = sys.platform.startswith("linux")

    gnu_specs = [
        ("arm/gcc", "gcc", "arm", "arm-gcc", ("arm-none-eabi-gcc",), ("arm-none-eabi-objdump",),
         ("arm/arm-none-eabi-gcc",), (), True),
        ("aarch64/gcc", "gcc", "arm64", "aarch64-gcc",
         ("aarch64-linux-gnu-gcc", "gcc") if is_arm64_host else ("aarch64-linux-gnu-gcc",),
         ("aarch64-linux-gnu-objdump", "objdump"),
         ("arm64/gcc", "switch/gcc"), (), False),
        ("aarch64/clang", "clang", "arm64", "aarch64-gcc", ("clang",),
         ("aarch64-linux-gnu-objdump", "objdump") if is_arm64_host else ("aarch64-linux-gnu-objdump",),
         ("arm64/clang", "switch/clang"),
         () if is_arm64_host and is_linux else ("--target=aarch64-linux-gnu",), True),
        ("mips/gcc", "gcc", "mips", "mips-gcc", ("mipsel-linux-gnu-gcc",), ("mipsel-linux-gnu-objdump",),
         ("mips/mipsel-gcc", "mips/ee-gcc", "mips/psyq"), (), True),
        ("ppc/gcc", "gcc", "ppc", "ppc-mwcc", ("powerpc-linux-gnu-gcc",), ("powerpc-linux-gnu-objdump",),
         ("ppc/powerpc-gcc", "ppc/linux-gcc"), (), False),
        ("x86/gcc", "gcc", "x86", "x86-msvc", ("i686-linux-gnu-gcc",), ("i686-linux-gnu-objdump",),
         ("x86/i686-gcc", "x86/linux-gcc"), (), False),
        ("sh4/gcc", "gcc", "sh4", "sh4-gcc", ("sh4-linux-gnu-gcc",), ("sh4-linux-gnu-objdump",),
         ("sh4/dreamcast-gcc", "sh/gcc"), (), False),
        ("m68k/gcc", "gcc", "m68k", "m68k-gcc", ("m68k-linux-gnu-gcc",), ("m68k-linux-gnu-objdump",),
         ("m68k/megadrive-gcc", "m68k/genesis-gcc"), (), False),
        ("x86/mingw-gcc", "gcc", "x86", "x86-msvc", ("i686-w64-mingw32-gcc",), ("i686-w64-mingw32-objdump",),
         ("x86/mingw", "x86/mingw-gcc-3x"), (), False),
        ("x64/gcc", "gcc", "x64", "x64-gcc",
         ("x86_64-linux-gnu-gcc", "gcc") if is_x64_host else ("x86_64-linux-gnu-gcc",),
         ("x86_64-linux-gnu-objdump", "objdump") if is_x64_host else ("x86_64-linux-gnu-objdump",),
         ("x64/linux-gcc", "host/gcc"), (), True),
        ("x64/clang", "clang", "x64", "x64-gcc", ("clang",),
         ("x86_64-linux-gnu-objdump", "objdump") if is_x64_host else ("x86_64-linux-gnu-objdump",),
         ("x64/llvm-clang", "host/clang"),
         () if is_x64_host and is_linux else ("--target=x86_64-linux-gnu",), True),
    ]
    for tid, driver, arch, pack, exes, dis_exes, aliases, xflags, prefer_llvm in gnu_specs:
        if tid in out:
            continue
        found = _find_llvm("clang") if driver == "clang" else next((shutil.which(e) for e in exes if shutil.which(e)), None)
        if not found or (driver == "gcc" and "clang version" in _version_line(found)):      # Clang under the name of gcc
            continue
        tgt_dis = next((shutil.which(d) for d in dis_exes if shutil.which(d)), "")
        dis = (llvm_obj or tgt_dis) if prefer_llvm else (tgt_dis or llvm_obj)
        out[tid] = Toolchain(
            id=tid,
            driver=driver,
            arch=arch,
            isa_pack=pack,
            compiler=found,
            version=_probe_gnu_version(found),
            aliases=aliases,
            disassembler=dis,
            parser="objdump" if dis else "gnu",
            extra_flags=xflags,
        )

    # The same Clang with another target. Its id says the version that was found, because its rules are about one version.
    clang = _find_llvm("clang")
    clang_version = _probe_gnu_version(clang) if clang else ""
    win_id = f"x64/clang-msvc-{clang_version}"
    # (Apple counts its versions in another way.) The rules are written for what llvm-objdump prints.
    if re.fullmatch(r"\d+(?:\.\d+)+", clang_version) and "Apple" not in _version_line(clang) and llvm_obj and win_id not in out:
        out[win_id] = Toolchain(
            id=win_id, driver="clang", arch="x64", isa_pack="x64-msvc", compiler=clang, version=clang_version,
            aliases=(f"x64/clang-{clang_version}-msvc", f"x64/clang-{clang_version}-win64", f"x64/clang-cl-{clang_version}"),
            disassembler=llvm_obj, parser="objdump", extra_flags=CLANG_WIN64_FLAGS,
        )

    agbcc_exe = shutil.which("agbcc")
    if agbcc_exe and "arm/agbcc" not in out:
        arm_dis = shutil.which("arm-none-eabi-objdump") or llvm_obj
        out["arm/agbcc"] = Toolchain(
            id="arm/agbcc",
            driver="agbcc",
            arch="arm",
            isa_pack="arm-gcc",
            compiler=agbcc_exe,
            version="agbcc-2.95",
            aliases=("arm/gba-agbcc", "gba/agbcc"),
            disassembler=arm_dis,
            parser="objdump" if arm_dis else "gnu",
        )

    old_agbcc_exe = shutil.which("old_agbcc")
    if old_agbcc_exe and "arm/old-agbcc" not in out:
        arm_dis = shutil.which("arm-none-eabi-objdump") or llvm_obj
        out["arm/old-agbcc"] = Toolchain(
            id="arm/old-agbcc",
            driver="agbcc",
            arch="arm",
            isa_pack="arm-gcc",
            compiler=old_agbcc_exe,
            version="old_agbcc-2.95",
            aliases=("arm/gba-old-agbcc", "gba/old-agbcc"),
            disassembler=arm_dis,
            parser="objdump" if arm_dis else "gnu",
        )

    for driver, exe, tid in (("clang", "clang++", "host/clang"), ("gcc", "g++", "host/gcc")):
        found = shutil.which(exe)
        if found and driver == "gcc" and "clang version" in _version_line(found):
            continue
        if found and tid not in out and not any(tid in tc.aliases for tc in out.values()):
            out[tid] = Toolchain(
                id=tid,
                driver=driver,
                arch="x64" if is_x64_host else host_mach,
                isa_pack="x64-gcc" if is_x64_host else "base",
                compiler=found,
                version=_probe_gnu_version(found),
            )

    return out


def resolve_toolchain(name: str, registry: dict[str, Toolchain]) -> Toolchain | None:
    """Resolve by exact ID first, then highest-version alias match (case-insensitive)."""
    low = (name or "").strip().lower()
    if not low:
        return None
    for tc in registry.values():
        if tc.id.lower() == low:
            return tc
    alias_hits = [tc for tc in registry.values() if any(a.lower() == low for a in tc.aliases)]
    if alias_hits:
        return max(alias_hits, key=lambda tc: _version_sort_key(tc.version))
    return None
