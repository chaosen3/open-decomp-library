"""Clean-room importers for seeding the Library and building read-only `facts.sqlite3`.

Includes:
- `seed_synthetic_probes`: imports verified synthetic probes from `probes/` into Layer 1 Sections
- `import_spore_names`: builds read-only `facts.sqlite3` from Spore `symbols/names.txt` (+ optional `objdiff.json`)
- `import_objdiff_report`: builds read-only `facts.sqlite3` from any `objdiff-cli report generate` JSON
"""
from __future__ import annotations

import json
import pathlib
import re
import sqlite3
import urllib.request
from typing import Any, Iterable

from . import facts as factsm, pdb_reader as pdbm, probe as probem, profiles as profm, store

# Flexible parser for symbols/names.txt formats:
#   0x00401230 cCreature::Update // Spore ModAPI
#   008d9990 Resource::DatabasePackedFile::Open # vt 18h
#   cCreature::Update = 0x00401230; // size:0x120 unit:game/Creature.obj
_ADDR_FIRST = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,16})\s+([^\s;/#]+)(.*)$")
_NAME_EQ_ADDR = re.compile(r"^([^\s=;/#]+)\s*=\s*(?:0x)?([0-9a-fA-F]{6,16})\s*;?(.*)$")
_KV_META = re.compile(r"\b(size|unit|toolchain|tier)\s*[:=]\s*([^\s;,]+)", re.I)


def seed_synthetic_probes(
    conn: sqlite3.Connection,
    profile: profm.ProjectProfile,
    probes_dir: str | pathlib.Path,
    actor: store.Actor,
) -> dict[str, int]:
    """Import clean-room synthetic probe JSONs as `measured` claims (idempotent by label `seed:<id>`)."""
    files = probem.load_probe_files(probes_dir)
    imported, skipped = 0, 0
    for p in files:
        doc = json.loads(p.read_text(encoding="utf-8"))
        probem.validate_probe_doc(doc)
        lbl = doc["id"][:48]
        existing = conn.execute(
            "SELECT claim_id FROM claim_labels WHERE team = 'seed' AND label = ?", (lbl,)
        ).fetchone()
        if existing:
            doc_pats = [str(x).strip() for x in (doc.get("patterns") or []) if str(x).strip()]
            if doc_pats:
                cur_row = conn.execute("SELECT patterns FROM claims WHERE id = ?", (existing["claim_id"],)).fetchone()
                if cur_row:
                    cur_pats = json.loads(cur_row["patterns"] or "[]")
                    merged = list(dict.fromkeys([*cur_pats, *doc_pats]))
                    if merged != cur_pats:
                        conn.execute("UPDATE claims SET patterns = ? WHERE id = ?", (json.dumps(merged), existing["claim_id"]))
            doc_tags = [str(x).strip() for x in (doc.get("tags") or []) if str(x).strip()]
            for tg in doc_tags:
                conn.execute("INSERT OR IGNORE INTO claim_tags(claim_id, tag) VALUES(?, ?)", (existing["claim_id"], tg))
            skipped += 1
            continue
        pr = dict(doc["probe"])
        pr["mode"] = "synthetic"
        body = (doc.get("body") or doc.get("notes") or "") + "\n\n" + ((pr.get("expect") or {}).get("summary") or "")
        store.post_claim(conn, profile, actor, {
            "title": doc["title"],
            "body": body.strip() or doc["title"],
            "kind": "measured",
            "isa": doc["isa"],
            "sections": doc.get("sections") or [pr["toolchain"]],
            "symptoms": doc.get("symptoms") or [],
            "patterns": doc.get("patterns") or [],
            "fix": doc.get("fix") or "",
            "tags": ["synthetic-probe", doc["isa"], *(doc.get("tags") or [])],
            "team": "seed",
            "labels": [lbl],
            "probe": pr,
        })
        imported += 1
    return {"imported": imported, "skipped": skipped, "total": len(files)}


def seed_roadmaps(
    conn: sqlite3.Connection,
    roadmaps_path: str | pathlib.Path,
    actor: store.Actor,
) -> dict[str, int]:
    """Import clean-room starter roadmaps JSON idempotently by case-insensitive title."""
    p = pathlib.Path(roadmaps_path)
    if not p.is_file():
        return {"imported": 0, "skipped": 0, "total": 0}
    raw = json.loads(p.read_text(encoding="utf-8"))
    items = raw.get("roadmaps") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("roadmaps seed JSON must be a list or {\"roadmaps\": [...]}")
    imported, skipped = 0, 0
    for rm in items:
        if not isinstance(rm, dict) or not rm.get("title"):
            continue
        title = str(rm["title"]).strip()
        exists = conn.execute(
            "SELECT id FROM roadmaps WHERE LOWER(TRIM(title)) = LOWER(TRIM(?)) LIMIT 1",
            (title,),
        ).fetchone()
        if exists:
            skipped += 1
            continue
        store.create_roadmap(conn, actor, rm)
        imported += 1
    return {"imported": imported, "skipped": skipped, "total": len(items)}


def sync_from_upstream(
    conn: sqlite3.Connection,
    profile: profm.ProjectProfile,
    upstream: str,
    actor: store.Actor,
    *,
    opener=None,
) -> dict[str, Any]:
    """Pull clean-room sections, claims, and roadmaps from an upstream ODL server (`/export/bundle.json`)
    or a local bundle JSON file (e.g. from a GitHub release/clone) without touching local keys, tried notes,
    or local `facts.sqlite3`."""
    src = (upstream or "").strip()
    if not src:
        raise ValueError("upstream URL or bundle file path is required")
    if src.startswith(("http://", "https://")):
        url = src if src.endswith(".json") else (src.rstrip("/") + "/export/bundle.json")
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "odl-sync/0.2"})
        fn = opener or urllib.request.urlopen
        with fn(req, timeout=30) as resp:
            bundle = json.loads(resp.read().decode("utf-8"))
        source_label = url
    else:
        p = pathlib.Path(src)
        bundle = json.loads(p.read_text(encoding="utf-8"))
        source_label = str(p)

    if not isinstance(bundle, dict) or bundle.get("schema") != "odl.bundle.v1":
        raise ValueError(f"unsupported sync bundle schema {bundle.get('schema') if isinstance(bundle, dict) else None!r}; expected 'odl.bundle.v1'")

    sec_added = 0
    for s in bundle.get("sections") or []:
        slug = str(s.get("slug") or "").strip().lower()
        if not slug:
            continue
        exists = conn.execute("SELECT 1 FROM sections WHERE slug = ?", (slug,)).fetchone()
        if exists:
            continue
        store.create_section(conn, actor, s)
        sec_added += 1

    c_imp, c_skip = 0, 0
    for c in bundle.get("claims") or []:
        if not isinstance(c, dict) or not c.get("title"):
            continue
        up_id = str(c.get("id") or "").strip()
        up_lbl = f"up-{up_id.lower()}" if up_id else ""
        title = str(c["title"]).strip()
        # Check idempotency via upstream:<up-id>, any seed label, or exact title match
        found = False
        if up_lbl:
            if conn.execute("SELECT 1 FROM claim_labels WHERE team = 'upstream' AND label = ?", (up_lbl,)).fetchone():
                found = True
        if not found:
            for lb in c.get("labels") or []:
                if isinstance(lb, dict) and lb.get("team") == "seed" and lb.get("label"):
                    if conn.execute("SELECT 1 FROM claim_labels WHERE team = 'seed' AND label = ?", (lb["label"],)).fetchone():
                        found = True
                        break
        if not found:
            if conn.execute("SELECT 1 FROM claims WHERE LOWER(TRIM(title)) = LOWER(TRIM(?)) LIMIT 1", (title,)).fetchone():
                found = True
        if found:
            c_skip += 1
            continue
        labels = [up_lbl] if up_lbl else []
        payload: dict[str, Any] = {
            "title": title,
            "body": c.get("body") or title,
            "kind": c.get("kind") or "inferred",
            "isa": c.get("isa") or c.get("isa_pack") or profile.default_isa,
            "sections": c.get("sections") or [],
            "tags": c.get("tags") or [],
            "symptoms": c.get("symptoms") or [],
            "patterns": c.get("patterns") or [],
            "fix": c.get("fix") or "",
            "size_band": c.get("size_band") or "",
            "team": "upstream",
            "labels": labels,
        }
        if c.get("probe"):
            payload["probe"] = c["probe"]
        store.post_claim(conn, profile, actor, payload)
        c_imp += 1

    rm_imp, rm_skip = 0, 0
    for rm in bundle.get("roadmaps") or []:
        if not isinstance(rm, dict) or not rm.get("title"):
            continue
        title = str(rm["title"]).strip()
        if conn.execute("SELECT 1 FROM roadmaps WHERE LOWER(TRIM(title)) = LOWER(TRIM(?)) LIMIT 1", (title,)).fetchone():
            rm_skip += 1
            continue
        store.create_roadmap(conn, actor, rm)
        rm_imp += 1

    return {
        "upstream": source_label,
        "exported_at": bundle.get("exported_at", ""),
        "sections_added": sec_added,
        "claims_imported": c_imp,
        "claims_skipped": c_skip,
        "roadmaps_imported": rm_imp,
        "roadmaps_skipped": rm_skip,
    }


def import_spore_names(
    names_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    profile: profm.ProjectProfile | None = None,
    objdiff_path: str | pathlib.Path | None = None,
    source_name: str = "spore-decomp/symbols/names.txt",
    credit: str = "NoahBPeterson/spore-decomp community symbols",
) -> dict[str, Any]:
    """Build a read-only `facts.sqlite3` from Spore `symbols/names.txt` (and optional `objdiff.json`)."""
    prof = profile or profm.load_profile("spore")
    functions: list[dict[str, Any]] = []
    units_seen: dict[str, dict[str, Any]] = {}

    for raw in pathlib.Path(names_path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        addr, name, tail = "", "", ""
        m = _ADDR_FIRST.match(line)
        if m:
            addr, name, tail = "0x" + m.group(1).lower(), m.group(2), m.group(3)
        else:
            m2 = _NAME_EQ_ADDR.match(line)
            if m2:
                name, addr, tail = m2.group(1), "0x" + m2.group(2).lower(), m2.group(3)
            else:
                continue

        kv = {k.lower(): v for k, v in _KV_META.findall(tail)}
        unit = kv.get("unit", "")
        tc = kv.get("toolchain") or prof.suggest_toolchain(unit or name)
        sz = int(kv["size"], 0) if "size" in kv else None
        tier = kv.get("tier", "high").lower()
        if tier not in ("high", "medium", "low"):
            tier = "high"

        functions.append({
            "target_ref": addr,
            "address": addr,
            "size": sz,
            "name": name,
            "unit": unit,
            "toolchain": tc,
            "tier": tier,
            "source": source_name,
            "cite": f"// @ {addr.lower()} ({source_name})",
        })
        if unit:
            u = units_seen.setdefault(unit, {"unit": unit, "toolchain": tc, "flags": [prof.flag_variants.get("default", "")], "function_count": 0})
            u["function_count"] += 1

    if objdiff_path and pathlib.Path(objdiff_path).is_file():
        od = json.loads(pathlib.Path(objdiff_path).read_text(encoding="utf-8"))
        for obj in od.get("objects") or []:
            uname = str(obj.get("name") or "")
            if uname:
                tc = prof.suggest_toolchain(uname)
                u = units_seen.setdefault(uname, {"unit": uname, "toolchain": tc, "flags": [], "function_count": 0})
                if obj.get("source_path"):
                    u["source_file"] = obj["source_path"]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={"source": source_name, "credit": credit, "profile": prof.id},
        functions=functions,
        units=list(units_seen.values()),
    )


def import_objdiff_report(
    report_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "objdiff-project",
    toolchain: str = "",
) -> dict[str, Any]:
    """Build a read-only `facts.sqlite3` from an `objdiff-cli report generate` JSON file."""
    data = json.loads(pathlib.Path(report_path).read_text(encoding="utf-8"))
    functions: list[dict[str, Any]] = []
    units: list[dict[str, Any]] = []

    for unit in data.get("units") or []:
        uname = str(unit.get("name") or "")
        fns = unit.get("functions") or []
        units.append({
            "unit": uname,
            "source_file": str((unit.get("metadata") or {}).get("source_path") or ""),
            "toolchain": toolchain,
            "function_count": len(fns),
        })
        for f in fns:
            fname = str(f.get("name") or "")
            addr = f.get("address")
            if isinstance(addr, int) and addr > 0:
                tref = f"0x{addr:08x}"
            elif isinstance(addr, str) and addr.startswith("0x"):
                tref = addr.lower()
            else:
                tref = f"unit:{uname}::{fname}"
            functions.append({
                "target_ref": tref,
                "address": tref if tref.startswith("0x") else "",
                "size": f.get("size"),
                "name": fname,
                "unit": uname,
                "toolchain": toolchain,
                "tier": "high",
                "source": f"{project_name}/objdiff-report",
                "cite": f"// src: {project_name} {tref}",
            })

    return factsm.build_facts_db(
        dest_facts_db,
        meta={"source": f"{project_name}/objdiff-report", "credit": project_name},
        functions=functions,
        units=units,
    )


def _bisect_module(runs: list[tuple[int, str]], addr_int: int) -> str:
    if not runs:
        return ""
    lo, hi = 0, len(runs) - 1
    ans = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        if runs[mid][0] <= addr_int:
            ans = runs[mid][1]
            lo = mid + 1
        else:
            hi = mid - 1
    return ans


def _in_ranges(ranges: list[tuple[int, int]], addr_int: int) -> bool:
    return any(lo <= addr_int <= hi for lo, hi in ranges)


def import_spore_repo(
    repo_dir: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    profile: profm.ProjectProfile | None = None,
) -> dict[str, Any]:
    """Import factual symbol tables (names, Havok, CRT/libs, PDB matches, globals, module runs)
    from a local read-only checkout of `NoahBPeterson/spore-decomp` into read-only `facts.sqlite3`.
    Never imports source code or binary bytes — purely address-to-symbol/module/toolchain metadata."""
    root = pathlib.Path(repo_dir)
    sym_dir = root / "symbols"
    if not sym_dir.is_dir():
        raise FileNotFoundError(f"symbols/ directory not found under {root}")
    prof = profile or profm.load_profile("spore")

    # 1. Load module address-run map (tools/site/modules.json)
    mod_runs: list[tuple[int, str]] = []
    mod_path = root / "tools" / "site" / "modules.json"
    if mod_path.is_file():
        md = json.loads(mod_path.read_text(encoding="utf-8"))
        mnames = md.get("modules") or []
        for addr_hex, idx in md.get("runs") or []:
            try:
                mname = mnames[int(idx)] if 0 <= int(idx) < len(mnames) else ""
                mod_runs.append((int(str(addr_hex), 16), mname))
            except (ValueError, TypeError):
                continue
        mod_runs.sort(key=lambda x: x[0])

    # 2. Load RenderWare 4 core LTCG address ranges
    rw4_ranges: list[tuple[int, int]] = []
    rw_path = sym_dir / "renderware4_core.txt"
    if rw_path.is_file():
        for ln in rw_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.split("#", 1)[0].strip()
            parts = s.split()
            if len(parts) == 2:
                try:
                    rw4_ranges.append((int(parts[0], 16), int(parts[1], 16)))
                except ValueError:
                    pass

    by_addr: dict[str, dict[str, Any]] = {}
    units_seen: dict[str, dict[str, Any]] = {}

    def route_tc_flags(addr_int: int, mod: str, name: str, hint_tc: str = "") -> tuple[str, list[str]]:
        if hint_tc:
            tc = hint_tc
        elif mod == "Havok" or "hk" in name[:4].lower() and "@hk" in name:
            tc = "x86/msvc-2003"
        elif _in_ranges(rw4_ranges, addr_int):
            tc = "x86/msvc-2003"
        else:
            tc = prof.suggest_toolchain(f"{mod}/{name}") or "x86/msvc-2008-sp1"
        if _in_ranges(rw4_ranges, addr_int):
            flags = ["/vc71 /O2 /GL /LTCG (RenderWare 4 core)"]
        elif tc == "x86/msvc-2003":
            flags = [prof.flag_variants.get("havok_2003", "/O2 /GS- /Oy /GR- /fp:fast")]
        else:
            flags = [prof.flag_variants.get("default", "/O2 /GS- /Oy /GR- /fp:fast")]
        return tc, flags

    def add_fn(addr_hex: str, name: str, *, tier: str, source: str, hint_tc: str = "", decorated: str = "") -> None:
        m = re.match(r"^(?:0x)?([0-9a-fA-F]{6,16})$", addr_hex.strip())
        if not m or not name.strip():
            return
        addr_int = int(m.group(1), 16)
        tref = f"0x{addr_int:08x}"
        if tref in by_addr:
            return
        mod = _bisect_module(mod_runs, addr_int)
        if mod == "Not yet attributed":
            mod = ""
        tc, flags = route_tc_flags(addr_int, mod, name, hint_tc=hint_tc)
        unit = mod or (source.split("/")[-1].replace(".txt", "").replace(".json", ""))
        by_addr[tref] = {
            "target_ref": tref,
            "address": tref,
            "name": name.strip(),
            "decorated": decorated,
            "unit": unit,
            "module": mod,
            "toolchain": tc,
            "tier": tier,
            "source": source,
            "cite": f"// @ {tref} ({source})",
        }
        u = units_seen.setdefault(unit, {"unit": unit, "module": mod, "toolchain": tc, "flags": flags, "function_count": 0})
        u["function_count"] += 1

    # Priority order: hand-verified names -> havok identical-code -> src/game names -> lib names -> dev-PDB matches
    def read_txt(fname: str, *, tier: str, hint_tc: str = "", is_decorated: bool = False) -> None:
        fp = sym_dir / fname
        if not fp.is_file():
            return
        for raw in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            nm = parts[1].strip()
            add_fn(parts[0], nm, tier=tier, source=f"spore-decomp/symbols/{fname}", hint_tc=hint_tc, decorated=nm if is_decorated else "")

    read_txt("names.txt", tier="high")
    read_txt("havok_names.txt", tier="high", hint_tc="x86/msvc-2003", is_decorated=True)
    read_txt("source_names.txt", tier="high", is_decorated=True)
    read_txt("lib_names.txt", tier="high", hint_tc="x86/msvc-2008-sp1")

    pdb_path = sym_dir / "pdb_names.json"
    if pdb_path.is_file():
        pdata = json.loads(pdb_path.read_text(encoding="utf-8"))
        if isinstance(pdata, dict):
            for addr_hex, info in pdata.items():
                if not isinstance(info, dict):
                    continue
                nm = str(info.get("name") or "").strip()
                how = str(info.get("how") or "")
                tier = "high" if how in ("object-scoped", "exact", "identical-code") else "medium"
                add_fn(addr_hex, nm, tier=tier, source="spore-decomp/symbols/pdb_names.json")

    # Globals from symbols/pdb_globals.json
    globals_out: list[dict[str, Any]] = []
    gpath = sym_dir / "pdb_globals.json"
    if gpath.is_file():
        gdata = json.loads(gpath.read_text(encoding="utf-8"))
        if isinstance(gdata, dict):
            for addr_hex, info in gdata.items():
                if not isinstance(info, dict) or not info.get("name"):
                    continue
                m = re.match(r"^(?:0x)?([0-9a-fA-F]{6,16})$", addr_hex.strip())
                if not m:
                    continue
                tref = f"0x{int(m.group(1), 16):08x}"
                votes = int(info.get("votes") or 1)
                globals_out.append({
                    "target_ref": tref,
                    "name": str(info["name"]).strip(),
                    "tier": "high" if votes >= 3 else "medium",
                    "source": "spore-decomp/symbols/pdb_globals.json",
                })

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": "NoahBPeterson/spore-decomp",
            "credit": "NoahBPeterson/spore-decomp community symbol maps (read-only metadata)",
            "profile": prof.id,
        },
        functions=list(by_addr.values()),
        units=list(units_seen.values()),
        globals_=globals_out,
    )


# ---------------------------------------------------------------------------- Roadmap Progress Sync (Clean-Room Markers / objdiff)

_AT_ADDR_RE = re.compile(r"//\s*@\s*(0x[0-9a-fA-F]{6,16})\b")


def plan_roadmap_sync(matched: Iterable[str], roadmaps: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Work out, per roadmap, which of its own targets a scan found matched and which of those still need marking.

    A repo scan can hold tens of thousands of addresses; a roadmap lists a handful. Only the overlap is worth
    sending to a server, and it is all a preview needs. `roadmaps` are `get_roadmap` results (with `targets`).
    """
    want: set[str] = set()
    for t in matched:
        try:
            want.add(store.norm_target(t))
        except store.StoreError:
            continue
    plan: list[dict[str, Any]] = []
    for rm in roadmaps:
        targets = rm.get("targets") or []
        hit = [t for t in targets if str(t.get("target") or t.get("target_ref") or "") in want]
        plan.append({
            "roadmap_id": str(rm.get("id") or ""),
            "title": str(rm.get("title") or ""),
            "targets": len(targets),
            "matched_before": sum(1 for t in targets if t.get("state") == "matched"),
            "matched_in_source": len(hit),
            "to_update": sorted(str(t.get("target") or t.get("target_ref")) for t in hit if t.get("state") != "matched"),
        })
    return plan


def scan_matched_targets(source_path: str | pathlib.Path) -> list[str]:
    """Scan a decomp repo `src/` tree for `// @ 0x...` matched-function markers OR an objdiff JSON report.

    Clean-room by design: reads only address/symbol match markers — never stores or copies source code.
    """
    p = pathlib.Path(source_path)
    matched: set[str] = set()
    if p.is_file():
        data = json.loads(p.read_text(encoding="utf-8"))
        for u in data.get("units") or []:
            uname = str(u.get("name") or "")
            for fn in u.get("functions") or []:
                pct = float(fn.get("fuzzy_match_percent") or 0.0)
                if pct < 99.999:
                    continue
                addr = fn.get("virtual_address") or fn.get("address")
                if isinstance(addr, int) and addr > 0:
                    matched.add(f"0x{addr:08x}")
                elif isinstance(addr, str) and addr.strip():
                    try:
                        matched.add(store.norm_target(addr))
                    except store.StoreError:
                        pass
                nm = str(fn.get("name") or "").strip()
                if nm and uname:
                    matched.add(f"unit:{uname}::{nm}")
        return sorted(matched)

    if p.is_dir():
        scan_root = (p / "src") if (p / "src").is_dir() else p
        for ext in ("*.cpp", "*.c", "*.cc", "*.cxx"):
            for fp in scan_root.rglob(ext):
                try:
                    txt = fp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for m in _AT_ADDR_RE.finditer(txt):
                    try:
                        matched.add(store.norm_target(m.group(1)))
                    except store.StoreError:
                        pass
        return sorted(matched)

    raise FileNotFoundError(f"roadmap progress source not found: {source_path}")


# ---------------------------------------------------------------------------- CC0 units.json & Generic Linker .map Facts Importers

_COMPILER_SLUG_MAP = {
    "vs2003": "x86/msvc-2003",
    "vc71": "x86/msvc-2003",
    "vs2005": "x86/msvc-2005",
    "vc8": "x86/msvc-2005",
    "vs2008": "x86/msvc-2008-sp1",
    "vc9": "x86/msvc-2008-sp1",
    "vs2012": "x64/msvc-17.00",
    "vc11": "x64/msvc-17.00",
    "mwcc": "ppc/mwcc-2.4.7",
    "ido": "mips/ido-5.3",
}


def import_units_json(
    units_json_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "f3decomp",
    default_toolchain: str = "",
    credit: str = "",
) -> dict[str, Any]:
    """Import CC0 `build/units.json` (used by f3_decomp / fnv_decomp) into a read-only `facts.sqlite3`."""
    p = pathlib.Path(units_json_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    raw_units = data.get("units") if isinstance(data, dict) else data
    if isinstance(raw_units, dict):
        unit_items = [{"source": k, **(v if isinstance(v, dict) else {})} for k, v in raw_units.items()]
    elif isinstance(raw_units, list):
        unit_items = raw_units
    else:
        raise ValueError("units.json missing 'units' list or mapping")

    fns: list[dict[str, Any]] = []
    units_out: list[dict[str, Any]] = []
    seen_addr: set[str] = set()

    for u in unit_items:
        if not isinstance(u, dict):
            continue
        src_name = str(u.get("source") or u.get("unit") or u.get("name") or "unknown").strip()
        comp_raw = str(u.get("compiler") or "").strip().lower()
        tc = _COMPILER_SLUG_MAP.get(comp_raw, default_toolchain or comp_raw)
        fl = u.get("flags") or []
        flags_list = [str(x) for x in fl] if isinstance(fl, list) else str(fl).split()
        mod = src_name.split("/")[1] if src_name.startswith("src/") and "/" in src_name[4:] else src_name.split("/")[0]
        u_fns = u.get("functions") or []
        units_out.append({
            "unit": src_name,
            "module": mod,
            "toolchain": tc,
            "flags": flags_list,
            "function_count": len(u_fns),
        })
        for fn in u_fns:
            if not isinstance(fn, dict):
                continue
            addr_raw = str(fn.get("address") or "").strip()
            if not addr_raw:
                continue
            try:
                tref = store.norm_target(addr_raw)
            except store.StoreError:
                continue
            if tref in seen_addr:
                continue
            seen_addr.add(tref)
            sym = str(fn.get("symbol") or fn.get("name") or f"sub_{tref[2:]}").strip()
            sz = int(fn.get("size") or 0)
            fns.append({
                "target_ref": tref,
                "address": tref,
                "size": max(0, sz),
                "name": sym,
                "decorated": sym if sym.startswith("?") else "",
                "unit": src_name,
                "module": mod,
                "toolchain": tc,
                "tier": "high",
                "source": f"{project_name}/build/units.json",
                "cite": f"// src: {project_name} {tref}",
            })

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": f"{project_name}/build/units.json",
            "credit": credit or f"{project_name} (CC0 build/units.json metadata)",
            "profile": project_name,
        },
        functions=fns,
        units=units_out,
    )


_MSVC_MAP_ROW = re.compile(
    r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+[fi]\s+(?:i\s+)?(\S+)"
)
_MWLD_MAP_ROW = re.compile(
    r"^\s*([0-9a-fA-F]{8})\s+([0-9a-fA-F]{6,8})\s+([0-9a-fA-F]{8})\s+\d+\s+(\S+)\s+(\S+)"
)
_GNULD_MAP_ROW = re.compile(
    r"^\s+0x([0-9a-fA-F]{6,16})\s+([A-Za-z_.$?][A-Za-z0-9_.$@?~<>:]*)\s*$"
)


def import_linker_map(
    map_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "project",
    toolchain: str = "",
    credit: str = "",
) -> dict[str, Any]:
    """Import an MSVC, CodeWarrior (`mwld`), or GNU `ld` linker `.map` file into read-only `facts.sqlite3`."""
    p = pathlib.Path(map_path)
    fns: list[dict[str, Any]] = []
    units_seen: dict[str, dict[str, Any]] = {}
    seen_addr: set[str] = set()
    cur_unit = ""

    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _MSVC_MAP_ROW.match(raw)
        if m:
            sym, hex_va, unit = m.group(1), m.group(2), m.group(3)
            tref = f"0x{int(hex_va, 16):08x}"
            sz = 0
        else:
            m2 = _MWLD_MAP_ROW.match(raw)
            if m2:
                sz = int(m2.group(2), 16)
                tref = f"0x{int(m2.group(3), 16):08x}"
                sym, unit = m2.group(4), m2.group(5)
            else:
                # Track GNU ld current section/object line
                s = raw.strip()
                if s.endswith(".o") or s.endswith(".obj") or ".a(" in s:
                    cur_unit = s.split()[-1]
                m3 = _GNULD_MAP_ROW.match(raw)
                if not m3:
                    continue
                tref = f"0x{int(m3.group(1), 16):08x}"
                sym, unit, sz = m3.group(2), cur_unit or "linker.map", 0

        if tref in seen_addr:
            continue
        seen_addr.add(tref)
        clean_name, cls = _msvc_clean_name(sym) if sym.startswith("?") else (sym, "")
        if not clean_name:
            clean_name = sym
        fns.append({
            "target_ref": tref,
            "address": tref,
            "size": sz,
            "name": clean_name,
            "decorated": sym if sym.startswith("?") else "",
            "unit": unit,
            "module": unit.split(":")[0] if ":" in unit else unit.split("/")[0],
            "toolchain": toolchain,
            "class_name": cls,
            "tier": "high",
            "source": p.name,
            "cite": f"// src: {project_name} {tref}",
        })
        u = units_seen.setdefault(unit, {"unit": unit, "module": unit.split("/")[0], "toolchain": toolchain, "flags": "", "function_count": 0})
        u["function_count"] += 1

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": p.name,
            "credit": credit or f"{project_name} linker .map symbol index",
            "profile": project_name,
        },
        functions=fns,
        units=list(units_seen.values()),
    )


# ---------------------------------------------------------------------------- Read-Only f4decomp board/ Clean-Room Distiller

_F4_TAG_TO_SECTION = {
    "havok": "mw/havok",
    "gamebryo": "mw/gamebryo",
    "scaleform": "mw/scaleform",
    "umbra": "mw/umbra",
    "dinkumware": "mw/dinkumware",
    "stl": "mw/dinkumware",
}


def distill_f4board_db(
    board_db_path: str | pathlib.Path,
    dest_bundle_json: str | pathlib.Path,
    *,
    statuses: tuple[str, ...] = ("confirmed", "proposed"),
    toolchain_slug: str = "x64/msvc-17.00",
    isa_pack: str = "x64-msvc",
) -> dict[str, Any]:
    """Read-only clean-room distiller from a legacy `f4decomp/board` SQLite DB -> `odl.bundle.v1` JSON.

    Opens the source SQLite database strictly in read-only URI mode (`mode=ro`), filters every claim
    through `odl.guard.check_content`, drops any game-address-bound project probes or guarded hits,
    and preserves clean-room prose, symptoms, tags, and anonymized applied match counts.
    """
    import sqlite3 as _sq
    from . import guard as guardm, isa as isam

    src_p = pathlib.Path(board_db_path).resolve()
    if not src_p.is_file():
        raise FileNotFoundError(f"board SQLite not found: {src_p}")
    uri = src_p.as_uri() + "?mode=ro"
    conn = _sq.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = _sq.Row
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "claims" not in tables:
            raise ValueError("source SQLite has no 'claims' table")
        has_tags = "claim_tags" in tables
        has_applied = "applied_records" in tables
        has_dupes = "claim_duplicates" in tables
        ph = ",".join("?" for _ in statuses)
        rows = conn.execute(f"SELECT * FROM claims WHERE status IN ({ph}) ORDER BY seq ASC", statuses).fetchall()

        pack = isam.load_pack(isa_pack)
        valid_syms = set(pack.symptom_ids)
        distilled: list[dict[str, Any]] = []
        skipped_guard = 0
        skipped_dupe = 0

        for r in rows:
            cid = str(r["id"])
            if has_dupes:
                if conn.execute("SELECT 1 FROM claim_duplicates WHERE claim_id = ?", (cid,)).fetchone():
                    skipped_dupe += 1
                    continue
            title = str(r["title"] or "").strip()
            body = str(r["body"] or "").strip()
            fix = str(r["fix"] or "").strip()
            if not title or not body:
                continue
            # Mandatory clean-room & secret guard (never leaks game bytes, listings, or secrets)
            try:
                guardm.check_content(title, "title")
                guardm.check_content(body, "body")
                guardm.check_content(fix, "fix")
            except guardm.GuardRefusal:
                skipped_guard += 1
                continue

            tags: list[str] = []
            if has_tags:
                tags = [str(t[0]).lower() for t in conn.execute("SELECT tag FROM claim_tags WHERE claim_id = ?", (cid,)).fetchall()]
            raw_syms = json.loads(r["symptoms"] or "[]") if r["symptoms"] else []
            syms = [s for s in raw_syms if isinstance(s, str) and s in valid_syms]
            secs = [toolchain_slug, "x64/msvc"]
            for tg in tags:
                mapped = _F4_TAG_TO_SECTION.get(tg)
                if mapped and mapped not in secs:
                    secs.append(mapped)

            applied_counts = {"matched": 0, "missed": 0, "partial": 0}
            if has_applied:
                ar_cols = {c[1] for c in conn.execute("PRAGMA table_info(applied_records)").fetchall()}
                col = "verdict" if "verdict" in ar_cols else ("outcome" if "outcome" in ar_cols else "")
                if col:
                    vmap = {
                        "match": "matched", "matched": "matched",
                        "closer": "partial", "partial": "partial",
                        "no effect": "missed", "missed": "missed",
                    }
                    for ar in conn.execute(f"SELECT {col} AS v, COUNT(*) AS n FROM applied_records WHERE claim_id = ? GROUP BY {col}", (cid,)).fetchall():
                        key = vmap.get(str(ar["v"] or "").strip().lower())
                        if key:
                            applied_counts[key] += int(ar["n"] or 0)

            raw_kind = str(r["kind"] or "inferred")
            # Distilled legacy claims drop game-address-bound probes, so measured claims downgrade cleanly to inferred
            # until re-verified with a clean-room synthetic probe.
            dist_kind = "inferred" if raw_kind == "measured" else raw_kind
            distilled.append({
                "id": cid,
                "title": title,
                "body": body,
                "kind": dist_kind,
                "isa_pack": isa_pack,
                "status": str(r["status"] or "proposed"),
                "fix": fix,
                "size_band": str(r["size_band"] or ""),
                "symptoms": syms,
                "patterns": [],
                "sections": secs,
                "tags": tags + ["f4decomp-distilled"],
                "provenance": {
                    "source": "f4decomp-board",
                    "orig_id": cid,
                    "orig_kind": raw_kind,
                    "orig_status": str(r["status"]),
                    "applied_counts": applied_counts,
                },
            })
    finally:
        conn.close()

    bundle = {
        "schema": "odl.bundle.v1",
        "exported_at": store.utc_now(),
        "profile": "f4decomp",
        "sections": [],
        "claims": distilled,
        "roadmaps": [],
    }
    out_p = pathlib.Path(dest_bundle_json)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(bundle, indent=2), encoding="utf-8", newline="\n")
    return {
        "ok": True,
        "out": str(out_p),
        "distilled": len(distilled),
        "skipped_guard": skipped_guard,
        "skipped_duplicates": skipped_dupe,
    }


def _msvc_clean_name(sym: str) -> tuple[str, str]:
    """Extract a readable (name, class_name) from an MSVC decorated symbol without external tools."""
    s = (sym or "").strip()
    if not s.startswith("?"):
        return s, ""
    if s.startswith("??_7"):
        # vftable: ??_7Class@NS@@6B@
        head = s[4:].split("@@", 1)[0]
        parts = [p for p in head.split("@") if p and not p.startswith("?")]
        cls = "::".join(reversed(parts)) if parts else s
        return f"{cls}::`vftable'", cls
    if s.startswith("??0") or s.startswith("??1"):
        is_dtor = s.startswith("??1")
        head = s[3:].split("@@", 1)[0]
        parts = [p for p in head.split("@") if p and not p.startswith("?")]
        if parts:
            cls = "::".join(reversed(parts))
            leaf = parts[0]
            return (f"{cls}::~{leaf}" if is_dtor else f"{cls}::{leaf}"), cls
        return s, ""
    head = s[1:].split("@@", 1)[0]
    raw_parts = head.split("@")
    clean: list[str] = []
    for p in raw_parts:
        if not p:
            continue
        if p.startswith("?$"):
            p = p[2:]
        elif p.startswith("?A0x"):
            p = "(anon)"
        elif p.startswith("?"):
            continue
        clean.append(p)
    if len(clean) >= 2:
        fn = clean[0]
        cls = "::".join(reversed(clean[1:]))
        return f"{cls}::{fn}", cls
    if clean:
        return clean[0], ""
    return s, ""


def import_f4_index(
    index_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    symbols_path: str | pathlib.Path = "",
    unit_sets_path: str | pathlib.Path = "",
    project_name: str = "f4decomp",
    toolchain: str = "x64/msvc-17.00",
    credit: str = "",
) -> dict[str, Any]:
    """Import Fallout 4's clean-room `function_index.json` + optional `f4decomp_symbols.json` + `pdb_unit_sets.json`."""
    import bisect

    idx_p = pathlib.Path(index_path)
    idx_doc = json.loads(idx_p.read_text(encoding="utf-8"))
    raw_fns = idx_doc.get("functions") if isinstance(idx_doc, dict) else idx_doc
    if not isinstance(raw_fns, list):
        raise ValueError("function_index.json must contain a 'functions' list")

    # Optional address -> decorated symbol map (names and addresses only)
    addr_to_sym: dict[int, str] = {}
    all_syms: dict[int, list[str]] = {}
    if symbols_path and pathlib.Path(symbols_path).is_file():
        sym_doc = json.loads(pathlib.Path(symbols_path).read_text(encoding="utf-8"))
        sym_map = sym_doc.get("symbols") if isinstance(sym_doc, dict) else sym_doc
        if isinstance(sym_map, dict):
            for name, addr_s in sym_map.items():
                try:
                    ai = int(str(addr_s), 16)
                except ValueError:
                    continue
                all_syms.setdefault(ai, []).append(str(name))
                # Prefer non-vftable, non-import names as primary function symbol
                if ai not in addr_to_sym or (
                    addr_to_sym[ai].startswith(("??_7", "__imp_", "??_R"))
                    and not str(name).startswith(("??_7", "__imp_", "??_R"))
                ):
                    addr_to_sym[ai] = str(name)

    # Optional proven per-unit MSVC flag runs: [[first_hex, last_hex, set_idx], ...]
    flag_sets: list[list[str]] = []
    run_starts: list[int] = []
    run_meta: list[tuple[int, int]] = []  # (last_int, set_idx)
    if unit_sets_path and pathlib.Path(unit_sets_path).is_file():
        us_doc = json.loads(pathlib.Path(unit_sets_path).read_text(encoding="utf-8"))
        flag_sets = [list(fs) for fs in (us_doc.get("sets") or [])]
        runs_parsed = []
        for item in (us_doc.get("runs") or []):
            if isinstance(item, list) and len(item) >= 3:
                try:
                    runs_parsed.append((int(str(item[0]), 16), int(str(item[1]), 16), int(item[2])))
                except ValueError:
                    continue
        runs_parsed.sort(key=lambda t: t[0])
        run_starts = [t[0] for t in runs_parsed]
        run_meta = [(t[1], t[2]) for t in runs_parsed]

    def flag_set_for(ai: int) -> int:
        if not run_starts:
            return -1
        pos = bisect.bisect_right(run_starts, ai) - 1
        if pos >= 0 and ai <= run_meta[pos][0]:
            return run_meta[pos][1]
        return -1

    fns_out: list[dict[str, Any]] = []
    fn_addrs: set[int] = set()
    unit_counts: dict[str, int] = {}
    unit_flags: dict[str, list[str]] = {}

    for entry in raw_fns:
        if not isinstance(entry, dict) or not entry.get("address"):
            continue
        try:
            ai = int(str(entry["address"]), 16)
        except ValueError:
            continue
        if ai in fn_addrs:
            continue
        fn_addrs.add(ai)
        tref = f"0x{ai:09x}" if ai > 0xFFFFFFFF else f"0x{ai:08x}"
        sz = int(entry.get("size") or 0)
        dec = addr_to_sym.get(ai, "")
        clean_name, cls = _msvc_clean_name(dec) if dec else (f"FUN_{ai:x}", "")
        fs_idx = flag_set_for(ai)
        if 0 <= fs_idx < len(flag_sets):
            unit = f"flagset_{fs_idx:02d}"
            unit_flags[unit] = flag_sets[fs_idx]
        else:
            unit = f"kind_{entry.get('kind') or 'pdata'}"
            unit_flags.setdefault(unit, ["/O2", "/GF", "/MD", "/GS-", "/fp:fast", "/GR"])
        unit_counts[unit] = unit_counts.get(unit, 0) + 1
        fns_out.append({
            "target_ref": tref,
            "address": tref,
            "size": max(0, sz),
            "name": clean_name,
            "decorated": dec,
            "unit": unit,
            "module": "Fallout4.exe",
            "toolchain": toolchain,
            "class_name": cls,
            "tier": "high" if dec else "medium",
            "source": "f4check/function_index.json",
            "cite": f"// src: PC_PDB_2019 {tref}",
        })

    # Non-function globals/vtables/imports from f4decomp_symbols.json
    globals_out: list[dict[str, Any]] = []
    for ai, names in all_syms.items():
        if ai in fn_addrs:
            continue
        tref = f"0x{ai:09x}" if ai > 0xFFFFFFFF else f"0x{ai:08x}"
        raw_name = names[0]
        clean_name, _cls = _msvc_clean_name(raw_name)
        sec = ".rdata" if raw_name.startswith(("??_7", "??_R", "__imp_")) else ".data"
        globals_out.append({
            "target_ref": tref,
            "name": clean_name,
            "type": "vftable" if raw_name.startswith("??_7") else ("import" if raw_name.startswith("__imp_") else "symbol"),
            "section": sec,
            "unit": "Fallout4.exe",
            "tier": "high",
            "source": "f4check/f4decomp_symbols.json",
        })

    units_out = [
        {
            "unit": u,
            "module": "Fallout4.exe",
            "source_file": "",
            "toolchain": toolchain,
            "flags": unit_flags.get(u, []),
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": "f4check/function_index.json + f4decomp_symbols.json",
            "credit": credit or "f4decomp public function index & shared symbols (names, addresses, and proven unit flag sets only)",
            "profile": project_name,
        },
        functions=fns_out,
        units=units_out,
        globals_=globals_out,
    )


def import_c2_csv(
    csv_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "msvc2012-c2",
    toolchain: str = "x86/msvc-17.00",
    credit: str = "",
) -> dict[str, Any]:
    """Import clean-room MS-PDB function CSV from NoahBPeterson/MSVC-2012-Decomp (`data/functions.csv`).

    Columns: `va,size,cold,trained,object,older,names` (symbol names, addresses, sizes, and .obj unit only).
    """
    import csv

    p = pathlib.Path(csv_path)
    fns_out: list[dict[str, Any]] = []
    seen_addrs: set[int] = set()
    unit_counts: dict[str, int] = {}

    with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            va_s = (row.get("va") or "").strip()
            if not va_s:
                continue
            try:
                ai = int(va_s, 16)
            except ValueError:
                continue
            if ai in seen_addrs:
                continue
            seen_addrs.add(ai)
            tref = f"0x{ai:08x}"
            try:
                sz = max(0, int((row.get("size") or "0").strip()))
            except ValueError:
                sz = 0
            raw_names = [x.strip() for x in (row.get("names") or "").split("|") if x.strip()]
            dec = raw_names[0] if raw_names else ""
            clean_name, cls = _msvc_clean_name(dec) if dec else (f"FUN_{ai:x}", "")
            obj = (row.get("object") or "").strip() or "c2.dll"
            trained = (row.get("trained") or "").strip().lower() == "y"
            unit_counts[obj] = unit_counts.get(obj, 0) + 1
            fns_out.append({
                "target_ref": tref,
                "address": tref,
                "size": sz,
                "name": clean_name,
                "decorated": dec,
                "unit": obj,
                "module": "c2.dll",
                "toolchain": toolchain,
                "class_name": cls,
                "tier": "high" if dec else "medium",
                "source": "MSVC-2012-Decomp/data/functions.csv" + (" (PGO)" if trained else ""),
                "cite": f"// @ {tref} (MS PDB c2.dll 17.00.61030)",
            })

    units_out = [
        {
            "unit": u,
            "module": "c2.dll",
            "source_file": "",
            "toolchain": toolchain,
            "flags": ["/O1", "/Oy-", "/Gy", "/Gr", "/GS-", "/MD", "/EHsc", "/arch:IA32"],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": "NoahBPeterson/MSVC-2012-Decomp data/functions.csv",
            "credit": credit or "NoahBPeterson/MSVC-2012-Decomp (Microsoft published c2.dll 17.00.61030 PDB symbols only)",
            "profile": project_name,
        },
        functions=fns_out,
        units=units_out,
    )


def import_portboard(
    input_dir: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "fnv-sugarbombs",
    toolchain: str = "x86/msvc-2008-sp1",
    credit: str = "",
) -> dict[str, Any]:
    """Import clean-room CC0-1.0 linker/symbol index from SugarBombs Portboard (`wowjinxy/fnv_decomp`).

    Reads `checkpoint.json`, `files-*.json`, and gzipped (or plain JSON) `names-*.bin` — strictly
    symbol names, Win32 addresses, `.obj` unit hints, and source file paths (zero binary bytes).
    """
    import gzip

    root = pathlib.Path(input_dir)
    cp_path = root / "checkpoint.json"
    if not cp_path.is_file():
        raise FileNotFoundError(f"checkpoint.json not found under {root}")
    cp = json.loads(cp_path.read_text(encoding="utf-8"))

    files_path = root / str(cp.get("publicFiles") or "")
    names_path = root / str(cp.get("publicNames") or "")
    if not files_path.is_file() or not names_path.is_file():
        raise FileNotFoundError(f"Portboard index files missing under {root}")

    file_rows = json.loads(files_path.read_text(encoding="utf-8"))
    raw_names = names_path.read_bytes()
    if raw_names[:2] == b"\x1f\x8b":
        raw_names = gzip.decompress(raw_names)
    name_rows = json.loads(raw_names.decode("utf-8"))

    kind_prio = {
        "Same start": 1,
        "Call placeholder": 2,
        "No mapped body": 3,
        "Inside function": 4,
        "Ambiguous": 5,
    }
    fn_by_addr: dict[int, tuple[int, dict[str, Any]]] = {}
    glob_by_addr: dict[int, tuple[int, dict[str, Any]]] = {}

    for row in name_rows:
        if not isinstance(row, list) or len(row) < 6:
            continue
        raw_sym = str(row[0] or "").strip()
        kind = str(row[1] or "").strip()
        addr_s = str(row[2] or "").strip()
        file_ids = row[5] if isinstance(row[5], list) else []
        cands = row[6] if len(row) > 6 and isinstance(row[6], list) else []
        if not raw_sym or not addr_s:
            continue
        m = re.match(r"^(?:0x)?([0-9a-fA-F]{4,16})$", addr_s)
        if not m:
            continue
        ai = int(m.group(1), 16)
        tref = f"0x{ai:08x}"

        # Pick .obj unit hint from linker candidate list, else first mapped source file path
        unit = ""
        for cand in cands:
            if isinstance(cand, list) and len(cand) >= 2 and isinstance(cand[1], list) and cand[1]:
                unit = str(cand[1][0]).strip()
                break
        src_file = ""
        for fid in file_ids:
            if isinstance(fid, int) and 0 <= fid < len(file_rows):
                fp = str((file_rows[fid] or {}).get("path") or "").strip()
                if fp:
                    src_file = fp
                    break
        if not unit:
            unit = src_file or "FalloutNV.exe"

        clean_name, cls = _msvc_clean_name(raw_sym) if raw_sym.startswith("?") else (raw_sym, "")
        if kind in ("Named data", "Data placeholder"):
            prio = 1 if kind == "Named data" else 2
            prev = glob_by_addr.get(ai)
            if prev is None or prio < prev[0]:
                glob_by_addr[ai] = (prio, {
                    "target_ref": tref,
                    "name": clean_name,
                    "type": "data" if kind == "Named data" else "placeholder",
                    "section": ".data/.rdata",
                    "unit": unit,
                    "tier": "high" if kind == "Named data" else "medium",
                    "source": f"wowjinxy/fnv_decomp ({kind})",
                })
        elif kind in kind_prio:
            prio = kind_prio[kind]
            prev = fn_by_addr.get(ai)
            if prev is None or prio < prev[0]:
                fn_by_addr[ai] = (prio, {
                    "target_ref": tref,
                    "address": tref,
                    "size": 0,
                    "name": clean_name,
                    "decorated": raw_sym if raw_sym.startswith("?") else "",
                    "unit": unit,
                    "module": src_file or "FalloutNV.exe",
                    "toolchain": toolchain,
                    "class_name": cls,
                    "tier": "high" if kind == "Same start" else "medium",
                    "source": f"wowjinxy/fnv_decomp ({kind})",
                    "cite": f"// @ {tref} (wowjinxy/fnv_decomp CC0-1.0)",
                })

    fns_out = [v[1] for _, v in sorted(fn_by_addr.items())]
    globs_out = [v[1] for _, v in sorted(glob_by_addr.items())]
    unit_counts: dict[str, int] = {}
    unit_src: dict[str, str] = {}
    for fn in fns_out:
        u = fn["unit"]
        unit_counts[u] = unit_counts.get(u, 0) + 1
        if u not in unit_src and fn["module"] != "FalloutNV.exe":
            unit_src[u] = fn["module"]

    units_out = [
        {
            "unit": u,
            "module": "FalloutNV.exe",
            "source_file": unit_src.get(u, ""),
            "toolchain": toolchain,
            "flags": ["/O2", "/Ob2", "/Oi", "/Ot", "/Oy", "/GS-", "/MD", "/EHsc", "/GR"],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
    ]

    branch = str(cp.get("branch") or "main")
    head = str(cp.get("head") or "")[:12]
    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": f"wowjinxy/fnv_decomp SugarBombs Portboard ({branch}@{head})",
            "credit": credit or "wowjinxy/fnv_decomp SugarBombs Portboard (CC0-1.0 public Win32 linker & symbol index)",
            "profile": project_name,
        },
        functions=fns_out,
        units=units_out,
        globals_=globs_out,
    )


_DTK_SYM_RE = re.compile(
    r"^\s*([^\s=]+)\s*=\s*([A-Za-z0-9_.$-]+):0x([0-9a-fA-F]+)\s*;(?:\s*//(.*))?$"
)
_DTK_SPLIT_SEC_RE = re.compile(
    r"^\s+([A-Za-z0-9_.$-]+)\s+start:0x([0-9a-fA-F]+)\s+end:0x([0-9a-fA-F]+)"
)
_DTK_KV_RE = re.compile(r"\b([a-zA-Z0-9_]+):([^\s]+)")


def _parse_dtk_splits(splits_path: str | pathlib.Path) -> tuple[dict[str, list[tuple[int, int, str]]], list[str]]:
    """Parse a `decomp-toolkit` `splits.txt` into per-section sorted `(start, end, unit)` intervals."""
    by_sec: dict[str, list[tuple[int, int, str]]] = {}
    units_seen: list[str] = []
    seen_set: set[str] = set()
    cur_unit = ""
    for raw in pathlib.Path(splits_path).read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace() and raw.rstrip().endswith(":"):
            hdr = raw.rstrip()[:-1].strip()
            if hdr == "Sections":
                cur_unit = ""
            else:
                cur_unit = hdr
                if cur_unit not in seen_set:
                    seen_set.add(cur_unit)
                    units_seen.append(cur_unit)
            continue
        if not cur_unit:
            continue
        m = _DTK_SPLIT_SEC_RE.match(raw)
        if not m:
            continue
        sec, st_h, en_h = m.group(1), m.group(2), m.group(3)
        by_sec.setdefault(sec, []).append((int(st_h, 16), int(en_h, 16), cur_unit))
    for intervals in by_sec.values():
        intervals.sort(key=lambda t: t[0])
    return by_sec, units_seen


def _lookup_dtk_unit(
    by_sec: dict[str, list[tuple[int, int, str]]],
    starts_by_sec: dict[str, list[int]],
    sec: str,
    addr: int,
) -> str:
    import bisect
    intervals = by_sec.get(sec)
    if not intervals:
        return ""
    starts = starts_by_sec[sec]
    i = bisect.bisect_right(starts, addr) - 1
    if i >= 0:
        st, en, unit = intervals[i]
        if st <= addr < en:
            return unit
    return ""


def import_dtk_symbols(
    symbols_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    splits_path: str | pathlib.Path = "",
    project_name: str = "dtk",
    toolchain: str = "ppc/mwcc-2.4.7",
    source: str = "",
    credit: str = "",
    cite_prefix: str = "",
) -> dict[str, Any]:
    """Import clean-room `decomp-toolkit` (`dtk`) `symbols.txt` (+ optional `splits.txt`) into `facts.sqlite3`.

    Used across GameCube & Wii decompilations (Super Smash Bros. Melee, Zelda: Twilight Princess,
    Zelda: The Wind Waker, Mario Kart: Double Dash, Paper Mario TTYD, Metroid Prime, etc.).
    Strictly metadata: symbol names, addresses, sizes, and split translation units — zero bytes or code.
    """
    by_sec: dict[str, list[tuple[int, int, str]]] = {}
    split_units: list[str] = []
    if splits_path and pathlib.Path(splits_path).is_file():
        by_sec, split_units = _parse_dtk_splits(splits_path)
    starts_by_sec = {sec: [t[0] for t in ivs] for sec, ivs in by_sec.items()}

    src_label = source or f"decomp-toolkit symbols.txt ({project_name})"
    cite_pfx = cite_prefix or project_name

    functions: list[dict[str, Any]] = []
    globals_: list[dict[str, Any]] = []
    unit_counts: dict[str, int] = {u: 0 for u in split_units}
    seen_fn_refs: set[str] = set()

    for raw in pathlib.Path(symbols_path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = _DTK_SYM_RE.match(raw)
        if not m:
            continue
        sym_raw, sec, addr_hex, comment = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        addr_int = int(addr_hex, 16)
        addr_str = f"0x{addr_int:08x}"
        kv = dict(_DTK_KV_RE.findall(comment))
        sym_type = kv.get("type", "").lower()
        size_val = None
        if "size" in kv:
            try:
                size_val = int(kv["size"], 0)
            except ValueError:
                size_val = None
        unit = _lookup_dtk_unit(by_sec, starts_by_sec, sec, addr_int) or sec

        if sym_type == "function" or (not sym_type and sec in (".text", ".init")):
            if addr_str in seen_fn_refs:
                continue
            seen_fn_refs.add(addr_str)
            clean_name, cls = factsm.decode_mwcc_mangled(sym_raw)
            if not clean_name:
                clean_name = sym_raw
            tier = "low" if re.match(r"^(?:fn|func|sub)_[0-9A-Fa-f]+$", sym_raw) else "high"
            functions.append({
                "target_ref": addr_str,
                "address": addr_str,
                "size": size_val,
                "name": clean_name,
                "decorated": sym_raw if clean_name != sym_raw else "",
                "unit": unit,
                "module": project_name,
                "toolchain": toolchain,
                "class_name": cls,
                "tier": tier,
                "source": src_label,
                "cite": f"// @ {addr_str} ({cite_pfx} dtk symbols.txt)",
            })
            unit_counts[unit] = unit_counts.get(unit, 0) + 1
        elif sym_type == "object":
            # Index named data objects (skip anonymous lbl_/lit_/@ placeholders to keep FTS crisp)
            if re.match(r"^(?:lbl_|lit_|@|gap_)", sym_raw):
                continue
            globals_.append({
                "target_ref": addr_str,
                "name": sym_raw,
                "type": kv.get("data", "object"),
                "section": sec,
                "unit": unit,
                "tier": "high",
                "source": src_label,
            })

    units_out = [
        {
            "unit": u,
            "module": project_name,
            "source_file": u if u.endswith((".c", ".cpp", ".cc", ".s")) else "",
            "toolchain": toolchain,
            "flags": [],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
        if cnt > 0
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": src_label,
            "credit": credit or f"Public decomp-toolkit symbol map ({project_name})",
            "profile": project_name,
        },
        functions=functions,
        units=units_out,
        globals_=globals_,
    )


def import_pdb(
    pdb_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "local-pdb",
    toolchain: str = "",
    image_base: int | None = None,
    credit: str = "",
    include_module_procs: bool = True,
    include_types: bool = True,
) -> dict[str, Any]:
    """Import a Microsoft MSF 7.0 PDB file into a strictly local/private read-only `facts.sqlite3`.

    Uses ODL's pure-Python zero-dependency MSF 7.0 reader (`odl.pdb_reader`) — supports Win32,
    Win64, and Xbox 360 Xenon PDBs (symbols, units, globals, and TPI Stream 2 struct/class layouts)
    with zero external binaries. Intended strictly for Layer 2 local/private symbol lookup (never
    upload non-public PDB databases to public commons).
    """
    p = pathlib.Path(pdb_path)
    parsed = pdbm.read_pdb_symbols(
        p,
        image_base=image_base,
        include_module_procs=include_module_procs,
        include_types=include_types,
    )
    tc_override = (toolchain or "").strip()
    tc = tc_override or parsed["default_toolchain"]
    pad_w = 16 if parsed["image_base"] > 0xFFFFFFFF else 8

    fns_out: list[dict[str, Any]] = []
    for fn in parsed["functions"]:
        va_hex = f"0x{fn['va']:0{pad_w}x}"
        raw_nm = fn["raw_name"]
        if raw_nm.startswith(("??_C@", "$LN", "__catch$", "__ehhandler$", "__unwindfunclet$")):
            continue
        dec_hint = fn.get("decorated_hint") or (raw_nm if raw_nm.startswith("?") else "")
        if raw_nm.startswith("?"):
            clean_name, cls = _msvc_clean_name(raw_nm)
            if not clean_name:
                continue
        else:
            clean_name = raw_nm
            cls = raw_nm.rsplit("::", 1)[0] if "::" in raw_nm else ""
        fn_tc = tc_override or fn.get("toolchain") or tc
        fns_out.append({
            "target_ref": va_hex,
            "address": va_hex,
            "size": fn["size"] or None,
            "name": clean_name,
            "decorated": dec_hint,
            "unit": fn["unit"],
            "module": fn["section"] or p.stem,
            "toolchain": fn_tc,
            "class_name": cls,
            "tier": "high",
            "source": f"pdb:{p.name}",
            "cite": f"// @ {va_hex} ({project_name} symbol index)",
        })

    globs_out: list[dict[str, Any]] = []
    for g in parsed["globals"]:
        raw_nm = g["raw_name"]
        if raw_nm.startswith(("??_C@", "??_R", "??_7", "__real@", "__xmm@", "__imp_", "$SG")):
            continue
        va_hex = f"0x{g['va']:0{pad_w}x}"
        clean_name, _cls = _msvc_clean_name(raw_nm) if raw_nm.startswith("?") else (raw_nm, "")
        if not clean_name:
            continue
        globs_out.append({
            "target_ref": va_hex,
            "name": clean_name,
            "type": "data",
            "section": g["section"],
            "unit": g["unit"],
            "tier": "high",
            "source": f"pdb:{p.name}",
        })

    units_out = [
        {
            "unit": u["unit"],
            "module": u["module"],
            "source_file": u["source_file"],
            "toolchain": tc_override or u.get("toolchain") or tc,
            "flags": u.get("flags") or [],
            "defines": u.get("defines") or [],
            "function_count": u["function_count"],
        }
        for u in parsed["units"]
    ]

    types_out = [
        {
            "name": t["name"],
            "kind": t["kind"],
            "size": t["size"],
            "bases": t.get("bases") or [],
            "fields": t.get("fields") or [],
            "header": "",
            "method_count": t.get("method_count"),
            "source": f"pdb:{p.name}",
        }
        for t in (parsed.get("types") or [])
    ]

    res = factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": f"local-pdb:{p.name}",
            "credit": credit or f"Local private PDB index ({project_name}, arch={parsed['arch']}, base=0x{parsed['image_base']:x}) — keep private/local",
            "profile": project_name,
            "visibility": "local-private",
        },
        functions=fns_out,
        types=types_out,
        units=units_out,
        globals_=globs_out,
    )
    res["arch"] = parsed["arch"]
    res["machine"] = f"0x{parsed['machine']:04x}"
    res["image_base"] = f"0x{parsed['image_base']:x}"
    res["toolchain"] = tc
    return res


# ---------------------------------------------------------------------------- N64 splat & GBA pret Console Symbol Importers (v0.4.0)

_SPLAT_SYM_LINE = re.compile(
    r"^\s*([A-Za-z_.$?][A-Za-z0-9_.$?]*)\s*=\s*(?:0x)?([0-9A-Fa-f]{4,16})\s*;?(.*)$"
)
_SPLAT_KV_RE = re.compile(r"\b([a-zA-Z_]+)\s*:\s*([^\s;,]+)")
_SPLAT_LIBULTRA_PFX = ("os", "__os", "gu", "al", "sp", "bzero", "bcopy", "bcmp")


def import_splat_symbols(
    input_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "n64-splat",
    toolchain: str = "mips/ido-5.3",
    credit: str = "",
) -> dict[str, Any]:
    """Import N64 `n64splat` `symbol_addrs.txt` (single file or directory of `symbol_addrs*.txt`) into read-only `facts.sqlite3`.

    Purely clean-room metadata (symbol names, virtual addresses, byte sizes, and segment/unit tags — zero ROM bytes or ASM).
    """
    p = pathlib.Path(input_path)
    if p.is_dir():
        files = sorted(fp for fp in p.glob("symbol_addrs*.txt") if fp.is_file())
        if not files:
            files = sorted(fp for fp in p.glob("*.txt") if fp.is_file())
        src_label = f"{project_name}/splat"
    else:
        files = [p]
        src_label = f"{project_name}/{p.name}"

    functions: list[dict[str, Any]] = []
    globals_: list[dict[str, Any]] = []
    unit_counts: dict[str, int] = {}
    seen_fn_refs: set[str] = set()
    seen_glob_refs: set[str] = set()

    for fp in files:
        stem = fp.stem
        for raw in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith(("//", "#", "/*", "*")):
                continue
            m = _SPLAT_SYM_LINE.match(line)
            if not m:
                continue
            sym_name, addr_hex, tail = m.group(1).strip(), m.group(2), m.group(3)
            try:
                addr_int = int(addr_hex, 16)
            except ValueError:
                continue
            addr_str = f"0x{addr_int:08x}"

            kv = {k.lower(): v for k, v in _SPLAT_KV_RE.findall(tail)}
            sym_type = kv.get("type", "").lower()
            size_val: int | None = None
            if "size" in kv:
                try:
                    size_val = int(kv["size"], 0)
                except ValueError:
                    size_val = None

            if sym_type in ("func", "function"):
                is_fn = True
            elif sym_type in ("data", "object", "rodata", "bss", "sdata", "sbss", "string", "asciz", "bin"):
                is_fn = False
            else:
                # Infer cleanly when type: is omitted (e.g. libultra symbol_addrs_libultra.txt)
                is_data_name = (
                    sym_name.startswith(("D_", "RO_", "L80", "jtbl_", "lbl_", "g_", "s_", "B_"))
                    or (len(sym_name) >= 2 and sym_name[0] in ("g", "s") and sym_name[1].isupper())
                    or sym_name in ("osTvType", "osRomBase", "osResetType", "osAppNMIBuffer", "osMemSize", "osRomType")
                )
                is_fn = not is_data_name

            unit = kv.get("section") or kv.get("segment") or (
                "libultra" if ("libultra" in stem.lower() or sym_name.startswith(_SPLAT_LIBULTRA_PFX)) else stem
            )

            if is_fn:
                if addr_str in seen_fn_refs:
                    continue
                seen_fn_refs.add(addr_str)
                tier = "low" if re.match(r"^(?:func|sub|fn)_[0-9A-Fa-f]+$", sym_name) else "high"
                functions.append({
                    "target_ref": addr_str,
                    "address": addr_str,
                    "size": size_val,
                    "name": sym_name,
                    "unit": unit,
                    "module": project_name,
                    "toolchain": toolchain,
                    "tier": tier,
                    "source": src_label,
                    "cite": f"// @ {addr_str} ({project_name} splat)",
                })
                unit_counts[unit] = unit_counts.get(unit, 0) + 1
            else:
                if re.match(r"^(?:D_|L80|lbl_|jtbl_|RO_|B_)[0-9A-Fa-f]+$", sym_name):
                    continue
                if addr_str in seen_glob_refs:
                    continue
                seen_glob_refs.add(addr_str)
                globals_.append({
                    "target_ref": addr_str,
                    "name": sym_name,
                    "type": sym_type or "data",
                    "section": kv.get("section") or ".data",
                    "unit": unit,
                    "tier": "high",
                    "source": src_label,
                })

    units_out = [
        {
            "unit": u,
            "module": project_name,
            "source_file": "",
            "toolchain": toolchain,
            "flags": [],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
        if cnt > 0
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": src_label,
            "credit": credit or f"Public N64 splat symbol table ({project_name})",
            "profile": project_name,
        },
        functions=functions,
        units=units_out,
        globals_=globals_,
    )


_PRET_NM_LINE = re.compile(r"^\s*(?:0x)?([0-9A-Fa-f]{7,8})\s+([TtBbDdRrWwAa])\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*$")
_PRET_NOGBA_LINE = re.compile(r"^\s*(?:0x)?([0-9A-Fa-f]{7,8})\s+(?:([0-9A-Fa-f]{1,8})\s+)?([A-Za-z_.$][A-Za-z0-9_.$]*)\s*$")
_PRET_LD_OBJ = re.compile(r"([A-Za-z0-9_./-]+\.o)\s*\(\s*\.text")
_PRET_ASM_FN = re.compile(r"^\s*(?:thumb_func_start|arm_func_start|non_word_aligned_thumb_func_start)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_PRET_C_FN = re.compile(
    r"^(?:(?:static|inline|NAKED|UNUSED|ARM_FUNC|THUMB_FUNC|extern|IWRAM_CODE|EWRAM_CODE)\s+)*"
    r"(?:(?:const|unsigned|signed|struct|enum|union)\s+)*"
    r"[A-Za-z_][A-Za-z0-9_]*[\s\*]+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{",
    re.MULTILINE,
)
_C_KEYWORDS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "else", "do", "typedef", "struct", "union", "enum"})


def import_pret_symbols(
    input_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "pret-gba",
    toolchain: str = "arm/agbcc",
    credit: str = "",
) -> dict[str, Any]:
    """Import GBA `pret` symbols into read-only `facts.sqlite3`.

    Accepts EITHER:
      - A NO$GBA `.sym` / GNU `nm` symbol file (extracting exact `0x08xxxxxx` GBA ROM addresses & EWRAM/IWRAM globals), OR
      - A public `pret` repository directory (reading `ld_script.ld` / `linker.ld` `.o` units and scanning ONLY
        public C/ASM function names into clean-room `unit:<obj>::<sym>` metadata — zero source code stored).
    """
    p = pathlib.Path(input_path)
    functions: list[dict[str, Any]] = []
    globals_: list[dict[str, Any]] = []
    unit_counts: dict[str, int] = {}

    if p.is_file():
        src_label = f"{project_name}/{p.name}"
        seen_fn: set[str] = set()
        seen_gl: set[str] = set()
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            m_nm = _PRET_NM_LINE.match(line)
            if m_nm:
                addr_int = int(m_nm.group(1), 16)
                kind_ch = m_nm.group(2)
                sym = m_nm.group(3)
                sz = None
                is_fn = kind_ch in ("T", "t")
            else:
                m_ng = _PRET_NOGBA_LINE.match(line)
                if not m_ng:
                    continue
                addr_int = int(m_ng.group(1), 16)
                sz = int(m_ng.group(2), 16) if m_ng.group(2) else None
                sym = m_ng.group(3)
                is_fn = 0x08000000 <= addr_int < 0x0A000000
            if sym.startswith(("$", ".", "_08")):
                continue
            addr_str = f"0x{addr_int:08x}"
            if is_fn:
                if addr_str in seen_fn:
                    continue
                seen_fn.add(addr_str)
                tier = "low" if re.match(r"^(?:sub|fn|func)_[0-9A-Fa-f]+$", sym) else "high"
                unit = "m4a" if sym.lower().startswith("m4a") else ("agbsyscall" if sym in ("SoftReset", "Sqrt", "VBlankIntrWait", "CpuSet", "CpuFastSet", "LZ77UnCompWram", "LZ77UnCompVram") else "rom")
                functions.append({
                    "target_ref": addr_str,
                    "address": addr_str,
                    "size": sz,
                    "name": sym,
                    "unit": unit,
                    "module": project_name,
                    "toolchain": toolchain,
                    "tier": tier,
                    "source": src_label,
                    "cite": f"// @ {addr_str} ({project_name} sym)",
                })
                unit_counts[unit] = unit_counts.get(unit, 0) + 1
            else:
                if addr_str in seen_gl:
                    continue
                seen_gl.add(addr_str)
                sec = ".ewram" if 0x02000000 <= addr_int < 0x02040000 else (".iwram" if 0x03000000 <= addr_int < 0x03008000 else ".data")
                globals_.append({
                    "target_ref": addr_str,
                    "name": sym,
                    "type": "data",
                    "section": sec,
                    "unit": sec.lstrip("."),
                    "tier": "high",
                    "source": src_label,
                })
    elif p.is_dir():
        src_label = f"{project_name}/ld_script"
        # Collect ordered .o units from ld_script.ld or linker.ld (fallback: scan src/)
        ordered_units: list[str] = []
        seen_u: set[str] = set()
        for ld_name in ("ld_script.ld", "linker.ld"):
            ld_p = p / ld_name
            if ld_p.is_file():
                for m in _PRET_LD_OBJ.finditer(ld_p.read_text(encoding="utf-8", errors="replace")):
                    u = m.group(1).strip()
                    if u not in seen_u:
                        seen_u.add(u)
                        ordered_units.append(u)
                break
        if not ordered_units:
            for root_sub in ("src", "asm"):
                sd = p / root_sub
                if sd.is_dir():
                    for fp in sorted(sd.rglob("*")):
                        if fp.suffix in (".c", ".s") and fp.is_file():
                            rel = fp.relative_to(p).as_posix()
                            u = rel[:-2] + ".o"
                            if u not in seen_u:
                                seen_u.add(u)
                                ordered_units.append(u)

        seen_refs: set[str] = set()
        for u in ordered_units:
            stem = u[:-2] if u.endswith(".o") else u
            # Locate corresponding .c or .s file (strictly reading symbol names, never storing bodies)
            cands = [p / f"{stem}.c", p / f"{stem}.s"]
            if stem.startswith("src/"):
                cands.append(p / ("asm/" + stem[4:] + ".s"))
            found_fp = next((c for c in cands if c.is_file()), None)
            if found_fp is None:
                continue
            txt = found_fp.read_text(encoding="utf-8", errors="replace")
            syms_here: list[str] = []
            if found_fp.suffix == ".s":
                for ln in txt.splitlines():
                    ma = _PRET_ASM_FN.match(ln)
                    if ma:
                        syms_here.append(ma.group(1))
            else:
                for mc in _PRET_C_FN.finditer(txt):
                    nm = mc.group(1)
                    if nm not in _C_KEYWORDS and not nm.startswith("__"):
                        syms_here.append(nm)
            for sym in syms_here:
                tref = f"unit:{u}::{sym}"
                if tref in seen_refs:
                    continue
                seen_refs.add(tref)
                tier = "low" if re.match(r"^(?:sub|fn|func)_[0-9A-Fa-f]+$", sym) else "high"
                functions.append({
                    "target_ref": tref,
                    "address": "",
                    "size": None,
                    "name": sym,
                    "unit": u,
                    "module": project_name,
                    "toolchain": toolchain,
                    "tier": tier,
                    "source": src_label,
                    "cite": f"// src: {project_name} {u}::{sym}",
                })
                unit_counts[u] = unit_counts.get(u, 0) + 1
    else:
        raise FileNotFoundError(f"pret symbol source not found: {input_path}")

    units_out = [
        {
            "unit": u,
            "module": project_name,
            "source_file": (u[:-2] + ".c") if u.endswith(".o") else "",
            "toolchain": toolchain,
            "flags": [],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
        if cnt > 0
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": src_label,
            "credit": credit or f"Public GBA pret symbol index ({project_name})",
            "profile": project_name,
        },
        functions=functions,
        units=units_out,
        globals_=globals_,
    )


# ---------------------------------------------------------------------------- Switch (CSV / file_list.yml) & 3DS CRO0 Importers (v0.5.0)

def import_switch_symbols(
    input_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    data_symbols_path: str | pathlib.Path = "",
    project_name: str = "switch-nx",
    toolchain: str = "aarch64/clang",
    credit: str = "",
) -> dict[str, Any]:
    """Import Nintendo Switch AArch64 symbol tables (`uking_functions.csv` OR `file_list.yml`) into read-only `facts.sqlite3`.

    Pure-Python stdlib parser (zero PyYAML dependency). Automatically decodes Itanium C++ mangled
    names (`_ZN...`) so `sead::`, `nn::`, `agl::`, and Havok symbols align in `/facts/twins`.
    """
    import csv as _csv

    p = pathlib.Path(input_path)
    functions: list[dict[str, Any]] = []
    globals_: list[dict[str, Any]] = []
    unit_counts: dict[str, int] = {}
    seen_fn: set[str] = set()
    src_label = f"{project_name}/{p.name}"

    if p.suffix.lower() == ".csv":
        with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = _csv.DictReader(fh)
            for row in reader:
                addr_raw = (row.get("Address") or row.get("address") or "").strip()
                raw_nm = (row.get("Name") or row.get("name") or "").strip()
                if not addr_raw or not raw_nm:
                    continue
                try:
                    addr_int = int(addr_raw, 0)
                except ValueError:
                    continue
                addr_str = f"0x{addr_int:010x}" if addr_int > 0xFFFFFFFF else f"0x{addr_int:08x}"
                if addr_str in seen_fn:
                    continue
                seen_fn.add(addr_str)
                sz_raw = (row.get("Size") or row.get("size") or "").strip()
                try:
                    sz = int(sz_raw, 10) if sz_raw.isdigit() else (int(sz_raw, 0) if sz_raw else None)
                except ValueError:
                    sz = None
                clean_nm, cls = factsm.decode_itanium_mangled(raw_nm) if raw_nm.startswith("_Z") else (raw_nm, "")
                if not clean_nm:
                    continue
                unit = (cls.split("::")[0] if "::" in cls else (cls or "main"))
                qual = (row.get("Quality") or "").strip().upper()
                tier = "high" if qual in ("O", "M", "W", "H", "") else "medium"
                functions.append({
                    "target_ref": addr_str,
                    "address": addr_str,
                    "size": sz,
                    "name": clean_nm,
                    "decorated": raw_nm if raw_nm != clean_nm else "",
                    "unit": unit,
                    "module": project_name,
                    "toolchain": toolchain,
                    "class_name": cls,
                    "tier": tier,
                    "source": src_label,
                    "cite": f"// @ {addr_str} ({project_name} csv)",
                })
                unit_counts[unit] = unit_counts.get(unit, 0) + 1
    else:
        # OdysseyDecomp `file_list.yml` stdlib streaming parser
        cur_unit = "UNKNOWN"
        cur_sec = ".text"
        cur_item: dict[str, str] = {}

        def _flush_item() -> None:
            if not cur_item or cur_sec != ".text":
                return
            lbl = cur_item.get("label", "").strip()
            off_s = cur_item.get("offset", "").strip()
            if not lbl or not off_s:
                return
            try:
                addr_int = int(off_s, 0)
            except ValueError:
                return
            # Normalize Switch NSO base (0x7100000000 + offset) when offset < 0x100000000
            if addr_int < 0x100000000:
                addr_int += 0x7100000000
            addr_str = f"0x{addr_int:010x}"
            if addr_str in seen_fn:
                return
            seen_fn.add(addr_str)
            sz_s = cur_item.get("size", "").strip()
            try:
                sz = int(sz_s, 0) if sz_s else None
            except ValueError:
                sz = None
            clean_nm, cls = factsm.decode_itanium_mangled(lbl) if lbl.startswith("_Z") else (lbl, "")
            if not clean_nm:
                return
            u_clean = cur_unit if cur_unit and cur_unit != "UNKNOWN" else (cls.split("::")[0] if "::" in cls else (cls or "main"))
            tier = "medium" if cur_item.get("guess") == "true" else "high"
            functions.append({
                "target_ref": addr_str,
                "address": addr_str,
                "size": sz,
                "name": clean_nm,
                "decorated": lbl if lbl != clean_nm else "",
                "unit": u_clean,
                "module": project_name,
                "toolchain": toolchain,
                "class_name": cls,
                "tier": tier,
                "source": src_label,
                "cite": f"// @ {addr_str} ({project_name} file_list.yml)",
            })
            unit_counts[u_clean] = unit_counts.get(u_clean, 0) + 1

        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            s = raw.strip()
            if indent == 0 and s.endswith(":"):
                _flush_item()
                cur_item = {}
                cur_unit = s[:-1].strip().strip("'\"")
            elif indent == 2 and s.endswith(":"):
                _flush_item()
                cur_item = {}
                cur_sec = s[:-1].strip().strip("'\"")
            elif s.startswith("- "):
                _flush_item()
                cur_item = {}
                kv = s[2:].split(":", 1)
                if len(kv) == 2:
                    cur_item[kv[0].strip()] = kv[1].strip().strip("'\"")
            elif indent >= 4 and ":" in s:
                kv = s.split(":", 1)
                cur_item[kv[0].strip()] = kv[1].strip().strip("'\"")
        _flush_item()

    if data_symbols_path and pathlib.Path(data_symbols_path).is_file():
        dp = pathlib.Path(data_symbols_path)
        for raw in dp.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = [x.strip() for x in raw.split(",")]
            if len(parts) < 2 or not parts[0].lower().startswith("0x"):
                continue
            sym = parts[-1]
            if not sym:
                continue
            clean_g, _ = factsm.decode_itanium_mangled(sym) if sym.startswith("_Z") else (sym, "")
            if not clean_g:
                continue
            globals_.append({
                "target_ref": parts[0].lower(),
                "name": clean_g,
                "type": "data",
                "section": ".data",
                "unit": "data_symbols",
                "tier": "high",
                "source": f"{project_name}/{dp.name}",
            })

    units_out = [
        {
            "unit": u,
            "module": project_name,
            "source_file": u if u.endswith((".cpp", ".c", ".cc")) else "",
            "toolchain": toolchain,
            "flags": [],
            "defines": [],
            "function_count": cnt,
        }
        for u, cnt in sorted(unit_counts.items())
        if cnt > 0
    ]

    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": src_label,
            "credit": credit or f"Public Nintendo Switch symbol index ({project_name})",
            "profile": project_name,
        },
        functions=functions,
        units=units_out,
        globals_=globals_,
    )


def import_cro_symbols(
    input_path: str | pathlib.Path,
    dest_facts_db: str | pathlib.Path,
    *,
    project_name: str = "3ds-cro",
    toolchain: str = "arm/gcc",
    credit: str = "",
) -> dict[str, Any]:
    """Import clean-room exported symbol tables from Nintendo 3DS `CRO0` (`.cro` / `.crs`) modules.

    Reads ONLY the `CRO0` ExportNamedSymbolTable (`0xD0`) and ExportStrings — never stores binary code bytes.
    """
    import struct as _struct

    p = pathlib.Path(input_path)
    files = sorted(fp for fp in p.rglob("*") if fp.is_file() and fp.suffix.lower() in (".cro", ".crs")) if p.is_dir() else [p]
    functions: list[dict[str, Any]] = []
    unit_counts: dict[str, int] = {}
    seen_refs: set[str] = set()

    for fp in files:
        raw = fp.read_bytes()
        if len(raw) < 0x138 or raw[0x80:0x84] != b"CRO0":
            continue
        exp_off, exp_num = _struct.unpack_from("<II", raw, 0xD0)
        if not exp_num or exp_off + exp_num * 8 > len(raw):
            continue
        uname = fp.name
        for i in range(exp_num):
            nm_off, seg_off = _struct.unpack_from("<II", raw, exp_off + i * 8)
            if nm_off <= 0 or nm_off >= len(raw):
                continue
            nul = raw.find(b"\x00", nm_off)
            if nul < 0:
                continue
            raw_sym = raw[nm_off:nul].decode("utf-8", errors="replace").strip()
            if not raw_sym:
                continue
            clean_nm, cls = factsm.decode_itanium_mangled(raw_sym) if raw_sym.startswith("_Z") else (raw_sym, "")
            if not clean_nm:
                continue
            safe_ref_sym = re.sub(r"[^A-Za-z0-9_.:~-]", "_", raw_sym)[:160]
            tref = f"unit:{uname}::{safe_ref_sym}"
            if tref in seen_refs:
                continue
            seen_refs.add(tref)
            functions.append({
                "target_ref": tref,
                "address": f"0x{seg_off:08x}",
                "size": None,
                "name": clean_nm,
                "decorated": raw_sym if raw_sym != clean_nm else "",
                "unit": uname,
                "module": project_name,
                "toolchain": toolchain,
                "class_name": cls,
                "tier": "high",
                "source": f"cro0:{uname}",
                "cite": f"// @ {uname}+0x{seg_off:x} ({project_name} CRO0 export)",
            })
            unit_counts[uname] = unit_counts.get(uname, 0) + 1

    units_out = [
        {"unit": u, "module": project_name, "source_file": "", "toolchain": toolchain, "flags": [], "defines": [], "function_count": cnt}
        for u, cnt in sorted(unit_counts.items()) if cnt > 0
    ]
    return factsm.build_facts_db(
        dest_facts_db,
        meta={
            "source": f"cro0:{project_name}",
            "credit": credit or f"Nintendo 3DS CRO0 exported symbol table index ({project_name})",
            "profile": project_name,
        },
        functions=functions,
        units=units_out,
    )



