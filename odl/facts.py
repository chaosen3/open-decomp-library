"""Generalized read-only symbol & type facts database (`facts.sqlite3`).

Preserves the security architecture of boardapp/pdb.py:
- Lives in a SEPARATE SQLite file from the main library DB, opened strictly read-only
  (`mode=ro` + `PRAGMA query_only=ON`) per request so writes can never touch it.
- Built atomically into `*.new`, verified, VACUUMed, and atomically swapped in place.
- Instant clean takedown deletes only the facts file without touching claims or history.
- Every answer carries explicit provenance (`source`, `credit`, `cite`, `tier`).
"""
from __future__ import annotations

import array
import bisect
import itertools
import json
import math
import operator
import os
import pathlib
import re
import sqlite3
import threading
from collections.abc import Callable, Iterable
from typing import Any

from . import msvcname, store

NOT_LOADED = "Symbol facts database is not loaded yet."

FACTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS facts_meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS facts_functions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    size INTEGER,
    name TEXT NOT NULL,
    decorated TEXT NOT NULL DEFAULT '',
    unit TEXT NOT NULL DEFAULT '',
    module TEXT NOT NULL DEFAULT '',
    toolchain TEXT NOT NULL DEFAULT '',
    class_name TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT 'high',
    source TEXT NOT NULL DEFAULT '',
    cite TEXT NOT NULL DEFAULT '',
    params TEXT NOT NULL DEFAULT '[]',
    locals TEXT NOT NULL DEFAULT '[]',
    inlined TEXT NOT NULL DEFAULT '[]');
CREATE INDEX IF NOT EXISTS ff_target ON facts_functions(target_ref);
CREATE INDEX IF NOT EXISTS ff_address ON facts_functions(address);
CREATE INDEX IF NOT EXISTS ff_unit ON facts_functions(unit);
CREATE INDEX IF NOT EXISTS ff_class ON facts_functions(class_name);

CREATE TABLE IF NOT EXISTS facts_types(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'struct',
    size INTEGER,
    bases TEXT NOT NULL DEFAULT '[]',
    fields TEXT NOT NULL DEFAULT '[]',
    header TEXT NOT NULL DEFAULT '',
    method_count INTEGER,
    source TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS ft_name ON facts_types(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS facts_units(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit TEXT NOT NULL UNIQUE,
    module TEXT NOT NULL DEFAULT '',
    source_file TEXT NOT NULL DEFAULT '',
    toolchain TEXT NOT NULL DEFAULT '',
    flags TEXT NOT NULL DEFAULT '[]',
    defines TEXT NOT NULL DEFAULT '[]',
    function_count INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS facts_globals(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT '',
    section TEXT NOT NULL DEFAULT '',
    unit TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT 'high',
    source TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS fg_target ON facts_globals(target_ref);

CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
    name,
    kind UNINDEXED,
    ref UNINDEXED,
    tier UNINDEXED,
    source UNINDEXED
);
"""


_PROJECT_TITLES = {
    "spore": "Spore",
    "f3decomp": "Fallout 3",
    "fnvdecomp": "Fallout: New Vegas",
    "fnv-sugarbombs": "FNV SugarBombs Portboard",
    "f4decomp": "Fallout 4",
    "oblivion": "Oblivion",
    "nwn2-aesir": "Neverwinter Nights 2",
    "nwn1": "Neverwinter Nights 1",
    "msvc2012-c2": "MSVC 2012 c2.dll",
    "saints-row-4": "Saints Row IV",
    "jedi-outcast": "Jedi Outcast",
    "jedi-academy": "Jedi Academy",
    "melee": "Super Smash Bros. Melee",
    "zeldaret-tp": "Zelda: Twilight Princess",
    "zeldaret-tww": "Zelda: The Wind Waker",
    "gta4-libertyrecomp": "GTA IV (LibertyRecomp X360)",
    "fnv-x360": "Fallout: New Vegas (Xbox 360)",
    "oblivion-remastered": "Oblivion Remastered (2025 x64)",
    "spore-2008": "Spore (2008-02 VC7.1)",
    "papermario": "Paper Mario (N64)",
    "sf64": "Star Fox 64 (N64)",
    "yoshis-story": "Yoshi's Story (N64)",
    "pokeemerald": "Pokemon Emerald (GBA)",
    "pokefirered": "Pokemon FireRed (GBA)",
    "zeldaret-tmc": "Zelda: The Minish Cap (GBA)",
    "zeldaret-botw": "Zelda: Breath of the Wild (Switch)",
    "odyssey": "Super Mario Odyssey (Switch)",
    "sotn-ps1": "Castlevania: SOTN (PS1)",
    "pokeheartgold": "Pokemon HeartGold (NDS)",
    "pokemon-y-3ds": "Pokemon Y (3DS CRO0)",
    "cyberpunk2077": "Cyberpunk 2077",
    "skyrim-se": "Skyrim Special Edition",
}


class _FactsFile:
    """What the overview answers need from one facts file, as it was when its stamp was taken."""

    def __init__(self, stamp: tuple[int, ...], meta: dict[str, str], entry: dict[str, Any]):
        self.stamp = stamp
        self.meta = meta
        self.entry = entry                                  # one item of list_facts_dbs
        self.overview: dict[int, tuple[dict[str, int], list[dict[str, Any]]]] = {}      # unit limit -> summary's numbers
        self.type_names: _TypeNames | None = None           # see _type_names
        self.type_names_lock = threading.Lock()
        self.unit_names: _UnitNames | None = None           # see _unit_names
        self.unit_names_lock = threading.Lock()


# Every page asks for the list, and opening each database for it took longer than the page. A facts file is only ever
# replaced as a whole (build_facts_db), so name, time, size and file number say whether it is still the one that was read.
_KNOWN_PATHS = 16
_known: dict[str, dict[str, _FactsFile]] = {}               # path asked for -> file -> what it held
_known_lock = threading.Lock()


def _stamp(path: str | pathlib.Path) -> tuple[int, ...] | None:
    """Says whether a facts file is still the one that was read. None if there is no such file."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _facts_files(path: str | pathlib.Path | None) -> list[_FactsFile]:
    """The facts files behind `path` in display order. Shared between threads: callers must copy what they hand out."""
    if not path:
        return []
    p = pathlib.Path(path)
    files: list[pathlib.Path] = []
    if p.is_dir():
        files = sorted(fp for fp in p.glob("*.sqlite3") if fp.is_file() and not fp.name.endswith(".new"))
    elif p.is_file():
        files = [p]
    else:
        # Seamless upgrade: if ODL_FACTS=/data/facts.sqlite3 is unset/moved into /data/facts/
        alt = p.with_suffix("")
        if alt.is_dir():
            files = sorted(fp for fp in alt.glob("*.sqlite3") if fp.is_file() and not fp.name.endswith(".new"))
    with _known_lock:
        before = _known.get(str(p), {})
    now: dict[str, _FactsFile] = {}
    order = ("spore", "f3decomp", "fnvdecomp", "f4decomp", "oblivion", "nwn2-aesir", "nwn1", "msvc2012-c2", "saints-row-4")
    for fp in files:
        stamp = _stamp(fp)          # before the read: a file replaced meanwhile then no longer fits its stamp
        if stamp is None:
            continue
        old = before.get(str(fp))
        if old is not None and old.stamp == stamp:
            now[str(fp)] = old
            continue
        conn = open_readonly(fp)
        if conn is None:
            continue                # not remembered, so the next request tries again
        try:
            meta = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM facts_meta").fetchall()}
            fn_raw = meta.get("function_count", "")
            fn_cnt = int(fn_raw) if str(fn_raw).isdigit() else conn.execute("SELECT COUNT(*) FROM facts_functions").fetchone()[0]
        except sqlite3.Error:
            continue
        finally:
            conn.close()
        pid = (meta.get("profile") or fp.stem).strip().lower()
        now[str(fp)] = _FactsFile(stamp, meta, {
            "project": pid,
            "title": _PROJECT_TITLES.get(pid, pid),
            "path": str(fp),
            "functions": fn_cnt,
            "source": meta.get("source", fp.name),
            "credit": meta.get("credit", ""),
            "built_at": meta.get("built_at", ""),
        })
    with _known_lock:
        _known[str(p)] = now
        while len(_known) > _KNOWN_PATHS:
            del _known[next(iter(_known))]
    return sorted(now.values(), key=lambda f: (order.index(f.entry["project"]) if f.entry["project"] in order else 99, f.entry["project"]))


def list_facts_dbs(path: str | pathlib.Path | None) -> list[dict[str, Any]]:
    """Discover one or more read-only facts SQLite databases from a file path or directory."""
    return [dict(f.entry) for f in _facts_files(path)]


def _select_files(path: str | pathlib.Path | None, project: str = "") -> list[_FactsFile]:
    files = _facts_files(path)
    want = (project or "").strip().lower()
    if want:
        matched = [f for f in files if f.entry["project"] == want or pathlib.Path(f.entry["path"]).stem.lower() == want]
        if not matched:
            raise store.StoreError(404, f"no symbol facts mounted for project {project!r}")
        return matched
    return files


def _select_dbs(path: str | pathlib.Path | None, project: str = "") -> list[dict[str, Any]]:
    return [dict(f.entry) for f in _select_files(path, project)]


def open_readonly(path: str | pathlib.Path) -> sqlite3.Connection | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        uri = pathlib.Path(path).absolute().as_uri() + "?mode=ro"       # SQLite follows links itself
        conn = sqlite3.connect(uri, uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        return conn
    except sqlite3.Error:
        return None


def get_meta(path: str | pathlib.Path, *, project: str = "") -> dict[str, str] | None:
    files = _facts_files(path)
    want = (project or "").strip().lower()
    if want:
        files = [f for f in files if f.entry["project"] == want]
    if not files:
        return None
    if len(files) == 1:
        m = dict(files[0].meta)
        m.setdefault("profile", files[0].entry["project"])
        return m
    dbs = [f.entry for f in files]
    total_fns = sum(d["functions"] for d in dbs)
    return {
        "source": f"{len(dbs)} project symbol databases",
        "projects": ",".join(d["project"] for d in dbs),
        "function_count": str(total_fns),
    }


def build_facts_db(
    dest_path: str | pathlib.Path,
    *,
    meta: dict[str, str],
    functions: list[dict[str, Any]],
    types: list[dict[str, Any]] | None = None,
    units: list[dict[str, Any]] | None = None,
    globals_: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a fresh read-only facts SQLite database atomically (`*.new` -> `os.replace`)."""
    dest = pathlib.Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".new")
    if tmp.exists():
        tmp.unlink()

    conn = sqlite3.connect(str(tmp))
    try:
        conn.executescript(FACTS_SCHEMA)
        default_source = meta.get("source", "project-symbols")
        for k, v in meta.items():
            conn.execute("INSERT OR REPLACE INTO facts_meta(key, value) VALUES(?,?)", (str(k), str(v)))

        fn_count = 0
        for f in functions:
            tref = store.norm_target(f.get("target_ref") or f.get("address"))
            addr = tref if tref.startswith("0x") else str(f.get("address") or "")
            name = str(f.get("name") or tref)
            cls_name = str(f.get("class_name") or "")
            if not cls_name and "::" in name:
                cls_name = name.rsplit("::", 1)[0]
            src = str(f.get("source") or default_source)
            tier = str(f.get("tier") or "high")
            cite = str(f.get("cite") or f"// src: {src} {tref}")
            conn.execute(
                "INSERT INTO facts_functions(target_ref, address, size, name, decorated, unit, module, toolchain, "
                "class_name, tier, source, cite, params, locals, inlined) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    tref, addr, f.get("size"), name, str(f.get("decorated") or ""),
                    str(f.get("unit") or ""), str(f.get("module") or ""), str(f.get("toolchain") or ""),
                    cls_name, tier, src, cite,
                    json.dumps(f.get("params") or []),
                    json.dumps(f.get("locals") or []),
                    json.dumps(f.get("inlined") or []),
                ),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (name, "function", tref, tier, src),
            )
            fn_count += 1

        ty_count = 0
        for t in types or []:
            name = str(t["name"])
            src = str(t.get("source") or default_source)
            conn.execute(
                "INSERT INTO facts_types(name, kind, size, bases, fields, header, method_count, source) VALUES(?,?,?,?,?,?,?,?)",
                (
                    name, str(t.get("kind") or "struct"), t.get("size"),
                    json.dumps(t.get("bases") or []), json.dumps(t.get("fields") or []),
                    str(t.get("header") or ""), t.get("method_count"), src,
                ),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (name, "type", name, "high", src),
            )
            ty_count += 1

        un_count = 0
        for u in units or []:
            uname = str(u["unit"])
            conn.execute(
                "INSERT OR REPLACE INTO facts_units(unit, module, source_file, toolchain, flags, defines, function_count) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    uname, str(u.get("module") or ""), str(u.get("source_file") or ""),
                    str(u.get("toolchain") or ""), json.dumps(u.get("flags") or []),
                    json.dumps(u.get("defines") or []), int(u.get("function_count") or 0),
                ),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (uname, "unit", uname, "high", default_source),
            )
            un_count += 1

        gl_count = 0
        for g in globals_ or []:
            tref = store.norm_target(g.get("target_ref") or g.get("address"))
            name = str(g["name"])
            src = str(g.get("source") or default_source)
            tier = str(g.get("tier") or "high")
            conn.execute(
                "INSERT INTO facts_globals(target_ref, name, type, section, unit, tier, source) VALUES(?,?,?,?,?,?,?)",
                (tref, name, str(g.get("type") or ""), str(g.get("section") or ""), str(g.get("unit") or ""), tier, src),
            )
            conn.execute(
                "INSERT INTO facts_fts(name, kind, ref, tier, source) VALUES(?,?,?,?,?)",
                (name, "global", tref, tier, src),
            )
            gl_count += 1

        conn.execute("INSERT OR REPLACE INTO facts_meta(key, value) VALUES('built_at', ?)", (store.utc_now(),))
        conn.execute("INSERT OR REPLACE INTO facts_meta(key, value) VALUES('function_count', ?)", (str(fn_count),))
        conn.commit()
        conn.execute("VACUUM")
    finally:
        conn.close()

    os.replace(str(tmp), str(dest))
    return {"path": str(dest), "functions": fn_count, "types": ty_count, "units": un_count, "globals": gl_count}


def takedown(path: str | pathlib.Path) -> bool:
    p = pathlib.Path(path)
    if p.is_file():
        p.unlink()
        return True
    return False


# Where the addresses of each length are in one facts file, in text order: length -> [(first address, first address
# after them that has another length, or None)]. Most files have one length and so one entry.
_AddressRuns = dict[int, list[tuple[str, str | None]]]

_KNOWN_RUNS = 256
_JUMPS = 64             # runs looked up one by one before the rest of the file is read in one pass
_runs: dict[str, tuple[tuple[int, ...], _AddressRuns]] = {}     # file -> its stamp, what it held
_reading: dict[str, threading.Lock] = {}        # file being read -> held by the thread that reads it
_runs_lock = threading.Lock()


def _open_stamped(path: str) -> tuple[sqlite3.Connection | None, tuple[int, ...] | None]:
    """A connection and the stamp of the file it reads; no stamp if the file was replaced while it was opened."""
    before = _stamp(path)
    conn = open_readonly(path)
    return conn, before if _stamp(path) == before else None


def _address_runs(conn: sqlite3.Connection, path: str, stamp: tuple[int, ...] | None) -> _AddressRuns:
    """The address runs of the file behind `conn`, read once for each file. Shared between threads: never change one."""
    with _runs_lock:
        known = _runs.get(path)
        if known is not None and known[0] == stamp:
            return known[1]
        reading = _reading.setdefault(path, threading.Lock())
    with reading:       # threads that come together for a new file wait for one of them to read it
        with _runs_lock:
            known = _runs.get(path)
        if known is not None and known[0] == stamp:
            return known[1]
        runs = _read_address_runs(conn)
        with _runs_lock:
            _reading.pop(path, None)
            if stamp is not None:
                _runs.pop(path, None)
                _runs[path] = (stamp, runs)
                while len(_runs) > _KNOWN_RUNS:
                    del _runs[next(iter(_runs))]
    return runs


def _read_address_runs(conn: sqlite3.Connection) -> _AddressRuns:
    cur = conn.cursor()
    cur.row_factory = None
    sql = "SELECT address, length(address) FROM facts_functions WHERE address < x''"       # text only: a blob sorts after it
    starts: list[tuple[str, int]] = []
    start = cur.execute(f"{sql} ORDER BY address LIMIT 1").fetchone()
    while start and len(starts) < _JUMPS:
        starts.append(start)
        start = cur.execute(f"{sql} AND address > ? AND length(address) <> ? ORDER BY address LIMIT 1", start).fetchone()
    if start:
        rows = cur.execute(f"{sql} AND address >= ? ORDER BY address", start[:1])
        starts += [next(group) for _, group in itertools.groupby(rows, key=operator.itemgetter(1))]
    runs: _AddressRuns = {}
    for (first, length), after in itertools.zip_longest(starts, starts[1:]):
        runs.setdefault(length, []).append((first, after[0] if after else None))
    return runs


def _rows_below(conn: sqlite3.Connection, runs: _AddressRuns, addr: str, limit: int) -> list[sqlite3.Row]:
    """The `limit` functions closest below `addr` whose address is as long as `addr`, closest first.

    Asking SQLite for `length(address) = ?` instead makes it walk over every address of another length on the way, which
    is the whole index when `addr` comes from a project with longer or shorter addresses."""
    same = runs.get(len(addr), [])
    rows: list[sqlite3.Row] = []
    for first, after in reversed(same[:bisect.bisect_left(same, addr, key=lambda run: run[0])]):
        rows += conn.execute(
            "SELECT target_ref, address, name, size FROM facts_functions "
            "WHERE address >= ? AND address < ? ORDER BY address DESC LIMIT ?",
            (first, addr if after is None else min(addr, after), limit - len(rows)),
        ).fetchall()
        if len(rows) >= limit:
            break
    return rows


def _containing_function(conn: sqlite3.Connection, addr: str, path: str, stamp: tuple[int, ...] | None) -> dict[str, Any] | None:
    """If `addr` falls inside a known function body [start, start + size), return its info. `path` and `stamp` are
    those of the file behind `conn`, from `_open_stamped`."""
    if not addr.startswith("0x"):
        return None
    try:
        a = int(addr, 16)
    except ValueError:
        return None
    for r in _rows_below(conn, _address_runs(conn, path, stamp), addr, 4):
        sz = r["size"] or 0
        if sz <= 0:
            continue
        try:
            start = int(r["address"], 16)
        except ValueError:
            continue
        if start < a < start + sz:
            count, _ = _names_at(conn, r["target_ref"], r["name"], 0)
            return {"target": r["target_ref"], "address": r["address"], "name": r["name"], "size": sz,
                    "offset": f"+0x{a - start:x}", "names_at_address": count}
    return None


OTHER_NAMES_SHOWN = 10


def _names_at(conn: sqlite3.Connection, tref: str, name: str, shown: int = OTHER_NAMES_SHOWN) -> tuple[int, list[str]]:
    """How many different names the function at `tref` has, and some of those that are not `name`. The linker folds
    functions with identical code, so one address can carry thousands of unrelated names."""
    where = "FROM facts_functions WHERE (target_ref = ? OR address = ?)"
    count = conn.execute(f"SELECT COUNT(DISTINCT name) {where}", (tref, tref)).fetchone()[0]
    if count < 2 or not shown:
        return count, []
    rows = conn.execute(
        f"SELECT name {where} AND name <> ? GROUP BY name ORDER BY MIN(id) LIMIT ?", (tref, tref, name, shown)).fetchall()
    return count, [r[0] for r in rows]


def _match_in_project(d: dict[str, Any], tref: str) -> dict[str, Any] | None:
    """What one database has at `tref`, in short: a function that starts there, or one that contains it."""
    conn, stamp = _open_stamped(d["path"])
    if conn is None:
        return None
    try:
        row = conn.execute(
            "SELECT target_ref, address, name, size FROM facts_functions WHERE target_ref = ? OR address = ? LIMIT 1", (tref, tref)
        ).fetchone()
        if row:
            hit = {"target": row["target_ref"], "address": row["address"], "name": row["name"], "size": row["size"],
                   "names_at_address": _names_at(conn, tref, row["name"], 0)[0]}
        else:
            hit = _containing_function(conn, tref, d["path"], stamp)
    finally:
        conn.close()
    if hit is None:
        return None
    return {"project": d["project"], "match": "exact" if row else "inside", **hit}


def other_projects_note(tref: str, primary: str, others: list[dict[str, Any]]) -> str:
    """One sentence for a reply that had to choose between projects."""
    shown = ", ".join(
        f"{o['project']} ({o['name'][:120]}" + (f", {o['offset']} inside it)" if o["match"] == "inside" else ")") for o in others[:5])
    more = f" and {len(others) - 5} more" if len(others) > 5 else ""
    return f"{tref} also matches in {shown}{more}; this answer is from {primary}. Pass project to choose."


def _lookup_function_single(db_path: str, proj: str, tref: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    conn, stamp = _open_stamped(db_path)
    if conn is None:
        return None, None
    try:
        row = conn.execute(
            "SELECT * FROM facts_functions WHERE target_ref = ? OR address = ? LIMIT 1", (tref, tref)
        ).fetchone()
        if not row:
            return None, _containing_function(conn, tref, db_path, stamp)
        meta = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM facts_meta").fetchall()}
        fn = dict(row)
        for k in ("params", "locals", "inlined"):
            fn[k] = json.loads(fn[k] or "[]")
        unit = None
        if fn["unit"]:
            urow = conn.execute("SELECT * FROM facts_units WHERE unit = ?", (fn["unit"],)).fetchone()
            if urow:
                unit = dict(urow)
                unit["flags"] = json.loads(unit["flags"] or "[]")
                unit["defines"] = json.loads(unit["defines"] or "[]")
        cls = None
        if fn["class_name"]:
            crow, _ = _find_type_row_in_conn(conn, _clean_type_query(fn["class_name"]), allow_suffix=True)
            if crow:
                cls = dict(crow)
                cls["bases"] = json.loads(cls["bases"] or "[]")
                cls["fields"] = json.loads(cls["fields"] or "[]")
        names_at_address, other_names = _names_at(conn, tref, fn["name"])
        return {
            "target": tref,
            "project": proj,
            "function": fn,
            "names_at_address": names_at_address,
            "other_names": other_names,
            "unit": unit,
            "type": cls,
            "provenance": {
                "source": fn["source"] or meta.get("source", ""),
                "credit": meta.get("credit", ""),
                "drop": meta.get("drop_id", ""),
                "project": proj,
                "tier": fn["tier"],
                "unverified": fn["tier"] in ("medium", "low"),
            },
            "cite": fn["cite"],
        }, None
    finally:
        conn.close()


def lookup_function(path: str | pathlib.Path, target: str, *, project: str = "") -> dict[str, Any]:
    """The function that starts at `target`, from the first project that has one.

    Games share address ranges, so without `project` the other projects that match are listed in `other_projects`
    (`match` is `exact` or `inside`) and `note` says so. The 404 for an address inside a function does the same.
    """
    dbs = _select_dbs(path, project)
    if not dbs:
        raise store.StoreError(404, NOT_LOADED)
    tref = store.norm_target(target)
    found: dict[str, Any] | None = None
    chosen: dict[str, Any] | None = None
    first_inside: tuple[dict[str, Any], dict[str, Any]] | None = None
    for d in dbs:
        res, inside = _lookup_function_single(d["path"], d["project"], tref)
        if res is not None:
            found, chosen = res, d
            break
        if inside and first_inside is None:
            first_inside = (d, inside)
    if chosen is None and first_inside:
        chosen = first_inside[0]
    others: list[dict[str, Any]] = []
    if chosen is not None and not (project or "").strip():
        hits = (_match_in_project(d, tref) for d in dbs if d is not chosen)
        others = sorted((h for h in hits if h), key=lambda h: h["match"] != "exact")
    extra = {"other_projects": others, "note": other_projects_note(tref, chosen["project"], others)} if others else {}
    if found is not None:
        return {**found, **extra}
    if first_inside:
        d, inside = first_inside
        inside_out = {**inside, "project": d["project"]}
        raise store.StoreError(
            404,
            f"no function starts at {tref}; it is inside {inside['name'][:120]} ({inside['address']}, {inside['offset']}, {inside['size']} bytes)"
            + (f". {extra['note']}" if extra else ""),
            {"inside": inside_out, **extra},
        )
    for d in dbs:      # data has no function facts, but its name says what the address is (a class's vftable, say)
        conn = open_readonly(d["path"])
        if conn is None:
            continue
        try:
            g = conn.execute("SELECT name, tier, source FROM facts_globals WHERE target_ref = ? ORDER BY id LIMIT 1", (tref,)).fetchone()
        finally:
            conn.close()
        if g:
            shown = msvcname.decode(g[0]).name if g[0].startswith("?") else g[0]
            raise store.StoreError(
                404, f"no function starts at {tref}; it is data: {shown[:200]} ({d['project']})",
                {"global": {"address": tref, "name": shown, "symbol": g[0], "tier": g[1], "source": g[2], "project": d["project"]}},
            )
    raise store.StoreError(404, f"no symbol facts found for {tref}")


def _clean_type_query(raw: str) -> str:
    cleaned = re.sub(r"^(?:class|struct|union|enum)\s+", "", (raw or "").strip(), flags=re.I)
    cleaned = re.sub(r"^::", "", cleaned)
    cleaned = re.sub(r"^(?:RE|Spore)::", "", cleaned)
    return cleaned.strip()


def _like_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_richness(row: sqlite3.Row | dict[str, Any]) -> tuple[int, int]:
    fields_raw = row["fields"] if row["fields"] is not None else "[]"
    has_fields = 1 if (fields_raw and fields_raw != "[]") else 0
    sz = row["size"] if isinstance(row["size"], int) else 0
    return (has_fields, sz)


class _KeptNames:
    """Which rows of a table have a name, or end in `::` and a name, without reading the table for it.

    Kept are 16 bytes for each name and for each `::` in it, as a sorted hash and the row id. A hash can be shared, so
    the rows found are still compared by SQL; a name that is not found is not in the file.
    """

    def __init__(self, rows: Iterable[Any]):
        hashes, ids = array.array("q"), array.array("q")
        self.count = 0
        for row_id, raw in rows:
            self.count += 1
            if raw is None:                 # a file made elsewhere: such a row has no name to ask for
                continue
            low = raw.lower().split(b"\0", 1)[0]        # of bytes: folds A-Z only. Both, and the NUL, as NOCASE and LIKE do
            hashes.append(hash(low))
            ids.append(row_id)
            at = low.find(b"::")
            while at >= 0:
                hashes.append(hash(low[at:]))
                ids.append(row_id)
                at = low.find(b"::", at + 1)
        # Sorted in 64 parts, by the top bits of the hash: one sort of them all stops every other thread of the server
        # for as long as it takes (a quarter of a second for 700,000 entries). The order is that of one stable sort.
        parts: list[list[int]] = [[] for _ in range(64)]
        for i, h in enumerate(hashes):
            parts[(h >> 58) + 32].append(i)
        self._hashes, self._ids = array.array("q"), array.array("q")
        for part in parts:
            part.sort(key=hashes.__getitem__)
            self._hashes.extend(hashes[i] for i in part)
            self._ids.extend(ids[i] for i in part)

    def rows(self, name: str, *, suffix: bool = False) -> list[int]:
        """Ids of the rows that can be called `name` (or, with `suffix`, end in `::name`)."""
        h = hash((("::" if suffix else "") + name).encode("utf-8").lower().split(b"\0", 1)[0])
        lo = bisect.bisect_left(self._hashes, h)
        return self._ids[lo:bisect.bisect_right(self._hashes, h, lo)].tolist()


class _TypeNames(_KeptNames):
    """The names in facts_types: `LIKE '%::Name'` cannot use an index, so each such question read every type of the file."""

    def __init__(self, conn: sqlite3.Connection):
        super().__init__(conn.execute("SELECT id, CAST(name AS BLOB) FROM facts_types"))


class _UnitNames:
    """The unit names in facts_units and, one row for each spelling, in facts_functions.

    Both columns have an index, but not one that finds a name written in other case."""

    def __init__(self, conn: sqlite3.Connection):
        self.units = _KeptNames(conn.execute("SELECT rowid, CAST(unit AS BLOB) FROM facts_units"))
        spellings = conn.execute(
            "SELECT min(rowid), CAST(unit AS BLOB), COUNT(*) FROM facts_functions GROUP BY unit").fetchall()
        self.functions = _KeptNames((row_id, raw) for row_id, raw, _ in spellings)
        self.total = sum(n for _, _, n in spellings)
        self._many = {row_id: n for row_id, _, n in spellings if n * n >= self.total}

    def count(self, fn_ids: list[int]) -> int:
        """Functions in the units with these rows, or 0 if so few that fetching them all costs next to nothing."""
        return sum(self._many.get(i, 0) for i in fn_ids)


_MAX_TYPE_IDS = 5000            # in one statement; a name with more rows than this is looked for in the whole table


def _read_names(f: _FactsFile, read: Callable[[sqlite3.Connection], Any]) -> Any:
    """What `read` makes of the file, or None if it is unreadable or no longer the file that was listed."""
    conn = open_readonly(f.entry["path"])
    if conn is None:
        return None
    try:
        names = read(conn)
        return names if _stamp(f.entry["path"]) == f.stamp else None
    except (OSError, sqlite3.Error):
        return None
    finally:
        conn.close()


def _type_names(f: _FactsFile) -> _TypeNames | None:
    """The type names of one facts file, read once per file. None: unreadable or replaced, so the caller must ask the database."""
    if f.type_names is None:
        with f.type_names_lock:             # the others wait: reading the names is the expensive part
            if f.type_names is None:
                f.type_names = _read_names(f, _TypeNames)
    return f.type_names


def _unit_names(f: _FactsFile) -> _UnitNames | None:
    """The unit names of one facts file, as `_type_names`. Reading them costs less than one scan for a unit did."""
    if f.unit_names is None:
        with f.unit_names_lock:
            if f.unit_names is None:
                f.unit_names = _read_names(f, _UnitNames)
    return f.unit_names


def _first_of_unit(conn: sqlite3.Connection, unit: str, limit: int, rows: int) -> list[sqlite3.Row] | None:
    """The first `limit` functions of a unit if they are among the first `rows` of the file, else None."""
    last = conn.execute("SELECT target_ref FROM facts_functions ORDER BY target_ref LIMIT 1 OFFSET ?", (rows,)).fetchone()
    if last is None:
        return None
    fns = conn.execute(
        "SELECT target_ref, name, size, tier, toolchain FROM facts_functions "
        "WHERE target_ref <= ? AND unit = ? COLLATE NOCASE ORDER BY target_ref LIMIT ?", (last[0], unit, limit)).fetchall()
    return fns if len(fns) == limit else None


def _open_listed(f: _FactsFile) -> tuple[sqlite3.Connection | None, bool]:
    """A connection, and whether it reads the file that `f` stands for: if not, row ids kept with `f` are not its rows."""
    conn, stamp = _open_stamped(f.entry["path"])
    return conn, stamp == f.stamp


def _may_have_type(f: _FactsFile, name: str) -> bool:
    """False if the names of `f` have been read and `name` is not one of them. Does not read them."""
    names = f.type_names
    return names is None or bool(names.rows(name))


def warm(path: str | pathlib.Path | None) -> None:
    """Read once what is kept for each facts file (address lengths, type names and unit names), so that no visitor waits for it.

    For a thread beside a server that has just started. A file that is missing or cannot be read is left to the request
    that asks for it, and so is one that is replaced later."""
    try:
        for f in _facts_files(path):            # the addresses of all files first: they are quick, and most pages need them
            conn, stamp = _open_stamped(f.entry["path"])
            if conn is None:
                continue
            try:
                _address_runs(conn, f.entry["path"], stamp)
            except sqlite3.Error:
                pass
            finally:
                conn.close()
        for f in _facts_files(path):
            _type_names(f)
            _unit_names(f)
    except OSError:                             # the folder itself cannot be read
        pass


def _type_names_of_conn(conn: sqlite3.Connection) -> _TypeNames | None:
    """The names `_type_names` keeps for the file of `conn`, or None when nothing has read them yet.

    They are not read here: `conn` may still be on a file that was replaced, and for one question a scan is cheaper."""
    try:
        stamp = _stamp(conn.execute("PRAGMA database_list").fetchone()[2])
    except (OSError, sqlite3.Error):
        return None
    with _known_lock:
        return next((f.type_names for files in _known.values() for f in files.values()
                     if f.stamp == stamp and f.type_names is not None), None)


def _suffix_where(names: _TypeNames | None, cleaned: str) -> tuple[str, tuple[Any, ...]] | None:
    """WHERE clause for the types called `...::cleaned`, limited to the rows that can be. None: there are none."""
    where, args = "name LIKE ? ESCAPE '\\' COLLATE NOCASE", ("%::" + _like_escape(cleaned),)
    if names is None or "\0" in cleaned or len(cleaned) > 4000:      # LIKE stops at a NUL and refuses a long pattern
        return where, args
    ids = names.rows(cleaned, suffix=True)
    if not ids:
        return None
    if len(ids) > _MAX_TYPE_IDS:
        return where, args
    return f"id IN ({','.join(map(str, ids))}) AND {where}", args


def _find_type_row_in_conn(
    conn: sqlite3.Connection,
    cleaned: str,
    *,
    allow_suffix: bool = True,
) -> tuple[sqlite3.Row | None, list[str]]:
    """Resolve a type row by exact name first, then unambiguous `::Name` suffix match.

    Returns `(row, ambiguous_names)`. When `row` is None and `ambiguous_names` is non-empty,
    multiple distinct qualified types share that suffix.
    """
    if not cleaned:
        return None, []
    row = conn.execute(
        "SELECT * FROM facts_types WHERE name = ? COLLATE NOCASE "
        "ORDER BY (CASE WHEN fields != '[]' THEN 0 ELSE 1 END), name != ?, COALESCE(size, 0) DESC LIMIT 1",
        (cleaned, cleaned),      # `node` and `Node` may be two types
    ).fetchone()
    if row is not None:
        return row, []
    if not allow_suffix:
        return None, []
    where = _suffix_where(_type_names_of_conn(conn), cleaned)
    if where is None:
        return None, []
    srows = conn.execute(
        f"SELECT * FROM facts_types WHERE {where[0]} "
        "ORDER BY (CASE WHEN fields != '[]' THEN 0 ELSE 1 END), COALESCE(size, 0) DESC, length(name), name LIMIT 40",
        where[1],
    ).fetchall()
    if not srows:
        return None, []
    by_low: dict[str, sqlite3.Row] = {}
    for r in srows:
        k = str(r["name"]).lower()
        if k not in by_low:
            by_low[k] = r
    if len(by_low) == 1:
        return next(iter(by_low.values())), []
    names = sorted((str(r["name"]) for r in by_low.values()), key=lambda s: (len(s), s.lower()))
    return None, names[:10]


_MAX_HINT_IDS = 1000             # found in one scan to answer two patterns from


def _collect_type_hints_in_conn(
    conn: sqlite3.Connection,
    cleaned: str,
    hints: list[str],
    *,
    limit: int = 10,
) -> None:
    if not cleaned or len(hints) >= limit:
        return
    esc = _like_escape(cleaned)
    pats = [esc + "<%", esc + "%", "%::" + esc + "%"]
    if len(cleaned) >= 4:
        pats.append("%" + esc + "%")
    seen_low = {h.lower() for h in hints}
    whole = "\0" not in cleaned          # LIKE stops at a NUL, so the two shortcuts below would not ask the same
    among = ""
    for idx, pat in enumerate(pats):
        if len(hints) >= limit or (idx == 3 and len(hints) >= 6):
            break
        if whole and idx == 2 and len(pats) == 4:
            # The last pattern finds all that this one does, so unless it finds very many names one scan does for both
            ids = [r[0] for r in conn.execute(
                "SELECT id FROM facts_types WHERE name LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?", (pats[3], _MAX_HINT_IDS + 1))]
            if not ids:
                break
            if len(ids) <= _MAX_HINT_IDS and None not in ids:
                among = f"id IN ({','.join(map(str, ids))}) AND "
        start, args = among, (pat, limit)
        if whole and idx < 2:       # a name that starts so: LIKE with a bound pattern does not use the index, a range does
            low = cleaned + ("<" if idx == 0 else "")
            start = "name >= ? COLLATE NOCASE AND name < CAST(? AS TEXT) COLLATE NOCASE AND "
            args = (low, low.encode("utf-8") + b"\xff", *args)         # no character has a byte that high
        for r in conn.execute(
            f"SELECT DISTINCT name FROM facts_types WHERE {start}name LIKE ? ESCAPE '\\' COLLATE NOCASE "
            "ORDER BY (CASE WHEN instr(name, '<') = 0 THEN 0 ELSE 1 END), length(name), name LIMIT ?",
            args,
        ).fetchall():
            nm = str(r[0])
            if nm.lower() not in seen_low and len(hints) < limit:
                seen_low.add(nm.lower())
                hints.append(nm)


def _detect_namespace_scope(dbs: list[dict[str, Any]], cleaned: str) -> dict[str, Any] | None:
    """Detect whether a missing type name actually matches a namespace/method-only scope in `facts_functions`."""
    if not cleaned:
        return None
    words = [w for w in re.findall(r"[A-Za-z0-9_]+", cleaned) if w]
    if not words or not any(len(w) >= 2 for w in words):
        return None
    fts_q = " AND ".join(f'"{w}"' for w in words)
    low_pref = cleaned.lower() + "::"
    mid_pref = "::" + low_pref
    total_cnt = 0
    approx = False
    scope_name = ""
    samples: list[str] = []
    seen_samples: set[str] = set()
    first_proj = ""

    for d_info in dbs:
        conn = open_readonly(d_info["path"])
        if conn is None:
            continue
        try:
            # 1. Fast indexed check on exact class_name (ff_class index)
            exact_cnt = int(conn.execute(
                "SELECT COUNT(*) FROM facts_functions WHERE class_name = ?",
                (cleaned,),
            ).fetchone()[0])
            if exact_cnt > 0:
                total_cnt += exact_cnt
                if not scope_name:
                    scope_name = cleaned
                    first_proj = d_info["project"]
                if len(samples) < 5:
                    for r in conn.execute(
                        "SELECT DISTINCT name FROM facts_functions WHERE class_name = ? ORDER BY name LIMIT 5",
                        (cleaned,),
                    ).fetchall():
                        nm = str(r[0])
                        if nm not in seen_samples and len(samples) < 5:
                            seen_samples.add(nm)
                            samples.append(nm)
                continue
            # 2. Fast FTS5 fallback for namespaces, nested scopes, unqualified names, or case diffs
            try:
                frows = conn.execute(
                    "SELECT name FROM facts_fts WHERE kind = 'function' AND facts_fts MATCH ? LIMIT 250",
                    (fts_q,),
                ).fetchall()
            except sqlite3.OperationalError:
                frows = []
            matched_here = 0
            for r in frows:
                nm = str(r[0])
                nlow = nm.lower()
                idx_pos = -1
                if nlow.startswith(low_pref):
                    idx_pos = len(cleaned)
                else:
                    mp = nlow.find(mid_pref)
                    if mp >= 0:
                        idx_pos = mp + 2 + len(cleaned)
                if idx_pos < 0:
                    continue
                matched_here += 1
                if not scope_name:
                    scope_name = nm[:idx_pos]
                    first_proj = d_info["project"]
                if nm not in seen_samples and len(samples) < 5:
                    seen_samples.add(nm)
                    samples.append(nm)
            if matched_here > 0:
                total_cnt += matched_here
                if len(frows) >= 250:
                    approx = True
        finally:
            conn.close()

    if total_cnt <= 0:
        return None
    return {
        "scope": scope_name or cleaned,
        "count": total_cnt,
        "approx": approx,
        "samples": samples,
        "project": first_proj,
    }


def _type_not_found_error(
    raw: str,
    hints: list[str],
    ns: dict[str, Any] | None,
) -> store.StoreError:
    extra: dict[str, Any] = {"did_you_mean": hints}
    if ns:
        cnt_lbl = f"{ns['count']}+" if ns.get("approx") else str(ns["count"])
        extra["namespace_scope"] = ns["scope"]
        extra["namespace_function_count"] = ns["count"]
        extra["namespace_functions"] = ns["samples"]
        msg = (
            f"type {raw!r} not found (found {cnt_lbl} functions under namespace/scope {ns['scope']!r} "
            f"— appears to be a namespace or method-only class, not a PDB struct; use facts_search or facts_twins)"
        )
    else:
        msg = f"type {raw!r} not found"
    return store.StoreError(404, msg, extra)


def lookup_type(path: str | pathlib.Path, name: str, *, project: str = "") -> dict[str, Any]:
    files = _select_files(path, project)
    if not files:
        raise store.StoreError(404, NOT_LOADED)
    raw = (name or "").strip()
    cleaned = _clean_type_query(raw)
    if not cleaned:
        raise store.StoreError(400, "type name is required")

    # Pass 1: exact match across all selected DBs (never let a suffix match shadow an exact match)
    for f in files:
        if not _may_have_type(f, cleaned):
            continue
        conn = open_readonly(f.entry["path"])
        if conn is None:
            continue
        try:
            row, _ = _find_type_row_in_conn(conn, cleaned, allow_suffix=False)
            if row is not None:
                d = dict(row)
                d["bases"] = json.loads(d["bases"] or "[]")
                d["fields"] = json.loads(d["fields"] or "[]")
                if d["name"] != raw:
                    d["resolved_from"] = raw
                return {"type": d, "project": f.entry["project"]}
        finally:
            conn.close()

    # Pass 2: unambiguous `::Name` suffix fallback across selected DBs
    suffix_by_low: dict[str, tuple[str, dict[str, Any]]] = {}
    ambiguous_names: list[str] = []
    seen_ambig: set[str] = set()
    for f in files:
        where = _suffix_where(f.type_names, cleaned)
        if where is None:
            continue
        conn, listed = _open_listed(f)
        if conn is None:
            continue
        try:
            if not listed:
                where = _suffix_where(None, cleaned)
            srows = conn.execute(
                f"SELECT * FROM facts_types WHERE {where[0]} "
                "ORDER BY (CASE WHEN fields != '[]' THEN 0 ELSE 1 END), COALESCE(size, 0) DESC, length(name), name LIMIT 40",
                where[1],
            ).fetchall()
            for r in srows:
                rd = dict(r)
                k = str(rd["name"]).lower()
                if k not in suffix_by_low or _row_richness(rd) > _row_richness(suffix_by_low[k][1]):
                    suffix_by_low[k] = (f.entry["project"], rd)
                if k not in seen_ambig:
                    seen_ambig.add(k)
                    ambiguous_names.append(str(rd["name"]))
        finally:
            conn.close()

    if len(suffix_by_low) == 1:
        proj, d = next(iter(suffix_by_low.values()))
        d["bases"] = json.loads(d["bases"] or "[]")
        d["fields"] = json.loads(d["fields"] or "[]")
        d["resolved_from"] = raw
        return {"type": d, "project": proj}
    if len(suffix_by_low) > 1:
        ambiguous_names.sort(key=lambda s: (len(s), s.lower()))
        raise store.StoreError(
            404,
            f"type {raw!r} is ambiguous ({len(suffix_by_low)} qualified matches); specify full name",
            {"did_you_mean": ambiguous_names[:10]},
        )

    # Pass 3: collect near-miss hints and detect namespace/method-only scopes
    all_hints: list[str] = []
    for f in files:
        conn = open_readonly(f.entry["path"])
        if conn is None:
            continue
        try:
            _collect_type_hints_in_conn(conn, cleaned, all_hints, limit=10)
        finally:
            conn.close()
    ns = _detect_namespace_scope([f.entry for f in files], cleaned)
    raise _type_not_found_error(raw, all_hints, ns)


def lookup_unit(path: str | pathlib.Path, unit: str, limit: int = 500, *, project: str = "") -> dict[str, Any]:
    files = _select_files(path, project)
    if not files:
        raise store.StoreError(404, NOT_LOADED)
    u = (unit or "").strip()
    for f in files:
        names = _unit_names(f)
        unit_ids = names.units.rows(u) if names else []
        fn_ids = names.functions.rows(u) if names else []
        if names and not unit_ids and not fn_ids:
            continue
        conn, listed = _open_listed(f)
        if conn is None:
            continue
        try:
            in_units = in_functions = ""
            order, most, fns = "target_ref", min(500, max(1, limit)), None
            if names and listed and len(unit_ids) + len(fn_ids) <= _MAX_TYPE_IDS:
                in_units = f"rowid IN ({','.join(map(str, unit_ids))}) AND "
                # A large part of the file is not fetched and sorted: walking it in the order asked for comes to `most`
                # functions sooner. A smaller part only if it is spread over the file, so that walk is given up after
                # 1.5 times the rows it should take, if those are at most half of what there is to sort.
                n = names.count(fn_ids)
                if n * 4 < names.total:
                    if n and n * n >= 3 * most * names.total:
                        fns = _first_of_unit(conn, u, most, 3 * most * names.total // (2 * n))
                    some = ",".join(map(str, fn_ids))
                    in_functions = f"unit IN (SELECT unit FROM facts_functions WHERE rowid IN ({some})) AND "
                    order = "+target_ref, rowid"        # the same order, but not by the index on target_ref
            urow = conn.execute(f"SELECT * FROM facts_units WHERE {in_units}unit = ? COLLATE NOCASE", (u,)).fetchone()
            if fns is None:
                fns = conn.execute(
                    "SELECT target_ref, name, size, tier, toolchain FROM facts_functions "
                    f"WHERE {in_functions}unit = ? COLLATE NOCASE ORDER BY {order} LIMIT ?",
                    (u, most),
                ).fetchall()
            if urow or fns:
                ud = dict(urow) if urow else {"unit": u, "flags": "[]", "defines": "[]"}
                ud["flags"] = json.loads(ud.get("flags") or "[]")
                ud["defines"] = json.loads(ud.get("defines") or "[]")
                return {"unit": ud, "project": f.entry["project"], "functions": [dict(fn) for fn in fns]}
        finally:
            conn.close()
    raise store.StoreError(404, f"unit {u!r} not found")


_VALID_SEARCH_KINDS = {
    "": "",
    "type": "type", "types": "type",
    "function": "function", "functions": "function", "fn": "function",
    "unit": "unit", "units": "unit",
    "global": "global", "globals": "global",
}


def _rank_type_hit(name: str, cleaned_low: str) -> tuple[int, int, str]:
    nlow = name.lower()
    if cleaned_low and nlow == cleaned_low:
        tier = 0
    elif cleaned_low and nlow.endswith("::" + cleaned_low):
        tier = 1
    elif "<" not in name:
        tier = 2
    else:
        tier = 3
    return (tier, len(name), nlow)


def _search_types_in_conn(
    conn: sqlite3.Connection,
    cleaned: str,
    fts_q: str,
    project: str,
    limit: int,
    *,
    allow_suffix_scan: bool = False,
) -> list[dict[str, Any]]:
    """Find matching `type` entries ranked cleanly: exact > `::Suffix` > non-template > template."""
    cleaned_low = cleaned.lower()
    cands: dict[str, dict[str, Any]] = {}

    def _add(nm: str, src: str, tier: str = "high") -> None:
        k = nm.lower()
        if k not in cands:
            cands[k] = {"name": nm, "kind": "type", "ref": nm, "tier": tier or "high", "source": src or "", "project": project}

    if cleaned and " " not in cleaned:
        for r in conn.execute(
            "SELECT name, source FROM facts_types WHERE name = ? COLLATE NOCASE LIMIT 4",
            (cleaned,),
        ).fetchall():
            _add(str(r[0]), str(r[1] or ""))
    try:
        for r in conn.execute(
            "SELECT name, kind, ref, tier, source FROM facts_fts WHERE kind = 'type' AND facts_fts MATCH ? LIMIT 250",
            (fts_q,),
        ).fetchall():
            _add(str(r["name"]), str(r["source"] or ""), str(r["tier"] or "high"))
    except sqlite3.OperationalError:
        pass
    # If single-project search still hasn't found an exact/suffix hit, look for `::cleaned`
    has_direct = any(
        k == cleaned_low or (cleaned_low and k.endswith("::" + cleaned_low))
        for k in cands
    )
    if allow_suffix_scan and cleaned and " " not in cleaned and not has_direct:
        where = _suffix_where(_type_names_of_conn(conn), cleaned)
        for r in conn.execute(
            f"SELECT name, source FROM facts_types WHERE {where[0]} ORDER BY length(name), name LIMIT 10", where[1],
        ).fetchall() if where else []:
            _add(str(r[0]), str(r[1] or ""))

    ranked = sorted(cands.values(), key=lambda it: _rank_type_hit(it["name"], cleaned_low))
    return ranked[:limit]


def search_facts(
    path: str | pathlib.Path,
    text: str,
    limit: int = 25,
    *,
    project: str = "",
    kind: str = "",
) -> list[dict[str, Any]]:
    dbs = _select_dbs(path, project)
    if not dbs:
        raise store.StoreError(404, NOT_LOADED)
    raw_kind = (kind or "").strip().lower()
    if raw_kind not in _VALID_SEARCH_KINDS:
        raise store.StoreError(400, f"invalid facts search kind {kind!r} (expected type, function, unit, or global)")
    want_kind = _VALID_SEARCH_KINDS[raw_kind]
    words = re.findall(r"[A-Za-z0-9_]{2,}", text or "")
    if not words:
        raise store.StoreError(400, "facts search requires at least one searchable word")
    fts_q = " AND ".join(f'"{w}"*' if i == len(words) - 1 else f'"{w}"' for i, w in enumerate(words))
    cleaned = _clean_type_query(text)
    cap = min(60, max(1, int(limit or 25)))
    per_db = max(10, (cap + len(dbs) - 1) // len(dbs)) if len(dbs) > 1 else cap

    if want_kind == "type":
        type_out: list[dict[str, Any]] = []
        for d_info in dbs:
            conn = open_readonly(d_info["path"])
            if conn is None:
                continue
            try:
                type_out.extend(_search_types_in_conn(
                    conn, cleaned, fts_q, d_info["project"], per_db, allow_suffix_scan=(len(dbs) == 1),
                ))
            finally:
                conn.close()
        type_out.sort(key=lambda it: _rank_type_hit(it["name"], cleaned.lower()))
        return type_out[:cap]

    if want_kind:
        out_k: list[dict[str, Any]] = []
        for d_info in dbs:
            conn = open_readonly(d_info["path"])
            if conn is None:
                continue
            try:
                rows = conn.execute(
                    "SELECT name, kind, ref, tier, source FROM facts_fts WHERE kind = ? AND facts_fts MATCH ? LIMIT ?",
                    (want_kind, fts_q, per_db),
                ).fetchall()
                for r in rows:
                    item = dict(r)
                    item["project"] = d_info["project"]
                    out_k.append(item)
            finally:
                conn.close()
        return out_k[:cap]

    # Mixed search: reserve top slots for matching `type` definitions so template methods never drown them out.
    type_quota_db = max(3, min(8, per_db // 3))
    type_quota_all = max(3, min(10, cap // 3))
    type_hits: list[dict[str, Any]] = []
    other_hits: list[dict[str, Any]] = []
    for d_info in dbs:
        conn = open_readonly(d_info["path"])
        if conn is None:
            continue
        try:
            thits = _search_types_in_conn(
                conn, cleaned, fts_q, d_info["project"], type_quota_db, allow_suffix_scan=(len(dbs) == 1),
            )
            type_hits.extend(thits)
            seen_local = {(h["kind"], h["name"].lower()) for h in thits}
            rem = max(1, per_db - len(thits))
            rows = conn.execute(
                "SELECT name, kind, ref, tier, source FROM facts_fts WHERE facts_fts MATCH ? LIMIT ?",
                (fts_q, rem + len(thits)),
            ).fetchall()
            added_here = 0
            for r in rows:
                if added_here >= rem:
                    break
                key = (str(r["kind"]), str(r["name"]).lower())
                if key in seen_local:
                    continue
                seen_local.add(key)
                item = dict(r)
                item["project"] = d_info["project"]
                other_hits.append(item)
                added_here += 1
        finally:
            conn.close()

    type_hits.sort(key=lambda it: _rank_type_hit(it["name"], cleaned.lower()))
    picked_types = type_hits[:type_quota_all]
    return (picked_types + other_hits)[:cap]


def _file_overview(f: _FactsFile, unit_limit: int) -> tuple[dict[str, int], list[dict[str, Any]]] | None:
    """Row counts and largest units of one facts file, counted once per file. The caller must not change them."""
    with _known_lock:
        known = f.overview.get(unit_limit)
    if known is not None:
        return known
    conn = open_readonly(f.entry["path"])
    if conn is None:
        return None
    try:
        counts = {
            k: conn.execute(f"SELECT COUNT(*) FROM facts_{k}").fetchone()[0]
            for k in ("functions", "types", "units", "globals")
        }
        units = [dict(u) for u in conn.execute(
            "SELECT unit, module, source_file, toolchain, flags, function_count "
            "FROM facts_units ORDER BY function_count DESC, unit ASC LIMIT ?",
            (unit_limit,),
        ).fetchall()]
    finally:
        conn.close()
    with _known_lock:
        f.overview[unit_limit] = (counts, units)
    return counts, units


def summary(path: str | pathlib.Path, unit_limit: int = 100, *, project: str = "") -> dict[str, Any] | None:
    """Return read-only overview metadata, row counts, project list, and top modules/units for /facts UI."""
    all_files = _facts_files(path)
    if not all_files:
        return None
    all_dbs = [dict(f.entry) for f in all_files]
    want = (project or "").strip().lower()
    files = [f for f in all_files if f.entry["project"] == want] if want else all_files
    if not files:
        return None
    sel = [f.entry for f in files]

    counts = {"functions": 0, "types": 0, "units": 0, "globals": 0}
    units: list[dict[str, Any]] = []
    meta: dict[str, str] = {}
    per_u = max(20, unit_limit // len(sel)) if len(sel) > 1 else unit_limit
    for f in files:
        ov = _file_overview(f, min(500, max(1, per_u)))
        if ov is None:
            continue
        if len(files) == 1:
            meta = dict(f.meta)
        for k in counts:
            counts[k] += ov[0][k]
        for u in ov[1]:
            ud = dict(u)
            ud["flags"] = json.loads(ud.get("flags") or "[]")
            ud["project"] = f.entry["project"]
            units.append(ud)

    if len(sel) > 1:
        units.sort(key=lambda u: (-int(u.get("function_count") or 0), u["unit"]))
        units = units[:unit_limit]
        meta = {
            "source": f"{len(sel)} read-only project symbol databases",
            "credit": " · ".join(f"{d['title']} ({d['source']})" for d in sel),
            "built_at": max((d["built_at"] for d in sel if d["built_at"]), default=""),
        }
    return {
        "meta": meta,
        "counts": counts,
        "units": units,
        "projects": all_dbs,
        "active_project": want if want else ("all" if len(all_dbs) > 1 else all_dbs[0]["project"]),
    }


# ---------------------------------------------------------------------------
# Cross-Project Middleware Twin Matcher (v0.2.0)
# ---------------------------------------------------------------------------

TWIN_PRESETS: tuple[dict[str, str], ...] = (
    {"label": "Gamebryo NiNode", "query": "NiNode", "family": "Gamebryo"},
    {"label": "Gamebryo NiAVObject", "query": "NiAVObject", "family": "Gamebryo"},
    {"label": "Gamebryo NiStream", "query": "NiStream", "family": "Gamebryo"},
    {"label": "Bethesda TESForm", "query": "TESForm", "family": "Creation / Gamebryo"},
    {"label": "Bethesda TESObjectREFR", "query": "TESObjectREFR", "family": "Creation / Gamebryo"},
    {"label": "Bethesda BSFadeNode", "query": "BSFadeNode", "family": "Creation / Gamebryo"},
    {"label": "Havok hkReferencedObject", "query": "hkReferencedObject", "family": "Havok"},
    {"label": "Havok hkpWorld", "query": "hkpWorld", "family": "Havok"},
    {"label": "Scaleform String", "query": "Scaleform::String", "family": "Scaleform"},
    {"label": "JSystem J3DMaterial", "query": "J3DMaterial", "family": "Nintendo JSystem"},
    {"label": "JSystem JKRHeap", "query": "JKRHeap", "family": "Nintendo JSystem"},
    {"label": "Dolphin GXSet", "query": "GXSet", "family": "Dolphin SDK"},
    {"label": "Dolphin OSCreateThread", "query": "OSCreateThread", "family": "Dolphin SDK"},
    {"label": "N64 libultra osSendMesg", "query": "osSendMesg", "family": "N64 libultra"},
    {"label": "N64 libultra osCreateThread", "query": "osCreateThread", "family": "N64 libultra"},
    {"label": "GBA m4aSound", "query": "m4aSound", "family": "GBA Audio / pret"},
    {"label": "GBA AgbMain", "query": "AgbMain", "family": "GBA / pret"},
    {"label": "Switch sead::SafeString", "query": "sead::SafeStringBase", "family": "Nintendo Switch sead"},
    {"label": "Switch sead::Heap", "query": "sead::Heap", "family": "Nintendo Switch sead"},
    {"label": "Switch nn::os", "query": "nn::os", "family": "Nintendo Switch SDK"},
)

_TIER_RANK = {"high": 0, "medium": 1, "low": 2}

MAX_TWIN_NAME = 16384       # a longer name has no twin key
MAX_TWIN_QUERY = 8192       # a longer twin query is refused (the longest real name seen has 4,539 characters)

# What can follow the word `operator`, longest first: `<<=` must not be read as `<` and the start of a template.
_OPERATOR_TOKENS = tuple(sorted(
    "->* <=> <<= >>= () [] -> << >> <= >= == != && || ++ -- += -= *= /= %= &= |= ^= "
    "+ - * / % < > = ! & | ^ ~ ,".split(), key=len, reverse=True))
_OPERATOR_WORD = r"(?<![\w$])operator(?![\w$])\s*"
_OPERATOR_RE = re.compile(_OPERATOR_WORD)
_TEMPLATE_STOP_RE = re.compile(r"[<>(]|" + _OPERATOR_WORD)
_ALLOCATION_OPERATORS = ("new", "delete", "new[]", "delete[]")
_MAX_TEMPLATE_TRIES = 8


def _split_templates(s: str, *, name_only: bool = False) -> tuple[str, int] | None:
    """`s` without its `<...>` lists, and how much of `s` was read. None when the brackets do not pair up.

    With `name_only`, reading stops at the parameter list. A `<` or `>` that belongs to an operator's name is not a
    bracket. `f<&C::operator->` and `f<&C::operator-> >` are both valid, so the longest operator is tried first and a
    shorter one only if the brackets do not pair up.
    """
    out: list[str] = []
    depth = i = 0
    retry: list[tuple[int, int, int, str]] = []
    tries = 0
    while True:
        end = len(s)
        paired = True
        while True:
            m = _TEMPLATE_STOP_RE.search(s, i)
            if depth == 0:
                out.append(s[i:m.start() if m else end])
            if m is None:
                break
            i = m.end()
            ch = m.group()
            if ch == "<":
                depth += 1
            elif ch == ">":
                if depth == 0:
                    paired = False
                    break
                depth -= 1
            elif ch == "(":
                if depth == 0:
                    if name_only:
                        end = m.start()
                        break
                    out.append(ch)
            else:
                tokens = [t for t in _OPERATOR_TOKENS if s.startswith(t, i)]
                if depth == 0:
                    out.append("operator" if tokens else "operator ")
                if tokens:
                    if "<" in tokens[0] or ">" in tokens[0]:
                        retry += [(i + len(t), depth, len(out), t) for t in reversed(tokens[1:])]
                    if depth == 0:
                        out.append(tokens[0])
                    i += len(tokens[0])
        if paired and depth == 0:
            return "".join(out), end
        tries += 1
        if not retry or tries > _MAX_TEMPLATE_TRIES:
            return None
        i, depth, kept, token = retry.pop()
        del out[kept:]
        if depth == 0:
            out.append(token)


def _strip_balanced_templates(s: str) -> str:
    """Remove `<...>` template argument lists but keep operator names whole. '' when the brackets do not pair up."""
    found = _split_templates(s)
    return found[0] if found else ""


_MSVC_SPECIAL_OPS = {
    "?2": "operator new",
    "?3": "operator delete",
    "?4": "operator=",
    "?8": "operator==",
    "?9": "operator!=",
    "?A": "operator[]",
    "?R": "operator()",
}


def _decode_msvc_mangled(s: str) -> str:
    """Decode common MSVC decorated function names (`?Method@Class@Ns@@...`) into `Ns::Class::Method`."""
    if not s.startswith("?"):
        return s
    decoded = msvcname.decode(s)
    if decoded is not None:
        return decoded.name
    # Beyond the decoder (cut short, or a form it does not support). Splitting at `@` is only right for a name without
    # templates, nested symbols and back-references.
    body, end_of_name, _ = s[1:].partition("@@")
    head = body[1:] if body.startswith("?") else body
    if not end_of_name or not head or "?" in head or body.startswith("?_") or any(p[:1].isdigit() for p in body.split("@")):
        return ""
    if body.startswith("?") and body[2:3].isdigit():
        return ""               # the class after the operator's code is a back-reference
    if body.startswith(("?0", "?1")):
        kind = body[:2]
        rest_parts = [p for p in body[2:].split("@") if p]
        if not rest_parts:
            return ""
        scope = rest_parts[::-1]
        leaf = scope[-1] if kind == "?0" else ("~" + scope[-1])
        return "::".join([*scope, leaf])
    parts = [p for p in body.split("@") if p]
    if not parts:
        return ""
    leaf = parts[0]
    if leaf.startswith("?"):
        # `?4Crow`: the operator's code is followed directly by the class
        op = _MSVC_SPECIAL_OPS.get(leaf[:2])
        if op is None or not leaf[2:]:
            return ""
        return "::".join([*reversed(parts[1:]), leaf[2:], op])
    return "::".join([*reversed(parts[1:]), leaf])


_MWCC_SPECIAL_OPS = {
    "__nw": "operator new",
    "__dl": "operator delete",
    "__nwa": "operator new[]",
    "__dla": "operator delete[]",
    "__as": "operator=",
    "__eq": "operator==",
    "__ne": "operator!=",
    "__pl": "operator+",
    "__mi": "operator-",
    "__ml": "operator*",
    "__dv": "operator/",
    "__vc": "operator[]",
    "__cl": "operator()",
}


# A length in a mangled name. More digits than this could not be a length that fits, and `int` refuses very long ones.
_LENGTH_RE = re.compile(r"([0-9]{1,6})")
# What may stand between the names of Itanium template arguments without an `E` of its own. Not `Dt`, which has one, and
# not `Dv`, whose number is the size of a vector and not the length of a name.
_PLAIN_ARGUMENT_RE = re.compile(r"[a-zIEKPRVO_]|S(?:[a-z_]|[01]_)|T(?:_|[01]_)|D[acdefhinopsux]")


def decode_mwcc_mangled(s: str) -> tuple[str, str]:
    """Decode Metrowerks CodeWarrior C++ mangled names (`foo__11J3DMaterialFv`) -> `(clean_name, class_name)`."""
    raw = (s or "").strip()
    if not raw or raw.startswith("?"):
        return raw, ""
    if raw.startswith("__vt__") or raw.startswith("@"):
        return "", ""
    idx = raw.find("__", 1)
    if idx < 0:
        return raw, ""
    # Handle __ct__ / __dt__ / __nw__ prefixes where '__' begins at index 0
    if raw.startswith(("__ct__", "__dt__")):
        prefix = raw[:4]
        rest = raw[6:]
    elif raw.startswith("__") and raw[2:].find("__") > 0:
        end_op = raw.find("__", 2)
        op_tok = raw[:end_op]
        if op_tok in _MWCC_SPECIAL_OPS:
            prefix = op_tok
            rest = raw[end_op + 2:]
        else:
            return raw, ""
    else:
        prefix = raw[:idx]
        rest = raw[idx + 2:]

    if not rest:
        return raw, ""
    # Free function: func__F...
    if rest.startswith("F"):
        leaf = _MWCC_SPECIAL_OPS.get(prefix, prefix)
        return leaf, ""

    # Qualified class scope: Q<count><len><part>... or <len><Class>
    scope: list[str] = []
    pos = 0
    if rest.startswith("Q") and len(rest) >= 3 and "0" <= rest[1] <= "9":
        cnt = int(rest[1])
        pos = 2
        for _ in range(cnt):
            m = _LENGTH_RE.match(rest, pos)
            if not m:
                return raw, ""
            nlen = int(m.group(1))
            pos += len(m.group(1))
            part = rest[pos:pos + nlen]
            if len(part) != nlen:
                return raw, ""
            scope.append(part)
            pos += nlen
    elif rest[0].isdigit():
        m = _LENGTH_RE.match(rest)
        if not m:
            return raw, ""
        nlen = int(m.group(1))
        pos = len(m.group(1))
        part = rest[pos:pos + nlen]
        if len(part) != nlen:
            return raw, ""
        scope.append(part)
        pos += nlen
    else:
        return raw, ""

    # Remaining suffix should be a function signature (F/CF) or end of static member
    tail = rest[pos:]
    if tail and not tail.startswith(("F", "CF", "VF", "CVF")):
        return raw, ""

    cls = "::".join(scope)
    if prefix == "__ct":
        leaf = scope[-1]
    elif prefix == "__dt":
        leaf = "~" + scope[-1]
    else:
        leaf = _MWCC_SPECIAL_OPS.get(prefix, prefix)
    return f"{cls}::{leaf}", cls


def decode_itanium_mangled(s: str) -> tuple[str, str]:
    """Decode common Itanium C++ ABI mangled names (`_ZN4sead14SafeStringBaseIcED2Ev`) -> `(clean_name, class_name)`.

    Pure-Python stdlib decoder focused on extracting clean qualified class/method names for
    cross-game twin matching (Switch AArch64, 3DS ARM11, PS2/PS3/Linux GCC & Clang).
    """
    name, cls, _ = _read_itanium(s)
    return name, cls


def _read_itanium(s: str) -> tuple[str, str, bool]:
    """`decode_itanium_mangled`, and whether the whole name was understood: a conversion operator, for example, ends the
    reading early and leaves only the class. Template arguments are skipped by counting `I` and `E`; when they hold
    anything that ends in an `E` of its own (a nested name, a value, a function type), that count is not reliable."""
    raw = (s or "").strip()
    if not raw.startswith("_Z"):
        return raw, "", True
    # Skip vtables, RTTI typeinfo/name, thunks, guard variables
    if raw.startswith(("_ZTV", "_ZTI", "_ZTS", "_ZTT", "_ZGV")):
        return "", "", True
    pos = 2
    n = len(raw)
    # Skip virtual thunk prefix `_ZThn..._` / `_ZTv..._`
    if raw.startswith(("_ZTh", "_ZTv")):
        us = raw.find("_", 4)
        if us < 0:
            return "", "", True
        pos = us + 1

    # Nested name: `_ZN...E` or `_ZNK...E`
    if pos < n and raw[pos] == "N":
        pos += 1
        while pos < n and raw[pos] in ("K", "V", "r", "R", "O"):
            pos += 1
        parts: list[str] = []
        plain_args = True
        named = False               # a constructor or destructor code was read: only template arguments can follow
        while pos < n and raw[pos] != "E":
            ch = raw[pos]
            if named and ch != "I":
                break               # repeated, these codes would copy the class name without limit
            if ch == "S":
                # Standard abbreviations (`St` -> `std`, `Ss` -> `std::string`, `S_` / `S0_` backrefs)
                if pos + 1 < n and raw[pos + 1] == "t":
                    parts.append("std")
                    pos += 2
                    continue
                if pos + 1 < n and raw[pos + 1] == "s":
                    parts.extend(["std", "string"])
                    pos += 2
                    continue
                end_s = raw.find("_", pos + 1)
                if end_s < 0:
                    break
                pos = end_s + 1
                continue
            if ch == "I":
                # Skip balanced template arguments `I...E`
                depth = 1
                pos += 1
                while pos < n and depth > 0:
                    if raw[pos] == "I":
                        depth += 1
                        pos += 1
                    elif raw[pos] == "E":
                        depth -= 1
                        pos += 1
                    elif raw[pos].isdigit():
                        m = _LENGTH_RE.match(raw, pos)
                        if m:
                            ln = int(m.group(1))
                            pos += len(m.group(1)) + ln
                        else:
                            pos += 1
                    else:
                        plain_args = plain_args and _PLAIN_ARGUMENT_RE.match(raw, pos) is not None
                        pos += 1
                continue
            if ch == "L":
                pos += 1
                continue
            if ch.isdigit():
                m = _LENGTH_RE.match(raw, pos)
                if not m:
                    break
                ln = int(m.group(1))
                pos += len(m.group(1))
                ident = raw[pos:pos + ln]
                if len(ident) != ln:
                    break
                parts.append(ident)
                pos += ln
                continue
            if ch == "C" and pos + 1 < n and raw[pos + 1] in ("1", "2", "3"):
                if parts:
                    parts.append(parts[-1])
                named = True
                pos += 2
                continue
            if ch == "D" and pos + 1 < n and raw[pos + 1] in ("0", "1", "2"):
                if parts:
                    parts.append("~" + parts[-1])
                named = True
                pos += 2
                continue
            # Operator codes (`aS`, `eq`, `ne`, `ix`, `cl`, `nw`, `dl`, etc.)
            _IT_OPS = {
                "nw": "operator new", "na": "operator new[]", "dl": "operator delete", "da": "operator delete[]",
                "aS": "operator=", "eq": "operator==", "ne": "operator!=", "ix": "operator[]", "cl": "operator()",
                "pl": "operator+", "mi": "operator-", "ml": "operator*", "dv": "operator/",
            }
            if pos + 2 <= n and raw[pos:pos + 2] in _IT_OPS:
                parts.append(_IT_OPS[raw[pos:pos + 2]])
                pos += 2
                continue
            break
        if not parts:
            return raw, "", False
        cls = "::".join(parts[:-1]) if len(parts) >= 2 else ""
        return "::".join(parts), cls, plain_args and pos < n and raw[pos] == "E"

    # Unscoped top-level function: `_Z<len><name>...`
    if pos < n and raw[pos] == "L":
        pos += 1
    m = _LENGTH_RE.match(raw, pos)
    if m:
        ln = int(m.group(1))
        ident = raw[pos + len(m.group(1)):pos + len(m.group(1)) + ln]
        if len(ident) == ln:
            return ident, "", True
    return raw, "", False


# How different tools write an unnamed namespace. Its members keep the key of the scope around it.
_ANONYMOUS_NS_RE = re.compile(
    r"(?:`anonymous[ -]namespace'|\(anonymous namespace\)|\(anon\)|(?<![\w$])(?:\?A0x[0-9a-fA-F]+|A0x[0-9a-fA-F]{8}|_GLOBAL__N_1))::")
_TWIN_WORD_RE = re.compile(r"[\w$~@.:*&\-]+")
_TWIN_PART_RE = re.compile(r"~?[\w$@.\-]+")
# A lambda (`__lambda0` is old GCC's, `_lambda_1_` is IDA's), or a piece of a template argument (`$0A`, `$$CBVCrow`) that
# an older importer took for a scope.
_NOT_A_PART_RE = re.compile(r"(?:__lambda|_?lambda_)[0-9a-fA-F]+_?$|\$_\d+$|.*\$[\d$]")
_TRAILING_WORDS = frozenset(("const", "volatile", "noexcept", "__ptr64", "__restrict", "__unaligned"))
# A name with one of these as a part was not read correctly, or is a type.
_NOT_NAMES = frozenset((
    "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "auto", "wchar_t", "new",
    "delete", "operator", "class", "struct", "union", "enum", "static", "virtual", "inline", "__int8", "__int16",
    "__int32", "__int64", "__cdecl", "__thiscall", "__stdcall", "__fastcall", "__vectorcall", "__clrcall",
    # what follows these in brackets is not a parameter list
    "decltype", "alignas", "explicit", "typeof", "__typeof__", "__attribute__", "__declspec",
)) | _TRAILING_WORDS
# `vtable for Crow`, `guard variable for go()::x`: what GCC and Clang call the things they make for a class or a variable.
_ABOUT_A_NAME_RE = re.compile(r"[\w #-]* (?:for|keyed to) ")

# `(__cdecl*make(int))(void)`: the brackets hold the name of a function that returns a pointer or reference, and what
# stands before them is the type it returns. This is matched with what is in the brackets, without template arguments.
_WRAPPED_NAME_RE = re.compile(
    r"\s*(?:__(?:cdecl|thiscall|stdcall|fastcall|vectorcall|clrcall|pascal|eabi)\s*)?(?:[^\s()*]*::\s*)?[*&^]")
_ROUND_BRACKET_RE = re.compile(r"[()]")


def _name_ends_at(s: str, end: int) -> bool:
    """Whether the name in a declaration really ends at the bracket `s[end]`. It does not in
    `bird::go(int)::Local::fly()` and `bird::go() const::{lambda()#1}::operator()() const`: those are local to `go`."""
    depth = 0
    for m in _ROUND_BRACKET_RE.finditer(s, end):
        depth += 1 if m.group() == "(" else -1
        if depth == 0:
            inner = _split_templates(s[end + 1:m.start()], name_only=True)
            if inner is None or _WRAPPED_NAME_RE.match(inner[0]):
                return False
            return "::" not in s[m.end():].partition("->")[0]       # after `->` comes the return type
    return False


def _twin_name(s: str) -> str:
    """The qualified name in `s` (a name, or a whole declaration) without template arguments; '' when `s` holds no name
    that means the same in another program, or when that is not certain: a wrong twin is worse than a missing one."""
    s = _ANONYMOUS_NS_RE.sub("", s)
    if _ABOUT_A_NAME_RE.match(s):
        return ""
    found = _split_templates(s, name_only=True)
    if found is None:
        return ""
    text, end = found
    # The compiler writes what it made up itself (destructor helpers, initializers of globals, tables), and what is
    # local to one function, with a backquote.
    if "`" in s[:end] or text.rstrip().endswith("$initializer$"):
        return ""
    if end < len(s) and not _name_ends_at(s, end):
        return ""
    op = ""
    m = _OPERATOR_RE.search(text)
    if m:
        what = text[m.end():].replace(" ", "")
        text = text[:m.start()]
        if what in _ALLOCATION_OPERATORS:
            op = "operator " + what
        elif what in _OPERATOR_TOKENS:
            op = "operator" + what
        else:
            return ""           # a conversion is named by its type, which is not comparable once templates are gone
        owned = text.endswith("::")
        if owned and (len(text) == 2 or text[-3].isspace()):
            return ""           # `void __cdecl <lambda_1>::operator()`: no class is left, only the return type
        words = text[:-2].split() if owned else []
    else:
        words = text.replace(":: ", "::").split()
        while words and words[-1] in _TRAILING_WORDS:
            words.pop()
        if not words:
            return ""
    parts: list[str] = []
    if words:
        if not all(_TWIN_WORD_RE.fullmatch(w) for w in words):
            return ""
        last = words[-1].lstrip("*&")
        if len(words) == 1 and s.startswith("::"):
            last = last.removeprefix("::")
        # An empty part was a `<lambda_1>` or `<unnamed-type-x>`: it names nothing outside its own program.
        parts = last.split("::")
        if not all(_TWIN_PART_RE.fullmatch(p) and not _NOT_A_PART_RE.match(p) for p in parts):
            return ""
        if parts[0] in ("RE", "Spore", "App") and (len(parts) > 1 or op):
            parts = parts[1:]
        if any(p in _NOT_NAMES for p in parts):
            return ""
    if op:
        if not parts and what not in _ALLOCATION_OPERATORS:
            return ""           # a free `operator==` is told from the others only by its parameters
        parts.append(op)
    elif parts == ["std"]:
        return ""
    name = "::".join(parts)
    if len(name) < 3 or (len(parts) == 1 and not op and msvcname.decode(name).special):
        return ""
    return name


def normalize_twin_key(name: str) -> tuple[str, str]:
    """Normalize a demangled, MSVC-mangled, MWCC-mangled, or Itanium-mangled C++/C symbol into (canonical_lower, clean_display).

    A symbol has the same key in its mangled and in its decoded form. These have none, in either form: conversion
    operators, lambdas, names local to a function, and what the compiler makes up (deleting destructors, dynamic
    initializers, atexit destructors, tables).
    """
    s = (name or "").strip()
    if not s or len(s) > MAX_TWIN_NAME:
        return "", ""
    if s.startswith("?"):
        s = _decode_msvc_mangled(s)
    elif s.startswith("_Z"):
        s, _, whole = _read_itanium(s)
        if not whole:
            return "", ""
    elif "__" in s and "::" not in s and "(" not in s and "<" not in s[:max(0, s.find("__", 1))]:
        s, _ = decode_mwcc_mangled(s)
    clean = _twin_name(s) if s and len(s) <= MAX_TWIN_NAME else ""
    return clean.lower(), clean


def find_twins(
    path: str | pathlib.Path,
    query: str,
    *,
    min_projects: int = 2,
    limit: int = 40,
) -> dict[str, Any]:
    """Match shared middleware/engine symbols side-by-side across all mounted read-only facts DBs."""
    dbs = list_facts_dbs(path)
    if not dbs:
        raise store.StoreError(404, NOT_LOADED)
    raw_q = (query or "").strip()
    if len(raw_q) > MAX_TWIN_QUERY:
        raise store.StoreError(400, f"twin query is too long ({len(raw_q)} characters; at most {MAX_TWIN_QUERY})")
    words = re.findall(r"[A-Za-z0-9_]{2,}", raw_q)
    if not words:
        raise store.StoreError(400, "twin matcher requires at least one searchable symbol token (e.g. NiNode, hkWorld)")
    # Each word once; the last one may be the start of a longer word, unless it was also given in full before.
    whole = list(dict.fromkeys(words[:-1]))
    terms = [f'"{w}"' for w in whole] + ([] if words[-1] in whole else [f'"{words[-1]}"*'])
    fts_q = " AND ".join(terms)
    min_p = max(1, min(len(dbs), int(min_projects or 2)))
    cap = max(1, min(80, int(limit or 40)))
    q_norm, _ = normalize_twin_key(raw_q)

    # Group normalized symbol keys -> per-project best hit
    buckets: dict[str, dict[str, Any]] = {}
    scanned_rows = 0
    per_db_limit = 220

    for d_info in dbs:
        conn = open_readonly(d_info["path"])
        if conn is None:
            continue
        proj = d_info["project"]
        try:
            fts_rows = conn.execute(
                "SELECT ref, name FROM facts_fts WHERE kind = 'function' AND facts_fts MATCH ? LIMIT ?",
                (fts_q, per_db_limit),
            ).fetchall()
            if not fts_rows:
                continue
            pairs = {(r["ref"], r["name"]) for r in fts_rows if r["ref"]}
            refs = list({ref for ref, _ in pairs})
            names = list({name for _, name in pairs})
            # One batched query. Folded functions put thousands of names on one address: take only those that matched.
            fn_rows = [
                fn for fn in conn.execute(
                    f"SELECT target_ref, address, size, name, unit, toolchain, class_name, tier, source "
                    f"FROM facts_functions WHERE target_ref IN ({','.join('?' * len(refs))}) "
                    f"AND +name IN ({','.join('?' * len(names))}) ORDER BY target_ref, id",
                    [*refs, *names],
                ) if (fn["target_ref"], fn["name"]) in pairs
            ]
            scanned_rows += len(fn_rows)
            for fn in fn_rows:
                ckey, disp = normalize_twin_key(fn["name"])
                if not ckey:
                    continue
                b = buckets.get(ckey)
                if b is None:
                    cls_n = fn["class_name"] or (disp.rsplit("::", 1)[0] if "::" in disp else "")
                    b = {
                        "canonical": ckey,
                        "display": disp,
                        "class_name": cls_n,
                        "projects": {},
                    }
                    buckets[ckey] = b
                elif len(disp) > len(b["display"]) and "::" in disp:
                    b["display"] = disp
                hit = {
                    "project": proj,
                    "target_ref": fn["target_ref"],
                    "address": fn["address"] or fn["target_ref"],
                    "size": fn["size"],
                    "name": fn["name"],
                    "unit": fn["unit"],
                    "toolchain": fn["toolchain"],
                    "tier": fn["tier"],
                    "source": fn["source"],
                    "overloads": 1,
                }
                prev = b["projects"].get(proj)
                if prev is None:
                    b["projects"][proj] = hit
                else:
                    ov = int(prev.get("overloads") or 1) + 1
                    if _TIER_RANK.get(hit["tier"], 9) < _TIER_RANK.get(prev["tier"], 9):
                        hit["overloads"] = ov
                        b["projects"][proj] = hit
                    else:
                        prev["overloads"] = ov
        finally:
            conn.close()

    twins: list[dict[str, Any]] = []
    for b in buckets.values():
        pcnt = len(b["projects"])
        if pcnt < min_p:
            continue
        exact_rank = 0 if (q_norm and b["canonical"] == q_norm) else (1 if (q_norm and b["canonical"].startswith(q_norm)) else 2)
        twins.append({
            "canonical": b["canonical"],
            "display": b["display"],
            "class_name": b["class_name"],
            "project_count": pcnt,
            "projects": b["projects"],
            "_sort": (-pcnt, exact_rank, b["display"].lower()),
        })

    twins.sort(key=lambda x: x["_sort"])
    twins = twins[:cap]
    for t in twins:
        t.pop("_sort", None)

    active_projs = [
        {"project": d["project"], "title": d["title"], "functions": d["functions"]}
        for d in dbs
    ]
    return {
        "query": raw_q,
        "min_projects": min_p,
        "projects": active_projs,
        "scanned_functions": scanned_rows,
        "twin_count": len(twins),
        "twins": twins,
    }


# ---------------------------------------------------------------------------
# Cross-Game Struct / Class Layout Diff (v0.4.0)
# ---------------------------------------------------------------------------

TYPE_DIFF_PRESETS: tuple[dict[str, str], ...] = (
    {"label": "NiNode", "name": "NiNode", "family": "Gamebryo"},
    {"label": "NiAVObject", "name": "NiAVObject", "family": "Gamebryo"},
    {"label": "NiObjectNET", "name": "NiObjectNET", "family": "Gamebryo"},
    {"label": "NiMatrix3", "name": "NiMatrix3", "family": "Gamebryo"},
    {"label": "TESForm", "name": "TESForm", "family": "Bethesda"},
    {"label": "TESObjectREFR", "name": "TESObjectREFR", "family": "Bethesda"},
    {"label": "BSFadeNode", "name": "BSFadeNode", "family": "Bethesda"},
    {"label": "hkReferencedObject", "name": "hkReferencedObject", "family": "Havok"},
    {"label": "hkpWorld", "name": "hkpWorld", "family": "Havok"},
    {"label": "hkpRigidBody", "name": "hkpRigidBody", "family": "Havok"},
    {"label": "hkVector4f", "name": "hkVector4f", "family": "Havok"},
)


def _parse_offset_int(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    s = str(raw or "0").strip().lower()
    if s.startswith("+"):
        s = s[1:].strip()
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return 0


def _norm_type_str(t: str) -> str:
    return re.sub(r"\s+", " ", (t or "").strip())


_BASE_OFF_RE = re.compile(r"^(?:virtual\s+)?(.+?)(?:\s*\(\+?(-?(?:0x)?[0-9a-fA-F]+)\))?$")
_ARR_DIM_RE = re.compile(r"^(.+?)\[(\d+)(B)?\]$")
_ARR_DIMS_RE = re.compile(r"^(.+?)((?:\[\d+\])+)$")
# Where the name stands in `int(*)(float)`, `void(*[3])(char*)`, `int(*)[3]`, `float(*(*)(int))(float)` and `int(Box::*)(int)`.
_DECLARATOR_RE = re.compile(r"\((?:[^()]+::)?[*&]+(?: const)?(?=[)\[])")

_PRIMITIVE_TYPE_SIZES: dict[str, int] = {
    "bool": 1, "char": 1, "signed char": 1, "unsigned char": 1, "int8_t": 1, "uint8_t": 1, "byte": 1,
    "short": 2, "unsigned short": 2, "wchar_t": 2, "char16_t": 2, "int16_t": 2, "uint16_t": 2, "bool16": 2,
    "int": 4, "unsigned int": 4, "long": 4, "unsigned long": 4, "float": 4, "hresult": 4,
    "int32_t": 4, "uint32_t": 4, "char32_t": 4, "bool32": 4,
    "double": 8, "__int64": 8, "unsigned __int64": 8, "long long": 8, "unsigned long long": 8,
    "int64_t": 8, "uint64_t": 8, "bool64": 8,
}


def _parse_base_entry(raw: str) -> tuple[str, int, bool]:
    """Parse `'NiAVObject'`, `'BaseB (+0x10)'`, or `'virtual BaseC'` -> `(name, offset_int, is_virtual)`."""
    s = (raw or "").strip()
    is_virt = s.lower().startswith("virtual ")
    m = _BASE_OFF_RE.match(s)
    if not m:
        return s, 0, is_virt
    bname = m.group(1).strip()
    boff = _parse_offset_int(m.group(2)) if m.group(2) else 0
    return bname, boff, is_virt


def _infer_ptr_size(project: str, meta: dict[str, str] | None = None) -> int:
    p = (project or "").lower()
    src = ((meta or {}).get("credit") or "") + " " + ((meta or {}).get("source") or "")
    if any(k in p for k in ("f4decomp", "oblivion-remastered", "x64", "arm64", "aarch64")) or "arch=x64" in src.lower() or "win64" in src.lower():
        return 8
    return 4


def _estimate_type_size(type_str: str, ptr_size: int, conn: sqlite3.Connection | None = None, size_memo: dict[str, int] | None = None) -> int:
    """Best-effort byte size of a member type for padding gap calculation."""
    t = _norm_type_str(type_str)
    if not t:
        return 0
    # Strip leading const/volatile qualifiers
    t_clean = re.sub(r"^(?:const|volatile)\s+", "", t).strip()
    # Bitfield like `unsigned int:3 @0` -> 0 (multiple bitfields share the same backing unit)
    if ":" in t_clean and " @" in t_clean:
        return 0
    # Pointer or reference
    if "::*" in t_clean:        # to a member: its size depends on the class, and the reader gives it with the field
        return 0
    if m := _DECLARATOR_RE.search(t_clean):
        dims = re.match(r"(?:\[\d+\])*", t_clean[m.end():])
        return ptr_size * math.prod(int(n) for n in re.findall(r"\d+", dims[0]))
    if t_clean.endswith(("*", "&", "* const", "& const")):
        return ptr_size
    # Array `elem[N]` or `elem[NB]`
    ma = _ARR_DIM_RE.match(t_clean)
    if ma:
        elem_t, count_s, is_bytes = ma.group(1).strip(), ma.group(2), ma.group(3)
        cnt = int(count_s)
        if is_bytes:
            return cnt
        esz = _estimate_type_size(elem_t, ptr_size, conn, size_memo)
        return esz * cnt if esz > 0 else 0
    low = t_clean.lower()
    if low in _PRIMITIVE_TYPE_SIZES:
        return _PRIMITIVE_TYPE_SIZES[low]
    if size_memo is not None and t_clean in size_memo:
        return size_memo[t_clean]
    if conn is not None:
        r = conn.execute(
            "SELECT size FROM facts_types WHERE name = ? COLLATE NOCASE AND size IS NOT NULL AND size > 0 ORDER BY name != ?, size DESC LIMIT 1",
            (t_clean, t_clean),
        ).fetchone()
        if r and isinstance(r[0], int):
            if size_memo is not None:
                size_memo[t_clean] = r[0]
            return r[0]
    return 0


def _flatten_type_in_conn(
    conn: sqlite3.Connection,
    name: str,
    *,
    project: str,
    ptr_size: int,
    max_depth: int = 12,
    allow_suffix: bool = True,
) -> dict[str, Any] | None:
    """Recursively flatten a type's inheritance tree inside one open read-only facts DB."""
    cleaned = _clean_type_query(name)
    row, _ = _find_type_row_in_conn(conn, cleaned, allow_suffix=allow_suffix)
    if not row:
        return None
    root = dict(row)
    root_kind = root.get("kind") or "struct"
    root_size = root.get("size")
    root_bases = [str(b) for b in json.loads(root.get("bases") or "[]")]
    root_fields = json.loads(root.get("fields") or "[]")

    if root_kind == "enum":
        return {
            "name": root["name"],
            "kind": "enum",
            "size": root_size,
            "size_hex": f"0x{int(root_size):x}" if isinstance(root_size, int) else "?",
            "underlying_type": root_bases[0] if root_bases else "int",
            "bases": root_bases,
            "inheritance_chain": [{"name": root["name"], "offset": 0, "offset_hex": "0x0", "size": root_size, "kind": "enum", "field_count": len(root_fields), "resolved": True}],
            "fields": [
                {"offset": str(fl.get("offset", "0")), "offset_int": _parse_offset_int(fl.get("offset")), "type": "enumerator", "name": str(fl.get("name", "")), "owner": root["name"], "size": 0}
                for fl in root_fields if isinstance(fl, dict)
            ],
            "method_count": root.get("method_count"),
            "header": root.get("header") or "",
            "source": root.get("source") or "",
            "ptr_size": ptr_size,
        }

    chain: list[dict[str, Any]] = []
    flat_fields: list[tuple[int, int, int, dict[str, Any]]] = []
    visited: set[tuple[str, int]] = set()
    size_memo: dict[str, int] = {}
    order = 0

    def walk(tname: str, base_off: int, depth: int) -> None:
        nonlocal order
        key = (tname.lower(), base_off)
        if depth > max_depth or key in visited:
            return
        visited.add(key)
        trow, _ = _find_type_row_in_conn(conn, _clean_type_query(tname), allow_suffix=True)
        if not trow:
            chain.append({
                "name": tname,
                "offset": base_off,
                "offset_hex": f"0x{base_off:x}",
                "size": None,
                "kind": "unknown",
                "field_count": 0,
                "resolved": False,
                "depth": depth,
            })
            return
        td = dict(trow)
        tbases = [str(b) for b in json.loads(td.get("bases") or "[]")]
        tfields = json.loads(td.get("fields") or "[]")
        # Walk base classes first so root ancestors appear first in inheritance_chain
        for bstr in tbases:
            bname, boff, is_virt = _parse_base_entry(bstr)
            if not bname or is_virt:
                continue
            walk(bname, base_off + boff, depth + 1)
        chain.append({
            "name": td["name"],
            "offset": base_off,
            "offset_hex": f"0x{base_off:x}",
            "size": td.get("size"),
            "kind": td.get("kind") or "struct",
            "field_count": len(tfields),
            "resolved": True,
            "depth": depth,
        })
        for fl in tfields:
            if not isinstance(fl, dict):
                continue
            rel_oi = _parse_offset_int(fl.get("offset"))
            abs_oi = base_off + rel_oi
            tstr = _norm_type_str(str(fl.get("type") or ""))
            inline_raw = fl.get("inline") if isinstance(fl.get("inline"), dict) else None
            explicit_sz = fl.get("size") if isinstance(fl.get("size"), int) and fl.get("size") > 0 else 0
            if inline_raw and not explicit_sz and isinstance(inline_raw.get("size"), int):
                explicit_sz = int(inline_raw["size"])
            fsz = explicit_sz or _estimate_type_size(tstr, ptr_size, conn, size_memo)
            entry_fl: dict[str, Any] = {
                "offset": f"0x{abs_oi:x}",
                "offset_int": abs_oi,
                "type": tstr,
                "name": str(fl.get("name") or "").strip(),
                "owner": td["name"],
                "size": fsz,
            }
            if inline_raw:
                entry_fl["inline"] = _normalize_inline_aggregate(inline_raw, ptr_size, conn, size_memo)
            flat_fields.append((
                abs_oi,
                -depth,  # deeper base class comes before derived if tied at same offset
                order,
                entry_fl,
            ))
            order += 1

    walk(root["name"], 0, 0)
    flat_fields.sort(key=lambda x: (x[0], x[1], x[2]))
    return {
        "name": root["name"],
        "kind": root_kind,
        "size": root_size,
        "size_hex": f"0x{int(root_size):x}" if isinstance(root_size, int) else "?",
        "bases": root_bases,
        "inheritance_chain": chain,
        "fields": [x[3] for x in flat_fields],
        "direct_field_count": len(root_fields),
        "field_count": len(flat_fields),
        "method_count": root.get("method_count"),
        "header": root.get("header") or "",
        "source": root.get("source") or "",
        "ptr_size": ptr_size,
    }


def flatten_type_layout(
    path: str | pathlib.Path,
    name: str,
    *,
    project: str = "",
) -> dict[str, Any]:
    """Return a type's full flattened layout walking `LF_BCLASS` inheritance bases recursively."""
    files = _select_files(path, project)
    if not files:
        raise store.StoreError(404, NOT_LOADED)
    raw = (name or "").strip()
    cleaned = _clean_type_query(raw)
    if not cleaned:
        raise store.StoreError(400, "type name is required")

    def _collect_exact(target_name: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        best_r: dict[str, Any] | None = None
        sibs_r: list[dict[str, Any]] = []
        for f in files:
            if not _may_have_type(f, _clean_type_query(target_name)):       # as _flatten_type_in_conn looks for it
                continue
            d_info = f.entry
            conn = open_readonly(d_info["path"])
            if conn is None:
                continue
            try:
                psz = _infer_ptr_size(d_info["project"], f.meta)
                res = _flatten_type_in_conn(conn, target_name, project=d_info["project"], ptr_size=psz, allow_suffix=False)
                if res is not None:
                    entry = {"project": d_info["project"], "title": d_info["title"], **res}
                    sibs_r.append({
                        "project": d_info["project"],
                        "title": d_info["title"],
                        "size": res["size"],
                        "size_hex": res["size_hex"],
                        "fields": len(res["fields"]),
                    })
                    if best_r is None or (len(res["fields"]) > len(best_r["fields"])):
                        best_r = entry
            finally:
                conn.close()
        return best_r, sibs_r

    best, siblings = _collect_exact(cleaned)
    resolved_from = raw if (best is not None and best["name"] != raw) else ""

    # Pass 2: unambiguous `::Name` suffix fallback across selected DBs
    if best is None:
        suffix_names = _suffix_type_names(files, cleaned, read=False)
        if len(suffix_names) == 1:
            canon = next(iter(suffix_names.values()))
            best, siblings = _collect_exact(canon)
            if best is not None:
                resolved_from = raw
        elif len(suffix_names) > 1:
            ambig = sorted(suffix_names.values(), key=lambda s: (len(s), s.lower()))[:10]
            raise store.StoreError(
                404,
                f"type {raw!r} is ambiguous ({len(suffix_names)} qualified matches); specify full name",
                {"did_you_mean": ambig},
            )

    if best is None:
        all_hints: list[str] = []
        for f in files:
            conn = open_readonly(f.entry["path"])
            if conn is None:
                continue
            try:
                _collect_type_hints_in_conn(conn, cleaned, all_hints, limit=10)
            finally:
                conn.close()
        ns = _detect_namespace_scope([f.entry for f in files], cleaned)
        raise _type_not_found_error(raw, all_hints, ns)

    best["siblings"] = siblings
    if resolved_from:
        best["resolved_from"] = resolved_from
    return best


_BITFIELD_RE = re.compile(r"^(.+?):(\d+)\s*@(\d+)$")


def _parse_bitfield_info(type_str: str, ptr_size: int) -> tuple[str, int, int, int] | None:
    """Parse `'unsigned int:3 @1'` -> `(base_type, bit_len, bit_pos, backing_bytes)` or `None`."""
    m = _BITFIELD_RE.match(_norm_type_str(type_str))
    if not m:
        return None
    base_t = m.group(1).strip()
    blen = int(m.group(2))
    bpos = int(m.group(3))
    bbytes = _estimate_type_size(base_t, ptr_size) or 4
    return base_t, blen, bpos, bbytes


def _normalize_inline_aggregate(
    inline_raw: dict[str, Any],
    ptr_size: int,
    conn: sqlite3.Connection | None,
    size_memo: dict[str, int] | None,
    depth: int = 0,
) -> dict[str, Any]:
    """Recursively attach integer offsets and estimated byte sizes to an inline anonymous aggregate."""
    kind = "union" if str(inline_raw.get("kind") or "").lower() == "union" else "struct"
    sz = int(inline_raw.get("size") or 0)
    norm_fields: list[dict[str, Any]] = []
    if depth < 5:
        for fl in (inline_raw.get("fields") or []):
            if not isinstance(fl, dict):
                continue
            oi = _parse_offset_int(fl.get("offset"))
            tstr = _norm_type_str(str(fl.get("type") or ""))
            sub_in = fl.get("inline") if isinstance(fl.get("inline"), dict) else None
            ex_sz = fl.get("size") if isinstance(fl.get("size"), int) and fl.get("size") > 0 else 0
            if sub_in and not ex_sz and isinstance(sub_in.get("size"), int):
                ex_sz = int(sub_in["size"])
            fsz = ex_sz or _estimate_type_size(tstr, ptr_size, conn, size_memo)
            item: dict[str, Any] = {
                "offset": f"0x{oi:x}",
                "offset_int": oi,
                "type": tstr,
                "name": str(fl.get("name") or "").strip(),
                "size": fsz,
            }
            if sub_in:
                item["inline"] = _normalize_inline_aggregate(sub_in, ptr_size, conn, size_memo, depth + 1)
            norm_fields.append(item)
    return {"kind": kind, "size": sz, "fields": norm_fields}


def _annotate_field_span(fl: dict[str, Any], ptr_size: int) -> dict[str, Any]:
    """Attach byte interval `[start, end)` and optional bitfield metadata for overlap analysis."""
    oi = int(fl.get("offset_int", _parse_offset_int(fl.get("offset"))))
    tstr = _norm_type_str(str(fl.get("type") or ""))
    bf = _parse_bitfield_info(tstr, ptr_size)
    if bf is not None:
        base_t, blen, bpos, bbytes = bf
        known_sz = bbytes
        eff_end = oi + bbytes
        bit_info: tuple[str, int, int, int] | None = (base_t, blen, bpos, bbytes)
    else:
        known_sz = int(fl.get("size") or 0)
        if known_sz <= 0 and isinstance(fl.get("inline"), dict):
            known_sz = int(fl["inline"].get("size") or 0)
        eff_end = oi + (known_sz if known_sz > 0 else 1)
        bit_info = None
    return {
        "field": fl,
        "off": oi,
        "known_sz": known_sz,
        "eff_end": eff_end,
        "bit_info": bit_info,
    }


def _partition_union_branches(items: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Partition an overlapping cluster of fields into non-overlapping union branches.

    Works identically on both declaration-ordered and offset-sorted PDB field lists (such as
    existing `facts_types` rows), handling bitfield runs inside union variants (e.g.
    `union { uint32_t raw; struct { uint32_t a:1; uint32_t b:3; }; };`) and multi-field
    anonymous structs (`union { struct { float x, y, z, w; }; float v[4]; };`).

    Concept adapted from MIT `camden-smallwood/pdb-decompiler` (`src/cpp/class.rs`).
    """
    ordered = sorted(
        enumerate(items),
        key=lambda p: (
            p[1]["off"],
            -1 if p[1]["bit_info"] is None else p[1]["bit_info"][2],
            p[0],
        ),
    )
    # Each branch state: [items_list, byte_end, in_bf_tuple_or_None]
    # where in_bf = (bf_off, bf_bbytes, bf_bit_end)
    branches: list[list[Any]] = []

    for _orig_idx, it in ordered:
        off = it["off"]
        bf = it["bit_info"]
        best_idx = -1
        best_prio = 99

        for b_idx, st in enumerate(branches):
            b_end: int = st[1]
            in_bf = st[2]
            if bf is not None:
                _bt, blen, bpos, bbytes = bf
                if in_bf is not None and in_bf[0] == off and in_bf[1] == bbytes and bpos >= in_bf[2]:
                    prio = 0  # exact bitfield storage-unit continuation
                elif off >= b_end:
                    prio = 1 if off == b_end else 2
                else:
                    continue
            else:
                if off >= b_end:
                    prio = 1 if off == b_end else 2
                else:
                    continue
            if prio < best_prio:
                best_prio = prio
                best_idx = b_idx
                if prio == 0:
                    break

        if best_idx < 0:
            new_bf = (off, bf[3], bf[2] + bf[1]) if bf is not None else None
            branches.append([[it], it["eff_end"], new_bf])
        else:
            st = branches[best_idx]
            st[0].append(it)
            if bf is not None:
                _bt, blen, bpos, bbytes = bf
                in_bf = st[2]
                if in_bf is not None and in_bf[0] == off and in_bf[1] == bbytes and bpos >= in_bf[2]:
                    st[2] = (off, bbytes, bpos + blen)
                    st[1] = max(st[1], off + bbytes)
                else:
                    st[2] = (off, bbytes, bpos + blen)
                    st[1] = max(st[1], off + bbytes)
            else:
                st[2] = None
                st[1] = max(st[1], it["eff_end"])

    return [st[0] for st in branches]


def _cluster_struct_items(fields: list[dict[str, Any]], ptr_size: int) -> list[dict[str, Any]]:
    """Group a struct's fields into sequential clusters, turning true overlapping spans into
    anonymous `union` nodes while keeping non-overlapping bitfield sequences flat."""
    if not fields:
        return []
    annotated = [_annotate_field_span(fl, ptr_size) for fl in fields]
    # Keep offset order, with non-bitfields before bitfields at equal offset, and bitfields by bit_pos
    annotated_ord = [
        it for _idx, it in sorted(
            enumerate(annotated),
            key=lambda p: (
                p[1]["off"],
                -1 if p[1]["bit_info"] is None else p[1]["bit_info"][2],
                p[0],
            ),
        )
    ]

    clusters: list[tuple[int, int, list[dict[str, Any]]]] = []
    cur_items: list[dict[str, Any]] = []
    c_start = 0
    c_end = 0
    for it in annotated_ord:
        if not cur_items:
            cur_items = [it]
            c_start = it["off"]
            c_end = it["eff_end"]
        elif it["off"] < c_end:
            cur_items.append(it)
            if it["eff_end"] > c_end:
                c_end = it["eff_end"]
        else:
            clusters.append((c_start, c_end, cur_items))
            cur_items = [it]
            c_start = it["off"]
            c_end = it["eff_end"]
    if cur_items:
        clusters.append((c_start, c_end, cur_items))

    nodes: list[dict[str, Any]] = []
    for c_start, c_end, c_items in clusters:
        if len(c_items) == 1:
            nodes.append({
                "kind": "field",
                "item": c_items[0],
                "start": c_start,
                "end": c_end,
                "has_unknown": c_items[0]["known_sz"] <= 0,
            })
            continue
        branches = _partition_union_branches(c_items)
        if len(branches) <= 1:
            # All items fit cleanly without overlap (e.g., consecutive bitfields in one storage word)
            for it in branches[0]:
                nodes.append({
                    "kind": "field",
                    "item": it,
                    "start": it["off"],
                    "end": it["eff_end"],
                    "has_unknown": it["known_sz"] <= 0,
                })
        else:
            nodes.append({
                "kind": "union",
                "start": c_start,
                "end": c_end,
                "branches": branches,
                "has_unknown": any(it["known_sz"] <= 0 for it in c_items),
                "owner": c_items[0]["field"].get("owner") or "",
            })
    return nodes


def _sanitize_cpp_ident(name: str, fallback: str = "field") -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", (name or "").strip())
    if not s or s[0].isdigit():
        s = f"{fallback}_{s}" if s else fallback
    if s in ("class", "struct", "union", "enum", "template", "operator", "new", "delete", "default", "register", "static", "virtual", "public", "private", "protected", "friend", "namespace", "typename"):
        s += "_"
    return s


def _format_cpp_member(type_str: str, field_name: str) -> str:
    """Format a C++ field declaration cleanly (moving `[N]` array brackets after the field name)."""
    t = _norm_type_str(type_str) or "uint8_t"
    # Bitfield `unsigned int:3 @0` -> `unsigned int name : 3;`
    m_bf = _BITFIELD_RE.match(t)
    if m_bf:
        return f"{m_bf.group(1).strip()} {field_name} : {m_bf.group(2)};"
    # Function pointer `void(*)(int)`, pointer to an array `int(*)[3]`
    if m := _DECLARATOR_RE.search(t):
        return f"{t[:m.end()]}{' ' if m[0].endswith('const') else ''}{field_name}{t[m.end():]};"
    if m := _ARR_DIMS_RE.match(t):      # `float[3]`, `int[2][3]`
        return f"{m[1]} {field_name}{m[2]};"
    # Array of unknown elements `NiBound[24B]`
    ma = _ARR_DIM_RE.match(t)
    if ma:
        elem_t, cnt_s, is_bytes = ma.group(1).strip(), ma.group(2), ma.group(3)
        if is_bytes:
            return f"uint8_t {field_name}[{cnt_s}];  /* {elem_t} */"
        return f"{elem_t} {field_name}[{cnt_s}];"
    return f"{t} {field_name};"


def generate_cpp_header(
    path: str | pathlib.Path,
    name: str,
    *,
    project: str = "",
    flatten: bool = True,
) -> dict[str, Any]:
    """Generate a clean-room C++ skeleton header with anonymous union/struct recovery, padding gaps,
    and `static_assert(sizeof/offsetof)` checks."""
    flat = flatten_type_layout(path, name, project=project)
    tname = flat["name"]
    safe_struct = tname.split("::")[-1]
    safe_ident = _sanitize_cpp_ident(safe_struct, "Type")
    proj = flat["project"]
    title = flat["title"]
    kind = flat["kind"]
    sz = flat.get("size")
    psz = int(flat.get("ptr_size") or 4)
    sibs = flat.get("siblings") or []

    lines: list[str] = [
        f"// Clean-room layout stub generated by The Open Decompilation Library (ODL)",
        f"// Type: {tname} ({kind})  |  Project: {title} ({proj})",
        f"// Source: {flat.get('source') or proj} (read-only PDB TPI metadata; zero game code)",
    ]
    if len(sibs) > 1:
        sib_s = ", ".join(f"{s['project']}={s['size_hex']} ({s['fields']}f)" for s in sibs)
        lines.append(f"// Cross-game sizes: {sib_s}")
    lines.append("#pragma once")
    lines.append("#include <cstddef>")
    lines.append("#include <cstdint>")
    lines.append("")

    if kind == "enum":
        utype = flat.get("underlying_type") or "int"
        lines.append(f"enum {safe_ident} : {utype} {{")
        for fl in flat.get("fields") or []:
            val = fl["offset_int"]
            hex_c = f"  // 0x{val:X}" if val >= 10 else ""
            lines.append(f"    {_sanitize_cpp_ident(fl['name'], 'ENUM')} = {val},{hex_c}")
        lines.append("};")
        if isinstance(sz, int) and sz > 0:
            lines.append(f'static_assert(sizeof({safe_ident}) == 0x{sz:X}, "{safe_ident} size mismatch");')
        out_enum: dict[str, Any] = {
            "project": proj,
            "title": title,
            "name": tname,
            "kind": kind,
            "size": sz,
            "size_hex": flat["size_hex"],
            "flatten": flatten,
            "inheritance_chain": flat["inheritance_chain"],
            "field_count": len(flat.get("fields") or []),
            "siblings": sibs,
            "header_cpp": "\n".join(lines) + "\n",
        }
        if flat.get("resolved_from"):
            out_enum["resolved_from"] = flat["resolved_from"]
        return out_enum

    # Choose flattened vs direct fields
    all_fields = flat.get("fields") or []
    use_fields = all_fields if flatten else [f for f in all_fields if f.get("owner", "").lower() == tname.lower()]
    kw = "union" if kind == "union" else "struct"

    if flatten:
        chain_s = " -> ".join(c["name"] for c in flat["inheritance_chain"])
        if len(flat["inheritance_chain"]) > 1:
            lines.append(f"// Flattened inheritance chain: {chain_s}")
        lines.append(f"{kw} {safe_ident} {{")
    else:
        bases_s = ", ".join(f"public {b.split(' (')[0]}" for b in (flat.get("bases") or []) if not b.startswith("virtual "))
        lines.append(f"{kw} {safe_ident}" + (f" : {bases_s}" if bases_s else "") + " {")

    asserts: list[tuple[str, int]] = []
    seen_names: dict[str, int] = {}
    pad_counter = [0]
    field_emit_idx = [0]
    total_fields = len(use_fields)

    def _alloc_name(raw_nm: str, off: int, *, local_seen: dict[str, int] | None = None) -> str:
        tbl = local_seen if local_seen is not None else seen_names
        base_nm = _sanitize_cpp_ident(raw_nm, f"field_0x{off:x}")
        cnt = tbl.get(base_nm, 0) + 1
        tbl[base_nm] = cnt
        return base_nm if cnt == 1 else f"{base_nm}_{cnt}"

    def _alloc_pad_name(off: int, is_top: bool) -> str:
        if is_top:
            return f"pad_0x{off:X}"
        pad_counter[0] += 1
        return f"pad_0x{off:X}_{pad_counter[0]}"

    def _maybe_assert(fname: str, abs_off: int, owner: str, is_bf: bool, can_assert: bool) -> None:
        idx_now = field_emit_idx[0]
        field_emit_idx[0] += 1
        if not can_assert or is_bf or len(asserts) >= 16:
            return
        if idx_now == 0 or idx_now == total_fields - 1 or owner.lower() == tname.lower() or idx_now % 4 == 0:
            asserts.append((fname, abs_off))

    def _emit_single_item(
        it: dict[str, Any],
        indent: str,
        abs_base: int,
        bf_state: list[tuple[int, int, int] | None],
        *,
        can_assert: bool,
        local_seen: dict[str, int] | None = None,
    ) -> None:
        fl = it["field"]
        rel_oi = it["off"]
        abs_oi = abs_base + rel_oi
        owner = fl.get("owner") or tname
        bf = it["bit_info"]
        inline_agg = fl.get("inline") if isinstance(fl.get("inline"), dict) else None

        if inline_agg and inline_agg.get("fields"):
            bf_state[0] = None
            ikind = "union" if inline_agg.get("kind") == "union" else "struct"
            raw_nm = (fl.get("name") or "").strip()
            has_nm = bool(raw_nm)
            fname = _alloc_name(raw_nm, abs_oi, local_seen=local_seen) if has_nm else ""
            lines.append(f"{indent}{ikind} {{")
            inner_seen: dict[str, int] | None = {} if has_nm else local_seen
            inner_can_assert = can_assert and (not has_nm)
            if ikind == "union":
                _emit_union_branches(
                    _partition_union_branches([_annotate_field_span(x, psz) for x in inline_agg["fields"]]),
                    0,
                    indent + "    ",
                    abs_oi,
                    can_assert=inner_can_assert,
                    local_seen=inner_seen,
                )
            else:
                _emit_struct_items(
                    inline_agg["fields"],
                    0,
                    inline_agg.get("size") or 0,
                    indent + "    ",
                    abs_oi,
                    can_assert=inner_can_assert,
                    is_top=False,
                    local_seen=inner_seen,
                )
            if has_nm:
                closing = f"}} {fname};"
                lines.append(f"{indent}{closing:<48} // +0x{abs_oi:X}")
                _maybe_assert(fname, abs_oi, owner, False, can_assert)
            else:
                lines.append(f"{indent}}};{'':<46} // +0x{abs_oi:X}")
            return

        if bf is not None:
            base_t, blen, bpos, bbytes = bf
            st = bf_state[0]
            if st is None or st[0] != rel_oi or st[1] != bbytes:
                if bpos > 0:
                    lines.append(f"{indent}{base_t} : {bpos};{'':<30} // +0x{abs_oi:X} bits 0..{bpos - 1}")
                bf_state[0] = (rel_oi, bbytes, bpos + blen)
            else:
                if bpos > st[2]:
                    gap_b = bpos - st[2]
                    lines.append(f"{indent}{base_t} : {gap_b};{'':<30} // +0x{abs_oi:X} bits {st[2]}..{bpos - 1}")
                bf_state[0] = (rel_oi, bbytes, bpos + blen)
            fname = _alloc_name(fl.get("name") or "", abs_oi, local_seen=local_seen)
            decl = _format_cpp_member(fl["type"], fname)
            pad_w = max(1, 48 - len(indent) + 4)
            lines.append(f"{indent}{decl:<{pad_w}} // +0x{abs_oi:X} (bit {bpos}, {blen}b)")
            _maybe_assert(fname, abs_oi, owner, True, can_assert)
            return

        bf_state[0] = None
        fname = _alloc_name(fl.get("name") or "", abs_oi, local_seen=local_seen)
        decl = _format_cpp_member(fl["type"], fname)
        pad_w = max(1, 48 - len(indent) + 4)
        lines.append(f"{indent}{decl:<{pad_w}} // +0x{abs_oi:X}")
        _maybe_assert(fname, abs_oi, owner, False, can_assert)

    def _emit_union_branches(
        branches: list[list[dict[str, Any]]],
        union_start: int,
        indent: str,
        abs_base: int,
        *,
        can_assert: bool,
        local_seen: dict[str, int] | None = None,
    ) -> None:
        for br in branches:
            if len(br) == 1 and br[0]["off"] == union_start:
                _emit_single_item(br[0], indent, abs_base, [None], can_assert=can_assert, local_seen=local_seen)
            else:
                lines.append(f"{indent}struct {{")
                b_cur = union_start
                bf_st: list[tuple[int, int, int] | None] = [None]
                for idx_b, bit in enumerate(br):
                    oi = bit["off"]
                    if oi > b_cur:
                        gap = oi - b_cur
                        pname = _alloc_pad_name(abs_base + b_cur, False)
                        lines.append(f"{indent}    uint8_t {pname}[0x{gap:X}];  // +0x{abs_base + b_cur:X}..+0x{abs_base + oi:X}")
                        b_cur = oi
                        bf_st[0] = None
                    _emit_single_item(bit, indent + "    ", abs_base, bf_st, can_assert=can_assert, local_seen=local_seen)
                    if bit["known_sz"] > 0:
                        b_cur = max(b_cur, oi + bit["known_sz"])
                    elif idx_b + 1 < len(br) and br[idx_b + 1]["off"] > oi:
                        b_cur = max(b_cur, br[idx_b + 1]["off"])
                lines.append(f"{indent}}};")

    def _emit_struct_items(
        items_raw: list[dict[str, Any]],
        start_off: int,
        total_sz: int | None,
        indent: str,
        abs_base: int,
        *,
        can_assert: bool,
        is_top: bool,
        local_seen: dict[str, int] | None = None,
    ) -> int:
        nodes = _cluster_struct_items(items_raw, psz)
        cur_off = start_off
        last_owner = ""
        bf_st: list[tuple[int, int, int] | None] = [None]

        for idx_n, node in enumerate(nodes):
            n_start = node["start"]
            if is_top and flatten:
                owner = node["item"]["field"].get("owner") or tname if node["kind"] == "field" else (node.get("owner") or tname)
                if owner != last_owner:
                    lines.append(f"{indent}// --- {owner} ---")
                    last_owner = owner
            if n_start > cur_off:
                gap = n_start - cur_off
                pname = _alloc_pad_name(abs_base + cur_off, is_top)
                lines.append(f"{indent}uint8_t {pname}[0x{gap:X}];  // +0x{abs_base + cur_off:X}..+0x{abs_base + n_start:X}")
                cur_off = n_start
                bf_st[0] = None

            if node["kind"] == "union":
                bf_st[0] = None
                lines.append(f"{indent}union {{  // +0x{abs_base + n_start:X}..+0x{abs_base + node['end']:X}")
                _emit_union_branches(
                    node["branches"],
                    n_start,
                    indent + "    ",
                    abs_base,
                    can_assert=can_assert,
                    local_seen=local_seen,
                )
                lines.append(f"{indent}}};")
                if not node["has_unknown"]:
                    cur_off = max(cur_off, node["end"])
                elif idx_n + 1 < len(nodes) and nodes[idx_n + 1]["start"] > n_start:
                    cur_off = max(cur_off, nodes[idx_n + 1]["start"])
                elif isinstance(total_sz, int) and total_sz > n_start:
                    cur_off = max(cur_off, total_sz)
            else:
                it = node["item"]
                _emit_single_item(it, indent, abs_base, bf_st, can_assert=can_assert, local_seen=local_seen)
                if it["known_sz"] > 0:
                    cur_off = max(cur_off, n_start + it["known_sz"])
                elif idx_n + 1 < len(nodes) and nodes[idx_n + 1]["start"] > n_start:
                    cur_off = max(cur_off, nodes[idx_n + 1]["start"])
                elif isinstance(total_sz, int) and total_sz > n_start:
                    cur_off = max(cur_off, total_sz)

        if isinstance(total_sz, int) and total_sz > cur_off:
            tail_gap = total_sz - cur_off
            pname = _alloc_pad_name(abs_base + cur_off, is_top)
            lines.append(f"{indent}uint8_t {pname}[0x{tail_gap:X}];  // +0x{abs_base + cur_off:X}..+0x{abs_base + total_sz:X} (tail)")
            cur_off = total_sz
        return cur_off

    if kind == "union":
        if use_fields:
            branches = _partition_union_branches([_annotate_field_span(fl, psz) for fl in use_fields])
            _emit_union_branches(branches, 0, "    ", 0, can_assert=True)
    else:
        cur_off = 0
        if not flatten and use_fields:
            # Start cursor at first direct field offset (base subobject occupies 0..cur_off)
            cur_off = use_fields[0]["offset_int"]
        elif flatten and use_fields and use_fields[0]["offset_int"] > 0:
            first_off = use_fields[0]["offset_int"]
            if first_off == psz and (flat.get("method_count") or len(flat["inheritance_chain"]) > 1):
                if any(str(b).startswith("virtual ") for b in flat.get("bases") or []):
                    lines.append(f"    void* __vbptr;  // +0x0 (pointer to the offsets of the virtual bases, {psz}B)")
                else:
                    lines.append(f"    void* __vfptr;  // +0x0 (vtable pointer, {psz}B)")
                cur_off = psz
            else:
                lines.append(f"    uint8_t pad_0x0[0x{first_off:X}];  // +0x0..+0x{first_off:X}")
                cur_off = first_off
        _emit_struct_items(use_fields, cur_off, sz if isinstance(sz, int) else None, "    ", 0, can_assert=True, is_top=True)

    lines.append("};")
    if isinstance(sz, int) and sz > 0:
        lines.append(f'static_assert(sizeof({safe_ident}) == 0x{sz:X}, "{safe_ident} size mismatch");')
    for aname, aoff in asserts:
        lines.append(f'static_assert(offsetof({safe_ident}, {aname}) == 0x{aoff:X}, "{safe_ident}::{aname} offset mismatch");')

    out_hdr: dict[str, Any] = {
        "project": proj,
        "title": title,
        "name": tname,
        "kind": kind,
        "size": sz,
        "size_hex": flat["size_hex"],
        "flatten": flatten,
        "inheritance_chain": flat["inheritance_chain"],
        "field_count": len(use_fields),
        "siblings": sibs,
        "header_cpp": "\n".join(lines) + "\n",
    }
    if flat.get("resolved_from"):
        out_hdr["resolved_from"] = flat["resolved_from"]
    return out_hdr


def _rows_of_type(files: list[_FactsFile], name: str) -> list[tuple[_FactsFile, sqlite3.Row]]:
    """The best row called `name` in each file that has one. Files without the name are not opened."""
    out: list[tuple[_FactsFile, sqlite3.Row]] = []
    for f in files:
        names = _type_names(f)
        if names is not None and not names.rows(name):
            continue
        conn = open_readonly(f.entry["path"])
        if conn is None:
            continue
        try:
            row, _ = _find_type_row_in_conn(conn, name, allow_suffix=False)
        finally:
            conn.close()
        if row is not None:
            out.append((f, row))
    return out


def _suffix_type_names(files: list[_FactsFile], cleaned: str, *, enough: int = 0, read: bool = True) -> dict[str, str]:
    """Types called `...::cleaned`, by lower-case name. With `enough`, stops when that many are known. Without `read`,
    files whose names nothing has read yet are scanned: for one question that is cheaper."""
    found: dict[str, str] = {}
    for f in files:
        names = _type_names(f) if read else f.type_names
        where = _suffix_where(names, cleaned)
        if where is None:
            continue
        conn, listed = _open_listed(f)
        if conn is None:
            continue
        try:
            if not listed:
                names, where = None, _suffix_where(None, cleaned)
            if enough and names is not None and not where[0].startswith("id IN"):
                # A very common name (`iterator`): a few of its rows are as good as all to see that it is ambiguous
                some = ",".join(map(str, names.rows(cleaned, suffix=True)[:_MAX_TYPE_IDS])) or "NULL"
                few = {str(r[0]).lower(): str(r[0]) for r in conn.execute(
                    f"SELECT name FROM facts_types WHERE id IN ({some}) AND {where[0]}", where[1])}
                if len(few) >= enough:
                    return few
            for r in conn.execute(
                f"SELECT DISTINCT name FROM facts_types WHERE {where[0]} ORDER BY length(name), name LIMIT 25", where[1],
            ).fetchall():
                found.setdefault(str(r[0]).lower(), str(r[0]))
        finally:
            conn.close()
        if enough and len(found) >= enough:
            break
    return found


def _size_hex(size: Any) -> str:
    return f"0x{int(size):x}" if isinstance(size, int) else "?"


def type_layout_sizes(path: str | pathlib.Path, name: str) -> list[dict[str, Any]]:
    """`project`, `size`, `size_hex` and `field_count` of each item in `diff_type_layouts(path, name)["projects"]`.

    For a page that only says which projects have a layout: nothing is compared, and a name that no project has costs
    no statement. No files and no name are an empty list, not an error."""
    cleaned = _clean_type_query(name or "")
    if not cleaned:
        return []
    files = _facts_files(path)
    hits = _rows_of_type(files, cleaned)
    if not hits:
        longer = _suffix_type_names(files, cleaned, enough=2)
        hits = _rows_of_type(files, next(iter(longer.values()))) if len(longer) == 1 else []
    out = []
    for f, row in hits:
        list(json.loads(row["bases"] or "[]"))      # unused, but a damaged record is the same error as in diff_type_layouts
        out.append({
            "project": f.entry["project"],
            "size": row["size"],
            "size_hex": _size_hex(row["size"]),
            "field_count": sum(isinstance(fl, dict) for fl in json.loads(row["fields"] or "[]")),
        })
    return out


def diff_type_layouts(
    path: str | pathlib.Path,
    name: str,
    *,
    flatten: bool = False,
) -> dict[str, Any]:
    """Compare a C++ class/struct/union layout (size, bases, member fields & byte offsets) across all mounted facts DBs."""
    files = _facts_files(path)
    if not files:
        raise store.StoreError(404, NOT_LOADED)
    raw = (name or "").strip()
    if not raw:
        raise store.StoreError(400, "type name is required (e.g. NiNode, TESForm, hkReferencedObject)")
    cleaned = _clean_type_query(raw)
    if not cleaned:
        raise store.StoreError(400, "type name is required (e.g. NiNode, TESForm, hkReferencedObject)")

    matched_projects: list[dict[str, Any]] = []
    type_projects: list[dict[str, Any]] = []
    all_hints: list[str] = []
    resolved_name = cleaned
    resolved_from = ""

    def _append_matched(d_info: dict[str, Any], row: sqlite3.Row) -> None:
        d = dict(row)
        bases = json.loads(d.get("bases") or "[]")
        raw_fields = json.loads(d.get("fields") or "[]")
        if flatten and (d.get("kind") or "struct") != "enum":
            conn = open_readonly(d_info["path"])
            if conn is None:
                return
            try:
                meta = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM facts_meta").fetchall()}
                psz = _infer_ptr_size(d_info["project"], meta)
                fl_res = _flatten_type_in_conn(conn, d["name"], project=d_info["project"], ptr_size=psz, allow_suffix=False)
            finally:
                conn.close()
            norm_fields = fl_res["fields"] if fl_res else []
            chain = fl_res["inheritance_chain"] if fl_res else []
        else:
            chain = []
            norm_fields = []
            for fl in raw_fields:
                if not isinstance(fl, dict):
                    continue
                oi = _parse_offset_int(fl.get("offset"))
                norm_fields.append({
                    "offset": str(fl.get("offset")) if (d.get("kind") == "enum") else f"0x{oi:x}",
                    "offset_int": oi,
                    "type": _norm_type_str(str(fl.get("type") or "")),
                    "name": str(fl.get("name") or "").strip(),
                    "owner": d["name"],
                })
        matched_projects.append({
            "project": d_info["project"],
            "title": d_info["title"],
            "name": d["name"],
            "kind": d.get("kind") or "struct",
            "size": d.get("size"),
            "size_hex": _size_hex(d.get("size")),
            "bases": [str(b) for b in bases],
            "inheritance_chain": chain,
            "fields": norm_fields,
            "field_count": len(norm_fields),
            "method_count": d.get("method_count"),
            "header": d.get("header") or "",
            "source": d.get("source") or d_info["source"],
        })

    type_files: list[_FactsFile] = []
    for f in files:
        names = _type_names(f)
        if names is not None:
            ty_cnt = names.count
        else:
            conn = open_readonly(f.entry["path"])
            if conn is None:
                continue
            try:
                ty_cnt = conn.execute("SELECT COUNT(*) FROM facts_types").fetchone()[0]
            finally:
                conn.close()
        if ty_cnt > 0:
            type_projects.append({
                "project": f.entry["project"],
                "title": f.entry["title"],
                "types": ty_cnt,
            })
            type_files.append(f)
    for f, row in _rows_of_type(type_files, cleaned):
        _append_matched(f.entry, row)

    # Pass 2: if exact match missed everywhere, try unambiguous `::Name` suffix match
    if not matched_projects and type_files:
        suffix_names = _suffix_type_names(type_files, cleaned)
        if len(suffix_names) == 1:
            resolved_name = next(iter(suffix_names.values()))
            resolved_from = raw
            for f, row in _rows_of_type(type_files, resolved_name):
                _append_matched(f.entry, row)
        elif len(suffix_names) > 1:
            all_hints.extend(sorted(suffix_names.values(), key=lambda s: (len(s), s.lower()))[:10])

    ns_info: dict[str, Any] | None = None
    if not matched_projects:
        for f in type_files:
            conn = open_readonly(f.entry["path"])
            if conn is None:
                continue
            try:
                _collect_type_hints_in_conn(conn, cleaned, all_hints, limit=12)
            finally:
                conn.close()
        ns_info = _detect_namespace_scope([f.entry for f in files], cleaned)

    # Align member fields across matched projects by field name (preserving offset order)
    buckets: dict[str, dict[str, Any]] = {}
    for p_idx, mp in enumerate(matched_projects):
        pid = mp["project"]
        seen_in_proj: dict[str, int] = {}
        for f_idx, fl in enumerate(mp["fields"]):
            fname = fl["name"] or f"field_{fl['offset']}"
            base_key = fname.lower()
            occ = seen_in_proj.get(base_key, 0) + 1
            seen_in_proj[base_key] = occ
            key = base_key if occ == 1 else f"{base_key}#{occ}"
            b = buckets.get(key)
            if b is None:
                b = {
                    "field": fname if occ == 1 else f"{fname} #{occ}",
                    "owner": fl.get("owner") or mp["name"],
                    "min_offset": fl["offset_int"],
                    "first_order": (p_idx, f_idx),
                    "projects": {},
                }
                buckets[key] = b
            else:
                if fl["offset_int"] < b["min_offset"]:
                    b["min_offset"] = fl["offset_int"]
            b["projects"][pid] = {
                "offset": fl["offset"],
                "offset_int": fl["offset_int"],
                "type": fl["type"],
                "name": fl["name"],
            }

    n_matched = len(matched_projects)
    baseline_pid = matched_projects[0]["project"] if matched_projects else ""
    status_counts = {"MATCH": 0, "SHIFTED": 0, "TYPE_DIFF": 0, "ONLY_IN": 0, "SINGLE": 0}
    aligned_rows: list[dict[str, Any]] = []

    for b in buckets.values():
        pmap = b["projects"]
        offs = {v["offset_int"] for v in pmap.values()}
        types_set = {v["type"].lower() for v in pmap.values()}
        if n_matched <= 1:
            st = "SINGLE"
            delta = 0
        elif len(pmap) < n_matched and len(pmap) == 1:
            st = "ONLY_IN"
            delta = 0
        elif len(offs) > 1:
            st = "SHIFTED"
            delta = max(offs) - min(offs)
        elif len(types_set) > 1:
            st = "TYPE_DIFF"
            delta = 0
        elif len(pmap) < n_matched:
            st = "ONLY_IN"
            delta = 0
        else:
            st = "MATCH"
            delta = 0
        status_counts[st] = status_counts.get(st, 0) + 1

        # Compute signed offset delta vs first present project (prefer baseline_pid if present)
        ref_off = pmap[baseline_pid]["offset_int"] if baseline_pid in pmap else min(offs)
        proj_cells: dict[str, dict[str, Any]] = {}
        for pid, cell in pmap.items():
            d_off = cell["offset_int"] - ref_off
            proj_cells[pid] = {
                **cell,
                "delta": d_off,
                "delta_hex": (f"+0x{d_off:x}" if d_off > 0 else (f"-0x{-d_off:x}" if d_off < 0 else "0")),
            }

        aligned_rows.append({
            "field": b["field"],
            "owner": b.get("owner", ""),
            "status": st,
            "min_offset": b["min_offset"],
            "max_shift": delta,
            "present_count": len(pmap),
            "projects": proj_cells,
            "_sort": (b["min_offset"], b["first_order"][0], b["first_order"][1], b["field"].lower()),
        })

    aligned_rows.sort(key=lambda r: r["_sort"])
    for r in aligned_rows:
        r.pop("_sort", None)

    sizes = [int(mp["size"]) for mp in matched_projects if isinstance(mp.get("size"), int)]
    out_diff: dict[str, Any] = {
        "query": raw,
        "resolved_name": resolved_name,
        "flatten": flatten,
        "matched_count": n_matched,
        "projects": [
            {
                "project": mp["project"],
                "title": mp["title"],
                "name": mp["name"],
                "kind": mp["kind"],
                "size": mp["size"],
                "size_hex": mp["size_hex"],
                "bases": mp["bases"],
                "field_count": mp["field_count"],
                "method_count": mp["method_count"],
                "header": mp["header"],
                "source": mp["source"],
            }
            for mp in matched_projects
        ],
        "available_type_projects": type_projects,
        "size_min": min(sizes) if sizes else None,
        "size_max": max(sizes) if sizes else None,
        "size_delta": (max(sizes) - min(sizes)) if len(sizes) >= 2 else 0,
        "status_counts": status_counts,
        "field_rows": aligned_rows,
        "did_you_mean": all_hints if not matched_projects else [],
    }
    if resolved_from:
        out_diff["resolved_from"] = resolved_from
    if ns_info and not matched_projects:
        out_diff["namespace_scope"] = ns_info["scope"]
        out_diff["namespace_function_count"] = ns_info["count"]
        out_diff["namespace_functions"] = ns_info["samples"]
    return out_diff
