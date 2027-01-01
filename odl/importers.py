"""Clean-room importers for seeding the Library and building read-only `facts.sqlite3`.

Includes:
- `seed_synthetic_probes`: imports verified synthetic probes from `probes/` into Layer 1 Sections
- `import_spore_names`: builds read-only `facts.sqlite3` from Spore `symbols/names.txt` (+ optional `objdiff.json`)
- `import_objdiff_report`: builds read-only `facts.sqlite3` from any `objdiff-cli report generate` JSON
"""
from __future__ import annotations

import bisect
import contextlib
import datetime
import email.utils
import gzip
import hashlib
import http.client
import itertools
import json
import os
import secrets
import pathlib
import re
import sqlite3
import time
import unicodedata
import urllib.error
import urllib.request
import zlib
from typing import Any, Iterable

from . import facts as factsm, msvcname, pdb_reader as pdbm, probe as probem, profiles as profm, store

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
        }, from_seed=True)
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


_TEAM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class SyncModeNeeded(ValueError):
    """`odl sync` met a database that holds rows of its own and has not been told how to keep it."""


def _server_claim_id(raw: Any) -> str | None:
    m = store.ID_RE.match(str(raw or "").strip())
    if not m or not (0 < int(m.group(1)) < store.LOCAL_ID_BASE):
        return None
    return f"L{int(m.group(1)):04d}"


def _server_roadmap_id(raw: Any) -> str | None:
    m = store.ROADMAP_ID_RE.match(str(raw or "").strip())
    if not m or not (0 < int(m.group(1)) < store.LOCAL_ID_BASE):
        return None
    return f"RM{int(m.group(1)):03d}"


def _key(text: Any) -> str:
    return str(text or "").strip().lower()


def _body(text: Any, title: Any = "") -> str:
    return str(text or title or "").replace("\r\n", "\n").strip()


def _num(an_id: str) -> int:
    return int(re.sub(r"\D", "", an_id) or 0)


def _some(ids: list[str], n: int = 20) -> str:
    ids = list(ids)
    return ", ".join(ids[:n]) + (f" and {len(ids) - n} more" if len(ids) > n else "")


def _usable_rows(rows: list[dict[str, Any]], norm) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    """The rows of a bundle a mirror can keep: (upstream id, row), the first row of each id. The count of the rest
    (no id, not an id of this kind, an id from a mirror's local range, or an id seen before in the bundle)."""
    out: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    bad = 0
    for r in rows:
        sid = norm(r.get("id"))
        if sid is None or sid in seen:
            bad += 1
            continue
        seen.add(sid)
        out.append((sid, r))
    return out, bad


def _wrote(harness: Any) -> str:
    """Who made a row, from the harness recorded on it: `odl sync`, seeding from the repository's files, or someone here.
    The server refuses these harness names from a request (`store.RESERVED_HARNESSES`)."""
    h = str(harness or "")
    return "sync" if h == store.SYNC_HARNESS else ("seed" if h in store.SEED_HARNESSES else "own")


def _bundle_targets(rm: dict[str, Any]) -> frozenset[str]:
    out = set()
    for t in rm.get("targets") or []:
        raw = t if isinstance(t, str) else (t.get("target") or t.get("address")) if isinstance(t, dict) else None
        try:
            out.add(store.norm_target(raw))
        except store.StoreError:
            pass
    return frozenset(out)


_SAID_RE = re.compile(r"[0-9a-f]{20}")


def _digests(raw: Any) -> frozenset[str]:
    return frozenset(d for d in raw if isinstance(d, str) and _SAID_RE.fullmatch(d)) if isinstance(raw, list) else frozenset()


def _earlier(c: dict[str, Any]) -> frozenset[str]:
    """What a claim of a bundle said before (`store.said_digest` values); nothing in an export of odl 0.5.17 or older."""
    return _digests(c.get("earlier"))


def _withdrawn(bundle: dict[str, Any], active: set[str]) -> dict[str, dict[str, Any]]:
    """The rules a bundle lists as retired or folded, by id; nothing in an export of odl 0.5.18 or older. A rule that
    the bundle also holds as an active one is active, and an entry that does not show what the rule said is no use."""
    out: dict[str, dict[str, Any]] = {}
    raw = bundle.get("withdrawn")
    for w in raw if isinstance(raw, list) else []:
        sid = _server_claim_id(w.get("id")) if isinstance(w, dict) else None
        if sid is None or sid in active or sid in out or not (said := _digests(w.get("said"))):
            continue
        onto = _server_claim_id(w.get("folded_onto"))
        try:
            reason = store._check_clean("reason", " ".join(str(w.get("reason") or "").split())[:300])
        except store.StoreError:      # a text this odl does not store
            reason = ""
        out[sid] = {"id": sid, "folded_onto": onto if onto != sid else None, "reason": reason, "said": sorted(said)}
    return out


def _differs(a: tuple[Any, Any], b: tuple[Any, Any]) -> bool:
    """Two rows that agree in neither half of what they say (title and body; for a roadmap, title and targets)."""
    return a[0] != b[0] and a[1] != b[1]


def _assign(
    rows: list[dict[str, Any]],
    bundle_keys: list[tuple[str, Any]],
    marked: bool,
    same: set[str] | None = None,
    strict: bool = False,
    confirmed: set[str] | None = None,
    earlier: dict[str, frozenset[str]] | None = None,
) -> tuple[dict[str, str], set[str], list[str]]:
    """Which upstream id each held row belongs under. Returns (row id -> upstream id, the upstream ids given out,
    the rows refused their number because the bundle has another rule under it).

    `rows` carry `id`, `wrote`, `key` (what the row says: two halves, title and body; for a roadmap title and
    targets) and `claim` (the upstream id the row already stands for: its own id on a mirror, its
    `upstream:up-<id>` label where an older sync numbered the rows itself, else None). `same`: the ids under which
    the bundle says exactly what it said when this mirror was last brought in line (the difference was made here).
    `confirmed`: on a mirror, the ids the last synced bundle had; empty (or None) where nothing vouches for the
    numbers: a database only now becoming a mirror, a copy of a library's file, an overruled refusal, an upstream
    whose numbering changed. `earlier`: per upstream id, what the claim said before (`store.said_digest`), to compare
    with the `said` of a row. `edited`: the last change of the row was made here. `covered`: the row is a copy that a
    sync had set aside and then folded, and this is the row it was folded onto.

    The rule that keeps rows from being written over: a row is taken for a row of the bundle only if both say the
    same thing, in whole or in a half nobody else has. Numbers alone are never trusted.
    1. A row that says exactly what the bundle says under the row's own number keeps it. Any other row that says
       exactly what one row of the bundle says goes under that row's id, whoever holds the number now. This follows
       an upstream that was renumbered and a rule that was retired and posted again (a row retired here that
       stands for an upstream number moves with it and stays retired). A row retired here, or folded onto another
       rule here, that stands for no upstream number (`dead` or `folded`, no `claim`) is not moved: the bundle's
       rule is copied in beside it.
       What a claim said before is as good a proof as what it says now, since both halves have to agree: a row that
       says what the claim under its own number once said is an older copy of that claim. On a mirror this comes
       before the look at other numbers (two rules upstream may have swapped texts); elsewhere after it, and there a
       row that sync or seeding wrote also finds the one claim that once said the same under another number, since
       the numbers of such a database prove nothing. A row that was edited here is not placed in this way, also where
       the edit left its title and body alone: following would put the upstream's text over it.
    2. Otherwise a row keeps the id it stands for if the bundle's row under that id is in `same`, or shares its
       title or its body (a half that no other row has on either side: the upstream amended the rest). The half
       counts only for a row whose id is `confirmed` (a row left under a number the last bundle did not have is no
       longer known to be the upstream's), never in a `strict` database (one that kept its own numbering may hold
       rows of several libraries), and where step 1 has shown that the upstream renumbered, the body alone counts.
       If the bundle does not have the number at all, the row keeps it, unless `strict`.
    Everything else is refused: the bundle has another rule under the number, or a rule rewritten in both halves at
    once whose earlier texts the bundle does not give (or that was changed here), and nothing here can tell the two
    apart. A refused row is given no other number: it ends up with a local
    id, with its text and everything that points at it, and the bundle's row is copied in under the number."""
    confirmed = confirmed or set()
    earlier = earlier or {}
    by_id = {r["id"]: r for r in rows}
    at = dict(bundle_keys)
    b: dict[Any, list[str]] = {}
    for sid, k in bundle_keys:
        b.setdefault(k, []).append(sid)
    want: dict[str, str] = {}
    used: set[str] = set()
    # A row that says exactly what the bundle says under the row's own number keeps it, also where the bundle says
    # the same under other numbers as well (an upstream that holds one rule twice).
    for r in rows:
        c = r["claim"]
        if c and c not in used and at.get(c) == r["key"]:
            want[r["id"]] = c
            used.add(c)

    def keep_older_copies() -> None:
        for r in rows:
            c = r["claim"]
            if c and r["id"] not in want and c not in used and not r.get("edited") and r.get("said") in earlier.get(c, ()):
                want[r["id"]] = c
                used.add(c)

    if marked:
        keep_older_copies()
    h: dict[Any, list[str]] = {}
    for r in rows:
        if r["id"] in want:
            continue
        if not r["claim"] and (r.get("dead") or r.get("folded") or (marked and r["wrote"] == "own")):
            # Rows made on a mirror keep their local ids. A row retired here, or folded onto another rule here, that
            # stands for no upstream number never takes one, on a mirror or on a database becoming one. (On a database
            # becoming a mirror a live copy with the same words may take the id; else the upstream's rule is copied in.)
            continue
        h.setdefault(r["key"], []).append(r["id"])
    # On a mirror a text that two rows have places neither. A copy that a sync folded still counts as one of them, or
    # the next sync of the same bundle would find a single row and move it; it does not stand in the way of the row it
    # was folded onto.
    covered: dict[Any, set[str]] = {}
    for r in rows:
        if marked and r.get("covered") and not r["claim"]:
            covered.setdefault(r["key"], set()).add(r["covered"])
    for k, sids in b.items():
        if len(sids) != 1 or sids[0] in used:
            continue
        sid, cands = sids[0], h.get(k, [])
        if marked:
            pick = cands[0] if len(cands) == 1 and covered.get(k, set()) <= {cands[0]} else None
        else:
            pick = next((i for i in cands if by_id[i]["wrote"] != "own"), cands[0] if cands else None)
        if pick is not None:
            want[pick] = sid
            used.add(sid)
    if not marked:
        keep_older_copies()
        once: dict[str, list[str]] = {}      # an earlier text -> the claims that said it
        for sid, digests in earlier.items():
            for d in digests:
                once.setdefault(d, []).append(sid)
        for r in rows:
            sids = once.get(r.get("said"), [])
            if (
                r["id"] in want or r["wrote"] == "own" or r.get("edited") or len(sids) != 1 or sids[0] in used
                or r["key"] in b or (not r["claim"] and (r.get("dead") or r.get("folded")))
            ):
                continue
            want[r["id"]] = sids[0]
            used.add(sids[0])

    # How often each half occurs: in the bundle, and among the rows here that stand for an upstream number.
    n_b: tuple[dict[Any, int], dict[Any, int]] = ({}, {})
    n_h: tuple[dict[Any, int], dict[Any, int]] = ({}, {})
    for _sid, k in bundle_keys:
        for i in (0, 1):
            n_b[i][k[i]] = n_b[i].get(k[i], 0) + 1
    for r in rows:
        # (a row left under a number that neither this bundle nor the last one has is not counted: a rule retired
        # upstream must not stop the rule that took over its title from being recognised)
        if r["claim"] and (r["claim"] in at or r["claim"] in confirmed):
            for i in (0, 1):
                n_h[i][r["key"][i]] = n_h[i].get(r["key"][i], 0) + 1

    # Step 1 moved a row from one upstream number to another: the upstream was renumbered (or posted a rule again).
    # A title under a row's old number may then belong to the rule that took the number, so only the body counts.
    moved = any(by_id[i]["claim"] and by_id[i]["claim"] != sid for i, sid in want.items())
    halves = (1,) if moved else (0, 1)

    def same_rule(k: tuple[Any, Any], other: tuple[Any, Any]) -> bool:
        return any(k[i] and k[i] == other[i] and n_b[i].get(k[i]) == 1 and n_h[i].get(k[i]) == 1 for i in halves)

    refused: list[str] = []
    for r in rows:
        c = r["claim"]
        if r["id"] in want or not c:
            continue
        if c not in at:
            if not strict and c not in used:
                want[r["id"]] = c
                used.add(c)
            continue
        half_ok = not strict and c in confirmed
        if c not in used and ((same is not None and c in same) or (half_ok and same_rule(r["key"], at[c]))):
            want[r["id"]] = c
            used.add(c)
        else:
            refused.append(r["id"])
    return want, used, refused


def _mirror_plan(
    conn: sqlite3.Connection,
    u_claims: list[tuple[str, dict[str, Any]]],
    u_rms: list[tuple[str, dict[str, Any]]],
    marked: bool,
    *,
    same: set[str] | None = None,
    confirmed: set[str] | None = None,
    confirmed_rms: set[str] | None = None,
    copy: bool = False,
    strict: bool = False,
    earlier: dict[str, frozenset[str]] | None = None,
) -> dict[str, Any]:
    """Where every held claim and roadmap belongs once this database mirrors the bundle. Reads only.

    A claim is placed by `_assign` alone: by what it says, never by a title. The one other proof is the seed label
    a row seeded here shares with a row of the bundle (the same packaged rule). In a database only now becoming a
    mirror only exact text counts: nothing in it says whose numbers the labels of an older sync are. Rows that
    sync or seeding wrote and that nothing places are `orphans`: they get local ids. Rows made here are the owner's
    (`own`): on a database not yet kept as a mirror they need the owner's word (`--mirror`); on a mirror they
    already have local ids and are never touched. `copy`: the database is a copy of the upstream's own file, so its
    ids are the upstream's."""
    base = store.LOCAL_ID_BASE
    claims = [dict(r) for r in conn.execute("SELECT id, seq, title, body, harness, status FROM claims ORDER BY seq").fetchall()]
    by_id = {c["id"]: c for c in claims}
    label_of: dict[str, str] = {}
    untrusted_labels: list[str] = []
    for r in conn.execute("SELECT claim_id, label FROM claim_labels WHERE team = ? ORDER BY created_at, label", (store.UPSTREAM_TEAM,)).fetchall():
        lbl = str(r["label"]).lower()
        sid = _server_claim_id(lbl[3:]) if lbl.startswith("up-") else None
        row = by_id.get(r["claim_id"])
        if not sid or row is None:
            continue
        if marked:
            # On a mirror sync itself writes one label per upstream row, naming the row's own id. Any other is dropped.
            if sid != row["id"] or row["seq"] >= base:
                untrusted_labels.append(f"{row['id']} ({r['label']})")
        elif _wrote(row["harness"]) != "sync":
            untrusted_labels.append(f"{row['id']} ({r['label']})")
        else:
            label_of.setdefault(row["id"], sid)
    folded = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT claim_id, canonical_id, harness FROM claim_duplicates").fetchall()}
    # Who changed each row last. In a copy of the upstream's own file the revisions it came with are the upstream's.
    came_with = int(store.get_meta(conn, "sync_copied_revisions", "0") or 0)
    # (that a sync made a rule active again changed nothing in it)
    last_edit = {
        r[0]: r[1] for r in conn.execute(
            "SELECT claim_id, harness FROM revisions WHERE id > ? AND NOT (harness = ? AND reason = ?) ORDER BY revision",
            (came_with, store.SYNC_HARNESS, store.PUT_BACK),
        ).fetchall()
    }
    for c in claims:
        c["wrote"] = _wrote(c["harness"])
        c["dead"] = c["status"] in ("retired", "superseded")
        c["folded"] = c["id"] in folded      # marked here as a duplicate of another rule
        c["covered"] = folded[c["id"]][0] if c["folded"] and folded[c["id"]][1] == store.SYNC_HARNESS else None
        # (a rule retired here keeps its number and stays retired)
        c["edited"] = not copy and not c["dead"] and c["id"] in last_edit and _wrote(last_edit[c["id"]]) == "own"
        c["key"] = (_key(c["title"]), _body(c["body"]))
        c["said"] = store.said_digest(c["title"], c["body"])
        c["claim"] = (c["id"] if c["seq"] < base else None) if (marked or copy) else label_of.get(c["id"])
    want, used, refused = _assign(
        claims, [(sid, (_key(c.get("title")), _body(c.get("body"), c.get("title")))) for sid, c in u_claims], marked, same if marked else None, strict,
        # A database only now becoming a mirror cannot know that the numbers its rows stand for are the bundle's (it
        # may have been filled from a mirror that numbered the rules itself), and a copy of the upstream's file holds
        # rows made on it under upstream numbers: there only exact text counts.
        confirmed if marked else set(),
        earlier,
    )

    def placeable(c: dict[str, Any]) -> bool:      # rows the weaker evidence below may still place: never on a mirror
        return not marked and c["id"] not in want and c["wrote"] != "own"

    # Rows of a bundle with another system's numbering (`src-` labels) are no upstream's rows.
    src_rows = {r["claim_id"] for r in conn.execute("SELECT claim_id FROM claim_labels WHERE team = ? AND label LIKE 'src-%'", (store.UPSTREAM_TEAM,)).fetchall()}

    set_aside = store.set_aside_ids(conn, "claims")

    def seed_placeable(c: dict[str, Any]) -> bool:
        """A seed label names one packaged rule, so it also places a rule seeded on a mirror when the upstream comes to
        export it; but never a row an earlier sync set aside (it held an upstream number once and lost it)."""
        if c["dead"] or c["folded"]:
            return False      # a retired or folded row does not take the upstream's text; the upstream's rule is copied in instead
        if not marked:
            return placeable(c)
        return c["id"] not in want and c["seq"] >= base and c["id"] not in set_aside

    seed = {str(r["label"]): r["claim_id"] for r in conn.execute("SELECT claim_id, label FROM claim_labels WHERE team = 'seed'").fetchall()}
    by_seed: list[str] = []
    seed_retired: list[str] = []      # upstream ids of rules seeded and retired here: they are copied in, active
    seed_retired_rows: set[str] = set()      # the rows here that stand for them
    for sid, c in u_claims:        # by the seed label, over the whole bundle
        if sid in used:
            continue
        for lb in c.get("labels") or []:
            cand = seed.get(str(lb.get("label"))) if isinstance(lb, dict) and lb.get("team") == "seed" else None
            if cand is None or cand not in by_id or by_id[cand]["wrote"] != "seed":
                continue
            if seed_placeable(by_id[cand]):
                want[cand] = sid
                used.add(sid)
                by_seed.append(cand)
                break
            if (by_id[cand]["dead"] or by_id[cand]["folded"]) and cand not in want:
                seed_retired_rows.add(cand)
                if sid not in seed_retired:
                    seed_retired.append(sid)
    # No claim is placed by its title: an upstream may give a rule's old title to another rule, and the row would then
    # be amended into that other rule. A row that says something else than every row of the bundle gets a local id.

    roadmaps = [dict(r) for r in conn.execute("SELECT id, seq, title, harness FROM roadmaps ORDER BY seq").fetchall()]
    rm_by_id = {r["id"]: r for r in roadmaps}
    for r in roadmaps:
        r["wrote"] = _wrote(r["harness"])
        r["targets"] = frozenset(t[0] for t in conn.execute("SELECT target_ref FROM roadmap_targets WHERE roadmap_id = ?", (r["id"],)).fetchall())
        r["key"] = (_key(r["title"]), r["targets"])
        r["claim"] = r["id"] if ((marked or copy) and r["seq"] < base) else None
    # Roadmaps are copied once and not updated. A roadmap that shares neither title nor targets with the bundle's
    # roadmap under its number is another roadmap: it gives up the number and the bundle's is copied in.
    rm_want, rm_used, _rm_refused = _assign(
        roadmaps, [(sid, (_key(rm.get("title")), _bundle_targets(rm))) for sid, rm in u_rms], marked, None, strict,
        confirmed_rms if marked else set(),
    )

    def rm_placeable(r: dict[str, Any]) -> bool:     # as for claims: only rows that stand for no number, never on a mirror
        return not marked and r["id"] not in rm_want and r["wrote"] != "own" and not r["claim"] and not strict

    rm_titles: dict[str, list[str]] = {}
    for r in roadmaps:
        rm_titles.setdefault(r["key"][0], []).append(r["id"])
    for sid, rm in u_rms:          # the same title on a row sync or seeding wrote (its targets changed since)
        cands = rm_titles.get(_key(rm.get("title")), [])
        if sid not in rm_used and len(cands) == 1 and rm_placeable(rm_by_id[cands[0]]):
            rm_want[cands[0]] = sid
            rm_used.add(sid)
    for sid, rm in u_rms:          # renamed upstream since: a row sync or seeding wrote with exactly these targets
        bt = _bundle_targets(rm)
        cands = [r["id"] for r in roadmaps if rm_placeable(r) and bt and r["targets"] == bt]
        if sid not in rm_used and len(cands) == 1:
            rm_want[cands[0]] = sid
            rm_used.add(sid)

    def finish(rows: list[dict[str, Any]], placed: dict[str, str], fmt: str, table: str) -> dict[str, Any]:
        # Rows nothing placed: all of them on a database not yet kept as a mirror, and on a mirror those that sit in
        # the upstream's range (another row took their id, or their number can no longer be trusted).
        row_of = {r["id"]: r for r in rows}
        loose = [r for r in rows if r["id"] not in placed and (not marked or r["seq"] < base)]
        mapping = {o: n for o, n in placed.items() if o != n}
        # (a local number is not given out twice, also after the row that had it moved to an upstream id)
        nxt = max(base, max((r["seq"] for r in rows), default=0), store.local_high(conn, table))
        for r in loose:
            nxt += 1
            mapping[r["id"]] = fmt.format(nxt)
        moved = {o: n for o, n in placed.items() if o != n}
        return {
            "map": mapping,
            "moved": moved,
            "moved_up": [o for o in moved if row_of[o]["seq"] < base],        # held under another upstream id before
            "moved_local": [o for o in moved if row_of[o]["seq"] >= base],    # held under a local id before
            "own": [i for i in list(placed) + [r["id"] for r in loose] if row_of[i]["wrote"] == "own" and not row_of[i]["claim"]],
            "orphans": [r["id"] for r in loose if r["wrote"] != "own" or r["claim"]],
            "retired_seeds": [r["id"] for r in loose if (r.get("dead") or r.get("folded")) and r["wrote"] == "seed" and not r["claim"]],
            "after": {placed.get(r["id"], mapping.get(r["id"], r["id"])): r for r in rows},
            "local_high": nxt,
        }

    pc, pr = finish(claims, want, "L{:04d}", "claims"), finish(roadmaps, rm_want, "RM{:03d}", "roadmaps")
    pc["refused"] = [r for r in refused if r not in want]
    pc["by_seed"] = [want[i] for i in by_seed]
    pc["seed_retired"] = [i for i in seed_retired if i not in pc["after"]]
    pc["seed_retired_rows"] = {pc["map"].get(i, i) for i in seed_retired_rows}
    pc["src_rows"] = src_rows
    return {
        "claims": pc,
        "roadmaps": pr,
        "untrusted_labels": untrusted_labels,
        "synced_before": any(c["wrote"] == "sync" for c in claims) or any(r["wrote"] == "sync" for r in roadmaps),
    }


def _claim_payload(c: dict[str, Any], profile: profm.ProjectProfile, labels: list[str]) -> dict[str, Any]:
    title = str(c["title"]).strip()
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
        "team": store.UPSTREAM_TEAM,
        "labels": labels,
    }
    if c.get("probe"):
        payload["probe"] = c["probe"]
    return payload


def _digest(c: dict[str, Any]) -> str:
    """What the upstream says in a claim, as one short value (kept per id in `sync_seen`)."""
    return hashlib.sha256(json.dumps(_followed(c), sort_keys=True).encode("utf-8")).hexdigest()[:20]


def _followed(c: dict[str, Any]) -> dict[str, Any]:
    """What a mirror keeps in step with the upstream for a claim it holds: the words, the diff tags and the probe.
    Sections, tags, kind and status are set when the claim is first copied and not changed afterwards."""
    title = str(c.get("title") or "").strip()
    return {
        "title": title,
        "body": _body(c.get("body"), title),
        "fix": str(c.get("fix") or "").strip(),
        "symptoms": [str(s).strip().lower() for s in (c.get("symptoms") or []) if str(s).strip()],
        "patterns": [str(p).strip().lower() for p in (c.get("patterns") or []) if str(p).strip()],
        "probe": c.get("probe") or None,
    }


def _stands_for(
    conn: sqlite3.Connection, held: dict[str, dict[str, Any]], withdrawn: dict[str, dict[str, Any]], active: set[str]
) -> set[str]:
    """The claims that a folded rule leads to which must stay readable here: one made or changed here, or one that
    someone here folded and that the upstream has not withdrawn as well. Were such a claim retired by a sync, that
    rule would be gone from this mirror with it. `held`: the rows by their id now, as `_mirror_plan` saw them."""
    gone = {d for w in withdrawn.values() for d in w["said"]}
    rows = [
        i for i, r in held.items()
        if r["folded"] and not r["dead"] and (r["edited"] or (r["covered"] is None and (i in active or r["said"] not in gone)))
    ]
    dmap = store.direct_dup_map(conn) if rows else {}
    return {store.canonical_of(conn, i, dmap) for i in rows}


def _withdraw(
    conn: sqlite3.Connection,
    actor: store.Actor,
    cid: str,
    was: dict[str, Any],
    needed: set[str],
    active: set[str],
) -> str:
    """Retire or fold the claim `cid` here as the upstream did with the rule `was` (an entry of `withdrawn`). Returns
    how a list names it, or "" where nothing was done, because a fold made here would then leave neither of two rules:
    the one it would be folded onto was put away here, or it is `needed` (see `_stands_for`). `active`: the ids of the
    bundle's active rules."""
    onto, why = was["folded_onto"], f": {was['reason']}" if was["reason"] else ""
    if onto not in active:
        if cid in needed:
            return ""
        how = "retired upstream" if not onto else f"folded upstream onto {onto}, which the export does not have either"
        store.retire_claim(conn, actor, {"id": cid, "reason": f"odl sync: {how}{why}"})
        return cid
    try:
        store.mark_duplicate(conn, actor, {"id": cid, "duplicate_of": onto, "note": f"odl sync: folded upstream{why}"})
    except store.StoreError:
        return ""
    return f"{cid} (= {onto})"


_NO_CROSS = {"added": 0, "left_out": 0}


def _follow_cross_checks(
    conn: sqlite3.Connection, actor: store.Actor, bundle: dict[str, Any], claims: dict[str, tuple[str, Any]], warnings: list[str],
) -> dict[str, int]:
    """Copy the export's cross-check results that are new here (an export of odl 0.5.34 or older lists none)."""
    results = bundle.get("cross_checks")
    if not isinstance(results, list) or not claims:
        return dict(_NO_CROSS)
    out = store.mirror_cross_checks(conn, actor, results, claims)
    if out["left_out"]:
        warnings.append(
            f"{out['left_out']} cross-check result(s) of the export were not copied: for a rule that is not here or has "
            "another probe here, or for a compiler this odl does not know (a newer odl may)"
        )
    return out


def _follow_withdrawals(
    conn: sqlite3.Connection,
    actor: store.Actor,
    held: dict[str, dict[str, Any]],
    withdrawn: dict[str, dict[str, Any]],
    needed: set[str],
    active: set[str],
) -> tuple[list[str], list[str]]:
    """Retire or fold the rules held here that the upstream has retired or folded. A row is taken for that rule only if
    it says what the rule once said; one that was edited here stays as it is. `held`: the rows by their id now, as
    `_mirror_plan` saw them. Returns (what was withdrawn, the ids kept although the upstream withdrew them)."""
    done: list[str] = []
    kept: list[str] = []
    for sid, was in withdrawn.items():
        r = held.get(sid)
        if r is None or r["dead"] or r["folded"] or not (r["edited"] or r["said"] in was["said"]):
            continue
        name = "" if r["edited"] else _withdraw(conn, actor, sid, was, needed, active)
        if name:
            done.append(name)
        else:
            kept.append(sid)
    return done, kept


def _fold_older_copies(
    conn: sqlite3.Connection,
    actor: store.Actor,
    aside: set[str],
    u_claims: list[tuple[str, dict[str, Any]]],
    earlier: dict[str, frozenset[str]],
    withdrawn: dict[str, dict[str, Any]],
    needed: set[str],
) -> tuple[list[str], list[str], list[str]]:
    """Rows a sync set aside that turn out to be older copies: each says what one rule of the bundle, and no other, said
    before or says now, sync or seeding wrote it, and nobody has edited it here. They are folded onto that rule: readable under
    their local id, with what points at them, and out of the way of a search. A copy of rules that are all `withdrawn`
    upstream is withdrawn as they were. Returns both kinds, `<local id> (= <upstream id>)` or `<local id>`, and the
    copies that `_withdraw` left as they were."""
    if not earlier and not withdrawn:
        return [], [], []      # an export of odl 0.5.17 or older
    active = {sid for sid, _c in u_claims}
    of: dict[str, set[str]] = {}
    for sid, c in u_claims:
        for d in earlier.get(sid, frozenset()) | {store.said_digest(c.get("title"), _body(c.get("body"), c.get("title")))}:
            of.setdefault(d, set()).add(sid)
    was: dict[str, list[dict[str, Any]]] = {}
    for w in withdrawn.values():
        for d in w["said"]:
            was.setdefault(d, []).append(w)
    out: list[str] = []
    gone: list[str] = []
    kept: list[str] = []
    for i in sorted(aside, key=_num):
        row = conn.execute(
            "SELECT title, body FROM claims WHERE id = ? AND status NOT IN ('retired', 'superseded') "
            "AND id NOT IN (SELECT claim_id FROM claim_duplicates)", (i,)
        ).fetchone()
        said = store.said_digest(row["title"], row["body"]) if row is not None else ""
        sids, past = of.get(said, set()), was.get(said, [])
        if len(sids) > 1 or not (sids or past) or any(
            _wrote(r["harness"]) == "own" for r in conn.execute("SELECT harness FROM revisions WHERE claim_id = ?", (i,)).fetchall()
        ):
            continue
        if not sids:
            if len({w["folded_onto"] for w in past}) == 1:
                name = _withdraw(conn, actor, i, past[0], needed, active)
                (gone if name else kept).append(name or i)
            continue
        sid = next(iter(sids))
        try:
            store.mark_duplicate(conn, actor, {"id": i, "duplicate_of": sid, "note": f"odl sync: an older copy of {sid}"})
        except store.StoreError:
            continue      # that rule is retired here, or folded onto this very row: the owner's choice stands
        out.append(f"{i} (= {sid})")
    return out, gone, kept


DOWNLOAD_TIMEOUT = 120      # seconds: a busy library can take most of a minute to put its export together
RETRY_WAIT = 5              # seconds before the second try, when the server does not name a time itself
RETRY_WAIT_MAX = 60
_TRY_AGAIN = (502, 503, 504, 524)       # busy, restarting, or too slow for the proxy in front of it (524 is Cloudflare's)


class DownloadError(ValueError):
    """A file could not be fetched from a server; the text says why, in words for the person at the command line."""


def _retry_wait(value: Any) -> float:
    """Seconds to wait for a `Retry-After` header: a number of seconds or an HTTP date, never more than `RETRY_WAIT_MAX`."""
    text = str(value or "").strip()
    try:
        wait = min(int(text), RETRY_WAIT_MAX)       # capped as a whole number: a very long one does not fit a float
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(text)
            if when.tzinfo is None:
                when = when.replace(tzinfo=datetime.timezone.utc)
            wait = (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        except (TypeError, ValueError, IndexError, OverflowError):
            return RETRY_WAIT
    return max(0.0, min(wait, RETRY_WAIT_MAX))


def download_json(url: str, headers: dict[str, str], *, opener=None, timeout: float = DOWNLOAD_TIMEOUT, sleep=None) -> Any:
    """GET a JSON document. Tries once more when the server was busy, too slow or cut the connection; any other answer
    is final. Raises `DownloadError`. `timeout` counts for each wait on the server, not for the download as a whole."""
    req = urllib.request.Request(url, headers={**headers, "Accept-Encoding": "gzip"})
    fn = opener or urllib.request.urlopen
    tries = 0
    while True:
        tries += 1
        wait: float = RETRY_WAIT
        try:
            with fn(req, timeout=timeout) as resp:
                raw = resp.read()
                encoding = str(resp.headers.get("Content-Encoding") or "").strip().lower()
            # A server or proxy may ignore Accept-Encoding, so only its answer says how the body is packed.
            if encoding in ("gzip", "x-gzip"):
                raw = gzip.decompress(raw)
            break
        except urllib.error.HTTPError as e:
            why = f"answered HTTP {e.code}"
            again = e.code in _TRY_AGAIN
            wait = _retry_wait(e.headers.get("Retry-After") if e.headers else None)
            e.close()
        except (OSError, http.client.HTTPException, EOFError, zlib.error) as e:
            # urllib wraps a timeout while connecting in a URLError, but not one while reading.
            cause = getattr(e, "reason", None) or e
            # (a timeout with an error number is the operating system's own, after a time of its choosing)
            ours = isinstance(cause, TimeoutError) and cause.errno is None
            why = f"did not answer within {timeout:g} s" if ours else f"could not be read ({cause})"
            again = True
        if not again or tries == 2:
            raise DownloadError(f"{url} {why}" + (" (tried twice)" if tries == 2 else ""))
        (sleep or time.sleep)(wait)
    if encoding not in ("", "identity", "gzip", "x-gzip"):
        raise DownloadError(f"{url} sent its answer packed as {encoding!r}, which was not asked for")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as e:
        raise DownloadError(f"{url} did not answer with JSON ({e})") from e


def _check_bundle(bundle: Any) -> None:
    if not isinstance(bundle, dict) or bundle.get("schema") != "odl.bundle.v1":
        raise ValueError(f"unsupported sync bundle schema {bundle.get('schema') if isinstance(bundle, dict) else None!r}; expected 'odl.bundle.v1'")


def fetch_bundle(upstream: str, *, opener=None, timeout: float = DOWNLOAD_TIMEOUT, sleep=None) -> tuple[dict[str, Any], str]:
    """The export bundle of an ODL server, or of a local bundle file, and the name of where it came from: what
    `sync_from_upstream` takes as `bundle`. It needs no database, so a caller can fetch before it locks one."""
    src = (upstream or "").strip()
    if not src:
        raise ValueError("upstream URL or bundle file path is required")
    if src.startswith(("http://", "https://")):
        label = src if src.endswith(".json") else (src.rstrip("/") + "/export/bundle.json")
        try:
            bundle = download_json(label, {"Accept": "application/json", "User-Agent": "odl-sync/0.2"},
                                   opener=opener, timeout=timeout, sleep=sleep)
        except DownloadError as e:
            raise DownloadError(
                f"{e}. Nothing was changed. Try again later, or download the bundle file another way and run "
                "`odl sync --upstream <file>` with it."
            ) from e
    else:
        p = pathlib.Path(src)
        bundle = json.loads(p.read_text(encoding="utf-8"))
        label = str(p)
    _check_bundle(bundle)
    return bundle, label


def sync_from_upstream(
    conn: sqlite3.Connection,
    profile: profm.ProjectProfile,
    upstream: str,
    actor: store.Actor,
    *,
    opener=None,
    mode: str | None = None,
    force: bool = False,
    bundle: tuple[dict[str, Any], str] | None = None,
) -> dict[str, Any]:
    """Pull clean-room sections, claims, and roadmaps from an upstream ODL server (`/export/bundle.json`)
    or a local bundle JSON file (e.g. from a GitHub release/clone) without touching local keys, tried notes,
    or local `facts.sqlite3`.

    `mode="mirror"` keeps the database as a mirror: every upstream claim and roadmap is held under the upstream's
    own id, whatever the export leaves out, and rows made locally are numbered from `store.LOCAL_ID_BASE` up, so an
    id read off the mirror is the upstream's id or plainly not one. A database that an earlier `odl sync` numbered
    itself is converted on the spot, and a mirror whose upstream has renumbered since follows it
    (`store.renumber_ids`). A mirror also follows the upstream's words, diff tags and probe for each claim,
    and retires or folds what the upstream has retired or folded, but for rules edited here (`_follow_withdrawals`).
    Both kinds of database take the upstream's cross-check results along (`store.mirror_cross_checks`).
    `mode="import"` copies the bundle into a library that keeps its own numbering; the upstream's id of a claim is
    then only its label `upstream:up-<id>`, and a roadmap's is not kept.
    With no mode the choice remembered in the database is used; a new or purely upstream database becomes a
    mirror; one with rows of the owner's own raises `SyncModeNeeded`, since renumbering them is the owner's call.
    Nothing is written before these decisions. A bundle that is, or looks like, another library's is refused;
    `force` (with a mirror) accepts it, for an upstream that has moved or rewritten much of its text.
    `bundle` is what `fetch_bundle` returned for this upstream. Without it the bundle is fetched here, which can take
    minutes: a caller that holds the database's write lock fetches first."""
    src = (upstream or "").strip()
    if not src:
        raise ValueError("upstream URL or bundle file path is required")
    if mode not in (None, "mirror", "import"):
        raise ValueError(f"sync mode must be 'mirror' or 'import', not {mode!r}")
    bundle, source_label = bundle if bundle is not None else fetch_bundle(src, opener=opener)
    _check_bundle(bundle)

    b_claims = [c for c in (bundle.get("claims") or []) if isinstance(c, dict) and c.get("title")]
    b_rms = [rm for rm in (bundle.get("roadmaps") or []) if isinstance(rm, dict) and rm.get("title")]
    if bundle.get("numbering") == "source":
        # Ids of the system the bundle was distilled from (`odl distill-board`), not of an ODL library: never mirrored.
        u_claims, c_bad, u_rms, rm_bad = [], len(b_claims), [], len(b_rms)
    else:
        u_claims, c_bad = _usable_rows(b_claims, _server_claim_id)
        u_rms, rm_bad = _usable_rows(b_rms, _server_roadmap_id)
    earlier = {sid: e for sid, c in u_claims if (e := _earlier(c))}
    withdrawn = _withdrawn(bundle, {sid for sid, _c in u_claims})
    lib = str(bundle.get("library_id") or "").strip()

    # ---- Decide how this database is kept, before anything is written.
    stored = store.get_meta(conn, "sync_mode")
    marked = stored == "mirror"
    copy = False
    if lib and not marked and lib == store.get_meta(conn, "library_id"):
        if not (mode == "mirror" and force):
            raise ValueError(
                "this bundle carries this library's own id: it is this library's own export, or the export of a mirror "
                "of it, and a library takes neither in (a rule made on a mirror is posted to the library itself). If "
                "this database is a copy of that library's file and is to be its mirror from now on, run again with "
                "--mirror --force; it then stops being a library of its own."
            )
        copy = True     # a copy of the upstream's own file: its ids are the upstream's already
    plan: dict[str, Any] | None = None
    if marked:
        if mode == "import":
            raise ValueError("this database is kept as a mirror (upstream ids); it cannot go back to its own numbering")
        eff = "mirror"
    elif mode == "import" or (mode is None and stored == "import"):
        eff = "import"
    elif not (u_claims or u_rms):
        if mode == "mirror" and (b_claims or b_rms):
            raise ValueError("this bundle cannot be mirrored: none of its claims or roadmaps has an id a mirror can keep")
        # Rows with no ODL ids at all (not an ODL export): nothing here could pass for an upstream id. Not remembered.
        eff = "import" if (b_claims or b_rms) else "empty"
    else:
        eff = "mirror"
    if force and eff != "mirror":
        raise ValueError("--force goes with a mirror only")

    stored_lib = store.get_meta(conn, "sync_library_id")
    if not u_claims and not (lib and lib == stored_lib):
        withdrawn = {}      # nothing in this bundle shows whose rules these are
    if marked and not (u_claims or u_rms or withdrawn):
        # Nothing in it that a mirror can hold (a distilled board, ids of another system, an empty export): the
        # mirror, its records of the last export and its own export stay exactly as they were.
        return {
            "upstream": source_label, "exported_at": bundle.get("exported_at", ""), "mode": "mirror", "sections_added": 0,
            "claims_imported": 0, "claims_updated": 0, "claims_skipped": 0, "claims_withdrawn": 0,
            "roadmaps_imported": 0, "roadmaps_skipped": 0, "cross_checks": dict(_NO_CROSS),
            "renumbered": {"claims": {}, "roadmaps": {}},
            "warnings": [
                f"this bundle holds no claim or roadmap with an id a mirror can keep ({len(b_claims)} claim(s) and "
                f"{len(b_rms)} roadmap(s) in it); nothing was changed"
            ],
            "lists": {},
        }

    # A mirror says in its export when its numbering last changed (`numbering_epoch`). If that differs from what this
    # mirror last saw, numbers may mean other rules now: for this sync only exact text keeps a row under its number.
    # It is remembered per kind: a bundle with roadmaps alone says nothing about which claim a number names.
    epoch = str(bundle.get("numbering_epoch") or "").strip()
    renumbered_upstream = {
        kind: marked and epoch != store.get_meta(conn, "sync_seen_epoch_" + kind, "") for kind in ("claims", "roadmaps")
    }
    inline: dict[str, set[str]] = {}
    for kind in ("claims", "roadmaps"):      # the ids the last synced bundle had
        try:
            inline[kind] = {str(x) for x in json.loads(store.get_meta(conn, "sync_inline_" + kind, "[]"))}
        except (ValueError, TypeError):
            inline[kind] = set()
    try:
        seen = json.loads(store.get_meta(conn, "sync_seen", "{}"))
    except ValueError:
        seen = {}
    if not isinstance(seen, dict):
        seen = {}
    if eff == "mirror":
        # Under which ids does the bundle say exactly what it said at the last sync? A row that differs there was
        # changed here, and keeps its number.
        same = {sid for sid, c in u_claims if seen.get(sid) == _digest(c)}
        plan = _mirror_plan(
            conn, u_claims, u_rms, marked, same=same,
            confirmed=set() if renumbered_upstream["claims"] else inline["claims"],
            confirmed_rms=set() if renumbered_upstream["roadmaps"] else inline["roadmaps"],
            copy=copy, strict=(stored == "import"), earlier=earlier,
        )
        pc, pr = plan["claims"], plan["roadmaps"]
        if not marked and mode != "mirror":
            # Rows made here, and rows seeded here when no earlier sync shows that this database copies another.
            # (a rule seeded here and retired here is no row to ask about: it only moves to a local id)
            n_c = len(pc["own"]) + (0 if plan["synced_before"] else len(pc["orphans"]) - len(pc["retired_seeds"]))
            n_r = len(pr["own"]) + (0 if plan["synced_before"] else len(pr["orphans"]))
            if n_c or n_r:
                raise SyncModeNeeded(
                    f"this database holds {n_c} claim(s) and {n_r} roadmap(s) of its own, and `odl sync` has not been "
                    "told how to keep it. Run it again with one of:\n"
                    f"  --mirror   keep the upstream's ids. {len(pc['moved']) + len(pr['moved'])} row(s) get the id the upstream "
                    f"uses, and the rows that are not the upstream's move to L{store.LOCAL_ID_BASE + 1} / RM{store.LOCAL_ID_BASE + 1} "
                    "and up. The old-to-new table is printed and kept in the database.\n"
                    "  --import   keep this database's own numbering. Its ids are then NOT the upstream's; the upstream id "
                    "of a claim is its label upstream:up-<id>, and a roadmap's is not kept."
                )
        same_library = bool(lib and stored_lib and lib == stored_lib)
        aside = "rows that do not say exactly what the bundle says under their number then get local ids and are not written over"
        refusal = ""
        if lib and stored_lib and lib != stored_lib:
            refusal = (
                f"this mirror follows the library {stored_lib}, and this bundle comes from the library {lib}. "
                "Ids of two libraries cannot share a mirror: make a new database for the other one. If it is the same "
                f"library under a new name, run again with --mirror --force: {aside}."
            )
        elif not same_library:
            # No proof that it is the same library: count the ids under which both hold something else in both halves.
            # Rows the plan refused their number for that reason count too (the plan moves them to local ids).
            # A row changed here (the bundle says under its id what it said at the last sync) is no evidence, and
            # neither is a refused row that still shares a half with the bundle's row (refused for another reason),
            # or a row that says what the bundle's rule under its id once said.
            b_key = {sid: (_key(c.get("title")), _body(c.get("body"), c.get("title"))) for sid, c in u_claims}
            held_now = {r["id"]: r for r in pc["after"].values()}
            # (a rule seeded here that the bundle now holds under a number is not an id the two sides share yet)
            shared = [(sid, c) for sid, c in u_claims if sid in pc["after"] and sid not in pc["by_seed"]]
            differ = [
                sid for sid, c in shared
                if sid not in same and _differs(pc["after"][sid]["key"], b_key[sid])
                and pc["after"][sid]["said"] not in earlier.get(sid, ())
            ] + [
                i for i in pc["refused"]
                if _differs(held_now[i]["key"], b_key[held_now[i]["claim"]])
                and held_now[i]["said"] not in earlier.get(held_now[i]["claim"], ())
            ]
            n_differ, n_all = len(differ), len(shared) + len(pc["refused"])
            # (rows an earlier sync already set aside under local ids are not the upstream's any more)
            held = [r for r in pc["after"].values() if (r["claim"] or r["wrote"] == "sync") and _num(r["id"]) < store.LOCAL_ID_BASE]
            if n_differ >= 2 and 20 * n_differ > n_all:
                refusal = (
                    f"under {n_differ} of the {n_all} ids this database shares with the bundle, the bundle has a different "
                    f"title and a different body (for example {_some(differ, 3)}). This looks like another library's "
                    "export. Nothing was changed. Make a new database for it, or, if it is the same library and it "
                    f"rewrote or renumbered these rules, run again with --mirror --force: {aside}."
                )
            elif n_differ and n_differ == n_all and n_all < len(held):
                refusal = (
                    f"the bundle has only {n_all} of the {len(held)} upstream claim(s) this database holds, and under each "
                    f"of those ids a different title and a different body ({_some(differ, 3)}). This looks like another "
                    "library's export. Nothing was changed. Make a new database for it, or run again with --mirror --force "
                    f"if it is the same library: {aside}."
                )
            elif held and u_claims and not n_all:
                if all(r["id"] in pc["src_rows"] for r in held):
                    refusal = (
                        f"the {len(held)} claim(s) this database holds came from a bundle with another system's numbering, "
                        "not from this library. Nothing was changed. Use a new database for a mirror of this library, or "
                        f"run again with --mirror --force: those claims then move to local ids (L{store.LOCAL_ID_BASE + 1} and "
                        "up) and are not written over."
                    )
                else:
                    refusal = (
                        f"none of the {len(held)} upstream claim(s) this database holds is in the bundle. This looks like "
                        "another library's export. Nothing was changed. Make a new database for it, or run again with "
                        "--mirror --force if it is the same library."
                    )
        if refusal and not force:
            raise ValueError(refusal)
        if refusal:
            # Overruled: nothing shows that the bundle is this mirror's library, so a row keeps its number only if it
            # says exactly what the bundle says under it, or what that rule said before.
            plan = _mirror_plan(
                conn, u_claims, u_rms, marked, same=set(), confirmed=set(), confirmed_rms=set(), copy=copy,
                strict=(stored == "import"), earlier=earlier,
            )
            pc, pr = plan["claims"], plan["roadmaps"]

    # ---- From here on the database is written.
    sec_added = 0
    for s in bundle.get("sections") or []:
        slug = str(s.get("slug") or "").strip().lower()
        if not slug:
            continue
        exists = conn.execute("SELECT 1 FROM sections WHERE slug = ?", (slug,)).fetchone()
        if exists:
            continue
        try:
            store.create_section(conn, actor, s)
        except (store.StoreError, FileNotFoundError) as e:      # often: this odl is older than the upstream
            why = e.message if isinstance(e, store.StoreError) else str(e)
            raise ValueError(f"upstream section {slug} cannot be stored here: {why}. Nothing was changed; a newer odl may know it.") from e
        sec_added += 1

    c_imp, c_skip, c_upd, c_gone = 0, 0, 0, 0
    rm_imp, rm_skip = 0, 0
    renumbered: dict[str, Any] = {"claims": {}, "roadmaps": {}}
    warnings: list[str] = []
    lists: dict[str, list[str]] = {}
    cross = dict(_NO_CROSS)

    if eff == "mirror":
        assert plan is not None
        pc, pr = plan["claims"], plan["roadmaps"]
        renumbered = store.renumber_ids(conn, actor, pc["map"], pr["map"])
        if not marked:
            store.set_meta(conn, "sync_mode", "mirror")
            if copy:
                store.set_meta(conn, "sync_copied_revisions", str(conn.execute("SELECT COALESCE(MAX(id), 0) FROM revisions").fetchone()[0]))
        else:
            if pc["moved_up"] or pr["moved_up"]:
                warnings.append(
                    f"{len(pc['moved_up'])} claim(s) and {len(pr['moved_up'])} roadmap(s) held here are under another id "
                    "upstream now (the upstream was renumbered itself, or it retired a rule and posted it again); they were "
                    "renumbered here to match. Ids noted from this mirror before now may be wrong: see 'renumbered'"
                )
            if pc["moved_local"] or pr["moved_local"]:
                warnings.append(
                    f"{len(pc['moved_local'])} claim(s) and {len(pr['moved_local'])} roadmap(s) that had local ids here are "
                    "in the upstream's export now and carry its ids: see 'renumbered'"
                )
        orphans_c = [pc["map"][i] for i in pc["orphans"]]
        orphans_r = [pr["map"][i] for i in pr["orphans"]]
        orphans = orphans_c + orphans_r
        b_ids = {sid for sid, _c in u_claims}
        by_sync = store.withdrawn_by_sync(conn)      # rows an earlier sync put away because the upstream had, not the owner
        revived = [
            pc["map"][i] for i in pc["orphans"]
            if (r := pc["after"][pc["map"][i]])["claim"] in b_ids and (r["dead"] or r["folded"]) and pc["map"][i] not in by_sync
        ]
        for table, pl in (("claims", pc), ("roadmaps", pr)):
            store.set_meta(conn, "local_high_" + table, str(pl["local_high"]))
        if orphans:
            warnings.append(
                f"{len(orphans)} row(s) could not be kept under an upstream id. Either the export has another rule under "
                "their number (or the same rule rewritten in title and body at once, where the export does not show that "
                "it once said what the row here says), or they were written by sync or seeding and the export has nothing that says the same. They "
                "now have local ids and were not changed; what the export has under those numbers was copied in. If "
                f"one is a stale copy of a rule the export now holds under its number, retire it here: {_some(orphans)}"
            )
        if revived:
            warnings.append(
                f"{len(revived)} of them had been retired here, or folded onto another rule here; what the export holds "
                f"under their numbers is active on this mirror now: {_some(revived)}"
            )
        if plan["untrusted_labels"]:
            warnings.append(
                ("upstream labels that do not name the row they are on were removed: " if marked
                 else "upstream labels on rows that `odl sync` did not write were removed: ") + _some(plan["untrusted_labels"])
            )
        store.reset_upstream_labels(conn)
        before = store.get_meta(conn, "sync_upstream")
        if before and before != source_label and not (lib and stored_lib and lib == stored_lib):
            warnings.append(f"this mirror was last synced from {before}; its ids are only right if {source_label} is the same library")
        store.set_meta(conn, "sync_upstream", source_label)
        if lib and lib != stored_lib:
            if stored_lib:
                warnings.append(f"this mirror now follows the library {lib} (before: {stored_lib})")
            store.set_meta(conn, "sync_library_id", lib)

        # What each claim looked like upstream when it was last brought in line, carried over under the ids the rows
        # have now. Ids the export leaves out for a while are kept, so a change made here is not undone on their return.
        seen = {
            new: d for old, d in seen.items()
            if _server_claim_id(new := pc["map"].get(old, old)) and isinstance(d, str)
        }
        seen_now: dict[str, str] = dict(seen)
        retitled: list[str] = []
        updated: list[str] = []
        retagged: list[str] = []
        lbl_bad: list[str] = []
        lbl_moved: list[str] = []
        copied_in: set[str] = set()      # upstream ids this sync copied in
        ts = store.utc_now()
        # Rows set aside by this sync or an earlier one that are still here under a local id (one that went back to
        # an upstream number has given its local id up, and no local id is given out twice).
        was_aside = store.set_aside_ids(conn, "claims")
        aside_now = {i for i in was_aside | set(orphans_c) if conn.execute("SELECT 1 FROM claims WHERE id = ?", (i,)).fetchone()}
        was_aside_rms = store.set_aside_ids(conn, "roadmaps")
        aside_rms = {i for i in was_aside_rms | set(orphans_r) if conn.execute("SELECT 1 FROM roadmaps WHERE id = ?", (i,)).fetchone()}
        returned = [sid for sid, _c in u_claims if sid in by_sync]
        for sid in returned:
            store.put_back(conn, actor, sid)
        for sid, c in u_claims:
            want = _followed(c)
            digest = _digest(c)
            row = conn.execute("SELECT title, body, fix, symptoms, patterns, probe FROM claims WHERE id = ?", (sid,)).fetchone()
            if row is None:
                try:
                    store.post_claim(
                        conn, profile, actor, _claim_payload(c, profile, [f"up-{sid.lower()}"]),
                        forced_id=sid, from_sync=True, infer_tags=False,
                    )
                except store.StoreError as e:      # say which claim stopped the sync (often: this odl is older than the upstream)
                    raise store.StoreError(
                        e.status,
                        f"upstream claim {sid} cannot be stored here: {e.message}. Nothing was changed; a newer odl may know it.",
                        e.extra,
                    ) from e
                except FileNotFoundError as e:     # an ISA pack this odl does not have
                    raise ValueError(
                        f"upstream claim {sid} cannot be stored here: {e}. Nothing was changed; a newer odl may know it."
                    ) from e
                c_imp += 1
                copied_in.add(sid)
                seen_now[sid] = digest
            elif seen.get(sid) == digest:
                c_skip += 1       # the upstream has not changed this claim since it was last brought in line
            else:
                have = {
                    "title": str(row["title"]).strip(), "body": _body(row["body"]), "fix": str(row["fix"] or "").strip(),
                    "symptoms": json.loads(row["symptoms"] or "[]"), "patterns": json.loads(row["patterns"] or "[]"),
                    "probe": json.loads(row["probe"]) if row["probe"] else None,
                }
                diff = [k for k in ("title", "body", "fix", "symptoms", "patterns") if have[k] != want[k]]
                if want["probe"] and have["probe"] != want["probe"]:
                    diff.append("probe")
                if not diff:
                    c_skip += 1
                    seen_now[sid] = digest
                else:
                    try:      # a mirror shows the upstream's claim
                        data = {"id": sid, "reason": "odl sync: as the upstream has it now (" + ", ".join(diff) + ")"}
                        data.update({k: want[k] for k in diff})
                        store.amend_claim(conn, actor, data, keep_replaced_probe=True)
                        c_upd += 1
                        if set(diff) - {"symptoms", "patterns"}:
                            updated.append(sid)
                        else:
                            retagged.append(sid)
                        seen_now[sid] = digest
                        if "title" in diff:
                            retitled.append(sid)
                    except store.StoreError as e:
                        # Not recorded as seen: the next sync tries again and says so again.
                        warnings.append(f"{sid} differs from the upstream ({', '.join(diff)}) and could not be updated: {e}")
                        c_skip += 1
            for lb in c.get("labels") or []:      # the labels other teams gave it upstream (seed labels among them)
                if not isinstance(lb, dict):
                    continue
                team, label = str(lb.get("team") or "").strip().lower(), str(lb.get("label") or "").strip()
                if team == store.UPSTREAM_TEAM:
                    continue      # the upstream's own bookkeeping; `reset_upstream_labels` writes this mirror's
                if not _TEAM_RE.match(team) or not store.LABEL_RE.match(label) or store.ID_RE.match(label):
                    lbl_bad.append(f"{team}:{label}")
                    continue
                cur = conn.execute(
                    "INSERT OR IGNORE INTO claim_labels(claim_id, team, label, created_at) VALUES(?, ?, ?, ?)", (sid, team, label, ts)
                )
                if cur.rowcount == 0:
                    holder = conn.execute(
                        "SELECT l.claim_id, c.harness FROM claim_labels l JOIN claims c ON c.id = l.claim_id WHERE l.team = ? AND l.label = ?",
                        (team, label),
                    ).fetchone()
                    if holder is not None and holder["claim_id"] in aside_now and _wrote(holder["harness"]) != "own":
                        # The label names the upstream's claim; the row that had it here (a copy sync or seeding
                        # wrote) was set aside. A label the owner gave a row of their own stays where they put it.
                        store.move_label(conn, team, label, sid)
                        lbl_moved.append(f"{team}:{label} ({holder['claim_id']} -> {sid})")
                    elif holder is None or holder["claim_id"] != sid:
                        lbl_bad.append(f"{team}:{label} (on {holder['claim_id']})" if holder is not None else f"{team}:{label}")
        store.set_meta(conn, "sync_seen", json.dumps(seen_now, sort_keys=True))
        needed = _stands_for(conn, pc["after"], withdrawn, b_ids)
        put_away, kept_active = _follow_withdrawals(conn, actor, pc["after"], withdrawn, needed, b_ids)
        copies, more, left = _fold_older_copies(conn, actor, aside_now, u_claims, earlier, withdrawn, needed)
        put_away += more
        kept_active += left
        for i in sorted((needed & by_sync) - set(returned), key=_num):      # retired by an earlier sync, needed since
            store.put_back(conn, actor, i)
            kept_active.append(i)
        c_gone = len(put_away)
        if put_away:
            warnings.append(
                f"{len(put_away)} rule(s) were retired upstream, or folded there onto another rule, and are so here now: "
                + _some(put_away)
            )
        if kept_active:
            warnings.append(
                f"{len(kept_active)} rule(s) were retired or folded upstream and stay active here, because they were "
                "changed here, the rule they were folded onto is not active here, or a rule folded onto them here is "
                f"to stay: {_some(kept_active)}"
            )
        if returned:
            warnings.append(
                f"{len(returned)} rule(s) that a sync had retired or folded here are active in this export, and so they "
                f"are here again: {_some(returned)}"
            )
        if copies:
            warnings.append(
                f"{len(copies)} row(s) that a sync had set aside under local ids are older copies of rules held here, which "
                f"nobody changed here; they were folded onto those rules: {_some(copies)}"
            )
        # Rows set aside: no later sync gives them an upstream number again by a label or a title.
        if aside_now != was_aside:
            store.set_meta(conn, "sync_set_aside", json.dumps(sorted(aside_now)))
        if aside_rms != was_aside_rms:
            store.set_meta(conn, "sync_set_aside_roadmaps", json.dumps(sorted(aside_rms)))
        store.set_meta(conn, "sync_upstream_epoch", epoch)
        if any(o != n for o, n in pc["map"].items()) or any(o != n for o, n in pr["map"].items()):
            # Rows changed ids here (moved to other upstream ids, or set aside from one), so a number of this mirror's
            # own export may name another rule than before: the export says so, and a mirror of it then goes by exact
            # text alone for one sync (`store.export_clean_bundle`).
            store.set_meta(conn, "sync_numbering_token", secrets.token_hex(8))
        # The ids this bundle had. A row left under a number the bundle does not have is not known to be the
        # upstream's any more: `_assign` then takes it only for a row that says exactly the same.
        # A bundle with no usable row of one kind (roadmaps alone, say) says nothing about that kind: on a mirror its
        # record stays, so the mirror goes on exporting those rows and following them.
        silent = []
        if u_claims or withdrawn or not marked:
            store.set_meta(conn, "sync_earlier", json.dumps({sid: sorted(e) for sid, e in sorted(earlier.items())}))
            store.set_meta(conn, "sync_withdrawn", json.dumps(list(withdrawn.values())))
            store.set_meta(conn, "sync_inline_claims", json.dumps(sorted(sid for sid, _c in u_claims)))
            store.set_meta(conn, "sync_seen_epoch_claims", epoch)
        elif inline["claims"]:
            silent.append("claim")
        if u_rms or not marked:
            store.set_meta(conn, "sync_inline_roadmaps", json.dumps(sorted(sid for sid, _rm in u_rms)))
            store.set_meta(conn, "sync_seen_epoch_roadmaps", epoch)
        elif inline["roadmaps"]:
            silent.append("roadmap")
        if silent:
            warnings.append(
                f"this bundle holds no {' and no '.join(silent)} with an id a mirror can keep; the {'s and '.join(silent)}s "
                "held here were left as they were"
            )
        if lbl_bad:
            warnings.append(
                f"{len(lbl_bad)} label(s) of the bundle were not copied: not a valid label, or another claim here has it: "
                + _some(lbl_bad)
            )
        if lbl_moved:
            warnings.append(
                f"{len(lbl_moved)} label(s) went from a row that was set aside to the upstream's row that carries them in "
                "the export: " + _some(lbl_moved)
            )
        if pc["seed_retired"]:
            warnings.append(
                f"{len(pc['seed_retired'])} rule(s) seeded and retired here (or folded onto another rule here) are in the "
                f"upstream's export: its rule was copied in, active, and the row here keeps a local id: {_some(pc['seed_retired'])}"
            )
        seed_updated = [i for i in updated if i in pc["by_seed"]] if marked and not refusal else []
        if seed_updated:
            warnings.append(
                f"{len(seed_updated)} rule(s) seeded here are in the upstream's export now and show its text; a change "
                f"made to one of them here is in its revisions: {_some(seed_updated)}"
            )
        if updated and (not marked or refusal):
            warnings.append(
                f"{len(updated)} claim(s) said something else here than upstream and now show the upstream's text. If one "
                f"of them was changed on this database, that change is in its revisions: {_some(updated)}"
            )
        if retagged and not marked:
            warnings.append(
                f"{len(retagged)} claim(s) had their diff tags set as the upstream has them (guessed by an older sync, "
                f"changed upstream since, or changed here): {_some(retagged)}"
            )
        if retitled:
            warnings.append(f"{len(retitled)} claim(s) carry a new title, as the upstream has it now: {_some(retitled)}")
        rm_differ: list[str] = []
        for sid, rm in u_rms:
            row = conn.execute("SELECT title FROM roadmaps WHERE id = ?", (sid,)).fetchone()
            if row is not None:
                rm_skip += 1
                if _key(row["title"]) != _key(rm.get("title")):
                    rm_differ.append(sid)
                continue
            try:
                store.create_roadmap(conn, actor, rm, forced_id=sid)
            except store.StoreError as e:
                raise store.StoreError(
                    e.status,
                    f"upstream roadmap {sid} cannot be stored here: {e.message}. Nothing was changed; a newer odl may know it.",
                    e.extra,
                ) from e
            rm_imp += 1
        if rm_differ:
            warnings.append(f"roadmaps are copied once and not updated; the upstream's title differs now for: {_some(rm_differ)}")
        gone = [
            r["id"] for r in conn.execute(
                "SELECT id FROM claims WHERE seq < ? AND status NOT IN ('retired', 'superseded') "
                "AND id NOT IN (SELECT claim_id FROM claim_duplicates) ORDER BY seq", (store.LOCAL_ID_BASE,)
            ).fetchall() if r["id"] not in b_ids
        ]
        unexplained = [i for i in gone if i not in kept_active]
        if unexplained and (u_claims or withdrawn):
            warnings.append(
                f"{len(unexplained)} claim(s) held here under upstream numbers are not in this export, and it does not "
                "show why (left out of it, left over from another numbering, or, where the upstream runs odl 0.5.18 or "
                "older, retired or folded there); they are kept as they were and are not part of this mirror's own "
                f"export: {_some(unexplained)}"
            )
        rm_ids = {sid for sid, _rm in u_rms}
        rm_gone = [r["id"] for r in conn.execute("SELECT id FROM roadmaps WHERE seq < ? AND status != 'archived' ORDER BY seq", (store.LOCAL_ID_BASE,)).fetchall() if r["id"] not in rm_ids]
        if rm_gone and (u_rms or u_claims or withdrawn):
            warnings.append(f"{len(rm_gone)} roadmap(s) held here are not in this export; they are kept as they were: {_some(rm_gone)}")
        if c_bad or rm_bad:
            warnings.append(
                f"{c_bad} claim(s) and {rm_bad} roadmap(s) of the bundle were left out: no id a mirror can keep, an id from "
                "a mirror's local range, or an id another row of the bundle already has"
            )
        # Rules under local ids that say exactly what a rule of the export says (one made here that the upstream took
        # in word for word). They are not merged; the owner retires or folds them. Not named: a pair of which either
        # row is retired, superseded or folded onto another already.
        settled = {
            r[0] for r in conn.execute(
                "SELECT id FROM claims WHERE status IN ('retired', 'superseded') UNION SELECT claim_id FROM claim_duplicates"
            ).fetchall()
        }
        by_text: dict[Any, str] = {}
        for sid, c in u_claims:
            if sid not in settled:      # (where the export holds the words twice, the copy that is live here is the one to name)
                by_text.setdefault((_key(c.get("title")), _body(c.get("body"), c.get("title"))), sid)
        twins = [
            f"{r['id']} (= {by_text[k]})"
            for r in conn.execute(
                "SELECT id, title, body FROM claims WHERE seq > ? ORDER BY seq", (store.LOCAL_ID_BASE,)
            ).fetchall()
            if (k := (_key(r["title"]), _body(r["body"]))) in by_text and r["id"] not in settled
        ]
        if twins:
            warnings.append(
                f"{len(twins)} rule(s) under local ids say exactly what the export holds under an upstream id; both are "
                f"kept. Retire the local one, or mark it a duplicate of the other, if it is not wanted: {_some(twins)}"
            )
        # Rules retired here, or folded onto another rule here, under local ids that say exactly what a rule this sync
        # copied in says: the owner put the rule away, and it is back, active, as the upstream's. Said once, at the
        # sync that copies it in. (Not a copy that a sync folded.)
        back = [
            f"{r['id']} (= {by_text[k]})"
            for r in conn.execute(
                "SELECT id, title, body FROM claims WHERE seq > ? AND (status = 'retired' OR id IN (SELECT claim_id FROM claim_duplicates "
                "WHERE harness != ?)) ORDER BY seq", (store.LOCAL_ID_BASE, store.SYNC_HARNESS)
            ).fetchall()
            if (k := (_key(r["title"]), _body(r["body"]))) in by_text and by_text[k] in copied_in
            and r["id"] not in pc["seed_retired_rows"] and r["id"] not in by_sync
        ]
        if back:
            warnings.append(
                f"{len(back)} rule(s) retired here, or folded onto another rule here, say exactly what the export holds "
                "under an upstream id: the upstream's rule was copied in, active, and the row here was left as it is. "
                f"Retire or fold the upstream's rule here as well if this mirror should not show it: {_some(back)}"
            )
        cross = _follow_cross_checks(conn, actor, bundle, {sid: (sid, c.get("probe")) for sid, c in u_claims}, warnings)
        # A warning names the first 20; these are the full lists.
        lists = {
            "set_aside": orphans, "updated": updated, "retitled": retitled, "retagged": retagged,
            "claims_not_in_export": gone if (u_claims or withdrawn) else [],
            "roadmaps_not_in_export": rm_gone if (u_rms or u_claims or withdrawn) else [],
            "labels_not_copied": lbl_bad, "labels_moved": lbl_moved, "placed_by_seed_label": list(pc["by_seed"]),
            "same_text_under_local_id": twins, "retired_here_same_text_copied_in": back,
            "seeded_and_retired_here": list(pc["seed_retired"]), "retired_here_active_upstream": revived,
            "older_copies_folded": copies, "withdrawn_upstream": put_away, "withdrawn_upstream_kept": kept_active,
            "active_upstream_again": returned,
            "roadmaps_retitled": rm_differ, "labels_removed": list(plan["untrusted_labels"]),
        }
    elif eff == "import":
        if mode == "import":
            store.set_meta(conn, "sync_mode", "import")
        warnings.append(
            "ids in this database are its own, not the upstream's; the upstream id of a synced claim is its label "
            "upstream:up-<id>, and a roadmap's is not kept"
        )
        if not b_claims and not b_rms:
            warnings.append("this export holds no claim and no roadmap: no rule was copied")
        unlabelled: list[str] = []
        for c in b_claims:
            up_id = str(c.get("id") or "").strip()
            # Numbers of another system (`numbering: source`) get their own label form: `up-l<number>` is read as
            # an ODL upstream's id when a database is turned into a mirror.
            up_lbl = (f"src-{up_id.lower()}" if bundle.get("numbering") == "source" else f"up-{up_id.lower()}") if up_id else ""
            title = str(c["title"]).strip()
            # Check idempotency via upstream:<up-id>, any seed label, or exact title match
            found = False
            if up_lbl and _num(up_id) > store.LOCAL_ID_BASE:
                up_lbl = ""      # a row made on a mirror: every mirror's first own row has this number, so it names nothing
            taken = False
            if up_lbl:
                held = conn.execute(
                    "SELECT c.title, c.body FROM claim_labels l JOIN claims c ON c.id = l.claim_id WHERE l.team = 'upstream' AND l.label = ?",
                    (up_lbl,),
                ).fetchone()
                if held is not None:
                    # The label is proof only while the row still shares its title or its body with the bundle's row:
                    # the number may be another library's, or the upstream's own after it was renumbered.
                    if _key(held["title"]) == _key(title) or _body(held["body"]) == _body(c.get("body"), title):
                        found = True
                    else:
                        taken = True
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
            try:
                store.post_claim(conn, profile, actor, _claim_payload(c, profile, [up_lbl] if up_lbl and not taken else []), from_sync=True)
            except store.StoreError as e:
                raise store.StoreError(
                    e.status,
                    f"upstream claim {up_id or title[:60]!r} cannot be stored here: {e.message}. Nothing was changed; a newer odl may know it.",
                    e.extra,
                ) from e
            except FileNotFoundError as e:     # an ISA pack this odl does not have
                raise ValueError(
                    f"upstream claim {up_id or title[:60]!r} cannot be stored here: {e}. Nothing was changed; a newer odl may know it."
                ) from e
            c_imp += 1
            if taken:
                unlabelled.append(f"{up_id} ({title[:60]})")
        if unlabelled:
            warnings.append(
                f"{len(unlabelled)} claim(s) were imported without their upstream label, because that label is on another "
                "rule here (a rule of another library with the same number, or this number meant another rule when it was "
                f"imported): {_some(unlabelled)}"
            )
            lists = {"imported_without_label": unlabelled}
        here = {
            r["label"]: r["claim_id"]
            for r in conn.execute("SELECT label, claim_id FROM claim_labels WHERE team = ?", (store.UPSTREAM_TEAM,)).fetchall()
        }
        cross = _follow_cross_checks(
            conn, actor, bundle,
            {sid: (here[lb], c.get("probe")) for sid, c in u_claims if (lb := f"up-{sid.lower()}") in here}, warnings,
        )
        for rm in b_rms:
            title = str(rm["title"]).strip()
            if conn.execute("SELECT 1 FROM roadmaps WHERE LOWER(TRIM(title)) = LOWER(TRIM(?)) LIMIT 1", (title,)).fetchone():
                rm_skip += 1
                continue
            try:
                store.create_roadmap(conn, actor, rm)
            except store.StoreError as e:
                raise store.StoreError(
                    e.status,
                    f"upstream roadmap {str(rm.get('id') or title[:60])!r} cannot be stored here: {e.message}. Nothing was changed; a newer odl may know it.",
                    e.extra,
                ) from e
            rm_imp += 1
    else:
        # An export with no claim and no roadmap, on a database that is no mirror yet (one an older sync numbered
        # stays as it is, and should hear so).
        warnings.append("this export holds no claim and no roadmap: no rule was copied and no id was changed")

    return {
        "upstream": source_label,
        "exported_at": bundle.get("exported_at", ""),
        "mode": eff,
        "sections_added": sec_added,
        "claims_imported": c_imp,
        "claims_updated": c_upd,
        "claims_skipped": c_skip,
        "claims_withdrawn": c_gone,
        "roadmaps_imported": rm_imp,
        "roadmaps_skipped": rm_skip,
        "cross_checks": cross,
        "renumbered": renumbered,
        "warnings": warnings,
        "lists": lists,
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
    `to_update` is what will change. `to_confirm` holds targets that only a match record marked as matched
    (`from_record`): a sync confirms them, and withdrawing the record later does not reopen them. The rest needs no write.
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
            "to_confirm": sorted(str(t.get("target") or t.get("target_ref")) for t in hit if t.get("from_record")),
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
    "vs2015": "x64/msvc-19.00",
    "vc14": "x64/msvc-19.00",
    "vs2017": "x64/msvc-19.16",
    "vc15": "x64/msvc-19.16",
    "vc141": "x64/msvc-19.16",
    "vs2019": "x64/msvc-19.29",
    "vc16": "x64/msvc-19.29",
    "vc142": "x64/msvc-19.29",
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
                    live = " AND COALESCE(withdrawn_at, '') = ''" if "withdrawn_at" in ar_cols else ""
                    for ar in conn.execute(f"SELECT {col} AS v, COUNT(*) AS n FROM applied_records WHERE claim_id = ?{live} GROUP BY {col}", (cid,)).fetchall():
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
        # The ids below are the board's, not an ODL library's: `odl sync` gives each claim a new id of this library.
        "numbering": "source",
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
    decoded = msvcname.decode(s)
    if decoded is not None:
        return decoded.name, decoded.scope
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


# ---------------------------------------------------------------------------- Names CSV + layouts (cp2077-symbols)
_UNASSIGNED = "_unassigned/"        # that repo's folders of definitions whose source file is not known
_CSV_COLUMNS = ("ea", "name", "class", "kind", "size", "tier", "toolchain", "source")
_CSV_IGNORED = "x_"                 # a column whose name starts with this is the author's own, and not read
_SIDE_KEYS = (
    "source", "licence", "credit", "source_repo", "source_commit", "toolchain", "licence_text", "licence_file",
    "title", "game_version", "image_base", "address_note", "names_note", "units_note", "not_imported",
)
_CSV_TIERS = ("high", "medium", "low")
_CSV_EA = re.compile(r"(?:0x)?[0-9a-f]{1,16}", re.I)
_CSV_TOOLCHAIN = re.compile(r"(?=.{3,64}\Z)[a-z0-9]+/[a-z0-9][a-z0-9._+-]*")
_CSV_MAX_SIZE = 1 << 31
_LICENCE_NAME = re.compile(r"(?:LICEN[CS]E|COPYING)(?:[._-][A-Za-z0-9._-]*)?", re.I)
_LICENCE_MAX_BYTES = 256 * 1024
# The head of an MIT licence, whose group is the copyright holder, and all that may follow it: a text that goes on after
# this may take back what it grants. The repeats are bounded because the file is somebody else's.
_MIT_HEAD = re.compile(
    r"(?:The )?MIT License(?: \(MIT\))? Copyright (?:\(c\)|\u00a9) [0-9][0-9, -]{0,60} (.{1,200}?)"
    r"(?:\.? All rights reserved\.?)?,? (?=Permission is hereby granted)", re.I)
_MIT_BODY = (
    'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated '
    'documentation files (the "Software"), to deal in the Software without restriction, including without limitation the '
    'rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit '
    'persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice '
    'and this permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS '
    'PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF '
    'MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT '
    'HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, '
    'ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.')
# The address of a repository: scheme, a user name or token (which is never kept), host and path.
_REPO_ADDRESS = re.compile(r"""(https?://)([^/@]*@)?([A-Za-z0-9.-]+(?::[0-9]+)?/[^\s?#@"'<>\\]+?)(?:\.git)?/?""")
# A drive path, or one that leads into a home folder (`/c/Users/...` too, but not `https://example.org/home/`).
_LOCAL_PATH = re.compile(
    r"(?<![a-z])[a-z]:[\\/]|file:/|\\(?:home|users)\\|(?<![\w.~%:/-])/(?:[\w.-]+/)*(?:home|users)/|(?<![\w/])~[\\/]", re.I)
_TYPE_KINDS = ("class", "struct", "union", "enum")


def _not_text(s: str) -> bool:
    """True for a control character, a line break, an invisible or text-direction character (Unicode category Cf), half
    of a surrogate pair, or the mark that a byte which is not UTF-8 is read as."""
    if s.isascii():
        return not s.isprintable()
    return any(c == "\ufffd" or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in s)


def _read_git_origin(repo: pathlib.Path) -> str:
    """The http(s) address a clone came from, read from `.git/config` as text. A user name or token in it is dropped."""
    try:
        text = (repo / ".git" / "config").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
    section = re.search(r'^\[remote "origin"\][ \t]*\n((?:[ \t]+.*\n?)*)', text, re.M)
    url = re.search(r"^[ \t]+url[ \t]*=[ \t]*(\S+)[ \t]*$", section[1], re.M) if section else None
    m = _REPO_ADDRESS.fullmatch(url[1]) if url else None
    return m[1] + m[3] if m else ""


def _mit_holder(licence_text: str) -> str:
    """The copyright holder if the text is the MIT licence and nothing else, with one copyright line; else ''."""
    text = " ".join(licence_text.split())
    m = _MIT_HEAD.match(text)
    if not m or text[m.end():].casefold() != _MIT_BODY.casefold() or "copyright" in m[1].lower():
        return ""       # several holders: somebody must say
    return m[1]


def _read_git_commit(repo: pathlib.Path) -> str:
    """The commit a clone is at, read from `.git` as text (git itself is never run inside a clone we do not trust)."""
    git = repo / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="ascii").strip()
        if not head.startswith("ref: "):
            return head if re.fullmatch(r"[0-9a-f]{40,64}", head) else ""
        ref = head[5:].strip()
        if not re.fullmatch(r"refs/[A-Za-z0-9_./-]+", ref) or ".." in ref:
            return ""
        if (git / ref).is_file():
            commit = (git / ref).read_text(encoding="ascii").strip()
            return commit if re.fullmatch(r"[0-9a-f]{40,64}", commit) else ""
        for line in (git / "packed-refs").read_text(encoding="ascii").splitlines():
            commit, _, name = line.partition(" ")
            if name == ref and re.fullmatch(r"[0-9a-f]{40,64}", commit):
                return commit
    except (OSError, UnicodeDecodeError):
        pass
    return ""


def _source_units_by_address(source_dir: pathlib.Path) -> tuple[dict[int, str], int]:
    """Map address -> source file from the `// 0x<address>` that ends a line. Nothing else on the line is used.

    An address that several files claim (identical functions folded into one) belongs to none of them: it is left
    out, and the number of such addresses is returned.
    """
    units: dict[int, str] = {}
    shared: set[int] = set()
    for root, dirs, files in os.walk(source_dir):
        dirs.sort()
        for fname in sorted(files):
            path = pathlib.Path(root) / fname
            if path.suffix.lower() != ".cpp" or path.is_symlink():
                continue
            unit = path.relative_to(source_dir).as_posix()
            if _not_text(unit):
                continue
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    _, sep, tail = line.rpartition("// 0x")
                    if not sep:
                        continue
                    try:
                        ea = int(tail, 16)
                    except ValueError:
                        continue
                    have = units.setdefault(ea, unit)
                    if have == unit:
                        continue
                    if have.startswith(_UNASSIGNED):
                        units[ea] = unit
                    elif not unit.startswith(_UNASSIGNED):
                        shared.add(ea)
    for ea in shared:
        del units[ea]
    return units, len(shared)


def _read_layouts(layouts_dir: pathlib.Path, stats: dict[str, int]) -> tuple[list[dict[str, Any]], str]:
    """The types of a clone's layout files (without their `source`), and the game version the files name."""
    out: list[dict[str, Any]] = []
    version = ""
    for path in sorted(layouts_dir.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            named = doc.get("game_version")
            if not isinstance(named, (str, type(None))):
                raise ValueError("game_version is not a string")
            version = version or named or ""
            out += _exact_layout_types(doc["types"], stats)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as e:
            raise ValueError(f"{path.name} is not a layout file ({type(e).__name__}: {e})") from None
    return out, version


def _exact_layout_types(types: dict[str, Any], stats: dict[str, int]) -> Iterable[dict[str, Any]]:
    """Types whose size is graded `exact`, or that have a field whose offset is; other fields and sizes are dropped."""
    def small(n: Any) -> int:
        if type(n) is not int or not 0 <= n <= _CSV_MAX_SIZE:
            raise ValueError(f"{str(n)[:40]!r} is not a size or an offset")
        return n

    for name, t in types.items():
        fields: list[dict[str, Any]] = []
        for f in t.get("fields") or []:
            if not f.get("grades") or f["grades"][0] != "exact":
                stats["fields_left_out"] += 1
                continue
            item: dict[str, Any] = {
                "offset": f"0x{small(f['offset']):x}", "type": str(f.get("type") or ""), "name": str(f.get("name") or ""),
            }
            if f.get("size") is not None:
                item["size"] = small(f["size"])
            fields.append(item)
        sized = t.get("size_grade") == "exact"
        texts = [name, *(str(b) for b in t.get("bases") or []), *(f[k] for f in fields for k in ("type", "name"))]
        if (not sized and not fields) or any(_not_text(x) for x in texts):
            stats["types_left_out"] += 1
            continue
        kind = "struct" if t.get("kind") is None else t["kind"]
        if kind not in _TYPE_KINDS:
            raise ValueError(f"kind {str(kind)[:40]!r} is not one of {', '.join(_TYPE_KINDS)}")
        stats["fields"] += len(fields)
        yield {
            "name": name,
            "kind": kind,
            "size": small(t["size"]) if sized else None,
            "bases": [str(b) for b in t.get("bases") or []],
            "fields": fields,
            "header": "",
        }


def _read_licence_text(path: pathlib.Path) -> str:
    """The text of a licence file. The path can come from a side file, so only a file named like a licence is read."""
    if not _LICENCE_NAME.fullmatch(path.name):
        raise ValueError(f"licence file {path.name!r}: the name must start with LICENSE, LICENCE or COPYING")
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"licence file {path.name!r} is not a regular file")
    if path.stat().st_size > _LICENCE_MAX_BYTES:
        raise ValueError(f"licence file {path.name!r} is over {_LICENCE_MAX_BYTES} bytes")
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as e:
        raise ValueError(f"licence file {path.name!r} is not UTF-8: {e}") from None


def _read_names_side_file(path: pathlib.Path) -> dict[str, str]:
    """`<csv name>.meta.json`: an object of strings that become entries of the database's meta. All of it is published,
    so only the keys in `_SIDE_KEYS` are taken; any other is an error."""
    if not path.is_file():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as e:       # bad JSON, or not UTF-8
        raise ValueError(f"{path.name}: {e}") from None
    if not isinstance(doc, dict) or not all(isinstance(v, str) for v in doc.values()):
        raise ValueError(f"{path.name} must be an object of strings")
    unknown = [k for k in doc if k not in _SIDE_KEYS]
    if unknown:
        raise ValueError(f"{path.name} has {_some_names(unknown)}, which is not one of its keys: {', '.join(_SIDE_KEYS)}")
    return doc


def _some_names(names: list[str]) -> str:
    """The first few names, quoted and cut, for a message."""
    return ", ".join(repr(n[:40]) for n in names[:5]) + (", ..." if len(names) > 5 else "")


def _check_names_header(csv_name: str, header: list[str]) -> None:
    """A column that is misspelled or there twice would change the result without a word, so it is an error."""
    wrong = [f"no column {c}" for c in ("ea", "name") if c not in header]
    need_kind = [c for c in _CSV_COLUMNS[2:] if c in header]
    if need_kind and "kind" not in header:
        wrong.append(f"no column kind (without it {', '.join(need_kind)} cannot be used)")
    unknown = [c for c in header if c not in _CSV_COLUMNS and not c.startswith(_CSV_IGNORED)]
    repeated = sorted({c for c in header if header.count(c) > 1})
    if unknown:
        wrong.append(f"unknown column {_some_names(unknown)}")
    if repeated:
        wrong.append(f"repeated column {_some_names(repeated)}")
    if wrong:
        raise ValueError(f"{csv_name} has {' and '.join(wrong)}; its first line must be a header with ea and name, and "
                         f"may have {', '.join(_CSV_COLUMNS[2:])}, and columns to be ignored named {_CSV_IGNORED}...")


def import_names_csv(
    repo_dir: str | pathlib.Path,
    dest_path: str | pathlib.Path,
    *,
    profile: profm.ProjectProfile | str,
    toolchain: str = "",
    source_label: str = "",
    layouts: bool = True,
    credit: str = "",
    licence: str = "",
    commit: str = "",
    max_unit_names: int = 2000,
    unassigned_units: bool = False,
) -> dict[str, Any]:
    """Build a read-only `facts.sqlite3` from an `ea,name` CSV of MSVC-mangled names (`bartmoss/cp2077-symbols`).

    The repo's source files are its own reconstruction: it cuts the image into files where the layout shows a
    boundary and names each after a class in it. A file is kept as a unit only while it can be one: its `_unassigned`
    folders are groups by namespace, not files, and a "file" of thousands of names is a stretch the repo could not
    cut. Both are left out unless asked for (`unassigned_units`, `max_unit_names=0`), and the count is recorded.

    `repo_dir` is the clone, or the CSV alone. From a clone it takes the names and addresses, the source file of an
    address (from the comment that ends each line of `source/**/*.cpp`; the generated definitions themselves are not
    read), the class layouts the repo grades `exact`, and what says where it comes from: `LICENSE`, and the commit and
    address in `.git`. Everything else in the clone is left out. The clone is data: nothing in it is run. A CSV given
    alone is taken alone, wherever it lies: nothing around it is read but its side file.

    A CSV prepared from another project may say more. With a `kind` column (`function` or `global`) the row's own word
    is used in place of the guess from its address, and `class`, `size`, `tier`, `toolchain` and `source` (where the
    name comes from) are taken from their columns; a name that cannot be read is then an error of that CSV, and counted.
    A column this function does not know, or one that is there twice, is an error, unless its name starts with `x_`:
    such a column is ignored. A `<csv name>.meta.json` beside the CSV replaces entries of the database's meta (licence,
    credit, notes, ...; `_SIDE_KEYS` lists them all). The arguments of this function win over it.

    Source, licence and credit are never guessed, whatever the profile. The arguments or the side file state them, or
    the clone does: its address and the game version in its layouts are the source, and a `LICENSE` with the MIT text
    gives the licence and the copyright holder to credit. What nobody states is an error. The full text of the licence
    is stored as `licence_text`: from the side file (`licence_text`, or a path in `licence_file`, relative to the side
    file), else from the `LICENSE` in the clone.

    Everything in the meta is published, so a path into a drive or a home folder in it is an error, and so is a
    `source_repo` that is not a plain http(s) address without a user name.

    A row with a bad cell is counted as `bad row`, and a row with the address and name of an earlier one as
    `duplicate row`. A CSV without the two columns, or without one usable row, is an error, and `dest_path` stays.
    `dest_path` may be an older database, but not a file that is read here, nor any file inside the clone.
    """
    import csv as _csv

    given = pathlib.Path(repo_dir)
    clone = given if given.is_dir() else None
    csv_path = clone / "data" / "names_by_address.csv" if clone else given
    if not csv_path.is_file():
        raise FileNotFoundError(f"{csv_path} does not exist or is not a file")
    if isinstance(profile, str):
        profile = profm.load_profile(profile)
    beside = csv_path.with_name(csv_path.stem + ".meta.json")
    dest = pathlib.Path(dest_path)
    own_meta = _read_names_side_file(beside)

    stats = {"fields": 0, "fields_left_out": 0, "types_left_out": 0}
    types: list[dict[str, Any]] = []
    version = ""
    if clone and (clone / "data" / "layouts").is_dir():
        types, version = _read_layouts(clone / "data" / "layouts", stats)
    if not layouts:
        types, stats = [], dict.fromkeys(stats, 0)
    version = own_meta.get("game_version", "") or version

    licence_text = own_meta.get("licence_text", "")
    inputs = [csv_path, beside]
    if not licence_text.strip() and (own_meta.get("licence_file") or (clone and (clone / "LICENSE").exists())):
        inputs.append(beside.parent / own_meta["licence_file"] if own_meta.get("licence_file") else clone / "LICENSE")
        licence_text = _read_licence_text(inputs[-1])
    for written in (dest, dest.with_name(dest.name + ".new")):
        if not written.exists():
            continue
        for path in inputs:
            if path.exists() and path.samefile(written):
                raise ValueError(f"the output would overwrite the input {path.name}")
        if clone and written.resolve().is_relative_to(clone.resolve()):
            raise ValueError(f"the output would overwrite {written.name}, which is inside the clone; write it somewhere else")
    if _not_text(re.sub(r"[\r\n\t\f]", "", licence_text)):
        raise ValueError("the licence text has control or invisible characters, or is not UTF-8")

    origin = _read_git_origin(clone) if clone else ""
    is_cp2077 = origin.endswith("/cp2077-symbols")
    holder = _mit_holder(licence_text) if clone else ""
    source_label = source_label or own_meta.get("source", "") or (origin and f"{origin.rsplit('/', 1)[-1]} {version}".strip())
    licence = licence or own_meta.get("licence", "") or (holder and f"MIT ({holder})")
    toolchain = toolchain or own_meta.get("toolchain", "") or profile.suggest_toolchain()
    if toolchain and not _CSV_TOOLCHAIN.fullmatch(toolchain):       # a profile may name none
        raise ValueError(f"toolchain must look like x64/msvc-19.29, not {toolchain!r}")
    credit = credit or own_meta.get("credit", "") or (
        f"{holder} (MIT), {origin}" + ("; arch=x64 (Win64)" if toolchain.startswith("x64/msvc") else "")
        if holder and origin else "")
    url = own_meta.get("source_repo", "") or origin
    address = _REPO_ADDRESS.fullmatch(url)
    if url and (not address or address[2]):             # not repeated in the message: it may hold a token
        raise ValueError("source_repo must be a plain http(s) address with a path, without a user name, token, query or space")
    if not url and re.match(r"https?://", profile.upstream_repo) and profile.upstream_repo in f"{source_label} {credit}":
        url = profile.upstream_repo         # the profile's address only where the stated source or credit names it too
    missing = [k for k, v in (("source", source_label), ("licence", licence), ("credit", credit)) if not v.strip()]
    if missing:
        raise ValueError(f"nobody states the {', '.join(missing)} of {csv_path.name}: "
                         f"put it in {beside.name} beside the CSV, or give it on the command line")
    commit = commit or own_meta.get("source_commit", "") or (_read_git_commit(clone) if clone else "")
    if commit and not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
        raise ValueError(f"source_commit must be a hexadecimal commit id, not {commit!r}")
    place = f"{source_label}, {url.split('://', 1)[-1]}" if url else source_label

    unit_at, shared = _source_units_by_address(clone / "source") if clone else ({}, 0)
    left_out: dict[str, int] = {}
    functions: list[tuple[int, str, str, str]] = []         # address, name, mangled, class
    globals_: list[tuple[int, str, str, str]] = []          # the same four
    code_end = 0
    rows = 0

    def skip(reason: str) -> None:
        left_out[reason] = left_out.get(reason, 0) + 1

    plain: list[tuple[int, int, str, str, str]] = []        # position in `functions`, then the same four
    told: dict[tuple[int, str], dict[str, Any]] = {}        # address, name in the CSV -> that row, if it has a `kind`
    seen: set[tuple[int, str]] = set()

    def read_cells(row: dict[Any, Any]) -> tuple[int, str, dict[str, Any]] | None:
        """Address, name and (with a `kind`) the other columns of a row; None when a cell is not what it must be."""
        if None in row:                                     # more cells than columns: a comma that is not quoted
            return None
        cells = {k: (v or "").strip() for k, v in row.items()}
        name, ea_text = cells["name"], cells["ea"]
        if not name or _not_text(name) or not _CSV_EA.fullmatch(ea_text) or not int(ea_text, 16):
            return None
        kind = cells.get("kind", "")
        if not kind:
            return int(ea_text, 16), name, {}
        size, tier, tc = cells.get("size", ""), cells.get("tier", ""), cells.get("toolchain", "")
        if (
            kind not in ("function", "global")
            or (size and not (re.fullmatch(r"[0-9]{1,10}", size) and int(size) <= _CSV_MAX_SIZE))
            or (tier and tier not in _CSV_TIERS)
            or (tc and not _CSV_TOOLCHAIN.fullmatch(tc))
            or _not_text(cells.get("class", "") + cells.get("source", ""))
        ):
            return None
        return int(ea_text, 16), name, {
            "kind": kind, "class": cells.get("class", ""), "size": int(size or 0) or None, "tier": tier,
            "toolchain": tc, "source": cells.get("source", ""),
        }

    def csv_rows(reader: Any) -> Iterable[dict[Any, Any]]:
        try:
            _check_names_header(csv_path.name, list(reader.fieldnames or []))
            yield from reader
        except _csv.Error as e:
            raise ValueError(f"{csv_path.name}, line {reader.reader.line_num}: {e}") from None

    with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        for row in csv_rows(_csv.DictReader(fh, strict=True)):
            cells = read_cells(row)
            if cells is None:
                skip("bad row")
                continue
            rows += 1
            ea, mangled, more = cells
            if (ea, mangled) in seen:
                skip("duplicate row")
                continue
            seen.add((ea, mangled))
            d = msvcname.decode(mangled)
            if more and d is not None:
                told[(ea, mangled)] = more
                scope = more["class"] or d.scope
                (functions if more["kind"] == "function" else globals_).append((ea, d.name, mangled, scope))
            elif d is None:
                skip("not decoded")
            elif d.kind in ("function", "thunk"):
                functions.append((ea, d.name, mangled, d.scope))
                code_end = max(code_end, ea)
            elif d.kind in ("data", "vftable", "vbtable", "rtti", "guard"):
                globals_.append((ea, d.name, mangled, d.scope))
            elif d.kind == "string" or d.special:
                skip(d.special or d.kind)
            else:
                plain.append((len(functions), ea, d.name, mangled, d.scope))
    # A C name does not say what it names. Code lies before data in the image, so the last decoded function's address
    # tells the two apart.
    c_functions = 0
    merged: list[tuple[int, str, str, str]] = []
    done = 0
    for pos, ea, name, mangled, scope in plain:
        if ea <= code_end:
            merged += functions[done:pos]
            done = pos
            merged.append((ea, name, mangled, scope))
            c_functions += 1
        else:
            globals_.append((ea, name, mangled, scope))
    merged += functions[done:]
    functions = merged
    del plain, merged, seen
    if not functions and not globals_:
        raise ValueError(f"{csv_path.name} has no usable row" + (f" (left out: {left_out})" if left_out else ""))
    if any(b[0] < a[0] for a, b in zip(globals_, globals_[1:])):
        globals_.sort(key=lambda g: g[0])

    names_at: dict[int, int] = {}
    for ea in itertools.chain((f[0] for f in functions), (g[0] for g in globals_)):
        names_at[ea] = names_at.get(ea, 0) + 1

    file_names: dict[str, int] = {}
    for ea in itertools.chain((f[0] for f in functions), (g[0] for g in globals_)):
        unit = unit_at.get(ea, "")
        if unit:
            file_names[unit] = file_names.get(unit, 0) + 1
    groups_out = set() if unassigned_units else {u for u in file_names if u.startswith(_UNASSIGNED)}
    oversize = {u for u, n in file_names.items() if max_unit_names and n > max_unit_names and u not in groups_out}
    not_units = groups_out | oversize

    def unit_of(ea: int, scope: str) -> str:
        """The linker folds identical functions, so one address can carry thousands of unrelated names while its file
        defines one of them. A name that shares its address keeps the file only if the file is named after its class.
        When the brackets of the class do not pair up, what it is called without its template arguments cannot be told
        (`_strip_balanced_templates` gives '', which is no file's name): nothing ties the name to the file, so it has none."""
        unit = unit_at.get(ea, "")
        if unit in not_units:
            return ""
        if unit and names_at[ea] > 1 and unit[:-4] != factsm._strip_balanced_templates(scope).replace("::", "/"):
            return ""
        return unit

    unit_counts: dict[str, int] = {}
    with_unit: set[int] = set()
    folded_without_unit = 0
    for ea, _name, _mangled, scope in functions:
        unit = unit_of(ea, scope)
        if unit:
            unit_counts[unit] = unit_counts.get(unit, 0) + 1
            with_unit.add(ea)
        elif ea in unit_at and unit_at[ea] not in not_units:
            folded_without_unit += 1
    for ea, _name, _mangled, scope in globals_:
        unit = unit_of(ea, scope)
        if unit:
            unit_counts.setdefault(unit, 0)
            with_unit.add(ea)

    def function_rows() -> Iterable[dict[str, Any]]:
        for ea, name, mangled, scope in functions:
            ref = f"0x{ea:x}"
            unit = unit_of(ea, scope)
            row = told.get((ea, mangled), {})
            yield {
                "target_ref": ref, "address": ref, "size": row.get("size"), "name": name,
                "decorated": mangled if mangled != name else "",
                "unit": unit, "module": "game" if unit else "",
                "toolchain": row.get("toolchain") or toolchain, "class_name": scope, "tier": row.get("tier") or "high",
                "source": f"{source_label}: {row['source']}" if row.get("source") else source_label,
                "cite": f"// @ {ref} ({place})",
            }

    def global_rows() -> Iterable[dict[str, Any]]:
        for ea, name, mangled, scope in globals_:
            row = told.get((ea, mangled), {})
            yield {
                "target_ref": f"0x{ea:x}", "name": name, "type": "", "section": "", "unit": unit_of(ea, scope),
                "tier": row.get("tier") or "high",
                "source": f"{source_label}: {row['source']}" if row.get("source") else source_label,
            }

    counts = {
        "names_read": rows, "functions": len(functions), "globals": len(globals_), "types": len(types), **stats,
        "units": len(unit_counts), "addresses_with_unit": len(with_unit), "addresses_shared_by_files": shared,
        "folded_functions_without_unit": folded_without_unit, "plain_c_functions": c_functions,
        "namespace_groups_not_units": len(groups_out), "names_in_namespace_groups": sum(file_names[u] for u in groups_out),
        "oversize_files_not_units": len(oversize), "names_in_oversize_files": sum(file_names[u] for u in oversize),
    }
    meta = {
        "profile": profile.id,
        "title": re.sub(r"\s+Shelf\s*$", "", profile.title),
        "source_repo": url,
        "game_version": version,
        "counts": json.dumps(counts, sort_keys=True),
        "names_left_out": json.dumps(left_out, sort_keys=True),
    }
    oversize_note = (f"Files of more than {max_unit_names} names are not kept as units"
                     + (": " + ", ".join(sorted(oversize)) if oversize else "") + ".") if max_unit_names else ""
    if is_cp2077:
        meta["units_note"] = ("Source files are the upstream's reconstruction from the image layout: bounds where the "
                              "layout shows one, names after a class in the file. They are not from debug information. "
                              + oversize_note)
        meta["not_imported"] = (
            "generated definitions in source/ (only file paths and addresses are used), vendor/, include/, "
            "docs/, data/sources/, data/cnames.tsv, and layout fields and sizes not graded exact")
    elif file_names:
        meta["units_note"] = "Source files are taken from the address comments in the given source folder. " + oversize_note
    meta.update({k: v for k, v in own_meta.items() if k not in ("licence_file", "licence_text")})
    # settled above, from the arguments first
    meta.update({"source": source_label, "licence": licence, "credit": credit, "source_repo": url,
                 "toolchain": toolchain, "source_commit": commit})
    for k, v in meta.items():
        if _not_text(v):
            raise ValueError(f"meta entry {k!r} has a control character, a line break or an invisible character")
    if licence_text.strip():
        meta["licence_text"] = licence_text
    for k, v in meta.items():
        if _LOCAL_PATH.search(v):
            raise ValueError(f"meta entry {k!r} has a drive path or a home folder in it, and all of it is published")
    try:
        res = factsm.build_facts_db(
            dest_path,
            meta=meta,
            functions=function_rows(),
            types=[{**t, "source": source_label} for t in types],
            units=[
                {
                    "unit": u, "module": "game", "source_file": "" if u.startswith(_UNASSIGNED) else u,
                    "toolchain": toolchain, "function_count": n,
                }
                for u, n in sorted(unit_counts.items())
            ],
            globals_=global_rows(),
        )
    except BaseException:
        with contextlib.suppress(OSError):
            dest.with_name(dest.name + ".new").unlink()
        raise
    return {**res, "counts": counts, "names_left_out": left_out, "source_commit": commit, "game_version": version,
            "licence": licence, "licence_text_stored": "licence_text" in meta}
