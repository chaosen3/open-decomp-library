"""Token-budgeted function briefing: `brief(target)` and `brief_many(targets)`.

Joins symbol/type/unit facts (read-only `facts.sqlite3`), profile compiler/toolchain routing,
active project roadmaps, ranked proven claims for the target's section, same-unit neighbours,
tried dead-end notes, and adversarial rubric review history — never returning bytes or disassembly.
"""
from __future__ import annotations

import json
import pathlib
import sqlite3
from typing import Any, Callable

from . import facts as factsm, matching as matchm, profiles as profm, store

MAX_MANY = 20
MAX_CLAIMS = 5
MAX_NEIGHBOURS = 5
MAX_TRIED = 3
MAX_FIELDS_INLINE = 12
MAX_NAME_CHARS = 200            # of the other names, other projects' names and the containing function's name at an address


def _isa_from_toolchain(toolchain: str, fallback: str) -> str:
    tc = (toolchain or "").lower()
    family = matchm.parse_toolchain(tc).family
    if family == "borland":
        return "x86-borland"
    if family == "clang-msvc" and tc.startswith("x64/"):
        return "x64-msvc"
    if tc.startswith("x86/"):
        return "x86-msvc"
    if tc.startswith("x64/gcc") or tc.startswith("x64/clang") or tc.startswith("x64/linux"):
        return "x64-gcc"
    if tc.startswith("x64/"):
        return "x64-msvc"
    if tc.startswith("ppc/"):
        return "ppc-mwcc"
    if tc.startswith("mips/gcc") or tc.startswith("mips/ee") or tc.startswith("mips/psyq"):
        return "mips-gcc"
    if tc.startswith("mips/"):
        return "mips-ido"
    if tc.startswith("arm/"):
        return "arm-gcc"
    if tc.startswith("arm64/"):
        return "arm64-clang"
    return fallback


def _other_matches(found: dict[str, Any]) -> dict[str, Any]:
    """What else is at the address: the other names of a folded function, and the other projects that match when no
    project was asked for. `found` is a `facts.lookup_function` reply, or the details of its 404."""
    out: dict[str, Any] = {}
    if int(found.get("names_at_address") or 0) > 1:
        out["names_at_address"] = found["names_at_address"]
        out["other_names"] = [n[:MAX_NAME_CHARS] for n in found.get("other_names") or []]
    if found.get("other_projects"):
        out["other_projects"] = [{**o, "name": o["name"][:MAX_NAME_CHARS]} for o in found["other_projects"]]
        out["note"] = found["note"]
    return out


def brief_one(
    conn: sqlite3.Connection,
    facts_path: str | pathlib.Path | None,
    profile: profm.ProjectProfile,
    target: str,
    *,
    project: str = "",
    cross_checked: bool = True,
    rank: Callable[[sqlite3.Connection, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """`rank` stands in for `store.find_fix_report`, for a caller that keeps its answers."""
    tref = store.norm_target(target)
    identity: dict[str, Any] = {"note": "no symbol facts loaded"}
    build: dict[str, Any] = {}
    type_info: dict[str, Any] | None = None
    unit_name = ""
    facts_project = (project or "").strip().lower()
    proj_prof = profile
    if facts_project and facts_project != profile.id:
        try:
            proj_prof = profm.load_profile(facts_project, paths=False)
        except Exception:
            proj_prof = profile
    toolchain = proj_prof.suggest_toolchain("")
    found_in_facts = False

    if facts_path:
        try:
            fres = factsm.lookup_function(facts_path, tref, project=project)
            fn = fres["function"]
            found_in_facts = True
            facts_project = str(fres.get("project") or facts_project)
            if facts_project and facts_project != proj_prof.id:
                try:
                    proj_prof = profm.load_profile(facts_project, paths=False)
                except Exception:
                    pass
            identity = {
                "name": fn["name"],
                "decorated": fn["decorated"],
                "size": fn["size"],
                "params": fn["params"],
                "locals": fn["locals"],
                "tier": fn["tier"],
                "unverified": fres["provenance"]["unverified"],
                "provenance": fres["provenance"],
                "cite": fres["cite"],
                **_other_matches(fres),
            }
            unit_name = fn.get("unit") or ""
            unit_obj = fres.get("unit") or {}
            toolchain = fn.get("toolchain") or unit_obj.get("toolchain") or proj_prof.suggest_toolchain(unit_name)
            build = {
                "unit": unit_name,
                "source_file": unit_obj.get("source_file", ""),
                "toolchain": toolchain,
                "flags": unit_obj.get("flags") or ([proj_prof.flag_variants.get("default")] if proj_prof.flag_variants.get("default") else []),
                "accepted_variants": proj_prof.flag_variants.get("accepted") or [],
            }
            ty = fres.get("type")
            if ty:
                fields = ty.get("fields") or []
                type_info = {
                    "name": ty["name"],
                    "kind": ty["kind"],
                    "size": ty["size"],
                    "bases": ty.get("bases") or [],
                    "field_count": len(fields),
                    "fields": fields if len(fields) <= MAX_FIELDS_INLINE else [],
                    "header": ty.get("header", ""),
                }
            elif fn.get("class_name") and facts_path:
                # Surface sibling-game PDB struct layouts as a non-authoritative cross-game hint
                try:
                    siblings = factsm.type_layout_sizes(facts_path, fn["class_name"])
                    if siblings:
                        type_info = {
                            "name": fn["class_name"],
                            "sibling_layouts_available": [
                                {"project": p["project"], "size": p["size"], "size_hex": p["size_hex"], "fields": p["field_count"]}
                                for p in siblings
                            ],
                            "hint": f"No type record in {fres.get('project')}; call facts_type_diff(name={fn['class_name']!r}) to inspect sibling-game PDB layouts.",
                        }
                except store.StoreError:
                    pass
        except store.StoreError as e:
            identity = {**_other_matches(e.extra), "note": e.message}       # the message holds the note already
            if e.extra.get("inside"):
                identity["inside"] = {**e.extra["inside"], "name": e.extra["inside"]["name"][:MAX_NAME_CHARS]}

    # Roadmaps covering this target
    rm_rows = conn.execute(
        "SELECT r.id, r.title, r.status, r.section_slug, r.suggested_header, rt.state, r.total_targets, r.matched_targets "
        "FROM roadmap_targets rt JOIN roadmaps r ON r.id = rt.roadmap_id "
        "WHERE rt.target_ref = ? ORDER BY r.seq DESC",
        (tref,),
    ).fetchall()
    roadmaps = [
        {
            "id": r["id"],
            "title": r["title"],
            "status": r["status"],
            "target_state": r["state"],
            "has_suggested_header": bool(r["suggested_header"]),
            "matched": r["matched_targets"],
            "total": r["total_targets"],
        }
        for r in rm_rows
    ]

    # If the target wasn't in facts, honor a covering roadmap's toolchain section (e.g. x86/msvc-2003 for RM003)
    if not found_in_facts:
        for r in rm_rows:
            sec_s = str(r["section_slug"] or "").strip().lower()
            if sec_s and not sec_s.startswith("mw/"):
                toolchain = sec_s
                break
        build = {
            "unit": unit_name,
            "toolchain": toolchain,
            "flags": [proj_prof.flag_variants.get("default")] if proj_prof.flag_variants.get("default") else [],
            "accepted_variants": proj_prof.flag_variants.get("accepted") or [],
        }

    # Top proven claims for this target's toolchain / ISA pack
    eff_isa = _isa_from_toolchain(toolchain, proj_prof.default_isa)
    ask = {
        "section": toolchain,
        "isa": eff_isa,
        "limit": MAX_CLAIMS,
    }
    ranked = (rank or store.find_fix_report)(conn, ask) if cross_checked else {"results": store.find_fix(conn, ask)}

    def compact(c: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": c["id"],
            "title": c["title"],
            "fix": c["fix"],
            "status": c["status"],
            "sections": c["sections"],
            "results_text": c["results_text"],
            "why": c.get("why", ""),
        }

    likely_compact = [compact(c) for c in ranked["results"]]
    # Rules written for another compiler whose probe was also run on this one and holds there
    cross_compact = [
        {**compact(c), "cross_check": c["cross_check"], "also_in_likely_claims": c["also_in_results"]}
        for c in ranked.get("cross_checked") or []
    ]

    # Target history: match records, tried notes, rubric reviews
    records = [
        dict(r) for r in conn.execute(
            "SELECT mr.id, mr.verdict, mr.oracle, mr.technique, mr.claims, mr.created_at, m.login AS by, mr.model, mr.harness "
            "FROM match_records mr JOIN members m ON m.id = mr.member_id "
            "WHERE mr.target_ref = ? AND mr.withdrawn_at IS NULL ORDER BY mr.id DESC LIMIT 5",
            (tref,),
        ).fetchall()
    ]
    for rec in records:
        rec["claims"] = json.loads(rec["claims"] or "[]")

    tried = store.list_tried(conn, tref)[:MAX_TRIED]
    reviews = [
        dict(rv) for rv in conn.execute(
            "SELECT rv.id, rv.rubric_version, rv.verdict, rv.summary, rv.created_at, m.login AS by, rv.model, rv.harness "
            "FROM rubric_reviews rv JOIN members m ON m.id = rv.member_id "
            "WHERE rv.target_ref = ? ORDER BY rv.id DESC LIMIT 3",
            (tref,),
        ).fetchall()
    ]

    return {
        "target": tref,
        "profile": profile.id,
        "facts_project": facts_project or None,
        "isa": eff_isa,
        "identity": identity,
        "build": build,
        "type": type_info,
        "roadmaps": roadmaps,
        "likely_claims": likely_compact,
        **({"cross_checked_claims": cross_compact} if cross_compact else {}),
        "history": {
            "match_records": records,
            "tried": tried,
            "rubric_reviews": reviews,
        },
        "links": {
            "target": f"/fn/{tref}",
            "rubric": "/rubric",
            "start": "/start.md",
        },
    }


def brief_many(
    conn: sqlite3.Connection,
    facts_path: str | pathlib.Path | None,
    profile: profm.ProjectProfile,
    targets: list[str],
    *,
    project: str = "",
) -> dict[str, Any]:
    if not isinstance(targets, list) or not targets:
        raise store.StoreError(400, "targets must be a non-empty list")
    if len(targets) > MAX_MANY:
        raise store.StoreError(400, f"at most {MAX_MANY} targets per brief_many call")
    items, errors = [], []
    for t in targets:
        try:
            b = brief_one(conn, facts_path, profile, t, project=project, cross_checked=False)
            note = b["identity"].get("note")
            items.append({
                "target": b["target"],
                "name": b["identity"].get("name"),
                "size": b["identity"].get("size"),
                "toolchain": b["build"].get("toolchain"),
                "unit": b["build"].get("unit"),
                "roadmaps": [r["id"] for r in b["roadmaps"]],
                "likely_claims": [c["id"] for c in b["likely_claims"][:3]],
                "match_count": len(b["history"]["match_records"]),
                "tried_count": len(b["history"]["tried"]),
                **({"note": note} if note else {}),
            })
        except store.StoreError as e:
            errors.append({"target": str(t), "error": e.message})
    return {"items": items, "errors": errors}
