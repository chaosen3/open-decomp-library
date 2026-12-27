"""Short default replies for the MCP tools.

Agents pay for every token of a tool reply, so `/mcp` returns what is needed to choose the next step (id, title, fix,
status, confidence). Any tool below takes `detail="full"` for the complete object, which is what `/api/v1` always returns.
"""
from __future__ import annotations

from typing import Any

from . import matching as matchm

# Rows returned when the caller gives no limit (the HTTP API keeps its own defaults).
DEFAULT_LIMITS = {"find_fix": 5, "search_library": 8, "list_claims": 20, "pending_checks": 20, "facts_twins": 15,
                  "list_cross_checks": 20}
TERMS_SHOWN = 200
PASS_CLAIMS_SHOWN = 15
TYPE_DIFF_ROWS_SHOWN = 40
UNIT_FNS_SHOWN = 30
TYPE_FIELDS_SHOWN = 50


def _toolchains(sections: list[str]) -> list[str]:
    named = [s for s in sections or [] if not s.startswith("mw/")]
    # "x64/msvc" says nothing beside "x64/msvc-17.00"
    return [s for s in named if not any(o != s and o.startswith(s + "-") for o in named)]


def _card(c: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": c["id"],
        "title": c["title"],
        "fix": c.get("fix", ""),
        "status": c.get("status", ""),
        "confidence": matchm.confidence(c),
        "toolchains": _toolchains(c.get("sections") or []),
    }
    if "diagnostic-only" in (c.get("tags") or ()):
        out["diagnostic_only"] = True
    return out


def _cross(x: dict[str, Any]) -> dict[str, Any]:
    """One cross-check result: which compiler the rule was written for, where it was run, and when."""
    out = {k: x[k] for k in ("written_for", "toolchain", "outcome", "compiler_version") if x.get(k)}
    out["date"] = str(x.get("created_at") or "")[:10]
    if x.get("null_result"):
        out["null_result"] = True
    if x.get("stale"):
        out["stale"] = True
    return out


def _cross_checked(o: dict[str, Any], id_key: str, row) -> dict[str, Any]:
    """The `cross_checked` rows; one already listed in the results is given by ID only."""
    if not o.get("cross_checked"):
        return {}
    return {
        "cross_checked": [
            {**({"id": c[id_key], "also_in_results": True} if c.get("also_in_results") else row(c)), "cross_check": _cross(c["cross_check"])}
            for c in o["cross_checked"]
        ],
        "cross_checked_note": o.get("cross_checked_note", ""),
    }


def _find_fix(o: dict[str, Any]) -> dict[str, Any]:
    rows = [{**_card(c), "match": c.get("match", ""), "why": c.get("why", "")} for c in o["results"]]
    out: dict[str, Any] = {"results": rows, "total": o.get("total", len(rows)), **_cross_checked(o, "id", _card)}
    out.update({k: o[k] for k in ("understood", "nothing_for", "other_toolchains", "note") if o.get(k)})
    return out


def _search(o: dict[str, Any]) -> dict[str, Any]:
    def row(h: dict[str, Any]) -> dict[str, Any]:
        return {"id": h["ref_id"], "kind": h["kind"], "title": h["title"], **{k: h[k] for k in ("fix", "status") if h.get(k)}}

    rows = [row(h) for h in o["hits"]]
    out = {"hits": rows, "total": o.get("total", len(rows)), "mode": o.get("mode", "")}
    if o.get("note"):
        out["note"] = o["note"]
    out.update(_cross_checked(o, "ref_id", row))
    return out


def _cross_list(o: dict[str, Any]) -> dict[str, Any]:
    rows = [{"id": x["claim_id"], "title": x["title"], **_cross(x)} for x in o["cross_checks"]]
    out = {"cross_checks": rows, **{k: o[k] for k in ("total", "counts", "next_offset") if k in o}}
    if any((o.get("null_result_counts") or {}).values()):
        out["null_result_counts"] = o["null_result_counts"]
    return out


def _claim(o: dict[str, Any]) -> dict[str, Any]:
    c = o["claim"]
    pr = c.get("probe") or {}
    probe = {k: pr[k] for k in ("toolchain", "flags", "flags_b", "source_a", "source_b") if pr.get(k)}
    out = {**_card(c), "body": c.get("body", ""), "symptoms": c.get("symptoms") or [], "patterns": c.get("patterns") or [],
           "probe": probe, "results": c.get("results_text", "")}
    open_ch = [ch for ch in c.get("challenges") or [] if str(ch.get("status") or "open") == "open"]
    if open_ch:
        out["open_challenges"] = [str(ch.get("reason") or "") for ch in open_ch]
    if c.get("cross_checks"):
        out["cross_checks"] = [_cross(x) for x in c["cross_checks"]]
    if c.get("canonical"):
        out["duplicate_of"] = c["canonical"]["id"]
    return {"claim": out}


def _pass_list(o: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    one = bool(args.get("claim_id") or args.get("pass_id"))
    rows = []
    for p in o["passes"]:
        row = {"id": p["id"], "title": p["title"]}
        if p.get("family") and not args.get("family"):
            row["family"] = p["family"]
        if "claim_count" in p:
            row["claim_count"] = p["claim_count"]
        if one:
            row["stage"] = p.get("stage", "")
            row["summary"] = p.get("summary", "")
            row["units"] = [u["unit"] if isinstance(u, dict) else u for u in p.get("units") or []]
            row["entry_points"] = [f"{a['name']} {a['va']}" + (f" ({a.get('versions') or a['relation']})" if a.get("versions") or a.get("relation") else "")
                                   for a in p.get("anchor_symbols") or []]
            if p.get("stand_ins"):
                row["in_other_versions"] = [f"{s['name']}: {s['relation']} ({s['versions']})" for s in p["stand_ins"]]
            if p.get("functions_note"):
                row["functions_note"] = p["functions_note"]
            if p.get("claims"):
                row["claims"] = [{"id": c["id"], "title": c["title"]} for c in p["claims"][:PASS_CLAIMS_SHOWN]]
        else:
            row["symptoms"] = [*(p.get("symptoms") or []), *(p.get("patterns") or [])]
        rows.append(row)
    out = {k: o[k] for k in ("target", "compiler", "claim_id", "title", "family") if o.get(k)}
    out["passes"] = rows
    if not one:
        out["note"] = "Pass pass_id for a summary, source units, entry points, and its claims."
    return out


def _whoami(o: dict[str, Any]) -> dict[str, Any]:
    pr = o.get("profile") or {}
    return {
        **{k: o[k] for k in ("login", "authenticated", "limits", "facts_loaded") if k in o},
        "profile": {k: pr[k] for k in ("id", "title", "default_isa") if k in pr},
    }


def _workers(o: dict[str, Any]) -> dict[str, Any]:
    return {
        **{k: o[k] for k in ("online_workers", "online_compilers", "total_compilers", "pending_count") if k in o},
        "compilers": [{"id": c["id"], "version": c["version"], "online": c["online"]} for c in o.get("compilers") or []],
    }


def _twins(o: dict[str, Any]) -> dict[str, Any]:
    keep = ("address", "size", "unit", "toolchain")
    return {
        "query": o["query"],
        "twin_count": o["twin_count"],
        "twins": [{
            "display": t["display"],
            "project_count": t["project_count"],
            "projects": {pid: {k: h[k] for k in keep if h.get(k)} for pid, h in t["projects"].items()},
        } for t in o["twins"]],
    }


def _type_diff(o: dict[str, Any]) -> dict[str, Any]:
    proj_keep = ("project", "name", "kind", "size_hex", "size", "bases", "field_count")
    projs = [{k: p[k] for k in proj_keep if p.get(k) is not None and p.get(k) != []} for p in o.get("projects") or []]
    rows = o.get("field_rows") or []
    total_rows = len(rows)
    if total_rows > TYPE_DIFF_ROWS_SHOWN:
        diff_first = [r for r in rows if r.get("status") not in ("MATCH", "SINGLE")]
        rest = [r for r in rows if r.get("status") in ("MATCH", "SINGLE")]
        picked = (diff_first + rest)[:TYPE_DIFF_ROWS_SHOWN]
    else:
        picked = rows
    resolved = str(o.get("resolved_name") or "").lower()
    crows = []
    for r in picked:
        cells = {}
        for pid, c in (r.get("projects") or {}).items():
            off = c.get("offset", "")
            tp = c.get("type", "")
            d_hex = c.get("delta_hex", "0")
            s = f"{off} {tp}".strip() if tp and tp != "enumerator" else str(off)
            if d_hex and d_hex != "0":
                s = f"{s} ({d_hex})"
            cells[pid] = s
        row: dict[str, Any] = {"field": r.get("field", ""), "status": r.get("status", ""), "projects": cells}
        owner = str(r.get("owner") or "")
        if owner and owner.lower() != resolved:
            row["owner"] = owner
        crows.append(row)
    out: dict[str, Any] = {
        "query": o.get("query", ""),
        "resolved_name": o.get("resolved_name", ""),
        "flatten": bool(o.get("flatten")),
        "matched_count": o.get("matched_count", 0),
        "projects": projs,
        "status_counts": {k: v for k, v in (o.get("status_counts") or {}).items() if v},
        "field_rows": crows,
    }
    if o.get("size_delta"):
        out["size_delta"] = o["size_delta"]
    if o.get("resolved_from"):
        out["resolved_from"] = o["resolved_from"]
    if o.get("did_you_mean"):
        out["did_you_mean"] = o["did_you_mean"]
    if o.get("namespace_scope"):
        out["namespace_scope"] = o["namespace_scope"]
        out["namespace_function_count"] = o.get("namespace_function_count", 0)
        out["namespace_functions"] = o.get("namespace_functions") or []
    if not projs and o.get("available_type_projects"):
        out["available_type_projects"] = [p["project"] for p in o["available_type_projects"]]
    if total_rows > len(crows):
        out["total_fields"] = total_rows
        out["note"] = f"Showing {len(crows)} of {total_rows} fields (differing fields first); pass detail='full' for all fields."
    return out


def _facts_unit(o: dict[str, Any]) -> dict[str, Any]:
    u = o.get("unit") or {}
    fns = o.get("functions") or []
    shown = fns[:UNIT_FNS_SHOWN]
    out: dict[str, Any] = {
        "project": o.get("project", ""),
        "unit": {k: u[k] for k in ("unit", "toolchain", "flags", "function_count") if u.get(k) not in (None, "", [])},
        "total_functions": len(fns),
        "functions": [
            {k: f[k] for k in ("target_ref", "name", "size") if f.get(k) is not None}
            for f in shown
        ],
    }
    if len(fns) > len(shown):
        out["note"] = f"Showing {len(shown)} of {len(fns)} functions; pass detail='full' for all."
    return out


def _facts_function(o: dict[str, Any]) -> dict[str, Any]:
    fn = o.get("function") or {}
    u = o.get("unit") or {}
    tp = o.get("type") or {}
    prov = o.get("provenance") or {}
    fn_out = {k: fn[k] for k in ("name", "address", "size", "unit", "class_name", "toolchain", "decorated", "params") if fn.get(k) not in (None, "", [])}
    locs = fn.get("locals") or []
    if locs:
        fn_out["locals_count"] = len(locs)
    inl = fn.get("inlined") or []
    if inl:
        fn_out["inlined"] = inl[:10]
        if len(inl) > 10:
            fn_out["inlined_total"] = len(inl)
    out: dict[str, Any] = {
        "target": o.get("target", ""),
        "project": o.get("project", ""),
        "cite": o.get("cite", ""),
        "provenance": {k: prov[k] for k in ("source", "tier") if prov.get(k)},
        "function": fn_out,
    }
    if int(o.get("names_at_address") or 0) > 1:
        out["names_at_address"] = o["names_at_address"]
        out["other_names"] = [str(n)[:200] for n in o.get("other_names") or []]
    notes = []
    if o.get("other_projects"):
        out["other_projects"] = [
            {k: p[k] for k in ("project", "match", "name", "address", "offset") if p.get(k) not in (None, "")}
            for p in o["other_projects"]
        ]
        notes.append(str(o.get("note") or ""))
    if u:
        out["unit"] = {k: u[k] for k in ("unit", "toolchain", "flags") if u.get(k) not in (None, "", [])}
    if tp:
        out["type"] = {
            **{k: tp[k] for k in ("name", "kind", "size", "bases") if tp.get(k) not in (None, "", [])},
            "field_count": len(tp.get("fields") or []),
        }
        notes.append("Parent class fields omitted; call facts_type / facts_header or pass detail='full'.")
    if notes:
        out["note"] = " ".join(notes)
    return out


def _facts_type(o: dict[str, Any]) -> dict[str, Any]:
    tp = o.get("type") or {}
    raw_fields = tp.get("fields") or []
    is_enum = (tp.get("kind") or "") == "enum"
    shown = raw_fields[:TYPE_FIELDS_SHOWN]
    fmt_fields = []
    for f in shown:
        if isinstance(f, dict):
            off = f.get("offset", "")
            nm = f.get("name", "")
            ft = f.get("type", "")
            fmt_fields.append(f"{nm} = {off}" if is_enum else f"{off} {ft} {nm}".strip())
        else:
            fmt_fields.append(str(f))
    t_out: dict[str, Any] = {
        **{k: tp[k] for k in ("name", "kind", "size", "bases", "resolved_from") if tp.get(k) not in (None, "", [])},
        "field_count": len(raw_fields),
        "fields": fmt_fields,
    }
    out: dict[str, Any] = {"project": o.get("project", ""), "type": t_out}
    if len(raw_fields) > len(shown):
        out["note"] = f"Showing {len(shown)} of {len(raw_fields)} fields; pass detail='full' or use facts_header."
    return out


def with_default_limit(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    if tool in DEFAULT_LIMITS and not args.get("limit"):
        return {**args, "limit": DEFAULT_LIMITS[tool]}
    return args


def compact(tool: str, args: dict[str, Any], obj: dict[str, Any]) -> dict[str, Any]:
    """Shrink one successful tool reply, unless the caller asked for `detail="full"`."""
    if str(args.get("detail") or "").strip().lower() == "full":
        return obj
    if tool == "find_fix":
        return _find_fix(obj)
    if tool == "search_library":
        return _search(obj)
    if tool == "get_claim":
        return _claim(obj)
    if tool == "list_cross_checks":
        return _cross_list(obj)
    if tool == "list_claims":
        rows = [_card(c) for c in obj["claims"]]
        out: dict[str, Any] = {"claims": rows}
        if len(rows) >= int(args.get("limit") or 0) > 0:
            out["note"] = "List cut at the limit; raise limit or filter by section, symptom, or tag."
        return out
    if tool in ("list_c2_passes", "list_compiler_passes"):
        return _pass_list(obj, args)
    if tool == "list_sections":
        return {"sections": [{k: s[k] for k in ("slug", "title", "kind", "claim_count")} for s in obj["sections"]]}
    if tool == "pending_checks":
        return {"pending": [{"id": p["id"], "title": p["title"], "toolchain": (p.get("probe") or {}).get("toolchain", "")}
                            for p in obj["pending"]]}
    if tool == "search_terms":
        return {"terms": [t["term"] for t in obj["terms"][:TERMS_SHOWN]], "total": len(obj["terms"])}
    if tool == "facts_twins":
        return _twins(obj)
    if tool == "facts_type_diff":
        return _type_diff(obj)
    if tool == "facts_unit":
        return _facts_unit(obj)
    if tool == "facts_function":
        return _facts_function(obj)
    if tool == "facts_type":
        return _facts_type(obj)
    if tool == "list_workers":
        return _workers(obj)
    if tool == "whoami":
        return _whoami(obj)
    return obj


COMPACT_TOOLS = frozenset({
    "find_fix", "search_library", "get_claim", "list_claims", "list_cross_checks", "list_c2_passes", "list_compiler_passes", "list_sections",
    "pending_checks", "search_terms", "list_workers", "whoami", "facts_twins",
    "facts_type_diff", "facts_unit", "facts_function", "facts_type",
})
