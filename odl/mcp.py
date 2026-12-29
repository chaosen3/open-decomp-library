"""Stateless Streamable HTTP MCP server (JSON-RPC 2.0) for The Open Decompilation Library.

Exposes READ tools only (never write tools). Supports public read-only access when
`profile.public_read` is enabled (Layer 1 Compiler Commons) or Bearer API key auth on private shelves.
"""
from __future__ import annotations

import json
from typing import Any

from . import mcp_compact as compactm

PROTOCOL = "2025-03-26"
SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")
GENERIC = {"type": "object", "additionalProperties": True}

TOOL_DOCS: dict[str, tuple[str, dict[str, Any]]] = {
    "whoami": ("Return library profile, active ISA packs, sections, and authentication identity.", GENERIC),
    "list_sections": ("List compiler, middleware, and project sections with claim counts.", {
        "type": "object", "properties": {"kind": {"type": "string", "enum": ["toolchain", "middleware", "project"]}},
    }),
    "list_claims": ("Browse claims by exact filter. To solve a mismatch use find_fix instead.", {
        "type": "object", "properties": {
            "section": {"type": "string", "description": "Exact section slug, e.g. x64/msvc-17.00 or mw/havok"},
            "isa": {"type": "string", "description": "ISA pack, e.g. x64-msvc"},
            "symptom": {"type": "string"}, "tag": {"type": "string"}, "status": {"type": "string"},
            "kind": {"type": "string", "enum": ["measured", "inferred", "belief"]},
            "sort": {"type": "string", "enum": ["results"], "description": "results = most matches in the field first"},
            "limit": {"type": "integer", "description": "Default 20"},
        },
    }),
    "get_claim": ("One claim in full: explanation, the A/B probe sources and flags, symptoms, field results.", {
        "type": "object", "properties": {"id": {"type": "string", "description": "Library ID (L0001) or team:label"}}, "required": ["id"],
    }),
    "find_fix": (
        "Start here for a mismatch: describe what differs and get source-level fixes proven for your compiler. "
        "Plain words work ('operand order swapped', 'stack slots moved') and so do vocabulary IDs ('register-swap'). "
        "Only claims for the given toolchain and isa are in results; cross_checked lists rules of other compilers whose "
        "probe also holds on yours. An empty list with a note means nothing is recorded. "
        "Send words only, never bytes or disassembly.", {
            "type": "object",
            "properties": {
                "symptoms": {"type": "array", "items": {"type": "string"}, "description": "What differs, one short phrase each"},
                "toolchain": {"type": "string", "description": "Your compiler, slug or free text: 'x64/msvc-17.00', 'VS2012 x64'"},
                "isa": {"type": "string", "description": "Optional ISA pack such as x64-msvc; worked out from toolchain if omitted"},
                "patterns": {"type": "array", "items": {"type": "string"}, "description": "Optional pattern IDs, e.g. lea-arith, cmov-vs-branch"},
                "section": {"type": "string", "description": "Optional middleware section to prefer, e.g. mw/havok"},
                "terms": {"type": "array", "items": {"type": "string"}, "description": "Optional library identifiers to look for in the text"},
                "limit": {"type": "integer", "description": "Default 5"},
            },
        }),
    "search_library": (
        "Search claims, roadmaps, match records, and sections by words or a short question. "
        "Tries every word, then the main words, then the symptom the question describes; `mode` says which one worked.", {
            "type": "object", "properties": {
                "q": {"type": "string"},
                "toolchain": {"type": "string", "description": "Optional: leave out claims for other compilers"},
                "limit": {"type": "integer", "description": "Default 8"},
            }, "required": ["q"],
        }),
    "list_cross_checks": (
        "How rules behave on compilers other than the one they were written for: a claim's results (id), or every rule "
        "tried on one compiler (toolchain), newest result per pair. Outcomes: holds; differs_otherwise (the code still "
        "differs, but not as the probe expects); no_difference; compile_error. A row with null_result is a rule that says "
        "the edit changes nothing: no_difference means that this is true there too, only with other instructions, and "
        "differs_otherwise that the edit has an effect there.", {
            "type": "object", "properties": {
                "id": {"type": "string", "description": "Claim ID (L0001) or team:label"},
                "toolchain": {"type": "string", "description": "The compiler the rules were run on, e.g. x64/msvc-19.29"},
                "outcome": {"type": "string", "enum": ["holds", "differs_otherwise", "no_difference", "compile_error"]},
                "null_result": {"type": "boolean", "description": "true: only rules that say an edit changes nothing; false: only the others"},
                "history": {"type": "boolean", "description": "With id: every result ever posted, not only the newest"},
                "limit": {"type": "integer", "description": "Default 20"},
                "offset": {"type": "integer", "description": "Skip this many; next_offset in the reply gives the next page"},
            },
        }),
    "search_terms": ("Most common identifiers in live claims (used by `odl diff` to pick safe search terms; rarely useful to call yourself).", GENERIC),
    "brief": ("Single-call token-budgeted briefing for one function target (facts, toolchain/flags, roadmaps, likely claims, tried dead-ends, reviews; never bytes).", {
        "type": "object", "properties": {
            "target": {"type": "string", "description": "0x<hex> address or unit:<obj>::<sym>"},
            "project": {"type": "string", "description": "Optional facts project slug (e.g. spore, f3decomp, fnvdecomp)"},
        }, "required": ["target"],
    }),
    "brief_many": ("Compact briefings for up to 20 targets for wave planning.", {
        "type": "object", "properties": {
            "targets": {"type": "array", "items": {"type": "string"}},
            "project": {"type": "string"},
        }, "required": ["targets"],
    }),
    "facts_function": ("Read-only symbol facts for one function target with explicit provenance and cite tag. Games share address ranges: pass project, or read `note` / `other_projects` for the other games that match.", {
        "type": "object", "properties": {"target": {"type": "string"}, "project": {"type": "string"}}, "required": ["target"],
    }),
    "facts_type": ("Read-only class/struct layout lookup (forgiving class/struct/namespace prefixes, unambiguous ::Name suffix fallback, and namespace-scope hints).", {
        "type": "object", "properties": {"name": {"type": "string"}, "project": {"type": "string"}}, "required": ["name"],
    }),
    "facts_type_diff": ("Compare a C++ class/struct/union/enum layout (size, inheritance bases, member fields, and byte-offset shifts) side-by-side across all mounted PDB/symbol databases. Pass flatten=true to recursively flatten inherited base classes.", {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Class, struct, or enum name such as NiNode, NiAVObject, TESForm, TESObjectREFR, hkReferencedObject, hkpWorld"},
            "flatten": {"type": "boolean", "description": "Recursively flatten LF_BCLASS inheritance chains into absolute byte offsets (default false)"},
        },
        "required": ["name"],
    }),
    "facts_header": ("Generate a clean-room C++ skeleton header (with recursive base flattening, unambiguous ::Name suffix fallback, explicit padding gaps, enum tables, and static_assert sizeof/offsetof checks) from read-only PDB TPI metadata.", {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Class, struct, union, or enum name (e.g. NiNode, TESForm, hkReferencedObject)"},
            "project": {"type": "string", "description": "Optional mounted PDB project slug (e.g. fnv-x360, oblivion-remastered, saints-row-4, spore-2008)"},
            "flatten": {"type": "boolean", "description": "Recursively flatten inherited base classes (default true)"},
        },
        "required": ["name"],
    }),
    "facts_unit": ("Read-only translation unit/object file metadata and function list.", {
        "type": "object", "properties": {"unit": {"type": "string"}, "project": {"type": "string"}}, "required": ["unit"],
    }),
    "facts_search": ("Full-text search across symbol, type, unit, and global names in read-only facts DBs (prioritises matching type definitions ahead of template method noise; optional kind filter).", {
        "type": "object",
        "properties": {
            "text": {"type": "string"},
            "project": {"type": "string"},
            "kind": {"type": "string", "enum": ["type", "function", "unit", "global"], "description": "Optional kind filter"},
            "limit": {"type": "integer"},
        },
        "required": ["text"],
    }),
    "facts_twins": ("Match shared middleware/engine symbols (Gamebryo, Havok, Scaleform, Creation, STL) side-by-side across all mounted project symbol databases.", {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Class or symbol prefix such as NiNode, NiAVObject::Update, hkReferencedObject, TESForm, Scaleform::String"},
            "min_projects": {"type": "integer", "description": "Minimum distinct projects required (default 2)"},
            "limit": {"type": "integer", "description": "Max twin rows returned (default 15)"},
        },
        "required": ["query"],
    }),
    "list_roadmaps": ("List structured project roadmaps with measured target/byte completion progress.", {
        "type": "object", "properties": {"status": {"type": "string"}},
    }),
    "get_roadmap": ("Get full roadmap spec, Suggested.h interface header, and target list.", {
        "type": "object", "properties": {"id": {"type": "string", "description": "Roadmap ID such as RM001"}}, "required": ["id"],
    }),
    "tried_list": ("List prior dead-end tried notes for a target so agents do not repeat failed attempts.", {
        "type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"],
    }),
    "my_records": ("List your own applied and match records, withdrawn ones marked, to find what to withdraw. Needs an API key.", {
        "type": "object", "properties": {
            "claim": {"type": "string", "description": "Only records on this claim (L0001 or team:label)"},
            "target": {"type": "string", "description": "Only records for this target"},
            "limit": {"type": "integer", "description": "Per kind, newest first (default 50, max 200)"},
        },
    }),
    "get_rubric": ("Return the project's adversarial quality review rubric checks.", GENERIC),
    "pending_checks": ("List measured synthetic probes awaiting compiler machine verification.", {
        "type": "object", "properties": {"toolchain": {"type": "string"}, "limit": {"type": "integer"}},
    }),
    "list_workers": ("List live air-gapped compiler verification farm nodes, registered toolchains, and recent checks.", GENERIC),
    "list_c2_passes": ("Which Visual C++ backend (c2.dll) pass causes an effect. Without arguments: a short index. With claim_id: summary, .obj units, and entry points in the claim's own compiler, with what a differently named one does. With pass_id: the 2012 x64 entry points, the versions that have them, and what takes their place in other versions.", {
        "type": "object",
        "properties": {
            "claim_id": {"type": "string", "description": "Optional claim ID (e.g. L0001) to inspect its matching c2.dll backend passes"},
            "pass_id": {"type": "string", "description": "Optional pass slug (e.g. regalloc-ncolor, eh-unwind, question-cmov)"},
        },
    }),
    "list_compiler_passes": ("Which backend pass causes an effect, for MSVC, Xbox 360 MSVC, CodeWarrior PPC, SGI IDO, agbcc, and GCC/LLVM. Without arguments: a short index; filter by family. With claim_id or pass_id: details.", {
        "type": "object",
        "properties": {
            "family": {"type": "string", "description": "Optional compiler family filter: msvc, xenon, mwcc, ido, agbcc, gcc-llvm"},
            "claim_id": {"type": "string", "description": "Optional claim ID (e.g. L0012) to inspect its matching backend compiler passes"},
            "pass_id": {"type": "string", "description": "Optional pass slug (e.g. mwcc-fmadd-fp, ido-cfe-promote, agbcc-thumb-ext, gcc-llvm-ifcvt)"},
        },
    }),
}


def _rpc(id_: Any, result: Any = None, error: dict[str, Any] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    return msg


_DETAIL = {"type": "string", "enum": ["short", "full"], "description": "short (default) or full for every stored field"}


def _tools_list(read_tools: set[str]) -> list[dict[str, Any]]:
    out = []
    for name in sorted(read_tools):
        desc, schema = TOOL_DOCS.get(name, (f"Read tool {name}", GENERIC))
        if name in compactm.COMPACT_TOOLS:
            schema = {**schema, "properties": {**(schema.get("properties") or {}), "detail": _DETAIL}}
        out.append({"name": name, "description": desc, "inputSchema": schema})
    return out


def handle_rpc_message(
    msg: Any,
    *,
    profile_id: str,
    profile_title: str,
    forbidden_note: str,
    read_tools: set[str],
    executor,
) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _rpc(msg.get("id") if isinstance(msg, dict) else None, error={"code": -32600, "message": "invalid JSON-RPC request"})
    if "id" not in msg:
        return None
    id_ = msg.get("id")
    method = msg["method"]
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return _rpc(id_, error={"code": -32602, "message": "params must be an object"})

    if method == "initialize":
        from . import __version__
        want = params.get("protocolVersion")
        return _rpc(id_, {
            "protocolVersion": want if want in SUPPORTED else PROTOCOL,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": f"odl-{profile_id}", "version": __version__},
            "instructions": (
                f"Read-only access to {profile_title}: compiler-checked rules for matching decompilation. "
                "Stuck on a diff: find_fix(toolchain, symptoms) in plain words, then get_claim(id) for the A/B probe. "
                "New target: brief(target, project). Replies are short; add detail='full' for every field. "
                f"{forbidden_note}"
            ),
        })
    if method == "ping":
        return _rpc(id_, {})
    if method == "tools/list":
        return _rpc(id_, {"tools": _tools_list(read_tools)})
    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments")
        targs = {} if targs is None else targs
        if not isinstance(tname, str) or tname not in read_tools or not isinstance(targs, dict):
            return _rpc(id_, error={"code": -32602, "message": f"unknown or non-read tool {tname!r}"})
        full = str(targs.get("detail") or "").strip().lower() == "full"
        targs = targs if full else compactm.with_default_limit(tname, targs)
        status, obj = executor(tname, targs)
        if status == 200:
            obj = {"ok": True, **compactm.compact(tname, targs, obj)}
        return _rpc(id_, {
            "content": [{"type": "text", "text": json.dumps(obj, ensure_ascii=False, separators=(",", ":"))}],
            "isError": status != 200,
        })
    return _rpc(id_, error={"code": -32601, "message": f"method {method!r} not found"})
