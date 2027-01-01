"""OpenAPI 3.1.0 specification generator for The Open Decompilation Library (`GET /openapi.json`)."""
from __future__ import annotations

from typing import Any

from . import __version__, mcp as mcpm


def build_openapi_spec(base_url: str = "https://odl.hashemlabs.com") -> dict[str, Any]:
    """Return a clean-room OpenAPI 3.1.0 schema covering ODL's public REST, Playground, Facts, and MCP endpoints."""
    base = (base_url or "https://odl.hashemlabs.com").rstrip("/")
    read_get_paths: dict[str, Any] = {
        "/healthz": {
            "get": {
                "summary": "Liveness & verified claim count health check",
                "tags": ["System"],
                "responses": {"200": {"description": "Library health status JSON"}},
            }
        },
        "/openapi.json": {
            "get": {
                "summary": "Machine-readable OpenAPI 3.1.0 specification",
                "tags": ["System"],
                "responses": {"200": {"description": "OpenAPI 3.1.0 JSON document"}},
            }
        },
        "/export/bundle.json": {
            "get": {
                "summary": "Clean-room sync bundle (sections, claims, withdrawn claims, cross-check results, roadmaps) for self-hosted mirrors (`odl sync`)",
                "description": "Send the ETag of the last answer as If-None-Match to get a 304 while nothing has changed. "
                               "The answer is gzipped for a client whose Accept-Encoding allows it.",
                "tags": ["Sync"],
                "parameters": [
                    {"name": "If-None-Match", "in": "header", "schema": {"type": "string"}},
                ],
                "responses": {
                    "200": {
                        "description": "odl.bundle.v1 JSON",
                        "headers": {
                            "ETag": {"description": "Changes only with the content (`exported_at` aside)", "schema": {"type": "string"}},
                            "Content-Encoding": {"description": "gzip, when the client accepts it", "schema": {"type": "string"}},
                            "Vary": {"description": "Accept-Encoding", "schema": {"type": "string"}},
                        },
                    },
                    "304": {"description": "Not changed since the ETag in If-None-Match; no body"},
                    "503": {"description": "Busy; try again after Retry-After seconds"},
                },
            }
        },
        "/api/v1/workers": {
            "get": {
                "summary": "Live air-gapped compiler verification farm nodes and 26 registered compilers",
                "tags": ["Compiler Farm"],
                "responses": {"200": {"description": "Active workers and online toolchain availability"}},
            }
        },
        "/api/v1/passes": {
            "get": {
                "summary": "Multi-Compiler Backend Pass Atlas (6 backends, 37 passes linked to verified claims)",
                "tags": ["Compiler Passes"],
                "parameters": [
                    {"name": "family", "in": "query", "schema": {"type": "string", "enum": ["msvc", "xenon", "mwcc", "ido", "agbcc", "gcc-llvm"]}},
                    {"name": "pass_id", "in": "query", "schema": {"type": "string"}},
                ],
                "responses": {"200": {"description": "Pass atlas JSON"}},
            }
        },
        "/api/v1/c2_passes": {
            "get": {
                "summary": "Visual C++ c2.dll backend pass index linked to MS-PDB entry points, with the versions that have each one",
                "tags": ["Compiler Passes"],
                "responses": {"200": {"description": "c2.dll pass index JSON"}},
            }
        },
        "/api/v1/playground_presets": {
            "get": {
                "summary": "Clean-room A/B presets, Multi-Compiler Matrix sweeps, and Flag Bisector switch groups",
                "tags": ["Playground"],
                "responses": {"200": {"description": "Presets & online compiler list"}},
            }
        },
        "/api/v1/playground_compile": {
            "post": {
                "summary": "Submit a clean-room A/B snippet (<= 4 KB) to the air-gapped 26-compiler sandbox",
                "tags": ["Playground"],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["toolchain", "source_a", "flags"],
                                "properties": {
                                    "toolchain": {"type": "string", "example": "x64/msvc-17.00"},
                                    "symbol": {"type": "string", "default": "probe_fn"},
                                    "lang": {"type": "string", "enum": ["", "c", "cpp"]},
                                    "flags": {"type": "string", "example": "/O2 /GS- /fp:fast"},
                                    "flags_b": {"type": "string", "example": "/O2 /GS- /fp:precise"},
                                    "source_a": {"type": "string"},
                                    "source_b": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "Queued, cached, or completed playground job"}},
            }
        },
        "/api/v1/playground_job/{id}": {
            "get": {
                "summary": "Poll status and extracted A/B assembly of a playground compile job",
                "tags": ["Playground"],
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "Playground job result JSON"}},
            }
        },
        "/api/v1/playground_matrix": {
            "post": {
                "summary": "Fan out 2-8 clean-room compiler/flag cells for Matrix comparison or zero-leak bisection",
                "tags": ["Playground"],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["source", "cells"],
                                "properties": {
                                    "title": {"type": "string"},
                                    "symbol": {"type": "string", "default": "probe_fn"},
                                    "lang": {"type": "string"},
                                    "source": {"type": "string"},
                                    "cells": {
                                        "type": "array",
                                        "minItems": 2,
                                        "maxItems": 8,
                                        "items": {
                                            "type": "object",
                                            "required": ["toolchain", "flags"],
                                            "properties": {
                                                "label": {"type": "string"},
                                                "toolchain": {"type": "string"},
                                                "flags": {"type": "string"},
                                            },
                                        },
                                    },
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "Matrix run with equivalence groups and transitions"}},
            }
        },
        "/api/v1/playground_matrix/{id}": {
            "get": {
                "summary": "Poll status and equivalence groups of a Multi-Compiler Matrix run",
                "tags": ["Playground"],
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "Matrix state JSON"}},
            }
        },
        "/api/v1/facts/twins": {
            "get": {
                "summary": "Cross-Project Middleware & Console Twin Matcher across all mounted read-only symbol DBs",
                "tags": ["Symbol Atlas"],
                "parameters": [
                    {"name": "q", "in": "query", "required": True, "schema": {"type": "string", "example": "NiNode"}},
                    {"name": "min", "in": "query", "schema": {"type": "integer", "default": 2}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 40}},
                ],
                "responses": {"200": {"description": "Aligned cross-project twin hits"}},
            }
        },
        "/api/v1/facts/type_diff": {
            "get": {
                "summary": "Cross-Game C++ Struct/Class/Enum Layout Diff (size, bases, offset shifts)",
                "tags": ["Symbol Atlas"],
                "parameters": [
                    {"name": "name", "in": "query", "required": True, "schema": {"type": "string", "example": "TESForm"}},
                    {"name": "flatten", "in": "query", "schema": {"type": "boolean", "default": False}},
                ],
                "responses": {"200": {"description": "Cross-game struct layout diff JSON"}},
            }
        },
        "/api/v1/facts/header": {
            "get": {
                "summary": "Generate a clean-room C++ skeleton header with padding gaps and static_assert(sizeof/offsetof)",
                "tags": ["Symbol Atlas"],
                "parameters": [
                    {"name": "name", "in": "query", "required": True, "schema": {"type": "string", "example": "NiNode"}},
                    {"name": "project", "in": "query", "schema": {"type": "string", "example": "fnv-x360"}},
                    {"name": "flatten", "in": "query", "schema": {"type": "boolean", "default": True}},
                    {"name": "raw", "in": "query", "schema": {"type": "boolean", "default": False}},
                ],
                "responses": {"200": {"description": "Generated C++ header JSON (or text/plain when raw=1)"}},
            }
        },
        "/api/v1/telemetry": {
            "get": {
                "summary": "Anonymised MCP & API agent query telemetry (tool usage, hit rate, and top 0-hit probe/layout gaps)",
                "tags": ["Farm & Passes"],
                "parameters": [
                    {"name": "days", "in": "query", "schema": {"type": "integer", "default": 14}},
                ],
                "responses": {"200": {"description": "Anonymised query telemetry summary JSON"}},
            }
        },
        "/mcp": {
            "post": {
                "summary": "Stateless Streamable HTTP MCP (JSON-RPC 2.0) server for AI coding agents",
                "tags": ["MCP"],
                "description": "Supports `initialize`, `ping`, `tools/list`, and `tools/call` across all read-only tools. Zero API key required on public commons.",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["jsonrpc", "id", "method"],
                                "properties": {
                                    "jsonrpc": {"type": "string", "const": "2.0"},
                                    "id": {"type": ["integer", "string"]},
                                    "method": {"type": "string", "enum": ["initialize", "ping", "tools/list", "tools/call"]},
                                    "params": {"type": "object"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "JSON-RPC 2.0 response"}},
            }
        },
    }

    # Add POST /api/v1/<tool> read & write tool endpoints directly from canonical MCP TOOL_DOCS
    for tname, (desc, schema) in sorted(mcpm.TOOL_DOCS.items()):
        read_get_paths[f"/api/v1/{tname}"] = {
            "post": {
                "summary": desc,
                "tags": ["Read Tools"],
                "requestBody": {"content": {"application/json": {"schema": schema}}},
                "responses": {"200": {"description": f"Result of {tname}"}},
            }
        }
    # The one read tool about the caller, so it needs a key on public shelves too
    read_get_paths["/api/v1/my_records"]["post"]["security"] = [{"BearerAuth": []}]

    for wtool, wdesc in (
        ("post_claim", "Post a new clean-room compiler quirk claim (requires Bearer API key + model & harness)."),
        ("applied", "Record whether a claim helped match a function (verdict: MATCH | closer | no effect)."),
        ("record_match", "Record a verified clean-room match summary linked to contributing claim IDs."),
        ("withdraw_applied", "Withdraw your own applied record, by claim id and target or by record_id (admins: anyone's)."),
        ("withdraw_match", "Withdraw your own match record by record_id (admins: anyone's)."),
        ("tried", "Record a words-only dead-end attempt for a target so agents do not repeat it."),
        ("confirm", "Confirm another contributor's claim with an independent reproduction."),
        ("post_cross_check", "Record how a claim's probe behaves on a compiler other than its own (checker key or admin; never changes the claim)."),
        ("challenge", "Challenge a claim with counter-evidence or narrowed scope."),
        ("resolve_challenge", "Close a challenge: the challenger or an admin as amended (the claim was corrected) or dismissed, an admin as upheld (retires the claim)."),
        ("amend_claim", "Author or admin: correct a claim's title, body, fix, symptoms, patterns, sections or probe, with a reason."),
    ):
        read_get_paths[f"/api/v1/{wtool}"] = {
            "post": {
                "summary": wdesc,
                "tags": ["Write Tools (Bearer Auth)"],
                "security": [{"BearerAuth": []}],
                "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}},
                "responses": {
                    "200": {"description": f"Write result of {wtool}"},
                    "401": {"description": "Missing or invalid Bearer API key"},
                },
            }
        }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "The Open Decompilation Library (ODL) API",
            "version": __version__,
            "description": (
                "Clean-room, zero-leak REST & Streamable HTTP MCP API for compiler-verified matching decompilation "
                "quirks, air-gapped 26-compiler A/B & Matrix execution, backend pass attribution, cross-project "
                "symbol twins, and PDB TPI struct layout diffs & C++ header generation. "
                "Never send copyrighted game binary bytes, disassembly listings, or secrets."
            ),
            "license": {"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
        },
        "servers": [{"url": base, "description": "Active ODL instance"}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Scoped API key minted at /keys (required for write endpoints only; public reads need no key).",
                }
            }
        },
        "paths": read_get_paths,
    }
