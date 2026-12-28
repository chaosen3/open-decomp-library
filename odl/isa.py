"""Declarative ISA & compiler profile packs: loading, inheritance, and text inference.

ISA packs live as JSON files under `profiles/isa/` (or any user-supplied directory).
Each pack may `extends` a parent pack (typically `base`), adding architecture-specific
symptoms, patterns, keyword rules, and local assembly grammar hints without modifying core code.
"""
from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
from typing import Any

from . import datadir

W_TITLE = 3.0
W_TAG = 2.5
W_BODY = 1.0
W_FIX = 1.5
BODY_CAP = 2.0
MAX_INFERRED = 3
MIN_INFERRED_SCORE = 1.0

DEFAULT_ISA_DIR = datadir.data_path("profiles", "isa")


@dataclasses.dataclass(frozen=True)
class VocabEntry:
    id: str
    help: str
    title_res: tuple[re.Pattern[str], ...]
    body_res: tuple[re.Pattern[str], ...]


@dataclasses.dataclass(frozen=True)
class AsmGrammar:
    registers: re.Pattern[str]
    frame_ops: re.Pattern[str]
    fp_setup: re.Pattern[str]
    store_ops: re.Pattern[str]
    load_ops: re.Pattern[str]
    branch_cond: re.Pattern[str]
    branch_uncond: re.Pattern[str]
    call_ops: re.Pattern[str]
    ret_ops: re.Pattern[str]
    const_load: re.Pattern[str]
    stack_slot: re.Pattern[str]
    extra_detectors: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class IsaPack:
    id: str
    arch: str
    description: str
    chain: tuple[str, ...]
    symptoms: tuple[VocabEntry, ...]
    patterns: tuple[VocabEntry, ...]
    asm: AsmGrammar

    @property
    def symptom_ids(self) -> tuple[str, ...]:
        return tuple(e.id for e in self.symptoms)

    @property
    def pattern_ids(self) -> tuple[str, ...]:
        return tuple(e.id for e in self.patterns)

    def symptom_help(self, sym_id: str) -> str:
        for e in self.symptoms:
            if e.id == sym_id:
                return e.help
        return ""

    def pattern_help(self, pat_id: str) -> str:
        for e in self.patterns:
            if e.id == pat_id:
                return e.help
        return ""


def _compile_list(items: list[str] | None) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.I) for p in (items or []))


def _merge_vocab(parent: list[dict[str, Any]], child: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for entry in parent:
        eid = entry["id"]
        by_id[eid] = dict(entry)
        order.append(eid)
    for entry in child:
        eid = entry["id"]
        if eid in by_id:
            merged = dict(by_id[eid])
            merged["help"] = entry.get("help") or merged.get("help", "")
            merged["title_keywords"] = list(merged.get("title_keywords", [])) + list(entry.get("title_keywords", []))
            merged["body_keywords"] = list(merged.get("body_keywords", [])) + list(entry.get("body_keywords", []))
            by_id[eid] = merged
        else:
            by_id[eid] = dict(entry)
            order.append(eid)
    return [by_id[k] for k in order]


def _load_raw(pack_id: str, search_dirs: list[pathlib.Path]) -> dict[str, Any]:
    for d in search_dirs:
        p = d / f"{pack_id}.json"
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
    # Allow passing a direct path to a custom pack JSON
    direct = pathlib.Path(pack_id)
    if direct.is_file():
        return json.loads(direct.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"ISA pack {pack_id!r} not found in {[str(d) for d in search_dirs]}")


def list_packs(extra_dirs: list[str | pathlib.Path] | None = None) -> list[str]:
    dirs = [pathlib.Path(d) for d in (extra_dirs or [])] + [DEFAULT_ISA_DIR]
    seen: dict[str, None] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            seen.setdefault(p.stem, None)
    return list(seen.keys())


def load_pack(pack_id: str, extra_dirs: list[str | pathlib.Path] | None = None) -> IsaPack:
    """Load an ISA pack and recursively merge its `extends` parent chain."""
    dirs = [pathlib.Path(d) for d in (extra_dirs or [])] + [DEFAULT_ISA_DIR]
    env_dir = os.environ.get("ODL_ISA_DIR", "").strip()
    if env_dir:
        dirs.insert(0, pathlib.Path(env_dir))

    chain_raw: list[dict[str, Any]] = []
    visited: set[str] = set()
    cur = pack_id
    while cur:
        raw = _load_raw(cur, dirs)
        rid = raw.get("id") or cur
        if rid in visited:
            raise ValueError(f"Circular ISA pack inheritance at {rid!r}")
        visited.add(rid)
        chain_raw.append(raw)
        cur = raw.get("extends") or ""

    chain_raw.reverse()  # root -> leaf
    symptoms_raw: list[dict[str, Any]] = []
    patterns_raw: list[dict[str, Any]] = []
    asm_raw: dict[str, Any] = {}
    detectors: list[str] = []

    for layer in chain_raw:
        symptoms_raw = _merge_vocab(symptoms_raw, layer.get("symptoms") or [])
        patterns_raw = _merge_vocab(patterns_raw, layer.get("patterns") or [])
        layer_asm = layer.get("asm") or {}
        for k, v in layer_asm.items():
            if k == "extra_detectors":
                for det in v or []:
                    if det not in detectors:
                        detectors.append(det)
            elif v:
                asm_raw[k] = v

    leaf = chain_raw[-1]
    symptoms = tuple(
        VocabEntry(
            id=e["id"],
            help=e.get("help", ""),
            title_res=_compile_list(e.get("title_keywords")),
            body_res=_compile_list(e.get("body_keywords")),
        )
        for e in symptoms_raw
    )
    patterns = tuple(
        VocabEntry(
            id=e["id"],
            help=e.get("help", ""),
            title_res=_compile_list(e.get("title_keywords")),
            body_res=_compile_list(e.get("body_keywords")),
        )
        for e in patterns_raw
    )
    asm = AsmGrammar(
        registers=re.compile(asm_raw.get("registers", r"\br\d+\b"), re.I),
        frame_ops=re.compile(asm_raw.get("frame_ops", r"^$"), re.I),
        fp_setup=re.compile(asm_raw.get("fp_setup", r"^$"), re.I),
        store_ops=re.compile(asm_raw.get("store_ops", r"^$"), re.I),
        load_ops=re.compile(asm_raw.get("load_ops", r"^$"), re.I),
        branch_cond=re.compile(asm_raw.get("branch_cond", r"^$"), re.I),
        branch_uncond=re.compile(asm_raw.get("branch_uncond", r"^$"), re.I),
        call_ops=re.compile(asm_raw.get("call_ops", r"^call\b"), re.I),
        ret_ops=re.compile(asm_raw.get("ret_ops", r"^ret\b"), re.I),
        const_load=re.compile(asm_raw.get("const_load", r"^$"), re.I),
        stack_slot=re.compile(asm_raw.get("stack_slot", r"^$"), re.I),
        extra_detectors=tuple(detectors),
    )
    return IsaPack(
        id=leaf.get("id") or pack_id,
        arch=leaf.get("arch", "any"),
        description=leaf.get("description", ""),
        chain=tuple(layer.get("id", "?") for layer in chain_raw),
        symptoms=symptoms,
        patterns=patterns,
        asm=asm,
    )


def _infer_scores(entries: tuple[VocabEntry, ...], title: str, tags: list[str] | None,
                  body: str = "", fix: str = "") -> dict[str, float]:
    title_s = title or ""
    tags_s = " ".join(tags or [])
    body_s = (body or "")[:20000]
    fix_s = fix or ""
    scores: dict[str, float] = {}
    order = {e.id: i for i, e in enumerate(entries)}
    for e in entries:
        sc = W_TITLE * min(2, sum(1 for r in e.title_res if r.search(title_s)))
        sc += W_TAG * min(2, sum(1 for r in e.title_res if r.search(tags_s)))
        extra = 0.0
        for r in e.body_res:
            n = len(r.findall(body_s))
            if n:
                extra += W_BODY + 0.25 * min(n - 1, 2)
            if r.search(fix_s):
                extra += W_FIX
        sc += min(extra, BODY_CAP)
        if sc >= MIN_INFERRED_SCORE:
            scores[e.id] = round(sc, 3)
    top = sorted(scores, key=lambda k: (-scores[k], order[k]))[:MAX_INFERRED]
    return {k: scores[k] for k in top}


def infer_symptom_scores(pack: IsaPack, title: str, tags: list[str] | None = None,
                         body: str = "", fix: str = "") -> dict[str, float]:
    return _infer_scores(pack.symptoms, title, tags, body, fix)


def infer_pattern_scores(pack: IsaPack, title: str, tags: list[str] | None = None,
                         body: str = "", fix: str = "") -> dict[str, float]:
    return _infer_scores(pack.patterns, title, tags, body, fix)
