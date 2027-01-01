"""Project & Commons Profile loader (stdlib only).

A profile configures a Library instance (either Layer 1 Public Commons or a Layer 3 Project Shelf)
with its sections, ISA packs, accepted flag variants, clean-room policy, and adversarial review rubric.
"""
from __future__ import annotations

import dataclasses
import json
import pathlib
import re
from typing import Any

from . import datadir, isa as isam

DEFAULT_PROJECTS_DIR = datadir.data_path("profiles", "projects")


@dataclasses.dataclass(frozen=True)
class ProjectProfile:
    id: str
    title: str
    subtitle: str
    mode: str                                  # 'commons' | 'project'
    public_read: bool
    default_isa: str
    isa_packs: tuple[str, ...]
    inherits_sections: tuple[str, ...]
    oracles: tuple[str, ...]
    sections: tuple[dict[str, Any], ...]
    flag_variants: dict[str, Any]
    policy: dict[str, Any]
    rubric: dict[str, Any]
    upstream_repo: str = ""
    source_status: str = ""

    def load_default_isa(self) -> isam.IsaPack:
        return isam.load_pack(self.default_isa)

    def all_symptom_ids(self) -> set[str]:
        out: set[str] = set()
        for pid in self.isa_packs:
            out.update(isam.load_pack(pid).symptom_ids)
        return out

    def all_pattern_ids(self) -> set[str]:
        out: set[str] = set()
        for pid in self.isa_packs:
            out.update(isam.load_pack(pid).pattern_ids)
        return out

    def suggest_toolchain(self, unit_name: str = "") -> str:
        low = (unit_name or "").lower()
        mapping = (self.flag_variants or {}).get("unit_toolchains") or {}
        for needle, tc in mapping.items():
            if needle != "game" and needle.lower() in low:
                return str(tc)
        if "game" in mapping:
            return str(mapping["game"])
        for sec in self.sections:
            if sec.get("kind") == "toolchain" and sec.get("version"):
                return str(sec["slug"])
        return ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "subtitle": self.subtitle,
            "mode": self.mode,
            "public_read": self.public_read,
            "default_isa": self.default_isa,
            "isa_packs": list(self.isa_packs),
            "inherits_sections": list(self.inherits_sections),
            "oracles": list(self.oracles),
            "upstream_repo": self.upstream_repo,
            "source_status": self.source_status,
            "flag_variants": self.flag_variants,
            "policy": self.policy,
            "rubric": self.rubric,
        }


def list_profiles(extra_dirs: list[str | pathlib.Path] | None = None) -> list[str]:
    dirs = [pathlib.Path(d) for d in (extra_dirs or [])] + [DEFAULT_PROJECTS_DIR]
    seen: dict[str, None] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            seen.setdefault(p.stem, None)
    return list(seen.keys())


_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


def load_profile(name_or_path: str, extra_dirs: list[str | pathlib.Path] | None = None, *, paths: bool = True) -> ProjectProfile:
    """The profile called `name_or_path`, or, for the command line, the profile file at that path.

    `paths=False` is for a name that a visitor sent: it is only ever looked up among the profiles, never opened as a file."""
    if not paths and not _PROFILE_NAME.match(name_or_path or ""):
        raise FileNotFoundError(f"Profile {str(name_or_path)[:80]!r} not found")
    dirs = [pathlib.Path(d) for d in (extra_dirs or [])] + [DEFAULT_PROJECTS_DIR]
    raw: dict[str, Any] | None = None
    for d in dirs:
        p = d / f"{name_or_path}.json"
        if p.is_file():
            raw = json.loads(p.read_text(encoding="utf-8"))
            break
    if raw is None and paths:
        direct = pathlib.Path(name_or_path)
        if direct.is_file():
            raw = json.loads(direct.read_text(encoding="utf-8"))
    if raw is None:
        raise FileNotFoundError(f"Profile {name_or_path!r} not found (available: {list_profiles(extra_dirs)})")

    return ProjectProfile(
        id=raw["id"],
        title=raw.get("title", raw["id"]),
        subtitle=raw.get("subtitle", ""),
        mode=raw.get("mode", "project"),
        public_read=bool(raw.get("public_read", False)),
        default_isa=raw.get("default_isa", "x64-msvc"),
        isa_packs=tuple(raw.get("isa_packs") or [raw.get("default_isa", "x64-msvc")]),
        inherits_sections=tuple(raw.get("inherits_sections") or ()),
        oracles=tuple(raw.get("oracles") or ("asm-contrast", "byte-match")),
        sections=tuple(raw.get("sections") or ()),
        flag_variants=dict(raw.get("flag_variants") or {}),
        policy=dict(raw.get("policy") or {}),
        rubric=dict(raw.get("rubric") or {}),
        upstream_repo=str(raw.get("upstream_repo") or ""),
        source_status=str(raw.get("source_status") or ""),
    )
