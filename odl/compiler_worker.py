"""Air-gapped offline synthetic compiler worker (`odl checker-worker`).

SECURITY INVARIANT: This module contains ZERO network code (no socket, http, or urllib imports)
and holds ZERO API keys or database access. It is designed to run inside a container with
`network_mode: none`, `read_only: true`, `cap_drop: ALL`, `mem_limit`, and `pids_limit`,
communicating exclusively via JSON job files in a shared `/spool` directory with `odl-relay`.

Supports multiple concurrent offline workers via `--worker-id <name>` (e.g. `linux` and `win`),
each owning `/spool/workers/<id>/{capabilities.json,inbox/,outbox/}` with zero lock contention.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import time
from typing import Any

from . import probe as probem, toolchains as tcm

MAX_JOB_BYTES = 64 * 1024
_SAFE_JOB_ID = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_SAFE_WORKER_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def worker_root(spool_dir: str | pathlib.Path, worker_id: str = "") -> pathlib.Path:
    base = pathlib.Path(spool_dir)
    wid = (worker_id or "").strip().lower()
    if not wid:
        return base
    if not _SAFE_WORKER_ID.match(wid):
        raise ValueError(f"invalid worker_id {worker_id!r}")
    return base / "workers" / wid


def _atomic_write_json(dest: pathlib.Path, obj: dict[str, Any]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8", newline="\n")
    os.replace(tmp, dest)


def write_capabilities(
    spool_dir: str | pathlib.Path,
    registry: dict[str, tcm.Toolchain],
    *,
    worker_id: str = "",
) -> dict[str, Any]:
    """Advertise discovered local toolchains & aliases to the network relay without exposing paths."""
    root = worker_root(spool_dir, worker_id)
    (root / "inbox").mkdir(parents=True, exist_ok=True)
    (root / "outbox").mkdir(parents=True, exist_ok=True)
    caps = {
        "worker_id": (worker_id or "").strip().lower(),
        "updated_at": int(time.time()),
        "toolchains": {
            tid: {
                "id": tc.id,
                "driver": tc.driver,
                "arch": tc.arch,
                "version": tc.version,
                "aliases": list(tc.aliases),
            }
            for tid, tc in sorted(tcm.shareable(registry).items())
        },
    }
    _atomic_write_json(root / "capabilities.json", caps)
    return caps


def process_one_job(job_path: pathlib.Path, outbox: pathlib.Path, registry: dict[str, tcm.Toolchain]) -> dict[str, Any]:
    """Execute one air-gapped probe job from `inbox/` and write its sanitized result to `outbox/`."""
    registry = tcm.shareable(registry)
    job_id = job_path.stem
    if job_path.is_symlink() or not _SAFE_JOB_ID.match(job_id):
        job_path.unlink(missing_ok=True)
        return {"ok": False, "error": "invalid job filename"}
    try:
        raw_bytes = job_path.read_bytes()
        if len(raw_bytes) > MAX_JOB_BYTES:
            raise ValueError(f"job exceeds {MAX_JOB_BYTES} bytes")
        job = json.loads(raw_bytes.decode("utf-8"))
        if job.get("kind") == "playground":
            pr = job.get("probe") or {}
            res = probem.compile_ab_preview(pr, registry)
            result = {"job_id": job_id, "kind": "playground", **res}
        else:
            doc = job["doc"]
            claim_id = str(job.get("claim_id") or doc.get("id") or "")
            run = probem.verify_probe(doc, registry)
            tc = tcm.resolve_toolchain(str((doc.get("probe") or {}).get("toolchain") or ""), registry)
            passed_checks = sum(1 for c in run.checks if c.passed)
            result = {
                "job_id": job_id,
                "claim_id": claim_id,
                "ok": bool(run.ok),
                "toolchain": tc.id if tc else run.toolchain,
                "driver": tc.driver if tc else "",
                "compiler_version": run.compiler_version,
                "a_instructions": len(run.a_instructions),
                "b_instructions": len(run.b_instructions),
                "asm_differs": bool(run.asm_differs),
                "checks_passed": passed_checks,
                "checks_total": len(run.checks),
                "tells_apart": bool(run.tells_apart),
                "error": (run.error or "")[:400],
                "not_measured": run.not_measured[:400],
            }
    except Exception as e:
        result = {
            "job_id": job_id,
            "claim_id": "",
            "ok": False,
            "toolchain": "",
            "driver": "",
            "compiler_version": "",
            "a_instructions": 0,
            "b_instructions": 0,
            "asm_differs": False,
            "checks_passed": 0,
            "checks_total": 0,
            "error": str(e)[:400],
        }
    finally:
        job_path.unlink(missing_ok=True)

    _atomic_write_json(outbox / f"{job_id}.json", result)
    return result


def run_worker_once(
    spool_dir: str | pathlib.Path,
    registry: dict[str, tcm.Toolchain],
    *,
    worker_id: str = "",
    out=print,
) -> int:
    """Process all currently queued inbox jobs once and return the number processed."""
    root = worker_root(spool_dir, worker_id)
    inbox = root / "inbox"
    outbox = root / "outbox"
    inbox.mkdir(parents=True, exist_ok=True)
    outbox.mkdir(parents=True, exist_ok=True)

    jobs = sorted(
        (p for p in inbox.glob("*.json") if not p.name.startswith(".")),
        key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
    )
    done = 0
    for jp in jobs:
        if not jp.exists():
            continue
        res = process_one_job(jp, outbox, registry)
        done += 1
        tag = "PASS" if res.get("ok") else "NOT MEASURED" if res.get("not_measured") else "FAIL"
        if res.get("kind") == "playground":
            out(
                f"PLAY  {jp.stem} [{res.get('toolchain')} {res.get('compiler_version')}] "
                f"-> {tag} (A={res.get('a_count', 0)} B={res.get('b_count', 0)} {res.get('elapsed_ms', 0)}ms)",
                flush=True,
            )
        else:
            out(
                f"WORK  {res.get('claim_id') or jp.stem} [{res.get('toolchain')} {res.get('compiler_version')}] "
                f"-> {tag} ({res.get('checks_passed')}/{res.get('checks_total')})",
                flush=True,
            )
    return done


def run_worker_loop(
    spool_dir: str | pathlib.Path,
    registry: dict[str, tcm.Toolchain] | None = None,
    *,
    worker_id: str = "",
    toolchains_config: str = "",
    poll_interval: float = 0.75,
    out=print,
) -> None:
    """Continuously run air-gapped compiler verification from inbox -> outbox (re-discovers if config appears later)."""
    reg = dict(registry) if registry is not None else tcm.discover_toolchains(config_path=toolchains_config or None)
    caps = write_capabilities(spool_dir, reg, worker_id=worker_id)
    tag = f"[{worker_id}] " if worker_id else ""
    out(f"{tag}offline compiler worker ready: {sorted(caps['toolchains'])} (zero network)", flush=True)
    last_cap = time.time()
    while True:
        try:
            if not reg and toolchains_config and pathlib.Path(toolchains_config).is_file():
                reg = tcm.discover_toolchains(config_path=toolchains_config)
                caps = write_capabilities(spool_dir, reg, worker_id=worker_id)
                out(f"{tag}discovered private toolchains: {sorted(caps['toolchains'])}", flush=True)
                last_cap = time.time()
            if reg:
                run_worker_once(spool_dir, reg, worker_id=worker_id, out=out)
            if time.time() - last_cap > 300:
                if toolchains_config and pathlib.Path(toolchains_config).is_file():
                    reg = tcm.discover_toolchains(config_path=toolchains_config)
                write_capabilities(spool_dir, reg, worker_id=worker_id)
                last_cap = time.time()
        except Exception as e:
            out(f"{tag}worker error: {e}", flush=True)
        time.sleep(max(0.25, poll_interval))
