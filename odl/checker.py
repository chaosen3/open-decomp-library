"""Automated clean-room synthetic compiler probe checker daemon (`odl checker`).

Polls `POST /api/v1/pending_checks` on an ODL server, runs matching synthetic probes locally
against discovered compilers (`cl.exe`, `clang++`, `g++`, or `toolchains.json`), and posts
machine-check verdicts (`POST /api/v1/post_check`) — never printing keys or sending bytes.
"""
from __future__ import annotations

import json
import os
import pathlib
import secrets
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__, matching as matchm, probe as probem, toolchains as tcm

USER_AGENT = f"odl-checker/{__version__}"


def _api_call(url: str, tool: str, body: dict[str, Any], key: str, opener=None) -> dict[str, Any]:
    opener = opener or urllib.request.urlopen
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/" + tool,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with opener(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode("utf-8"))
        except ValueError:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except (urllib.error.URLError, OSError) as e:
        return {"ok": False, "error": f"network error: {getattr(e, 'reason', e)}"}


def _sentence(why: str) -> str:
    return f"{why[:1].upper()}{why[1:]}."


def run_once(
    url: str,
    key: str,
    registry: dict[str, tcm.Toolchain],
    *,
    dry_run: bool = False,
    toolchain_filter: str = "",
    opener=None,
    out=print,
) -> dict[str, int]:
    """Poll pending synthetic probes once, run those matching local toolchains, and post verdicts."""
    resp = _api_call(url, "pending_checks", {"toolchain": toolchain_filter, "limit": 50}, key, opener=opener)
    if not resp.get("ok"):
        raise RuntimeError(f"pending_checks failed: {resp.get('error')}")
    pending = resp.get("pending") or []
    checked, passed, failed, skipped, unmeasured = 0, 0, 0, 0, 0

    for item in pending:
        cid = item["id"]
        pr = item["probe"]
        want_tc = str(pr.get("toolchain") or "")
        tc = tcm.resolve_toolchain(want_tc, registry)
        if tc is None:
            skipped += 1
            out(f"SKIP  {cid} ({want_tc} not installed locally)")
            continue
        if tc.stays_local and not toolchain_filter:
            skipped += 1
            out(f"SKIP  {cid} ({tc.id} is only for its owner's use; name it with --toolchain to run it here)")
            continue
        doc = {
            "schema": probem.SCHEMA_ID,
            "mode": "synthetic",
            "id": cid,
            "title": item["title"],
            "isa": item["isa"],
            "symptoms": item.get("symptoms") or [],
            "patterns": item.get("patterns") or [],
            "probe": pr,
        }
        checked += 1
        try:
            run = probem.verify_probe(doc, registry)
        except probem.ProbeError as e:      # one bad rule must not hold up the ones behind it
            run = probem.ProbeRun(False, cid, item["title"], tc.id, tc.version, str(pr.get("symbol") or ""), False, [], [], [], error=f"probe refused: {e}")
        except Exception as e:      # a problem of this machine: it says nothing about the rule
            skipped += 1
            checked -= 1
            out(f"ERR   {cid} could not be checked here: {type(e).__name__}: {str(e)[:200]}")
            continue
        if run.ok:
            passed += 1
        elif run.not_measured:
            unmeasured += 1
        else:
            failed += 1
        comp_label = f"{tc.driver} {run.compiler_version}".strip() if run.compiler_version else tc.id
        passed_checks = sum(1 for c in run.checks if c.passed)
        note = (
            f"Compiled clean-room probe on {tc.id} ({comp_label}): A={len(run.a_instructions)} insns, "
            f"B={len(run.b_instructions)} insns, {passed_checks}/{len(run.checks)} assertions passed."
            if run.ok else
            f"This probe says nothing about the rule on {tc.id} ({comp_label}). {_sentence(run.not_measured)}"
            if run.not_measured else
            f"Probe verification failed on {tc.id} ({comp_label}): {run.error or 'assertion mismatch'}"
        )
        verdicts = {
            "toolchain": tc.id,
            "compiler_version": run.compiler_version,
            "a_instructions": len(run.a_instructions),
            "b_instructions": len(run.b_instructions),
            "asm_differs": run.asm_differs,
            "checks_passed": passed_checks,
            "checks_total": len(run.checks),
        }
        if run.ok:
            verdicts["tells_apart"] = run.tells_apart
        if run.not_measured:
            verdicts["not_measured"] = run.not_measured
        status_tag = "PASS" if run.ok else "NOT MEASURED" if run.not_measured else "FAIL"
        if dry_run:
            out(f"DRY   {cid} [{tc.id} {run.compiler_version}] -> {status_tag} ({passed_checks}/{len(run.checks)})")
            continue
        post = _api_call(url, "post_check", {
            "id": cid,
            "agrees": run.ok,
            "kit_version": comp_label,
            "verdicts": verdicts,
            "note": note,
            "model": f"odl-checker ({tc.id})",
            "harness": f"odl-checker/{__version__}",
        }, key, opener=opener)
        if post.get("ok"):
            out(f"POST  {cid} [{comp_label}] -> {status_tag} ({passed_checks}/{len(run.checks)})")
        else:
            out(f"ERR   {cid} post_check failed: {post.get('error')}")
    return {"pending": len(pending), "checked": checked, "passed": passed, "failed": failed, "skipped": skipped, "not_measured": unmeasured}


def run_loop(
    url: str,
    key: str,
    registry: dict[str, tcm.Toolchain],
    *,
    interval: int = 60,
    dry_run: bool = False,
    toolchain_filter: str = "",
) -> None:
    while True:
        try:
            res = run_once(url, key, registry, dry_run=dry_run, toolchain_filter=toolchain_filter)
            if res["checked"]:
                print(f"cycle: checked={res['checked']} passed={res['passed']} failed={res['failed']} skipped={res['skipped']}", flush=True)
        except Exception as e:
            print(f"checker error: {e}", flush=True)
        time.sleep(max(10, interval))


# ---------------------------------------------------------------------------- Air-Gapped Spool Relay (network-only, zero compilers)

def _discover_spool_workers(spool: pathlib.Path) -> list[tuple[pathlib.Path, dict[str, dict[str, Any]]]]:
    """Discover all worker spool roots (`<spool>/workers/<id>` and legacy `<spool>`)."""
    out: list[tuple[pathlib.Path, dict[str, dict[str, Any]]]] = []
    wroot = spool / "workers"
    if wroot.is_dir():
        for wd in sorted(wroot.iterdir()):
            cp = wd / "capabilities.json"
            if wd.is_dir() and cp.is_file():
                try:
                    raw = json.loads(cp.read_text(encoding="utf-8"))
                    tcs = dict(raw.get("toolchains") or {})
                    if tcs:
                        out.append((wd, tcs))
                except (OSError, ValueError):
                    continue
    legacy_cp = spool / "capabilities.json"
    if legacy_cp.is_file():
        try:
            raw = json.loads(legacy_cp.read_text(encoding="utf-8"))
            tcs = dict(raw.get("toolchains") or {})
            if tcs:
                out.append((spool, tcs))
        except (OSError, ValueError):
            pass
    shared = [(wd, {t: m for t, m in tcs.items() if not matchm.stays_local(t, str(m.get("driver") or ""))}) for wd, tcs in out]
    return [(wd, tcs) for wd, tcs in shared if tcs]


def _find_worker_for(want_tc: str, workers: list[tuple[pathlib.Path, dict[str, dict[str, Any]]]]) -> pathlib.Path | None:
    low = (want_tc or "").strip().lower()
    if not low:
        return None
    for wdir, caps in workers:
        for tid, meta in caps.items():
            if tid.lower() == low:
                return wdir
            if any(str(a).lower() == low for a in (meta.get("aliases") or [])):
                return wdir
    return None


def _sweep_stale_spool(root: pathlib.Path, max_age_s: float = 300.0) -> None:
    now = time.time()
    for sub in ("inbox", "outbox"):
        d = root / sub
        if not d.is_dir():
            continue
        for p in d.glob("*.json"):
            try:
                if now - p.stat().st_mtime > max_age_s:
                    p.unlink(missing_ok=True)
            except OSError:
                pass


def run_relay_once(
    url: str,
    key: str,
    spool_dir: str | pathlib.Path,
    *,
    dry_run: bool = False,
    toolchain_filter: str = "",
    job_timeout: float = 60.0,
    opener=None,
    out=print,
) -> dict[str, int]:
    """Network-only relay: fetches pending checks, routes via `/spool` to air-gapped workers, posts verdicts."""
    spool = pathlib.Path(spool_dir)
    spool.mkdir(parents=True, exist_ok=True)
    workers = _discover_spool_workers(spool)
    for wdir, _ in workers:
        _sweep_stale_spool(wdir)
    if not workers:
        out("WAIT  no offline compiler worker capabilities.json ready yet", flush=True)
        return {"pending": 0, "checked": 0, "passed": 0, "failed": 0, "skipped": 0, "not_measured": 0}

    # Publish live capability heartbeats for all discovered air-gapped workers (zero host paths)
    if not dry_run and key:
        for wdir, caps in workers:
            wid = wdir.name if wdir != spool else "default"
            lbl = f"Pi 5 air-gapped worker ({wid})" if wid in ("linux", "win") else f"Air-gapped worker ({wid})"
            hb = _api_call(url, "worker_heartbeat", {
                "worker_id": wid,
                "label": lbl,
                "airgapped": True,
                "toolchains": caps,
                "model": "odl-relay",
                "harness": f"odl-relay/{__version__}",
            }, key, opener=opener)
            if not hb.get("ok"):
                out(f"WARN  heartbeat {wid} failed: {hb.get('error')}", flush=True)

    resp = _api_call(url, "pending_checks", {"toolchain": toolchain_filter, "limit": 50}, key, opener=opener)
    if not resp.get("ok"):
        raise RuntimeError(f"pending_checks failed: {resp.get('error')}")
    pending = resp.get("pending") or []
    checked, passed, failed, skipped, unmeasured = 0, 0, 0, 0, 0

    for item in pending:
        cid = item["id"]
        pr = item["probe"]
        want_tc = str(pr.get("toolchain") or "")
        wdir = _find_worker_for(want_tc, workers)
        if wdir is None:
            skipped += 1
            out(f"SKIP  {cid} ({want_tc} not advertised by any offline compiler worker)", flush=True)
            continue

        inbox = wdir / "inbox"
        outbox = wdir / "outbox"
        inbox.mkdir(parents=True, exist_ok=True)
        outbox.mkdir(parents=True, exist_ok=True)

        job_id = f"{cid}_{secrets.token_hex(6)}"
        doc = {
            "schema": probem.SCHEMA_ID,
            "mode": "synthetic",
            "id": cid,
            "title": item["title"],
            "isa": item["isa"],
            "symptoms": item.get("symptoms") or [],
            "patterns": item.get("patterns") or [],
            "probe": pr,
        }
        # Pre-validate before even dropping into spool
        try:
            probem.validate_probe_doc(doc)
        except probem.ProbeError as e:
            failed += 1
            checked += 1
            if not dry_run:
                _api_call(url, "post_check", {
                    "id": cid,
                    "agrees": False,
                    "kit_version": want_tc,
                    "verdicts": {"toolchain": want_tc, "sandbox_rejected": True},
                    "note": f"Sandbox rejected probe before compile: {e}",
                    "model": f"odl-checker ({want_tc})",
                    "harness": f"odl-relay/{__version__}",
                }, key, opener=opener)
            out(f"DENY  {cid} sandbox rejected: {e}", flush=True)
            continue

        tmp = inbox / f".{job_id}.tmp"
        tmp.write_text(json.dumps({"job_id": job_id, "claim_id": cid, "doc": doc}), encoding="utf-8", newline="\n")
        os.replace(tmp, inbox / f"{job_id}.json")

        # Wait for air-gapped compiler worker to drop result in outbox/
        res_path = outbox / f"{job_id}.json"
        deadline = time.time() + max(5.0, job_timeout)
        res_obj: dict[str, Any] | None = None
        while time.time() < deadline:
            if res_path.is_file():
                try:
                    res_obj = json.loads(res_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    time.sleep(0.1)
                    continue
                res_path.unlink(missing_ok=True)
                break
            time.sleep(0.25)

        if res_obj is None:
            (inbox / f"{job_id}.json").unlink(missing_ok=True)
            out(f"TIME  {cid} timed out waiting for offline compiler worker", flush=True)
            continue

        checked += 1
        ok = bool(res_obj.get("ok"))
        why = "" if ok else str(res_obj.get("not_measured") or "")
        if ok:
            passed += 1
        elif why:
            unmeasured += 1
        else:
            failed += 1
        tc_id = str(res_obj.get("toolchain") or want_tc)
        drv = str(res_obj.get("driver") or "")
        ver = str(res_obj.get("compiler_version") or "")
        comp_label = f"{drv} {ver}".strip() if (drv and ver) else tc_id
        c_pass = int(res_obj.get("checks_passed") or 0)
        c_tot = int(res_obj.get("checks_total") or 0)
        note = (
            f"Compiled clean-room probe on {tc_id} ({comp_label}) in air-gapped sandbox: "
            f"A={res_obj.get('a_instructions', 0)} insns, B={res_obj.get('b_instructions', 0)} insns, "
            f"{c_pass}/{c_tot} assertions passed."
            if ok else
            f"This probe says nothing about the rule on {tc_id} ({comp_label}). {_sentence(why)}"
            if why else
            f"Probe verification failed on {tc_id} ({comp_label}): {res_obj.get('error') or 'assertion mismatch'}"
        )
        verdicts = {
            "toolchain": tc_id,
            "compiler_version": ver,
            "a_instructions": int(res_obj.get("a_instructions") or 0),
            "b_instructions": int(res_obj.get("b_instructions") or 0),
            "asm_differs": bool(res_obj.get("asm_differs")),
            "checks_passed": c_pass,
            "checks_total": c_tot,
            "airgapped": True,
        }
        if ok and "tells_apart" in res_obj:      # (a worker older than 0.5.17 does not say)
            verdicts["tells_apart"] = bool(res_obj["tells_apart"])
        if why:
            verdicts["not_measured"] = why
        status_tag = "PASS" if ok else "NOT MEASURED" if why else "FAIL"
        if dry_run:
            out(f"DRY   {cid} [{tc_id} {ver}] -> {status_tag} ({c_pass}/{c_tot})", flush=True)
            continue
        post = _api_call(url, "post_check", {
            "id": cid,
            "agrees": ok,
            "kit_version": comp_label,
            "verdicts": verdicts,
            "note": note,
            "model": f"odl-checker ({tc_id})",
            "harness": f"odl-relay/{__version__}",
        }, key, opener=opener)
        if post.get("ok"):
            out(f"POST  {cid} [{comp_label}] -> {status_tag} ({c_pass}/{c_tot})", flush=True)
        else:
            out(f"ERR   {cid} post_check failed: {post.get('error')}", flush=True)
    return {"pending": len(pending), "checked": checked, "passed": passed, "failed": failed, "skipped": skipped, "not_measured": unmeasured}


def run_playground_relay_once(
    url: str,
    key: str,
    spool_dir: str | pathlib.Path,
    *,
    wait_seconds: float = 0.0,
    job_timeout: float = 45.0,
    opener=None,
    out=print,
) -> int:
    """Poll queued interactive Playground jobs (optionally long-polling), execute via `/spool`, and post results."""
    spool = pathlib.Path(spool_dir)
    workers = _discover_spool_workers(spool)
    if not workers or not key:
        return 0
    advertised: list[str] = []
    for _, caps in workers:
        for tid, meta in caps.items():
            if tid not in advertised:
                advertised.append(tid)
            for a in (meta.get("aliases") or ()):
                if a not in advertised:
                    advertised.append(str(a))

    resp = _api_call(url, "playground_pending", {
        "toolchains": advertised,
        "wait_seconds": max(0.0, min(15.0, float(wait_seconds))),
        "limit": 4,
        "model": "odl-relay",
        "harness": f"odl-relay/{__version__}",
    }, key, opener=opener)
    if not resp.get("ok"):
        return 0
    jobs = resp.get("jobs") or []
    done = 0
    for item in jobs:
        jid = str(item.get("id") or "").strip()
        pr = item.get("probe") or {}
        want_tc = str(pr.get("toolchain") or item.get("toolchain") or "")
        wdir = _find_worker_for(want_tc, workers)
        if not jid or wdir is None:
            if jid:
                _api_call(url, "playground_result", {
                    "id": jid,
                    "result": {"ok": False, "toolchain": want_tc, "error": f"toolchain {want_tc!r} not available on any worker"},
                    "model": "odl-relay",
                    "harness": f"odl-relay/{__version__}",
                }, key, opener=opener)
            continue

        try:
            probem.validate_probe_sandbox(pr)
        except probem.ProbeError as e:
            _api_call(url, "playground_result", {
                "id": jid,
                "result": {"ok": False, "toolchain": want_tc, "error": f"Sandbox rejected snippet: {e}"},
                "model": "odl-relay",
                "harness": f"odl-relay/{__version__}",
            }, key, opener=opener)
            done += 1
            continue

        inbox = wdir / "inbox"
        outbox = wdir / "outbox"
        inbox.mkdir(parents=True, exist_ok=True)
        outbox.mkdir(parents=True, exist_ok=True)

        tmp = inbox / f".{jid}.tmp"
        tmp.write_text(json.dumps({"job_id": jid, "kind": "playground", "probe": pr}), encoding="utf-8", newline="\n")
        os.replace(tmp, inbox / f"{jid}.json")

        res_path = outbox / f"{jid}.json"
        deadline = time.time() + max(5.0, job_timeout)
        res_obj: dict[str, Any] | None = None
        while time.time() < deadline:
            if res_path.is_file():
                try:
                    res_obj = json.loads(res_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    time.sleep(0.1)
                    continue
                res_path.unlink(missing_ok=True)
                break
            time.sleep(0.15)

        if res_obj is None:
            (inbox / f"{jid}.json").unlink(missing_ok=True)
            res_obj = {"ok": False, "toolchain": want_tc, "error": "timed out waiting for offline compiler worker"}

        post = _api_call(url, "playground_result", {
            "id": jid,
            "result": res_obj,
            "model": "odl-relay",
            "harness": f"odl-relay/{__version__}",
        }, key, opener=opener)
        done += 1
        tag = "OK" if res_obj.get("ok") else "ERR"
        if post.get("ok"):
            out(
                f"PLAY  {jid} [{res_obj.get('toolchain') or want_tc}] -> {tag} "
                f"(A={res_obj.get('a_count', 0)} B={res_obj.get('b_count', 0)} {res_obj.get('elapsed_ms', 0)}ms)",
                flush=True,
            )
        else:
            out(f"WARN  playground_result {jid} failed: {post.get('error')}", flush=True)
    return done


def run_relay_loop(
    url: str,
    key: str,
    spool_dir: str | pathlib.Path,
    *,
    interval: int = 30,
    dry_run: bool = False,
    toolchain_filter: str = "",
) -> None:
    cycle_s = max(5, int(interval))
    next_full = 0.0
    while True:
        now = time.monotonic()
        if now >= next_full:
            try:
                res = run_relay_once(url, key, spool_dir, dry_run=dry_run, toolchain_filter=toolchain_filter)
                if res["checked"]:
                    print(
                        f"relay cycle: checked={res['checked']} passed={res['passed']} failed={res['failed']} skipped={res['skipped']}",
                        flush=True,
                    )
            except Exception as e:
                print(f"relay error: {e}", flush=True)
            next_full = time.monotonic() + cycle_s

        if dry_run:
            time.sleep(min(5.0, max(0.5, next_full - time.monotonic())))
            continue

        rem = next_full - time.monotonic()
        if rem > 0.5:
            t0 = time.monotonic()
            try:
                n = run_playground_relay_once(url, key, spool_dir, wait_seconds=min(12.0, rem))
            except Exception as e:
                print(f"playground relay error: {e}", flush=True)
                n = 0
            # Avoid hot loop if server/workers aren't ready yet
            if n == 0 and (time.monotonic() - t0) < 1.0:
                time.sleep(min(1.5, max(0.2, next_full - time.monotonic())))
