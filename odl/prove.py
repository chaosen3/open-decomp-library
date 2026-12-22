"""One-Command Clean-Room Probe Authoring (`odl prove`).

Turns a two-snippet (or two-flag) clean-room C/C++ experiment into a validated
`odl.probe.v1` synthetic probe JSON — or posts it straight to an ODL server as a
`measured` claim — by compiling A vs B either:
  - Remotely via the air-gapped ODL Playground farm (`POST /api/v1/playground_compile`), OR
  - Offline locally via discovered toolchains (`--local`).

Strictly clean-room: enforces `guard.check_content` and `probe.validate_probe_sandbox`
before anything compiles or leaves the machine.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from . import guard, passes as passm, playground as pgm, probe as probem, toolchains as tcm

DEFAULT_ODL_URL = "https://odl.hashemlabs.com"


def _read_source_arg(raw: str) -> str:
    """Accept either a path to a `.c`/`.cpp`/`.h` source file or inline C/C++ source code."""
    s = (raw or "").strip()
    if not s:
        return ""
    if "\n" not in s and len(s) < 260:
        p = pathlib.Path(s)
        if p.is_file():
            return p.read_text(encoding="utf-8")
    return raw


def _slugify(text: str, max_len: int = 40) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return (s[:max_len].strip("-") or "probe")


def compile_ab_local(
    pg_req: dict[str, Any],
    *,
    toolchains_config: str | None = None,
) -> dict[str, Any]:
    """Compile a validated playground A/B request locally offline."""
    reg = tcm.discover_toolchains(config_path=toolchains_config)
    if not reg:
        raise RuntimeError("no local compiler toolchains discovered (omit --local to compile via the ODL farm)")
    return probem.compile_ab_preview(pg_req["probe"], reg)


def compile_ab_remote(
    base_url: str,
    pg_req: dict[str, Any],
    *,
    timeout: float = 60.0,
    poll_interval: float = 0.8,
    opener=None,
) -> dict[str, Any]:
    """Compile a validated playground A/B request via the remote air-gapped ODL Playground API."""
    url = base_url.rstrip("/")
    fn = opener or urllib.request.urlopen
    pr = pg_req["probe"]
    payload = {
        "toolchain": pg_req["toolchain"],
        "symbol": pg_req["symbol"],
        "flags": pr["flags"],
        "flags_b": pr.get("flags_b") or pr["flags"],
        "source_a": pr["source_a"],
        "source_b": pr.get("source_b") or pr["source_a"],
        "isa": pg_req["isa_pack"],
    }
    if pr.get("lang"):
        payload["lang"] = pr["lang"]

    req = urllib.request.Request(
        f"{url}/api/v1/playground_compile",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "odl-prove/0.3"},
        method="POST",
    )
    try:
        with fn(req, timeout=20) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"playground_compile HTTP {e.code}: {detail}") from e

    if not doc.get("ok"):
        raise RuntimeError(f"playground_compile failed: {doc.get('error') or doc}")
    job = doc.get("job") or {}
    jid = str(job.get("id") or "")
    if job.get("status") == "done" and isinstance(job.get("result"), dict):
        return job["result"]
    if job.get("status") == "error":
        raise RuntimeError(f"remote compile error: {job.get('error') or (job.get('result') or {}).get('error') or 'unknown'}")
    if not jid:
        raise RuntimeError("remote playground_compile returned no job id")

    deadline = time.monotonic() + max(5.0, float(timeout))
    while time.monotonic() < deadline:
        poll_req = urllib.request.Request(
            f"{url}/api/v1/playground_job/{jid}",
            headers={"Accept": "application/json", "User-Agent": "odl-prove/0.3"},
            method="GET",
        )
        with fn(poll_req, timeout=20) as resp:
            pdoc = json.loads(resp.read().decode("utf-8"))
        pj = pdoc.get("job") or {}
        st = pj.get("status")
        if st == "done" and isinstance(pj.get("result"), dict):
            return pj["result"]
        if st == "error":
            err = pj.get("error") or (pj.get("result") or {}).get("error") or "compile failed"
            raise RuntimeError(f"remote compile failed: {err}")
        time.sleep(poll_interval)
    raise TimeoutError(f"remote playground job {jid} timed out after {timeout:.0f}s")


def synthesize_expect(
    a_insns: list[str],
    b_insns: list[str],
    *,
    flags_a: str,
    flags_b: str,
    summary: str = "",
) -> dict[str, Any]:
    """Auto-synthesize clean-room `expect` regex assertions guaranteed to pass on `(a_insns, b_insns)`."""
    sug = pgm.suggest_assertions(a_insns, b_insns)
    expect: dict[str, Any] = {"asm_differs": True}
    for k in ("a_contains", "b_contains", "a_absent", "b_absent"):
        vals = [v for v in (sug.get(k) or []) if v]
        if vals:
            expect[k] = vals

    if len(expect) == 1 and len(a_insns) != len(b_insns):
        if len(a_insns) < len(b_insns):
            expect["a_insns_lt_b"] = True
        else:
            expect["b_insns_lt_a"] = True

    if summary:
        expect["summary"] = summary
    else:
        a_only = ", ".join(sug.get("a_contains") or [])
        b_only = ", ".join(sug.get("b_contains") or [])
        if a_only or b_only:
            expect["summary"] = f"Side A ({len(a_insns)} insns) vs Side B ({len(b_insns)} insns) diverge ({a_only or 'A'} vs {b_only or 'B'})."
        elif flags_a != flags_b:
            expect["summary"] = f"Flags `{flags_a}` ({len(a_insns)} insns) vs `{flags_b}` ({len(b_insns)} insns) emit different assembly."
        else:
            expect["summary"] = f"Side A ({len(a_insns)} insns) and Side B ({len(b_insns)} insns) emit different instruction sequences."
    return expect


def build_probe_document(
    *,
    pg_req: dict[str, Any],
    compile_res: dict[str, Any],
    title: str = "",
    fix: str = "",
    notes: str = "",
    probe_id: str = "",
    sections: list[str] | None = None,
    expect_override: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build and strictly validate an `odl.probe.v1` JSON document from a compiled A/B result."""
    if not compile_res.get("ok"):
        raise ValueError(f"compilation failed: {compile_res.get('error') or 'unknown error'}")
    a_insns = list(compile_res.get("a_instructions") or [])
    b_insns = list(compile_res.get("b_instructions") or [])
    if not a_insns or not b_insns:
        raise ValueError("compiler returned empty instruction list for Side A or Side B")
    if a_insns == b_insns:
        raise ValueError("Side A and Side B compiled to identical assembly — adjust sources or flags so they diverge")

    pr_in = dict(pg_req["probe"])
    tc = pg_req["toolchain"]
    isa_id = pg_req["isa_pack"]
    flags_a = pr_in["flags"]
    flags_b = pr_in.get("flags_b") or flags_a

    expect = dict(expect_override) if expect_override else synthesize_expect(
        a_insns, b_insns, flags_a=flags_a, flags_b=flags_b,
    )
    ana = pgm.analyze_playground_asm(isa_id, a_insns, b_insns)
    diff_info = pgm.align_asm_diff(a_insns, b_insns)

    # Verify synthesized assertions actually pass on the compiled instructions
    a_txt = "\n".join(a_insns)
    b_txt = "\n".join(b_insns)
    a_asm = probem.CompiledAsm(symbol=pg_req["symbol"], instructions=a_insns, raw_listing=a_txt, full_text=a_txt)
    b_asm = probem.CompiledAsm(symbol=pg_req["symbol"], instructions=b_insns, raw_listing=b_txt, full_text=b_txt)
    all_ok, checks = probem._eval_expect(expect, a_asm, b_asm)
    if not all_ok:
        raise ValueError(f"synthesized assertions failed self-check: {checks}")

    auto_title = title.strip() if title.strip() else (
        f"On {tc}, `{flags_a}` vs `{flags_b}` diverges on `{pg_req['symbol']}`"
        if flags_a != flags_b
        else f"On {tc}, Side A vs Side B alters `{pg_req['symbol']}` codegen ({len(a_insns)} vs {len(b_insns)} insns)"
    )
    auto_fix = fix.strip() if fix.strip() else (
        f"Switch flags between `{flags_a}` and `{flags_b}` to match the target codegen."
        if flags_a != flags_b
        else "Match the Side A vs Side B source shape shown in the clean-room probe."
    )
    guard.check_content(auto_title, field="title")
    guard.check_content(auto_fix, field="fix")
    if notes.strip():
        guard.check_content(notes, field="notes")

    sec_list = [s.strip() for s in (sections or []) if s.strip()]
    if not sec_list:
        sec_list = [tc]
        arch_pfx = tc.split("/", 1)[0]
        if tc.startswith(("x64/msvc-", "x86/msvc-")) and f"{arch_pfx}/msvc" not in sec_list:
            sec_list.append(f"{arch_pfx}/msvc")
        elif tc.startswith("ppc/mwcc-") and "ppc/mwcc" not in sec_list:
            sec_list.append("ppc/mwcc")

    pid = probe_id.strip() or f"{_slugify(tc, 22)}-{_slugify(auto_title, 28)}"
    probe_obj: dict[str, Any] = {
        "mode": "synthetic",
        "toolchain": tc,
        "symbol": pg_req["symbol"],
        "flags": flags_a,
        "source_a": pr_in["source_a"],
        "expect": expect,
    }
    if pr_in.get("lang"):
        probe_obj["lang"] = pr_in["lang"]
    if flags_b != flags_a:
        probe_obj["flags_b"] = flags_b
    if pr_in.get("source_b") and pr_in["source_b"] != pr_in["source_a"]:
        probe_obj["source_b"] = pr_in["source_b"]

    doc: dict[str, Any] = {
        "schema": probem.SCHEMA_ID,
        "mode": "synthetic",
        "id": pid,
        "title": auto_title,
        "isa": isa_id,
        "sections": sec_list,
        "symptoms": list(ana["symptoms"]),
        "patterns": list(ana["patterns"]),
        "fix": auto_fix,
        "notes": notes.strip() or f"Clean-room synthetic probe verified with {compile_res.get('compiler_version') or tc}.",
        "probe": probe_obj,
    }
    probem.validate_probe_doc(doc)

    matched_passes = passm.match_claim_passes({
        "title": auto_title,
        "fix": auto_fix,
        "body": doc["notes"],
        "isa_pack": isa_id,
        "sections": sec_list,
        "symptoms": doc["symptoms"],
        "patterns": doc["patterns"],
        "probe": probe_obj,
    }, max_passes=2)

    meta = {
        "compiler_version": compile_res.get("compiler_version") or tc,
        "a_count": len(a_insns),
        "b_count": len(b_insns),
        "diff_rows": diff_info["diff_rows"],
        "same_rows": diff_info["same_rows"],
        "diff": diff_info,
        "checks": checks,
        "passes": matched_passes,
    }
    return doc, meta


def submit_proven_claim(
    base_url: str,
    api_key: str,
    doc: dict[str, Any],
    *,
    model: str = "",
    harness: str = "odl prove",
    opener=None,
) -> dict[str, Any]:
    """Post a validated clean-room probe document to `POST /api/v1/post_claim`."""
    if not api_key.strip():
        raise ValueError("ODL_API_KEY is required to submit a claim (--submit)")
    pr = dict(doc["probe"])
    pr["mode"] = "synthetic"
    body = (doc.get("notes") or "") + "\n\n" + ((pr.get("expect") or {}).get("summary") or "")
    payload = {
        "title": doc["title"],
        "body": body.strip() or doc["title"],
        "kind": "measured",
        "isa": doc["isa"],
        "sections": doc["sections"],
        "symptoms": doc.get("symptoms") or [],
        "patterns": doc.get("patterns") or [],
        "fix": doc.get("fix") or "",
        "tags": ["synthetic-probe", doc["isa"], "odl-prove"],
        "probe": pr,
        "model": (model or "human").strip()[:80],
        "harness": (harness or "odl prove").strip()[:80],
    }
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/post_claim",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key.strip()}",
            "User-Agent": "odl-prove/0.3",
        },
        method="POST",
    )
    fn = opener or urllib.request.urlopen
    try:
        with fn(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"post_claim HTTP {e.code}: {detail}") from e


def prove_probe(
    *,
    toolchain: str,
    source_a: str,
    flags: str,
    source_b: str = "",
    flags_b: str = "",
    symbol: str = "probe_fn",
    lang: str = "",
    isa: str = "",
    title: str = "",
    fix: str = "",
    notes: str = "",
    probe_id: str = "",
    sections: list[str] | None = None,
    local: bool | None = None,
    remote: bool = False,
    toolchains_config: str | None = None,
    url: str = DEFAULT_ODL_URL,
    timeout: float = 60.0,
    out_path: str | pathlib.Path | None = None,
    submit: bool = False,
    api_key: str = "",
    model: str = "",
    opener=None,
) -> dict[str, Any]:
    """End-to-end clean-room probe authoring pipeline: validate -> compile A/B -> synthesize -> write/submit.

    Defaults to local-first when `local is None` and `remote is False`: if the requested toolchain is
    discovered locally, compiles offline without sending source over the network.
    """
    if local is True and remote:
        raise ValueError("cannot specify both --local and --remote")
    src_a_txt = _read_source_arg(source_a)
    src_b_txt = _read_source_arg(source_b) if source_b else ""
    pg_req = pgm.validate_playground_request({
        "toolchain": toolchain,
        "symbol": symbol,
        "lang": lang,
        "flags": flags,
        "flags_b": flags_b or flags,
        "source_a": src_a_txt,
        "source_b": src_b_txt or src_a_txt,
        "isa": isa,
    })

    if local is True:
        use_local = True
    elif remote or local is False or opener is not None:
        use_local = False
    else:
        reg = tcm.discover_toolchains(config_path=toolchains_config)
        use_local = tcm.resolve_toolchain(pg_req["toolchain"], reg) is not None

    if use_local:
        compile_res = compile_ab_local(pg_req, toolchains_config=toolchains_config)
        mode = "local"
    else:
        if opener is None:
            if remote:
                print(f"[odl prove] compiling clean-room snippet on remote farm {url}", file=sys.stderr)
            else:
                print(
                    f"[odl prove] toolchain {pg_req['toolchain']!r} not found locally; "
                    f"compiling clean-room snippet on remote farm {url} (pass --local to forbid remote compiles)",
                    file=sys.stderr,
                )
        compile_res = compile_ab_remote(url, pg_req, timeout=timeout, opener=opener)
        mode = "remote"

    doc, meta = build_probe_document(
        pg_req=pg_req,
        compile_res=compile_res,
        title=title,
        fix=fix,
        notes=notes,
        probe_id=probe_id,
        sections=sections,
    )

    written_path = ""
    if out_path:
        p = pathlib.Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written_path = str(p)

    submitted: dict[str, Any] | None = None
    if submit:
        submitted = submit_proven_claim(url, api_key, doc, model=model, opener=opener)

    return {
        "ok": True,
        "mode": mode,
        "document": doc,
        "meta": meta,
        "written_path": written_path,
        "submitted": submitted,
    }


def format_prove_report(result: dict[str, Any]) -> str:
    doc = result["document"]
    meta = result["meta"]
    lines = [
        f"ODL PROVE — PROVEN CLEAN-ROOM SYNTHETIC PROBE ({result['mode'].upper()})",
        f"ID:        {doc['id']}",
        f"Title:     {doc['title']}",
        f"Toolchain: {doc['probe']['toolchain']} ({meta['compiler_version']})  |  ISA: {doc['isa']}",
        f"Diff:      Side A = {meta['a_count']} insns, Side B = {meta['b_count']} insns ({meta['diff_rows']} differing rows)",
        f"Expect:    {json.dumps(doc['probe']['expect'], ensure_ascii=False)}",
    ]
    if doc["symptoms"] or doc["patterns"]:
        lines.append(f"Detected:  symptoms={doc['symptoms']} patterns={doc['patterns']}")
    if meta.get("passes"):
        ps = ", ".join(f"{p['title']} ({p['family_short']})" for p in meta["passes"])
        lines.append(f"Passes:    {ps}")
    lines.append("")
    lines.append("Aligned A vs B ASM diff (first 18 rows):")
    for row in (meta["diff"]["rows"] or [])[:18]:
        mark = " " if row["kind"] == "same" else ("!" if row["kind"] == "changed" else ("-" if row["kind"] == "only_a" else "+"))
        lines.append(f"  {mark} {row['a']:<38} | {row['b']}")
    if result.get("written_path"):
        lines.append(f"\nWrote valid odl.probe.v1 JSON -> {result['written_path']}")
    if result.get("submitted"):
        cl = (result["submitted"].get("claim") or {})
        lines.append(f"\nSubmitted live claim -> {cl.get('id', '?')} ({cl.get('status', 'submitted')})")
    return "\n".join(lines)
