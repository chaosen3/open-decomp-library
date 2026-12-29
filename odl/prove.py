"""One-Command Clean-Room Probe Authoring (`odl prove`).

Turns a two-snippet (or two-flag) clean-room C/C++ experiment into a validated
`odl.probe.v1` synthetic probe JSON — or posts it straight to an ODL server as a
`measured` claim — by compiling A vs B either:
  - Remotely via the air-gapped ODL Playground farm (`POST /api/v1/playground_compile`), OR
  - Offline locally via discovered toolchains (`--local`).

`--no-effect` records the opposite finding: the change between A and B leaves the generated code the same.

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

from . import guard, isa as isam, passes as passm, playground as pgm, probe as probem, toolchains as tcm

DEFAULT_ODL_URL = "https://odl.hashemlabs.com"

# What can differ although the printed instructions read the same.
HIDDEN_DIFFERENCE = (
    "a stack offset, a jump target or table, padding, the case of a name, a catch block or exception filter, "
    "an exception table, a constant, a name the compiler makes up (as for a lambda), or the end of a long line"
)


def not_compared(toolchain: str) -> str:
    """What a null result with this compiler does not say. Borland C++ does not mark constant data as such."""
    if "borland" in toolchain or "bcc32" in toolchain:
        return "The contents of named data the function uses, such as a table, were not compared."
    if "mwcc" in toolchain and "wii" not in toolchain:       # it puts constants among the variables
        return "Of data in the file, all that has a value was compared, variables included."
    return "The first value of a variable the function uses is not compared."


_MADE_UP_NAME = re.compile(r"<lambda_[0-9a-f]+>|\?a0x[0-9a-f]{8}", re.I)


def _read_source_arg(raw: str) -> str:
    """Accept either a path to a `.c`/`.cpp`/`.h` source file or inline C/C++ source code."""
    s = (raw or "").strip()
    if not s:
        return ""
    if "\n" not in s and len(s) < 260:
        p = pathlib.Path(s)
        if p.is_file():
            return p.read_text(encoding="utf-8-sig")
    return raw


def _slugify(text: str, max_len: int = 40) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return (s[:max_len].strip("-") or "probe")


def compile_ab_local(
    pg_req: dict[str, Any],
    *,
    toolchains_config: str | None = None,
    max_instructions: int = 2000,
) -> dict[str, Any]:
    """Compile a validated playground A/B request locally offline."""
    reg = tcm.discover_toolchains(config_path=toolchains_config)
    if not reg:
        raise RuntimeError(
            "no local compiler toolchains discovered (checked CWD, parent dirs, PATH, and ODL_TOOLCHAINS; "
            "pass --remote to compile clean-room code on the ODL farm, or --toolchains <path>)"
        )
    return probem.compile_ab_preview(pg_req["probe"], reg, max_instructions=max_instructions)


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


SAME_BOTH_WAYS = (
    "--expect also holds with A and B swapped, so it does not tell them apart; name something that only one side has, "
    "for example a_contains together with b_absent"
)


def _does_not_hold(checks: list[probem.CheckResult]) -> str:
    return "--expect does not hold for these listings: " + "; ".join(f"{c.name} ({c.detail})" for c in checks if not c.passed)


def read_expect(raw: str) -> dict[str, Any]:
    """The conditions of `--expect`: a JSON object, or a file that holds one."""
    text = _read_source_arg(raw)
    try:
        given = json.loads(text)
    except ValueError as e:
        raise ValueError(f"--expect is neither a JSON object nor a file with one: {e}") from e
    try:
        probem.validate_expect(given)
    except probem.ProbeError as e:
        raise ValueError(f"--expect: {e}") from e
    if given.get("asm_same"):
        raise ValueError("--expect: use --no-effect to record that both sides compile to the same code")
    out = {"asm_differs": True, **given}
    if not probem.says_how(out):
        raise ValueError("--expect names nothing that tells A from B (for example a_contains and b_contains with different patterns)")
    out.setdefault("summary", "Checked: " + "; ".join(f"{k} {json.dumps(v)}" for k, v in given.items() if k != "asm_differs")[:300])
    return out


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


def check_no_effect(compile_res: dict[str, Any], *, mode: str = "") -> None:
    """Refuse a null result unless the compiler side measured the same code (the rule of `expect.asm_same`) on full listings."""
    a_insns = list(compile_res.get("a_instructions") or [])
    b_insns = list(compile_res.get("b_instructions") or [])
    a_full = int(compile_res.get("a_count") or len(a_insns))
    b_full = int(compile_res.get("b_count") or len(b_insns))
    same = compile_res.get("asm_same")
    if not same:
        moved = a_insns != b_insns and compile_res.get("asm_differs") is False
        a_rows, b_rows = ([], []) if moved else (
            probem._neutral_labels([_MADE_UP_NAME.sub("<name>", i) for i in side]) for side in (a_insns, b_insns)
        )
        rows = pgm.align_asm_diff(a_rows, b_rows)["diff_rows"]
        if rows:
            raise ValueError(
                f"--no-effect refused: Side A ({a_full} insns) and Side B ({b_full} insns) compile to different code "
                f"({rows} differing rows). Leave out --no-effect to record the difference"
            )
        if same is None:
            raise ValueError(
                "--no-effect refused: this compile result does not say whether the code is the same (it comes from an older "
                "farm worker, or was stored up to 7 days ago by one); compile locally with --local"
            )
        raise ValueError(
            f"--no-effect refused: Side A ({a_full} insns) and Side B ({b_full} insns) are not shown to be the same code. "
            f"The instructions shown read the same{', apart from addresses in the file' if moved else ''}, but one of these differs or could not be compared: {HIDDEN_DIFFERENCE}"
        )
    advice = "shorten the probe" if mode == "local" else "shorten the probe or compile locally"
    # The job store keeps fewer rows than the worker's own cap, so the counts are compared as well as the flags.
    if (compile_res.get("a_truncated") or compile_res.get("b_truncated")
            or a_full != len(a_insns) or b_full != len(b_insns)):
        raise ValueError(
            f"--no-effect refused: the listing was cut short (shown A={len(a_insns)} of {a_full}, "
            f"B={len(b_insns)} of {b_full} insns); {advice}"
        )


def adjust_tags(
    isa_id: str, symptoms: list[str], patterns: list[str], add: list[str], drop: list[str],
) -> tuple[list[str], list[str]]:
    """Apply the author's `--add-tags` / `--drop-tags` to the detected symptom and pattern ids."""
    pack = isam.load_pack(isa_id)
    add = [t.strip().lower() for t in add if t.strip()]
    drop = [t.strip().lower() for t in drop if t.strip()]
    known = [*pack.symptom_ids, *pack.pattern_ids]
    unknown = [t for t in [*add, *drop] if t not in known]
    if unknown:
        raise ValueError(f"unknown tag(s) for {isa_id}: {', '.join(unknown)}. Known tags: {', '.join(known)}")
    both = sorted(set(add) & set(drop))
    if both:
        raise ValueError(f"tag(s) both added and dropped: {', '.join(both)}")
    missing = [t for t in drop if t not in (*symptoms, *patterns)]
    if missing:
        raise ValueError(f"cannot drop tag(s) that were not detected: {', '.join(missing)}")

    def apply(found: list[str], ids: tuple[str, ...]) -> list[str]:
        kept = [t for t in found if t not in drop]
        return kept + [t for t in dict.fromkeys(add) if t in ids and t not in kept]

    return apply(symptoms, pack.symptom_ids), apply(patterns, pack.pattern_ids)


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
    mode: str = "",
    add_tags: list[str] | None = None,
    drop_tags: list[str] | None = None,
    no_effect: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build and strictly validate an `odl.probe.v1` JSON document from a compiled A/B result.

    With `no_effect` the document states a null result (`asm_same`) and A and B must compile to the same code.
    """
    if no_effect and expect_override:
        raise ValueError("no_effect sets its own expectation; do not pass expect_override with it")
    if not compile_res.get("ok"):
        raise ValueError(f"compilation failed: {compile_res.get('error') or 'unknown error'}")
    a_insns = list(compile_res.get("a_instructions") or [])
    b_insns = list(compile_res.get("b_instructions") or [])
    a_trunc = bool(compile_res.get("a_truncated"))
    b_trunc = bool(compile_res.get("b_truncated"))
    a_full = int(compile_res.get("a_count") or len(a_insns))
    b_full = int(compile_res.get("b_count") or len(b_insns))
    if not a_insns or not b_insns:
        raise ValueError("compiler returned empty instruction list for Side A or Side B")
    if no_effect:
        check_no_effect(compile_res, mode=mode)
    elif a_insns != b_insns and compile_res.get("asm_same"):
        raise ValueError(
            "Side A and Side B compile to the same code; the listings differ only in how they are printed (label numbers, "
            "names of locals, addresses in the file, or the sign of a constant of one or two bytes) — adjust sources or flags so they diverge, or pass "
            "--no-effect to record that the change has no effect"
        )
    elif a_insns != b_insns and compile_res.get("asm_differs") is False:
        raise ValueError(
            "the instructions of Side A and Side B differ only in addresses, which change when something else in the file does. "
            f"Whether the code is the same could not be told: one of these differs or could not be compared: {HIDDEN_DIFFERENCE} "
            "— adjust sources or flags so the instructions diverge"
        )
    elif a_insns == b_insns:
        if a_trunc or b_trunc:
            advice = (
                "shorten the probe so the full function fits within the cap"
                if mode == "local"
                else "shorten the probe or compile locally"
            )
            if compile_res.get("asm_differs"):
                raise ValueError(
                    f"Side A and Side B diverged only AFTER the {len(a_insns)}-instruction preview cap "
                    f"(output truncated from A={a_full}, B={b_full} insns) — {advice}"
                )
            raise ValueError(
                f"Side A and Side B matched across the first {len(a_insns)} instructions, but output was truncated "
                f"(A={a_full}, B={b_full} insns) — shorten the probe so the full function is compared"
            )
        same = compile_res.get("asm_same")
        if same is False:
            raise ValueError(
                "Side A and Side B compiled to identical assembly as far as the listing shows, but one of these differs or "
                f"could not be compared: {HIDDEN_DIFFERENCE} — adjust sources or flags so the instructions diverge"
            )
        raise ValueError(
            "Side A and Side B compiled to identical assembly — adjust sources or flags so they diverge, or pass "
            f"{'--no-effect' if same else '--no-effect and --local'} to record that the change has no effect"
        )

    pr_in = dict(pg_req["probe"])
    tc = pg_req["toolchain"]
    isa_id = pg_req["isa_pack"]
    flags_a = pr_in["flags"]
    flags_b = pr_in.get("flags_b") or flags_a

    if no_effect:
        what = f"Flags `{flags_a}` and `{flags_b}`" if flags_a != flags_b else "Side A and Side B"
        expect = {
            "asm_differs": False,
            "asm_same": True,
            "summary": f"Null result: {what} compile to the same {len(a_insns)} instructions. {not_compared(tc)}",
        }
        # Detected tags describe a difference, and there is none.
        ana: dict[str, Any] = {"symptoms": [], "patterns": []}
    else:
        expect = dict(expect_override) if expect_override else synthesize_expect(
            a_insns, b_insns, flags_a=flags_a, flags_b=flags_b,
        )
        ana = pgm.analyze_playground_asm(isa_id, a_insns, b_insns)
    symptoms, patterns = adjust_tags(isa_id, ana["symptoms"], ana["patterns"], add_tags or [], drop_tags or [])
    # Two listings of the same code may still name labels and locals differently. That is not a difference to report.
    diff_info = pgm.align_asm_diff(a_insns, a_insns if no_effect else b_insns)

    # Verify synthesized assertions actually pass on the compiled instructions
    a_txt = "\n".join(a_insns)
    b_txt = "\n".join(b_insns)
    a_asm = probem.CompiledAsm(symbol=pg_req["symbol"], instructions=a_insns, raw_listing=a_txt, full_text=a_txt)
    b_asm = probem.CompiledAsm(symbol=pg_req["symbol"], instructions=b_insns, raw_listing=b_txt, full_text=b_txt)
    # (a null result was checked above, on the full code and not on these lines)
    if expect_override and mode != "local":
        # The farm sends instruction rows, not the whole listing, and cuts long functions.
        whole = sorted(k for k in expect if "_file_" in k and expect[k])
        if whole:
            raise ValueError(f"--expect: {', '.join(whole)} looks at the whole listing, which a remote compile does not send; use --local")
        if a_trunc or b_trunc or a_full > len(a_insns) or b_full > len(b_insns):
            raise ValueError(f"--expect cannot be checked: the remote listing is cut to {len(a_insns)}/{len(b_insns)} of {a_full}/{b_full} "
                             "instructions; shorten the probe or use --local")
    if no_effect:
        all_ok, checks, apart = True, [], True
    elif expect_override and mode == "local":      # prove_probe runs the finished probe the way the farm does
        all_ok, checks, apart = True, [], True
    else:
        all_ok, checks = probem._eval_expect(expect, a_asm, b_asm)
        apart = all_ok and probem.tells_apart(expect, a_asm, b_asm)
    if not all_ok:
        if expect_override:
            raise ValueError(_does_not_hold(checks))
        raise ValueError(f"synthesized assertions failed self-check: {checks}")
    if expect_override and not apart:
        raise ValueError(SAME_BOTH_WAYS)

    if no_effect:
        title = title.strip() or (
            f"On {tc}, `{flags_a}` vs `{flags_b}` has no effect on `{pg_req['symbol']}`"
            if flags_a != flags_b
            else f"On {tc}, Side A vs Side B has no effect on `{pg_req['symbol']}` codegen ({len(a_insns)} insns)"
        )
        fix = fix.strip() or "Do not spend tries on this change: both sides compile to the same instructions."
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
    if len(auto_title) > 200 or "\n" in auto_title:
        raise ValueError(f"'title' must be one line of at most 200 chars (got {len(auto_title)})")
    if len(auto_fix) > 300 or "\n" in auto_fix:
        raise ValueError(f"'fix' must be one line of at most 300 chars (got {len(auto_fix)})")
    if len(notes.strip()) > 12000:
        raise ValueError(f"'notes' must be at most 12000 chars (got {len(notes.strip())})")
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
        elif tc.startswith("x64/clang-msvc-"):
            sec_list.append("x64/clang-msvc")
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
        "symptoms": symptoms,
        "patterns": patterns,
        "fix": auto_fix,
        "notes": notes.strip() or f"Clean-room synthetic probe verified with {compile_res.get('compiler_version') or tc}.",
        "probe": probe_obj,
    }
    if no_effect:
        doc["tags"] = ["null-result"]
    probem.validate_probe_doc(doc)

    # A pass is named as the cause of a difference, so a null result gets none.
    matched_passes = [] if no_effect else passm.match_claim_passes({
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
        "a_count": a_full,
        "b_count": b_full,
        "a_shown": len(a_insns),
        "b_shown": len(b_insns),
        "truncated": bool(a_trunc or b_trunc or a_full > len(a_insns) or b_full > len(b_insns)),
        "diff_rows": diff_info["diff_rows"],
        "same_rows": diff_info["same_rows"],
        "diff": diff_info,
        "checks": checks,
        "passes": matched_passes,
        "says_how": apart,
        "detected_symptoms": list(ana["symptoms"]),
        "detected_patterns": list(ana["patterns"]),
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
        "tags": ["synthetic-probe", doc["isa"], "odl-prove", *(doc.get("tags") or [])],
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
    add_tags: list[str] | None = None,
    drop_tags: list[str] | None = None,
    no_effect: bool = False,
    expect: str = "",
) -> dict[str, Any]:
    """End-to-end clean-room probe authoring pipeline: validate -> compile A/B -> synthesize -> write/submit.

    Defaults to local-first when `local is None` and `remote is False`: if the requested toolchain is
    discovered locally, compiles offline without sending source over the network.
    """
    if local is True and remote:
        raise ValueError("cannot specify both --local and --remote")
    own_expect = read_expect(expect) if expect else None      # (before anything is compiled)
    if own_expect and no_effect:
        raise ValueError("--no-effect sets its own expectation; leave out --expect")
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
        if tcm.resolve_toolchain(pg_req["toolchain"], reg) is not None:
            use_local = True
        else:
            raise RuntimeError(
                f"toolchain {pg_req['toolchain']!r} not found locally (checked CWD, parent dirs, PATH, and ODL_TOOLCHAINS). "
                f"Pass --remote to compile this clean-room snippet on {url}, or --toolchains <path> to use a local compiler."
            )

    if use_local:
        compile_res = compile_ab_local(pg_req, toolchains_config=toolchains_config)
        mode = "local"
    else:
        if opener is None:
            print(f"[odl prove] compiling clean-room snippet on remote farm {url}", file=sys.stderr)
        compile_res = compile_ab_remote(url, pg_req, timeout=timeout, opener=opener)
        mode = "remote"
    if compile_res.get("not_measured"):
        raise ValueError(f"{compile_res['not_measured']}. Leave the flag out, or use a compiler that knows it")

    doc, meta = build_probe_document(
        pg_req=pg_req,
        compile_res=compile_res,
        title=title,
        fix=fix,
        notes=notes,
        probe_id=probe_id,
        sections=sections,
        mode=mode,
        add_tags=add_tags,
        drop_tags=drop_tags,
        no_effect=no_effect,
        expect_override=own_expect,
    )
    if own_expect and use_local:
        run = probem.verify_probe(doc, tcm.discover_toolchains(config_path=toolchains_config))
        if not run.ok:
            raise ValueError(run.error or _does_not_hold(run.checks))
        if not run.tells_apart:
            raise ValueError(SAME_BOTH_WAYS)
        meta["checks"] = run.checks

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
    no_effect = bool(doc["probe"]["expect"].get("asm_same"))
    lines = [
        f"ODL PROVE — PROVEN CLEAN-ROOM SYNTHETIC PROBE ({result['mode'].upper()})",
        f"ID:        {doc['id']}",
        f"Title:     {doc['title']}",
        f"Toolchain: {doc['probe']['toolchain']} ({meta['compiler_version']})  |  ISA: {doc['isa']}",
        (f"Result:    no effect. Both sides compile to the same {meta['a_count']} instructions. "
         f"{not_compared(doc['probe']['toolchain'])}"
         if no_effect else
         f"Diff:      Side A = {meta['a_count']} insns, Side B = {meta['b_count']} insns ({meta['diff_rows']} differing rows)"),
        f"Expect:    {json.dumps(doc['probe']['expect'], ensure_ascii=False)}",
    ]
    if not meta.get("says_how", True):
        lines.append(
            "NOTE:      The test only shows that A and B differ. It would pass for any difference, so it does not prove what "
            "the title says.\n           Name the difference with --expect, for example "
            "--expect '{\"a_contains\": [\"^cmov\"], \"b_contains\": [\"^j[a-z]+ \"]}'"
        )
    if meta.get("truncated"):
        lines.append(
            f"WARNING:   Listing truncated to {meta.get('a_shown', meta['a_count'])}/{meta.get('b_shown', meta['b_count'])} "
            f"of {meta['a_count']}/{meta['b_count']} instructions; shorten the probe to verify the full function."
        )
    if meta["detected_symptoms"] or meta["detected_patterns"]:
        lines.append(f"Detected:  symptoms={meta['detected_symptoms']} patterns={meta['detected_patterns']}")
    if [*doc["symptoms"], *doc["patterns"]] != [*meta["detected_symptoms"], *meta["detected_patterns"]]:
        lines.append(f"Tags used: symptoms={doc['symptoms']} patterns={doc['patterns']} (changed by --add-tags / --drop-tags)")
    if meta.get("passes"):
        ps = ", ".join(f"{p['title']} ({p['family_short']})" for p in meta["passes"])
        lines.append(f"Passes:    {ps}")
    if not no_effect:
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
