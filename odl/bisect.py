"""Automated Zero-Leak Compiler Flag Bisector (`odl bisect`).

Finds the minimal compiler flag combination that reproduces (or gets closest to)
a local target assembly sequence WITHOUT EVER uploading target assembly bytes:
  1. Evaluates clean-room candidate flag vectors via ODL's air-gapped Matrix API
     (or strictly offline via local toolchains with `--offline`).
  2. Parses and scores the user's target assembly STRICTLY LOCALLY using
     `odl.fingerprint.score_asm_similarity`.
  3. Runs batched coordinate-descent flag bisection across curated per-compiler
     switch groups (optimization level, FP mode, inlining, frame pointer, EH,
     SIMD/ISA, codegen toggles), stopping immediately on 100% EXACT MATCH, then
     optionally prunes redundant switches to return the minimal winning flag set.
"""
from __future__ import annotations

import os
import re
import shlex
import sys
from typing import Any

from . import fingerprint as fpm, guard as guardm, matching as matchm, playground as pgm, probe as probem, toolchains as tcm

# Curated mutually-exclusive switch groups per compiler family
BISECT_PROFILES: dict[str, dict[str, Any]] = {
    "x64-msvc": {
        "isa": "x64-msvc",
        "base_flags": "/O2 /GS- /GR /fp:precise",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("fp", ["/fp:precise", "/fp:fast", "/fp:strict"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("eh", ["", "/EHsc"]),
            ("rtti", ["/GR", "/GR-"]),
            ("arch", ["", "/arch:AVX"]),
        ],
    },
    "x64-msvc-19.16": {
        "isa": "x64-msvc",
        "base_flags": "/O2 /GS- /GR- /fp:precise",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("fp", ["/fp:precise", "/fp:fast", "/fp:strict"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("eh", ["", "/EHsc"]),
            ("rtti", ["/GR-", "/GR"]),
            ("arch", ["", "/arch:AVX", "/arch:AVX2"]),
        ],
    },
    "x64-msvc-19.29": {
        "isa": "x64-msvc",
        "base_flags": "/O2 /GS- /GR- /fp:precise",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("fp", ["/fp:precise", "/fp:fast", "/fp:strict"]),
            ("inline", ["/Ob2", "/Ob3", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("eh", ["", "/EHsc"]),
            ("rtti", ["/GR-", "/GR"]),
            ("arch", ["", "/arch:AVX", "/arch:AVX2"]),
        ],
    },
    "x86-msvc-6.0": {
        "isa": "x86-msvc",
        "base_flags": "/O2 /Oy /GR-",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("frame", ["/Oy", "/Oy-"]),
            ("fp", ["", "/Op"]),
            ("cpu", ["", "/G5", "/G6"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("eh", ["", "/EHsc"]),
        ],
    },
    "x86-msvc-2003": {
        "isa": "x86-msvc",
        "base_flags": "/O2 /GS- /Oy /GR-",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("frame", ["/Oy", "/Oy-"]),
            ("fp", ["", "/Op"]),
            ("arch", ["", "/arch:SSE", "/arch:SSE2"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("eh", ["", "/EHsc"]),
        ],
    },
    "x86-msvc": {
        "isa": "x86-msvc",
        "base_flags": "/O2 /GS- /Oy /GR- /fp:precise",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("fp", ["/fp:precise", "/fp:fast"]),
            ("frame", ["/Oy", "/Oy-"]),
            ("arch", ["", "/arch:SSE", "/arch:SSE2"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("eh", ["", "/EHsc"]),
        ],
    },
    "x86-borland": {
        "isa": "x86-borland",
        "base_flags": "-5 -O2 -k- -x- -pr -ff -a4",
        "groups": [
            ("opt", ["-O2", "-O1", "-Od"]),
            ("cpu", ["-5", "-6", "-4", "-3"]),
            ("call", ["-pr", "-pc", "-p", "-ps"]),
            ("frame", ["-k-", "-k"]),
            ("fp", ["-ff", "-ff-"]),
            ("eh", ["-x-", "-x"]),
            ("align", ["-a4", "-a1", "-a2", "-a8"]),
            ("register", ["", "-r-"]),
        ],
    },
    "ppc-msvc-x360": {
        "isa": "ppc-mwcc",
        "base_flags": "/O2 /GS- /GR- /fp:fast",
        "groups": [
            ("opt", ["/O2", "/O1", "/Ox", "/Od"]),
            ("fp", ["/fp:fast", "/fp:precise"]),
            ("inline", ["/Ob2", "/Ob1", "/Ob0"]),
            ("gs", ["/GS-", "/GS"]),
            ("rtti", ["/GR-", "/GR"]),
        ],
    },
    "ppc-mwcc": {
        "isa": "ppc-mwcc",
        "base_flags": "-O4,p -fp hard -fp_contract on",
        "groups": [
            ("opt", ["-O4,p", "-O4,s", "-O2", "-O1", "-O0"]),
            ("fp_contract", ["-fp_contract on", "-fp_contract off"]),
            ("lmw", ["-use_lmw_stmw on", "-use_lmw_stmw off"]),
            ("inline", ["-inline auto", "-inline off", "-inline deferred"]),
            ("ipa", ["-ipa file", "-ipa off"]),
        ],
    },
    "mips-ido": {
        "isa": "mips-ido",
        "base_flags": "-O2 -mips2 -non_shared",
        "groups": [
            ("opt", ["-O2", "-O1", "-O0", "-O3"]),
            ("isa", ["-mips2", "-mips1"]),
            ("gnum", ["-G 0", "-G 8"]),
            ("pic", ["-non_shared", "-KPIC"]),
        ],
    },
    "arm-agbcc": {
        "isa": "arm-gcc",
        "base_flags": "-O2 -mthumb-interwork",
        "groups": [
            ("opt", ["-O2", "-O1", "-O0"]),
            ("interwork", ["-mthumb-interwork", ""]),
            ("frame", ["-fomit-frame-pointer", "-fno-omit-frame-pointer"]),
            ("hex", ["", "-fhex-asm"]),
        ],
    },
    "gcc-clang": {
        "isa": "x64-gcc",
        "base_flags": "-O2",
        "groups": [
            ("opt", ["-O2", "-O1", "-O3", "-Os", "-O0"]),
            ("fp", ["", "-ffast-math", "-fno-math-errno"]),
            ("frame", ["", "-fomit-frame-pointer", "-fno-omit-frame-pointer"]),
            ("inline", ["", "-fno-inline"]),
            ("unroll", ["", "-funroll-loops"]),
        ],
    },
}


def resolve_bisect_profile(toolchain: str, isa_override: str = "") -> dict[str, Any]:
    """Pick the best switch-group profile and default ISA pack for a given toolchain slug."""
    tc = (toolchain or "").strip().lower()
    if tc.startswith("x64/msvc"):
        if any(tok in tc for tok in ("19.2", "2019", "vc16", "16.11", "19.3", "19.4", "2022", "vc17")):
            prof = dict(BISECT_PROFILES["x64-msvc-19.29"])
        elif any(tok in tc for tok in ("19.1", "2017", "vc15", "15.9")):
            prof = dict(BISECT_PROFILES["x64-msvc-19.16"])
        else:
            prof = dict(BISECT_PROFILES["x64-msvc"])
    elif matchm.compiler_id(tc).startswith(("x86/msvc-6.0", matchm.VC6_UNKNOWN)):
        prof = dict(BISECT_PROFILES["x86-msvc-6.0"])
    elif tc == "x86/msvc-2003":
        prof = dict(BISECT_PROFILES["x86-msvc-2003"])
    elif tc.startswith("x86/msvc"):
        prof = dict(BISECT_PROFILES["x86-msvc"])
    elif tc.startswith(("x86/borland", "x86/bcc32")):
        prof = dict(BISECT_PROFILES["x86-borland"])
    elif tc.startswith("ppc/msvc"):
        prof = dict(BISECT_PROFILES["ppc-msvc-x360"])
    elif tc.startswith("ppc/mwcc"):
        prof = dict(BISECT_PROFILES["ppc-mwcc"])
    elif tc.startswith("mips/ido"):
        prof = dict(BISECT_PROFILES["mips-ido"])
    elif tc.startswith("arm/agbcc") or tc.startswith("arm/old-agbcc"):
        prof = dict(BISECT_PROFILES["arm-agbcc"])
    else:
        prof = dict(BISECT_PROFILES["gcc-clang"])
        if matchm.parse_toolchain(tc).family == "clang-msvc":
            prof["isa"] = "x64-msvc"
        elif tc.startswith("aarch64/"):
            prof["isa"] = "aarch64-gcc"
        elif tc.startswith("arm/"):
            prof["isa"] = "arm-gcc"
            prof["base_flags"] = "-O2 -mcpu=arm7tdmi -mthumb"
        elif tc.startswith("mips/"):
            prof["isa"] = "mips-ido"
            prof["base_flags"] = "-O2 -mno-abicalls -fno-pic"
        elif tc.startswith("ppc/"):
            prof["isa"] = "ppc-mwcc"
        elif tc.startswith("sh4/"):
            prof["isa"] = "sh4-gcc"
            prof["base_flags"] = "-O2 -m4"
        elif tc.startswith("m68k/"):
            prof["isa"] = "m68k-gcc"
        elif tc.startswith("x86/"):
            prof["isa"] = "x86-msvc"
    if isa_override:
        prof["isa"] = isa_override
    return prof


def _norm_flags(flag_str: str) -> str:
    return re.sub(r"\s+", " ", (flag_str or "").strip())


def apply_group_toggle(current_flags: str, group_options: list[str], chosen: str) -> str:
    """Replace any existing member of `group_options` inside `current_flags` with `chosen`."""
    cur = _norm_flags(current_flags)
    # Remove longest multi-token options first (e.g. "-fp_contract off" before "-fp")
    non_empty = sorted((o for o in group_options if o.strip()), key=len, reverse=True)
    for opt in non_empty:
        pat = r"(?:^|\s)" + re.escape(opt.strip()) + r"(?=\s|$)"
        cur = re.sub(pat, " ", cur)
    cur = _norm_flags(cur)
    if chosen.strip():
        cur = _norm_flags(f"{cur} {chosen.strip()}")
    return cur


def _parse_custom_toggles(raw_toggles: list[str] | None) -> list[tuple[str, list[str]]]:
    """Parse user `--toggle` specs. Supports either `optA|optB|optC` or a single toggle `flag` (on/off)."""
    groups: list[tuple[str, list[str]]] = []
    for idx, spec in enumerate(raw_toggles or [], 1):
        s = (spec or "").strip()
        if not s:
            continue
        if "|" in s:
            opts = [p.strip() for p in s.split("|")]
            groups.append((f"custom{idx}", opts))
        else:
            groups.append((f"custom{idx}", ["", s]))
    return groups


def _rank_key(item: dict[str, Any]) -> tuple[float, int, float, int]:
    """Higher is better: (score, -diff_rows, exact_pct, -len(flags))."""
    return (
        float(item.get("score", 0.0)),
        -int(item.get("diff_rows", 9999)),
        float(item.get("exact_pct", 0.0)),
        -len(item.get("flags", "")),
    )


def run_bisect(
    source: str,
    target_asm_text: str,
    *,
    toolchain: str,
    symbol: str = "probe_fn",
    lang: str = "",
    isa_id: str = "",
    base_flags: str = "",
    toggles: list[str] | None = None,
    max_rounds: int = 5,
    minimize: bool = True,
    url: str = "https://odl.hashemlabs.com",
    api_key: str = "",
    offline: bool | None = None,
    remote: bool = False,
    toolchains_path: str | None = None,
    opener=None,
) -> dict[str, Any]:
    """Run zero-leak coordinate-descent compiler flag bisection for one toolchain.

    ZERO target assembly bytes ever leave this machine. Defaults to local-first when `offline is None`
    and `remote is False`: if `toolchain` is discovered locally, compiles strictly offline.
    """
    if offline is True and remote:
        raise ValueError("cannot specify both --local/--offline and --remote")
    tc = (toolchain or "").strip()
    if not tc:
        raise ValueError("toolchain is required (e.g. x64/msvc-17.00, x86/msvc-2003, ppc/mwcc-2.4.7)")

    # Enforce clean-room guard on source before any compile
    guardm.check_content(source, "source")

    if offline is True:
        use_offline = True
    elif remote or offline is False or opener is not None:
        use_offline = False
    else:
        reg = tcm.discover_toolchains(config_path=toolchains_path)
        if tcm.resolve_toolchain(tc, reg) is not None:
            use_offline = True
        else:
            raise RuntimeError(
                f"toolchain {tc!r} not found locally (checked CWD, parent dirs, PATH, and ODL_TOOLCHAINS). "
                f"Pass --remote to compile this clean-room snippet on {url} (target ASM stays local), or --toolchains <path>."
            )

    if not use_offline and opener is None:
        print(f"[odl bisect] compiling clean-room snippet on remote farm {url} (target ASM stays local)", file=sys.stderr)

    prof = resolve_bisect_profile(tc, isa_override=isa_id)
    isa = prof["isa"]
    start_flags = _norm_flags(base_flags) if base_flags.strip() else _norm_flags(prof["base_flags"])
    groups: list[tuple[str, list[str]]] = list(prof["groups"])
    if toggles:
        groups = _parse_custom_toggles(toggles) + groups

    target_insns = fpm.parse_target_asm(target_asm_text, isa)
    if not target_insns:
        raise ValueError("target assembly contained no recognisable instructions")

    lang_eff = (lang or "").strip().lower() or ("c" if tc.startswith(("mips/ido", "arm/agbcc", "arm/old-agbcc")) else "cpp")
    key = api_key or os.environ.get("ODL_API_KEY", "").strip()

    cache: dict[str, dict[str, Any]] = {}
    total_compiles = 0

    def evaluate_batch(flag_candidates: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
        """Evaluate list of `(group_name, toggle_val, flags_str)` with deduplication."""
        nonlocal total_compiles
        to_run: list[dict[str, str]] = []
        meta_by_flags: dict[str, tuple[str, str]] = {}
        ordered_flags: list[str] = []

        for gname, tval, fl in flag_candidates:
            nfl = _norm_flags(fl)
            if nfl in meta_by_flags:
                continue
            meta_by_flags[nfl] = (gname, tval)
            ordered_flags.append(nfl)
            if nfl not in cache:
                # Validate allowlisted flags cleanly before queueing
                try:
                    probem.validate_probe_flags(nfl, tc)
                except Exception as e:
                    cache[nfl] = {
                        "flags": nfl,
                        "status": "rejected",
                        "error": str(e),
                        "score": 0.0,
                        "exact_pct": 0.0,
                        "mnemonic_pct": 0.0,
                        "diff_rows": len(target_insns),
                        "verdict": "REJECTED",
                        "instructions": [],
                    }
                    continue
                to_run.append({"label": f"{gname}:{tval or 'off'}"[:48], "toolchain": tc, "flags": nfl})

        if to_run:
            total_compiles += len(to_run)
            if use_offline:
                compiled = fpm._compile_cells_offline(
                    source, symbol, lang_eff, to_run, toolchains_path=toolchains_path
                )
            else:
                compiled = fpm._compile_cells_remote(
                    source, symbol, lang_eff, to_run, url, api_key=key, opener=opener
                )
            for item in compiled:
                nfl = _norm_flags(item.get("flags", ""))
                res = item.get("result") or {}
                insns = res.get("a_instructions") or res.get("instructions") or []
                unmeasured = str(res.get("not_measured") or "")     # a flag was dropped: this is the code of other flags
                err = str(res.get("error") or unmeasured)
                if item.get("status") != "done" or not insns or unmeasured:
                    cache[nfl] = {
                        "flags": nfl,
                        "status": "error" if unmeasured else item.get("status", "error"),
                        "error": err or f"status={item.get('status')}",
                        "score": 0.0,
                        "exact_pct": 0.0,
                        "mnemonic_pct": 0.0,
                        "diff_rows": len(target_insns),
                        "verdict": "NOT MEASURED" if unmeasured else "COMPILE ERROR",
                        "instructions": [],
                    }
                else:
                    sc = fpm.score_asm_similarity(target_insns, insns, isa)
                    cache[nfl] = {
                        "flags": nfl,
                        "status": "done",
                        "error": "",
                        "instructions": insns,
                        **sc,
                    }

        out: list[dict[str, Any]] = []
        for nfl in ordered_flags:
            gname, tval = meta_by_flags[nfl]
            rec = dict(cache[nfl])
            rec["group"] = gname
            rec["toggle"] = tval
            out.append(rec)
        return out

    # Round 0: Baseline evaluation
    base_res = evaluate_batch([("baseline", start_flags, start_flags)])[0]
    best = dict(base_res)
    trace: list[dict[str, Any]] = [{
        "round": 0,
        "action": "baseline",
        "group": "baseline",
        "toggle": start_flags,
        "flags": best["flags"],
        "score": best["score"],
        "diff_rows": best["diff_rows"],
        "delta_score": 0.0,
        "verdict": best["verdict"],
        "tried": 1,
    }]

    converged = best["score"] >= 100.0
    rounds_run = 0

    for r_idx in range(1, max(1, int(max_rounds)) + 1):
        if converged:
            break
        rounds_run = r_idx
        neighbors: list[tuple[str, str, str]] = []
        cur_fl = best["flags"]
        for gname, opts in groups:
            for opt in opts:
                cand_fl = apply_group_toggle(cur_fl, opts, opt)
                if cand_fl != cur_fl and cand_fl not in cache:
                    neighbors.append((gname, opt or "(none)", cand_fl))
        if not neighbors:
            converged = True
            break

        scored = evaluate_batch(neighbors)
        valid = [s for s in scored if s["status"] == "done"]
        if not valid:
            break
        valid.sort(key=_rank_key, reverse=True)
        winner = valid[0]

        if _rank_key(winner) > _rank_key(best):
            delta = round(winner["score"] - best["score"], 1)
            best = dict(winner)
            trace.append({
                "round": r_idx,
                "action": "adopt",
                "group": winner["group"],
                "toggle": winner["toggle"],
                "flags": winner["flags"],
                "score": winner["score"],
                "diff_rows": winner["diff_rows"],
                "delta_score": delta,
                "verdict": winner["verdict"],
                "tried": len(neighbors),
            })
            if best["score"] >= 100.0:
                converged = True
                break
        else:
            trace.append({
                "round": r_idx,
                "action": "converged",
                "group": "",
                "toggle": "",
                "flags": best["flags"],
                "score": best["score"],
                "diff_rows": best["diff_rows"],
                "delta_score": 0.0,
                "verdict": best["verdict"],
                "tried": len(neighbors),
            })
            converged = True
            break

    # Optional minimal flag pruning pass: drop any switch that doesn't hurt the winning score
    pruned_removed: list[str] = []
    if minimize and best["status"] == "done" and best["score"] > 0:
        # Group multi-token flags like "-fp hard" or "-G 0" safely via group options
        tokens = _split_flag_units(best["flags"], groups)
        if len(tokens) > 1:
            changed = True
            while changed and len(tokens) > 1:
                changed = False
                prune_cands: list[tuple[str, str, str]] = []
                for idx_t, tok in enumerate(tokens):
                    without = _norm_flags(" ".join(t for j, t in enumerate(tokens) if j != idx_t))
                    if without and without != best["flags"]:
                        prune_cands.append(("prune", f"-{tok}", without))
                if not prune_cands:
                    break
                p_res = evaluate_batch(prune_cands)
                keep_drop = [
                    r for r in p_res
                    if r["status"] == "done"
                    and r["score"] >= best["score"]
                    and r["diff_rows"] <= best["diff_rows"]
                ]
                if keep_drop:
                    keep_drop.sort(key=_rank_key, reverse=True)
                    chosen = keep_drop[0]
                    dropped = chosen["toggle"].lstrip("-")
                    pruned_removed.append(dropped)
                    best = dict(chosen)
                    tokens = _split_flag_units(best["flags"], groups)
                    changed = True
            if pruned_removed:
                trace.append({
                    "round": rounds_run + 1,
                    "action": "minimize",
                    "group": "prune",
                    "toggle": ", ".join(f"-{x}" for x in pruned_removed),
                    "flags": best["flags"],
                    "score": best["score"],
                    "diff_rows": best["diff_rows"],
                    "delta_score": 0.0,
                    "verdict": best["verdict"],
                    "tried": len(pruned_removed),
                })

    aligned = pgm.align_asm_diff(target_insns, best.get("instructions") or []) if best.get("instructions") else None
    return {
        "toolchain": tc,
        "isa": isa,
        "mode": "offline" if use_offline else "remote",
        "zero_leak": True,
        "target_insn_count": len(target_insns),
        "total_compiles": total_compiles,
        "converged": converged,
        "baseline": {
            "flags": base_res["flags"],
            "score": base_res["score"],
            "diff_rows": base_res["diff_rows"],
            "verdict": base_res["verdict"],
        },
        "best": {
            "flags": best["flags"],
            "score": best["score"],
            "exact_pct": best.get("exact_pct", 0.0),
            "mnemonic_pct": best.get("mnemonic_pct", 0.0),
            "diff_rows": best["diff_rows"],
            "verdict": best["verdict"],
            "uncompared": best.get("uncompared") or [],
            "error": best.get("error", ""),
        },
        "pruned_flags": pruned_removed,
        "trace": trace,
        "aligned_diff": aligned,
    }


def _split_flag_units(flag_str: str, groups: list[tuple[str, list[str]]]) -> list[str]:
    """Split a flag string into atomic flag units (keeping multi-word options like `-fp hard` intact)."""
    s = _norm_flags(flag_str)
    multi = sorted(
        {o.strip() for _, opts in groups for o in opts if " " in o.strip()},
        key=len,
        reverse=True,
    )
    units: list[str] = []
    for m in multi:
        pat = r"(?:^|\s)" + re.escape(m) + r"(?=\s|$)"
        if re.search(pat, s):
            units.append(m)
            s = _norm_flags(re.sub(pat, " ", s))
    if s:
        try:
            units.extend(shlex.split(s, posix=True))
        except ValueError:
            units.extend(s.split())
    return units


def format_bisect_report(res: dict[str, Any], *, show_diff: bool = False) -> str:
    b = res["best"]
    base = res["baseline"]
    lines = [
        f"ODL Zero-Leak Flag Bisector  [{res['toolchain']} · isa={res['isa']} · mode={res['mode']}]",
        f"Target ASM: {res['target_insn_count']} instructions (scored 100% locally — NEVER uploaded)",
        f"Baseline:   {base['score']:5.1f}% ({base['diff_rows']} diff rows)  {base['flags']}",
        f"Best Flags: {b['score']:5.1f}% ({b['diff_rows']} diff rows, {b['verdict']})  {b['flags']}",
        f"Evaluated:  {res['total_compiles']} clean-room compiles across {len(res['trace'])} step(s)",
        *([f"Not compared: {', '.join(b['uncompared'])}"] if b.get("uncompared") else []),
        "",
        "Bisection Trace:",
    ]
    for step in res["trace"]:
        delta = f" (+{step['delta_score']:.1f}%)" if step.get("delta_score", 0) > 0 else ""
        lines.append(
            f"  R{step['round']} [{step['action']:<9}] {step['score']:5.1f}%{delta:<10} "
            f"diff={step['diff_rows']:<3}  {step['group']}:{step['toggle']}  ->  {step['flags']}"
        )
    if res.get("pruned_flags"):
        lines.append(f"\nPruned redundant flags: {', '.join(res['pruned_flags'])}")
    if show_diff and res.get("aligned_diff"):
        lines.append("\nAligned Local Diff (Target vs Best Flags):")
        for row in (res["aligned_diff"].get("rows") or [])[:40]:
            mark = {"same": " ", "changed": "~", "only_a": "-"}.get(row["kind"], "+")
            lines.append(f"  {mark} {(row.get('a') or ''):<36} | {row.get('b') or ''}")
    return "\n".join(lines)
