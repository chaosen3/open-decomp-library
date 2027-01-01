"""Unified CLI for The Open Decompilation Library (`odl`).

Subcommands:
  odl isa list | show <pack>
  odl profile list | show <name>
  odl diff [--isa PACK] [--symbol NAME] [--explain] [--json] [--query --url URL] [FILE|-]
  odl decompme <SLUG_OR_URL> [--isa PACK] [--toolchain TC] [--url URL] [--no-query] [--explain] [--json]
  odl watch <PATH...> [--cmd CMD] [--diff-file FILE] [--isa PACK] [--toolchain TC] [--url URL] [--no-query] [--once]
  odl skill [--install DIR]
  odl my-records [--claim ID] [--target REF] [--limit N] [--url URL]
  odl withdraw-applied (<CLAIM_ID> --target REF | --record-id N) --model MODEL [--reason TEXT] [--url URL]
  odl withdraw-match <RECORD_ID> --model MODEL [--reason TEXT] [--url URL]
  odl toolchains [--toolchains FILE] [--json]
  odl probe validate <PATH> | verify <PATH> [--toolchains FILE] [--show-asm] [--json]
  odl cross-check --from TC --to TC [--url URL | --claims FILE] [--out FILE] [--submit]
  odl cross-check --from-file FILE [--submit --url URL]
  odl init --db FILE [--profile commons] [--seed-probes DIR] [--seed-roadmaps FILE] [--admin LOGIN]
  odl key create --db FILE --login LOGIN [--label LABEL] [--checker]
  odl import-facts --format spore-names|spore-repo|objdiff-report --input FILE --out facts.sqlite3 [--profile spore]
  odl sync --db FILE --upstream URL_OR_JSON [--profile commons] [--mirror | --import] [--force]
  odl serve --db FILE [--facts FILE] [--profile commons] [--host 127.0.0.1] [--port 8080] [--seed-probes DIR] [--seed-roadmaps FILE]
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sqlite3
import sys
import time

from . import (
    __version__,
    backup as backupm,
    bisect as bisectm,
    checker as checkerm,
    companion as compm,
    crosscheck as crossm,
    diff as diffm,
    facts as factsm,
    fingerprint as fpm,
    matching as matchm,
    importers as impm,
    isa as isam,
    probe as probem,
    profiles as profm,
    prove as provem,
    server as srvm,
    store,
    toolchains as tcm,
    web_auth as authm,
)


def _read_text(path: str) -> str:
    """A text file, or the standard input for "-", in whatever encoding the tools of the user write."""
    raw = sys.stdin.buffer.read(diffm.MAX_INPUT) if path == "-" else pathlib.Path(path).read_bytes()[:diffm.MAX_INPUT]
    return diffm.decode_text(raw)


_SOURCE_NAME = re.compile(r"[^\s;{}()]+\.(?:c|cc|cpp|cxx|c\+\+|h|hpp|inl|i|ii)", re.I)


def _source_text(arg: str) -> str:
    """Source code, or the contents of the file `arg` names. The name of a missing file is not compiled as code."""
    if "\n" not in arg and len(arg) < 1000 and pathlib.Path(arg).is_file():
        return _read_text(arg)
    if _SOURCE_NAME.fullmatch(arg.strip()):
        raise FileNotFoundError(f"no such source file: {arg}")
    return arg


def _cmd_isa(args: argparse.Namespace) -> int:
    if args.isa_action == "list":
        for pid in isam.list_packs():
            p = isam.load_pack(pid)
            print(f"{p.id:<14} arch={p.arch:<6} symptoms={len(p.symptoms):<2} patterns={len(p.patterns):<2}  {p.description}")
        return 0
    if args.isa_action == "show":
        p = isam.load_pack(args.pack)
        if args.json:
            print(json.dumps({
                "id": p.id, "arch": p.arch, "chain": list(p.chain), "description": p.description,
                "symptoms": [{"id": s.id, "help": s.help} for s in p.symptoms],
                "patterns": [{"id": x.id, "help": x.help} for x in p.patterns],
                "extra_detectors": list(p.asm.extra_detectors),
            }, indent=2))
            return 0
        print(f"ISA pack: {p.id} (arch={p.arch}, chain={' -> '.join(p.chain)})")
        print(f"  {p.description}")
        print(f"\nSymptoms ({len(p.symptoms)}):")
        for s in p.symptoms:
            print(f"  {s.id:<20} {s.help}")
        print(f"\nPatterns ({len(p.patterns)}):")
        for x in p.patterns:
            print(f"  {x.id:<20} {x.help}")
        return 0
    return 2


def _cmd_profile(args: argparse.Namespace) -> int:
    if args.profile_action == "list":
        for pid in profm.list_profiles():
            p = profm.load_profile(pid)
            print(f"{p.id:<14} mode={p.mode:<8} isa={p.default_isa:<10} public={str(p.public_read):<5}  {p.title}")
        return 0
    if args.profile_action == "show":
        p = profm.load_profile(args.name)
        print(json.dumps(p.to_dict(), indent=2))
        return 0
    return 2


def _cmd_toolchains(args: argparse.Namespace) -> int:
    reg = tcm.discover_toolchains(config_path=args.toolchains)
    if args.json:
        print(json.dumps({"toolchains": [tc.to_dict() for tc in reg.values()]}, indent=2))
        return 0
    if not reg:
        print("no local toolchains discovered (pass --toolchains toolchains.json or set ODL_MSVC_ROOTS).")
        return 0
    for tc in reg.values():
        al = f"  aliases={','.join(tc.aliases)}" if tc.aliases else ""
        ver = f" v{tc.version}" if tc.version else ""
        print(f"{tc.id:<20} driver={tc.driver:<6} isa={tc.isa_pack:<10}{ver}  {tc.compiler}{al}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    pack = isam.load_pack(args.isa)
    text = _read_text(args.file or "-")
    feats = diffm.analyse_diff(text, pack, symbol=args.symbol or "")
    wire = diffm.build_wire_query(feats, pack, toolchain=args.toolchain or "")
    seen = diffm.parse_diff(text, pack, symbol=args.symbol or "")
    understood = bool(not text.strip() or seen.orig or seen.new or seen.rows or feats["symptoms"] or feats["patterns"]
                      or any((ins := diffm._clean_instr(row)) and (" " not in ins or re.search(r"[\d,\[(%]", ins) or pack.asm.registers.search(ins))
                             for row in seen.other.splitlines()))

    if args.json and not args.query:
        out = {
            "isa": feats["isa"],
            "arch": feats["arch"],
            "format": feats["format"],
            "symbol": feats["symbol"],
            "diff_rows": feats["diff_rows"],
            "symptoms": feats["symptoms"],
            "patterns": feats["patterns"],
            "wire_query": wire,
        }
        if args.explain:
            out["symptom_reasons"] = feats["symptom_reasons"]
            out["pattern_reasons"] = feats["pattern_reasons"]
        print(json.dumps(out, indent=2))
        return 0 if understood else 1
    if not understood:
        print("no instructions recognised in this input. Give a diff of two listings (objdiff JSON, `-`/`+` lines or `left | right` rows), "
              "and the processor with --isa.", file=sys.stderr)
        return 1

    if not text.strip():
        print("the input is empty: nothing to compare.", file=sys.stderr)      # as a diff of two equal files is

    print(f"isa: {feats['isa']} ({feats['arch']})  format: {feats['format']}"
          + (f"  symbol: {feats['symbol']}" if feats["symbol"] else ""))
    print("symptoms: " + (", ".join(feats["symptoms"]) if feats["symptoms"] else "none recognised"))
    if args.explain:
        for s in feats["symptoms"]:
            print(f"  {s}: {feats['symptom_reasons'][s]}")
    print("patterns: " + (", ".join(feats["patterns"]) if feats["patterns"] else "none recognised"))
    if args.explain:
        for p in feats["patterns"]:
            print(f"  {p}: {feats['pattern_reasons'][p]}")

    if not args.query:
        return 0

    url = (args.url or os.environ.get("ODL_URL") or "").strip()
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    if not url:
        print("--query requires --url (or ODL_URL).", file=sys.stderr)
        return 2
    res, sent = diffm.query_library(feats, pack, url, key=key, toolchain=args.toolchain or "")
    if args.json:
        print(json.dumps({"sent": sent, "response": res}, indent=2))
        return 0 if res.get("ok") else 1
    print("wire query sent: " + json.dumps(sent))
    if not res.get("ok"):
        print("query failed: " + str(res.get("error", "unknown error")), file=sys.stderr)
        return 1
    for c in res.get("results") or []:
        r = c.get("results") or {}
        diag = " [diagnostic-only]" if "diagnostic-only" in (c.get("tags") or []) else ""
        print(f"  {c.get('id')}  overlap={c.get('overlap')}  match={r.get('matched', 0)}  [{store.claim_standing(c)}]{diag}  {c.get('title')}")
        if c.get("fix"):
            print(f"    fix: {c['fix']}")
    others = [c for c in res.get("cross_checked") or [] if not c.get("also_in_results")]
    if others:
        print("rules of other compilers whose probe also holds here:")
    for c in others:
        x = c["cross_check"]
        print(f"  {c.get('id')}  written for {x['written_for']}, checked on {x['toolchain']} {x['created_at'][:10]}"
              f"{' (older revision)' if x['stale'] else ''}  {c.get('title')}")
        if c.get("fix"):
            print(f"    fix: {c['fix']}")
    return 0


def _cmd_decompme(args: argparse.Namespace) -> int:
    src_ov = ""
    if getattr(args, "source", ""):
        sp = pathlib.Path(args.source)
        src_ov = sp.read_text(encoding="utf-8", errors="replace") if sp.is_file() else args.source
    try:
        res = compm.analyze_decompme(
            args.scratch or "",
            file_path=args.file or "",
            isa_override=args.isa or "",
            toolchain_override=args.toolchain or "",
            url=args.url or "",
            query=not args.no_query,
            limit=args.limit,
            api_base=args.api_base or compm.DEFAULT_DECOMPME_API,
            run_bisect=bool(getattr(args, "bisect", False)),
            run_fingerprint=bool(getattr(args, "fingerprint", False)),
            source_override=src_ov,
            base_flags=getattr(args, "base_flags", "") or "",
            offline=bool(getattr(args, "offline", False)),
            toolchains_path=getattr(args, "toolchains", None),
        )
    except (ValueError, RuntimeError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(compm.format_decompme_report(res, explain=args.explain))
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    if not args.watch_cmd and not args.diff_file:
        print("odl watch requires --cmd \"...\" or --diff-file PATH (or both).", file=sys.stderr)
        return 2
    try:
        sess = compm.WatchSession(
            args.paths,
            isa=args.isa,
            toolchain=args.toolchain or "",
            symbol=args.symbol or "",
            cmd=args.watch_cmd or "",
            diff_file=args.diff_file or "",
            url=args.url or "",
            query=not args.no_query,
            limit=args.limit,
            cmd_timeout=args.timeout,
        )
    except (ValueError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return sess.watch_loop(
        interval=args.interval,
        once=args.once,
        max_cycles=args.max_cycles,
        json_mode=args.json,
        explain=args.explain,
    )


def _cmd_skill(args: argparse.Namespace) -> int:
    text = srvm.render_skill_md()
    if args.install:
        dest = pathlib.Path(args.install)
        if dest.name.lower() != "skill.md":
            dest = dest / "SKILL.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8", newline="\n")
        print(f"Installed ODL Agent Skill -> {dest}")
        return 0
    sys.stdout.write(text)
    return 0


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    if args.list_suites:
        suites = fpm.list_suites()
        if args.json:
            print(json.dumps({"suites": suites}, indent=2))
        else:
            for s in suites:
                print(f"{s['id']:<14} isa={s['isa']:<12} cells={s['cell_count']:<2}  {s['title']}")
        return 0
    if not args.source or not args.target:
        print("odl fingerprint requires <source_file> and --target <target_asm_file> (or --list-suites).", file=sys.stderr)
        return 2
    src_text = _read_text(args.source)
    tgt_text = _read_text(args.target)
    try:
        res = fpm.run_fingerprint(
            src_text,
            tgt_text,
            symbol=args.symbol,
            lang=args.lang,
            suite_id=args.suite,
            isa_id=args.isa,
            url=args.url,
            offline=(True if args.offline else (False if args.remote else None)),
            remote=args.remote,
            toolchains_path=args.toolchains,
        )
    except Exception as e:
        print(f"fingerprint error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(fpm.format_fingerprint_report(res, top=args.top, show_diff=args.show_diff))
    return 0 if res.get("best") else 1


def _cmd_bisect(args: argparse.Namespace) -> int:
    if not args.source or not args.target:
        print("odl bisect requires <source_file> and --target <target_asm_file>.", file=sys.stderr)
        return 2
    src_text = _source_text(args.source)
    tgt_text = _read_text(args.target)
    try:
        res = bisectm.run_bisect(
            src_text,
            tgt_text,
            toolchain=args.toolchain,
            symbol=args.symbol,
            lang=args.lang,
            isa_id=args.isa,
            base_flags=args.base_flags,
            toggles=args.toggle or None,
            max_rounds=args.max_rounds,
            minimize=not args.no_minimize,
            url=args.url,
            offline=(True if args.offline else (False if args.remote else None)),
            remote=args.remote,
            toolchains_path=args.toolchains,
        )
    except Exception as e:
        print(f"bisect error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(bisectm.format_bisect_report(res, show_diff=args.show_diff))
    return 0 if (res.get("best") or {}).get("score", 0) > 0 else 1


def _cmd_header(args: argparse.Namespace) -> int:
    import urllib.parse
    import urllib.request

    flatten = not args.direct
    if args.facts:
        try:
            res = factsm.generate_cpp_header(args.facts, args.name, project=args.project or "", flatten=flatten)
        except Exception as e:
            print(f"header error: {e}", file=sys.stderr)
            return 1
    else:
        base = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").rstrip("/")
        qs = urllib.parse.urlencode({
            "name": args.name,
            "project": args.project or "",
            "flatten": "1" if flatten else "0",
        })
        req = urllib.request.Request(f"{base}/api/v1/facts/header?{qs}", headers={"Accept": "application/json", "User-Agent": f"odl-cli/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                res = json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            print(f"header error: {e}", file=sys.stderr)
            return 1
        if not res.get("ok"):
            print(f"header error: {res.get('error', 'not found')}", file=sys.stderr)
            return 1

    if args.out:
        pathlib.Path(args.out).write_text(res["header_cpp"], encoding="utf-8", newline="\n")
        print(f"Wrote {res['name']} ({res['project']}, {res['size_hex']}) -> {args.out}")
        return 0
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        sys.stdout.write(res["header_cpp"])
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    import urllib.request

    base = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").rstrip("/")
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    ua = f"odl-doctor/{__version__}"
    report: dict[str, object] = {
        "odl_version": __version__,
        "python": sys.version.split()[0],
        "url": base,
        "api_key_set": bool(key),
        "checks": {},
    }
    checks: dict[str, object] = {}
    all_ok = True

    # 1. Local toolchains
    reg = tcm.discover_toolchains(config_path=args.toolchains)
    checks["local_toolchains"] = {"ok": True, "count": len(reg), "ids": sorted(reg.keys())}

    # 2. Remote /healthz
    try:
        req = urllib.request.Request(f"{base}/healthz", headers={"Accept": "application/json", "User-Agent": ua})
        with urllib.request.urlopen(req, timeout=15) as r:
            hz = json.loads(r.read().decode("utf-8"))
        checks["healthz"] = {"ok": bool(hz.get("ok")), "claims": hz.get("claims"), "machine_verified": hz.get("machine_verified"), "sections": hz.get("sections")}
        if not hz.get("ok"):
            all_ok = False
    except Exception as e:
        checks["healthz"] = {"ok": False, "error": str(e)}
        all_ok = False

    # 3. Remote /mcp initialize + tools/list
    try:
        mreq = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": ua},
            method="POST",
        )
        with urllib.request.urlopen(mreq, timeout=15) as r:
            mr = json.loads(r.read().decode("utf-8"))
        sinfo = ((mr.get("result") or {}).get("serverInfo") or {})
        mreq2 = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": ua},
            method="POST",
        )
        with urllib.request.urlopen(mreq2, timeout=15) as r2:
            tlist = ((json.loads(r2.read().decode("utf-8")).get("result") or {}).get("tools") or [])
        checks["mcp"] = {"ok": bool(sinfo.get("name")), "server": sinfo.get("name"), "version": sinfo.get("version"), "tools": len(tlist)}
    except Exception as e:
        checks["mcp"] = {"ok": False, "error": str(e)}
        all_ok = False

    # 4. Live worker farm
    try:
        wreq = urllib.request.Request(f"{base}/api/v1/workers", headers={"Accept": "application/json", "User-Agent": ua})
        with urllib.request.urlopen(wreq, timeout=15) as r:
            wr = json.loads(r.read().decode("utf-8"))
        checks["workers"] = {"ok": True, "online_compilers": wr.get("online_compilers", 0)}
    except Exception as e:
        checks["workers"] = {"ok": False, "error": str(e)}

    # 5. Optional API key auth check via whoami (never prints key!)
    if key:
        try:
            areq = urllib.request.Request(
                f"{base}/api/v1/whoami",
                data=b"{}",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}", "User-Agent": ua},
                method="POST",
            )
            with urllib.request.urlopen(areq, timeout=15) as r:
                ar = json.loads(r.read().decode("utf-8"))
            checks["auth"] = {"ok": bool(ar.get("ok")), "login": ((ar.get("actor") or {}).get("login") or ar.get("login") or "")}
        except Exception as e:
            checks["auth"] = {"ok": False, "error": str(e)}
            all_ok = False

    report["checks"] = checks
    report["ok"] = all_ok
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"ODL Doctor v{__version__}  (Python {report['python']} · {base})")
        for k, v in checks.items():
            mark = "OK  " if (isinstance(v, dict) and v.get("ok")) else "FAIL"
            detail = ", ".join(f"{dk}={dv}" for dk, dv in (v.items() if isinstance(v, dict) else []) if dk != "ok")
            print(f"  [{mark}] {k:<18} {detail}")
        if not key:
            print("  [INFO] ODL_API_KEY unset — read-only MCP/CLI works; set ODL_API_KEY to post applied/record-match/claims.")
    return 0 if all_ok else 1


def _cmd_applied(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").strip()
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    if not key:
        print("odl applied requires ODL_API_KEY in the environment (mint one at /keys).", file=sys.stderr)
        return 2
    verdict = "no effect" if args.verdict == "no-effect" else args.verdict
    payload = {
        "id": args.claim_id,
        "target": args.target,
        "verdict": verdict,
        "note": args.note or "",
        "model": args.model,
        "harness": args.harness,
    }
    res = checkerm._api_call(url, "applied", payload, key)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_record_match(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").strip()
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    if not key:
        print("odl record-match requires ODL_API_KEY in the environment (mint one at /keys).", file=sys.stderr)
        return 2
    claims = [c.strip() for c in (args.claims or "").split(",") if c.strip()]
    payload = {
        "target": args.target,
        "technique": args.technique,
        "verdict": args.verdict,
        "claims": claims,
        "model": args.model,
        "harness": args.harness,
    }
    res = checkerm._api_call(url, "record_match", payload, key)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _records_call(url: str, tool: str, body: dict[str, Any], key: str) -> dict[str, Any]:
    """A call of a tool that servers up to 0.5.14 do not have."""
    res = checkerm._api_call(url, tool, body, key)
    if str(res.get("error") or "").startswith("unknown tool"):
        res["error"] = f"{url} does not know {tool}: it runs odl 0.5.14 or older"
    return res


def _cmd_my_records(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").strip()
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    if not key:
        print("odl my-records requires ODL_API_KEY in the environment (mint one at /keys).", file=sys.stderr)
        return 2
    res = _records_call(url, "my_records", {"claim": args.claim, "target": args.target, "limit": args.limit}, key)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_withdraw(args: argparse.Namespace) -> int:
    """`withdraw-applied` and `withdraw-match`."""
    url = (args.url or os.environ.get("ODL_URL") or "https://odl.hashemlabs.com").strip()
    key = (os.environ.get("ODL_API_KEY") or "").strip()
    if not key:
        print(f"odl {args.cmd} requires ODL_API_KEY in the environment (mint one at /keys).", file=sys.stderr)
        return 2
    payload = {"reason": args.reason, "model": args.model, "harness": args.harness}
    if args.cmd == "withdraw-applied":
        if not args.record_id and not (args.claim_id and args.target):
            print("odl withdraw-applied needs a claim ID and --target, or --record-id.", file=sys.stderr)
            return 2
        payload.update(id=args.claim_id, target=args.target, record_id=args.record_id)
    else:
        payload["record_id"] = args.record_id
    res = _records_call(url, args.cmd.replace("-", "_"), payload, key)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    paths = probem.load_probe_files(args.path)
    if not paths or not all(p.is_file() for p in paths):
        print(f"no probe JSON files found under {args.path}", file=sys.stderr)
        return 2

    if args.probe_action == "validate":
        failed = 0
        for p in paths:
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                probem.validate_probe_doc(doc)
                print(f"VALID  {doc['id']:<36} ({p.name})")
            except Exception as e:
                failed += 1
                print(f"ERROR  {p.name}: {e}", file=sys.stderr)
        return 1 if failed else 0

    if args.probe_action == "verify":
        reg = tcm.discover_toolchains(config_path=args.toolchains)
        results = []
        failed = unmeasured = bad = 0
        for p in paths:
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                probem.validate_probe_doc(doc)
            except ValueError as e:
                failed += 1
                bad += 1
                print(f"ERROR  {p.name}: {e}", file=sys.stderr)
                continue
            run = probem.verify_probe(doc, reg)
            results.append(run)
            if run.not_measured:
                unmeasured += 1
            elif not run.ok:
                failed += 1
            if not args.json:
                status = "PASS" if run.ok else "NOT MEASURED" if run.not_measured else "FAIL"
                ver = f" v{run.compiler_version}" if run.compiler_version else ""
                print(f"{status}  {run.probe_id:<36} [{run.toolchain}{ver}]  A={len(run.a_instructions)} B={len(run.b_instructions)}")
                if run.not_measured:
                    print(f"      {run.not_measured}")
                elif run.error:
                    print(f"      error: {run.error}")
                for c in run.checks:
                    if not c.passed or args.verbose:
                        mark = "ok" if c.passed else "FAIL"
                        print(f"      [{mark}] {c.name}: {c.detail}")
                if args.show_asm:
                    print("      --- A ---")
                    for ln in run.a_instructions:
                        print("        " + ln)
                    print("      --- B ---")
                    for ln in run.b_instructions:
                        print("        " + ln)
        if args.json:
            print(json.dumps({"passed": len(results) + bad - failed - unmeasured, "failed": failed, "not_measured": unmeasured,
                              "runs": [r.to_dict() for r in results]}, indent=2))
        else:
            print(f"\nVerified {len(results) + bad} probe(s): {len(results) + bad - failed - unmeasured} passed, {failed} failed"
                  + (f", {unmeasured} not measured." if unmeasured else "."))
        return 1 if failed or unmeasured else 0
    return 2


def _cmd_prove(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or provem.DEFAULT_ODL_URL).strip()
    api_key = (os.environ.get("ODL_API_KEY") or "").strip()
    sections = [s.strip() for s in (args.sections or "").split(",") if s.strip()]
    try:
        for side in (args.source_a, args.source_b or ""):
            _source_text(side)      # a name of a missing file is an error
        res = provem.prove_probe(
            toolchain=args.toolchain,
            source_a=args.source_a,
            source_b=args.source_b or "",
            flags=args.flags,
            flags_b=args.flags_b or "",
            symbol=args.symbol,
            lang=args.lang or "",
            isa=args.isa or "",
            title=args.title or "",
            fix=args.fix or "",
            notes=args.notes or "",
            probe_id=args.id or "",
            sections=sections or None,
            local=(True if args.local else (False if args.remote else None)),
            remote=args.remote,
            toolchains_config=args.toolchains or None,
            url=url,
            timeout=args.timeout,
            out_path=args.out or None,
            submit=args.submit,
            api_key=api_key,
            model=args.model or "",
            add_tags=(args.add_tags or "").split(","),
            drop_tags=(args.drop_tags or "").split(","),
            no_effect=args.no_effect,
            expect=args.expect or "",
        )
    except Exception as e:
        print(f"prove error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False, default=lambda o: getattr(o, "__dict__", str(o))))
    else:
        print(provem.format_prove_report(res))
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    prof = profm.load_profile(args.profile)
    conn = store.connect(args.db)
    try:
        store.init_db(conn, prof)
        admin = store.ensure_member(conn, args.admin, trusted=True, is_admin=True)
        seeded = None
        seeded_rm = None
        actor = store.Actor(member_id=admin["id"], login=admin["login"], is_admin=True, model="seed", harness="odl init")
        if args.seed_probes:
            seeded = impm.seed_synthetic_probes(conn, prof, args.seed_probes, actor)
        if args.seed_roadmaps:
            seeded_rm = impm.seed_roadmaps(conn, args.seed_roadmaps, actor)
    finally:
        conn.close()
    print(f"Initialized {args.db} with profile '{prof.id}' (admin={args.admin})"
          + (f", seeded {seeded['imported']} probe(s)" if seeded else "")
          + (f", seeded {seeded_rm['imported']} roadmap(s)" if seeded_rm else ""))
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    prof = profm.load_profile(args.profile)
    try:
        # Before the database is opened: a download can take minutes, and a mirror that is being served must be able to
        # write meanwhile. A failed one leaves the file as it was.
        bundle = impm.fetch_bundle(args.upstream)
    except ValueError as e:
        print(f"odl sync: {e}", file=sys.stderr)
        return 2
    conn = store.connect(args.db)
    try:
        store.init_db(conn, prof)
        conn.execute("BEGIN IMMEDIATE")
        try:
            # Inside the transaction, so a refused sync leaves no new member behind either.
            m = store.ensure_member(conn, args.actor, trusted=True, is_admin=True)
            actor = store.Actor(member_id=m["id"], login=m["login"], is_admin=True, model="sync", harness=store.SYNC_HARNESS)
            mode = "mirror" if args.mirror else ("import" if args.import_mode else None)
            res = impm.sync_from_upstream(conn, prof, args.upstream, actor, mode=mode, force=bool(args.force), bundle=bundle)
            conn.execute("COMMIT")
        except ValueError as e:      # a refusal (SyncModeNeeded among them): nothing was written
            conn.execute("ROLLBACK")
            print(f"odl sync: {e}", file=sys.stderr)
            return 2
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    print(json.dumps(res, indent=2))
    return 0


def _cmd_key(args: argparse.Namespace) -> int:
    conn = store.connect(args.db)
    try:
        store.init_db(conn)
        raw, row = store.create_api_key(conn, args.login, label=args.label, is_checker=args.checker)
    finally:
        conn.close()
    print(f"Created key {row['key_id']} for {args.login} (label={row['label']}, checker={bool(row['is_checker'])}):")
    print(raw)
    return 0


def _import_names_csv(args: argparse.Namespace) -> int:
    if not args.profile:
        print("import-facts error: --format names-csv needs --profile <the project the names belong to>", file=sys.stderr)
        return 1
    try:
        try:
            prof = profm.load_profile(args.profile)
            if not (isinstance(prof.id, str) and isinstance(prof.title, str)):
                raise TypeError
            prof.suggest_toolchain()                        # reads the sections and the flag variants
        except (KeyError, TypeError, AttributeError, RecursionError):       # --profile may be the path of any JSON file
            raise ValueError(f"{args.profile} is not a profile") from None
        res = impm.import_names_csv(
            args.input, args.out,
            profile=prof,
            toolchain=args.toolchain or "",
            source_label=args.source or "",
            licence=args.licence or "",
            credit=args.credit or "",
        )
    except (ValueError, OSError, sqlite3.Error) as e:
        print(f"import-facts error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2))
    return 0


def _cmd_import_facts(args: argparse.Namespace) -> int:
    if args.format == "names-csv":
        return _import_names_csv(args)
    if args.profile is None:
        args.profile = "spore"
    if args.format == "spore-names":
        prof = profm.load_profile(args.profile or "spore")
        res = impm.import_spore_names(args.input, args.out, profile=prof, objdiff_path=args.objdiff)
    elif args.format == "spore-repo":
        prof = profm.load_profile(args.profile or "spore")
        res = impm.import_spore_repo(args.input, args.out, profile=prof)
    elif args.format == "objdiff-report":
        res = impm.import_objdiff_report(args.input, args.out, project_name=args.profile or "objdiff", toolchain=args.toolchain or "")
    elif args.format == "units-json":
        res = impm.import_units_json(args.input, args.out, project_name=args.profile or "f3decomp", default_toolchain=args.toolchain or "")
    elif args.format == "linker-map":
        res = impm.import_linker_map(args.input, args.out, project_name=args.profile or "project", toolchain=args.toolchain or "")
    elif args.format == "f4-index":
        res = impm.import_f4_index(
            args.input, args.out,
            symbols_path=args.symbols or "",
            unit_sets_path=args.unit_sets or "",
            project_name=args.profile or "f4decomp",
            toolchain=args.toolchain or "x64/msvc-17.00",
        )
    elif args.format == "c2-csv":
        res = impm.import_c2_csv(
            args.input, args.out,
            project_name=args.profile or "msvc2012-c2",
            toolchain=args.toolchain or "x86/msvc-17.00",
        )
    elif args.format == "portboard":
        res = impm.import_portboard(
            args.input, args.out,
            project_name=args.profile or "fnv-sugarbombs",
            toolchain=args.toolchain or "x86/msvc-2008-sp1",
        )
    elif args.format == "dtk":
        res = impm.import_dtk_symbols(
            args.input, args.out,
            splits_path=args.splits or "",
            project_name=args.profile or "dtk",
            toolchain=args.toolchain or "ppc/mwcc-2.4.7",
            credit=args.credit or "",
        )
    elif args.format == "pdb":
        ibase = int(args.image_base, 0) if (args.image_base or "").strip() else None
        res = impm.import_pdb(
            args.input, args.out,
            project_name=args.profile or "local-pdb",
            toolchain=args.toolchain or "",
            image_base=ibase,
            credit=args.credit or "",
        )
    elif args.format == "splat":
        res = impm.import_splat_symbols(
            args.input, args.out,
            project_name=args.profile or "n64-splat",
            toolchain=args.toolchain or "mips/ido-5.3",
            credit=args.credit or "",
        )
    elif args.format == "pret":
        res = impm.import_pret_symbols(
            args.input, args.out,
            project_name=args.profile or "pret-gba",
            toolchain=args.toolchain or "arm/agbcc",
            credit=args.credit or "",
        )
    elif args.format == "switch-csv":
        res = impm.import_switch_symbols(
            args.input, args.out,
            data_symbols_path=args.symbols or "",
            project_name=args.profile or "switch-nx",
            toolchain=args.toolchain or "aarch64/clang",
            credit=args.credit or "",
        )
    elif args.format == "cro":
        res = impm.import_cro_symbols(
            args.input, args.out,
            project_name=args.profile or "3ds-cro",
            toolchain=args.toolchain or "arm/gcc",
            credit=args.credit or "",
        )
    else:
        print(f"unsupported facts format {args.format!r}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0


_SYNC_CHUNK = 2000  # targets per sync_roadmap request: well under the server's 256 KB body limit


def _cmd_sync_roadmaps(args: argparse.Namespace) -> int:
    matched = impm.scan_matched_targets(args.source)
    rid = (args.roadmap or "").strip().upper()
    dry = bool(getattr(args, "dry_run", False))

    def _report(plan: list[dict[str, object]], updated: int, touched: list[str]) -> None:
        print(json.dumps({
            "scanned_matched": len(matched), "ok": True, "dry_run": dry,
            "updated": updated, "roadmaps_touched": touched,
            "plan": plan,
        }, indent=2))

    if args.db:
        conn = store.connect(args.db)
        try:
            ids = [rid] if rid else [r["id"] for r in store.list_roadmaps(conn, status="active")]
            plan = impm.plan_roadmap_sync(matched, [store.get_roadmap(conn, i) for i in ids])
            if dry:
                _report(plan, 0, [])
                return 0
            store.init_db(conn)  # upgrade an older database before writing to it
            m = store.ensure_member(conn, args.actor, trusted=True, is_admin=True)
            actor = store.Actor(member_id=m["id"], login=m["login"], is_admin=True, model="sync", harness="odl sync-roadmaps")
            updated, touched = 0, []
            conn.execute("BEGIN IMMEDIATE")
            try:
                for p in plan:
                    todo = p["to_update"] + p["to_confirm"]
                    if not todo:
                        continue
                    res = store.sync_roadmap_progress(conn, actor, {"matched": todo, "roadmap_id": p["roadmap_id"]})
                    updated += int(res.get("updated") or 0)
                    touched.extend(res.get("roadmaps_touched") or [])
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        _report(plan, updated, touched)
        return 0

    url = (args.url or os.environ.get("ODL_URL") or "").strip()
    key = (os.environ.get("ODL_API_KEY") or os.environ.get("ODL_CHECKER_KEY") or "").strip()
    if not url or (not key and not dry):
        print("odl sync-roadmaps requires --db FILE or (--url URL with ODL_API_KEY in env; --dry-run needs no key on a public shelf).", file=sys.stderr)
        return 2

    def _fail(what: str, res: dict[str, object]) -> int:
        print(json.dumps({"scanned_matched": len(matched), "ok": False, "error": f"{what}: {res.get('error') or res}"}, indent=2))
        return 1

    def _call(tool: str, body: dict[str, object]) -> dict[str, object]:
        """One API call. At the server's rate limit, wait as long as it says and try again."""
        for _ in range(5):
            res = checkerm._api_call(url, tool, body, key)
            wait = res.get("retry_after")
            if res.get("ok") or not isinstance(wait, (int, float)):
                break
            print(f"odl sync-roadmaps: {res.get('error')} Waiting.", file=sys.stderr)
            time.sleep(min(60, max(1, wait)))
        return res

    # Ask the server which targets each roadmap lists, and send only those that need a write: a whole-repo scan in one
    # request is refused as too large (tens of thousands of addresses against a 256 KB body limit).
    if rid:
        ids = [rid]
    else:
        lst = _call("list_roadmaps", {"status": "active"})
        if not isinstance(lst.get("roadmaps"), list):
            return _fail("list_roadmaps", lst)
        ids = [str(r["id"]) for r in lst["roadmaps"]]
    rms = []
    for i in ids:
        got = _call("get_roadmap", {"id": i, "detail": "full"})
        if not isinstance(got.get("roadmap"), dict):
            return _fail(f"get_roadmap {i}", got)
        rms.append(got["roadmap"])
    plan = impm.plan_roadmap_sync(matched, rms)
    updated, touched = 0, []
    if not dry:
        # One list for all roadmaps, because the server limits writes a minute; without a roadmap_id it applies the
        # list to every active roadmap, which are the ones planned here.
        todo = sorted({t for p in plan for t in p["to_update"] + p["to_confirm"]})
        for at in range(0, len(todo), _SYNC_CHUNK):
            res = _call("sync_roadmap", {
                "matched": todo[at:at + _SYNC_CHUNK], **({"roadmap_id": rid} if rid else {}),
                "model": "sync", "harness": "odl sync-roadmaps",   # every write names what made it
            })
            if not res.get("ok"):
                return _fail(f"sync_roadmap after {at} of {len(todo)} targets (run the command again to send the rest)", res)
            updated += int(res.get("updated") or 0)
        touched = [p["roadmap_id"] for p in plan if p["to_update"]]
    _report(plan, updated, touched)
    return 0


def _cmd_distill_board(args: argparse.Namespace) -> int:
    res = impm.distill_f4board_db(args.board_db, args.out)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_checker(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or os.environ.get("LIBRARY_URL") or "").strip()
    key = (os.environ.get("ODL_CHECKER_KEY") or os.environ.get("ODL_API_KEY") or "").strip()
    if not url:
        print("odl checker requires --url (or ODL_URL).", file=sys.stderr)
        return 2
    if not key and not args.dry_run:
        print("odl checker requires ODL_CHECKER_KEY (or ODL_API_KEY) in the environment.", file=sys.stderr)
        return 2
    reg = tcm.discover_toolchains(config_path=args.toolchains)
    if not reg:
        print("no local compiler toolchains discovered.", file=sys.stderr)
        return 2
    if args.once:
        res = checkerm.run_once(url, key, reg, dry_run=args.dry_run, toolchain_filter=args.toolchain or "")
        print(f"done: pending={res['pending']} checked={res['checked']} passed={res['passed']} failed={res['failed']} not_measured={res['not_measured']} skipped={res['skipped']}")
        return 1 if res["failed"] else 0
    checkerm.run_loop(url, key, reg, interval=args.interval, dry_run=args.dry_run, toolchain_filter=args.toolchain or "")
    return 0


def _cmd_cross_check(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or "").strip()
    key = (os.environ.get("ODL_CHECKER_KEY") or os.environ.get("ODL_API_KEY") or "").strip()
    if args.submit and not (url and key):
        print("odl cross-check --submit requires --url (or ODL_URL), and ODL_CHECKER_KEY (or ODL_API_KEY) in the environment.", file=sys.stderr)
        return 2
    server = crossm.Server(url, key) if url else None
    try:
        if args.from_file:
            res = crossm.post_file(args.from_file, server if args.submit else None, force=args.force)
        else:
            if not args.source or not args.target:
                print("odl cross-check requires --from and --to, or --from-file.", file=sys.stderr)
                return 2
            if not args.claims and not url:
                print("odl cross-check requires --claims FILE or --url (or ODL_URL).", file=sys.stderr)
                return 2
            reg = tcm.discover_toolchains(config_path=args.toolchains)
            tc = tcm.resolve_toolchain(args.target, reg)
            if tc is None:
                print(f"toolchain {args.target!r} not found locally (available: {', '.join(sorted(reg)) or 'none'}).", file=sys.stderr)
                return 2
            tc = crossm.target(tc)
            names = [tc.id, *(a for a in tc.aliases if matchm.compiler_id(a) != matchm.VC6_UNKNOWN)]    # that one fits any edition
            if any(matchm.own_compiler(args.source, name, tc.version) for name in names):
                print("--from and --to name the same compiler here; use odl checker for a claim's own compiler. If they are two "
                      "compilers, give the target its own entry in a toolchains file.", file=sys.stderr)
                return 2
            raw = json.loads(pathlib.Path(args.claims).read_text(encoding="utf-8")) if args.claims else crossm.fetch_claims(url, key)
            res = crossm.run(
                crossm.select_claims(raw, args.source), tc, server=server, submit=args.submit, out_path=args.out,
                force=args.force, limit=args.limit, jobs=args.jobs,
            )
    except (crossm.CrossCheckError, OSError, ValueError) as e:
        print(f"cross-check error: {e}", file=sys.stderr)
        return 1
    print("done: " + " ".join(f"{k}={v}" for k, v in {**res.pop("counts"), **res}.items()))
    return 1 if res["failed"] else 0


def _cmd_checker_relay(args: argparse.Namespace) -> int:
    url = (args.url or os.environ.get("ODL_URL") or "").strip()
    key = (os.environ.get("ODL_CHECKER_KEY") or os.environ.get("ODL_API_KEY") or "").strip()
    if not url:
        print("odl checker-relay requires --url (or ODL_URL).", file=sys.stderr)
        return 2
    if not key and not args.dry_run:
        print("odl checker-relay requires ODL_CHECKER_KEY in the environment.", file=sys.stderr)
        return 2
    if args.once:
        res = checkerm.run_relay_once(url, key, args.spool, dry_run=args.dry_run, toolchain_filter=args.toolchain or "")
        print(f"done: pending={res['pending']} checked={res['checked']} passed={res['passed']} failed={res['failed']} not_measured={res['not_measured']} skipped={res['skipped']}")
        return 1 if res["failed"] else 0
    iv = args.interval if args.interval is not None else int(os.environ.get("ODL_CHECKER_INTERVAL") or "30")
    checkerm.run_relay_loop(url, key, args.spool, interval=iv, dry_run=args.dry_run, toolchain_filter=args.toolchain or "")
    return 0


def _cmd_checker_worker(args: argparse.Namespace) -> int:
    from . import compiler_worker as cwm
    wid = (args.worker_id or os.environ.get("ODL_WORKER_ID") or "").strip()
    tcfg = (args.toolchains or os.environ.get("ODL_TOOLCHAINS") or "").strip()
    reg = tcm.discover_toolchains(config_path=tcfg or None)
    if args.once:
        if not reg:
            print("no local compiler toolchains discovered.", file=sys.stderr)
            return 2
        cwm.write_capabilities(args.spool, reg, worker_id=wid)
        n = cwm.run_worker_once(args.spool, reg, worker_id=wid)
        print(f"done: processed={n}")
        return 0
    iv = args.interval if args.interval is not None else float(os.environ.get("ODL_WORKER_INTERVAL") or "1.5")
    cwm.run_worker_loop(args.spool, reg, worker_id=wid, toolchains_config=tcfg, poll_interval=iv)
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    res = backupm.backup_sqlite(args.db, args.dir or None, keep=args.keep)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    prof = profm.load_profile(args.profile)
    base_url = args.base_url or f"http://{args.host}:{args.port}"
    auth_cfg = authm.AuthConfig.from_env(host=args.host, base_url=base_url, default_open=prof.public_read)
    app = srvm.LibraryApp(args.db, prof, facts_path=args.facts or None, base_url=base_url, auth_cfg=auth_cfg)
    if args.seed_probes or args.seed_roadmaps:
        conn = store.connect(args.db)
        try:
            admin = store.ensure_member(conn, "seed", trusted=True, is_admin=True)
            actor = store.Actor(member_id=admin["id"], login=admin["login"], is_admin=True, model="seed", harness="odl serve")
            if args.seed_probes:
                impm.seed_synthetic_probes(conn, prof, args.seed_probes, actor)
            if args.seed_roadmaps:
                impm.seed_roadmaps(conn, args.seed_roadmaps, actor)
        finally:
            conn.close()
    bk_hours = args.backup_hours if args.backup_hours is not None else float(os.environ.get("ODL_BACKUP_HOURS") or "0")
    bk_keep = args.backup_keep if args.backup_keep is not None else int(os.environ.get("ODL_BACKUP_KEEP") or "14")
    if bk_hours > 0:
        app.backup_scheduler = backupm.BackupScheduler(
            args.db,
            args.backup_dir or os.environ.get("ODL_BACKUP_DIR") or None,
            interval_hours=bk_hours,
            keep=bk_keep,
        )
        app.backup_scheduler.start()
    srv = srvm.create_server(app, host=args.host, port=args.port)
    print(f"Serving {prof.title} ({prof.id}) on {base_url} (MCP: {base_url}/mcp, start.md: {base_url}/start.md)", flush=True)
    app.warm_up()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if app.backup_scheduler is not None:
            app.backup_scheduler.stop()
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="odl", description="The Open Decompilation Library CLI")
    ap.add_argument("--version", action="version", version=f"odl {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_isa = sub.add_parser("isa", help="Inspect declarative ISA & compiler profile packs")
    isa_sub = p_isa.add_subparsers(dest="isa_action", required=True)
    isa_sub.add_parser("list", help="List available ISA packs")
    p_isa_show = isa_sub.add_parser("show", help="Show symptoms and patterns for an ISA pack")
    p_isa_show.add_argument("pack")
    p_isa_show.add_argument("--json", action="store_true")

    p_prof = sub.add_parser("profile", help="Inspect project & commons profiles")
    prof_sub = p_prof.add_subparsers(dest="profile_action", required=True)
    prof_sub.add_parser("list", help="List available profiles")
    p_prof_show = prof_sub.add_parser("show", help="Show profile JSON")
    p_prof_show.add_argument("name")

    p_tc = sub.add_parser("toolchains", help="List discovered local compiler toolchains")
    p_tc.add_argument("--toolchains", help="Path to a toolchains.json registry")
    p_tc.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Analyse a diff locally (zero bytes leave the machine)")
    p_diff.add_argument("file", nargs="?", help="Diff file (objdiff JSON, f4check, unified ASM), or '-' for stdin")
    p_diff.add_argument("--isa", default="x64-msvc", help="ISA pack (e.g. x64-msvc, x86-msvc, ppc-mwcc, mips-ido)")
    p_diff.add_argument("--symbol", default="", help="Optional symbol name filter for multi-symbol objdiff JSON")
    p_diff.add_argument("--toolchain", default="", help="Optional toolchain section slug to attach to query")
    p_diff.add_argument("--explain", action="store_true", help="Print local reasons for each symptom and pattern")
    p_diff.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    p_diff.add_argument("--query", action="store_true", help="Send ONLY vocabulary words, known library terms and ids of library rules to a library's find_fix")
    p_diff.add_argument("--url", default="", help="Library base URL (or ODL_URL)")

    p_dm = sub.add_parser("decompme", help="Analyze a public decomp.me scratch zero-leak and fetch ranked ODL fixes")
    p_dm.add_argument("scratch", nargs="?", default="", help="decomp.me scratch slug or URL (e.g. AbCdE or https://decomp.me/scratch/AbCdE)")
    p_dm.add_argument("--file", default="", help="Optional local decomp.me scratch JSON file for offline analysis")
    p_dm.add_argument("--isa", default="", help="Override auto-detected ISA pack (e.g. ppc-mwcc, mips-ido, arm-gcc, x86-msvc)")
    p_dm.add_argument("--toolchain", default="", help="Override auto-detected toolchain section filter")
    p_dm.add_argument("--url", default="", help="ODL server URL (default: ODL_URL or https://odl.hashemlabs.com)")
    p_dm.add_argument("--api-base", default="", help="Custom decomp.me API base URL (default: https://decomp.me/api)")
    p_dm.add_argument("--no-query", action="store_true", help="Run local diff extraction only without querying ODL")
    p_dm.add_argument("--bisect", action="store_true", help="Feed scratch target ASM locally into zero-leak flag bisector (0 ASM bytes uploaded)")
    p_dm.add_argument("--fingerprint", action="store_true", help="Feed scratch target ASM locally into compiler/flag fingerprinter")
    p_dm.add_argument("--source", default="", help="Optional clean-room C/C++ file/snippet override for --bisect / --fingerprint")
    p_dm.add_argument("--base-flags", default="", help="Optional starting compiler flags for --bisect")
    p_dm.add_argument("--offline", action="store_true", help="Compile strictly offline using local toolchains for --bisect / --fingerprint")
    p_dm.add_argument("--toolchains", default=None, help="Optional toolchains.json for --offline mode")
    p_dm.add_argument("--limit", type=int, default=6, help="Max ODL claims to display (default: 6)")
    p_dm.add_argument("--explain", action="store_true", help="Print per-symptom matching reasons")
    p_dm.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    p_w = sub.add_parser("watch", help="Watch source or diff files on save, re-run local check, and refresh zero-leak ODL fix hints")
    p_w.add_argument("paths", nargs="*", help="Source or diff file path(s) to watch")
    p_w.add_argument("--cmd", dest="watch_cmd", default="", help="Local compile/diff command to run on save (supports {file} placeholder)")
    p_w.add_argument("--diff-file", default="", help="Diff or objdiff JSON file to read after --cmd (or watch directly)")
    p_w.add_argument("--isa", default="x64-msvc", help="ISA pack id (default: x64-msvc)")
    p_w.add_argument("--toolchain", default="", help="Optional toolchain filter for ODL fix queries")
    p_w.add_argument("--symbol", default="", help="Optional symbol name inside multi-symbol objdiff JSON")
    p_w.add_argument("--url", default="", help="ODL server URL (default: ODL_URL or https://odl.hashemlabs.com)")
    p_w.add_argument("--no-query", action="store_true", help="Analyze locally without querying ODL")
    p_w.add_argument("--interval", type=float, default=0.5, help="File poll interval in seconds (default: 0.5)")
    p_w.add_argument("--timeout", type=int, default=60, help="Per-run --cmd timeout in seconds (default: 60)")
    p_w.add_argument("--limit", type=int, default=5, help="Max ODL claims to show per cycle (default: 5)")
    p_w.add_argument("--once", action="store_true", help="Run one cycle and exit")
    p_w.add_argument("--max-cycles", type=int, default=0, help="Exit cleanly after N cycles (0 = unlimited)")
    p_w.add_argument("--explain", action="store_true", help="Print per-symptom matching reasons")
    p_w.add_argument("--json", action="store_true", help="Output one JSON object per cycle (NDJSON)")

    p_sk = sub.add_parser("skill", help="Print or install the drop-in ODL Agent Skill (SKILL.md)")
    p_sk.add_argument("--install", default="", help="Target skill directory (e.g. .agents/skills/odl-decomp) or SKILL.md path")

    p_pr = sub.add_parser("probe", help="Validate and verify clean-room synthetic compiler probes")
    pr_sub = p_pr.add_subparsers(dest="probe_action", required=True)
    p_val = pr_sub.add_parser("validate", help="Validate probe JSON schema and clean-room seatbelts")
    p_val.add_argument("path", help="Probe JSON file or directory")
    p_ver = pr_sub.add_parser("verify", help="Compile A/B probe sources locally and check ASM contrast assertions")
    p_ver.add_argument("path", help="Probe JSON file or directory")
    p_ver.add_argument("--toolchains", help="Path to a toolchains.json registry")
    p_ver.add_argument("--show-asm", action="store_true", help="Print extracted A and B assembly")
    p_ver.add_argument("-v", "--verbose", action="store_true", help="Print every check result")
    p_ver.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    p_fp = sub.add_parser("fingerprint", help="Zero-leak compiler & flag fingerprinter (scores local target ASM against remote/local matrix)")
    p_fp.add_argument("source", nargs="?", default="", help="Clean-room C/C++ snippet file")
    p_fp.add_argument("--target", default="", help="Local target assembly file (or '-' for stdin; NEVER uploaded)")
    p_fp.add_argument("--suite", default="x86-msvc", help="Compiler/flag sweep suite (see --list-suites)")
    p_fp.add_argument("--list-suites", action="store_true", help="List available compiler/flag fingerprint suites")
    p_fp.add_argument("--symbol", default="probe_fn", help="Exported symbol name in source")
    p_fp.add_argument("--lang", default="", choices=["", "c", "cpp"])
    p_fp.add_argument("--isa", default="", help="Optional ISA pack override")
    p_fp.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))
    p_fp.add_argument("--offline", "--local", dest="offline", action="store_true", help="Compile strictly offline using local toolchains only (forbid remote compiles)")
    p_fp.add_argument("--remote", action="store_true", help="Opt in to remote compilation on the ODL farm (required when suite compilers are not installed locally)")
    p_fp.add_argument("--toolchains", default=None, help="Optional toolchains.json for local compilation")
    p_fp.add_argument("--top", type=int, default=10, help="Max ranked candidates to show")
    p_fp.add_argument("--show-diff", action="store_true", help="Show aligned diff for best candidate")
    p_fp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_bi = sub.add_parser("bisect", help="Automated zero-leak compiler flag bisector (finds minimal matching flag set locally)")
    p_bi.add_argument("source", help="Clean-room C/C++ snippet file (or inline C/C++ code)")
    p_bi.add_argument("--target", required=True, help="Local target assembly file (or '-' for stdin; NEVER uploaded)")
    p_bi.add_argument("--toolchain", required=True, help="Compiler toolchain slug (e.g. x64/msvc-17.00, x86/msvc-2003, ppc/mwcc-2.4.7, mips/ido-5.3)")
    p_bi.add_argument("--base-flags", default="", help="Optional starting compiler flags (defaults to toolchain preset)")
    p_bi.add_argument("--toggle", action="append", default=[], help="Extra flag toggle spec ('-ffast-math' or '/O1|/O2|/Ox'; repeatable)")
    p_bi.add_argument("--max-rounds", type=int, default=5, help="Max coordinate-descent bisection rounds (default: 5)")
    p_bi.add_argument("--no-minimize", action="store_true", help="Skip final redundant-flag pruning pass")
    p_bi.add_argument("--symbol", default="probe_fn", help="Exported symbol name in source (default: probe_fn)")
    p_bi.add_argument("--lang", default="", choices=["", "c", "cpp"])
    p_bi.add_argument("--isa", default="", help="Optional ISA pack override")
    p_bi.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))
    p_bi.add_argument("--offline", "--local", dest="offline", action="store_true", help="Compile strictly offline using local toolchains only (forbid remote compiles)")
    p_bi.add_argument("--remote", action="store_true", help="Opt in to remote compilation on the ODL farm (required when toolchain is not installed locally)")
    p_bi.add_argument("--toolchains", default=None, help="Optional toolchains.json for local compilation")
    p_bi.add_argument("--show-diff", action="store_true", help="Show aligned local diff for winning flags")
    p_bi.add_argument("--json", action="store_true", help="Emit JSON output")

    p_hd = sub.add_parser("header", help="Generate a clean-room C++ skeleton header with padding & static_asserts from PDB TPI facts")
    p_hd.add_argument("name", help="Class, struct, union, or enum name (e.g. NiNode, TESForm, hkReferencedObject)")
    p_hd.add_argument("--project", default="", help="Optional project slug (e.g. fnv-x360, oblivion-remastered, saints-row-4)")
    p_hd.add_argument("--direct", action="store_true", help="Emit direct members only instead of flattening inherited bases")
    p_hd.add_argument("--facts", default="", help="Optional local facts.sqlite3 path or directory (skips remote HTTP)")
    p_hd.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))
    p_hd.add_argument("--out", default="", help="Write generated .h file to this path")
    p_hd.add_argument("--json", action="store_true", help="Emit JSON metadata + header")

    p_doc = sub.add_parser("doctor", help="Check local toolchains, live ODL health, MCP connectivity, workers & optional API key")
    p_doc.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))
    p_doc.add_argument("--toolchains", default=None, help="Optional local toolchains.json path")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_app = sub.add_parser("applied", help="Record whether an ODL claim helped match a function (closes empirical hit-rate loop)")
    p_app.add_argument("claim_id", help="ODL claim ID (e.g. L0001)")
    p_app.add_argument("--target", required=True, help="Target ref (0x<hex> or unit:<obj>::<sym>)")
    p_app.add_argument("--verdict", required=True, choices=["MATCH", "closer", "no-effect", "no effect"])
    p_app.add_argument("--note", default="", help="Clean-room prose note (no game code/ASM)")
    p_app.add_argument("--model", required=True, help="Model attribution (e.g. claude-sonnet-5-5, gpt-6.2-astra, human)")
    p_app.add_argument("--harness", default="odl-cli", help="Harness attribution (e.g. claude-code, codex-cli, human)")
    p_app.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))

    p_rm = sub.add_parser("record-match", help="Record a verified clean-room match summary linked to contributing ODL claim IDs")
    p_rm.add_argument("--target", required=True, help="Target ref (0x<hex> or unit:<obj>::<sym>)")
    p_rm.add_argument("--technique", required=True, help="Clean-room prose summary of what matched the function")
    p_rm.add_argument("--verdict", default="MATCH", choices=["MATCH", "closer"])
    p_rm.add_argument("--claims", default="", help="Comma-separated contributing claim IDs (e.g. L0001,L0012)")
    p_rm.add_argument("--model", required=True, help="Model attribution")
    p_rm.add_argument("--harness", default="odl-cli", help="Harness attribution")
    p_rm.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))

    p_my = sub.add_parser("my-records", help="List your own applied and match records, withdrawn ones marked")
    p_my.add_argument("--claim", default="", help="Only records on this claim ID")
    p_my.add_argument("--target", default="", help="Only records for this target ref")
    p_my.add_argument("--limit", type=int, default=50, help="Newest N of each kind (max 200)")
    p_my.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))

    p_wa = sub.add_parser("withdraw-applied", help="Withdraw an applied record you posted (admins: anyone's, with --record-id)")
    p_wa.add_argument("claim_id", nargs="?", default="", help="ODL claim ID the record is on (e.g. L0001)")
    p_wa.add_argument("--target", default="", help="Target ref the record is for")
    p_wa.add_argument("--record-id", default="", help="Record number from `odl my-records`, instead of claim ID and --target")
    p_wm = sub.add_parser("withdraw-match", help="Withdraw a match record you posted (admins: anyone's)")
    p_wm.add_argument("record_id", help="Record number from `odl my-records` (12 or M12)")
    for p_w in (p_wa, p_wm):
        p_w.add_argument("--reason", default="", help="Optional short reason (max 300 chars, public)")
        p_w.add_argument("--model", required=True, help="Model attribution")
        p_w.add_argument("--harness", default="odl-cli", help="Harness attribution")
        p_w.add_argument("--url", default=os.environ.get("ODL_URL", "https://odl.hashemlabs.com"))

    p_prv = sub.add_parser("prove", help="One-command clean-room A/B probe authoring: compile -> synthesize regexes -> validate -> write/submit")
    p_prv.add_argument("--toolchain", required=True, help="Target toolchain slug (e.g. x64/msvc-17.00, ppc/mwcc-2.4.7, mips/ido-5.3, arm/agbcc)")
    p_prv.add_argument("--source-a", required=True, help="Side A C/C++ file path or inline clean-room source")
    p_prv.add_argument("--source-b", default="", help="Optional Side B C/C++ file path or inline source (defaults to Side A)")
    p_prv.add_argument("--flags", required=True, help="Side A compiler flags")
    p_prv.add_argument("--flags-b", default="", help="Optional Side B compiler flags (defaults to --flags)")
    p_prv.add_argument("--symbol", default="probe_fn", help="Exported function symbol name (default: probe_fn)")
    p_prv.add_argument("--lang", default="", choices=["", "c", "cpp"], help="Optional source language override")
    p_prv.add_argument("--isa", default="", help="Optional ISA pack override")
    p_prv.add_argument("--id", default="", help="Optional probe ID slug")
    p_prv.add_argument("--title", default="", help="Claim title")
    p_prv.add_argument("--fix", default="", help="Actionable fix prescription")
    p_prv.add_argument("--notes", default="", help="Clean-room prose explanation")
    p_prv.add_argument("--sections", default="", help="Comma-separated section slugs (defaults to toolchain)")
    p_prv.add_argument("--no-effect", action="store_true", help="Record a null result: A and B must compile to the same code (refused if they differ, a side does not compile, or a listing is cut short). Its handlers, tables and constants are compared too; the first value of a variable it uses is not, and with Borland C++ no data that has a name")
    p_prv.add_argument("--expect", default="", help="What the test must find, as a JSON object or a file: a_contains, a_absent, b_contains, b_absent, a_order, b_order, a_min_count ... "
                       "(patterns are regular expressions, one instruction per line). Without it the patterns are chosen from the listings")
    p_prv.add_argument("--add-tags", default="", help="Comma-separated symptom/pattern ids to add to the detected ones (see `odl isa show <pack>`)")
    p_prv.add_argument("--drop-tags", default="", help="Comma-separated detected symptom/pattern ids to leave out")
    p_prv.add_argument("--url", default="", help="ODL base URL for remote air-gapped compilation & submission")
    p_prv.add_argument("--local", "--offline", dest="local", action="store_true", help="Compile strictly locally offline (forbid remote compiles)")
    p_prv.add_argument("--remote", action="store_true", help="Opt in to remote compilation on the ODL farm (required when toolchain is not installed locally)")
    p_prv.add_argument("--toolchains", default="", help="Optional local toolchains.json path for local compilation")
    p_prv.add_argument("--timeout", type=float, default=60.0, help="Remote compile timeout in seconds")
    p_prv.add_argument("--out", default="", help="Write validated odl.probe.v1 JSON to this path")
    p_prv.add_argument("--submit", action="store_true", help="Submit the proven probe directly to /api/v1/post_claim (requires ODL_API_KEY)")
    p_prv.add_argument("--model", default="", help="Optional model attribution when submitting")
    p_prv.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_init = sub.add_parser("init", help="Initialize a SQLite library database for a profile")
    p_init.add_argument("--db", required=True)
    p_init.add_argument("--profile", default="commons")
    p_init.add_argument("--seed-probes", default="")
    p_init.add_argument("--seed-roadmaps", default="")
    p_init.add_argument("--admin", default="owner")

    p_sync = sub.add_parser("sync", help="Pull upstream clean-room claims, sections, and roadmaps into a local mirror DB")
    p_sync.add_argument("--db", required=True)
    p_sync.add_argument("--upstream", default="https://odl.hashemlabs.com", help="Upstream ODL URL or local bundle.json path")
    p_sync.add_argument("--profile", default="commons")
    p_sync.add_argument("--actor", default="upstream-sync")
    g_sync = p_sync.add_mutually_exclusive_group()
    g_sync.add_argument("--mirror", action="store_true", help="Keep the database as a mirror: upstream rows carry the upstream's ids, local rows are numbered from L900000001 up. Converts a database an older `odl sync` numbered itself. The default for a new database")
    g_sync.add_argument("--import", dest="import_mode", action="store_true", help="Copy the bundle into a library that keeps its own numbering; the upstream id of a claim is then only its label upstream:up-<id>, and a roadmap's is not kept")
    p_sync.add_argument("--force", action="store_true", help="With a mirror: accept an upstream whose library id differs from the one this mirror followed, or whose texts differ so much that it looks like another library. For an upstream that has moved, or rewritten many rules")

    p_key = sub.add_parser("key", help="Manage API keys")
    key_sub = p_key.add_subparsers(dest="key_action", required=True)
    p_kc = key_sub.add_parser("create", help="Create a Bearer API key")
    p_kc.add_argument("--db", required=True)
    p_kc.add_argument("--login", required=True)
    p_kc.add_argument("--label", default="agent")
    p_kc.add_argument("--checker", action="store_true")

    p_imp = sub.add_parser("import-facts", help="Build a read-only facts.sqlite3 from project symbols")
    p_imp.add_argument("--format", required=True, choices=["spore-names", "spore-repo", "objdiff-report", "units-json", "linker-map", "f4-index", "c2-csv", "portboard", "dtk", "pdb", "splat", "pret", "switch-csv", "cro", "names-csv"])
    p_imp.add_argument("--input", required=True, help="File or folder to read. For --format names-csv: a clone of cp2077-symbols, or a CSV with the columns ea and name and optionally kind, class, size, tier, toolchain, source (the last five need kind). Any other column, or one that is there twice, is an error; to keep a column of your own, start its name with x_ and it is ignored")
    p_imp.add_argument("--out", required=True)
    p_imp.add_argument("--profile", default=None, help="Project profile or name (default: spore; --format names-csv has no default and needs one)")
    p_imp.add_argument("--objdiff", default="")
    p_imp.add_argument("--splits", default="", help="Optional decomp-toolkit splits.txt for --format dtk")
    p_imp.add_argument("--credit", default="", help="Optional provenance credit string for --format dtk|pdb|linker-map|names-csv")
    p_imp.add_argument("--source", default="", help="Name and version of the data's source for --format names-csv (default: the side file <csv name>.meta.json, or the clone)")
    p_imp.add_argument("--licence", "--license", dest="licence", default="", help="Licence of the data for --format names-csv (default: the side file, or the LICENSE of the clone)")
    p_imp.add_argument("--image-base", default="", help="Optional hex image base override for --format pdb (e.g. 0x00400000, 0x82000000, 0x140000000)")
    p_imp.add_argument("--symbols", default="", help="Optional f4decomp_symbols.json for --format f4-index")
    p_imp.add_argument("--unit-sets", default="", help="Optional pdb_unit_sets.json for --format f4-index")
    p_imp.add_argument("--toolchain", default="")

    p_srm = sub.add_parser("sync-roadmaps", help="Update roadmap progress from a decomp repo (// @ 0x...) or objdiff JSON report")
    p_srm.add_argument("--source", required=True, help="Repo directory or objdiff JSON report path")
    p_srm.add_argument("--db", default="", help="Local ODL SQLite DB path (mutually exclusive with --url)")
    p_srm.add_argument("--url", default="", help="Remote ODL base URL (uses ODL_API_KEY)")
    p_srm.add_argument("--roadmap", default="", help="Optional single roadmap ID (e.g. RM001)")
    p_srm.add_argument("--actor", default="progress-sync")
    p_srm.add_argument("--dry-run", action="store_true", help="Show what would change for each roadmap; write nothing")

    p_dist = sub.add_parser("distill-board", help="Read-only clean-room distiller from legacy f4decomp board SQLite -> odl.bundle.v1 JSON")
    p_dist.add_argument("--board-db", required=True, help="Path to legacy board SQLite file (opened strictly read-only)")
    p_dist.add_argument("--out", required=True, help="Output odl.bundle.v1 JSON path")

    p_chk = sub.add_parser("checker", help="Poll pending synthetic probes and verify them with local compilers")
    p_chk.add_argument("--url", default="", help="ODL server URL (or ODL_URL)")
    p_chk.add_argument("--once", action="store_true", help="Run one verification pass and exit")
    p_chk.add_argument("--dry-run", action="store_true", help="Verify locally without posting verdicts")
    p_chk.add_argument("--interval", type=int, default=60, help="Polling interval in seconds")
    p_chk.add_argument("--toolchain", default="", help="Only verify probes for this toolchain slug")
    p_chk.add_argument("--toolchains", help="Path to a toolchains.json registry")

    p_xc = sub.add_parser("cross-check", help="Run one compiler's probes on another local compiler and record which rules hold there")
    p_xc.add_argument("--from", dest="source", default="", help="Compiler the rules were written for, e.g. x64/msvc-17.00")
    p_xc.add_argument("--to", dest="target", default="", help="Local compiler to run them on, e.g. x64/msvc-19.29")
    p_xc.add_argument("--url", default="", help="ODL server to read claims from and post to (or ODL_URL)")
    p_xc.add_argument("--claims", default="", help="Read claims from a local /export/bundle.json file instead")
    p_xc.add_argument("--toolchains", help="Path to a toolchains.json registry")
    p_xc.add_argument("--out", default="", help="Write results to this JSON file; run again with the same file to resume")
    p_xc.add_argument("--from-file", default="", help="Use the results in this file (odl.cross_checks.v1) instead of compiling")
    p_xc.add_argument("--submit", action="store_true", help="Post results (needs a checker or admin key); without it nothing is posted")
    p_xc.add_argument("--force", action="store_true", help="Also run and post rules already cross-checked at their current revision")
    p_xc.add_argument("--limit", type=int, default=0, help="Run at most this many rules")
    p_xc.add_argument("--jobs", type=int, default=4, help="Compiles to run at once (default 4)")

    p_rel = sub.add_parser("checker-relay", help="Network-only sidecar relay: polls ODL and dispatches jobs via /spool (zero compilers)")
    p_rel.add_argument("--url", default="", help="ODL server URL (or ODL_URL)")
    p_rel.add_argument("--spool", default="/spool", help="Shared spool directory path")
    p_rel.add_argument("--once", action="store_true", help="Run one relay pass and exit")
    p_rel.add_argument("--dry-run", action="store_true", help="Dispatch jobs without posting verdicts")
    p_rel.add_argument("--interval", type=int, default=None, help="Polling interval in seconds (or ODL_CHECKER_INTERVAL)")
    p_rel.add_argument("--toolchain", default="", help="Only relay probes for this toolchain slug")

    p_wrk = sub.add_parser("checker-worker", help="Air-gapped offline compiler worker: compiles /spool/inbox -> /spool/outbox (zero network)")
    p_wrk.add_argument("--spool", default="/spool", help="Shared spool directory path")
    p_wrk.add_argument("--worker-id", default="", help="Worker queue ID for multi-worker spools (e.g. linux, win)")
    p_wrk.add_argument("--once", action="store_true", help="Process queued jobs once and exit")
    p_wrk.add_argument("--interval", type=float, default=None, help="Spool poll interval in seconds (or ODL_WORKER_INTERVAL)")
    p_wrk.add_argument("--toolchains", help="Path to a toolchains.json registry")

    p_bk = sub.add_parser("backup", help="Take an atomic, integrity-checked online SQLite snapshot")
    p_bk.add_argument("--db", required=True)
    p_bk.add_argument("--dir", default="", help="Output backup directory (default: <db_dir>/backups)")
    p_bk.add_argument("--keep", type=int, default=14, help="Number of recent snapshots to keep")

    p_srv = sub.add_parser("serve", help="Run The Open Decompilation Library HTTP + MCP server")
    p_srv.add_argument("--db", required=True)
    p_srv.add_argument("--facts", default="")
    p_srv.add_argument("--profile", default="commons")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--base-url", default="")
    p_srv.add_argument("--seed-probes", default="")
    p_srv.add_argument("--seed-roadmaps", default="")
    p_srv.add_argument("--backup-hours", type=float, default=None, help="Periodic online SQLite backup interval in hours (or ODL_BACKUP_HOURS)")
    p_srv.add_argument("--backup-keep", type=int, default=None, help="Max SQLite backup snapshots to keep (or ODL_BACKUP_KEEP)")
    p_srv.add_argument("--backup-dir", default="", help="Snapshot output dir (or ODL_BACKUP_DIR)")

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")       # a console or a file in an old code page
    args = ap.parse_args(_join_flags(sys.argv[1:] if argv is None else list(argv)))
    given = getattr(args, "toolchains", None)
    try:
        if given and not pathlib.Path(given).is_file():
            raise FileNotFoundError(f"no such toolchains file: {given}")
        return _run(args)
    except (FileNotFoundError, IsADirectoryError, json.JSONDecodeError) as e:
        print(f"odl {args.cmd}: {e}", file=sys.stderr)
        return 2


_TAKES_FLAGS = ("--flags", "--flags-b", "--base-flags")


def _join_flags(argv: list[str]) -> list[str]:
    """`--flags -O2` as `--flags=-O2`: argparse takes a value that begins with a dash for an option."""
    out: list[str] = []
    for a in argv:
        if out and out[-1] in _TAKES_FLAGS and a.startswith("-") and not a.startswith("--"):
            out[-1] += "=" + a
        else:
            out.append(a)
    return out


def _run(args: argparse.Namespace) -> int:
    if args.cmd == "isa":
        return _cmd_isa(args)
    if args.cmd == "profile":
        return _cmd_profile(args)
    if args.cmd == "toolchains":
        return _cmd_toolchains(args)
    if args.cmd == "diff":
        return _cmd_diff(args)
    if args.cmd == "decompme":
        return _cmd_decompme(args)
    if args.cmd == "watch":
        return _cmd_watch(args)
    if args.cmd == "skill":
        return _cmd_skill(args)
    if args.cmd == "probe":
        return _cmd_probe(args)
    if args.cmd == "fingerprint":
        return _cmd_fingerprint(args)
    if args.cmd == "bisect":
        return _cmd_bisect(args)
    if args.cmd == "header":
        return _cmd_header(args)
    if args.cmd == "doctor":
        return _cmd_doctor(args)
    if args.cmd == "applied":
        return _cmd_applied(args)
    if args.cmd == "record-match":
        return _cmd_record_match(args)
    if args.cmd == "my-records":
        return _cmd_my_records(args)
    if args.cmd in ("withdraw-applied", "withdraw-match"):
        return _cmd_withdraw(args)
    if args.cmd == "prove":
        return _cmd_prove(args)
    if args.cmd == "init":
        return _cmd_init(args)
    if args.cmd == "sync":
        return _cmd_sync(args)
    if args.cmd == "key":
        return _cmd_key(args)
    if args.cmd == "import-facts":
        return _cmd_import_facts(args)
    if args.cmd == "sync-roadmaps":
        return _cmd_sync_roadmaps(args)
    if args.cmd == "distill-board":
        return _cmd_distill_board(args)
    if args.cmd == "checker":
        return _cmd_checker(args)
    if args.cmd == "cross-check":
        return _cmd_cross_check(args)
    if args.cmd == "checker-relay":
        return _cmd_checker_relay(args)
    if args.cmd == "checker-worker":
        return _cmd_checker_worker(args)
    if args.cmd == "backup":
        return _cmd_backup(args)
    if args.cmd == "serve":
        return _cmd_serve(args)
    return 2
