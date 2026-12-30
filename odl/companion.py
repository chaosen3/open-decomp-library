"""Daily-driver local CLI companions for The Open Decompilation Library (`odl`).

Implements:
- `odl decompme <slug-or-url>`: pulls a public decomp.me scratch (or local JSON snapshot),
  auto-detects ISA & compiler toolchain, analyzes its diff locally with zero assembly leakage,
  and surfaces ranked machine-verified fixes from ODL.
- `odl watch <paths...> [--cmd "..."] [--diff-file PATH]`: stdlib-only file watcher that
  re-runs your local compile/diff check on every save, displays diff-row & symptom deltas,
  and caches live zero-leak ODL fix suggestions in memory.

Zero external dependencies; strictly zero disassembly or binary bytes ever leave the machine.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__, bisect as bisectm, diff as diffm, fingerprint as fpm, isa as isam, matching as matchm, playground as pgm

DEFAULT_ODL_URL = "https://odl.hashemlabs.com"
DEFAULT_DECOMPME_API = "https://decomp.me/api"
USER_AGENT = f"odl-companion/{__version__}"

_SLUG_RE = re.compile(
    r"^(?:https?://[^/\s]+/(?:api/)?scratch/)?([A-Za-z0-9_-]{3,32})(?:/.*)?$"
)


def parse_decompme_slug(ref: str) -> str:
    """Extract a validated decomp.me scratch slug from a bare slug or URL."""
    s = (ref or "").strip()
    m = _SLUG_RE.match(s)
    if not m:
        raise ValueError(f"invalid decomp.me scratch slug or URL: {ref!r}")
    return m.group(1)


def map_decompme_target(platform: str, compiler: str) -> tuple[str, str]:
    """Map decomp.me `platform` and `compiler` identifiers to `(isa_pack, toolchain_slug)`."""
    p = (platform or "").strip().lower()
    c = (compiler or "").strip().lower()
    both = f"{p} {c}"

    if any(k in both for k in ("gc_wii", "mwcc_233", "mwcc_242", "mwcc_247", "mwcc_4", "ppc", "gekko", "broadway")):
        return "ppc-mwcc", "ppc/mwcc-2.4.7"
    if "ido" in c or (p == "n64" and "gcc" not in c):
        return "mips-ido", "mips/ido-5.3"
    if any(k in p for k in ("ps1", "ps2", "psp")) or p == "n64" or p.startswith("n64_") or p.startswith("n64-") or any(k in c for k in ("ee-gcc", "mips", "psyq", "ccpsx")):
        return "mips-gcc", "mips/gcc"
    if any(k in both for k in ("switch", "aarch64", "arm64")):
        return "aarch64-gcc", ("aarch64/gcc" if "gcc" in c and "clang" not in c else "aarch64/clang")
    if any(k in both for k in ("dreamcast", "saturn", "sh4", "sh2", "superh")):
        return "sh4-gcc", "sh4/gcc"
    if any(k in both for k in ("megadrive", "genesis", "m68k", "amiga", "neogeo")):
        return "m68k-gcc", "m68k/gcc"
    if any(k in p for k in ("gba", "nds", "n3ds", "arm")) or any(k in c for k in ("agbcc", "arm", "mwccarm")):
        return "arm-gcc", "arm/gcc"
    if "mingw" in both:
        return "x86-msvc", "x86/mingw-gcc"
    if "clang" in c and any(k in both for k in ("win", "msvc", "clang-cl")):
        return "x64-msvc", matchm.compiler_id(f"x64/clang-msvc-{matchm.parse_toolchain(c).version}".rstrip("-"))
    if any(k in both for k in ("win64", "x64", "amd64")) and any(k in both for k in ("msvc", "vc", "vs", "cl")) and "clang" not in c:
        words = c.replace("_", " ")
        known = matchm.parse_toolchain(f"{words} x64")
        toolset = re.search(r"(?<![\d.])14\.([0-4]\d)", words)      # msvc14.16 is the toolset of cl 19.16
        if known.family == "msvc" and known.version.startswith(("17.", "18.", "19.")):
            return "x64-msvc", f"x64/msvc-{known.version}"
        if toolset:
            return "x64-msvc", "x64/msvc-19.00" if int(toolset[1]) < 10 else f"x64/msvc-19.{toolset[1]}"
        if "2015" in words or "vc14" in words:
            return "x64-msvc", "x64/msvc-19.00"
        return "x64-msvc", "x64/msvc-17.00"
    if any(k in both for k in ("win32", "msvc", "vc6", "vc7", "vc8", "vc9", "vc10", "vc11")):
        if any(k in c for k in ("6.0", "vc6", "12.00")):
            # decomp.me's own names: msvc6.0 is the first release, msvc6.5pp is SP5 with the Processor Pack
            name = "x86/msvc-6.0-rtm" if c == "msvc6.0" else matchm.compiler_id(f"{c} x86")
            return "x86-msvc", pgm.TOOLCHAIN_ALIASES.get(name, name) if name.startswith("x86/msvc-6.0-") else "x86/msvc-6.0"
        if any(k in c for k in ("7.1", "71", "2003", "13.10")):
            return "x86-msvc", "x86/msvc-2003"
        if any(k in c for k in ("8.0", "80", "2005", "14.00")):
            return "x86-msvc", "x86/msvc-2005"
        if any(k in c for k in ("9.0", "90", "2008", "15.00")):
            return "x86-msvc", "x86/msvc-2008-sp1"
        if any(k in c for k in ("11.0", "110", "2012", "17.00")):
            return "x86-msvc", "x86/msvc-17.00"
        return "x86-msvc", "x86/msvc"
    if any(k in both for k in ("x86_64", "linux", "clang", "gcc")):
        tc = "x64/clang" if "clang" in c else "x64/gcc"
        return "x64-gcc", tc
    return "base", ""


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    opener=None,
    timeout: int = 25,
) -> dict[str, Any]:
    fn = opener or urllib.request.urlopen
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with fn(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            pass
        raise RuntimeError(f"decomp.me API HTTP {e.code} for {url}: {body or e.reason}") from e
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RuntimeError(f"failed to read decomp.me API ({url}): {e}") from e


def fetch_decompme_scratch(
    slug: str,
    *,
    api_base: str = DEFAULT_DECOMPME_API,
    opener=None,
) -> dict[str, Any]:
    """Fetch scratch metadata and ensure `diff_output` is populated via `/compile` if needed."""
    base = api_base.rstrip("/")
    scratch = _http_json(f"{base}/scratch/{slug}", method="GET", opener=opener)
    if not isinstance(scratch, dict):
        raise RuntimeError(f"unexpected decomp.me payload for scratch {slug!r}")
    has_diff = isinstance(scratch.get("diff_output"), dict) and bool(scratch["diff_output"].get("rows"))
    if not has_diff:
        try:
            comp = _http_json(f"{base}/scratch/{slug}/compile", method="POST", payload={}, opener=opener)
            if isinstance(comp, dict):
                if isinstance(comp.get("diff_output"), dict):
                    scratch["diff_output"] = comp["diff_output"]
                if comp.get("errors"):
                    scratch.setdefault("compiler_output", comp["errors"])
        except RuntimeError:
            # Keep metadata-only response so caller can report cleanly if compile endpoint fails
            pass
    return scratch


def extract_decompme_target_asm(raw_doc: dict[str, Any]) -> str:
    """Extract target ('base') assembly lines locally from a decomp.me scratch JSON (NEVER uploaded)."""
    diff_out = raw_doc.get("diff_output")
    if not isinstance(diff_out, dict):
        return ""
    lines: list[str] = []
    for row in diff_out.get("rows") or []:
        if not isinstance(row, dict):
            continue
        base = row.get("base")
        if not isinstance(base, dict):
            continue
        txt = base.get("text")
        if isinstance(txt, list):
            s = "".join(str(seg.get("text") or "") for seg in txt if isinstance(seg, dict)).strip()
        elif isinstance(txt, str):
            s = txt.strip()
        else:
            s = ""
        if s:
            lines.append(s)
    return "\n".join(lines)


def analyze_decompme(
    ref: str = "",
    *,
    file_path: str = "",
    isa_override: str = "",
    toolchain_override: str = "",
    url: str = "",
    key: str = "",
    query: bool = True,
    limit: int = 6,
    api_base: str = DEFAULT_DECOMPME_API,
    run_bisect: bool = False,
    run_fingerprint: bool = False,
    source_override: str = "",
    base_flags: str = "",
    offline: bool = False,
    toolchains_path: str | None = None,
    opener=None,
    odl_opener=None,
) -> dict[str, Any]:
    """Analyze a decomp.me scratch (live or offline JSON file) and optionally query ODL zero-leak."""
    if file_path:
        raw_doc = json.loads(pathlib.Path(file_path).read_text(encoding="utf-8", errors="replace"))
        if not isinstance(raw_doc, dict):
            raise ValueError(f"{file_path} must contain a JSON object")
        slug = str(raw_doc.get("slug") or pathlib.Path(file_path).stem)
    else:
        slug = parse_decompme_slug(ref)
        raw_doc = fetch_decompme_scratch(slug, api_base=api_base, opener=opener)

    name = str(raw_doc.get("name") or raw_doc.get("diff_label") or slug)
    platform = str(raw_doc.get("platform") or "")
    compiler = str(raw_doc.get("compiler") or "")
    score = raw_doc.get("score")
    max_score = raw_doc.get("max_score")
    diff_out = raw_doc.get("diff_output")
    if isinstance(diff_out, dict):
        if score is None and diff_out.get("current_score") is not None:
            score = diff_out.get("current_score")
        if max_score is None and diff_out.get("max_score") is not None:
            max_score = diff_out.get("max_score")

    match_pct: float | None = None
    if isinstance(score, (int, float)) and isinstance(max_score, (int, float)):
        if max_score > 0:
            match_pct = round(max(0.0, min(100.0, 100.0 * (max_score - score) / max_score)), 2)
        elif score == 0:
            match_pct = 100.0

    mapped_isa, mapped_tc = map_decompme_target(platform, compiler)
    eff_isa = (isa_override or mapped_isa or "base").strip()
    eff_tc = (toolchain_override or mapped_tc).strip()
    pack = isam.load_pack(eff_isa)

    # Analyze strictly locally — raw scratch assembly NEVER leaves this machine
    feats = diffm.analyse_diff(json.dumps(raw_doc), pack, symbol=name)
    wire = diffm.build_wire_query(feats, pack, toolchain=eff_tc)

    odl_url = (url or os.environ.get("ODL_URL") or DEFAULT_ODL_URL).strip()
    odl_key = (key or os.environ.get("ODL_API_KEY") or "").strip()
    matches: list[dict[str, Any]] = []
    query_err = ""
    sent_wire = wire

    if query and odl_url and (feats["symptoms"] or feats["patterns"] or feats["instructions"]):
        res, sent_wire = diffm.query_library(
            feats, pack, odl_url, key=odl_key, toolchain=eff_tc, opener=odl_opener
        )
        if res.get("ok"):
            matches = (res.get("results") or [])[: max(1, limit)]
        else:
            query_err = str(res.get("error") or "query failed")

    bisect_res: dict[str, Any] | None = None
    fp_res: dict[str, Any] | None = None
    if run_bisect or run_fingerprint:
        tgt_asm = extract_decompme_target_asm(raw_doc)
        src_code = source_override or str(raw_doc.get("source_code") or "")
        if not tgt_asm:
            raise ValueError("decomp.me scratch has no target assembly rows in diff_output")
        if not src_code.strip():
            raise ValueError("decomp.me --bisect / --fingerprint requires scratch source_code or --source <clean_room.c>")
        sym_name = str(raw_doc.get("diff_label") or raw_doc.get("name") or "probe_fn").strip()
        if run_bisect:
            if not eff_tc:
                raise ValueError("cannot bisect without a mapped toolchain (pass --toolchain)")
            bisect_res = bisectm.run_bisect(
                src_code,
                tgt_asm,
                toolchain=eff_tc,
                symbol=sym_name,
                isa_id=pack.id,
                base_flags=base_flags or str(raw_doc.get("compiler_flags") or ""),
                url=odl_url,
                api_key=odl_key,
                offline=offline,
                toolchains_path=toolchains_path,
                opener=odl_opener,
            )
        if run_fingerprint:
            suite_id = pack.id if pack.id in fpm.FINGERPRINT_SUITES else "x86-msvc"
            fp_res = fpm.run_fingerprint(
                src_code,
                tgt_asm,
                symbol=sym_name,
                suite_id=suite_id,
                isa_id=pack.id,
                url=odl_url,
                api_key=odl_key,
                offline=offline,
                toolchains_path=toolchains_path,
                opener=odl_opener,
            )

    out_doc: dict[str, Any] = {
        "ok": True,
        "slug": slug,
        "scratch_url": f"https://decomp.me/scratch/{slug}" if not file_path else str(file_path),
        "name": name,
        "platform": platform,
        "compiler": compiler,
        "score": score,
        "max_score": max_score,
        "match_pct": match_pct,
        "isa": pack.id,
        "arch": pack.arch,
        "toolchain": eff_tc,
        "format": feats["format"],
        "diff_rows": feats["diff_rows"],
        "symptoms": feats["symptoms"],
        "symptom_reasons": feats["symptom_reasons"],
        "patterns": feats["patterns"],
        "pattern_reasons": feats["pattern_reasons"],
        "wire_query": sent_wire,
        "odl_url": odl_url.rstrip("/"),
        "matches": matches,
        "query_error": query_err,
    }
    if bisect_res is not None:
        out_doc["bisect"] = bisect_res
    if fp_res is not None:
        out_doc["fingerprint"] = fp_res
    return out_doc


def format_decompme_report(res: dict[str, Any], *, explain: bool = False) -> str:
    """Format an `analyze_decompme` result as a concise terminal report."""
    lines: list[str] = []
    pct = f" ({res['match_pct']:.2f}% match)" if res.get("match_pct") is not None else ""
    sc = (
        f"  score={res['score']}/{res['max_score']}{pct}"
        if res.get("score") is not None and res.get("max_score") is not None
        else pct
    )
    lines.append(f"decomp.me scratch: {res['name']} [{res['slug']}]  {res['scratch_url']}")
    tc_str = f"  toolchain={res['toolchain']}" if res.get("toolchain") else ""
    lines.append(
        f"target: platform={res['platform'] or '?'}  compiler={res['compiler'] or '?'}  ->  "
        f"isa={res['isa']} ({res['arch']}){tc_str}{sc}"
    )
    dr = res.get("diff_rows") or {}
    lines.append(f"diff: format={res['format']}  orig={dr.get('orig', 0)}  new={dr.get('new', 0)}  aligned={dr.get('aligned', 0)}")
    syms = res.get("symptoms") or []
    pats = res.get("patterns") or []
    lines.append("symptoms: " + (", ".join(syms) if syms else "none recognised"))
    if explain:
        for s in syms:
            lines.append(f"  - {s}: {(res.get('symptom_reasons') or {}).get(s, '')}")
    lines.append("patterns: " + (", ".join(pats) if pats else "none recognised"))
    if explain:
        for p in pats:
            lines.append(f"  - {p}: {(res.get('pattern_reasons') or {}).get(p, '')}")

    if res.get("query_error"):
        lines.append(f"odl query error: {res['query_error']}")
    elif res.get("matches"):
        base = res.get("odl_url") or DEFAULT_ODL_URL
        lines.append(f"\nTop ODL matches ({len(res['matches'])} from {base}, zero-leak wire query):")
        for c in res["matches"]:
            cid = c.get("id", "?")
            cert = " [CERT]" if (c.get("machine_checks") or 0) > 0 else ""
            lines.append(f"  {cid}{cert}  overlap={c.get('overlap', 0)}  {c.get('title', '')}")
            if c.get("fix"):
                lines.append(f"    fix: {c['fix']}")
            lines.append(f"    url: {base}/claim/{cid}")
    elif syms or pats:
        lines.append("odl matches: none (or --no-query enabled)")
    if res.get("bisect"):
        lines.append("")
        lines.append(bisectm.format_bisect_report(res["bisect"], show_diff=explain))
    if res.get("fingerprint"):
        lines.append("")
        lines.append(fpm.format_fingerprint_report(res["fingerprint"], top=5, show_diff=explain))
    return "\n".join(lines)


class WatchSession:
    """Stateful zero-dependency file watcher with diff delta tracking and cached ODL queries."""

    def __init__(
        self,
        watch_paths: list[str | pathlib.Path],
        *,
        isa: str = "x64-msvc",
        toolchain: str = "",
        symbol: str = "",
        cmd: str = "",
        diff_file: str = "",
        url: str = "",
        key: str = "",
        query: bool = True,
        limit: int = 5,
        cmd_timeout: int = 60,
        opener=None,
    ):
        self.watch_paths = [pathlib.Path(p) for p in watch_paths]
        self.diff_file = pathlib.Path(diff_file) if diff_file else None
        if self.diff_file and not self.watch_paths:
            self.watch_paths = [self.diff_file]
        if not self.watch_paths:
            raise ValueError("odl watch requires at least one file path or --diff-file")
        self.pack = isam.load_pack(isa)
        self.toolchain = toolchain.strip()
        self.symbol = symbol.strip()
        self.cmd = cmd.strip()
        self.url = (url or os.environ.get("ODL_URL") or DEFAULT_ODL_URL).strip()
        self.key = (key or os.environ.get("ODL_API_KEY") or "").strip()
        self.query = bool(query)
        self.limit = max(1, int(limit))
        self.cmd_timeout = max(5, int(cmd_timeout))
        self.opener = opener

        self.cycle_num = 0
        self.prev_aligned: int | None = None
        self.prev_symptoms: list[str] | None = None
        self._query_cache: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]], tuple[list[dict[str, Any]], str]] = {}

    def snapshot(self) -> dict[str, tuple[int, int]]:
        snap: dict[str, tuple[int, int]] = {}
        for p in self.watch_paths:
            key = str(p)
            try:
                st = p.stat()
                snap[key] = (st.st_mtime_ns, st.st_size)
            except OSError:
                snap[key] = (-1, -1)
        return snap

    def run_once(self, *, changed_file: str = "") -> dict[str, Any]:
        self.cycle_num += 1
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        trigger = changed_file or str(self.watch_paths[0])
        cmd_exit: int | None = None
        cmd_err = ""
        diff_text = ""

        if self.cmd:
            cmdline = self.cmd.replace("{file}", trigger)
            env = dict(os.environ)
            env["ODL_CHANGED_FILE"] = trigger
            try:
                proc = subprocess.run(
                    cmdline,
                    shell=True,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.cmd_timeout,
                    env=env,
                )
                cmd_exit = proc.returncode
                diff_text = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            except subprocess.TimeoutExpired:
                cmd_exit = 124
                cmd_err = f"command timed out after {self.cmd_timeout}s"
            except OSError as e:
                cmd_exit = 127
                cmd_err = f"command failed to launch: {e}"

        if self.diff_file and self.diff_file.is_file():
            try:
                diff_text = self.diff_file.read_bytes()[: diffm.MAX_INPUT].decode("utf-8", "replace")
            except OSError as e:
                cmd_err = f"could not read diff file {self.diff_file}: {e}"

        feats = diffm.analyse_diff(diff_text, self.pack, symbol=self.symbol)
        wire = diffm.build_wire_query(feats, self.pack, toolchain=self.toolchain)
        syms = list(feats["symptoms"])
        pats = list(feats["patterns"])
        aligned = int((feats.get("diff_rows") or {}).get("aligned") or 0)

        row_delta = (aligned - self.prev_aligned) if self.prev_aligned is not None else None
        resolved = [s for s in (self.prev_symptoms or []) if s not in syms] if self.prev_symptoms is not None else []
        added = [s for s in syms if s not in (self.prev_symptoms or [])] if self.prev_symptoms is not None else []
        self.prev_aligned = aligned
        self.prev_symptoms = list(syms)

        matches: list[dict[str, Any]] = []
        query_err = ""
        cache_hit = False
        if self.query and self.url and (syms or pats or feats["instructions"]):
            ck = (self.pack.id, self.toolchain, tuple(syms), tuple(pats), tuple(feats["instructions"]))
            if ck in self._query_cache:
                matches, query_err = self._query_cache[ck]
                cache_hit = True
            else:
                res, wire = diffm.query_library(
                    feats, self.pack, self.url, key=self.key, toolchain=self.toolchain, opener=self.opener
                )
                if res.get("ok"):
                    matches = (res.get("results") or [])[: self.limit]
                else:
                    query_err = str(res.get("error") or "query failed")
                self._query_cache[ck] = (matches, query_err)

        return {
            "cycle": self.cycle_num,
            "time": ts,
            "trigger": trigger,
            "cmd_exit": cmd_exit,
            "cmd_error": cmd_err,
            "isa": self.pack.id,
            "toolchain": self.toolchain,
            "format": feats["format"],
            "symbol": feats["symbol"],
            "diff_rows": feats["diff_rows"],
            "row_delta": row_delta,
            "symptoms": syms,
            "symptom_reasons": feats["symptom_reasons"],
            "patterns": pats,
            "pattern_reasons": feats["pattern_reasons"],
            "resolved_symptoms": resolved,
            "new_symptoms": added,
            "wire_query": wire,
            "odl_url": self.url.rstrip("/"),
            "matches": matches,
            "query_error": query_err,
            "cache_hit": cache_hit,
        }

    def format_cycle(self, cyc: dict[str, Any], *, explain: bool = False) -> str:
        dr = cyc["diff_rows"]
        rc_str = f"  exit={cyc['cmd_exit']}" if cyc["cmd_exit"] is not None else ""
        delta_s = ""
        if cyc["row_delta"] is not None:
            sign = "+" if cyc["row_delta"] > 0 else ""
            delta_s = f" ({sign}{cyc['row_delta']})"
        lines = [
            f"[{cyc['time']} #{cyc['cycle']}] {cyc['trigger']}{rc_str}  "
            f"isa={cyc['isa']}  format={cyc['format']}  aligned={dr['aligned']}{delta_s} (orig={dr['orig']}, new={dr['new']})"
        ]
        if cyc["cmd_error"]:
            lines.append(f"  error: {cyc['cmd_error']}")
        if cyc["resolved_symptoms"]:
            lines.append("  resolved: " + ", ".join(cyc["resolved_symptoms"]))
        if cyc["new_symptoms"]:
            lines.append("  new:      " + ", ".join(cyc["new_symptoms"]))

        syms = cyc["symptoms"]
        pats = cyc["patterns"]
        if not syms and not pats and dr["orig"] > 0 and dr["aligned"] == 0 and cyc["cmd_exit"] in (None, 0):
            lines.append("  status:   ZERO DIFFS DETECTED")
        else:
            lines.append("  symptoms: " + (", ".join(syms) if syms else "none"))
            if explain:
                for s in syms:
                    lines.append(f"    - {s}: {(cyc.get('symptom_reasons') or {}).get(s, '')}")
            if pats:
                lines.append("  patterns: " + ", ".join(pats))
                if explain:
                    for p in pats:
                        lines.append(f"    - {p}: {(cyc.get('pattern_reasons') or {}).get(p, '')}")

        if cyc["query_error"]:
            lines.append(f"  odl:      error: {cyc['query_error']}")
        elif cyc["matches"]:
            tag = "cached" if cyc["cache_hit"] else "live"
            base = cyc["odl_url"] or DEFAULT_ODL_URL
            lines.append(f"  odl ({tag}, top {len(cyc['matches'])}):")
            for c in cyc["matches"]:
                cid = c.get("id", "?")
                cert = " [CERT]" if (c.get("machine_checks") or 0) > 0 else ""
                lines.append(f"    {cid}{cert}  {c.get('title', '')}")
                if c.get("fix"):
                    lines.append(f"      fix: {c['fix']}")
                lines.append(f"      url: {base}/claim/{cid}")
        return "\n".join(lines)

    def watch_loop(
        self,
        *,
        interval: float = 0.5,
        once: bool = False,
        max_cycles: int = 0,
        json_mode: bool = False,
        explain: bool = False,
        out=print,
    ) -> int:
        poll_s = max(0.1, float(interval))
        prev_snap = self.snapshot()
        cyc = self.run_once(changed_file=str(self.watch_paths[0]))
        if json_mode:
            out(json.dumps(cyc), flush=True)
        else:
            out(self.format_cycle(cyc, explain=explain), flush=True)

        if once or (max_cycles > 0 and self.cycle_num >= max_cycles):
            return 0 if cyc["cmd_exit"] in (None, 0) else int(cyc["cmd_exit"])

        if not json_mode:
            names = ", ".join(str(p) for p in self.watch_paths)
            out(f"\nWatching {names} every {poll_s:.1f}s (Ctrl+C to stop)...", flush=True)

        try:
            while True:
                time.sleep(poll_s)
                cur_snap = self.snapshot()
                changed = [k for k, v in cur_snap.items() if prev_snap.get(k) != v]
                if not changed:
                    continue
                prev_snap = cur_snap
                cyc = self.run_once(changed_file=changed[0])
                if json_mode:
                    out(json.dumps(cyc), flush=True)
                else:
                    out("\n" + self.format_cycle(cyc, explain=explain), flush=True)
                if max_cycles > 0 and self.cycle_num >= max_cycles:
                    return 0
        except KeyboardInterrupt:
            if not json_mode:
                out("\nStopped watching.", flush=True)
            return 0
