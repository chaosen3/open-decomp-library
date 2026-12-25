"""Cross-checks (`odl cross-check`): run the probes of one compiler on another and record how each rule behaves there.

Claims come from an ODL server or a local export file. Every probe is compiled with the local target compiler by the
same code that verifies probes. Results are printed, written to a file (`odl.cross_checks.v1`), or posted with
`post_cross_check`. They never go through `post_check`: that verdict is about a claim's own compiler.

Results file:

    {"schema": "odl.cross_checks.v1", "results": [
      {"id": "L0001",                    claim id (required)
       "toolchain": "x64/msvc-19.29",    compiler the probe was run on (required)
       "compiler_version": "19.29.30159",                                (required)
       "outcome": "holds",               holds | differs_otherwise | no_difference | compile_error (required)
       "revision": 1,                    claim revision the probe came from, if known
       "probe_sha256": "...",            `probe_hash` of the probe that was run, if known
       "measured_at": "2026-12-24T17:58:00Z",                            if known, UTC
       "a_instructions": 9, "b_instructions": 8, "checks_passed": 5, "checks_total": 5}   (optional)
    ]}

Without `revision`, it is worked out from the hash or the date; a result whose revision stays unknown is not posted.
A mirror made by `odl sync` counts revisions itself: post to it only results that carry `probe_sha256`.
"""
from __future__ import annotations

import collections
import concurrent.futures
import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.request
from typing import Any, Callable, Iterable

from . import __version__, checker as checkerm, matching as matchm, probe as probem, store, toolchains as tcm

SCHEMA_ID = "odl.cross_checks.v1"
HARNESS = f"odl-cross-check/{__version__}"
SAVE_EVERY = 25
COUNT_FIELDS = ("a_instructions", "b_instructions", "checks_passed", "checks_total")

_INSN_ORDER = re.compile(r"^([ab])_insns_(lt|gt)_([ab])$")
_EVALUATED = frozenset({
    "summary", "asm_same", "asm_differs", "allow_metadata_diff",
    *(f"{s}{f}_{op}" for s in "ab" for f in ("", "_file") for op in ("contains", "absent")),
    *(f"{s}_{k}" for s in "ab" for k in ("min_count", "max_count", "order")),
})
_COMMENT = re.compile(r"(?:;|//|(?:^|\s)#(?=\s|$)).*$")
_LABEL_DEF = re.compile(r"^([\w.$?@]+)::?$")
_LABEL_WORD = re.compile(r"[\w.$?@]+")
_PADDING = re.compile(r"^(?:npad|align|\.p2align|\.balign|\.align)\b", re.I)
# The local setup is at fault, not the rule
_SETUP_ERROR = re.compile(r"\bC1083\b|No such file or directory|file not found|disassemble failed|requires objdump", re.I)


class CrossCheckError(RuntimeError):
    """The run cannot go on; what was done so far is kept."""


class NotMeasured(Exception):
    """This probe gave no result on the target compiler, for a reason that says nothing about the rule."""


def _say(text: str) -> None:
    """Print a line; a character the console cannot show must not stop a run."""
    enc = sys.stdout.encoding or "utf-8"
    print(text.encode(enc, "replace").decode(enc), flush=True)


def probe_hash(probe: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(probe, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------- Measuring

def _layout(listing: str) -> list[tuple[int, str]]:
    """What a listing's instruction list leaves out: where its branches go and where padding sits.

    A label is given as the position it marks, so its number does not matter but its place does."""
    marks: dict[str, int] = {}
    rows: list[str] = []
    for raw in listing.splitlines()[1:]:  # the first line names the function
        line = _COMMENT.sub("", raw).strip()
        m = _LABEL_DEF.match(line)
        if m:
            marks[m.group(1)] = len(rows)
        elif line and (line[0] not in ".@" or _PADDING.match(line)):
            rows.append(line)
    out = []
    for n, line in enumerate(rows):
        text = _LABEL_WORD.sub(lambda m: f"<{marks[m.group(0)]}>" if m.group(0) in marks else m.group(0), line)
        if text != line or _PADDING.match(line):
            out.append((n, text))
    return out


def _file_differs(expect: dict[str, Any], a: str, b: str) -> bool:
    """Whether a whole-file expectation (unwind or handler data) tells the two files apart."""
    pats = [p for side in "ab" for op in ("contains", "absent") for p in expect.get(f"{side}_file_{op}") or []]
    return any(bool(re.search(p, a, re.I | re.M)) != bool(re.search(p, b, re.I | re.M)) for p in pats)


def _same_code(run: probem.ProbeRun, expect: dict[str, Any]) -> bool:
    """Whether A and B are the same code, by the rule `verify_probe` uses for `asm_same`. The one place that decides it
    for `classify`.

    `probem.same_code` also says False when it cannot tell: the compiler's output leaves out a part of the function (a
    switch table, say), or uses one name for two things. Where everything that can be compared agrees, and the probe's
    whole-file expectations do not tell the two apart either, that is no result: NotMeasured."""
    a, b = run.a_asm, run.b_asm
    if probem.same_code(a, b):
        return True
    unknown = a.compare is None or b.compare is None or a.uncompared or b.uncompared
    if (unknown and probem._neutral_labels(run.a_instructions) == probem._neutral_labels(run.b_instructions)
            and _layout(a.raw_listing) == _layout(b.raw_listing) and not _file_differs(expect, a.full_text, b.full_text)):
        raise NotMeasured(f"A and B look the same, but {a.uncompared or b.uncompared or 'a part of the function'} could not be compared")
    return False


def _passes(check: probem.CheckResult, same: bool, expect: dict[str, Any]) -> bool:
    """`check.passed`, corrected for `asm_differs`: `verify_probe` goes by the text of the instructions there, so other
    label numbers alone would pass it. (`asm_same` needs no correction: it uses the rule of `_same_code`.)"""
    if check.name == "asm_differs" and not expect.get("allow_metadata_diff"):  # verify_probe counts label numbers
        return check.passed and not same
    return check.passed


def classify(probe: dict[str, Any], run: probem.ProbeRun) -> dict[str, Any]:
    """Outcome and display counts of one verified probe run."""
    if run.error:
        if _SETUP_ERROR.search(run.error):
            raise NotMeasured(run.error[:300])
        return {"outcome": "compile_error", **dict.fromkeys(COUNT_FIELDS), "error": run.error[:400]}
    expect = probe["expect"]
    a, b = run.a_instructions, run.b_instructions
    same = _same_code(run, expect)
    passed = sum(1 for c in run.checks if _passes(c, same, expect))
    total = len(run.checks)
    # `odl prove` writes these for A/B pairs that differ only in length; the probe verifier does not evaluate them.
    for key, want in expect.items():
        m = _INSN_ORDER.match(key)
        if m and want:
            left, right = (len(a if side == "a" else b) for side in (m.group(1), m.group(3)))
            total += 1
            passed += left < right if m.group(2) == "lt" else left > right
        elif want and not m and key not in _EVALUATED:
            raise NotMeasured(f"probe has an expectation this version cannot check: {key!r}")
    if total and passed == total:
        outcome = "holds"
    else:
        nothing = same and not _file_differs(expect, run.a_asm.full_text, run.b_asm.full_text)
        outcome = "no_difference" if nothing else "differs_otherwise"
    return {"outcome": outcome, "a_instructions": len(a), "b_instructions": len(b), "checks_passed": passed, "checks_total": total}


def measure(claim: dict[str, Any], tc: tcm.Toolchain) -> dict[str, Any]:
    """Compile one claim's probe with `tc` and give a result row; raises NotMeasured."""
    probe = claim["probe"]
    doc = {
        "schema": probem.SCHEMA_ID, "mode": "synthetic", "id": claim["id"], "title": claim["title"], "isa": claim["isa"],
        "probe": {**probe, "toolchain": tc.id},
    }
    try:
        run = probem.verify_probe(doc, {tc.id: tc})
    except (ValueError, OSError, subprocess.SubprocessError) as e:  # flags refused for this compiler, timeout, ...
        raise NotMeasured(f"{type(e).__name__}: {e}"[:300]) from e
    return {
        "id": claim["id"], "title": claim["title"], "revision": claim["revision"], "probe_sha256": probe_hash(probe),
        "toolchain": tc.id, "compiler_version": tc.version, "measured_at": store.utc_now(), **classify(probe, run),
    }


def check_compiler(tc: tcm.Toolchain) -> None:
    """Refuse a target that cannot build a trivial function: every rule would look like a compile error."""
    if not tc.version:
        raise CrossCheckError(f"{tc.id} has no version; set \"version\" in the toolchains file")
    try:
        res = probem.compile_ab_preview({
            "toolchain": tc.id, "symbol": "probe_fn", "flags": "/O2" if "msvc" in tc.id.lower() else "-O2",
            "source_a": "int probe_fn(int a) { return a + 1; }\n",
        }, {tc.id: tc})
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        res = {"ok": False, "error": str(e)}
    if not res["ok"]:
        raise CrossCheckError(f"{tc.id} does not compile a trivial function here: {res['error'][:300]}")


# ---------------------------------------------------------------------------- Claims

def fetch_claims(url: str, key: str = "", opener=None) -> Any:
    """The server's live claims with their probes, in one request."""
    headers = {"Accept": "application/json", "User-Agent": checkerm.USER_AGENT}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url.rstrip("/") + "/export/bundle.json", headers=headers)
    try:
        with (opener or urllib.request.urlopen)(req, timeout=60) as r:
            return json.loads(r.read().decode("utf-8"))
    except (OSError, ValueError) as e:
        raise CrossCheckError(f"could not read the claims of {url}: {e}") from e


def target(tc: tcm.Toolchain) -> tcm.Toolchain:
    """`tc` under the one name its results are recorded as, whichever id or alias the caller or the registry uses."""
    try:
        return dataclasses.replace(tc, id=store.cross_toolchain(tc.id, tc.version))
    except store.StoreError as e:
        raise CrossCheckError(f"cannot record results of {tc.id}: {e.message}") from e


def select_claims(raw: Any, source: str) -> list[dict[str, Any]]:
    """Live claims with a synthetic probe for `source`, from an export bundle or a list of `get_claim` replies."""
    items = raw.get("claims") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise CrossCheckError("no claims found: expected an odl.bundle.v1 export or a list of claims")
    out = []
    for item in items:
        c = item.get("claim", item) if isinstance(item, dict) else {}
        pr = c.get("probe")
        if (not isinstance(pr, dict) or pr.get("mode") != "synthetic" or c.get("duplicate_of")
                or c.get("status") in ("retired", "superseded")):
            continue
        if matchm.same_toolchain(source, str(pr.get("toolchain") or "")):
            out.append({"id": str(c["id"]), "title": str(c.get("title") or ""), "isa": c.get("isa_pack") or c.get("isa") or "",
                        "revision": c.get("revision"), "probe": pr})
    return out


# ---------------------------------------------------------------------------- Results files

def load_results(path: str | pathlib.Path) -> list[dict[str, Any]]:
    """Read and check a results file. The first bad row is an error, before anything is posted.

    This finds every mistake that shows without the server. An unknown claim, a revision the claim never had, or a
    claim's own compiler is only refused when that row is posted; the other rows are still posted."""
    try:
        raw = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CrossCheckError(f"cannot read {path}: {e}") from e
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA_ID or not isinstance(raw.get("results"), list):
        raise CrossCheckError(f"{path} is not a {SCHEMA_ID} file")
    out = []
    for n, r in enumerate(raw["results"], 1):
        bad = ""
        if not isinstance(r, dict) or not store.ID_RE.match(str(r.get("id") or "")):
            bad = "'id' must be a claim id such as L0001"
        elif not isinstance(r.get("compiler_version"), str) or not r["compiler_version"].strip():
            bad = "'compiler_version' is missing"
        elif r.get("revision") is not None and (type(r["revision"]) is not int or r["revision"] < 1):
            bad = "'revision' must be a whole number from 1"
        elif r.get("measured_at") is not None and _when(r["measured_at"]) is None:
            bad = "'measured_at' must be an ISO date and time"
        else:
            try:
                fields = store.cross_check_fields(r)
            except store.StoreError as e:
                bad = e.message
        if bad:
            raise CrossCheckError(f"{path}, result {n}: {bad}")
        out.append({**r, "id": "L" + str(r["id"])[1:].zfill(4), **fields})
    return out


def save_results(path: str | pathlib.Path, results: Iterable[dict[str, Any]], not_measured: list[dict[str, str]]) -> None:
    p = pathlib.Path(path)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"schema": SCHEMA_ID, "results": list(results), "not_measured": not_measured},
                              indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, p)


def _when(iso: Any) -> datetime.datetime | None:
    try:
        t = datetime.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


# ---------------------------------------------------------------------------- Server

#: Refusals that every further row would get as well: a run stops at the first one.
_NO_USE_TRYING = re.compile(r"requires a checker key|requires? Authorization|HTTP 40[13]\b", re.I)


class Server:
    """The few API calls a run makes. Waits when the server says it is busy; stops when it cannot be reached."""

    def __init__(self, url: str, key: str = "", *, opener=None, sleep: Callable[[float], None] = time.sleep, out=_say):
        self.url, self.key, self.opener, self.sleep, self.out = url, key, opener, sleep, out
        self._known: dict[str, dict[str, int]] = {}

    def call(self, tool: str, body: dict[str, Any]) -> dict[str, Any]:
        res: dict[str, Any] = {}
        for attempt in range(6):
            res = checkerm._api_call(self.url, tool, body, self.key, opener=self.opener)
            if res.get("ok"):
                return res
            if res.get("retry_after"):
                wait = min(120, max(1, int(res["retry_after"])))
                self.out(f"WAIT  {wait}s: {res.get('error')}")
            elif str(res.get("error") or "").startswith("network error") and attempt < 2:
                wait = 2
            else:
                break
            self.sleep(wait)
        error = str(res.get("error") or "no answer")
        if error.startswith("unknown tool"):
            raise CrossCheckError(f"{tool}: this server does not know cross-checks (it runs odl 0.5.14 or older)")
        if res.get("retry_after") or error.startswith("network error") or _NO_USE_TRYING.search(error):
            raise CrossCheckError(f"{tool}: {error}")
        return {**res, "ok": False, "error": error}

    def known(self, toolchain: str) -> dict[str, dict[str, Any]]:
        """{claim id: newest result} already recorded for a compiler."""
        if toolchain not in self._known:
            rows: dict[str, dict[str, Any]] = {}
            offset: int | None = 0
            while offset is not None:
                res = self.call("list_cross_checks", {"toolchain": toolchain, "limit": 500, "offset": offset})
                if not res["ok"]:
                    raise CrossCheckError(f"list_cross_checks: {res['error']}")
                # Asked about one build (19.16.27054), the server may answer with results on 19.16.
                rows.update({x["claim_id"]: x for x in res["cross_checks"]
                             if matchm.compiler_id(x["toolchain"]) == matchm.compiler_id(toolchain)})
                offset = res.get("next_offset")
            self._known[toolchain] = rows
        return self._known[toolchain]

    def revision_of(self, r: dict[str, Any]) -> tuple[int | None, str]:
        """(revision the result's probe came from, or why it cannot be told)."""
        if r.get("revision") and not r.get("probe_sha256"):
            return r["revision"], ""
        res = self.call("get_claim", {"id": r["id"]})
        if not res["ok"]:
            return None, res["error"]
        c = res["claim"]
        if r.get("probe_sha256"):
            if probe_hash(c.get("probe") or {}) == r["probe_sha256"]:
                return c["revision"], ""
            return None, "the probe that was run is not this claim's current probe"
        if c["revision"] == 1:
            return 1, ""
        measured = _when(r.get("measured_at")) if r.get("measured_at") else None
        if measured:
            past = [rv["revision"] for rv in c.get("revisions") or [] if _when(rv["created_at"]) <= measured]
            if past:
                return max(past), ""
        return None, f"revision unknown (the claim is at revision {c['revision']}); add 'revision' to the result"

    def post(self, r: dict[str, Any], *, force: bool = False) -> str:
        """Post one result; returns 'posted', 'known', or 'failed'."""
        have = self.known(r["toolchain"]).get(r["id"])
        if have and have["claim_revision"] >= (r.get("revision") or 10**9) and not force:
            return "known"  # no need to read the claim
        rev, why = self.revision_of(r)
        if rev is None:
            self.out(f"SKIP  {r['id']} not posted: {why}")
            return "failed"
        if have and have["claim_revision"] >= rev and not force:
            return "known"
        res = self.call("post_cross_check", {
            "id": r["id"], "revision": rev, "toolchain": r["toolchain"], "compiler_version": r["compiler_version"],
            "outcome": r["outcome"], **{f: r.get(f) for f in COUNT_FIELDS},
            "model": f"odl-cross-check ({r['toolchain']})", "harness": HARNESS,
        })
        if not res["ok"]:
            self.out(f"ERR   {r['id']} post_cross_check failed: {res['error']}")
            return "failed"
        self.known(r["toolchain"])[r["id"]] = res["cross_check"]
        return "posted"


# ---------------------------------------------------------------------------- Runs

def _line(r: dict[str, Any]) -> str:
    checks = f"{r['checks_passed']}/{r['checks_total']}" if r.get("checks_total") is not None else "-"
    return f"{r['id']:<7} {r['outcome']:<18} {checks:>6}  {str(r.get('title') or '')[:90]}"


def run(
    claims: list[dict[str, Any]],
    tc: tcm.Toolchain,
    *,
    server: Server | None = None,
    submit: bool = False,
    out_path: str = "",
    force: bool = False,
    limit: int = 0,
    jobs: int = 4,
    out=_say,
) -> dict[str, Any]:
    """Cross-check `claims` on `tc`. Skips what the server or `out_path` already has; both make a stopped run resumable."""
    done: dict[str, dict[str, Any]] = {}
    if out_path and pathlib.Path(out_path).is_file():
        done = {r["id"]: r for r in load_results(out_path)}
        if any(matchm.compiler_id(r["toolchain"]) != matchm.compiler_id(tc.id) for r in done.values()):
            raise CrossCheckError(f"{out_path} holds results of another compiler; choose another file")
    if not claims:
        raise CrossCheckError("no rule with a probe matches --from; `odl toolchains` lists the names")
    known = server.known(tc.id) if server and not force else {}
    todo, reused, skipped = [], [], 0
    for c in claims:
        have = done.get(c["id"])
        if known.get(c["id"]) and not known[c["id"]]["stale"]:
            skipped += 1
        elif not force and have and have.get("probe_sha256") == probe_hash(c["probe"]) and have["compiler_version"] == tc.version:
            reused.append(have)
        else:
            todo.append(c)
    if limit > 0:
        todo = todo[:limit]
    out(f"{len(claims)} rules, {skipped} already recorded, {len(reused)} already in {out_path or 'a file'}, {len(todo)} to run on "
        f"{tc.id} ({tc.version})")

    counts: collections.Counter[str] = collections.Counter()
    posts: collections.Counter[str] = collections.Counter()
    not_measured: list[dict[str, str]] = []

    def finish(r: dict[str, Any]) -> None:
        counts[r["outcome"]] += 1
        if submit and server:
            posts[server.post(r, force=force)] += 1

    def one(c: dict[str, Any]) -> dict[str, Any] | NotMeasured:
        try:
            return measure(c, tc)
        except NotMeasured as e:
            return e

    if todo:
        check_compiler(tc)
    pool = concurrent.futures.ThreadPoolExecutor(max(1, jobs))
    try:
        for r in reused:
            finish(r)
        for n, (c, r) in enumerate(zip(todo, pool.map(one, todo)), 1):
            if isinstance(r, NotMeasured):
                not_measured.append({"id": c["id"], "reason": str(r)})
                out(f"{c['id']:<7} {'not measured':<18} {'-':>6}  {r}")
                continue
            done[r["id"]] = r
            out(_line(r))
            finish(r)
            if out_path and n % SAVE_EVERY == 0:
                save_results(out_path, done.values(), not_measured)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
        if out_path and (todo or done):
            save_results(out_path, done.values(), not_measured)
    return {"counts": {o: counts[o] for o in store.CROSS_OUTCOMES}, "skipped": skipped, "not_measured": len(not_measured),
            "posted": posts["posted"], "already_recorded": posts["known"], "failed": posts["failed"]}


def post_file(path: str, server: Server | None, *, force: bool = False) -> dict[str, Any]:
    """Post the results of a file measured earlier; without a server, only check the file and count."""
    results = load_results(path)
    counts = collections.Counter(r["outcome"] for r in results)
    posts = collections.Counter(server.post(r, force=force) for r in results) if server else collections.Counter()
    return {"counts": {o: counts[o] for o in store.CROSS_OUTCOMES}, "posted": posts["posted"],
            "already_recorded": posts["known"], "failed": posts["failed"]}
