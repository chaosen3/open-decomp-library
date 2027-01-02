"""Zero-dependency HTTP server, Agent API (/api/v1/*), MCP (/mcp), /start.md, /rubric,
GitHub OAuth + PRG /keys + web contribution forms, verified machine-check badges,
static font/CSS/JS serving, and Desk + Pi Hub + GOG Shelves HTML UI."""
from __future__ import annotations

import base64
import collections
import copy
import gzip
import hashlib
import hmac
import http.cookies
import http.server
import json
import math
import pathlib
import re
import secrets
import socket
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
from typing import Any, Callable

from . import __version__, backup as backupm, bisect as bisectm, brief as briefm, c2_functions as c2fm, c2_passes as c2pm, datadir, facts as factsm, isa as isam, matching as matchm, mcp as mcpm, mnemonics as mnem, openapi as openapim, passes as passm, playground as pgm, probe as probem, profiles as profm, reqlog as reqlogm, store, ui, wall as wallm, web_auth as authm

READ_TOOLS = {
    "whoami", "list_sections", "list_claims", "get_claim", "list_cross_checks", "find_fix",
    "search_library", "search_terms", "instruction_words", "brief", "brief_many",
    "facts_function", "facts_type", "facts_type_diff", "facts_header", "facts_unit", "facts_search", "facts_twins",
    "list_roadmaps", "get_roadmap", "tried_list", "my_records", "get_rubric",
    "pending_checks", "list_workers", "list_c2_passes", "list_compiler_passes",
}
WRITE_TOOLS = {
    "post_claim", "amend_claim", "confirm", "post_check", "post_cross_check", "challenge", "resolve_challenge",
    "retire_claim", "mark_duplicate", "applied", "tried", "record_match", "withdraw_applied", "withdraw_match",
    "create_section", "create_roadmap", "sync_roadmap", "review_submit",
    "worker_heartbeat",
}

# Cross-check results as shown on pages, by group (store.CROSS_GROUPS): (label, pill class)
CROSS_LABELS = {
    "holds": ("Holds", "ok"),
    "no_effect": ("No effect here either", "ok"),
    "differs_otherwise": ("Differs in another way", "warn"),
    "no_difference": ("No difference", ""),
    "compile_error": ("Does not compile", "bad"),
}
CROSS_PAGE_ROWS = 100

STATIC_DIR = pathlib.Path(__file__).resolve().parent / "static"
SKILL_MD_PATH = datadir.data_path("skills", "odl-decomp", "SKILL.md")

# Fixed static allowlist (never arbitrary directory traversal)
STATIC_FILES: dict[str, tuple[str, str]] = {
    "style.css": ("text/css; charset=utf-8", "public, max-age=3600"),
    "odl.js": ("application/javascript; charset=utf-8", "public, max-age=3600"),
    "search.js": ("application/javascript; charset=utf-8", "public, max-age=3600"),
    "playground.js": ("application/javascript; charset=utf-8", "public, max-age=3600"),
    "highlight.js": ("application/javascript; charset=utf-8", "public, max-age=3600"),
    "vendor/fuse-7.5.0.mjs": ("application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "vendor/fuse-LICENSE.txt": ("text/plain; charset=utf-8", "public, max-age=86400"),
    "vendor/prism-core-1.30.0.min.js": ("application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "vendor/prism-clike-1.30.0.min.js": ("application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "vendor/prism-c-1.30.0.min.js": ("application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "vendor/prism-cpp-1.30.0.min.js": ("application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "vendor/prism-LICENSE.txt": ("text/plain; charset=utf-8", "public, max-age=86400"),
    "favicon.svg": ("image/svg+xml; charset=utf-8", "public, max-age=86400"),
    "favicon.ico": ("image/x-icon", "public, max-age=86400"),
    "favicon-32.png": ("image/png", "public, max-age=86400"),
    "apple-touch-icon.png": ("image/png", "public, max-age=86400"),
    "icon-512.png": ("image/png", "public, max-age=86400"),
    "fonts/KatagamiSans-Var.ttf": ("font/ttf", "public, max-age=31536000, immutable"),
    "fonts/KatagamiText-Var.ttf": ("font/ttf", "public, max-age=31536000, immutable"),
    "fonts/IoskeleyMono-Regular.woff2": ("font/woff2", "public, max-age=31536000, immutable"),
    "fonts/IoskeleyMono-Medium.woff2": ("font/woff2", "public, max-age=31536000, immutable"),
    "fonts/IoskeleyMono-SemiBold.woff2": ("font/woff2", "public, max-age=31536000, immutable"),
    "fonts/IoskeleyMono-Bold.woff2": ("font/woff2", "public, max-age=31536000, immutable"),
    "fonts/Katagami-OFL.txt": ("text/plain; charset=utf-8", "public, max-age=86400"),
    "fonts/IoskeleyMono-OFL.txt": ("text/plain; charset=utf-8", "public, max-age=86400"),
}


def render_skill_md() -> str:
    """Return the canonical drop-in Agent Skill (`skills/odl-decomp/SKILL.md`)."""
    if SKILL_MD_PATH.is_file():
        return SKILL_MD_PATH.read_text(encoding="utf-8")
    return (
        "---\nname: odl-decomp\ndescription: Use The Open Decompilation Library via MCP and zero-leak local CLI.\n---\n\n"
        "# The Open Decompilation Library (`odl`)\n\nSee `/start.md` for MCP and CLI onboarding.\n"
    )


def render_start_md(profile: profm.ProjectProfile, base_url: str, roadmaps: list[dict[str, Any]]) -> str:
    base = base_url.rstrip("/")
    auth_note = (
        "Public read access is enabled (no API key needed for read tools or `/mcp`; a Bearer key is required for writes)."
        if profile.public_read else
        "Members-only shelf: pass `Authorization: Bearer <ODL_API_KEY>` on API and `/mcp` calls."
    )
    mcp_cmd = (
        f"claude mcp add --transport http odl-{profile.id} {base}/mcp"
        if profile.public_read else
        f'claude mcp add --transport http odl-{profile.id} {base}/mcp --header "Authorization: Bearer <ODL_API_KEY>"'
    )
    rm_lines = [
        f"- **{rm['id']}** [{rm['status']}] {rm['title']} ({rm['matched_targets']}/{rm['total_targets']} targets, {rm['progress_pct']}%)"
        for rm in roadmaps[:10]
    ] or ["- No active roadmaps yet; create one via `POST /api/v1/create_roadmap`."]
    rubric_checks = [
        f"- **{chk['id']}** ({chk.get('severity', 'blocker')}): **{chk['title']}** — {chk['rule']}"
        for chk in ((profile.rubric or {}).get("checks") or [])
    ] or ["- Follow RULES.md clean-room standards."]

    return f"""# {profile.title} — Agent Onboarding (`start.md`)

> {profile.subtitle or 'The Open Decompilation Library'}
> Profile: `{profile.id}` | Mode: `{profile.mode}` | Default ISA: `{profile.default_isa}` | Oracles: `{', '.join(profile.oracles)}`

## 1. Clean-Room Rule (Non-Negotiable)
{(profile.policy or {}).get('forbidden_note', 'Never post binary bytes, disassembly listings, or secrets.')}

## 2. Connect via MCP (Read-Only, Zero Setup)
{auth_note}

**Claude Code:**
```sh
{mcp_cmd}
```

**Codex CLI:**
```sh
codex mcp add odl-{profile.id} --url {base}/mcp
```

**Cursor / Windsurf / OpenCode (`mcp.json`):**
```json
{{
  "mcpServers": {{
    "odl-{profile.id}": {{
      "url": "{base}/mcp"
    }}
  }}
}}
```

**Drop-in Agent Skill (`SKILL.md` for Antigravity / Claude Code / Codex / OpenCode / Cursor):**
```sh
curl -fsSL {base}/skill.md -o .agents/skills/odl-decomp/SKILL.md
# Or via the local CLI:
python -m odl skill --install .agents/skills/odl-decomp
```

## 3. Standard Agent Loop
1. **Brief first:** call `brief(target, project="f4decomp"|"spore"|"f3decomp"|"fnvdecomp"|"msvc2012-c2")` (e.g. `0x008d9990`, `0x10042540`, or `unit:obj::sym`) to fetch symbol provenance, exact compiler/toolchain flags, covering roadmaps, top verified claims, and prior `tried` dead-ends.
2. **Ask in plain words:** `find_fix(toolchain="x64/msvc-17.00", symptoms=["operand order swapped"])`, then `get_claim(id)` for the A/B probe. Only claims for that compiler are returned, and an empty list with a note means nothing is recorded. MCP replies are short; add `detail="full"` for every field. Rules of another compiler whose probe also holds on yours come separately, in `cross_checked`; `list_cross_checks(toolchain=...)` lists them all.
3. **Search locally without leaking bytes:** run `odl diff`, `odl watch`, or `odl decompme` on your machine so only fixed symptom/pattern words cross the wire (or paste locally in `{base}/search`):
   ```sh
   python -m odl diff --isa {profile.default_isa} path/to/diff.json --query --url {base}
   python -m odl watch src/foo.cpp --isa {profile.default_isa} --cmd "python tools/check.py 0x..." --url {base}
   python -m odl decompme https://decomp.me/scratch/<slug> --url {base}
   ```
4. **Verify with the project oracle** (`{', '.join(profile.oracles)}`) and run adversarial self-review against `GET {base}/rubric` before human review.
5. **Close the loop:** record `applied` (`MATCH` / `closer` / `no effect`), `record_match` on success, or words-only `tried` notes on dead ends. Posted one against the wrong claim? Find it with `my_records` and take it back with `withdraw_applied` or `withdraw_match`.

## 4. Active Roadmaps
{chr(10).join(rm_lines)}

## 5. Quality Rubric (`{((profile.rubric or {}).get('version') or '1.0')}`)
{chr(10).join(rubric_checks)}
"""


def _read_cookies(headers) -> dict[str, str]:
    raw = headers.get("Cookie") or ""
    out: dict[str, str] = {}
    if raw:
        try:
            c = http.cookies.SimpleCookie()
            c.load(raw)
            for k, m in c.items():
                out[k] = m.value
        except http.cookies.CookieError:
            pass
    return out


def _read_prefs(headers) -> tuple[str, str]:
    ck = _read_cookies(headers)
    raw_t = (ck.get("odl_theme") or "glacier").strip().lower()
    theme = raw_t if raw_t in ("glacier", "steel", "copper") else "glacier"
    return theme, "standard"


def _f1(form: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = form.get(key)
    return vals[0].strip() if vals else default


def _fraw(form: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = form.get(key)
    return vals[0] if vals else default


def _cross_pills(x: dict[str, Any]) -> str:
    label, cls = CROSS_LABELS[x["outcome"]]
    tip = ""
    if x["null_result"] and x["outcome"] == "no_difference":
        label, cls = CROSS_LABELS["no_effect"]
        tip = "The rule says that this edit changes nothing, and it changes nothing here. The exact instructions are not the ones the rule names."
    elif x["null_result"] and x["outcome"] == "differs_otherwise":
        label, tip = "Has an effect here", "The rule says that this edit changes nothing. With this compiler it changes the code."
    title = f' title="{ui.esc(tip)}"' if tip else ""
    stale = ' <span class="pill warn" title="Measured on an older revision of this claim">stale</span>' if x["stale"] else ""
    return f'<span class="pill {cls}"{title}>{ui.esc(label)}</span>{stale}'


def _split_csv(raw: str) -> list[str]:
    out = []
    for part in (raw or "").replace("\n", ",").split(","):
        s = part.strip()
        if s and s not in out:
            out.append(s)
    return out


#: Claims per catalog page.
CATALOG_PAGE = 500
#: Claims listed on a project page before it points at the catalog.
SHELF_LIST = 200
#: Claims listed under one pass on the pass pages before a link to that pass's full list.
PASS_LIST = 12
#: A built pass index is reused for at most this long, and only while no claim or check has changed.
PASS_CACHE_SECONDS = 300
#: ...and for this long without looking, so a burst of new checks costs one rebuild, not one per request.
PASS_CACHE_MIN_SECONDS = 15

#: Function pages: there is one for every address, so a crawler never runs out of them. At most this many are built at
#: once, this many more may wait, and for this long; the others are asked to come back later.
#: A crawler asks for 30 to 40 in the same moment and then pauses: with fewer waiting, a part of each burst is refused.
#: (ODL_FN_PAGES_AT_ONCE, ODL_SYMBOL_PAGES_AT_ONCE and ODL_PAGES_AT_ONCE set the "at once" numbers without a new release.)
FN_PAGES_AT_ONCE = 2
FN_PAGES_WAITING = 30
FN_PAGE_WAIT_SECONDS = 5.0
#: The same for questions to the symbol databases: every function page links to some, so they have no end either.
#: Only with a query: /facts alone is one page, and has its place among the others.
SYMBOL_PATHS = frozenset({
    "/facts", "/facts/twins", "/facts/types/diff",
    "/api/v1/facts/twins", "/api/v1/facts/type_diff", "/api/v1/facts/header",
})
SYMBOL_PAGES_AT_ONCE = 2
SYMBOL_PAGES_WAITING = 30
SYMBOL_PAGE_WAIT_SECONDS = 5.0
#: The same for all other pages together. More at once does not make them faster: they share one processor.
PAGES_AT_ONCE = 4
PAGES_WAITING = 28
PAGE_WAIT_SECONDS = 8.0
#: A server that starts has to read its symbol files first, and function pages wait for that: soon more of them than the
#: places above. So in the first START_SECONDS as many as START_PLACES may be in or waiting, for up to START_WAIT_SECONDS.
#: Not more: together they must leave room among MAX_REQUESTS_AT_ONCE for the pages that do not have to wait.
START_SECONDS = 15.0
START_PLACES = 64
START_WAIT_SECONDS = 20.0
#: Not counted as pages: cheap answers, clients that wait for a compiler, and signing in, which waits for GitHub.
#: The first list holds whole paths: /loginx is a missing page, and building one costs as much as any other page.
UNGATED = frozenset({
    "/healthz", "/robots.txt", "/favicon.ico", "/apple-touch-icon.png", "/login", "/auth/github", "/auth/callback",
    "/api/v1/workers",
})
UNGATED_PREFIXES = ("/static/", "/api/v1/claim_status/", "/api/v1/playground_")
#: The library as one file, for mirrors. Not counted as a page either: it has to answer while crawlers fill the places.
EXPORT_PATH = "/export/bundle.json"
#: The built file is kept while `store.export_stamp` stays the same, and never for longer than this.
EXPORT_CACHE_SECONDS = 300
#: An answer of `LibraryApp._ranked` that `store.rank_mark` does not vouch for alone is kept for at most this long.
RANK_CACHE_SECONDS = 60
#: What a brief asks `store.find_fix_report`. Its answer then comes from the tables of `store.RANK_TABLES` and nothing else.
RANK_LASTING_ASK = frozenset({"section", "isa", "limit"})
RANK_CACHE_ENTRIES = 64
#: Requests answered at the same time, all kinds together. One more gets a short 503 instead of a thread.
#: More than all the places above together, so that what needs no place is answered while every one of them is taken.
MAX_REQUESTS_AT_ONCE = 128
#: A client that is told the server is busy may still send the rest of its request for this long, and so many at once.
LEAVING_SECONDS = 2.0
MAX_LEAVING = 64
#: A client that sends or reads nothing for this long is dropped.
SOCKET_TIMEOUT_SECONDS = 60
BUSY_REPLY = (
    b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nRetry-After: 10\r\n"
    b"Cache-Control: no-store\r\nConnection: close\r\n\r\nThe library is busy. Please try again in a moment.\n"
)
#: Asked of crawlers that honour it.
ROBOTS_TXT = (
    b"User-agent: *\nDisallow: /fn/\nDisallow: /facts?\nDisallow: /facts/twins?\nDisallow: /facts/types/diff?\n"
    b"Disallow: /api/v1/facts/\nCrawl-delay: 5\n"
)


#: An address that asks for a file gets a plain 404. (Section names such as x64/msvc-17.00 hold a dot too.)
_FILE_NAME_RE = re.compile(r"\.(?:css|js|mjs|map|json|xml|txt|png|jpe?g|gif|svg|ico|webp|woff2?|php|aspx?|env|git|zip|gz|sql|sqlite3?|ya?ml|ini|bak)$", re.I)


def _accepts_gzip(accept_encoding: str) -> bool:
    """Whether an Accept-Encoding header allows gzip: named, or covered by `*`, and not with q=0."""
    allowed: dict[str, bool] = {}
    for part in accept_encoding.lower().split(","):
        name, *params = (x.strip() for x in part.split(";"))
        q = 1.0
        for x in params:
            k, _, v = x.partition("=")
            if k.strip() == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0      # not readable: the plain answer suits everybody
        allowed[name] = q > 0
    return allowed.get("gzip", allowed.get("x-gzip", allowed.get("*", False)))


def _etag_matches(if_none_match: str, etag: str) -> bool:
    """Whether an If-None-Match header names `etag`. The comparison is the weak one: W/ makes no difference."""
    return if_none_match.strip() == "*" or etag.removeprefix("W/") in re.findall(r'"[^"]*"', if_none_match)


#: Requests in one MCP batch.
MCP_BATCH_MAX = 20


class BadRequest(ValueError):
    """A request that cannot be read: its sender gets a 400 with this text."""


#: A retired or superseded claim keeps its page and its history, but it is not a rule of the library any more.
LIVE_RULE = "c.status NOT IN ('retired', 'superseded')"


def _library_counts(conn) -> dict[str, int]:
    """The library's headline counts: the one definition the footer, the workers page and /healthz share.

    `claims` and `machine_verified` (at least one agreeing machine check) leave out retired claims and
    those folded onto another as duplicates; `duplicates` says how many those are.
    """
    not_dup = "NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = {}.claim_id)"
    return {
        "claims": conn.execute(
            f"SELECT COUNT(*) FROM claims c WHERE {LIVE_RULE} AND NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = c.id)"
        ).fetchone()[0],
        "machine_verified": conn.execute(
            "SELECT COUNT(DISTINCT cf.claim_id) FROM confirmations cf JOIN claims c ON c.id = cf.claim_id "
            f"WHERE {LIVE_RULE} AND cf.is_machine = 1 AND cf.agrees = 1 AND {not_dup.format('cf')}"
        ).fetchone()[0],
        "duplicates": conn.execute("SELECT COUNT(*) FROM claim_duplicates").fetchone()[0],
    }


def _unexpected(where: str) -> str:
    """What a caller is told about a fault of the server. The details go to the server's log alone: they can hold paths."""
    print(f"[odl] unexpected error in {where}", file=sys.stderr)
    traceback.print_exc()
    return "the server failed on this request; it has been logged"


def _claims_for_passes(conn) -> list[dict[str, Any]]:
    """Every live claim, newest first, with the fields the pass matchers read (not only the newest 500)."""
    return [c for c in reversed(wallm.claim_cells(conn, detail=True)) if c["status"] not in ("retired", "superseded")]


def _standing(status: str, mc: dict[str, Any] | None) -> tuple[str, str]:
    """How a page names where a claim stands: (pill class, words). See `store.standing`."""
    words = store.standing(status, mc)
    return {"confirmed": "ok", "verified": "cert", "disputed": "bad", "check failed": "bad"}.get(words, "warn"), words


def _short_kit(kit_version: str) -> str:
    s = (kit_version or "").strip()
    if len(s) > 26:
        return s[:25] + "…"
    return s or "compiler"


def _code_spans(text: str) -> str:
    """Escape text and convert inline `code` spans to <code class="mono"> safely."""
    return re.sub(r"`([^`]+)`", r'<code class="mono">\1</code>', ui.esc(text))


# On the pages about passes: what the addresses and years beside a function name mean.
COUNTERPARTS = "Counterparts in other versions (years: versions where it takes that place; others may have it too)"
REFERENCE_FUNCTIONS = "MS-PDB Entry Points (2012 x64 addresses; years: versions that have the function)"


def _versions(item: dict[str, Any]) -> str:
    return f' <span class="c2-va">· {ui.esc(item["versions"])}</span>' if item.get("versions") else ""


def _relation(function: dict[str, str]) -> str:
    """What a function is to the listed one whose place it takes; empty for a listed function."""
    return f' <span class="c2-va">· {ui.esc(function["relation"])}</span>' if function.get("relation") else ""


def _stand_in_row(stand_ins: list[dict[str, str]]) -> str:
    """The functions that take the place of the listed ones in other versions (for the pages about passes)."""
    pills = "".join(f'<span class="c2-sym"><span class="mono">{ui.esc(s["name"])}</span>{_relation(s)}{_versions(s)}</span>' for s in stand_ins)
    return f'<div class="c2-meta-row"><span class="c2-k">{COUNTERPARTS}</span><div class="c2-syms">{pills}</div></div>' if pills else ""


def _unit_pills(units: list[dict[str, str]]) -> str:
    """Object files of a compiler pass. Only those of the 2012 x64 back end have a page to link to."""
    return "".join(
        f'<a class="pill sec mono" href="{ui.esc(u["href"])}">{ui.esc(u["unit"])}{_versions(u)}</a>' if u["href"]
        else f'<span class="pill sec mono">{ui.esc(u["unit"])}{_versions(u)}</span>'
        for u in units
    )


def _function_pills(functions: list[dict[str, str]]) -> str:
    """Functions of a compiler pass, linked where they have a page (2012 x64 only)."""
    out = []
    for s in functions:
        inner = f'<span class="mono">{ui.esc(s["name"])}</span><span class="c2-va">{ui.esc(s["va"])}</span>{_relation(s)}{_versions(s)}'
        out.append(f'<a class="c2-sym" href="{ui.esc(s["href"])}">{inner}</a>' if s["href"] else f'<span class="c2-sym">{inner}</span>')
    return "".join(out)


def safe_next(p: str | None) -> str:
    """Only allow relative in-site redirects (blocks //evil.com, backslashes, CRLF)."""
    if not isinstance(p, str) or not p.startswith("/") or p.startswith("//") or "\\" in p or "\n" in p or "\r" in p:
        return "/"
    return p


class RateLimiter:
    """Thread-safe sliding-window rate limiter (learned from f4decomp/board commit 88f5862)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._hits: dict[tuple[Any, ...], collections.deque[float]] = collections.defaultdict(collections.deque)

    def _prune(self, q: collections.deque[float], now: float, window: float) -> None:
        cutoff = now - window
        while q and q[0] <= cutoff:
            q.popleft()

    def allow(self, bucket: tuple[Any, ...], limit: int, window: float = 60.0) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        with self._lock:
            q = self._hits[bucket]
            self._prune(q, now, window)
            if len(q) >= limit:
                wait = max(1, int(math.ceil(window - (now - q[0]))))
                return False, wait
            q.append(now)
            return True, 0

    def used(self, bucket: tuple[Any, ...], window: float = 60.0) -> int:
        now = time.monotonic()
        with self._lock:
            q = self._hits.get(bucket)
            if not q:
                return 0
            self._prune(q, now, window)
            return len(q)


class Gate:
    """Lets `at_once` callers in, keeps `waiting` more for up to `seconds`, and turns the rest away at once.

    Before `patient_until` (time.monotonic) it has START_PLACES in all, and who waits does so for up to START_WAIT_SECONDS."""

    def __init__(self, at_once: int, waiting: int, seconds: float):
        self.seconds = seconds
        self.patient_until = 0.0
        self._slots = threading.BoundedSemaphore(at_once)
        self._places = at_once + waiting
        self._taken = 0         # by callers that are in and callers that wait
        self._lock = threading.Lock()

    def enter(self) -> bool:
        patient = time.monotonic() < self.patient_until
        with self._lock:
            if self._taken >= (max(self._places, START_PLACES) if patient else self._places):
                return False
            self._taken += 1
        if self._slots.acquire(timeout=max(self.seconds, START_WAIT_SECONDS) if patient else self.seconds):
            return True
        with self._lock:
            self._taken -= 1
        return False

    def leave(self) -> None:
        self._slots.release()
        with self._lock:
            self._taken -= 1


# What XML 1.0 does not allow, even escaped
_XML_BAD_RE = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _parse_project_meta(pr: profm.ProjectProfile) -> tuple[str, str, str]:
    raw = re.sub(r"\s+Shelf\s*$", "", pr.title, flags=re.I).strip()
    m = re.match(r"^(.+?)\s*\(([^)]+)\)\s*$", raw)
    if m:
        name = m.group(1).strip()
        ver_raw = m.group(2).strip()
        ver = ver_raw if (ver_raw.startswith("v") or not ver_raw[0].isdigit() or " " in ver_raw) else f"v{ver_raw}"
        if "SporeApp" in ver:
            ver = "2008 Win32"
    else:
        name, ver = raw, ""
    name = name.replace("TES IV: ", "")
    mw_labels = {
        "mw/havok": "Havok", "mw/gamebryo": "Gamebryo", "mw/scaleform": "Scaleform",
        "mw/umbra": "Umbra", "mw/renderware": "RenderWare 4", "mw/eastl": "EASTL",
        "mw/aurora": "Aurora/Electron", "mw/granny2": "Granny 3D", "mw/miles": "Miles",
        "mw/bink": "Bink", "mw/c2-backend": "MSVC c2.dll", "mw/source2": "Source 2",
        "mw/protobuf-3.5": "Protobuf 3.5", "mw/unreal": "Unreal Engine", "mw/wwise": "Wwise",
        "mw/speedtree": "SpeedTree", "mw/facegen": "FaceGen", "mw/idtech3": "id Tech 3",
        "mw/rage": "RAGE", "mw/rage9": "RAGE 9", "mw/bullet": "Bullet", "mw/euphoria": "Euphoria",
    }
    mws: list[str] = []
    for s in list(pr.inherits_sections) + [sec.get("slug", "") for sec in pr.sections if sec.get("kind") == "middleware"]:
        lbl = mw_labels.get(s)
        if lbl and lbl not in mws:
            mws.append(lbl)
    stack_summary = " · ".join(mws) if mws else f"{pr.default_isa} target"
    return name, ver, stack_summary


def _project_applicable_claims(pr: profm.ProjectProfile, claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return deduplicated claims strictly compatible with `pr`'s ISA pack(s) and inherited sections."""
    inh = set(pr.inherits_sections)
    proj_tc_vers = {s["slug"] for s in pr.sections if s.get("kind") == "toolchain" and s.get("version")}
    exact: list[dict[str, Any]] = []
    general: list[dict[str, Any]] = []
    seen: set[str] = set()
    for c in claims:
        cid = c["id"]
        if cid in seen:
            continue
        if c["isa_pack"] not in pr.isa_packs and c["isa_pack"] != "base":
            continue
        c_secs = set(c.get("sections") or ())
        if inh and c_secs and not (c_secs & inh):
            continue
        seen.add(cid)
        if proj_tc_vers and (c_secs & proj_tc_vers):
            exact.append(c)
        else:
            general.append(c)
    return exact + general


class LibraryApp:
    """Thread-safe application state holding SQLite path, profile, auth config, and optional facts DB."""

    def __init__(
        self,
        db_path: str | pathlib.Path,
        profile: profm.ProjectProfile,
        *,
        facts_path: str | pathlib.Path | None = None,
        base_url: str = "http://127.0.0.1:8080",
        auth_cfg: authm.AuthConfig | None = None,
        oauth_opener=None,
    ):
        self.db_path = str(db_path)
        self.profile = profile
        self.facts_path = str(facts_path) if facts_path else ""
        self._base_url = base_url.rstrip("/")
        self.auth_cfg = auth_cfg or authm.AuthConfig.from_env(
            base_url=self._base_url, default_open=profile.public_read
        )
        self.oauth_opener = oauth_opener
        self.backup_scheduler: backupm.BackupScheduler | None = None
        self.limiter = RateLimiter()
        self.write_lock = threading.Lock()
        self.pg_cond = threading.Condition()
        self._key_lock = threading.Lock()
        self._new_keys: dict[str, tuple[float, str, str]] = {}
        self._static_cache: dict[str, bytes] = {}
        self._static_versions: dict[str, str] = {}
        self._pass_lock = threading.Lock()
        self._pass_cache: dict[str, tuple[tuple, float, dict[str, Any]]] = {}
        self._rank_lock = threading.Lock()
        self._rank_cache: dict[tuple, tuple[Any, float, dict[str, Any]]] = {}      # the one used last is at the end
        self._rank_builds: dict[tuple, threading.Event] = {}      # (key, stamp) of each answer being built; set when that is over
        self._counts: tuple[str, dict[str, int]] | None = None      # (store.rank_mark, what _library_counts gave)
        self.fn_gate = Gate(self.auth_cfg.fn_pages_at_once or FN_PAGES_AT_ONCE, FN_PAGES_WAITING, FN_PAGE_WAIT_SECONDS)
        self.symbol_gate = Gate(
            self.auth_cfg.symbol_pages_at_once or SYMBOL_PAGES_AT_ONCE, SYMBOL_PAGES_WAITING, SYMBOL_PAGE_WAIT_SECONDS)
        self.page_gate = Gate(self.auth_cfg.pages_at_once or PAGES_AT_ONCE, PAGES_WAITING, PAGE_WAIT_SECONDS)
        self.export_gate = Gate(1, PAGES_WAITING, PAGE_WAIT_SECONDS)      # one export is built at a time
        self._export: tuple[tuple, float, tuple[str, bytes, bytes]] | None = None      # (stamp, when, what export_bundle gives)
        self.request_log = reqlogm.RequestLog(READ_TOOLS | WRITE_TOOLS) if self.auth_cfg.request_log else None
        for name in ("style.css", "odl.js", "search.js", "playground.js", "highlight.js", "favicon.svg", "favicon-32.png", "apple-touch-icon.png"):
            fp = STATIC_DIR / name
            if fp.is_file():
                blob = fp.read_bytes()
                self._static_cache[name] = blob
                self._static_versions[name] = hashlib.sha256(blob).hexdigest()[:12]
        conn = store.connect(self.db_path)
        try:
            store.init_db(conn, profile)
        finally:
            conn.close()

    @property
    def base_url(self) -> str:
        return self._base_url

    @base_url.setter
    def base_url(self, value: str) -> None:
        self._base_url = value.rstrip("/")
        if self.auth_cfg is not None:
            self.auth_cfg.base_url = self._base_url

    def _conn(self):
        return store.connect(self.db_path)

    def library_counts(self, conn) -> dict[str, int]:
        """`_library_counts`, counted again only after a write to one of the tables that `store.rank_mark` watches."""
        mark, kept = store.rank_mark(conn), self._counts
        if mark and kept is not None and kept[0] == mark:
            return dict(kept[1])
        counts = _library_counts(conn)
        if mark and store.rank_mark(conn) == mark:      # nothing was written meanwhile: all three numbers belong to this mark
            self._counts = (mark, dict(counts))
        return counts

    def warm_up(self) -> threading.Thread:
        """For a server that starts: read what the first symbol pages need, beside the requests and not before them.

        Until that is done the pages that need it queue up, so at first the gates let more of them wait (START_SECONDS)."""
        until = time.monotonic() + START_SECONDS
        for gate in (self.fn_gate, self.symbol_gate, self.page_gate):
            gate.patient_until = until
        th = threading.Thread(target=factsm.warm, args=(self.facts_path,), name="odl-warm-up", daemon=True)
        th.start()
        return th

    def gate_for(self, path: str, query: str) -> Gate:
        """The gate of a page, by its decoded path and its query as sent."""
        if path.startswith("/fn/"):
            return self.fn_gate
        return self.symbol_gate if query and path in SYMBOL_PATHS else self.page_gate

    def get_static(self, rel_path: str) -> tuple[bytes, str, str] | None:
        if rel_path not in STATIC_FILES:
            return None
        ctype, cache_ctl = STATIC_FILES[rel_path]
        if rel_path not in self._static_cache:
            full = STATIC_DIR / rel_path
            if not full.is_file():
                return None
            self._static_cache[rel_path] = full.read_bytes()
        return self._static_cache[rel_path], ctype, cache_ctl

    def asset_url(self, rel_path: str) -> str:
        v = self._static_versions.get(rel_path)
        return f"/static/{rel_path}?v={v}" if v else f"/static/{rel_path}"

    def client_ip(self, headers, peer_ip: str) -> str:
        if self.auth_cfg.trust_proxy:
            fwd = headers.get("CF-Connecting-IP") or (headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if fwd and re.match(r"^[0-9A-Fa-f:.]{2,45}$", fwd):
                return fwd
        return peer_ip

    def check_rate_limit(self, key: dict[str, Any] | None, ip: str, *, is_write: bool) -> tuple[bool, int, str | None]:
        ident = ("key", key["id"]) if key is not None else ("ip", ip)
        ok, wait = self.limiter.allow(("req", ident), self.auth_cfg.rate_per_min)
        if not ok:
            return False, wait, "requests"
        if is_write:
            ok, wait = self.limiter.allow(("wrt", ident), self.auth_cfg.writes_per_min)
            if not ok:
                return False, wait, "writes"
        return True, 0, None

    def limit_error(self, which: str | None, wait: int) -> dict[str, Any]:
        what = {
            "requests": f"{self.auth_cfg.rate_per_min} API calls a minute",
            "writes": f"{self.auth_cfg.writes_per_min} writes a minute",
            "web": f"{self.auth_cfg.writes_per_min} web form writes a minute",
        }.get(which or "", "rate limit")
        return {
            "ok": False,
            "error": f"rate limit reached ({what}); retry in {wait} seconds.",
            "limit": which or "requests",
            "retry_after": wait,
        }

    def remaining_limits(self, key: dict[str, Any] | None, ip: str = "") -> dict[str, Any]:
        ident = ("key", key["id"]) if key is not None else ("ip", ip or "anon")
        return {
            "requests_per_min": self.auth_cfg.rate_per_min,
            "writes_per_min": self.auth_cfg.writes_per_min,
            "per": "key" if key is not None else "ip",
            "remaining": {
                "requests_this_minute": max(0, self.auth_cfg.rate_per_min - self.limiter.used(("req", ident))),
                "writes_this_minute": max(0, self.auth_cfg.writes_per_min - self.limiter.used(("wrt", ident))),
            },
        }

    # ------------------------------------------------------------------------ Auth, Sessions, Cookies, PRG Stash

    def stash_new_key(self, session_tok: str, raw_key: str, key_id: str) -> None:
        now = time.monotonic()
        with self._key_lock:
            stale = [k for k, (ts, _, _) in self._new_keys.items() if now - ts > 300]
            for k in stale:
                self._new_keys.pop(k, None)
            self._new_keys[session_tok] = (now, raw_key, key_id)

    def take_new_key(self, session_tok: str) -> tuple[str, str] | None:
        now = time.monotonic()
        with self._key_lock:
            entry = self._new_keys.pop(session_tok, None)
        if not entry:
            return None
        ts, raw_key, key_id = entry
        if now - ts > 300:
            return None
        return raw_key, key_id

    def make_cookie(self, name: str, value: str, *, max_age: int) -> str:
        parts = [f"{name}={value}", "HttpOnly", "SameSite=Lax", "Path=/", f"Max-Age={max(0, int(max_age))}"]
        if self.auth_cfg.secure_cookies:
            parts.append("Secure")
        return "; ".join(parts)

    def clear_cookie(self, name: str) -> str:
        return self.make_cookie(name, "", max_age=0)

    def current_session(self, headers) -> tuple[dict[str, Any] | None, str]:
        ck = _read_cookies(headers)
        tok = ck.get(self.auth_cfg.session_cookie_name) or ""
        if not tok:
            return None, ""
        conn = self._conn()
        try:
            row = store.lookup_session(conn, tok)
            return (dict(row), tok) if row else (None, "")
        finally:
            conn.close()

    def verify_csrf(self, user: dict[str, Any] | None, form: dict[str, list[str]]) -> bool:
        if not user or not user.get("csrf"):
            return False
        supplied = _f1(form, "csrf")
        return bool(supplied) and hmac.compare_digest(str(user["csrf"]), supplied)

    def actor_from_user(self, user: dict[str, Any]) -> store.Actor:
        return store.Actor(
            member_id=int(user["id"]),
            login=str(user["login"]),
            is_admin=bool(user["is_admin"]),
            is_trusted=bool(user["trusted"]),
            is_checker=False,
            key_id=None,
            model="human",
            harness="odl-web",
            via="web",
        )

    def run_web_write(self, user: dict[str, Any], fn):
        actor = self.actor_from_user(user)
        with self.write_lock:
            conn = self._conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = fn(conn, actor)
                conn.execute("COMMIT")
                return res
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def authenticate(self, headers) -> dict[str, Any] | None:
        auth = headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        conn = self._conn()
        try:
            row = store.lookup_api_key(conn, auth[7:].strip())
            return dict(row) if row else None
        finally:
            conn.close()

    # ------------------------------------------------------------------------ JSON / MCP Tools

    def execute_tool(self, tool: str, data: dict[str, Any], key: dict[str, Any] | None, *, client_ip: str = "") -> tuple[int, dict[str, Any]]:
        if tool not in READ_TOOLS and tool not in WRITE_TOOLS:
            return 404, {"ok": False, "error": f"unknown tool {tool!r}"}
        try:
            bad = store.broken_field(data)
        except RecursionError:
            return 400, {"ok": False, "error": "the request is nested too deeply"}
        if bad:
            return 400, {"ok": False, "error": f"{bad} {store.BROKEN_CHARACTER}"}
        if tool in WRITE_TOOLS:
            if key is None:
                return 401, {"ok": False, "error": "write tools require Authorization: Bearer <key>"}
            for f in ("model", "harness"):
                v = data.get(f)
                if not isinstance(v, str) or not v.strip() or len(v) > 80 or "\n" in v:
                    return 400, {"ok": False, "error": f"'{f}' is required on writes (single line, max 80 chars)"}
            if data["harness"].strip().lower() in store.RESERVED_HARNESSES:
                # `odl sync` tells the rows it wrote from the rows made here by this name; a request may not borrow it.
                return 400, {"ok": False, "error": f"the harness name {data['harness'].strip()!r} is reserved; name the tool you are writing from"}
            actor = store.Actor(
                member_id=key["member_id"],
                login=key["login"],
                is_admin=bool(key["is_admin"]),
                is_trusted=bool(key["trusted"]),
                is_checker=bool(key["is_checker"]),
                key_id=key["id"],
                model=data["model"].strip(),
                harness=data["harness"].strip(),
            )
            with self.write_lock:
                conn = self._conn()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    store.touch_api_key(conn, int(key["id"]), key.get("last_used_at"))
                    res = self._dispatch_write(conn, actor, tool, data)
                    conn.execute("COMMIT")
                    return 200, {"ok": True, **res}
                except store.StoreError as e:
                    conn.execute("ROLLBACK")
                    return e.status, {"ok": False, "error": e.message, **e.extra}
                except Exception:
                    conn.execute("ROLLBACK")
                    return 500, {"ok": False, "error": _unexpected(f"write {tool}")}
                finally:
                    conn.close()

        if not self.profile.public_read and key is None:
            return 401, {"ok": False, "error": "this shelf requires Authorization: Bearer <key>"}
        conn = self._conn()
        try:
            if key is not None:
                store.touch_api_key(conn, int(key["id"]), key.get("last_used_at"))
            res = self._dispatch_read(conn, key, tool, data, client_ip=client_ip)
            return 200, {"ok": True, **res}
        except store.StoreError as e:
            return e.status, {"ok": False, "error": e.message, **e.extra}
        except Exception:
            return 500, {"ok": False, "error": _unexpected(f"read {tool}")}
        finally:
            conn.close()

    def _dispatch_read(self, conn, key: dict[str, Any] | None, tool: str, data: dict[str, Any], *, client_ip: str = "") -> dict[str, Any]:
        if tool == "whoami":
            return {
                "login": key["login"] if key else "anonymous (public-read)",
                "authenticated": key is not None,
                "admin": bool(key["is_admin"]) if key else False,
                "limits": self.remaining_limits(key, client_ip),
                "profile": self.profile.to_dict(),
                "facts_loaded": bool(self.facts_path and factsm.get_meta(self.facts_path)),
                "read_tools": sorted(READ_TOOLS),
                "write_tools": sorted(WRITE_TOOLS),
            }
        if tool == "list_sections":
            return {"sections": store.list_sections(conn, kind=str(data.get("kind") or ""))}
        if tool == "list_claims":
            return {"claims": store.list_claims(conn, data)}
        if tool == "get_claim":
            return {"claim": store.get_claim(conn, str(data.get("id") or ""))}
        if tool == "list_cross_checks":
            return store.list_cross_checks(conn, data)
        if tool == "find_fix":
            return store.find_fix_report(conn, data)
        if tool == "search_library":
            return store.search_report(
                conn, str(data.get("q") or ""), store.int_arg(data, "limit", 20), toolchain=str(data.get("toolchain") or ""))
        if tool == "search_terms":
            return {"terms": store.search_terms(conn)}
        if tool == "instruction_words":
            # (not `lasting`: it reads the ISA packs, files that can change under a running server)
            return self._ranked("instruction_words", store.instruction_words, conn, {k: str(data.get(k) or "") for k in ("toolchain", "isa")})
        if tool == "brief":
            return briefm.brief_one(conn, self.facts_path or None, self.profile, str(data.get("target") or data.get("address") or ""), project=str(data.get("project") or ""), rank=self.ranked_for_brief)
        if tool == "brief_many":
            return briefm.brief_many(conn, self.facts_path or None, self.profile, data.get("targets") or data.get("addresses") or [], project=str(data.get("project") or ""))
        if tool == "facts_function":
            return factsm.lookup_function(self.facts_path, str(data.get("target") or data.get("address") or ""), project=str(data.get("project") or ""))
        if tool == "facts_type":
            return factsm.lookup_type(self.facts_path, str(data.get("name") or ""), project=str(data.get("project") or ""))
        if tool == "facts_type_diff":
            return factsm.diff_type_layouts(
                self.facts_path,
                str(data.get("name") or ""),
                flatten=bool(data.get("flatten", False)),
            )
        if tool == "facts_header":
            return factsm.generate_cpp_header(
                self.facts_path,
                str(data.get("name") or ""),
                project=str(data.get("project") or ""),
                flatten=bool(data.get("flatten", True)),
            )
        if tool == "facts_unit":
            return factsm.lookup_unit(self.facts_path, str(data.get("unit") or ""), project=str(data.get("project") or ""))
        if tool == "facts_search":
            return {
                "hits": factsm.search_facts(
                    self.facts_path,
                    str(data.get("text") or ""),
                    store.int_arg(data, "limit", 25),
                    project=str(data.get("project") or ""),
                    kind=str(data.get("kind") or ""),
                )
            }
        if tool == "facts_twins":
            return factsm.find_twins(
                self.facts_path,
                str(data.get("query") or data.get("q") or ""),
                min_projects=store.int_arg(data, "min_projects", 2),
                limit=store.int_arg(data, "limit", 40),
            )
        if tool == "list_roadmaps":
            return {"roadmaps": store.list_roadmaps(conn, status=str(data.get("status") or ""))}
        if tool == "get_roadmap":
            return {"roadmap": store.get_roadmap(conn, str(data.get("id") or ""))}
        if tool == "tried_list":
            return {"tried": store.list_tried(conn, str(data.get("target") or data.get("address") or ""))}
        if tool == "my_records":
            if key is None:
                raise store.StoreError(401, "my_records lists your own records and requires Authorization: Bearer <key>")
            return store.list_records(
                conn, member_id=int(key["member_id"]), claim=str(data.get("claim") or data.get("id") or ""),
                target=str(data.get("target") or data.get("address") or ""), limit=store.int_arg(data, "limit", 50))
        if tool == "get_rubric":
            return {"rubric": self.profile.rubric, "profile": self.profile.id}
        if tool == "pending_checks":
            return {"pending": store.pending_checks(conn, toolchain=str(data.get("toolchain") or ""), limit=store.int_arg(data, "limit", 50))}
        if tool == "list_workers":
            return store.list_workers(conn)
        if tool == "list_c2_passes":
            cid = str(data.get("claim_id") or "").strip()
            if cid:
                c = store.get_claim(conn, cid)
                return c2pm.claim_passes(c)
            idx = self.c2_pass_index(conn)
            pid = str(data.get("pass_id") or "").strip().lower()
            if pid:
                idx["passes"] = [p for p in idx["passes"] if p["id"] == pid]
                idx["pass_count"] = len(idx["passes"])
            return idx
        if tool == "list_compiler_passes":
            cid = str(data.get("claim_id") or "").strip()
            if cid:
                c = store.get_claim(conn, cid)
                return {
                    "claim_id": c["id"],
                    "title": c["title"],
                    "family": passm.detect_claim_family(c) or "",
                    "passes": passm.match_claim_passes(c, max_passes=5),
                }
            pid_q = str(data.get("pass_id") or "")
            return self.pass_atlas(
                conn,
                family=str(data.get("family") or ""),
                pass_id=pid_q,
                max_claims_per_pass=0 if pid_q else 6,
            )
        raise store.StoreError(404, f"unknown read tool {tool!r}")

    def log_query_telemetry(
        self,
        channel: str,
        tool: str,
        args: dict[str, Any],
        status: int,
        obj: dict[str, Any],
        elapsed_ms: int,
    ) -> None:
        """Best-effort anonymised logging of MCP/API lookup queries (never fails the request)."""
        if channel != "mcp" and tool not in store.TELEMETRY_LOOKUP_TOOLS:
            return
        d = args if isinstance(args, dict) else {}
        o = obj if isinstance(obj, dict) else {}
        tc = str(d.get("toolchain") or d.get("section") or d.get("isa") or d.get("project") or d.get("family") or "").strip()
        qsig = ""
        hits = 0
        ok = (200 <= int(status) < 300) and bool(o.get("ok", True))
        if tool == "find_fix":
            parts = []
            for k in ("symptoms", "patterns", "terms"):
                v = d.get(k)
                if isinstance(v, str) and v.strip():
                    parts.append(v.strip())
                elif isinstance(v, list):
                    parts.extend(str(x).strip() for x in v if str(x).strip())
            qsig = ", ".join(parts)
            hits = len(o.get("results") or []) if ok else 0
        elif tool == "search_library":
            qsig = str(d.get("q") or "").strip()
            hits = len(o.get("hits") or []) if ok else 0
        elif tool == "facts_type_diff":
            qsig = str(d.get("name") or d.get("q") or "").strip()
            hits = int(o.get("matched_count") or 0) if ok else 0
        elif tool in ("facts_type", "facts_header"):
            qsig = str(d.get("name") or d.get("q") or "").strip()
            hits = 1 if ok else 0
        elif tool == "facts_twins":
            qsig = str(d.get("query") or d.get("q") or "").strip()
            hits = int(o.get("twin_count") or 0) if ok else 0
        elif tool == "facts_unit":
            qsig = str(d.get("unit") or "").strip()
            hits = len(o.get("functions") or []) if ok else 0
        elif tool == "facts_search":
            qsig = str(d.get("text") or "").strip()
            hits = len(o.get("hits") or []) if ok else 0
        elif tool in ("facts_function", "brief", "tried_list"):
            qsig = str(d.get("target") or d.get("address") or "").strip()
            if tool == "tried_list":
                hits = len(o.get("tried") or []) if ok else 0
            else:
                hits = 1 if ok else 0
        elif tool == "brief_many":
            tgts = d.get("targets") or d.get("addresses") or []
            qsig = f"{len(tgts)} targets" if isinstance(tgts, list) else ""
            hits = len(o.get("items") or o.get("briefs") or []) if ok else 0
        elif tool == "get_claim":
            qsig = str(d.get("id") or "").strip()
            hits = 1 if ok else 0
        elif tool == "list_claims":
            qsig = str(d.get("symptom") or d.get("tag") or d.get("status") or "").strip()
            hits = len(o.get("claims") or []) if ok else 0
        elif tool == "list_cross_checks":
            qsig = str(d.get("id") or d.get("outcome") or "").strip()
            hits = len(o.get("cross_checks") or []) if ok else 0
        elif tool in ("list_c2_passes", "list_compiler_passes"):
            qsig = str(d.get("pass_id") or d.get("claim_id") or "").strip()
            hits = len(o.get("passes") or []) if ok else 0
        elif tool == "list_sections":
            qsig = str(d.get("kind") or "").strip()
            hits = len(o.get("sections") or []) if ok else 0
        elif tool == "list_roadmaps":
            hits = len(o.get("roadmaps") or []) if ok else 0
        elif tool == "get_roadmap":
            qsig = str(d.get("id") or "").strip()
            hits = 1 if ok else 0
        else:
            hits = 1 if ok else 0
        try:
            with self.write_lock:
                conn = self._conn()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    store.record_query_telemetry(
                        conn,
                        channel=channel,
                        tool=tool,
                        toolchain=tc,
                        query_sig=qsig,
                        hit_count=hits,
                        ok=ok,
                        latency_ms=elapsed_ms,
                    )
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                finally:
                    conn.close()
        except Exception:
            pass

    def _dispatch_write(self, conn, actor: store.Actor, tool: str, data: dict[str, Any]) -> dict[str, Any]:
        if tool == "post_claim":
            return {"claim": store.post_claim(conn, self.profile, actor, data)}
        if tool == "amend_claim":
            return {"claim": store.amend_claim(conn, actor, data)}
        if tool == "confirm":
            return {"claim": store.confirm_claim(conn, actor, data, is_machine=False)}
        if tool == "post_check":
            if not actor.is_checker and not actor.is_admin:
                raise store.StoreError(403, "post_check requires a checker key or admin")
            return {"claim": store.confirm_claim(conn, actor, data, is_machine=True)}
        if tool == "post_cross_check":
            if not actor.is_checker and not actor.is_admin:
                raise store.StoreError(403, "post_cross_check requires a checker key or admin")
            return {"cross_check": store.post_cross_check(conn, actor, data)}
        if tool == "challenge":
            return store.challenge_claim(conn, actor, data)
        if tool == "resolve_challenge":
            return {"claim": store.resolve_challenge(conn, actor, data)}
        if tool == "retire_claim":
            return {"claim": store.retire_claim(conn, actor, data)}
        if tool == "mark_duplicate":
            return store.mark_duplicate(conn, actor, data)
        if tool == "applied":
            return store.record_applied(conn, actor, data)
        if tool == "tried":
            return {"note": store.record_tried(conn, actor, data)}
        if tool == "record_match":
            return {"record": store.record_match(conn, actor, data)}
        if tool == "withdraw_applied":
            return store.withdraw_applied(conn, actor, data)
        if tool == "withdraw_match":
            return store.withdraw_match(conn, actor, data)
        if tool == "create_section":
            return {"section": store.create_section(conn, actor, data)}
        if tool == "create_roadmap":
            return {"roadmap": store.create_roadmap(conn, actor, data)}
        if tool == "sync_roadmap":
            return store.sync_roadmap_progress(conn, actor, data)
        if tool == "review_submit":
            return {"review": store.submit_rubric_review(conn, self.profile, actor, data)}
        if tool == "worker_heartbeat":
            if not actor.is_checker and not actor.is_admin:
                raise store.StoreError(403, "worker_heartbeat requires a checker key or admin")
            return {"worker": store.record_worker_heartbeat(conn, actor, data)}
        raise store.StoreError(404, f"unknown write tool {tool!r}")

    # ------------------------------------------------------------------------ HTML UI (Desk + Pi Hub + GOG Shelves)

    def _page(
        self,
        title: str,
        body_html: str,
        active: str,
        theme: str,
        density: str,
        *,
        user: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
        extra_scripts: tuple[str, ...] = (),
        highlight: bool = False,
        extra_head: str = "",
        conn=None,
    ) -> bytes:
        """The whole page around `body_html`. `conn` is the caller's library connection, if it still has one open."""
        p = self.profile
        own = conn is None
        if own:
            conn = self._conn()
        try:
            counts = self.library_counts(conn)
            c_cnt, mc_cnt = counts["claims"], counts["machine_verified"]
            s_cnt = conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0]
            r_cnt = conn.execute("SELECT COUNT(*) FROM roadmaps").fetchone()[0]
            live_compiler_cnt = store.online_compiler_count(conn)
        finally:
            if own:
                conn.close()
        facts_meta = factsm.get_meta(self.facts_path) if self.facts_path else None
        facts_cnt = int(facts_meta.get("function_count", 0)) if facts_meta and str(facts_meta.get("function_count", "")).isdigit() else None

        def nav_a(href: str, label: str, key: str, count: int | None = None, items: list[tuple[str, str, str]] | None = None) -> str:
            cur = ' aria-current="page"' if active == key else ""
            ct = f' <span class="badge-ct">{count:,}</span>' if count is not None else ""
            if not items:
                return f'<li><a href="{href}"{cur}>{ui.esc(label)}{ct}</a></li>'
            drop_links = "".join(
                f'<a class="nd-item" href="{ui.esc(ih)}">'
                f'<span class="nd-t">{ui.esc(it)}</span>'
                f'<span class="nd-s">{ui.esc(isub)}</span>'
                '</a>'
                for ih, it, isub in items
            )
            return (
                '<li class="has-drop">'
                f'<a href="{href}"{cur}>{ui.esc(label)}{ct}<span class="nav-caret" aria-hidden="true">&#9662;</span></a>'
                f'<div class="nav-drop"><div class="nav-drop-box">{drop_links}</div></div>'
                '</li>'
            )

        proj_drop = [
            ("/", "All Projects", "Split-pane project dossiers & Claim Wall"),
            ("/roadmaps", "Roadmaps", f"{r_cnt} active decompilation milestones"),
            ("/sections", "Sections & Middleware", f"{s_cnt} compiler & SDK shelves"),
            ("/rubric", "Quality Rubric", "Clean-room verification standards"),
        ]
        cat_drop = [
            ("/catalog", "All Claims", f"{c_cnt:,} rules ({mc_cnt:,} compiler-verified)"),
            ("/catalog?sort=impact", "Sorted by Impact", "Most field-proven matches first"),
            ("/sections", "Browse by Section", "Filter by compiler or middleware"),
            ("/new", "+ Submit New Claim", "Contribute a clean-room A/B probe"),
        ]
        pg_drop = [
            ("/playground", "A/B Compiler Playground", "Compile two C/C++ snippets side-by-side"),
            ("/playground?mode=matrix", "Compiler Matrix", "One snippet across compilers & flags"),
            ("/playground?mode=bisect", "Zero-Leak Flag Bisector", "Search matching flags locally in browser"),
        ]
        sym_drop = [
            ("/facts", "Symbol & Function Atlas", f"{facts_cnt:,} indexed symbols & PDB types" if facts_cnt else "Search indexed symbols & types"),
            ("/facts/types/diff", "Cross-Game Struct Diff", "Compare field offsets across games"),
            ("/facts/twins", "Middleware Twin Matcher", "Align identical methods across games"),
        ]
        comp_drop = [
            ("/workers", "Live Compiler Farm", f"{live_compiler_cnt} air-gapped compilers online" if live_compiler_cnt else "Air-gapped compiler worker nodes"),
            ("/passes", "Multi-Compiler Pass Atlas", "6 backends, 37 documented passes"),
            ("/c2-passes", "MSVC c2.dll Passes", "12 Visual C++ backend passes & entry points"),
        ]
        docs_drop = [
            ("/start.md", "Agent Onboarding (start.md)", "MCP setup & clean-room workflow"),
            ("/skill.md", "Agent Skill (skill.md)", "Drop-in SKILL.md for coding agents"),
            ("/docs", "REST & OpenAPI Reference", "/openapi.json & endpoint index"),
            ("/feed.xml", "Atom Feed", "Subscribe to verified claims"),
            ("/export/bundle.json", "Export Bundle (JSON)", "Full clean-room library snapshot"),
        ]

        nav_main = (
            nav_a("/", "Projects", "shelves", items=proj_drop)
            + nav_a("/catalog", "Catalog", "catalog", c_cnt, items=cat_drop)
            + nav_a("/search", "Search & Diff", "search")
            + nav_a("/playground", "Playground", "playground", items=pg_drop)
            + (nav_a("/facts", "Symbols", "facts", items=sym_drop) if facts_meta else "")
            + nav_a("/workers", "Compilers", "workers", live_compiler_cnt if live_compiler_cnt > 0 else None, items=comp_drop)
        )
        nav_aux = (
            nav_a("/sections", "Sections", "sections")
            + nav_a("/roadmaps", "Roadmaps", "roadmaps")
            + '<li class="sep" aria-hidden="true"></li>'
            + nav_a("/rubric", "Rubric", "rubric")
            + nav_a("/start.md", "Docs & API", "start", items=docs_drop)
        )

        t_glacier = "true" if theme not in ("steel", "copper") else "false"
        t_steel = "true" if theme == "steel" else "false"
        t_copper = "true" if theme == "copper" else "false"

        if user:
            admin_drop = '<a href="/audit">Audit log</a>' if user.get("is_admin") else ""
            auth_html = (
                '<span class="who">'
                '<a class="btn primary sm" href="/new">+ New claim</a>'
                '<details class="user-menu">'
                f'<summary>{ui.esc(user["login"])}</summary>'
                '<div class="user-drop">'
                f'<a href="/catalog?author={ui.esc(urllib.parse.quote(str(user["login"])))}">My claims</a>'
                '<a href="/keys">API keys</a>'
                f'{admin_drop}'
                '<div class="drop-sep" aria-hidden="true"></div>'
                f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
                '<button type="submit">Sign out</button></form>'
                '</div></details></span>'
            )
        else:
            auth_html = '<a class="btn primary sm" href="/login">Sign in</a>'

        notice_html = ""
        if notice:
            ntone, nmsg = notice
            notice_html = f'<div class="notice {ui.esc(ntone)}">{ui.esc(nmsg)}</div>'

        hl_scripts = ""
        if highlight:
            hl_scripts = (
                '<script src="/static/vendor/prism-core-1.30.0.min.js" data-manual defer></script>'
                '<script src="/static/vendor/prism-clike-1.30.0.min.js" defer></script>'
                '<script src="/static/vendor/prism-c-1.30.0.min.js" defer></script>'
                '<script src="/static/vendor/prism-cpp-1.30.0.min.js" defer></script>'
                f'<script src="{ui.esc(self.asset_url("highlight.js"))}" defer></script>'
            )

        doc = f"""<!doctype html>
<html lang="en" data-theme="{ui.esc(theme)}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{ui.esc(title)} — {ui.esc(p.title)}</title>
<link rel="icon" type="image/svg+xml" href="{ui.esc(self.asset_url('favicon.svg'))}">
<link rel="icon" type="image/png" sizes="32x32" href="{ui.esc(self.asset_url('favicon-32.png'))}">
<link rel="apple-touch-icon" sizes="180x180" href="{ui.esc(self.asset_url('apple-touch-icon.png'))}">
<link rel="alternate" type="application/atom+xml" title="{ui.esc(p.title)} Atom Feed" href="/feed.xml">{extra_head}
<link rel="stylesheet" href="{ui.esc(self.asset_url('style.css'))}">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-inner">
    <div class="bar">
      <a class="brand" href="/">
        <span class="brand-mark"><img src="{ui.esc(self.asset_url('apple-touch-icon.png'))}" alt="" width="36" height="36"></span>
        <span class="brand-text">
          <span class="name">{ui.esc(p.title)}</span>
          <span class="tag2">{ui.esc(p.subtitle or 'Compiler-Verified Codegen Commons')}</span>
        </span>
      </a>
      <div class="tools">
        <button type="button" class="kbtn" data-open-palette>Jump <kbd>Ctrl K</kbd></button>
        <div class="seg" role="group" aria-label="Colour theme">
          <button type="button" data-set-theme="glacier" aria-pressed="{t_glacier}">Glacier</button>
          <button type="button" data-set-theme="steel" aria-pressed="{t_steel}">Steel</button>
          <button type="button" data-set-theme="copper" aria-pressed="{t_copper}">Copper</button>
        </div>
        {auth_html}
      </div>
    </div>
    <nav class="views" aria-label="Primary"><ul>{nav_main}</ul><ul class="views-aux">{nav_aux}</ul></nav>
  </div>
</header>
<main id="main" tabindex="-1">{notice_html}{body_html}</main>
<footer class="pip-status" aria-label="Library status">
  <div class="pip-inner">
    <div class="pip-bar">
      <div class="pip-stats">
        <span class="tmux-badge">ODL v{ui.esc(__version__)}</span>
        <a class="pip-cell" href="/catalog"><span>CLAIMS</span><strong>{c_cnt:,}</strong></a>
        <a class="pip-cell cert" href="/catalog"><span>VERIFIED</span><strong>{mc_cnt:,}/{c_cnt:,}</strong></a>
        <a class="pip-cell" href="/roadmaps"><span>ROADMAPS</span><strong>{r_cnt}</strong></a>
        {f'<a class="pip-cell good" href="/facts"><span>SYMBOLS</span><strong>{facts_cnt:,}</strong></a>' if facts_cnt is not None else f'<a class="pip-cell" href="/sections"><span>SECTIONS</span><strong>{s_cnt}</strong></a>'}
      </div>
      <div class="pip-cell grow">
        <span class="tmux-keys" aria-hidden="true"><span><kbd>/</kbd>search</span><span><kbd>Ctrl K</kbd>jump</span><span><kbd>&uarr;&darr;</kbd>inspect</span><span><kbd>Enter</kbd>open</span><span class="tmux-sep">&middot;</span></span>
        <a href="/playground">Playground</a><a href="/workers">Compilers</a><a href="/passes">Pass Atlas</a><a href="/c2-passes">c2 Passes</a><a href="/docs">API</a><a href="/skill.md">skill.md</a><a href="/feed.xml">Atom</a><a href="/export/bundle.json">Bundle</a><a href="/start.md">MCP</a>
      </div>
    </div>
    <div class="pip-subfoot">
      <span>The Open Decompilation Library · {ui.esc(p.id)} · zero-leak clean room</span>
      <span>Typeset in <a href="/static/fonts/Katagami-OFL.txt">Katagami</a> &amp; <a href="/static/fonts/IoskeleyMono-OFL.txt">Ioskeley Mono</a> (SIL OFL 1.1)</span>
    </div>
  </div>
</footer>
<dialog id="odl-palette" class="palette" aria-label="Quick jump">
  <div class="phead">
    <span class="phead-sig" aria-hidden="true">&gt;_</span>
    <input id="odl-pinput" type="search" aria-label="Jump to a project, section, claim or roadmap" placeholder="Jump to project, tool, compiler pass, claim L0001, or roadmap..." autocomplete="off">
    <kbd class="phead-esc">Esc</kbd>
  </div>
  <ul id="odl-plist"></ul>
  <div class="pfoot" aria-hidden="true">
    <span><kbd>&uarr;&darr;</kbd> navigate</span>
    <span><kbd>Enter</kbd> open</span>
    <span><kbd>L42</kbd> claim shortcut</span>
    <span class="pfoot-ct" id="odl-pcount"></span>
  </div>
</dialog>
<script src="{ui.esc(self.asset_url('odl.js'))}" defer></script>{hl_scripts}{"".join(f'<script src="{ui.esc(self.asset_url(sc))}" defer></script>' for sc in extra_scripts)}
</body></html>"""
        return doc.encode("utf-8", "replace")

    def build_isa_packs_json(self) -> dict[str, Any]:
        packs = []
        for pid in isam.list_packs():
            p = isam.load_pack(pid)
            packs.append({
                "id": p.id,
                "arch": p.arch,
                "description": p.description,
                "symptoms": [{"id": s.id, "help": s.help} for s in p.symptoms],
                "patterns": [{"id": x.id, "help": x.help} for x in p.patterns],
                "asm": {
                    "registers": p.asm.registers.pattern,
                    "frame_ops": p.asm.frame_ops.pattern,
                    "fp_setup": p.asm.fp_setup.pattern,
                    "store_ops": p.asm.store_ops.pattern,
                    "load_ops": p.asm.load_ops.pattern,
                    "branch_cond": p.asm.branch_cond.pattern,
                    "branch_uncond": p.asm.branch_uncond.pattern,
                    "call_ops": p.asm.call_ops.pattern,
                    "ret_ops": p.asm.ret_ops.pattern,
                    "const_load": p.asm.const_load.pattern,
                    "stack_slot": p.asm.stack_slot.pattern,
                    "extra_detectors": list(p.asm.extra_detectors),
                },
            })
        return {"packs": packs, "mnemonics": mnem.table()}

    def render_search(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        q_str = (query.get("q") or [""])[0].strip()
        isa_sel = (query.get("isa") or [self.profile.default_isa])[0].strip()
        if isa_sel not in isam.list_packs():
            isa_sel = self.profile.default_isa
        fts_hits: list[dict[str, Any]] = []
        fts_err = ""
        fts_note = ""
        conn = self._conn()
        try:
            secs = store.list_sections(conn)
            if q_str:
                try:
                    rep = store.search_report(conn, q_str, limit=30)
                    fts_hits, fts_note = rep["hits"], rep["note"]
                except store.StoreError as e:
                    fts_err = e.message
        finally:
            conn.close()

        pack_ids = [pid for pid in isam.list_packs() if pid != "base"] + ["base"]
        if isa_sel not in pack_ids:
            isa_sel = self.profile.default_isa
        isa_opts = "".join(
            f'<option value="{ui.esc(pid)}"' + (" selected" if pid == isa_sel else "") + f'>{ui.esc(pid)}</option>'
            for pid in pack_ids
        )
        sec_opts = '<option value="">Any toolchain / section</option>' + "".join(
            f'<option value="{ui.esc(s["slug"])}">{ui.esc(s["slug"])} ({s["claim_count"]})</option>'
            for s in secs
        )

        fts_rows = []
        for h in fts_hits:
            href = (
                f"/claim/{h['ref_id']}" if h["kind"] == "claim"
                else (f"/roadmap/{h['ref_id']}" if h["kind"] == "roadmap"
                      else (f"/catalog?section={h['ref_id']}" if h["kind"] == "section" else "/catalog"))
            )
            fts_rows.append(
                f"<tr><td><span class='pill'>{ui.esc(h['kind'])}</span></td>"
                f"<td class='mono'><a href='{ui.esc(href)}'><strong>{ui.esc(h['ref_id'])}</strong></a></td>"
                f"<td><a href='{ui.esc(href)}'>{ui.esc(h['title'])}</a>"
                f"<div class='small muted'>{ui.esc(h.get('snippet') or '')}</div></td></tr>"
            )
        fts_section = ""
        if q_str:
            if fts_err:
                fts_section = f'<div class="notice warn">{ui.esc(fts_err)}</div>'
            else:
                fts_section = (
                    (f'<div class="notice">{ui.esc(fts_note)}</div>' if fts_note else "")
                    + '<div class="tablewrap"><table class="grid"><thead><tr><th>Kind</th><th>Ref</th><th>Match</th></tr></thead>'
                    f'<tbody>{"".join(fts_rows) or "<tr><td colspan=3 class=muted>No full-text hits for that query.</td></tr>"}</tbody></table></div>'
                )

        body = (
            '<div class="head"><div><h1>Search &amp; Zero-Leak Diff Analyzer</h1>'
            '<div class="sub">Full-text search across claims, roadmaps, and sections — plus a local browser-side multi-ISA diff matcher.</div></div></div>'
            '<div class="card"><header><h2>Full-Text Library Search (FTS5)</h2></header><div class="body">'
            '<form class="search-bar" method="get" action="/search">'
            f'<input type="search" name="q" aria-label="Search the library" value="{ui.esc(q_str)}" placeholder="Search compiler idioms, flags (/EHsc, /fp:fast), middleware (Havok, Gamebryo, Umbra), roadmaps...">'
            '<button type="submit" class="btn primary">Search</button>'
            '</form>'
            + (f'<div class="stack">{fts_section}</div>' if fts_section else '<p class="small muted">Press Enter to search across every claim, fix, roadmap spec, and section.</p>')
            + '</div></div>'
            '<section id="odl-diff-app" class="stack">'
            '<div class="zero-leak-bar">'
            '<span><strong>Zero-leak local diff analyzer:</strong> your pasted diff is parsed strictly in browser memory. '
            'The textarea has no form <code class="mono">name</code> and never crosses the network. Only ticked vocabulary words, known library terms and ids of library rules are sent to <code class="mono">/api/v1/find_fix</code>. '
            'Your browser picks those rules itself: they are the ones that name the instructions that differ in your diff.</span>'
            '<span class="pill ok">diff not uploaded</span></div>'
            '<div class="split"><div class="stack">'
            '<div class="card"><header><h2>Paste a Diff (objdiff JSON, f4check, or unified ASM)</h2></header><div class="body">'
            '<div class="diff-controls">'
            f'<label class="fld">ISA pack<select id="odl-diff-isa" data-packs="/isa_packs.json?v={ui.esc(__version__)}">{isa_opts}</select></label>'
            f'<label class="fld">Toolchain / section boost<select id="odl-diff-sec">{sec_opts}</select></label>'
            '<button type="button" id="odl-diff-run" class="btn primary">Analyze &amp; Find Fixes</button>'
            '<button type="button" id="odl-diff-clear" class="btn">Clear</button>'
            '</div>'
            '<textarea id="odl-diff-input" class="diff-box" aria-label="Diff to analyse" spellcheck="false" autocomplete="off" '
            'placeholder="Paste objdiff JSON, f4check aligned rows, or +/- assembly diff here (stays 100% in your browser)..."></textarea>'
            '<div class="demo-row"><span>Try a clean-room synthetic demo:</span>'
            '<button type="button" class="btn sm" data-demo-isa="x64-msvc">x64 MSVC</button>'
            '<button type="button" class="btn sm" data-demo-isa="x86-msvc">x86 Spore / FNV</button>'
            '<button type="button" class="btn sm" data-demo-isa="ppc-mwcc">PPC GameCube</button>'
            '<button type="button" class="btn sm" data-demo-isa="mips-ido">MIPS N64</button>'
            '<button type="button" class="btn sm" data-demo-isa="arm-gcc">ARM GBA/DS</button>'
            '<button type="button" class="btn sm" data-demo-isa="x64-gcc">x64 GCC/Clang</button>'
            '</div>'
            '<div class="small muted"><strong>Symptoms</strong> (auto-detected in green; click any chip to toggle)</div>'
            '<div id="odl-sym-rack" class="chip-rack"></div>'
            '<div class="small muted"><strong>Patterns</strong></div>'
            '<div id="odl-pat-rack" class="chip-rack"></div>'
            '<div id="odl-diff-reasons"></div>'
            '</div></div>'
            '<div class="card"><header><h2>Matching Library Fixes</h2><span id="odl-diff-status" class="small muted">Waiting for diff or symptom selection.</span></header>'
            '<div class="body"><div id="odl-diff-results" class="res-list"><div class="muted small">Paste a diff or click a symptom chip above to rank matching claims.</div></div></div></div>'
            '</div><div class="stack">'
            '<div class="card"><header><h3>Exact Wire Query Audit</h3><span class="pill ok">clean-room</span></header><div class="body">'
            '<p class="small muted">This exact JSON is the only thing about your diff that is sent, to <code class="mono">POST /api/v1/find_fix</code>. '
            '<code class="mono">near</code> holds the rules your browser picked, with how much of the difference each one names (0 to 1).</p>'
            '<pre id="odl-wire-preview" class="wire-box">{}</pre>'
            '</div></div>'
            '<div class="card"><header><h3>Prefer the CLI?</h3></header><div class="body">'
            '<p class="small muted">Run the identical zero-leak analyzer straight from your terminal or agent loop:</p>'
            f'<pre>python -m odl diff --isa {ui.esc(self.profile.default_isa)} diff.json --query --url {ui.esc(self.base_url)}</pre>'
            '</div></div>'
            '</div></div></section>'
        )
        return self._page("Search & Diff", body, "search", theme, density, user=user, extra_scripts=("search.js",))

    def build_jump_index(self) -> dict[str, Any]:
        conn = self._conn()
        try:
            claims = list(reversed(wallm.claim_cells(conn)))
            secs = store.list_sections(conn)
            rms = store.list_roadmaps(conn)
        finally:
            conn.close()
        items = [
            {"kind": "page", "title": "Interactive Clean-Room A/B Compiler Playground", "sub": "/playground · compile live on air-gapped compilers", "href": "/playground"},
            {"kind": "page", "title": "Multi-Compiler Matrix", "sub": "/playground?mode=matrix · compare one snippet across compilers & flags", "href": "/playground?mode=matrix"},
            {"kind": "page", "title": "Zero-Leak Browser Flag Bisector", "sub": "/playground?mode=bisect · find matching flags in browser (0 target ASM bytes uploaded)", "href": "/playground?mode=bisect"},
            {"kind": "page", "title": "Live Compiler Verification Farm (Workers)", "sub": "/workers · air-gapped compiler nodes", "href": "/workers"},
            {"kind": "page", "title": "Multi-Compiler Pass Atlas (6 Backends, 37 Passes)", "sub": "/passes · MSVC, Xenon, CodeWarrior, IDO, agbcc, GCC/LLVM", "href": "/passes"},
            {"kind": "page", "title": "Cross-Game Struct Layout Diff (PDB TPI)", "sub": "/facts/types/diff · compare NiNode / TESForm / Havok field offsets across games", "href": "/facts/types/diff"},
            {"kind": "page", "title": "Cross-Project Middleware Twin Matcher", "sub": "/facts/twins · align identical methods across games & consoles", "href": "/facts/twins"},
            {"kind": "page", "title": "c2.dll Compiler-Pass Cross-Links (Why Did MSVC Do That?)", "sub": "/c2-passes · 12 MSVC backend passes", "href": "/c2-passes"},
            {"kind": "page", "title": "Zero-Leak Search & Diff Analyzer", "sub": "/search · client-side multi-ISA diff", "href": "/search"},
            {"kind": "page", "title": "API Reference & OpenAPI 3.1 Schema", "sub": "/docs · /openapi.json · REST & MCP endpoint index", "href": "/docs"},
        ]
        for p in c2pm.C2_PASSES:
            items.append({
                "kind": "c2-pass",
                "title": f"{p.title} ({', '.join(p.units[:2])})",
                "sub": f"c2.dll · {p.stage}",
                "href": f"/c2-passes#{p.id}",
            })
        for p in passm.ALL_PASSES:
            if p.family == "msvc":
                continue
            fam = passm.FAMILY_BY_ID[p.family]
            items.append({
                "kind": "pass",
                "title": f"{p.title} ({fam.short_name})",
                "sub": f"{fam.short_name} · {p.stage}",
                "href": f"/passes#{p.id}",
            })
        for pid in profm.list_profiles():
            if pid == "commons":
                continue
            pr = profm.load_profile(pid)
            items.append({"kind": "project", "title": pr.title, "sub": pr.default_isa, "href": f"/shelf/{pr.id}"})
        for s in secs:
            items.append({"kind": s["kind"], "title": f"{s['slug']} — {s['title']}", "sub": f"{s['claim_count']} claims", "href": f"/catalog?section={s['slug']}"})
        for rm in rms:
            items.append({"kind": "roadmap", "title": f"{rm['id']}: {rm['title']}", "sub": f"{rm['progress_pct']}%", "href": f"/roadmap/{rm['id']}"})
        said = {"ok": {"agrees": True}, "failed": {"agrees": False}}
        for c in claims:
            items.append({"kind": "claim", "title": f"{c['id']}: {c['title']}", "sub": _standing(c["status"], said.get(c["check"]))[1], "href": f"/claim/{c['id']}"})
        return {"items": items}

    def _cached_passes(self, conn, key: str, build) -> dict[str, Any]:
        """Run `build` over every claim, or reuse its last result. Callers must not change the result.

        Matching passes is a keyword scan per claim, so a result is kept until a claim, a check, a
        section link, a tag or a duplicate mark changes. It is reused without looking for
        PASS_CACHE_MIN_SECONDS and never for longer than PASS_CACHE_SECONDS.
        """
        with self._pass_lock:  # held while building: a second request waits instead of building too
            now = time.monotonic()      # (a clock that is set back must not keep an old answer)
            hit = self._pass_cache.get(key)
            if hit and now - hit[1] < PASS_CACHE_MIN_SECONDS:
                return hit[2]
            # Only events about claims count: a tried note or a match record does not change what is matched here.
            stamp = tuple(conn.execute(
                "SELECT (SELECT COUNT(*) FROM claims), (SELECT COALESCE(MAX(updated_at), '') FROM claims), "
                "(SELECT COALESCE(MAX(id), 0) FROM events WHERE type NOT IN ('tried.note', 'match.record', 'claim.applied')), "      # (a sync that renames ids changes no date and no count)
                "(SELECT COALESCE(MAX(id), 0) FROM confirmations), (SELECT COUNT(*) FROM claim_duplicates), "
                "(SELECT COUNT(*) FROM claim_sections), (SELECT COUNT(*) FROM claim_tags)"
            ).fetchone())
            if hit and hit[0] == stamp and now - hit[1] < PASS_CACHE_SECONDS:
                return hit[2]
            val = build(_claims_for_passes(conn))
            self._pass_cache[key] = (stamp, time.monotonic(), val)
            return val

    def export_bundle(self) -> tuple[str, bytes, bytes] | None:
        """The export as (ETag, JSON, the same gzipped); None when a build is needed and its turn does not come in time.

        Who may have it is for the caller to check. It is built again only when `store.export_stamp` has changed or
        after EXPORT_CACHE_SECONDS. A build that says the same as the last one leaves that one in place, so the ETag
        and the bytes change only with the content.
        """
        conn = self._conn()
        try:
            hit = self._kept_export(conn)
            if hit is not None:
                return hit
            if not self.export_gate.enter():
                return None
            try:
                return self._kept_export(conn) or self._build_export(conn)      # (built by somebody else while this one waited?)
            finally:
                self.export_gate.leave()
        finally:
            conn.close()

    def _kept_export(self, conn) -> tuple[str, bytes, bytes] | None:
        kept = self._export
        if kept is None or time.monotonic() - kept[1] >= EXPORT_CACHE_SECONDS:
            return None
        conn.execute("BEGIN")
        try:
            return kept[2] if store.export_stamp(conn) == kept[0] else None
        finally:
            conn.execute("ROLLBACK")

    def _build_export(self, conn) -> tuple[str, bytes, bytes]:
        # One read transaction: every statement sees the same moment, so a rule that is retired meanwhile cannot be
        # among the claims and among the withdrawn rules, and the stamp belongs to what was read.
        conn.execute("BEGIN")
        try:
            now = time.monotonic()
            stamp = store.export_stamp(conn)
            bundle = store.export_clean_bundle(conn, self.profile)
        finally:
            conn.execute("ROLLBACK")
        plain = json.dumps(bundle, indent=1, ensure_ascii=False).encode("utf-8", "replace")      # (as _send_json writes it)
        # The ETag leaves out when the file was made. That field comes before any content, so it is the first match.
        when = f'"exported_at": "{bundle["exported_at"]}"'.encode()
        etag = f'W/"{hashlib.sha256(plain.replace(when, b"", 1)).hexdigest()[:32]}"'      # weak: one tag for both encodings
        last = self._export
        files = last[2] if last is not None and last[2][0] == etag else (etag, plain, gzip.compress(plain, 6, mtime=0))
        self._export = (stamp, now, files)
        return files

    def ranked_for_brief(self, conn, ask: dict[str, Any]) -> dict[str, Any]:
        """`store.find_fix_report` for a brief. Its question names only a compiler, so many functions share the answer.

        The answer is kept while `store.rank_mark` stays the same, however long that is: for this question neither the
        clock nor a file has a part in it. Other questions do read more (an unknown `toolchain` lists the table
        `sections`, plain words are read with the ISA packs on disk), so those are kept for RANK_CACHE_SECONDS at most.
        The result is the caller's own copy.
        """
        return self._ranked("find_fix", store.find_fix_report, conn, ask, lasting=RANK_LASTING_ASK.issuperset(ask))

    def _ranked(
        self, name: str, build: Callable[..., dict[str, Any]], conn, ask: dict[str, Any], *, lasting: bool = False,
    ) -> dict[str, Any]:
        """What `build(conn, ask)` gives, built by one request at a time for all that ask the same.

        `lasting`: the answer depends on nothing but the tables that `store.rank_mark` watches, so it needs no time limit.
        A database without the mark has only `store.rank_stamp`, which can miss a change: there the limit always holds."""
        key = (name, *sorted((k, repr(v)) for k, v in ask.items()))      # repr: None and "None" are two questions
        while True:
            mark = store.rank_mark(conn)
            stamp = mark or store.rank_stamp(conn)      # read before the ranking: a change made meanwhile makes the answer old
            now = time.monotonic()
            with self._rank_lock:
                hit = self._rank_cache.get(key)
                if hit is not None and hit[0] == stamp and ((lasting and mark) or now - hit[1] < RANK_CACHE_SECONDS):
                    self._rank_cache[key] = self._rank_cache.pop(key)
                    break
                other = self._rank_builds.get((key, stamp))
                if other is None:
                    done = self._rank_builds[key, stamp] = threading.Event()
            if other is not None:
                # Then look again, and not just take that answer: it may have failed, or a write may have come meanwhile.
                other.wait()
                continue
            try:
                hit = (stamp, now, build(conn, ask))
                # Only if nothing was written meanwhile: a restored copy may bring this mark back, and its answer is another.
                if (store.rank_mark(conn) or store.rank_stamp(conn)) == stamp:
                    with self._rank_lock:
                        self._rank_cache.pop(key, None)
                        while len(self._rank_cache) >= RANK_CACHE_ENTRIES:
                            self._rank_cache.pop(next(iter(self._rank_cache)))
                        self._rank_cache[key] = hit
            finally:      # also when `build` raises: one of those that wait then builds it
                with self._rank_lock:
                    del self._rank_builds[key, stamp]
                done.set()
            break
        return copy.deepcopy(hit[2])

    def c2_pass_index(self, conn) -> dict[str, Any]:
        """The c2.dll pass index over every claim (not only the newest 500). The dict is the caller's."""
        return dict(self._cached_passes(conn, "c2", c2pm.build_pass_index))

    def pass_atlas(self, conn, *, family: str = "", pass_id: str = "", max_claims_per_pass: int = 0) -> dict[str, Any]:
        """The multi-compiler pass atlas over every claim (not only the newest 500).

        Equal to passm.build_pass_atlas() with the same filters, cut from one cached full build.
        """
        full = self._cached_passes(conn, "atlas", passm.build_pass_atlas)
        fam, pid = family.strip().lower(), pass_id.strip().lower()
        shown = [p for p in full["passes"] if (not fam or p["family"] == fam) and (not pid or p["id"] == pid)]
        if max_claims_per_pass > 0 and not pid:
            shown = [{**p, "claims": p["claims"][:max_claims_per_pass]} for p in shown]
        fam_linked = {f["id"]: f["linked_claims"] for f in full["families"]}
        return {
            **full,
            "family_filter": fam,
            "pass_count": len(shown),
            "linked_claims": fam_linked.get(fam, full["total_linked_claims"]),
            "passes": shown,
        }

    def _not_found_html(self, heading: str, detail: str, *, q: str = "", missing: bool = True) -> str:
        """Body of a not-found page: what was asked for, a search box and the main ways back in."""
        return (
            f'<div class="head"><div><h1>{ui.esc(heading)}</h1><div class="sub">{ui.esc(detail)}</div></div></div>'
            '<div class="card"><div class="body">'
            + ('<p>Nothing lives at this address. It may have been renamed, merged into another claim, or mistyped.</p>' if missing else "") +
            '<form class="nf-search" method="get" action="/search" role="search">'
            f'<input type="search" name="q" value="{ui.esc(q)}" aria-label="Search the library" placeholder="Search claims, sections and roadmaps...">'
            '<button type="submit" class="btn primary">Search</button></form>'
            '<div class="chips"><a class="chip" href="/">Projects</a><a class="chip" href="/catalog">Catalog</a>'
            '<a class="chip" href="/sections">Sections</a><a class="chip" href="/roadmaps">Roadmaps</a>'
            '<a class="chip" href="/docs">API docs</a></div>'
            '</div></div>'
        )

    def render_not_found(self, path: str, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        guess = re.sub(r"[^A-Za-z0-9]+", " ", path).strip()[:80]
        body = self._not_found_html("Page not found", f"No page at {path[:120]}", q=guess)
        return self._page("Page not found", body, "", theme, density, user=user)

    def build_wall_index(self) -> dict[str, Any]:
        """Titles and fix lines for the home page claim wall (fetched once by odl.js)."""
        conn = self._conn()
        try:
            cells = wallm.claim_cells(conn)
        finally:
            conn.close()
        return wallm.wall_index(cells, short_kit=_short_kit)

    def render_shelves(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            cells = wallm.claim_cells(conn)
            secs = store.list_sections(conn)
        finally:
            conn.close()
        claims = wallm.live_cells(cells)      # what the numbers count; the wall also draws the retired ones

        tc_secs = [s for s in secs if s["kind"] == "toolchain"]
        mw_secs = [s for s in secs if s["kind"] == "middleware"]
        sec_counts = {s["slug"]: s["claim_count"] for s in secs}
        fov = factsm.summary(self.facts_path, unit_limit=1) if self.facts_path else None
        fn_cnt = fov["counts"]["functions"] if fov else 0

        proj_order = (
            "f4decomp", "fnvdecomp", "fnv-sugarbombs", "f3decomp", "oblivion", "oblivion-remastered",
            "spore", "nwn2-aesir", "nwn1", "msvc2012-c2", "saints-row-4", "jedi-outcast", "jedi-academy",
        )
        all_projs = [pid for pid in profm.list_profiles() if pid != "commons"]
        all_projs.sort(key=lambda pid: (proj_order.index(pid) if pid in proj_order else 99, pid))
        loaded_projs = [profm.load_profile(pid) for pid in all_projs]

        def _proj_plat(pr: profm.Profile) -> str:
            isa = (pr.default_isa or "").lower()
            if isa.startswith(("x64-", "x86-")):
                return "pc"
            if isa.startswith("ppc-"):
                return "ppc"
            if isa.startswith("mips-"):
                return "mips"
            if isa.startswith("arm-"):
                return "handheld"
            if isa.startswith("aarch64-"):
                return "switch"
            return "other"

        sec_proj_map: dict[str, list[str]] = {}
        for pr in loaded_projs:
            short, _, _ = _parse_project_meta(pr)
            for slug in pr.inherits_sections:
                sec_proj_map.setdefault(slug, []).append(short)

        mw_names = {
            "mw/havok": "Havok", "mw/gamebryo": "Gamebryo", "mw/scaleform": "Scaleform",
            "mw/umbra": "Umbra", "mw/renderware": "RenderWare 4", "mw/eastl": "EASTL",
            "mw/idtech3": "id Tech 3 / Raven", "mw/dinkumware": "Dinkumware",
        }
        proj_facts_map = {d["project"]: d["functions"] for d in factsm.list_facts_dbs(self.facts_path)} if self.facts_path else {}

        # 1. Split-Pane Project Workspace + Live Dossier
        proj_rows = []
        proj_meta_list = []
        plat_counts: dict[str, int] = {}
        for idx, pr in enumerate(loaded_projs):
            name, ver, stack_summary = _parse_project_meta(pr)
            inh = len(_project_applicable_claims(pr, claims))
            tc_list = [s["slug"] for s in pr.sections if s.get("kind") == "toolchain" and s.get("version")]
            tc_label = " + ".join(tc_list[:2]) or pr.default_isa
            mw_pairs = [
                (mw_names.get(slug, slug.split("/", 1)[-1].title()), slug)
                for slug in pr.inherits_sections
                if slug.startswith("mw/")
            ]
            mw_links_attr = "|".join(f"{lbl}={slug}" for lbl, slug in mw_pairs)
            flags_def = str((pr.flag_variants or {}).get("default") or "—")
            syms_n = proj_facts_map.get(pr.id)
            syms_txt = f"{syms_n:,}" if syms_n else ""
            access = (
                "STATIC RECOMP" if "recomp" in (pr.source_status or "").lower()
                else ("SOURCE REF" if pr.source_status else ("PRIVATE" if not pr.public_read else "OPEN"))
            )
            oracles = ", ".join(pr.oracles)
            pct = min(100, int(round(100 * inh / max(1, len(claims)))))
            plat = _proj_plat(pr)
            plat_counts[plat] = plat_counts.get(plat, 0) + 1
            flt_txt = f"{name} {ver} {tc_label} {stack_summary} {pr.id} {pr.default_isa} {pr.source_status} {plat}"
            sel_attr = "true" if idx == 0 else "false"
            proj_meta_list.append({
                "id": pr.id, "name": name, "ver": ver, "access": access,
                "tc": tc_label, "isa": pr.default_isa, "mw": stack_summary, "mw_pairs": mw_pairs,
                "oracles": oracles, "flags": flags_def, "syms": syms_txt,
                "claims": inh, "pct": pct, "href": f"/shelf/{pr.id}",
            })
            proj_rows.append(
                f'<a class="term-item" href="/shelf/{ui.esc(pr.id)}" role="option" aria-selected="{sel_attr}" '
                f'data-proj-item data-plat="{ui.esc(plat)}" data-name="{ui.esc(name)}" data-ver="{ui.esc(ver)}" data-access="{ui.esc(access)}" '
                f'data-tc="{ui.esc(tc_label)}" data-isa="{ui.esc(pr.default_isa)}" data-mw="{ui.esc(stack_summary)}" '
                f'data-mw-links="{ui.esc(mw_links_attr)}" data-oracles="{ui.esc(oracles)}" data-flags="{ui.esc(flags_def)}" '
                f'data-syms="{ui.esc(syms_txt)}" data-claims="{inh:,}" data-pct="{pct}" data-pid="{ui.esc(pr.id)}" '
                f'data-filter="{ui.esc(flt_txt)}">'
                '<span class="ti-ptr" aria-hidden="true">&rsaquo;</span>'
                f'<span class="ti-name">{ui.esc(name)}</span>'
                f'<span class="ti-meta">{ui.esc(ver or pr.default_isa)}</span>'
                f'<span class="ti-ct">{inh:,}</span>'
                '</a>'
            )

        fp = proj_meta_list[0] if proj_meta_list else {
            "id": "commons", "name": "Commons", "ver": "", "access": "OPEN",
            "tc": "multi-compiler", "isa": "x64-msvc", "mw": "—", "mw_pairs": [],
            "oracles": "—", "flags": "—", "syms": "",
            "claims": len(claims), "pct": 100, "href": "/catalog",
        }
        fp_acc_cls = "accent" if fp["access"] in ("SOURCE REF", "STATIC RECOMP") else ("ok" if fp["access"] == "OPEN" else "warn")
        fp_mw_html = (
            "".join(f'<a class="pill" href="/catalog?section={ui.esc(slug)}">{ui.esc(lbl)}</a>' for lbl, slug in fp["mw_pairs"])
            if fp["mw_pairs"] else ui.esc(fp["mw"])
        )
        fp_syms_hidden = "" if fp["syms"] else " hidden"
        plat_btns = [f'<button type="button" data-proj-plat="all" aria-pressed="true">All <b>{len(proj_rows)}</b></button>']
        for pkey, plbl in (
            ("pc", "PC"),
            ("ppc", "GC/Wii/360"),
            ("mips", "N64/PS1"),
            ("handheld", "GBA/DS/3DS"),
            ("switch", "Switch"),
            ("other", "Other"),
        ):
            pct_n = plat_counts.get(pkey, 0)
            if pct_n > 0:
                plat_btns.append(f'<button type="button" data-proj-plat="{pkey}" aria-pressed="false">{plbl} <b>{pct_n}</b></button>')
        pip_archives_html = (
            '<section class="pip-workspace hero-zone">'
            '<div class="term-section-bar">'
            '<div class="term-section-title">'
            '<h2>Decompilation projects</h2>'
            f'<span class="tui-count">[<span id="odl-proj-count">{len(proj_rows):02d}</span>]</span>'
            '</div>'
            '<div class="holorack-filters" id="odl-proj-filters" role="group" aria-label="Filter projects by platform">'
            f'{"".join(plat_btns)}'
            '</div>'
            '</div>'
            '<div class="pip-split">'
            f'<div class="term-menu" id="odl-proj-list" role="listbox" aria-label="Decompilation projects" data-total="{len(claims):,}">'
            '<div class="term-menu-head"><span>PROJECT</span><span>BUILD / CLAIMS</span></div>'
            '<div class="term-menu-scroll" id="odl-proj-scroll">'
            f'{"".join(proj_rows)}'
            '<div class="term-empty" id="odl-proj-empty" hidden>No matching projects — press Enter for full-text search.</div>'
            '</div>'
            '</div>'
            '<section class="pip-dossier" id="odl-proj-dossier" aria-live="polite">'
            '<div class="pip-dos-head">'
            '<div>'
            f'<span class="eyebrow">Profile Dossier · <span id="odl-dos-pid">{ui.esc(fp["id"])}</span></span>'
            f'<h3 class="pip-dos-title" id="odl-dos-title">{ui.esc(fp["name"])}</h3>'
            '</div>'
            '<div class="pip-dos-tags">'
            f'<span class="pill" id="odl-dos-ver">{ui.esc(fp["ver"] or "PC")}</span>'
            f'<span class="pill {fp_acc_cls}" id="odl-dos-access">{ui.esc(fp["access"])}</span>'
            '</div></div>'
            '<div class="pip-dos-body">'
            '<dl class="pip-kv">'
            f'<dt>Toolchain</dt><dd id="odl-dos-tc">{ui.esc(fp["tc"])}</dd>'
            f'<dt>ISA pack</dt><dd id="odl-dos-isa">{ui.esc(fp["isa"])}</dd>'
            f'<dt>Middleware</dt><dd class="mw-chips" id="odl-dos-mw">{fp_mw_html}</dd>'
            f'<dt>Oracles</dt><dd id="odl-dos-oracles">{ui.esc(fp["oracles"])}</dd>'
            f'<dt>Default flags</dt><dd id="odl-dos-flags">{ui.esc(fp["flags"])}</dd>'
            '</dl>'
            '<div class="pip-dos-gauge">'
            '<div class="pip-dos-gauge-row"><span>Inherited library coverage</span>'
            f'<span id="odl-dos-claims">{fp["claims"]:,} OF {len(claims):,} CLAIMS ({fp["pct"]}%)</span></div>'
            f'<div id="odl-dos-bar">{ui.hbar(fp["claims"], max(1, len(claims)), label="Share of the library that applies", hatched=True, tone="good" if fp["access"] == "OPEN" else "accent")}</div>'
            '</div></div>'
            '<div class="pip-dos-foot">'
            '<div class="dos-links">'
            f'<a id="odl-dos-rules-link" href="/catalog?isa={ui.esc(fp["isa"])}">{fp["claims"]:,} rules</a>'
            f'<span id="odl-dos-syms-dot"{fp_syms_hidden}>·</span>'
            f'<a id="odl-dos-syms-link" href="/facts?project={ui.esc(fp["id"])}"{fp_syms_hidden}>{ui.esc(fp["syms"])} symbols</a>'
            '<span>·</span>'
            f'<a id="odl-dos-rubric-link" href="{ui.esc(fp["href"])}">Rubric</a>'
            '</div>'
            f'<a class="btn tinted sm" id="odl-dos-open" href="{ui.esc(fp["href"])}">&#9656; Open project</a>'
            '</div></section></div></section>'
        )

        # 2. Claim wall: every claim as one square, grouped by compiler (odl/wall.py)
        bookcase_html = wallm.render_wall(cells, secs, short_kit=_short_kit)

        # 3. Compact Tabbed "Browse by stack" Supporting Card (Compilers | Middleware)
        tc_rows = []
        for s in sorted(tc_secs, key=lambda x: (-x["claim_count"], x["slug"])):
            if not s["version"] and any(other["parent_slug"] == s["slug"] for other in tc_secs):
                continue
            ct = s["claim_count"]
            sh_projs = sec_proj_map.get(s["slug"]) or []
            sh_text = " · ".join(sh_projs[:3]) if sh_projs else "General ABI reference"
            cov_title = re.sub(r"\s*\([^)]*\)\s*", " ", s["title"]).strip()
            cov_title = cov_title.replace("Metrowerks CodeWarrior", "CodeWarrior").replace("Visual C++ .NET", "VC .NET")
            flt_txt = f"{s['title']} {s['slug']} {s['isa_pack']} {sh_text}"
            tc_rows.append(
                f'<a class="stack-cell" href="/catalog?section={ui.esc(s["slug"])}" data-filter="{ui.esc(flt_txt)}">'
                f'<span class="stack-main"><span class="stack-name">{ui.esc(cov_title)} <span class="stack-slug">{ui.esc(s["slug"])}</span></span>'
                f'<span class="stack-sub">{ui.esc(sh_text)}</span></span>'
                f'<span class="stack-ct">{ct:,}</span>'
                '</a>'
            )

        mw_roles = {
            "mw/havok": "Physics, ragdoll & animation SDK",
            "mw/gamebryo": "Scene graph, NiObject & smart pointers",
            "mw/scaleform": "GFx Flash UI & ActionScript VM",
            "mw/umbra": "Visibility & occlusion culling",
            "mw/renderware": "Graphics core & /GL LTCG pipeline",
            "mw/eastl": "EA STL containers & allocators",
            "mw/idtech3": "Quake III / Raven Ghoul2 & CGame engine",
        }
        mw_rows = []
        for s in sorted(mw_secs, key=lambda x: (-x["claim_count"], x["slug"])):
            ct = s["claim_count"]
            sh_projs = sec_proj_map.get(s["slug"]) or []
            sh_label = (f"{len(sh_projs)} projects" if len(sh_projs) > 1
                        else (sh_projs[0] if len(sh_projs) == 1 else "shared"))
            short_mw = mw_names.get(s["slug"], s["title"].split("(")[0].strip()[:20])
            role_txt = mw_roles.get(s["slug"], s["title"])
            flt_txt = f"{s['title']} {s['slug']} {role_txt} {' '.join(sh_projs)}"
            mw_rows.append(
                f'<a class="stack-cell" href="/catalog?section={ui.esc(s["slug"])}" data-filter="{ui.esc(flt_txt)}">'
                f'<span class="stack-main"><span class="stack-name">{ui.esc(short_mw)} <span class="stack-slug">{ui.esc(s["slug"])}</span></span>'
                f'<span class="stack-sub">{ui.esc(role_txt)} · {ui.esc(sh_label)}</span></span>'
                f'<span class="stack-ct">{ct:,}</span>'
                '</a>'
            )

        dir_grid = (
            '<section class="card stack-card">'
            '<header>'
            '<div class="stack-head-left">'
            '<h2>Browse by stack</h2>'
            '<div class="seg" role="group" aria-label="Stack category">'
            f'<button type="button" data-stack-tab="tc" aria-pressed="true">Compilers ({len(tc_rows)})</button>'
            f'<button type="button" data-stack-tab="mw" aria-pressed="false">Middleware ({len(mw_rows)})</button>'
            '</div></div>'
            f'<a class="btn ghost sm" href="/sections">All {len(secs)} sections &rarr;</a>'
            '</header>'
            f'<div class="stack-grid" data-stack-panel="tc">{"".join(tc_rows)}</div>'
            f'<div class="stack-grid" data-stack-panel="mw" hidden>{"".join(mw_rows)}</div>'
            '</section>'
        )

        meta_bits = [f"{len(proj_rows)} profiles", f"{len(secs)} sections"]
        if fn_cnt:
            meta_bits.append(f"{fn_cnt:,} symbols")
        prompt_bar = (
            '<div class="overview-strip">'
            '<div class="term-prompt">'
            '<span class="term-prompt-sig">&gt;_</span>'
            '<input id="odl-shelf-filter" type="search" aria-label="Filter projects, claims and sections" placeholder="filter projects, compilers, or middleware — Enter for full-text search..." autocomplete="off">'
            f'<span class="prompt-meta">{" · ".join(meta_bits)}</span>'
            '</div></div>'
        )

        body = prompt_bar + pip_archives_html + bookcase_html + dir_grid
        return self._page("Projects", body, "shelves", theme, density, user=user)

    def render_catalog(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            sec_f = (query.get("section") or [""])[0]
            isa_f = (query.get("isa") or [""])[0]
            author_f = (query.get("author") or [""])[0].strip()
            sort_f = (query.get("sort") or [""])[0].strip().lower()
            flt = {"section": sec_f, "isa": isa_f, "author": author_f}
            total = store.count_claims(conn, flt)
            pages = max(1, -(-total // CATALOG_PAGE))
            try:
                page = int((query.get("page") or ["1"])[0])
            except ValueError:
                page = 1
            page = min(pages, max(1, page))
            # The impact order ranks every claim that matches the filters, then pages; the totals cover them all.
            impact = store.impact_order(conn, flt)
            if sort_f == "impact":
                claims = store.claims_by_ids(conn, impact["ids"][(page - 1) * CATALOG_PAGE: page * CATALOG_PAGE])
            else:
                claims = store.list_claims(conn, dict(flt, limit=CATALOG_PAGE, offset=(page - 1) * CATALOG_PAGE))
            secs = store.list_sections(conn)
            cross = store.list_cross_checks(conn, {"toolchain": sec_f, "limit": 1})["counts"] if matchm.parse_toolchain(sec_f).family else {}
        finally:
            conn.close()

        cross_html = ""
        if cross.get("holds"):
            n = cross["holds"]
            cross_html = (
                f'<p class="small"><a href="/cross-checks?toolchain={ui.esc(urllib.parse.quote(sec_f, safe="/"))}&amp;outcome=holds">'
                f'<strong>{n:,}</strong> {"rule" if n == 1 else "rules"} of other toolchains {"holds" if n == 1 else "hold"} here</a> '
                f'<span class="muted">(of {sum(cross.values()):,} cross-checked)</span></p>'
            )

        tot_applied, tot_matched = impact["applied"], impact["matched"]
        impact_href_qs = "&".join(
            f"{k}={urllib.parse.quote(v)}"
            for k, v in (("section", sec_f), ("isa", isa_f), ("author", author_f))
            if v
        )
        impact_url = f"/catalog?{impact_href_qs + '&' if impact_href_qs else ''}sort=impact"
        default_url = f"/catalog{('?' + impact_href_qs) if impact_href_qs else ''}"
        impact_btn = (
            f'<a class="btn sm" href="{ui.esc(default_url)}">Default order</a>'
            if sort_f == "impact"
            else f'<a class="btn sm" href="{ui.esc(impact_url)}">Sort by Impact ({tot_applied})</a>'
        )
        impact_banner = (
            '<div class="verified-banner">'
            f'<div><div class="vhead">Empirical Impact Ranking · {tot_applied:,} real-world applied verdict(s) ({tot_matched:,} MATCH)</div>'
            '<div class="small">Ranked by Bayesian hit-rate from live decompilation outcomes recorded via <code class="mono">POST /api/v1/applied</code> / MCP <code class="mono">applied</code>.</div></div>'
            f'<a class="btn sm" href="{ui.esc(default_url)}">Reset sort</a></div>'
            if sort_f == "impact"
            else ""
        )

        def page_url(n: int) -> str:
            bits = [impact_href_qs] if impact_href_qs else []
            if sort_f == "impact":
                bits.append("sort=impact")
            if n > 1:
                bits.append(f"page={n}")
            return "/catalog" + (("?" + "&".join(bits)) if bits else "")

        first_n = (page - 1) * CATALOG_PAGE + 1 if claims else 0
        last_n = (page - 1) * CATALOG_PAGE + len(claims)
        range_txt = f"{first_n:,}–{last_n:,} of {total:,}" if total > len(claims) else f"{total:,}"
        pager_html = ""
        if pages > 1:
            prev_txt, next_txt, order_txt = ("Previous", "Next", "most proven first") if sort_f == "impact" else ("Newer", "Older", "newest first")
            newer = f'<a class="btn sm" href="{ui.esc(page_url(page - 1))}" rel="prev">&laquo; {prev_txt}</a>' if page > 1 else f'<span class="btn sm" aria-disabled="true">&laquo; {prev_txt}</span>'
            older = f'<a class="btn sm" href="{ui.esc(page_url(page + 1))}" rel="next">{next_txt} &raquo;</a>' if page < pages else f'<span class="btn sm" aria-disabled="true">{next_txt} &raquo;</span>'
            nums = "".join(
                f'<a class="btn sm" href="{ui.esc(page_url(n))}"' + (' aria-current="page"' if n == page else "") + f'>{n}</a>'
                for n in range(1, pages + 1)
            )
            pager_html = (
                '<nav class="pager" aria-label="Catalog pages">'
                f'<span class="pager-range">Claims {range_txt}, {order_txt}</span>'
                f'<span class="pager-btns">{newer}{nums}{older}</span></nav>'
            )

        is_mine = bool(user and author_f and author_f.lower() == str(user["login"]).lower())
        sec_opts = ['<option value="">All sections</option>']
        for s in sorted(secs, key=lambda x: (-x["claim_count"], x["slug"])):
            if s["claim_count"] > 0 or s["slug"] == sec_f:
                sel = " selected" if sec_f == s["slug"] else ""
                sec_opts.append(f'<option value="{ui.esc(s["slug"])}"{sel}>{ui.esc(s["slug"])} ({s["claim_count"]:,})</option>')
        isa_packs = sorted({s["isa_pack"] for s in secs if s.get("isa_pack")} | ({isa_f} if isa_f else set()))
        isa_opts = ['<option value="">All ISAs</option>'] + [
            f'<option value="{ui.esc(ip)}"{" selected" if ip == isa_f else ""}>{ui.esc(ip)}</option>'
            for ip in isa_packs
        ]
        hidden_keep = (
            (f'<input type="hidden" name="author" value="{ui.esc(author_f)}">' if author_f else "")
            + ('<input type="hidden" name="sort" value="impact">' if sort_f == "impact" else "")
        )
        clear_flt = '<a class="btn ghost sm" href="/catalog">Clear filters</a>' if (sec_f or isa_f or author_f) else ""
        filter_bar = (
            '<form class="cat-filters" method="get" action="/catalog">'
            f'{hidden_keep}'
            f'<label class="cf-field{" is-set" if sec_f else ""}"><span>Section</span>'
            f'<select name="section" aria-label="Filter by section" data-autosubmit>{"".join(sec_opts)}</select></label>'
            f'<label class="cf-field{" is-set" if isa_f else ""}"><span>ISA</span>'
            f'<select name="isa" aria-label="Filter by ISA" data-autosubmit>{"".join(isa_opts)}</select></label>'
            '<button type="submit" class="btn ghost sm">Filter</button>'
            f'{clear_flt}'
            '</form>'
        )

        rows_html = []
        for c in claims:
            sec_links = " · ".join(f'<a href="/catalog?section={ui.esc(s)}">{ui.esc(s)}</a>' for s in c["sections"][:3])
            sym_txt = " · ".join(ui.esc(s) for s in c["symptoms"][:4])
            meta_parts = [p for p in (sec_links, sym_txt) if p]
            meta_html = f'<div class="cat-meta-line">{" <span>/</span> ".join(meta_parts)}</div>' if meta_parts else ""
            mc = c.get("latest_machine_check")
            if c["status"] == "disputed":
                ver_html = '<span class="status-dot bad">Disputed</span>'
                ver_sub = c["probe_mode"] or c["kind"]
            elif c["status"] in ("retired", "superseded"):
                ver_html = f'<span class="status-dot muted">{ui.esc(c["status"].title())}</span>'
                ver_sub = c["probe_mode"] or c["kind"]
            elif mc and mc["agrees"]:
                kit_s = _short_kit(mc["kit_version"])
                ver_html = f'<span class="status-dot cert">Verified{(" · " + ui.esc(kit_s)) if kit_s else ""}</span>'
                ver_sub = c["probe_mode"] or c["kind"]
            elif mc and store.not_measured(mc.get("verdicts")):
                ver_html = '<span class="status-dot muted">Not measured</span>'
                ver_sub = c["probe_mode"] or c["kind"]
            elif mc:
                ver_html = '<span class="status-dot bad">Check failed</span>'
                ver_sub = _short_kit(mc["kit_version"]) or (c["probe_mode"] or c["kind"])
            else:
                ver_html = f'<span class="status-dot muted">{ui.esc(_standing(c["status"], None)[1].capitalize())}</span>'
                ver_sub = c["probe_mode"] or c["kind"]
            rows_html.append(
                f"<tr>"
                f"<td class='mono' data-v='{ui.esc(c['id'])}'><a href='/claim/{ui.esc(c['id'])}'><strong>{ui.esc(c['id'])}</strong></a></td>"
                f"<td><a class='cat-title' href='/claim/{ui.esc(c['id'])}'>{ui.esc(c['title'])}</a>{meta_html}</td>"
                f"<td class='mono'>{ui.esc(c['isa_pack'])}</td>"
                f"<td>{ver_html}<div class='cat-ver-sub'>{ui.esc(ver_sub)}</div></td>"
                f"<td class='r num' data-v='{c['results']['matched']}'>{ui.esc(c['results_text'])}</td>"
                f"<td class='r muted small'>{ui.uk_date(c['updated_at'])}</td></tr>"
            )

        new_btn = '<a class="btn tinted sm" href="/new">+ New claim</a>' if user else ""
        sec_feed_btn = f'<a class="btn ghost sm" href="/section/{ui.esc(urllib.parse.quote(sec_f, safe="/"))}/feed.xml">Atom feed</a>' if sec_f else ""
        extra_hd = (
            f'\n<link rel="alternate" type="application/atom+xml" title="Section {ui.esc(sec_f)} Feed" '
            f'href="/section/{ui.esc(urllib.parse.quote(sec_f, safe="/"))}/feed.xml">'
        ) if sec_f else ""
        h1_txt = "Your Claims" if is_mine else "Claims catalog"
        sub_bits = []
        if author_f:
            sub_bits.append(f"Author {author_f}")
        if sec_f:
            sub_bits.append(f"Section {sec_f}")
        if isa_f:
            sub_bits.append(f"ISA {isa_f}")
        sub_txt = " · ".join(sub_bits) if sub_bits else "Every compiler & decompilation claim in the library"
        shown_txt = f"showing {range_txt}" if total > len(claims) else f"{total:,} claim{'' if total == 1 else 's'}"
        head = (
            '<div class="head">'
            f'<div><h1>{ui.esc(h1_txt)}</h1><div class="sub">{ui.esc(sub_txt)} ({shown_txt})</div></div>'
            f'<div class="side">{impact_btn}{sec_feed_btn}{new_btn}</div></div>'
        )
        body = (
            head
            + impact_banner
            + cross_html
            + filter_bar
            + pager_html
            + '<div class="card hero-zone"><div class="body flush"><div class="tablewrap">'
            + '<table class="grid catalog" data-sort><thead><tr>'
            + '<th data-kind="text">ID</th><th data-kind="text">Claim</th><th data-kind="text">ISA</th>'
            + '<th data-kind="text">Verification</th><th class="r" data-kind="num">Results</th><th class="r" data-kind="text">Updated</th>'
            + '</tr></thead><tbody>'
            + ("".join(rows_html) or '<tr><td colspan="6" class="muted">No claims match this filter yet.</td></tr>')
            + '</tbody></table></div></div></div>'
            + pager_html
        )
        return self._page(h1_txt, body, "myclaims" if is_mine else "catalog", theme, density, user=user, extra_head=extra_hd)

    def render_shelf_detail(self, profile_id: str, theme: str, density: str, *, user: dict[str, Any] | None = None) -> tuple[int, bytes]:
        try:
            pr = profm.load_profile(profile_id, paths=False)
        except FileNotFoundError:
            return 404, self._page("Project not found", self._not_found_html("Project not found", f"No project is called {profile_id[:80]}", q=profile_id[:80]), "shelves", theme, density, user=user)

        conn = self._conn()
        try:
            claims = _project_applicable_claims(pr, [c for c in reversed(wallm.claim_cells(conn)) if c["status"] not in ("retired", "superseded")])
        finally:
            conn.close()
        applicable_n = len(claims)
        claims = claims[:SHELF_LIST]

        clean_name, ver_tag, _ = _parse_project_meta(pr)
        page_h1 = f"{clean_name} ({ver_tag})" if ver_tag else clean_name
        cov = ui.cover_svg(
            pr.id,
            f"{pr.default_isa} · {' · '.join(pr.oracles)}",
            clean_name,
            "PROJECT",
            version_tag=ver_tag,
            compact=True,
        )
        sec_pills = "".join(f'<a class="pill sec" href="/catalog?section={ui.esc(s)}">{ui.esc(s)}</a>' for s in pr.inherits_sections)
        rubric_rows = "".join(
            f"<tr><td class='mono'><strong>{ui.esc(chk['id'])}</strong></td><td><span class='pill'>{ui.esc(chk.get('severity',''))}</span></td>"
            f"<td><strong>{ui.esc(chk['title'])}</strong><div class='small muted'>{ui.esc(chk['rule'])}</div></td></tr>"
            for chk in ((pr.rubric or {}).get("checks") or [])
        )
        claim_rows = []
        for c in claims:
            badge = ' <span class="pill cert">Verified</span>' if wallm.shown_as(c) == "v" else ""
            claim_rows.append(
                f"<tr><td class='mono'><a href='/claim/{ui.esc(c['id'])}'>{ui.esc(c['id'])}</a></td>"
                f"<td><a href='/claim/{ui.esc(c['id'])}'>{ui.esc(c['title'])}</a>{badge}</td>"
                f"<td class='mono small'>{ui.esc(', '.join(c['sections']))}</td></tr>"
            )
        more_pill = f'<span class="pill">{len(claims):,} of {applicable_n:,}</span>' if applicable_n > len(claims) else f'<span class="pill">{applicable_n:,}</span>'
        more_note = (
            f'<p class="small muted list-more">Showing the {len(claims):,} best-matching of {applicable_n:,} claims, this project\'s own compiler first. '
            'Browse the rest by section: '
            + " ".join(f'<a class="pill sec" href="/catalog?section={ui.esc(s)}">{ui.esc(s)}</a>' for s in pr.inherits_sections)
            + '</p>'
        ) if applicable_n > len(claims) else ""
        flags_default = (pr.flag_variants or {}).get("default") or "—"
        flags_accepted = [str(f) for f in ((pr.flag_variants or {}).get("accepted") or []) if str(f) != flags_default]
        flags_extra_html = (
            '<p class="small"><strong>Other verified flag sets:</strong><br>'
            + "<br>".join(f'<code class="mono">{ui.esc(f)}</code>' for f in flags_accepted[:6])
            + "</p>"
            if flags_accepted
            else ""
        )
        source_status_html = (
            f'<p class="small"><strong>Source status:</strong> <span class="pill accent">{ui.esc(pr.source_status)}</span></p>'
            if pr.source_status
            else ""
        )
        proj_facts = next((d for d in factsm.list_facts_dbs(self.facts_path) if d["project"] == pr.id), None)
        sym_pill = f'<a class="btn sm" href="/facts?project={ui.esc(pr.id)}">Symbols ({proj_facts["functions"]:,}) &rarr;</a>' if proj_facts else ""
        c2_pill = (
            '<a class="btn sm" href="/c2-passes">c2.dll Passes &rarr;</a>'
            if (pr.id == "msvc2012-c2" or "msvc" in pr.default_isa.lower() or any("msvc" in s for s in pr.inherits_sections))
            else ""
        )
        body = (
            f'<div class="head"><div><h1>{ui.esc(page_h1)}</h1><div class="sub">{ui.esc(pr.subtitle)}</div></div>'
            f'<div class="side">{c2_pill}{sym_pill}<a class="btn ghost sm" href="/">&larr; Projects</a></div></div>'
            + ui.stat_cards([
                {"label": "Default ISA", "value": pr.default_isa, "sub": "Local zero-leak diff pack", "tone": "accent"},
                {"label": "Inherited sections", "value": len(pr.inherits_sections), "sub": "Toolchains & middleware", "tone": "good"},
                {"label": "Applicable claims", "value": applicable_n, "sub": f"Strictly {pr.default_isa} matched", "href": f"/catalog?isa={pr.default_isa}"},
                {"label": "Rubric checks", "value": len((pr.rubric or {}).get("checks") or []), "sub": (pr.rubric or {}).get("version", ""), "tone": "warn"},
            ])
            + '<div class="split"><div class="stack">'
            + f'<div class="card"><header><h2>Applicable Compiler &amp; Middleware Claims</h2>{more_pill}</header><div class="body">'
            + f'<div class="tablewrap"><table class="grid" data-sort><thead><tr><th>ID</th><th>Claim</th><th>Sections</th></tr></thead><tbody>{"".join(claim_rows) or "<tr><td colspan=3 class=muted>No claims yet.</td></tr>"}</tbody></table></div>{more_note}</div></div>'
            + f'<div class="card"><header><h2>Adversarial Review Rubric ({ui.esc((pr.rubric or {}).get("version",""))})</h2></header><div class="body">'
            + f'<div class="tablewrap"><table class="grid"><thead><tr><th>ID</th><th>Severity</th><th>Rule</th></tr></thead><tbody>{rubric_rows}</tbody></table></div></div></div>'
            + '</div><div class="stack">'
            + f'<div class="card"><div class="cover">{cov}</div><div class="body">'
            + f'<p><strong>Inherited sections:</strong></p><div class="chips">{sec_pills}</div>'
            + f'<p class="small"><strong>Default flags:</strong><br><code class="mono">{ui.esc(flags_default)}</code></p>'
            + flags_extra_html
            + f'<p class="small"><strong>Oracles:</strong> <span class="mono">{ui.esc(", ".join(pr.oracles))}</span></p>'
            + source_status_html
            + (f'<p class="small"><strong>Upstream repo:</strong> <span class="mono">{ui.esc(pr.upstream_repo)}</span></p>' if pr.upstream_repo else "")
            + f'<p class="small muted">{ui.esc((pr.policy or {}).get("forbidden_note", ""))}</p>'
            + '</div></div></div></div>'
        )
        return 200, self._page(page_h1, body, "shelves", theme, density, user=user)

    def render_sections(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            secs = store.list_sections(conn)
            has_cross = store.has_cross_checks(conn)
        finally:
            conn.close()
        cross_btn = '<div class="side"><a class="btn sm" href="/cross-checks">Rules on other compilers</a></div>' if has_cross else ""
        rows = "".join(
            f"<tr><td class='mono'><a href='/catalog?section={ui.esc(s['slug'])}'><strong>{ui.esc(s['slug'])}</strong></a></td>"
            f"<td><span class='pill'>{ui.esc(s['kind'])}</span></td><td>{ui.esc(s['title'])}</td>"
            f"<td class='mono'>{ui.esc(s['isa_pack'])}</td><td class='r num' data-v='{s['claim_count']}'>{s['claim_count']}</td></tr>"
            for s in secs
        )
        body = (
            '<div class="head"><div><h1>Sections Directory</h1><div class="sub">Compiler toolchains, middleware libraries, and project scopes.</div></div>'
            f'{cross_btn}</div>'
            '<div class="card"><div class="body"><div class="tablewrap">'
            f'<table class="grid" data-sort><thead><tr><th>Slug</th><th>Kind</th><th>Title</th><th>ISA Pack</th><th class="r" data-kind="num">Claims</th></tr></thead><tbody>{rows}</tbody></table>'
            '</div></div></div>'
        )
        return self._page("Sections", body, "sections", theme, density, user=user)

    def render_cross_checks(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> tuple[int, bytes]:
        """How rules behave on compilers other than their own: an index of compilers, or the rules tried on one."""
        tc = (query.get("toolchain") or [""])[0].strip().lower()
        outcome = (query.get("outcome") or [""])[0].strip().lower()
        page_raw = (query.get("page") or ["1"])[0]
        page = min(100_000, max(1, int(page_raw))) if re.fullmatch(r"[0-9]{1,6}", page_raw) else 1
        conn = self._conn()
        try:
            if not tc:
                index = store.cross_check_toolchains(conn)
            else:
                # `outcome` is a group here: the two kinds of no_difference are told apart by the kind of rule
                kind = {"no_effect": {"outcome": "no_difference", "null_result": True}, "no_difference": {"outcome": outcome, "null_result": False}}
                res = store.list_cross_checks(conn, {
                    "toolchain": tc, **kind.get(outcome, {"outcome": outcome}), "limit": CROSS_PAGE_ROWS, "offset": (page - 1) * CROSS_PAGE_ROWS})
        except store.StoreError as e:
            return e.status, self._page("Rules on other compilers", f'<div class="card"><div class="body">{ui.esc(e.message)}</div></div>', "sections", theme, density, user=user)
        finally:
            conn.close()

        def href(o: str = "", p: int = 1) -> str:
            return ui.esc("/cross-checks?" + urllib.parse.urlencode(
                {"toolchain": tc, **({"outcome": o} if o else {}), **({"page": p} if p > 1 else {})}, safe="/"))

        if not tc:
            rows = "".join(
                f"<tr><td class='mono'><a href='/cross-checks?toolchain={ui.esc(urllib.parse.quote(t['toolchain'], safe='/'))}'><strong>{ui.esc(t['toolchain'])}</strong></a></td>"
                + "".join(f"<td class='r num' data-v='{t[o]}'>{t[o]:,}</td>" for o in CROSS_LABELS) + "</tr>"
                for t in index
            )
            heads = "".join(f'<th class="r" data-kind="num">{ui.esc(label)}</th>' for label, _cls in CROSS_LABELS.values())
            sub, chips, pager = "Probes of one compiler, run on another.", "", ""
            table = f'<thead><tr><th data-kind="text">Compiler</th>{heads}</tr></thead><tbody>' + (
                rows or '<tr><td colspan="6" class="muted">No cross-checks have been posted yet.</td></tr>') + '</tbody>'
        else:
            same = res["null_result_counts"]["no_difference"]
            counts = {**res["counts"], "no_effect": same, "no_difference": res["counts"]["no_difference"] - same}
            sub = (f"Probes written for other compilers, run on {tc}. Newest result for each rule. "
                   "\u201cNo effect here either\u201d: the rule says that an edit changes nothing, and that is true here too, with other instructions.")
            links = [("", "All", sum(counts.values())), *((o, CROSS_LABELS[o][0], counts[o]) for o in CROSS_LABELS)]
            chips = '<div class="chips">' + "".join(
                f'<a class="chip" href="{href(o)}"' + (' aria-current="true"' if o == outcome else "")
                + f'>{ui.esc(label)} <span class="num">{n:,}</span></a>' for o, label, n in links
            ) + '</div>'
            rows = "".join(
                f"<tr><td class='mono' data-v='{ui.esc(x['claim_id'])}'><a href='/claim/{ui.esc(x['claim_id'])}'><strong>{ui.esc(x['claim_id'])}</strong></a></td><td>{_cross_pills(x)}</td>"
                f"<td><a href='/claim/{ui.esc(x['claim_id'])}'>{ui.esc(x['title'])}</a></td>"
                f"<td class='mono'>{ui.esc(x['written_for'])}</td>"
                f"<td class='mono'>{ui.esc(x['compiler_version'])}</td><td class='r muted small'>{ui.uk_date(x['created_at'])}</td></tr>"
                for x in res["cross_checks"]
            )
            table = (
                '<thead><tr><th data-kind="text">ID</th><th data-kind="text">Result here</th><th data-kind="text">Rule</th>'
                '<th data-kind="text">Written for</th><th data-kind="text">Compiler version</th><th class="r" data-kind="text">Date</th></tr></thead><tbody>'
                + (rows or '<tr><td colspan="6" class="muted">No cross-checks match this filter.</td></tr>') + '</tbody>'
            )
            prev_a = f'<a class="btn sm" href="{href(outcome, page - 1)}">Previous</a> ' if page > 1 else ""
            next_a = f'<a class="btn sm" href="{href(outcome, page + 1)}">Next</a>' if "next_offset" in res else ""
            pager = f'<p class="small">{prev_a}{next_a}</p>' if prev_a or next_a else ""
        body = (
            f'<div class="head"><div><h1>Rules on Other Compilers</h1><div class="sub">{ui.esc(sub)}</div></div></div>'
            f'{chips}<div class="card"><div class="body"><div class="tablewrap"><table class="grid" data-sort>{table}</table></div>{pager}</div></div>'
        )
        return 200, self._page("Rules on other compilers", body, "sections", theme, density, user=user)

    def render_claim(
        self,
        cid: str,
        theme: str,
        density: str,
        *,
        user: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
    ) -> tuple[int, bytes]:
        conn = self._conn()
        try:
            c = store.get_claim(conn, cid)
            # What this viewer may withdraw: their own live records on the claim, or everyone's for an admin
            recs = store.list_records(
                conn, member_id=None if user["is_admin"] else int(user["id"]), claim=c["id"], live_only=True,
            ) if user else {}
        except store.StoreError as e:
            head = "Claim not found" if e.status == 404 else "This label does not name one claim"
            return e.status, self._page(head, self._not_found_html(head, e.message, q=str(cid)[:80], missing=e.status == 404), "catalog", theme, density, user=user, notice=notice)
        finally:
            conn.close()

        sec_pills = "".join(f'<a class="pill sec" href="/catalog?section={ui.esc(s)}">{ui.esc(s)}</a>' for s in c["sections"])
        sym_pills = "".join(f'<span class="pill">{ui.esc(s)}</span>' for s in c["symptoms"])

        # Verified Machine-Check Banner (or live auto-polling queue banner for pending synthetic probes)
        mc_banner = ""
        pr = c.get("probe")
        cur_rev = int(c.get("revision") or 1)
        rev_mc = store.latest_machine_check_for_revision(c)
        mc = rev_mc or c.get("latest_machine_check")
        is_pending_synth = (
            c.get("kind") == "measured"
            and isinstance(pr, dict)
            and pr.get("mode") == "synthetic"
            and rev_mc is None
            and c["status"] not in ("retired", "superseded")
        )
        st_cls, st_txt = _standing(c["status"], None if is_pending_synth else mc)
        st_id = ' id="odl-claim-standing"' if is_pending_synth and c["status"] == "proposed" else ""      # odl.js updates it with the banner
        tc_slug = str(pr.get("toolchain") or "compiler") if is_pending_synth else ""
        if is_pending_synth and matchm.stays_local(tc_slug):
            mc_banner = (
                '<div class="pending-banner"><div>'
                f'<div class="vhead">Not machine-checked yet · <span class="mono">{ui.esc(tc_slug)}</span></div>'
                '<div class="small muted">Its licence keeps this compiler off the shared workers. If you have a copy, run '
                f'<code class="mono">odl checker --toolchain {ui.esc(tc_slug)}</code>.</div></div></div>'
            )
        elif is_pending_synth:
            mc_banner = (
                f'<div class="pending-banner" id="odl-poll-banner" data-poll-claim="{ui.esc(c["id"])}" data-poll-rev="{cur_rev}">'
                f'<div><div class="vhead" id="odl-poll-head">Queued for live compiler verification · <span class="mono">{ui.esc(tc_slug)}</span></div>'
                '<div class="small muted" id="odl-poll-detail">Air-gapped worker polls every 30s — watching live status automatically.</div></div>'
                '<div class="small mono" id="odl-poll-state">POLLING · 0s</div>'
                '</div>'
            )
        elif mc:
            vd = mc.get("verdicts") if isinstance(mc.get("verdicts"), dict) else {}
            stat_bits = []
            if "a_instructions" in vd and "b_instructions" in vd:
                stat_bits.append(f"A={vd['a_instructions']} insns · B={vd['b_instructions']} insns")
            if "checks_passed" in vd and "checks_total" in vd:
                stat_bits.append(f"{vd['checks_passed']}/{vd['checks_total']} assertions passed")
            detail_str = " · ".join(stat_bits) or (mc.get("note") or "")
            if mc["agrees"]:
                pr = c.get("probe") if isinstance(c.get("probe"), dict) else {}
                exp = pr.get("expect") if isinstance(pr.get("expect"), dict) else {}
                # What the worker measured; a check from before 0.5.17 has only the words of the test to go by.
                told = pr.get("mode") != "synthetic" or not exp.get("asm_differs", True) or vd.get("tells_apart", probem.says_how(exp))
                weak = "" if told else (
                    '<div class="small">This check shows that A and B compile to different code. It does not test how they differ.</div>')
                mc_banner = (
                    '<div class="verified-banner">'
                    f'<div><div class="vhead">Verified by compiler · <span class="mono">{ui.esc(mc["kit_version"] or "checker")}</span></div>'
                    f'<div class="small muted">{ui.esc(detail_str)}</div>{weak}</div>'
                    f'<div class="small muted">Checked by <span class="mono">{ui.esc(mc["by"])}</span> · {ui.uk_date(mc["created_at"])}</div>'
                    '</div>'
                )
            elif store.not_measured(vd):
                mc_banner = (
                    '<div class="notice warn">'
                    f'<strong>Not measured ({ui.esc(mc["kit_version"] or "checker")}):</strong> {ui.esc(mc.get("note") or vd["not_measured"])}'
                    '</div>'
                )
            else:
                mc_banner = (
                    '<div class="notice bad">'
                    f'<strong>Compiler check failed ({ui.esc(mc["kit_version"] or "checker")}):</strong> {ui.esc(mc.get("note") or detail_str)}'
                    '</div>'
                )

        # An open challenge outranks a passed compiler check: say so first and tone the gold banner down.
        open_chals = [ch for ch in (c.get("challenges") or []) if ch.get("status") == "open"]
        dispute_banner = ""
        if open_chals:
            dispute_banner = (
                '<div class="dispute-banner" role="status">'
                f'<div class="vhead">{len(open_chals)} open challenge{"" if len(open_chals) == 1 else "s"} · treat this claim with care until '
                f'{"it is" if len(open_chals) == 1 else "they are"} settled</div>'
                + "".join(
                    f'<p><span class="mono small">{ui.esc(ch["login"])} · {ui.uk_date(ch["created_at"])}:</span> {ui.esc(wallm._cut(ch["reason"], 300))}</p>'
                    for ch in open_chals[:3]
                )
                + '<div class="small"><a href="#activity">All checks and challenges &darr;</a></div></div>'
            )
            mc_banner = mc_banner.replace('<div class="verified-banner">', '<div class="verified-banner held">', 1).replace(
                "Verified by compiler", "Compiler check passed, but challenged", 1
            )
        if c["status"] in ("retired", "superseded"):      # the check was right about the code, not about the claim
            mc_banner = mc_banner.replace('<div class="verified-banner">', '<div class="verified-banner held">', 1).replace(
                "Verified by compiler", f"Compiler check passed, but the claim is {c['status']}", 1
            )

        probe_html = ""
        if isinstance(pr, dict) and pr.get("mode") == "synthetic":
            src_a = pr.get("source_a") or ""
            src_b = pr.get("source_b") or src_a
            fl_a = pr.get("flags") or ""
            fl_b = pr.get("flags_b") or fl_a
            summary = (pr.get("expect") or {}).get("summary") or ""
            probe_html = (
                '<div class="card"><header><h2>Clean-Room Synthetic Compiler Probe</h2>'
                '<span class="c2-hit-tags">'
                f'<span class="pill sec">{ui.esc(pr.get("toolchain", ""))}</span>'
                + ("" if matchm.stays_local(str(pr.get("toolchain") or "")) else
                   f'<a class="btn tinted sm" href="/playground?claim={ui.esc(c["id"])}">Open in Playground &rarr;</a>')
                + '</span></header><div class="body">'
                f'<p class="small muted">Symbol: <code class="mono">{ui.esc(pr.get("symbol",""))}</code> · {ui.esc(summary)}</p>'
                '<div class="probe-grid">'
                f'<div><div class="small muted"><strong>Side A</strong> · <code class="mono">{ui.esc(fl_a)}</code></div><pre><code class="lang-cpp">{ui.esc(src_a)}</code></pre></div>'
                f'<div><div class="small muted"><strong>Side B</strong> · <code class="mono">{ui.esc(fl_b)}</code></div><pre><code class="lang-cpp">{ui.esc(src_b)}</code></pre></div>'
                '</div></div></div>'
            )
        elif pr:
            probe_html = f'<div class="card"><header><h2>Project Probe</h2></header><div class="body"><pre>{ui.esc(json.dumps(pr, indent=2))}</pre></div></div>'

        cross_html = ""
        if c["cross_checks"]:
            cross_rows = "".join(
                f"<tr><td class='mono'><a href='/cross-checks?toolchain={ui.esc(urllib.parse.quote(x['toolchain'], safe='/'))}'>{ui.esc(x['toolchain'])}</a></td>"
                f"<td>{_cross_pills(x)}</td><td class='mono'>{ui.esc(x['compiler_version'])}</td>"
                f"<td class='r small muted'>{ui.uk_date(x['created_at'])}</td></tr>"
                for x in c["cross_checks"]
            )
            cross_html = (
                '<div class="card"><header><h2>Other compilers</h2></header><div class="body">'
                '<div class="tablewrap"><table class="grid"><thead><tr><th>Compiler</th><th>Result</th><th>Version</th><th class="r">Date</th></tr></thead>'
                f'<tbody>{cross_rows}</tbody></table></div></div></div>'
            )

        pass_hits = passm.match_claim_passes(c, max_passes=3)
        c2_html = ""
        if pass_hits:
            fam_id = pass_hits[0]["family"]
            fam_meta = passm.FAMILY_BY_ID[fam_id]
            pass_blocks = []
            for hp in pass_hits:
                u_pills = _unit_pills(hp["unit_links"])
                f_pills = "".join(f'<span class="pill mono">{ui.esc(fl)}</span>' for fl in hp.get("flags") or ())
                s_pills = _function_pills(hp["anchor_symbols"])
                r_pills = "".join(f'<span class="pill">{ui.esc(r)}</span>' for r in hp["reasons"])
                pass_href = hp["c2_href"] or hp["href"]
                anchor_row = (
                    f'<div class="c2-meta-row"><span class="c2-k">MS-PDB Entry Points</span><div class="c2-syms">{s_pills}</div></div>'
                    if s_pills else ""
                )
                flags_row = (
                    f'<div class="c2-meta-row"><span class="c2-k">Relevant Flags</span><div class="c2-syms">{f_pills}</div></div>'
                    if f_pills and not s_pills else ""
                )
                if fam_id == "msvc" and hp["functions_known"] and not s_pills:
                    anchor_row = f'<p class="small muted">{ui.esc(hp["functions_note"])}</p>'
                units_row = (
                    f'<div class="c2-meta-row"><span class="c2-k">{"Units" if fam_id == "msvc" else "Pipeline Passes"}</span><div class="c2-syms">{u_pills}</div></div>'
                    if u_pills else ""
                )
                pass_blocks.append(
                    '<div class="c2-hit">'
                    '<div class="c2-hit-head">'
                    f'<strong><a href="{ui.esc(pass_href)}">{ui.esc(hp["title"])}</a></strong>'
                    f'<span class="c2-hit-tags"><span class="pill sec">{ui.esc(hp["stage"])}</span>{r_pills}</span>'
                    '</div>'
                    f'<p class="small">{_code_spans(hp["summary"])}</p>'
                    f'{units_row}{anchor_row}{flags_row}'
                    '</div>'
                )
            if fam_id == "msvc":
                own_compiler = c2fm.compiler_of(c)
                head_sub = f"({own_compiler.label})" if own_compiler.named else "(c2.dll)"
                head_btn = '<a class="btn sm" href="/c2-passes">All 12 passes &rarr;</a>'
                foot_note = (
                    'Clean-room cross-link to public Microsoft PDB symbols. The 2012 x64 functions have pages of their own on '
                    '<a href="/shelf/msvc2012-c2">msvc2012-c2</a> (NoahBPeterson/MSVC-2012-Decomp) · '
                    '<a href="/passes">Full Multi-Compiler Pass Atlas</a>.'
                )
            else:
                head_sub = f"({fam_meta.short_name})"
                head_btn = f'<a class="btn sm" href="/passes?family={ui.esc(fam_id)}">{ui.esc(fam_meta.short_name)} Atlas &rarr;</a>'
                foot_note = f'Clean-room compiler pass reference: {_code_spans(fam_meta.provenance)} <a href="/passes">Browse all {len(passm.FAMILIES)} compiler backends</a>.'
            # The passes are picked by the claim's symptoms and keywords, not measured against it, and
            # function names differ between versions: say both, so the card is not read as proof.
            match_note = (
                '<p class="small">Related compiler passes, matched to this claim by its symptoms and keywords. '
                'They are background reading, not a measurement of this claim.'
                + (f" {ui.esc(c2fm.source_note(own_compiler))}" if fam_id == "msvc" else "")
                + '</p>'
            )
            c2_html = (
                '<div class="card c2-insight"><header>'
                f'<h2>{ui.esc(fam_meta.question_title)} <span class="small muted mono">{ui.esc(head_sub)}</span></h2>'
                f'<span class="c2-hit-tags"><span class="pill">matched by tag · not measured</span>{head_btn}</span>'
                '</header><div class="body">'
                + match_note
                + '<div class="c2-hit-list">'
                + "".join(pass_blocks)
                + f'</div><p class="small muted">{foot_note}</p></div></div>'
            )

        dup_banner = ""
        if c.get("duplicate_of"):
            cn = c.get("canonical") or {"id": c["duplicate_of"], "title": ""}
            dup_banner = (
                '<div class="notice warn">'
                f'<strong>Folded duplicate:</strong> this claim is recorded as a duplicate of '
                f'<a class="mono" href="/claim/{ui.esc(cn["id"])}"><strong>{ui.esc(cn["id"])}</strong></a>'
                + (f' — {ui.esc(cn["title"])}' if cn.get("title") else "")
                + '. It is hidden from default listings and <code class="mono">find_fix</code> results.'
                '</div>'
            )

        also_html = ""
        if c.get("duplicates"):
            dup_links = "".join(
                f'<a class="pill" href="/claim/{ui.esc(d["id"])}" title="{ui.esc(d["title"])}">{ui.esc(d["id"])}</a>'
                for d in c["duplicates"]
            )
            also_html = f'<div class="small muted"><strong>Also posted as:</strong> <span class="rev-strip">{dup_links}</span></div>'

        revs = c.get("revisions") or []
        rev_strip = ""
        if revs:
            rev_pills = "".join(
                f'<a class="pill{" cur" if rv["revision"] == c["revision"] else ""}" '
                f'href="/claim/{ui.esc(c["id"])}/rev/{rv["revision"]}" '
                f'title="{ui.esc(rv["reason"] or "snapshot")}">r{rv["revision"]}</a>'
                for rv in revs
            )
            rev_strip = f'<div class="small"><strong>Revisions:</strong><div class="rev-strip">{rev_pills}</div></div>'

        # Confirmations & challenges log
        activity_html = ""
        confs = c.get("confirmations") or []
        chals = c.get("challenges") or []
        if confs or chals:
            rows = []
            for cf in confs:
                kind_pill = '<span class="pill ok">machine check</span>' if cf["is_machine"] else '<span class="pill sec">human confirm</span>'
                ver_pill = f' <span class="pill">{ui.esc(cf["kit_version"])}</span>' if cf.get("kit_version") else ""
                rows.append(
                    f"<tr><td>{kind_pill}{ver_pill}</td><td class='mono'>{ui.esc(cf['login'])}</td>"
                    f"<td>{ui.esc(cf['note'] or 'Agreed')}</td><td class='r small muted'>{ui.uk_date(cf['created_at'])}</td></tr>"
                )
            for ch in chals:
                answer = f"<p class='small'><strong>Resolution:</strong> {ui.esc(ch['resolution'])}</p>" if ch.get("resolution") else ""
                rows.append(
                    f"<tr><td><span class='pill {"bad" if ch["status"] in ("open", "upheld") else ""}'>challenge ({ui.esc(ch['status'])})</span></td><td class='mono'>{ui.esc(ch['login'])}</td>"
                    f"<td>{ui.esc(ch['reason'])}{answer}</td><td class='r small muted'>{ui.uk_date(ch['created_at'])}</td></tr>"
                )
            activity_html = (
                '<div class="card" id="activity"><header><h2>Verifications &amp; Challenges</h2></header><div class="body">'
                '<div class="tablewrap"><table class="grid"><thead><tr><th>Type</th><th>By</th><th>Note</th><th class="r">Date</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table></div></div></div>'
            )

        # Sidebar interactive contribution forms
        actions_html = ""
        if user:
            csrf_in = f'<input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
            confirm_block = ""
            if user["login"].lower() != c["author"].lower() and c["status"] not in ("retired", "superseded"):
                confirm_block = (
                    '<div class="card"><header><h3>Independent Confirmation</h3></header><div class="body">'
                    f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/confirm">{csrf_in}'
                    '<label class="fld">Verification note (optional)<input type="text" name="note" placeholder="Reproduced on local compiler / function"></label>'
                    '<button type="submit" class="btn primary">Confirm claim</button></form></div></div>'
                )
            applied_block = (
                '<div class="card"><header><h3>Report Field Result</h3></header><div class="body">'
                f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/applied">{csrf_in}'
                '<label class="fld">Target function<input type="text" name="target" required placeholder="0x140acba90 or unit:obj::sym"></label>'
                '<label class="fld">Verdict<select name="verdict">'
                '<option value="MATCH">MATCH</option><option value="closer">closer</option><option value="no effect">no effect</option>'
                '</select></label>'
                '<label class="fld">Note (optional)<input type="text" name="note" placeholder="What changed in your diff?"></label>'
                '<button type="submit" class="btn">Record result</button></form></div></div>'
            )
            rec_opts = "".join(
                f'<option value="{kind}:{r["record_id"]}">{label}: {ui.esc(r["verdict"])} on {ui.esc(r["target"])}'
                + (f' ({ui.esc(r["by"])})' if user["is_admin"] else "") + "</option>"
                for kind, label, rows in (("applied", "Result", recs["applied"]), ("match", "Match", recs["matches"]))
                for r in rows
            )
            shown = len(recs["applied"]) + len(recs["matches"])
            total = recs["applied_total"] + recs["matches_total"]
            withdraw_block = (
                f'<div class="card"><div class="body"><details class="fold"><summary>{"Admin: withdraw a record" if user["is_admin"] else "Withdraw your record"}</summary>'
                f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/withdraw">{csrf_in}'
                f'<label class="fld">Record<select name="record">{rec_opts}</select></label>'
                + (f'<p class="small muted">Newest {shown} of {total}. Use the API for older ones.</p>' if total > shown else "")
                + '<label class="fld">Reason (optional)<input type="text" name="reason" maxlength="300" placeholder="Posted against the wrong claim"></label>'
                '<button type="submit" class="btn bad">Withdraw</button></form></details></div></div>'
            ) if rec_opts else ""
            cp_hint = (
                '<label class="fld">Counter-probe JSON (required for measured claims)<textarea class="code" name="counter_probe_json" placeholder="{&quot;mode&quot;:&quot;synthetic&quot;, ...}"></textarea></label>'
                if c["kind"] == "measured" else ""
            )
            challenge_block = (
                '<div class="card"><div class="body"><details class="fold"><summary>Challenge this claim</summary>'
                f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/challenge">{csrf_in}'
                '<label class="fld">Reason<textarea name="reason" required placeholder="Why does this claim fail or mislead?"></textarea></label>'
                f'{cp_hint}'
                '<button type="submit" class="btn bad">Submit challenge</button></form></details></div></div>'
            ) if c["status"] not in ("retired", "superseded") else ""
            retire_block = (
                '<div class="card"><div class="body"><details class="fold"><summary>Admin: retire claim</summary>'
                f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/retire">{csrf_in}'
                '<label class="fld">Retirement reason<input type="text" name="reason" required maxlength="500" placeholder="Duplicate of L0001 / superseded / invalid"></label>'
                '<button type="submit" class="btn bad">Retire claim</button></form></details></div></div>'
            ) if (user.get("is_admin") and c["status"] not in ("retired", "superseded")) else ""
            can_edit = (user.get("is_admin") or user["login"].lower() == c["author"].lower()) and c["status"] not in ("retired", "superseded")
            dup_block = (
                '<div class="card"><div class="body"><details class="fold"><summary>Mark as duplicate</summary>'
                f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/duplicate">{csrf_in}'
                '<label class="fld">Canonical claim ID<input type="text" name="duplicate_of" required placeholder="L0001"></label>'
                '<label class="fld">Note (optional)<input type="text" name="note" maxlength="300" placeholder="Same underlying codegen rule"></label>'
                '<button type="submit" class="btn">Fold as duplicate</button></form></details></div></div>'
            ) if (can_edit and not c.get("duplicate_of")) else ""
            actions_html = confirm_block + applied_block + withdraw_block + challenge_block + dup_block + retire_block
        else:
            can_edit = False
            actions_html = (
                '<div class="card"><div class="body">'
                '<p class="small muted">Sign in with GitHub to independently confirm claims, record field hit-rates, or file challenges.</p>'
                '<a class="btn primary sm" href="/login">Sign in</a></div></div>'
            )

        edit_btn = f'<a class="btn ghost sm" href="/claim/{ui.esc(c["id"])}/edit">Edit claim</a>' if can_edit else ""
        body = (
            '<div class="head"><div>'
            f'<div class="head-eyebrow"><span class="pill sec">{ui.esc(c["id"])}</span>'
            f'<span class="pill {st_cls}"{st_id}>{ui.esc(st_txt)}</span>'
            f'<span class="pill">{ui.esc(c["kind"])}</span>'
            f'<span class="pill">{ui.esc(c["isa_pack"])}</span></div>'
            f'<h1>{ui.esc(c["title"])}</h1></div>'
            f'<div class="side">{edit_btn}</div></div>'
            + dup_banner
            + dispute_banner
            + mc_banner
            + '<div class="split"><div class="stack">'
            + f'<div class="card hero-zone"><header><h2>Finding &amp; Fix</h2></header><div class="body">'
            + f'<div class="chips">{sec_pills}{sym_pills}</div>'
            + f'<div class="fix-box"><strong>Fix:</strong> {_code_spans(c["fix"]) if c["fix"] else "—"}</div>'
            + f'<p>{ui.esc(c["body"])}</p>'
            + also_html
            + '</div></div>'
            + probe_html
            + cross_html
            + c2_html
            + activity_html
            + '</div><div class="stack">'
            + '<div class="card"><header><h3>Provenance &amp; Results</h3></header><div class="body">'
            + f'<p class="small"><strong>Author:</strong> {ui.esc(c["author"])}<br><strong>Model:</strong> {ui.esc(c["model"])}<br><strong>Harness:</strong> {ui.esc(c["harness"])}<br><strong>Updated:</strong> {ui.uk_date(c["updated_at"])}</p>'
            + f'<p class="small"><strong>Confirmations:</strong> {c["confirmations_count"]} human · {c["machine_checks"]} machine</p>'
            + f'<p class="small"><strong>Field results:</strong> {ui.esc(c["results_text"])}</p>'
            + rev_strip
            + '</div></div>'
            + actions_html
            + '</div></div>'
        )
        return 200, self._page(c["id"], body, "catalog", theme, density, user=user, notice=notice, highlight=True)

    def render_edit_claim(
        self,
        cid: str,
        theme: str,
        density: str,
        *,
        user: dict[str, Any],
        vals: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
    ) -> tuple[int, bytes]:
        conn = self._conn()
        try:
            c = store.get_claim(conn, cid)
        except store.StoreError as e:
            head = "Claim not found" if e.status == 404 else "This label does not name one claim"
            return e.status, self._page(head, self._not_found_html(head, e.message, q=str(cid)[:80], missing=e.status == 404), "catalog", theme, density, user=user, notice=notice)
        finally:
            conn.close()
        if c["status"] in ("retired", "superseded"):
            return 409, self._page(f"Edit {c['id']}", f'<div class="card"><div class="body">Claim {ui.esc(c["id"])} is {ui.esc(c["status"])} and cannot be edited.</div></div>', "catalog", theme, density, user=user)
        if not user.get("is_admin") and user["login"].lower() != c["author"].lower():
            return 403, self._page("Forbidden", '<div class="card"><div class="body">Only the claim author or an admin can edit this claim.</div></div>', "catalog", theme, density, user=user)

        v = vals if vals is not None else {
            "title": c["title"],
            "fix": c["fix"],
            "body": c["body"],
            "symptoms": ", ".join(c["symptoms"]),
            "patterns": ", ".join(c["patterns"]),
            "reason": "",
        }
        body = (
            f'<div class="head"><div><h1>Edit {ui.esc(c["id"])}</h1>'
            f'<div class="sub">Revision r{c["revision"]} &rarr; r{c["revision"] + 1}. Every edit appends an immutable snapshot.</div></div>'
            f'<div class="side"><a class="btn sm" href="/claim/{ui.esc(c["id"])}">Back to {ui.esc(c["id"])}</a></div></div>'
            '<div class="card"><div class="body">'
            f'<form class="f" method="post" action="/claim/{ui.esc(c["id"])}/edit">'
            f'<input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
            f'<label class="fld">Title (single line)<input type="text" name="title" required maxlength="200" value="{ui.esc(v.get("title", ""))}"></label>'
            f'<label class="fld">One-line fix<input type="text" name="fix" maxlength="300" value="{ui.esc(v.get("fix", ""))}"></label>'
            f'<label class="fld">Explanation (clean-room prose)<textarea name="body" required>{ui.esc(v.get("body", ""))}</textarea></label>'
            '<div class="row2">'
            f'<label class="fld">Symptoms (CSV, ISA {ui.esc(c["isa_pack"])})<input type="text" name="symptoms" value="{ui.esc(v.get("symptoms", ""))}"></label>'
            f'<label class="fld">Patterns (CSV)<input type="text" name="patterns" value="{ui.esc(v.get("patterns", ""))}"></label>'
            '</div>'
            f'<label class="fld">Edit reason / changelog note<input type="text" name="reason" required maxlength="300" value="{ui.esc(v.get("reason", ""))}" placeholder="Clarified compiler flags or refined symptom list"></label>'
            f'<div><button type="submit" class="btn primary">Save revision r{c["revision"] + 1}</button> <a class="btn" href="/claim/{ui.esc(c["id"])}">Cancel</a></div>'
            '</form></div></div>'
        )
        return 200, self._page(f"Edit {c['id']}", body, "catalog", theme, density, user=user, notice=notice)

    def render_claim_rev(
        self,
        cid: str,
        rev_num: int,
        theme: str,
        density: str,
        *,
        user: dict[str, Any] | None = None,
    ) -> tuple[int, bytes]:
        conn = self._conn()
        try:
            rv = store.get_revision(conn, cid, rev_num)
        except store.StoreError as e:
            return e.status, self._page("Revision not found", self._not_found_html("Revision not found", e.message, q=str(cid)[:80]), "catalog", theme, density, user=user)
        finally:
            conn.close()
        snap = rv["snapshot"] if isinstance(rv.get("snapshot"), dict) else {}
        sec_pills = "".join(f'<span class="pill sec">{ui.esc(s)}</span>' for s in (snap.get("sections") or []))
        sym_pills = "".join(f'<span class="pill">{ui.esc(s)}</span>' for s in (snap.get("symptoms") or []))
        pat_pills = "".join(f'<span class="pill">{ui.esc(p)}</span>' for p in (snap.get("patterns") or []))
        rev_links = "".join(
            f'<a class="pill{" cur" if i == rv["revision"] else ""}" href="/claim/{ui.esc(rv["claim_id"])}/rev/{i}">r{i}</a>'
            for i in range(1, int(rv["total_revisions"]) + 1)
        )
        body = (
            f'<div class="head"><div><h1>{ui.esc(rv["claim_id"])} · Revision r{rv["revision"]}</h1>'
            f'<div class="sub">Immutable snapshot by <span class="mono">{ui.esc(rv["editor"])}</span> on {ui.uk_date(rv["created_at"])} · Reason: {ui.esc(rv["reason"] or "—")}</div></div>'
            f'<div class="side"><a class="btn primary sm" href="/claim/{ui.esc(rv["claim_id"])}">Current claim (r{rv["current_revision"]})</a></div></div>'
            f'<div class="notice"><strong>All revisions:</strong> <span class="rev-strip">{rev_links}</span></div>'
            '<div class="card"><header><h2>Snapshot Contents</h2>'
            f'<span class="pill">{ui.esc(rv["model"] or "—")} / {ui.esc(rv["harness"] or "—")}</span></header><div class="body">'
            f'<p><strong>Title:</strong> {ui.esc(snap.get("title") or rv["current_title"])}</p>'
            f'<div class="chips">{sec_pills}{sym_pills}{pat_pills}</div>'
            f'<p><strong>Fix:</strong> {ui.esc(snap.get("fix") or "—")}</p>'
            + (f'<p>{ui.esc(snap.get("body"))}</p>' if snap.get("body") else "")
            # (a sync that replaced the probe with the upstream's keeps the one it replaced in this revision)
            + (
                '<details><summary>Probe this revision replaced</summary>'
                f'<pre class="mono small">{ui.esc(json.dumps(snap.get("replaced_probe"), indent=2, sort_keys=True))}</pre></details>'
                if snap.get("replaced_probe") else ""
            )
            + (f'<p class="small muted"><strong>Status note:</strong> {ui.esc(snap.get("status"))} — {ui.esc(snap.get("reason") or "")}</p>' if snap.get("status") else "")
            + '</div></div>'
        )
        return 200, self._page(f"{rv['claim_id']} r{rv['revision']}", body, "catalog", theme, density, user=user)

    def render_new_claim(
        self,
        theme: str,
        density: str,
        *,
        user: dict[str, Any],
        vals: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
        tpl: str = "",
    ) -> bytes:
        v = vals or {}
        conn = self._conn()
        try:
            secs = store.list_sections(conn)
        finally:
            conn.close()
        packs = isam.list_packs()
        sel_isa = v.get("isa") or self.profile.default_isa
        sel_kind = v.get("kind") or ("measured" if tpl else "inferred")
        sel_secs = set(v.get("sections_list") or [])

        isa_opts = "".join(
            f'<option value="{ui.esc(p)}"' + (" selected" if p == sel_isa else "") + f'>{ui.esc(p)}</option>'
            for p in packs
        )
        kind_opts = "".join(
            f'<option value="{k}"' + (" selected" if k == sel_kind else "") + f'>{k}</option>'
            for k in ("inferred", "measured", "belief")
        )
        sec_checks = "".join(
            f'<label class="chk"><input type="checkbox" name="section_cb" value="{ui.esc(s["slug"])}"'
            + (" checked" if s["slug"] in sel_secs else "")
            + f'> {ui.esc(s["slug"])}</label>'
            for s in secs
        )
        probe_open = " open" if (sel_kind == "measured" or v.get("probe_source_a") or tpl) else ""
        tpl_buttons = "".join(
            f'<button type="button" class="btn sm" data-probe-tpl="{ui.esc(tid)}">{ui.esc(lbl)}</button>'
            for tid, lbl in (
                ("x64/msvc-17.00", "MSVC 2012 x64"),
                ("x64/msvc-19.16", "MSVC 2017 x64"),
                ("x64/msvc-19.29", "MSVC 2019 x64"),
                ("x86/msvc-17.00", "MSVC 2012 x86"),
                ("x86/msvc-2008-sp1", "MSVC 2008 SP1"),
                ("x86/msvc-2005", "MSVC 2005"),
                ("x86/msvc-2003", "VC 2003"),
                ("x86/msvc-6.0-sp5", "VC 6.0 SP5"),
                ("x86/mingw-gcc", "MinGW x86"),
                ("x86/borland-5.02", "Borland C++ 5.02"),
                ("ppc/mwcc-1.2.5n", "MWCC GC 1.2.5n"),
                ("ppc/mwcc-2.4.7", "MWCC GC 2.4.7"),
                ("ppc/mwcc-wii-1.7", "MWCC Wii 1.7"),
                ("ppc/msvc-x360", "X360 MSVC 16"),
                ("ppc/msvc-x360-14.00", "X360 MSVC 14"),
                ("mips/ido-5.3", "SGI IDO 5.3"),
                ("arm/gcc", "ARM GBA/DS"),
                ("aarch64/clang", "ARM64 Switch"),
                ("aarch64/gcc", "ARM64 GCC"),
                ("mips/gcc", "MIPS PS1/PS2"),
                ("sh4/gcc", "SH-4 Dreamcast"),
                ("m68k/gcc", "M68k Genesis"),
                ("x64/gcc", "x64 GCC"),
                ("x64/clang", "x64 Clang"),
                ("x64/clang-msvc-19.1.7", "x64 Clang for Windows"),
            )
        )
        auto_tpl_attr = f' data-auto-tpl="{ui.esc(tpl)}"' if tpl else ""

        body = (
            '<div class="head"><div><h1>New Library Claim</h1>'
            '<div class="sub">Share a compiler quirk, middleware pattern, or clean-room A/B probe — measured probes auto-verify on our air-gapped 20-compiler farm (~30s). Never paste game bytes or disassembly.</div></div>'
            '<div><a class="btn sm" href="/workers">Live compilers &rarr;</a></div></div>'
            '<div class="card"><div class="body">'
            f'<form class="f" id="odl-new-claim-form" method="post" action="/new"{auto_tpl_attr}><input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
            '<div class="tpl-bar">'
            '<div class="small muted"><strong>Quick-start synthetic probe templates</strong> (auto-fills clean-room A/B boilerplate, flags &amp; section):</div>'
            f'<div class="demo-row">{tpl_buttons}</div>'
            '<div class="small muted mono" id="odl-tpl-status">Pick a compiler above to populate a verified sandbox-safe starter probe, or write from scratch below.</div>'
            '</div>'
            f'<label class="fld">Title (single line)<input type="text" name="title" required maxlength="200" value="{ui.esc(v.get("title", ""))}" placeholder="e.g. MSVC 2008 /fp:fast merges FMA-like multiply-add on x87"></label>'
            '<div class="row2">'
            f'<label class="fld">Epistemic kind<select name="kind">{kind_opts}</select></label>'
            f'<label class="fld">ISA pack<select name="isa">{isa_opts}</select></label>'
            '</div>'
            f'<label class="fld">One-line fix<input type="text" name="fix" maxlength="300" value="{ui.esc(v.get("fix", ""))}" placeholder="Actionable source-level rewrite"></label>'
            f'<label class="fld">Explanation (clean-room prose)<textarea name="body" required placeholder="Explain the compiler behaviour and why this fix matches it.">{ui.esc(v.get("body", ""))}</textarea></label>'
            f'<div class="fld">Sections<div class="checks">{sec_checks}</div></div>'
            '<div class="row2">'
            f'<label class="fld">Extra sections (CSV)<input type="text" name="sections_csv" value="{ui.esc(v.get("sections_csv", ""))}" placeholder="x64/msvc-17.00, mw/havok"></label>'
            f'<label class="fld">Tags (CSV)<input type="text" name="tags" value="{ui.esc(v.get("tags", ""))}" placeholder="eh, stack, simd"></label>'
            '</div>'
            '<div class="row2">'
            f'<label class="fld">Symptoms (CSV, optional — guessed from the text if blank, unless there is a probe)<input type="text" name="symptoms" value="{ui.esc(v.get("symptoms", ""))}" placeholder="wrong-call-order, extra-spill"></label>'
            f'<label class="fld">Patterns (CSV, optional — guessed from the text if blank, unless there is a probe)<input type="text" name="patterns" value="{ui.esc(v.get("patterns", ""))}" placeholder="eh-frame, sse-scalar"></label>'
            '</div>'
            f'<details class="fold" id="odl-probe-fold"{probe_open}><summary>Clean-room synthetic compiler probe (required for kind = measured)</summary>'
            '<div class="row2">'
            f'<label class="fld">Toolchain slug<input type="text" name="probe_toolchain" value="{ui.esc(v.get("probe_toolchain", ""))}" placeholder="x64/msvc-17.00"></label>'
            f'<label class="fld">Exported symbol<input type="text" name="probe_symbol" value="{ui.esc(v.get("probe_symbol", ""))}" placeholder="probe_fn"></label>'
            '</div>'
            '<div class="row2">'
            f'<label class="fld">Flags A<input type="text" name="probe_flags" value="{ui.esc(v.get("probe_flags", ""))}" placeholder="/O2 /Ob2 /EHsc"></label>'
            f'<label class="fld">Flags B (optional; defaults to Flags A)<input type="text" name="probe_flags_b" value="{ui.esc(v.get("probe_flags_b", ""))}" placeholder="/O2 /Ob2 /EHs-c-"></label>'
            '</div>'
            f'<label class="fld">Assertion summary<input type="text" name="probe_summary" value="{ui.esc(v.get("probe_summary", ""))}" placeholder="Side A emits instruction X while Side B omits it"></label>'
            '<div class="row2">'
            f'<label class="fld">Source A (clean-room C/C++)<textarea class="code" name="probe_source_a">{ui.esc(v.get("probe_source_a", ""))}</textarea></label>'
            f'<label class="fld">Source B (clean-room C/C++, optional if only flags differ)<textarea class="code" name="probe_source_b">{ui.esc(v.get("probe_source_b", ""))}</textarea></label>'
            '</div>'
            '<div class="row2">'
            f'<label class="fld">A must match regexes (1 per line)<textarea class="code" name="probe_a_has">{ui.esc(v.get("probe_a_has", ""))}</textarea></label>'
            f'<label class="fld">B must match regexes (1 per line)<textarea class="code" name="probe_b_has">{ui.esc(v.get("probe_b_has", ""))}</textarea></label>'
            '</div>'
            '<div class="row2">'
            f'<label class="fld">A must lack regexes (1 per line)<textarea class="code" name="probe_a_lacks">{ui.esc(v.get("probe_a_lacks", ""))}</textarea></label>'
            f'<label class="fld">B must lack regexes (1 per line)<textarea class="code" name="probe_b_lacks">{ui.esc(v.get("probe_b_lacks", ""))}</textarea></label>'
            '</div>'
            '</details>'
            '<div><button type="submit" class="btn primary">Publish claim</button> <a class="btn" href="/catalog">Cancel</a></div>'
            '</form></div></div>'
        )
        return self._page("New claim", body, "catalog", theme, density, user=user, notice=notice)

    def render_workers(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            info = store.list_workers(conn)
            tel = store.query_telemetry_summary(conn, days=14, recent_limit=15, miss_limit=15)
            mc_cnt = self.library_counts(conn)["machine_verified"]
        finally:
            conn.close()

        def _fmt_age(sec: int) -> str:
            if sec < 60:
                return f"{sec}s ago"
            if sec < 3600:
                return f"{sec // 60}m ago"
            return f"{sec // 3600}h ago"

        stats = ui.stat_cards([
            {"label": "Online Workers", "value": info["online_workers"], "sub": f"{len(info['workers'])} registered", "tone": "good" if info["online_workers"] else "warn"},
            {"label": "Live Compilers", "value": info["online_compilers"], "sub": f"{info['total_compilers']} advertised", "tone": "good" if info["online_compilers"] else ""},
            {"label": "Verified Claims", "value": mc_cnt, "sub": "Compiler-certified probes", "href": "/catalog"},
            {"label": "Pending Queue", "value": info["pending_count"], "sub": "Awaiting next 30s pass", "tone": "warn" if info["pending_count"] else "good"},
        ])

        w_rows = []
        for w in info["workers"]:
            st_pill = '<span class="pill ok">ONLINE</span>' if w["online"] else '<span class="pill warn">STALE</span>'
            iso_pill = '<span class="pill sec">AIR-GAPPED · NO NET</span>' if w["airgapped"] else '<span class="pill">LOCAL</span>'
            w_rows.append(
                f'<tr><td class="mono"><strong>{ui.esc(w["worker_id"])}</strong></td>'
                f'<td>{ui.esc(w["label"])}</td>'
                f'<td>{st_pill} {iso_pill}</td>'
                f'<td class="r mono">{w["compiler_count"]}</td>'
                f'<td class="r mono small muted">{ui.esc(_fmt_age(w["age_seconds"]))}</td></tr>'
            )
        w_table = (
            '<div class="tablewrap"><table class="grid"><thead><tr><th>Worker</th><th>Role</th><th>Status &amp; Isolation</th><th class="r">Compilers</th><th class="r">Heartbeat</th></tr></thead>'
            f'<tbody>{"".join(w_rows) or "<tr><td colspan=5 class=muted>No worker heartbeats received yet. Air-gapped relays check in every 30s.</td></tr>"}</tbody></table></div>'
        )

        c_rows = []
        for c in info["compilers"]:
            st_pill = '<span class="pill ok">READY</span>' if c["online"] else '<span class="pill warn">OFFLINE</span>'
            ver = ui.esc(c["version"] or "—")
            action = (
                f'<a class="btn sm" href="/playground?tpl={ui.esc(urllib.parse.quote(c["id"]))}">Try</a> '
                f'<a class="btn sm" href="/catalog?section={ui.esc(urllib.parse.quote(c["id"]))}">Claims</a> '
                f'<a class="btn sm" href="/new?tpl={ui.esc(urllib.parse.quote(c["id"]))}">+ Probe</a>'
            )
            c_rows.append(
                f'<tr><td class="mono"><a href="/catalog?section={ui.esc(urllib.parse.quote(c["id"]))}"><strong>{ui.esc(c["id"])}</strong></a></td>'
                f'<td class="mono">{ui.esc(c["arch"]).upper()}</td>'
                f'<td class="mono">{ui.esc(c["driver"])}</td>'
                f'<td class="mono">{ver}</td>'
                f'<td class="mono small">{ui.esc(c["worker_id"])}</td>'
                f'<td>{st_pill}</td>'
                f'<td class="r num" data-v="{c["verified_claims"]}">{c["verified_claims"]}</td>'
                f'<td class="r">{action}</td></tr>'
            )
        c_table = (
            '<div class="tablewrap"><table class="grid" data-sort><thead><tr><th>Toolchain</th><th>Arch</th><th>Driver</th><th>Version</th><th>Worker</th><th>State</th><th class="r" data-kind="num">Verified</th><th class="r">Actions</th></tr></thead>'
            f'<tbody>{"".join(c_rows) or "<tr><td colspan=8 class=muted>No compilers registered yet.</td></tr>"}</tbody></table></div>'
        )

        p_rows = []
        for p in info["pending"]:
            p_rows.append(
                f'<tr><td class="mono"><a href="/claim/{ui.esc(p["id"])}"><strong>{ui.esc(p["id"])}</strong></a></td>'
                f'<td><a href="/claim/{ui.esc(p["id"])}">{ui.esc(p["title"])}</a></td>'
                f'<td class="mono">{ui.esc(p["toolchain"])}</td>'
                f'<td><span class="pill warn">QUEUED</span></td></tr>'
            )
        p_html = (
            '<div class="card"><header><h2>Pending Verification Queue</h2>'
            f'<span class="pill">{info["pending_count"]} queued</span></header><div class="body"><div class="tablewrap">'
            '<table class="grid"><thead><tr><th>Claim</th><th>Title</th><th>Toolchain</th><th>State</th></tr></thead>'
            f'<tbody>{"".join(p_rows)}</tbody></table></div></div></div>'
        ) if p_rows else ""

        rc_rows = []
        for rc in info["recent_checks"]:
            vd = rc.get("verdicts") or {}
            badge = ('<span class="pill cert">PASS</span>' if rc["agrees"] else '<span class="pill">NOT MEASURED</span>' if store.not_measured(vd)
                     else '<span class="pill bad">FAIL</span>')
            score = f"{vd['checks_passed']}/{vd['checks_total']}" if "checks_passed" in vd and "checks_total" in vd else "—"
            rc_rows.append(
                f'<tr><td class="mono"><a href="/claim/{ui.esc(rc["claim_id"])}"><strong>{ui.esc(rc["claim_id"])}</strong></a></td>'
                f'<td>{badge}</td>'
                f'<td class="mono small">{ui.esc(rc["kit_version"] or "checker")}</td>'
                f'<td class="r mono small">{ui.esc(score)}</td>'
                f'<td><a href="/claim/{ui.esc(rc["claim_id"])}">{ui.esc(rc["title"][:90])}</a></td>'
                f'<td class="r small muted">{ui.uk_date(rc["created_at"])}</td></tr>'
            )
        rc_table = (
            '<div class="tablewrap"><table class="grid"><thead><tr><th>Claim</th><th>Result</th><th>Compiler</th><th class="r">Checks</th><th>Title</th><th class="r">Date</th></tr></thead>'
            f'<tbody>{"".join(rc_rows) or "<tr><td colspan=6 class=muted>No machine verifications recorded yet.</td></tr>"}</tbody></table></div>'
        )

        # Anonymised MCP & API Query Telemetry + Top 0-Hit Probe/Layout Backlog
        bt_rows = []
        for bt in tel["by_tool"]:
            hr_cls = "ok" if bt["hit_rate_pct"] >= 60 else ("warn" if bt["hit_rate_pct"] > 0 else "bad")
            bt_rows.append(
                f'<tr><td class="mono"><strong>{ui.esc(bt["tool"])}</strong></td>'
                f'<td class="r num">{bt["calls"]}</td>'
                f'<td class="r num">{bt["hits"]}</td>'
                f'<td class="r num">{bt["misses"]}</td>'
                f'<td class="r"><span class="pill {hr_cls}">{bt["hit_rate_pct"]}%</span></td>'
                f'<td class="r mono small muted">{bt["avg_ms"]} ms</td></tr>'
            )
        bt_table = (
            '<div class="tablewrap"><table class="grid"><thead><tr><th>Tool (14d)</th><th class="r">Calls</th><th class="r">Hits</th><th class="r">0-Hit</th><th class="r">Hit Rate</th><th class="r">Avg</th></tr></thead>'
            f'<tbody>{"".join(bt_rows) or "<tr><td colspan=6 class=muted>No MCP or API agent queries recorded yet.</td></tr>"}</tbody></table></div>'
        )
        miss_rows = []
        for ms in tel["top_misses"]:
            t_nm = ms["tool"]
            q_val = ms["query_sig"]
            if t_nm in ("facts_type", "facts_type_diff", "facts_header"):
                act = f'<a class="btn sm" href="/facts/types/diff?name={ui.esc(urllib.parse.quote(q_val))}">Diff</a>'
            elif t_nm == "facts_twins":
                act = f'<a class="btn sm" href="/facts/twins?q={ui.esc(urllib.parse.quote(q_val))}">Twins</a>'
            else:
                tpl_q = f"?tpl={urllib.parse.quote(ms['toolchain'])}" if ms["toolchain"] else ""
                act = f'<a class="btn sm" href="/new{ui.esc(tpl_q)}">+ Probe</a>'
            miss_rows.append(
                f'<tr><td class="mono small">{ui.esc(t_nm)}</td>'
                f'<td class="mono small muted">{ui.esc(ms["toolchain"] or "—")}</td>'
                f'<td class="mono">{ui.esc(q_val)}</td>'
                f'<td class="r num">{ms["count"]}</td>'
                f'<td class="r small muted">{ui.uk_date(ms["last_ts"])}</td>'
                f'<td class="r">{act}</td></tr>'
            )
        miss_table = (
            '<div class="tablewrap"><table class="grid"><thead><tr><th>Tool</th><th>Toolchain / Project</th><th>0-Hit Query (Backlog)</th><th class="r">Count</th><th class="r">Last Seen</th><th class="r">Action</th></tr></thead>'
            f'<tbody>{"".join(miss_rows) or "<tr><td colspan=6 class=muted>No 0-hit lookup queries in the last 14 days.</td></tr>"}</tbody></table></div>'
        )
        rec_rows = []
        for rq in tel["recent"]:
            hc = int(rq["hit_count"] or 0)
            hpill = f'<span class="pill ok">{hc}</span>' if hc > 0 else '<span class="pill warn">0</span>'
            rec_rows.append(
                f'<tr><td class="mono small muted">{ui.esc((rq["ts"] or "")[:19].replace("T", " "))}</td>'
                f'<td class="mono small">{ui.esc(rq["channel"])}</td>'
                f'<td class="mono small"><strong>{ui.esc(rq["tool"])}</strong></td>'
                f'<td class="mono small muted">{ui.esc(rq["toolchain"] or "—")}</td>'
                f'<td class="mono small">{ui.esc(rq["query_sig"] or "—")}</td>'
                f'<td class="r">{hpill}</td>'
                f'<td class="r mono small muted">{rq["latency_ms"]} ms</td></tr>'
            )
        tel_card = (
            '<div class="card" id="mcp-telemetry"><header><h2>Agent &amp; MCP Query Telemetry</h2>'
            '<div class="pg-res-actions">'
            f'<span class="pill">{tel["total_calls"]:,} calls ({tel["calls_24h"]} / 24h)</span>'
            f'<span class="pill {"ok" if tel["hit_rate_pct"] >= 60 else ("warn" if tel["lookup_calls"] else "")}">{tel["hit_rate_pct"]}% lookup hit rate</span>'
            f'<span class="pill sec">MCP {tel["mcp_calls"]} · API {tel["api_calls"]}</span>'
            '<a class="btn sm" href="/api/v1/telemetry">JSON</a>'
            '</div></header><div class="body"><div class="stack">'
            '<div class="small muted">Anonymised 14-day ring buffer (max 5,000 rows; zero IP addresses, secrets, code, or disassembly). 0-hit lookup queries surface missing compiler probes and struct layouts.</div>'
            f'{bt_table}'
            f'{miss_table}'
            '<details class="fold"><summary>Latest 15 agent calls</summary><div class="tablewrap">'
            '<table class="grid"><thead><tr><th>UTC Time</th><th>Via</th><th>Tool</th><th>Scope</th><th>Query</th><th class="r">Hits</th><th class="r">Time</th></tr></thead>'
            f'<tbody>{"".join(rec_rows) or "<tr><td colspan=7 class=muted>No calls recorded yet.</td></tr>"}</tbody></table></div></details>'
            '</div></div></div>'
        )

        body = (
            '<div class="head"><div><h1>Live Compiler Verification Farm</h1>'
            '<div class="sub">Air-gapped offline compiler sandboxes (zero network, zero secrets, read-only toolchains) polled via an internal spool relay every 30s.</div></div>'
            f'<div><a class="btn primary sm" href="/playground">Open Playground</a> <a class="btn sm" href="/new">+ Submit probe</a> <a class="btn sm" href="#mcp-telemetry">MCP Telemetry</a> <a class="btn sm" href="/api/v1/workers">JSON</a></div></div>'
            f'{stats}'
            '<div class="stack">'
            f'{p_html}'
            f'<div class="card"><header><h2>Live Compilers</h2><span class="pill ok">{info["online_compilers"]} online</span></header><div class="body">{c_table}</div></div>'
            f'<div class="card"><header><h2>Worker Nodes</h2><span class="pill sec">Zero-Trust Spool</span></header><div class="body">{w_table}</div></div>'
            f'{tel_card}'
            f'<div class="card"><header><h2>Recent Compiler Verifications</h2><span class="small muted">Latest 15 runs</span></header><div class="body">{rc_table}</div></div>'
            '</div>'
        )
        return self._page("Workers", body, "workers", theme, density, user=user)

    def render_c2_passes(self, theme: str, density: str, *, user: dict[str, Any] | None = None, pass_id: str = "") -> bytes:
        conn = self._conn()
        try:
            idx = self.c2_pass_index(conn)
        finally:
            conn.close()
        # ?pass_id= shows one pass with every linked claim; the full page lists the newest few per pass.
        pid_q = pass_id.strip().lower()
        if not any(p["id"] == pid_q for p in idx["passes"]):
            pid_q = ""
        shown_passes = [p for p in idx["passes"] if p["id"] == pid_q] if pid_q else idx["passes"]
        c2_facts = next((d for d in factsm.list_facts_dbs(self.facts_path) if d["project"] == "msvc2012-c2"), None) if self.facts_path else None
        c2_fn_cnt = int(c2_facts["functions"]) if c2_facts else 0

        stats = ui.stat_cards([
            {"label": "Core Backend Passes", "value": idx["pass_count"], "sub": "ncolor · stackpack · ehexcept · lower", "tone": "accent"},
            {"label": "Linked ODL Claims", "value": idx["linked_claims"], "sub": "MSVC x86/x64 claims mapped live", "tone": "good", "href": "/catalog?isa=x64-msvc"},
            {"label": "c2.dll PDB Symbols", "value": c2_fn_cnt if c2_fn_cnt else "—", "sub": "212 .obj units · MSVC-2012-Decomp", "href": "/facts?project=msvc2012-c2"},
            {"label": "Backends Checked", "value": len(idx["functions_checked_in"]), "sub": "Visual C++ 2005 to 2019, x86 & x64", "tone": "warn"},
        ])

        jump_chips = '<a class="chip" href="/c2-passes">&larr; All 12 passes</a>' if pid_q else "".join(
            f'<a class="chip" href="#{ui.esc(p["id"])}">{ui.esc(p["stage"])}: {ui.esc(p["id"])} <span class="num">{p["claim_count"]}</span></a>'
            for p in idx["passes"]
        )

        pass_cards = []
        for p in shown_passes:
            u_pills = _unit_pills(p["units"])
            s_pills = _function_pills(p["anchor_symbols"])
            if p["claims"]:
                cl_rows = []
                shown_claims = p["claims"] if pid_q else p["claims"][:PASS_LIST]
                for cl in shown_claims:
                    ver_b = ' <span class="pill cert">VERIFIED</span>' if cl["verified"] else ""
                    cl_rows.append(
                        f'<a class="c2-claim" href="{ui.esc(cl["href"])}">'
                        f'<span class="mono"><strong>{ui.esc(cl["id"])}</strong></span>'
                        f'<span class="c2-claim-title">{ui.esc(cl["title"])}</span>'
                        f'<span class="c2-claim-meta"><span class="pill">{ui.esc(cl["isa_pack"])}</span>{ver_b}</span>'
                        '</a>'
                    )
                claims_html = f'<div class="c2-claims">{"".join(cl_rows)}</div>'
                if p["claim_count"] > len(shown_claims):
                    claims_html += (
                        f'<div class="small list-more">Newest {len(shown_claims)} of {p["claim_count"]:,} shown. '
                        f'<a href="/c2-passes?pass_id={ui.esc(p["id"])}">All {p["claim_count"]:,} claims for this pass &rarr;</a></div>'
                    )
            else:
                claims_html = '<div class="small muted">No MSVC claims linked to this pass yet. <a href="/new?tpl=x64/msvc-17.00">+ Submit a clean-room probe</a></div>'

            ct_cls = "ok" if p["claim_count"] > 0 else ""
            pass_cards.append(
                f'<article class="card c2-pass" id="{ui.esc(p["id"])}">'
                f'<header><h2>{ui.esc(p["title"])}</h2>'
                f'<span class="c2-hit-tags"><span class="pill sec">{ui.esc(p["stage"])}</span>'
                f'<span class="pill {ct_cls}">{p["claim_count"]} claims</span></span></header>'
                '<div class="body">'
                f'<p>{_code_spans(p["summary"])}</p>'
                f'<div class="small muted">Applies to: {_code_spans(p["msvc_eras"])}</div>'
                f'<div class="c2-meta-row"><span class="c2-k">c2.dll Units (.obj)</span><div class="c2-syms">{u_pills}</div></div>'
                f'<div class="c2-meta-row"><span class="c2-k">{REFERENCE_FUNCTIONS}</span><div class="c2-syms">{s_pills}</div></div>'
                f'{_stand_in_row(p["stand_ins"])}'
                f'<div class="c2-meta-row"><span class="c2-k">Linked ODL Claims</span>{claims_html}</div>'
                '</div></article>'
            )

        body = (
            '<div class="head"><div><h1>c2.dll Backend Passes — Why Did MSVC Do That?</h1>'
            '<div class="sub">Clean-room cross-index connecting verified MSVC x86/x64 claims in ODL directly to Visual C++ backend (<code class="mono">c2.dll</code>) translation units and Microsoft published PDB entry points.</div></div>'
            '<div class="side">'
            '<a class="btn sm" href="/passes">All 6 Compilers &rarr;</a>'
            '<a class="btn sm" href="/facts?project=msvc2012-c2">c2.dll Symbols &rarr;</a>'
            '<a class="btn sm" href="/shelf/msvc2012-c2">c2.dll Project</a>'
            '<a class="btn sm" href="/api/v1/c2_passes">JSON</a>'
            '</div></div>'
            f'{stats}'
            '<div class="notice"><strong>Versions:</strong> functions, units, and addresses here are those of Visual C++ 2012 x64 (<code class="mono">c2.dll 17.00.61030</code>). '
            'The years beside a unit or an entry point are the versions whose public symbol file has it. Read so far: 2005 and 2008 SP1 (x86), and 2012, 2015, 2017, and 2019 (x86 and x64). '
            'Visual C++ 6.0 and 2003 have no public symbol file; 2010 and 2013 were not read. Each claim shows only functions its own compiler has.</div>'
            '<div class="notice"><strong>Clean-room provenance:</strong> symbol names, <code class="mono">.obj</code> units, and virtual addresses are indexed strictly from public Microsoft PDB metadata (<a href="/shelf/msvc2012-c2">NoahBPeterson/MSVC-2012-Decomp</a>) — zero binary bytes, disassembly, or proprietary source code.</div>'
            f'<div class="chips" role="navigation" aria-label="Jump to compiler pass">{jump_chips}</div>'
            f'<div class="c2-pass-list">{"".join(pass_cards)}</div>'
        )
        return self._page("c2.dll Passes", body, "passes", theme, density, user=user)

    def render_passes(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        fam_q = (query.get("family") or [""])[0].strip().lower()
        if fam_q and fam_q not in passm.FAMILY_BY_ID:
            fam_q = ""
        # ?pass_id= shows one pass with every linked claim; the full page lists the newest few per pass.
        pid_q = (query.get("pass_id") or [""])[0].strip().lower()
        if not any(p.id == pid_q for p in passm.ALL_PASSES):
            pid_q = ""
        conn = self._conn()
        try:
            atlas = self.pass_atlas(conn, family="" if pid_q else fam_q, pass_id=pid_q, max_claims_per_pass=PASS_LIST)
        finally:
            conn.close()
        active_fam = passm.FAMILY_BY_ID.get(fam_q) if fam_q else None

        stats = ui.stat_cards([
            {"label": "Compiler Backends", "value": atlas["family_count"], "sub": "MSVC · Xenon · MWCC · IDO · agbcc · GCC/LLVM", "tone": "accent"},
            {"label": "Indexed Passes", "value": atlas["pass_count"], "sub": f'of {atlas["total_passes"]} total passes', "tone": "warn"},
            {"label": "Linked ODL Claims", "value": atlas["linked_claims"], "sub": f'{atlas["total_linked_claims"]} total cross-linked claims', "tone": "good", "href": "/catalog"},
            {"label": "c2.dll MS-PDB Anchors", "value": "10,326", "sub": "Deep MSVC PDB pass links", "href": "/c2-passes"},
        ])

        fam_chips = [
            f'<a class="chip{" active" if not fam_q else ""}" href="/passes">All Backends <span class="num">{atlas["total_passes"]}</span></a>'
        ]
        for fm in atlas["families"]:
            act = " active" if fm["id"] == fam_q else ""
            fam_chips.append(
                f'<a class="chip{act}" href="/passes?family={ui.esc(fm["id"])}">{ui.esc(fm["short_name"])} '
                f'<span class="num">{fm["pass_count"]}p · {fm["linked_claims"]}c</span></a>'
            )

        jump_chips = f'<a class="chip" href="/passes">&larr; All {atlas["total_passes"]} passes</a>' if pid_q else "".join(
            f'<a class="chip" href="#{ui.esc(p["id"])}">{ui.esc(p["family_short"])}: {ui.esc(p["stage"])} '
            f'<span class="num">{p["claim_count"]}</span></a>'
            for p in atlas["passes"]
        )

        pass_cards = []
        for p in atlas["passes"]:
            fam = passm.FAMILY_BY_ID[p["family"]]
            u_pills = _unit_pills(p["units"])
            f_pills = "".join(f'<span class="pill mono">{ui.esc(fl)}</span>' for fl in p["flags"])
            s_pills = _function_pills(p["anchor_symbols"])
            if p["claims"]:
                cl_rows = []
                for cl in p["claims"]:
                    ver_b = ' <span class="pill cert">VERIFIED</span>' if cl["verified"] else ""
                    cl_rows.append(
                        f'<a class="c2-claim" href="{ui.esc(cl["href"])}">'
                        f'<span class="mono"><strong>{ui.esc(cl["id"])}</strong></span>'
                        f'<span class="c2-claim-title">{ui.esc(cl["title"])}</span>'
                        f'<span class="c2-claim-meta"><span class="pill">{ui.esc(cl["isa_pack"])}</span>{ver_b}</span>'
                        '</a>'
                    )
                claims_html = f'<div class="c2-claims">{"".join(cl_rows)}</div>'
                if p["claim_count"] > len(p["claims"]):
                    claims_html += (
                        f'<div class="small list-more">Newest {len(p["claims"])} of {p["claim_count"]:,} shown. '
                        f'<a href="/passes?pass_id={ui.esc(p["id"])}">All {p["claim_count"]:,} claims for this pass &rarr;</a></div>'
                    )
            else:
                tpl_q = urllib.parse.quote(fam.default_tpl) if fam.default_tpl else ""
                claims_html = f'<div class="small muted">No claims linked to this pass yet. <a href="/new?tpl={tpl_q}">+ Submit a clean-room probe</a></div>'

            ct_cls = "ok" if p["claim_count"] > 0 else ""
            anchor_row = (
                f'<div class="c2-meta-row"><span class="c2-k">{REFERENCE_FUNCTIONS}</span><div class="c2-syms">{s_pills}</div></div>'
                if s_pills else ""
            ) + _stand_in_row(p["stand_ins"])
            flags_row = (
                f'<div class="c2-meta-row"><span class="c2-k">Key Flags</span><div class="c2-syms">{f_pills}</div></div>'
                if f_pills else ""
            )
            pass_cards.append(
                f'<article class="card c2-pass" id="{ui.esc(p["id"])}">'
                f'<header><h2>{ui.esc(p["title"])}</h2>'
                f'<span class="c2-hit-tags">'
                f'<a class="pill" href="/passes?family={ui.esc(p["family"])}">{ui.esc(p["family_short"])}</a>'
                f'<span class="pill sec">{ui.esc(p["stage"])}</span>'
                f'<span class="pill {ct_cls}">{p["claim_count"]} claims</span>'
                '</span></header>'
                '<div class="body">'
                f'<p>{_code_spans(p["summary"])}</p>'
                f'<div class="small muted">Applies to: {_code_spans(p["eras"])}</div>'
                f'<div class="c2-meta-row"><span class="c2-k">{"c2.dll Units (.obj)" if p["family"] == "msvc" else "Backend Passes"}</span><div class="c2-syms">{u_pills}</div></div>'
                f'{flags_row}{anchor_row}'
                f'<div class="c2-meta-row"><span class="c2-k">Linked ODL Claims</span>{claims_html}</div>'
                '</div></article>'
            )

        title_h1 = f"{active_fam.name} — Pass Atlas" if active_fam else "Multi-Compiler Backend Pass Atlas"
        sub_txt = (
            _code_spans(active_fam.subtitle)
            if active_fam
            else "Why did your compiler emit that instruction? Explore 37 optimization &amp; lowering passes across MSVC <code class=\"mono\">c2.dll</code>, Xbox 360 Xenon, CodeWarrior PPC (<code class=\"mono\">mwcc</code>), SGI IDO MIPS, GBA <code class=\"mono\">agbcc</code>, and modern GCC/LLVM — cross-linked directly to verified ODL probes."
        )
        json_href = f"/api/v1/passes?family={ui.esc(fam_q)}" if fam_q else "/api/v1/passes"
        body = (
            f'<div class="head"><div><h1>{ui.esc(title_h1)}</h1>'
            f'<div class="sub">{sub_txt}</div></div>'
            '<div class="side">'
            '<a class="btn sm" href="/c2-passes">c2.dll PDB View</a>'
            '<a class="btn sm" href="/playground">Playground &rarr;</a>'
            f'<a class="btn sm" href="{json_href}">JSON</a>'
            '</div></div>'
            f'{stats}'
            f'<div class="chips" role="navigation" aria-label="Filter by compiler backend">{"".join(fam_chips)}</div>'
            '<div class="notice"><strong>Clean-room pass atlas:</strong> every pass entry documents public compiler architecture, flag behavior, open-source RTL/GIMPLE/LLVM passes, or public MS-PDB symbols — zero proprietary source code or retail disassembly.</div>'
            f'<div class="chips" role="navigation" aria-label="Jump to compiler pass">{jump_chips}</div>'
            f'<div class="c2-pass-list">{"".join(pass_cards)}</div>'
        )
        return self._page("Compiler Pass Atlas", body, "passes", theme, density, user=user)

    def enrich_playground_job(self, conn, job: dict[str, Any]) -> dict[str, Any]:
        """Attach aligned A-vs-B diff, ISA symptom analysis, matching verified claims, and c2.dll passes."""
        out = dict(job)
        res = job.get("result")
        if job.get("status") != "done" or not isinstance(res, dict) or not res.get("ok"):
            return out
        a_insns = list(res.get("a_instructions") or [])
        b_insns = list(res.get("b_instructions") or [])
        isa_id = str(job.get("isa_pack") or "base")
        tc = str(job.get("toolchain") or "")
        out["diff"] = pgm.align_asm_diff(a_insns, b_insns)
        out["suggested_expect"] = pgm.suggest_assertions(a_insns, b_insns)
        ana = pgm.analyze_playground_asm(isa_id, a_insns, b_insns)
        out["analysis"] = ana

        rel_claims: list[dict[str, Any]] = []
        if ana["symptoms"] or ana["patterns"]:
            try:
                hits = store.find_fix(conn, {
                    "isa": isa_id,
                    "toolchain": tc,
                    "symptoms": ana["symptoms"],
                    "patterns": ana["patterns"],
                    "limit": 5,
                })
                for h in hits:
                    mc = h.get("latest_machine_check")
                    rel_claims.append({
                        "id": h["id"],
                        "title": h["title"],
                        "fix": h.get("fix", ""),
                        "isa_pack": h.get("isa_pack", ""),
                        "verified": bool(mc and mc.get("agrees")),
                    })
            except Exception:
                pass
        out["related_claims"] = rel_claims

        pr = job.get("probe") or {}
        synth_claim = {
            "isa_pack": isa_id,
            "sections": [tc],
            "symptoms": ana["symptoms"],
            "patterns": ana["patterns"],
            "title": " ".join([
                str(pr.get("flags") or ""),
                str(pr.get("flags_b") or ""),
                " ".join(a_insns[:16]),
                " ".join(b_insns[:16]),
            ]),
            "fix": "",
            "body": "",
        }
        out["c2_passes"] = c2pm.match_claim_passes(synth_claim, max_passes=2)
        out["compiler_passes"] = passm.match_claim_passes(synth_claim, max_passes=2)
        return out

    def render_playground(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            live_n = store.online_compiler_count(conn)
        finally:
            conn.close()
        pill_txt = f"AIR-GAPPED · {live_n} LIVE COMPILERS" if live_n else "AIR-GAPPED SANDBOX"
        body = (
            '<div class="head"><div><h1>Clean-Room A/B Compiler Playground &amp; Matrix</h1>'
            '<div class="sub">Run side-by-side A/B experiments, sweep flags with the <strong>Flag Bisector</strong>, or fingerprint codegen across compiler generations on our air-gapped Pi 5 farm — then promote proven rules into verified ODL claims.</div></div>'
            '<div class="side">'
            '<a class="btn sm" href="/workers">Workers &rarr;</a>'
            '<a class="btn sm" href="/passes">Pass Atlas</a>'
            '<a class="btn sm" href="/c2-passes">c2.dll Passes</a>'
            '</div></div>'
            '<section id="odl-pg-app">'
            '<div class="zero-leak-bar">'
            '<span><strong>Air-gapped sandbox execution:</strong> snippets compile strictly inside <code class="mono">network_mode: none</code> containers (allowlisted headers &amp; flags only, 4 KB cap, zero secrets or host access). Never paste game code or retail disassembly.</span>'
            f'<span class="pill ok">{ui.esc(pill_txt)}</span>'
            '</div>'
            '<div class="pg-mode-tabs" role="tablist" aria-label="Playground mode">'
            '<button type="button" id="pg-tab-ab" class="pg-tab" role="tab" aria-selected="true" data-pg-mode="ab">A vs B Diff</button>'
            '<button type="button" id="pg-tab-matrix" class="pg-tab" role="tab" aria-selected="false" data-pg-mode="matrix">Multi-Compiler Matrix</button>'
            '<button type="button" id="pg-tab-bisect" class="pg-tab" role="tab" aria-selected="false" data-pg-mode="bisect">Zero-Leak Flag Bisector</button>'
            '</div>'
            '<div id="pg-ab-panel" class="card"><header><h2>Quick-Start Compiler Presets</h2><span class="small muted">' + str(len(pgm.PLAYGROUND_PRESETS)) + ' verified clean-room A/B templates</span></header><div class="body">'
            '<div id="pg-presets" class="pg-presets"><span class="small muted">Loading presets...</span></div>'
            '<div class="pg-toolbar">'
            '<label class="fld pg-tc-fld">Toolchain<select id="pg-toolchain"></select></label>'
            '<label class="fld pg-sym-fld">Exported Symbol<input type="text" id="pg-symbol" value="probe_fn" maxlength="128"></label>'
            '<label class="fld">Lang<select id="pg-lang"><option value="">Auto</option><option value="cpp">C++</option><option value="c">C</option></select></label>'
            '<button type="button" id="pg-run" class="btn primary">&#9654; Compile A vs B</button>'
            '</div>'
            '<div class="pg-editors">'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">SIDE A</strong><span class="small muted mono">Ctrl+Enter to compile</span></div>'
            '<input type="text" id="pg-flags-a" aria-label="Compiler flags, side A" placeholder="/O2 /GS- /GR /fp:fast" maxlength="256">'
            '<textarea id="pg-src-a" class="pg-code-in" aria-label="Source, side A" spellcheck="false" autocomplete="off" placeholder="Enter clean-room Side A C/C++ snippet..."></textarea>'
            '</div>'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">SIDE B</strong><label class="chk small"><input type="checkbox" id="pg-same-src"> Same source as Side A</label></div>'
            '<input type="text" id="pg-flags-b" aria-label="Compiler flags, side B" placeholder="Flags B (defaults to Flags A)" maxlength="256">'
            '<textarea id="pg-src-b" class="pg-code-in" aria-label="Source, side B" spellcheck="false" autocomplete="off" placeholder="Leave blank to reuse Side A source, or enter Side B C/C++..."></textarea>'
            '</div>'
            '</div>'
            '<div class="small muted mono" id="pg-status">Ready — pick a preset or edit A/B code and press Compile A vs B.</div>'
            '</div></div>'
            '<div id="pg-matrix-panel" class="card" hidden><header><h2>Compiler Matrix &amp; Flag Bisector</h2><span class="small muted">Run one snippet across 2–8 compilers or flag sets &amp; locate exact codegen boundaries</span></header><div class="body">'
            '<div id="pg-mx-presets" class="pg-presets"><span class="small muted">Loading matrix presets...</span></div>'
            '<div class="pg-toolbar">'
            '<label class="fld pg-tc-fld">Matrix Label<input type="text" id="pg-mx-title" placeholder="MSVC x86 Timeline / Flag Sweep" maxlength="120"></label>'
            '<label class="fld pg-sym-fld">Exported Symbol<input type="text" id="pg-mx-symbol" value="probe_fn" maxlength="128"></label>'
            '<label class="fld">Lang<select id="pg-mx-lang"><option value="">Auto</option><option value="cpp">C++</option><option value="c">C</option></select></label>'
            '<button type="button" id="pg-mx-run" class="btn primary">&#9654; Run Matrix / Bisect</button>'
            '</div>'
            '<div class="pg-mx-split">'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">SHARED CLEAN-ROOM SOURCE</strong><span class="small muted mono">Ctrl+Enter to run matrix</span></div>'
            '<textarea id="pg-mx-src" aria-label="Source to compile across the matrix" class="pg-code-in" spellcheck="false" autocomplete="off" placeholder="Enter one clean-room C/C++ snippet to fingerprint across compilers or flags..."></textarea>'
            '</div>'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">MATRIX CELLS (2–8)</strong><button type="button" id="pg-mx-add" class="btn sm">+ Add cell</button></div>'
            '<div id="pg-mx-cells" class="pg-mx-cells"></div>'
            '</div>'
            '</div>'
            '<details class="fold pg-fp-box"><summary class="mono small">Zero-Leak Local Target Fingerprinter (optional — 100% browser-local, 0 bytes uploaded)</summary>'
            '<p class="small muted">Paste local target assembly lines below to rank which Matrix compiler &amp; flags match closest — computed strictly inside your browser tab (never sent to the server).</p>'
            '<textarea id="pg-mx-target" aria-label="Target assembly to score against (stays in your browser)" class="pg-code-in pg-fp-in" spellcheck="false" autocomplete="off" placeholder="Optional: paste target assembly lines here to score every Matrix cell strictly locally (0 bytes uploaded)..."></textarea>'
            '</details>'
            '<div class="small muted mono" id="pg-mx-status">Pick a compiler timeline or flag-bisector preset above and press Run Matrix / Bisect.</div>'
            '</div></div>'
            '<div id="pg-bisect-panel" class="card" hidden><header><h2>Automated Zero-Leak Flag Bisector</h2>'
            '<span class="pill ok">100% BROWSER-LOCAL SCORING · 0 TARGET ASM BYTES UPLOADED</span></header><div class="body">'
            '<div class="pg-toolbar">'
            '<label class="fld pg-tc-fld">Toolchain<select id="pg-bi-toolchain"></select></label>'
            '<label class="fld pg-sym-fld">Exported Symbol<input type="text" id="pg-bi-symbol" value="probe_fn" maxlength="128"></label>'
            '<label class="fld">Lang<select id="pg-bi-lang"><option value="">Auto</option><option value="cpp">C++</option><option value="c">C</option></select></label>'
            '<label class="fld">Rounds<select id="pg-bi-rounds"><option value="2">2</option><option value="3" selected>3</option><option value="4">4</option><option value="5">5</option></select></label>'
            '<button type="button" id="pg-bi-run" class="btn primary">&#9654; Bisect Flags</button>'
            '<button type="button" id="pg-bi-stop" class="btn" hidden>Stop</button>'
            '</div>'
            '<div class="pg-toolbar">'
            '<label class="fld pg-tc-fld">Starting Flags<input type="text" id="pg-bi-base-flags" placeholder="/O2 /GS- /GR /fp:precise" maxlength="256"></label>'
            '<label class="fld pg-sym-fld">Extra Toggles (optional)<input type="text" id="pg-bi-extra" placeholder="e.g. -ffast-math, /Ob1|/Ob2" maxlength="256"></label>'
            '</div>'
            '<div class="pg-mx-split">'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">CLEAN-ROOM SOURCE (SENT TO FARM)</strong><span class="small muted mono">Ctrl+Enter to bisect</span></div>'
            '<textarea id="pg-bi-src" aria-label="Source to compile for the flag search" class="pg-code-in" spellcheck="false" autocomplete="off" placeholder="Enter clean-room C/C++ function to compile across candidate flag vectors...">extern "C" float probe_fn(float a, float b, float c) {\n    return (a * b) + (a * c);\n}\n</textarea>'
            '</div>'
            '<div class="pg-side">'
            '<div class="pg-side-head"><strong class="mono small">LOCAL TARGET ASM (NEVER UPLOADED)</strong><span class="pill sec">LOCAL ONLY</span></div>'
            '<textarea id="pg-bi-target" aria-label="Target assembly for the flag search (stays in your browser)" class="pg-code-in" spellcheck="false" autocomplete="off" placeholder="Paste target assembly lines here. Scored 100% inside your browser tab — zero bytes ever leave your machine."></textarea>'
            '</div>'
            '</div>'
            '<div class="small muted mono" id="pg-bi-status">Paste clean-room source + local target ASM, pick a toolchain, and press Bisect Flags (or run via CLI: odl bisect).</div>'
            '</div></div>'
            '<div id="pg-output" class="pg-output">'
            '<div class="card"><div class="body small muted">Pick any compiler preset above (MSVC 2003–2012, MWCC PPC, Xbox 360, SGI IDO 5.3, ARM, AArch64, MIPS, SH-4, M68k, MinGW, GCC/Clang) or switch to <strong>Multi-Compiler Matrix &amp; Flag Bisector</strong> to pinpoint exact compiler/flag divergence boundaries live.</div></div>'
            '</div>'
            '</section>'
        )
        return self._page("Playground", body, "playground", theme, density, user=user, extra_scripts=("playground.js",))

    def render_roadmaps(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        conn = self._conn()
        try:
            rms = store.list_roadmaps(conn)
        finally:
            conn.close()
        cards = []
        for rm in rms:
            open_n = max(0, (rm["total_targets"] or 0) - (rm["matched_targets"] or 0))
            bar = ui.split_bar(open_n, rm["matched_targets"] or 0)
            cards.append(
                f'<div class="card"><header><h3><a href="/roadmap/{ui.esc(rm["id"])}">{ui.esc(rm["id"])}: {ui.esc(rm["title"])}</a></h3>'
                f'<span class="pill">{ui.esc(rm["status"])}</span></header><div class="body">'
                f'<p class="small muted">{rm["matched_targets"]} / {rm["total_targets"]} targets matched ({rm["progress_pct"]}%) · owner {ui.esc(rm["owner"])} · {ui.uk_date(rm["updated_at"])}</p>'
                f'{bar}</div></div>'
            )
        new_btn = '<a class="btn primary sm" href="/roadmaps/new">+ New roadmap</a>' if user else ""
        head = (
            '<div class="head"><div><h1>Roadmaps</h1>'
            '<div class="sub">Human-authored subsystem specs, Suggested.h interface headers, and live matched-byte progress.</div></div>'
            f'<div class="side">{new_btn}</div></div>'
        )
        empty = '<div class="card"><div class="body muted">No roadmaps created yet. Sign in to create one or post via <code class="mono">POST /api/v1/create_roadmap</code>.</div></div>'
        return self._page("Roadmaps", head + ('<div class="stack">' + "".join(cards) + '</div>' if cards else empty), "roadmaps", theme, density, user=user)

    def render_new_roadmap(
        self,
        theme: str,
        density: str,
        *,
        user: dict[str, Any],
        vals: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
    ) -> bytes:
        v = vals or {}
        st = v.get("status") or "active"
        st_opts = "".join(
            f'<option value="{s}"' + (" selected" if s == st else "") + f'>{s}</option>'
            for s in ("active", "draft")
        )
        body = (
            '<div class="head"><div><h1>New Subsystem Roadmap</h1>'
            '<div class="sub">Define a milestone spec, clean-room Suggested.h header, and target function list.</div></div></div>'
            '<div class="card"><div class="body">'
            f'<form class="f" method="post" action="/roadmaps/new"><input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
            f'<label class="fld">Title<input type="text" name="title" required maxlength="200" value="{ui.esc(v.get("title", ""))}" placeholder="e.g. Spore Graphics RenderWare Core"></label>'
            '<div class="row2">'
            f'<label class="fld">Section slug (optional)<input type="text" name="section" value="{ui.esc(v.get("section", ""))}" placeholder="spore or mw/havok"></label>'
            f'<label class="fld">Status<select name="status">{st_opts}</select></label>'
            '</div>'
            f'<label class="fld">Specification (clean-room prose)<textarea name="spec_md" placeholder="Subsystem goals, ABI constraints, invariants...">{ui.esc(v.get("spec_md", ""))}</textarea></label>'
            f'<label class="fld">Suggested.h (clean-room interface declarations)<textarea class="code" name="suggested_header" placeholder="struct Foo {{ ... }};">{ui.esc(v.get("suggested_header", ""))}</textarea></label>'
            f'<label class="fld">Targets (one per line: target [size_bytes])<textarea class="code" name="targets" placeholder="0x00401230 256&#10;unit:RenderWare/rwcore.obj::RwInit 128">{ui.esc(v.get("targets", ""))}</textarea></label>'
            '<div><button type="submit" class="btn primary">Create roadmap</button> <a class="btn" href="/roadmaps">Cancel</a></div>'
            '</form></div></div>'
        )
        return self._page("New roadmap", body, "roadmaps", theme, density, user=user, notice=notice)

    def render_roadmap(self, rid: str, theme: str, density: str, *, user: dict[str, Any] | None = None) -> tuple[int, bytes]:
        conn = self._conn()
        try:
            rm = store.get_roadmap(conn, rid)
        except store.StoreError as e:
            return e.status, self._page("Roadmap not found", self._not_found_html("Roadmap not found", e.message, q=str(rid)[:80]), "roadmaps", theme, density, user=user)
        finally:
            conn.close()
        open_n = max(0, (rm["total_targets"] or 0) - (rm["matched_targets"] or 0))
        hdr = f'<div class="card"><header><h2>Suggested.h</h2></header><div class="body"><pre><code class="lang-cpp">{ui.esc(rm["suggested_header"])}</code></pre></div></div>' if rm["suggested_header"] else ""
        trows = "".join(
            f"<tr><td class='mono'><a href='/fn/{ui.esc(urllib.parse.quote(t['target'], safe=':'))}'>{ui.esc(t['target'])}</a></td>"
            f"<td class='r num'>{t['size']:,} B</td><td><span class='pill'>{ui.esc(t['state'])}</span></td></tr>"
            for t in rm["targets"]
        )
        body = (
            f'<div class="head"><div><h1>{ui.esc(rm["id"])}: {ui.esc(rm["title"])}</h1>'
            f'<div class="sub">{rm["matched_targets"]}/{rm["total_targets"]} matched ({rm["progress_pct"]}%) · owner {ui.esc(rm["owner"])} · {ui.uk_date(rm["updated_at"])}</div></div></div>'
            f'<div class="stack"><div class="card"><div class="body">{ui.split_bar(open_n, rm["matched_targets"] or 0)}<p>{ui.esc(rm["spec_md"])}</p></div></div>{hdr}'
            f'<div class="card"><header><h2>Targets</h2></header><div class="body"><div class="tablewrap"><table class="grid" data-sort><thead><tr><th>Target</th><th class="r" data-kind="num">Size</th><th>State</th></tr></thead><tbody>{trows or "<tr><td colspan=3 class=muted>No targets listed yet.</td></tr>"}</tbody></table></div></div></div></div>'
        )
        return 200, self._page(rm["id"], body, "roadmaps", theme, density, user=user, highlight=True)

    def render_fn(
        self,
        target: str,
        theme: str,
        density: str,
        *,
        project: str = "",
        user: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
    ) -> tuple[int, bytes]:
        conn = self._conn()
        try:
            return self._render_fn(conn, target, theme, density, project=project, user=user, notice=notice)
        finally:
            conn.close()

    def _render_fn(self, conn, target: str, theme: str, density: str, *, project: str, user: dict[str, Any] | None,
                   notice: tuple[str, str] | None) -> tuple[int, bytes]:
        try:
            b = briefm.brief_one(conn, self.facts_path or None, self.profile, target, project=project, rank=self.ranked_for_brief)
        except store.StoreError as e:
            return e.status, self._page("Invalid target", f'<div class="card"><div class="body">{ui.esc(e.message)}</div></div>', "catalog", theme, density, user=user, notice=notice, conn=conn)

        t_url = urllib.parse.quote(b["target"], safe=":")
        hist = b.get("history") or {}
        tried_list = hist.get("tried") or []
        match_list = hist.get("match_records") or []
        ident = b.get("identity") or {}
        bld = b.get("build") or {}
        fproj = b.get("facts_project") or project

        prov_card = ""
        if ident.get("name"):
            tier = ident.get("tier") or "high"
            tier_cls = "ok" if tier == "high" else "warn"
            tc = bld.get("toolchain") or ""
            unit = bld.get("unit") or ""
            flags_str = ", ".join(str(x) for x in (bld.get("flags") or []) if x) or "—"
            prov_src = (ident.get("provenance") or {}).get("source") or ""
            pq = f"project={urllib.parse.quote(fproj)}&" if fproj else ""
            unit_link = f'<a class="mono" href="/facts?{pq}unit={ui.esc(urllib.parse.quote(unit))}">{ui.esc(unit)}</a>' if unit else "—"
            tc_link = f'<a class="pill sec" href="/catalog?section={ui.esc(urllib.parse.quote(tc))}">{ui.esc(tc)}</a>' if tc else "—"
            _, twin_disp = factsm.normalize_twin_key(ident["name"])
            twin_btn = (
                f'<a class="btn sm" href="/facts/twins?q={ui.esc(urllib.parse.quote(twin_disp))}&amp;min=1">Find Cross-Project Twins &rarr;</a>'
                if twin_disp else ""
            )
            prov_card = (
                '<div class="card"><header><h2>Symbol Provenance &amp; Compiler Routing</h2>'
                f'<div class="side">{twin_btn}<span class="pill {tier_cls}">tier: {ui.esc(tier)}</span></div></header><div class="body">'
                '<div class="prov-grid">'
                f'<div><div class="pk">Symbol</div><div class="pv mono"><strong>{ui.esc(ident["name"])}</strong></div></div>'
                f'<div><div class="pk">Module / Unit</div><div class="pv">{unit_link}</div></div>'
                f'<div><div class="pk">Routed Compiler</div><div class="pv">{tc_link}</div></div>'
                f'<div><div class="pk">Build Flags</div><div class="pv mono">{ui.esc(flags_str)}</div></div>'
                f'<div><div class="pk">Source Map</div><div class="pv small muted">{ui.esc(prov_src or "facts.sqlite3")}</div></div>'
                f'<div><div class="pk">Citation</div><div class="pv mono small">{ui.esc(ident.get("cite") or "—")}</div></div>'
                '</div></div></div>'
            )
        elif ident.get("inside"):
            ins = ident["inside"]
            ins_q = f"?project={urllib.parse.quote(ins['project'])}"
            prov_card = (
                f'<div class="notice warn">{ui.esc(ident["note"])} — '
                f'<a class="mono" href="/fn/{ui.esc(ins["target"])}{ui.esc(ins_q)}">Open {ui.esc(ins["address"])}</a></div>'
            )
        prov_card += self._other_matches_html(ident)

        rm_card = ""
        if b.get("roadmaps"):
            rrows = "".join(
                f"<tr><td class='mono'><a href='/roadmap/{ui.esc(r['id'])}'><strong>{ui.esc(r['id'])}</strong></a></td>"
                f"<td><a href='/roadmap/{ui.esc(r['id'])}'>{ui.esc(r['title'])}</a></td>"
                f"<td><span class='pill'>{ui.esc(r['target_state'])}</span></td></tr>"
                for r in b["roadmaps"]
            )
            rm_card = (
                '<div class="card"><header><h2>Covering Roadmaps</h2></header><div class="body"><div class="tablewrap">'
                f'<table class="grid"><thead><tr><th>ID</th><th>Roadmap</th><th>State</th></tr></thead><tbody>{rrows}</tbody></table>'
                '</div></div></div>'
            )

        tried_rows = "".join(
            f"<tr><td class='mono'>{ui.esc(t['by'])}</td><td>{ui.esc(t['what_tried'])}"
            + (f"<div class='small muted'>Still differs: {ui.esc(t['still_differs'])}</div>" if t.get("still_differs") else "")
            + (f"<div class='small muted'>Suspected: {ui.esc(t['suspected_cause'])}</div>" if t.get("suspected_cause") else "")
            + f"</td><td class='r small muted'>{ui.uk_date(t['created_at'])}</td></tr>"
            for t in tried_list
        )
        match_rows = "".join(
            f"<tr><td><span class='pill ok'>{ui.esc(m['verdict'])}</span></td><td>{ui.esc(m['technique'])}"
            + (f"<div class='small muted'>{ui.esc(m['note'])}</div>" if m.get("note") else "")
            + f"</td><td class='r small muted'>{ui.uk_date(m['created_at'])}</td></tr>"
            for m in match_list
        )

        sidebar = ""
        if user:
            csrf_in = f'<input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
            sidebar = (
                '<div class="card"><header><h3>Record Dead-End (Words Only)</h3></header><div class="body">'
                f'<form class="f" method="post" action="/fn/{ui.esc(t_url)}/tried">{csrf_in}'
                '<label class="fld">What you tried (prose only, no ASM/code)<textarea name="what_tried" required placeholder="Tried reordering local declarations and hoisting loop invariant..."></textarea></label>'
                '<label class="fld">What still differs<input type="text" name="still_differs" placeholder="One extra spill around the inner call"></label>'
                '<label class="fld">Suspected cause<input type="text" name="suspected_cause" placeholder="Inlined destructor EH state"></label>'
                '<button type="submit" class="btn">Save tried note</button></form></div></div>'
                '<div class="card"><header><h3>Record Match</h3></header><div class="body">'
                f'<form class="f" method="post" action="/fn/{ui.esc(t_url)}/match">{csrf_in}'
                '<label class="fld">Technique that matched<input type="text" name="technique" required maxlength="300" placeholder="Matched by declaring local struct before branch"></label>'
                '<label class="fld">Verdict<select name="verdict"><option value="MATCH">MATCH</option><option value="verified">verified</option><option value="submitted">submitted</option><option value="difftest-pass">difftest-pass</option></select></label>'
                '<label class="fld">Claims used (CSV, optional)<input type="text" name="claims" placeholder="L0001, L0004"></label>'
                '<label class="fld">Note (optional)<input type="text" name="note" placeholder="Additional clean-room context"></label>'
                '<button type="submit" class="btn primary">Record match</button></form></div></div>'
            )
        else:
            sidebar = '<div class="card"><div class="body"><p class="small muted">Sign in to record dead-end notes or match records for this function.</p><a class="btn primary sm" href="/login">Sign in</a></div></div>'

        fn_sub = ident.get("name") or f"Profile {b['profile']} · ISA {b['isa']}"
        body = (
            f'<div class="head"><div><h1>Briefing: <span class="mono">{ui.esc(b["target"])}</span></h1>'
            f'<div class="sub">{ui.esc(fn_sub)}</div></div></div>'
            '<div class="split"><div class="stack">'
            + prov_card
            + rm_card
            + '<div class="card"><header><h2>Recorded Matches</h2></header><div class="body"><div class="tablewrap">'
            f'<table class="grid"><thead><tr><th>Verdict</th><th>Technique</th><th class="r">Date</th></tr></thead><tbody>{match_rows or "<tr><td colspan=3 class=muted>No match records yet.</td></tr>"}</tbody></table>'
            '</div></div></div>'
            '<div class="card"><header><h2>Prior Dead-End Notes (Tried)</h2></header><div class="body"><div class="tablewrap">'
            f'<table class="grid"><thead><tr><th>By</th><th>Notes</th><th class="r">Date</th></tr></thead><tbody>{tried_rows or "<tr><td colspan=3 class=muted>No dead-end notes yet.</td></tr>"}</tbody></table>'
            '</div></div></div>'
            f'<div class="card"><div class="body"><details class="fold"><summary>Full agent briefing JSON</summary><pre>{ui.esc(json.dumps(b, indent=2))}</pre></details></div></div>'
            f'</div><div class="stack">{sidebar}</div></div>'
        )
        return 200, self._page(b["target"], body, "catalog", theme, density, user=user, notice=notice, conn=conn)

    def render_facts(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        proj_q = (query.get("project") or [""])[0].strip().lower()
        ov = factsm.summary(self.facts_path, project=proj_q) if self.facts_path else None
        if ov is None and proj_q:
            proj_q = ""
            ov = factsm.summary(self.facts_path) if self.facts_path else None
        if ov is None:
            body = (
                '<div class="head"><div><h1>Symbol &amp; Module Facts Explorer</h1>'
                '<div class="sub">Read-only address, symbol, module, and compiler-routing database.</div></div></div>'
                '<div class="card"><div class="body">'
                '<p>No read-only <code class="mono">facts.sqlite3</code> is currently mounted on this instance.</p>'
                '<p class="small muted">Generate one locally with <code class="mono">python -m odl import-facts --format spore-repo --input path/to/spore-decomp --out facts.sqlite3</code> and pass <code class="mono">--facts facts.sqlite3</code> (or a directory of per-project <code class="mono">*.sqlite3</code> files) to <code class="mono">odl serve</code>.</p>'
                '</div></div>'
            )
            return self._page("Symbols", body, "facts", theme, density, user=user)

        q_str = (query.get("q") or [""])[0].strip()
        unit_q = (query.get("unit") or [""])[0].strip()
        type_q = (query.get("type") or [""])[0].strip()
        meta = ov["meta"]
        cnts = ov["counts"]
        all_projs = ov.get("projects") or []
        multi = len(all_projs) > 1
        pq_prefix = f"project={urllib.parse.quote(proj_q)}&" if proj_q else ""

        proj_chips_html = ""
        if multi:
            tot_all = sum(d["functions"] for d in all_projs)
            chips = [f'<a class="chip" href="/facts"{" aria-current=\"true\"" if not proj_q else ""}>All Projects <span class="num">{tot_all:,}</span></a>']
            for d in all_projs:
                cur = ' aria-current="true"' if proj_q == d["project"] else ""
                chips.append(f'<a class="chip" href="/facts?project={ui.esc(d["project"])}"{cur}>{ui.esc(d["title"])} <span class="num">{d["functions"]:,}</span></a>')
            proj_chips_html = f'<div class="chips" role="navigation" aria-label="Symbol project filter">{"".join(chips)}</div>'

        kpis = ui.stat_cards([
            {"label": "Mapped functions", "value": cnts["functions"], "sub": "Address -> symbol & compiler", "tone": "accent"},
            {"label": "Modules / Units", "value": cnts["units"], "sub": "Compiler toolchain routing", "tone": "good"},
            {"label": "Named globals", "value": cnts["globals"], "sub": "Data & static tables", "tone": "warn"},
            {"label": "Type layouts", "value": cnts["types"], "sub": "Structs & base classes"},
        ])

        reset_href = f"/facts?project={ui.esc(proj_q)}" if proj_q else "/facts"
        search_card = (
            '<div class="card"><header><h2>Search Symbols, Addresses, Modules &amp; Globals</h2>'
            f'<span class="pill ok">read-only · {ui.esc(meta.get("source", "facts.sqlite3"))}</span></header><div class="body">'
            '<form class="search-bar" method="get" action="/facts">'
            + (f'<input type="hidden" name="project" value="{ui.esc(proj_q)}">' if proj_q else "")
            + f'<input type="search" name="q" aria-label="Search symbols by name or address" value="{ui.esc(q_str)}" placeholder="Search symbol name (NiObject, DatabasePackedFile, hkWorld) or exact address (0x0107d740)...">'
            '<button type="submit" class="btn primary">Lookup</button>'
            + (f' <a class="btn" href="{reset_href}">Reset</a>' if (q_str or unit_q or type_q) else "")
            + '</form>'
            + (f'<p class="small muted">Credit: {ui.esc(meta.get("credit", ""))} · Strictly read-only metadata (zero source code or binary bytes).</p>' if meta.get("credit") else "")
            + '</div></div>'
        )

        detail_html = ""
        if unit_q:
            try:
                ures = factsm.lookup_unit(self.facts_path, unit_q, limit=250, project=proj_q)
                ud = ures["unit"]
                uproj = ures.get("project") or proj_q
                fn_q = f"?project={urllib.parse.quote(uproj)}" if uproj else ""
                frows = "".join(
                    f"<tr><td class='mono'><a href='/fn/{ui.esc(f['target_ref'])}{fn_q}'><strong>{ui.esc(f['target_ref'])}</strong></a></td>"
                    f"<td class='mono small'>{ui.esc(f['name'])}</td>"
                    f"<td><a class='pill sec' href='/catalog?section={ui.esc(urllib.parse.quote(f['toolchain']))}'>{ui.esc(f['toolchain'])}</a></td>"
                    f"<td><span class='pill {'ok' if f['tier'] == 'high' else 'warn'}'>{ui.esc(f['tier'])}</span></td></tr>"
                    for f in ures["functions"]
                )
                detail_html = (
                    f'<div class="card"><header><h2>Module / Unit: <span class="mono">{ui.esc(ud["unit"])}</span></h2>'
                    f'<a class="pill sec" href="/catalog?section={ui.esc(urllib.parse.quote(ud.get("toolchain", "")))}">{ui.esc(ud.get("toolchain", "") or "—")}</a></header><div class="body">'
                    f'<p class="small"><strong>Flags:</strong> <code class="mono">{ui.esc(", ".join(ud.get("flags") or []) or "—")}</code> · '
                    f'<strong>Shown:</strong> {len(ures["functions"])} / {ud.get("function_count", len(ures["functions"])):,} functions</p>'
                    '<div class="tablewrap"><table class="grid" data-sort><thead><tr><th>Address</th><th>Symbol</th><th>Toolchain</th><th>Tier</th></tr></thead>'
                    f'<tbody>{frows or "<tr><td colspan=4 class=muted>No functions recorded.</td></tr>"}</tbody></table></div></div></div>'
                )
            except store.StoreError as e:
                detail_html = f'<div class="notice warn">{ui.esc(e.message)}</div>'
        elif type_q:
            try:
                tres = factsm.lookup_type(self.facts_path, type_q, project=proj_q)["type"]
                flds = "".join(f"<tr><td class='mono'>{ui.esc(str(fl.get('offset', '')))}</td><td class='mono'>{ui.esc(str(fl.get('type', '')))}</td><td class='mono'>{ui.esc(str(fl.get('name', '')))}</td></tr>" for fl in (tres.get("fields") or []))
                detail_html = (
                    f'<div class="card"><header><h2>Type: <span class="mono">{ui.esc(tres["name"])}</span></h2>'
                    f'<div class="pg-res-actions"><span class="pill">{ui.esc(tres["kind"])} · {ui.esc(tres["size"]) if tres.get("size") is not None else "?"} B</span>'
                    f'<a class="btn sm" href="/facts/types/diff?name={ui.esc(urllib.parse.quote(tres["name"]))}">Diff Across Games &rarr;</a></div></header><div class="body">'
                    f'<p class="small"><strong>Header:</strong> <span class="mono">{ui.esc(tres.get("header") or "—")}</span> · <strong>Bases:</strong> {ui.esc(", ".join(str(b) for b in (tres.get("bases") or [])) or "—")}</p>'
                    '<div class="tablewrap"><table class="grid"><thead><tr><th>Offset</th><th>Type</th><th>Field</th></tr></thead>'
                    f'<tbody>{flds or "<tr><td colspan=3 class=muted>No fields recorded.</td></tr>"}</tbody></table></div></div></div>'
                )
            except store.StoreError as e:
                hints = e.extra.get("did_you_mean") or []
                hlinks = " ".join(f'<a class="pill" href="/facts?{pq_prefix}type={ui.esc(urllib.parse.quote(h))}">{ui.esc(h)}</a>' for h in hints)
                detail_html = f'<div class="notice warn">{ui.esc(e.message)}' + (f'<div class="rev-strip">{hlinks}</div>' if hlinks else "") + '</div>'
        elif q_str:
            exact_html = ""
            if store.HEX_ADDR_RE.match(q_str):
                try:
                    fres = factsm.lookup_function(self.facts_path, q_str, project=proj_q)
                    fn = fres["function"]
                    fp_id = fres.get("project") or proj_q
                    fp_q = f"?project={urllib.parse.quote(fp_id)}" if fp_id else ""
                    fp_u = f"project={urllib.parse.quote(fp_id)}&" if fp_id else ""
                    exact_html = (
                        '<div class="verified-banner">'
                        f'<div><div class="vhead">Exact address match ({ui.esc(fp_id)}) · <a class="mono" href="/fn/{ui.esc(fn["target_ref"])}{fp_q}">{ui.esc(fn["target_ref"])}</a></div>'
                        f'<div class="small"><strong class="mono">{ui.esc(fn["name"])}</strong> · unit <a class="mono" href="/facts?{fp_u}unit={ui.esc(urllib.parse.quote(fn["unit"]))}">{ui.esc(fn["unit"])}</a> · compiler <span class="mono">{ui.esc(fn["toolchain"])}</span></div></div>'
                        f'<a class="btn primary sm" href="/fn/{ui.esc(fn["target_ref"])}{fp_q}">Open briefing</a>'
                        '</div>'
                    ) + self._other_matches_html(fres)
                except store.StoreError as e:
                    inside = e.extra.get("inside")
                    if inside:
                        ip = inside.get("project") or proj_q
                        iq = f"?project={urllib.parse.quote(ip)}" if ip else ""
                        exact_html = f'<div class="notice warn">{ui.esc(e.message)} — <a class="mono" href="/fn/{ui.esc(inside["target"])}{iq}">Open {ui.esc(inside["address"])}</a></div>' + self._other_matches_html(e.extra)
            hits = []
            err_msg = ""
            try:
                hits = factsm.search_facts(self.facts_path, q_str, limit=50, project=proj_q)
            except store.StoreError as e:
                err_msg = e.message
            hrows = []
            for h in hits:
                k = h["kind"]
                hp = h.get("project") or proj_q
                hq = f"?project={urllib.parse.quote(hp)}" if hp else ""
                hu = f"project={urllib.parse.quote(hp)}&" if hp else ""
                href = (
                    f"/fn/{urllib.parse.quote(h['ref'], safe=':')}{hq}" if k == "function"
                    else (f"/facts?{hu}unit={urllib.parse.quote(h['ref'])}" if k == "unit"
                          else (f"/facts?{hu}type={urllib.parse.quote(h['ref'])}" if k == "type" else f"/fn/{urllib.parse.quote(h['ref'], safe=':')}{hq}"))
                )
                proj_badge = f" <span class='pill sec'>{ui.esc(hp)}</span>" if (multi and hp) else ""
                hrows.append(
                    f"<tr><td><span class='pill'>{ui.esc(k)}</span>{proj_badge}</td>"
                    f"<td class='mono'><a href='{ui.esc(href)}'><strong>{ui.esc(h['ref'])}</strong></a></td>"
                    f"<td class='mono small'><a href='{ui.esc(href)}'>{ui.esc(h['name'])}</a></td>"
                    f"<td><span class='pill {'ok' if h['tier'] == 'high' else 'warn'}'>{ui.esc(h['tier'])}</span></td>"
                    f"<td class='small muted'>{ui.esc(h['source'])}</td></tr>"
                )
            detail_html = exact_html + (
                f'<div class="notice warn">{ui.esc(err_msg)}</div>' if err_msg else
                '<div class="card"><header><h2>Matching Symbols</h2>'
                f'<span class="small muted">{len(hits)} shown</span></header><div class="body"><div class="tablewrap">'
                '<table class="grid"><thead><tr><th>Kind</th><th>Ref / Address</th><th>Name</th><th>Tier</th><th>Source</th></tr></thead>'
                f'<tbody>{"".join(hrows) or "<tr><td colspan=5 class=muted>No symbols matched that search.</td></tr>"}</tbody></table></div></div></div>'
            )

        urows = []
        for u in ov["units"]:
            up = u.get("project") or proj_q
            uu = f"project={urllib.parse.quote(up)}&" if up else ""
            p_cell = f"<span class='pill'>{ui.esc(up)}</span> " if (multi and not proj_q and up) else ""
            urows.append(
                f"<tr><td class='mono'>{p_cell}<a href='/facts?{uu}unit={ui.esc(urllib.parse.quote(u['unit']))}'><strong>{ui.esc(u['unit'])}</strong></a></td>"
                f"<td><a class='pill sec' href='/catalog?section={ui.esc(urllib.parse.quote(u['toolchain']))}'>{ui.esc(u['toolchain'] or '—')}</a></td>"
                f"<td class='mono small muted'>{ui.esc(', '.join(u.get('flags') or []) or '—')}</td>"
                f"<td class='r num' data-v='{u['function_count']}'>{u['function_count']:,}</td></tr>"
            )
        units_card = (
            '<div class="card"><header><h2>Modules &amp; Compiler Routing</h2>'
            f'<span class="small muted">{len(ov["units"])} shown / {cnts["units"]:,} total</span></header><div class="body"><div class="tablewrap">'
            '<table class="grid" data-sort><thead><tr><th>Module / Unit</th><th>Routed Compiler</th><th>Build Flags</th><th class="r" data-kind="num">Functions</th></tr></thead>'
            f'<tbody>{"".join(urows) or "<tr><td colspan=4 class=muted>No module rows recorded.</td></tr>"}</tbody></table></div></div></div>'
        )
        has_c2 = proj_q == "msvc2012-c2" or any(d["project"] == "msvc2012-c2" for d in all_projs)
        side_btns = []
        if multi:
            side_btns.append('<a class="btn primary sm" href="/facts/twins">Cross-Project Twins &rarr;</a>')
            side_btns.append('<a class="btn sm" href="/facts/types/diff">Struct Layout Diff &rarr;</a>')
        if has_c2:
            side_btns.append('<a class="btn sm" href="/c2-passes">c2.dll Passes &rarr;</a>')
        c2_btn = f'<div class="side">{"".join(side_btns)}</div>' if side_btns else ""
        body = (
            '<div class="head"><div><h1>Symbol &amp; Module Explorer</h1>'
            f'<div class="sub">Read-only address maps, module boundaries, and multi-compiler routing facts.</div></div>{c2_btn}</div>'
            + proj_chips_html
            + kpis
            + '<div class="stack">' + search_card + detail_html + units_card + '</div>'
        )
        return self._page("Symbols", body, "facts", theme, density, user=user)

    @staticmethod
    def _other_matches_html(res: dict[str, Any]) -> str:
        """The other names of a folded address, and the other projects that match an address asked without a project."""
        out = ""
        count = int(res.get("names_at_address") or 0)
        if count > 1:
            names = "".join(f'<li class="mono">{ui.esc(n)}</li>' for n in res.get("other_names") or [])
            out += (f'<div class="notice small">{count:,} names share this address (identical functions are folded by the linker). '
                    f'Others include:<ul>{names}</ul></div>')
        others = res.get("other_projects") or []
        if others:
            rows = "".join(
                f'<li><a class="mono" href="/fn/{ui.esc(o["target"])}?project={ui.esc(urllib.parse.quote(o["project"]))}">{ui.esc(o["project"])}</a> '
                f'<span class="mono">{ui.esc(o["name"])}</span> · {"starts here" if o["match"] == "exact" else ui.esc(o["offset"]) + " inside it"}</li>'
                for o in others)
            out += f'<div class="notice warn small">Other projects also match this address:<ul>{rows}</ul></div>'
        return out

    def render_facts_twins(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        all_dbs = factsm.list_facts_dbs(self.facts_path) if self.facts_path else []
        if not all_dbs:
            body = (
                '<div class="head"><div><h1>Cross-Project Middleware Twin Matcher</h1>'
                '<div class="sub">Compare shared Gamebryo, Havok, Scaleform, and Bethesda symbols side-by-side across mounted projects.</div></div>'
                '<div class="side"><a class="btn sm" href="/facts">&larr; Symbols</a></div></div>'
                '<div class="card"><div class="body muted">No read-only symbol databases are currently mounted on this instance.</div></div>'
            )
            return self._page("Cross-Project Twins", body, "facts", theme, density, user=user)

        q_str = (query.get("q") or [""])[0].strip() or "NiNode"
        min_raw = (query.get("min") or [""])[0].strip()
        try:
            min_p = max(1, min(len(all_dbs), int(min_raw))) if min_raw else (2 if len(all_dbs) >= 2 else 1)
        except ValueError:
            min_p = 2 if len(all_dbs) >= 2 else 1

        preset_chips = "".join(
            f'<a class="chip" href="/facts/twins?q={ui.esc(urllib.parse.quote(p["query"]))}&amp;min={min_p}"'
            f'{" aria-current=\"true\"" if q_str.lower() == p["query"].lower() else ""}>'
            f'{ui.esc(p["label"])} <span class="num">{ui.esc(p["family"])}</span></a>'
            for p in factsm.TWIN_PRESETS
        )

        err_msg = ""
        res: dict[str, Any] | None = None
        try:
            res = factsm.find_twins(self.facts_path, q_str, min_projects=min_p, limit=50)
        except store.StoreError as e:
            err_msg = e.message

        projs = (res or {}).get("projects") or [{"project": d["project"], "title": d["title"]} for d in all_dbs]
        twins = (res or {}).get("twins") or []

        # Keep table readable: only render project columns that actually appear in results (or all if empty)
        present_pids = {pid for t in twins for pid in (t.get("projects") or {}).keys()}
        col_projs = [p for p in projs if (not present_pids or p["project"] in present_pids)]

        th_projs = "".join(f'<th>{ui.esc(p["title"])}</th>' for p in col_projs)
        rows_html = []
        for t in twins:
            pmap = t.get("projects") or {}
            cells_html = []
            for p in col_projs:
                pid = p["project"]
                hit = pmap.get(pid)
                if not hit:
                    cells_html.append('<td class="muted small">—</td>')
                    continue
                hq = f"?project={urllib.parse.quote(pid)}"
                sz_s = f" · {hit['size']}B" if hit.get("size") else ""
                ov_s = f" (+{hit['overloads'] - 1})" if int(hit.get("overloads") or 1) > 1 else ""
                tc_s = f'<div class="small"><span class="pill sec">{ui.esc(hit["toolchain"])}</span></div>' if hit.get("toolchain") else ""
                cells_html.append(
                    f'<td class="mono small"><a href="/fn/{ui.esc(hit["target_ref"])}{hq}"><strong>{ui.esc(hit["address"])}</strong></a>'
                    f'<span class="muted">{ui.esc(sz_s)}{ui.esc(ov_s)}</span>{tc_s}</td>'
                )
            rows_html.append(
                f'<tr><td class="mono"><strong>{ui.esc(t["display"])}</strong></td>'
                f'<td class="r"><span class="pill {"ok" if t["project_count"] >= 3 else "cert"}">{t["project_count"]}/{len(projs)}</span></td>'
                f'{"".join(cells_html)}</tr>'
            )

        min_sel = (
            '<label class="fld small">Min projects<select name="min">'
            + "".join(
                f'<option value="{n}"{" selected" if n == min_p else ""}>{n}+ project{"s" if n > 1 else ""}</option>'
                for n in range(1, min(len(all_dbs), 5) + 1)
            )
            + "</select></label>"
        )
        search_card = (
            '<div class="card"><header><h2>Middleware &amp; Cross-Game Twin Lookup</h2>'
            f'<span class="pill ok">{len(all_dbs)} mounted symbol DBs · read-only</span></header><div class="body">'
            f'<div class="chips" role="navigation" aria-label="Middleware presets">{preset_chips}</div>'
            '<form class="search-bar" method="get" action="/facts/twins">'
            f'<input type="search" name="q" aria-label="Class or symbol to find twins of" value="{ui.esc(q_str)}" placeholder="Class or symbol (NiNode, hkReferencedObject, TESForm, J3DMaterial, JKRHeap, GXSet, OSCreateThread)...">'
            f'{min_sel}'
            '<button type="submit" class="btn primary">Match Twins</button>'
            '</form>'
            '<p class="small muted">Normalizes MSVC &amp; CodeWarrior C++ mangling, calling conventions, return types, template arguments, and <code class="mono">RE::</code>/<code class="mono">Spore::</code> prefixes to align identical methods across sibling PC &amp; console games. Also available via <code class="mono">GET /api/v1/facts/twins?q=...</code> and MCP <code class="mono">facts_twins</code>.</p>'
            '</div></div>'
        )
        table_card = (
            f'<div class="notice warn">{ui.esc(err_msg)}</div>' if err_msg else
            '<div class="card"><header>'
            f'<h2>Matched Cross-Project Twins for <code class="mono">{ui.esc(q_str)}</code></h2>'
            f'<div class="pg-res-actions"><span class="small muted">{len(twins)} matched · scanned {(res or {}).get("scanned_functions", 0):,} symbols</span>'
            f'<button type="button" class="btn sm" data-copy-table-md="twins-grid" data-copy-title="ODL Cross-Project Twins: {ui.esc(q_str)}">Copy Markdown</button></div></header><div class="body">'
            '<div class="tablewrap"><table id="twins-grid" class="grid" data-sort><thead><tr>'
            f'<th>Canonical Symbol</th><th class="r" data-kind="num">Shared</th>{th_projs}'
            '</tr></thead><tbody>'
            + ("".join(rows_html) or f'<tr><td colspan="{2 + len(col_projs)}" class="muted">No symbols matched across {min_p}+ projects for that query. Try setting Min projects = 1 or choosing a middleware preset above.</td></tr>')
            + '</tbody></table></div></div></div>'
        )
        body = (
            '<div class="head"><div><h1>Cross-Project Middleware Twin Matcher</h1>'
            '<div class="sub">Align identical Gamebryo, Havok, Scaleform, Dolphin SDK, and Nintendo JSystem methods side-by-side across PC &amp; console games, addresses, and compiler generations.</div></div>'
            '<div class="side"><a class="btn sm" href="/facts">&larr; Symbols</a><a class="btn sm" href="/facts/types/diff">Struct Layout Diff &rarr;</a><a class="btn sm" href="/playground?mode=matrix">Compiler Matrix &rarr;</a></div></div>'
            + search_card
            + table_card
        )
        return self._page(f"Twins: {q_str}", body, "facts", theme, density, user=user)

    def render_facts_type_diff(self, query: dict[str, list[str]], theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        all_dbs = factsm.list_facts_dbs(self.facts_path) if self.facts_path else []
        if not all_dbs:
            body = (
                '<div class="head"><div><h1>Cross-Game Struct Layout Diff</h1>'
                '<div class="sub">Compare C++ class/struct sizes, base inheritance, and member byte-offset shifts across mounted game PDBs.</div></div>'
                '<div class="side"><a class="btn sm" href="/facts">&larr; Symbols</a></div></div>'
                '<div class="card"><div class="body muted">No read-only symbol databases are currently mounted on this instance.</div></div>'
            )
            return self._page("Struct Layout Diff", body, "facts", theme, density, user=user)

        name_q = (query.get("name") or query.get("q") or [""])[0].strip() or "NiNode"
        flatten_q = (query.get("flatten") or ["0"])[0].strip().lower() in ("1", "true", "yes", "on")
        header_proj = (query.get("header") or [""])[0].strip()
        flat_q_amp = "&amp;flatten=1" if flatten_q else ""
        preset_chips = "".join(
            f'<a class="chip" href="/facts/types/diff?name={ui.esc(urllib.parse.quote(p["name"]))}{flat_q_amp}"'
            f'{" aria-current=\"true\"" if name_q.lower() == p["name"].lower() else ""}>'
            f'{ui.esc(p["label"])} <span class="num">{ui.esc(p["family"])}</span></a>'
            for p in factsm.TYPE_DIFF_PRESETS
        )

        err_msg = ""
        res: dict[str, Any] | None = None
        try:
            res = factsm.diff_type_layouts(self.facts_path, name_q, flatten=flatten_q)
        except store.StoreError as e:
            err_msg = e.message

        avail_projs = (res or {}).get("available_type_projects") or []
        matched = (res or {}).get("projects") or []
        field_rows = (res or {}).get("field_rows") or []
        st_counts = (res or {}).get("status_counts") or {}
        hints = (res or {}).get("did_you_mean") or []

        flat_toggle_href = f"/facts/types/diff?name={urllib.parse.quote(name_q)}" + ("" if flatten_q else "&flatten=1")
        search_card = (
            '<div class="card"><header><h2>Struct &amp; Class Layout Comparator</h2>'
            f'<div class="pg-res-actions"><span class="pill ok">{len(avail_projs)} PDB type DBs mounted · read-only</span>'
            f'<a class="btn sm{" primary" if flatten_q else ""}" href="{ui.esc(flat_toggle_href)}">{"Flattened Bases: ON" if flatten_q else "Flatten Bases"}</a></div></header><div class="body">'
            f'<div class="chips" role="navigation" aria-label="Struct presets">{preset_chips}</div>'
            '<form class="search-bar" method="get" action="/facts/types/diff">'
            f'<input type="search" name="name" aria-label="Class, struct or enum name" value="{ui.esc(name_q)}" placeholder="Class, struct, or enum name (NiNode, NiAVObject, TESForm, TESObjectREFR, hkReferencedObject, hkpWorld)...">'
            + ('<input type="hidden" name="flatten" value="1">' if flatten_q else '')
            + '<button type="submit" class="btn primary">Diff Layout</button>'
            '</form>'
            '<p class="small muted">Parsed from read-only PDB TPI Stream 2 metadata (sizes, bases, enums, member types &amp; byte offsets — zero binary bytes or source code). Also available via <code class="mono">GET /api/v1/facts/type_diff?name=...&amp;flatten=1</code>, <code class="mono">GET /api/v1/facts/header?name=...</code>, <code class="mono">odl header</code>, and MCP <code class="mono">facts_type_diff</code> / <code class="mono">facts_header</code>.</p>'
            '</div></div>'
        )

        if err_msg:
            diff_html = f'<div class="notice warn">{ui.esc(err_msg)}</div>'
        elif not matched:
            hlinks = " ".join(
                f'<a class="pill" href="/facts/types/diff?name={ui.esc(urllib.parse.quote(h))}">{ui.esc(h)}</a>'
                for h in hints
            )
            avail_note = ", ".join(f"{p['title']} ({p['types']:,} types)" for p in avail_projs) or "none yet"
            ns_scope = (res or {}).get("namespace_scope") or ""
            ns_cnt = int((res or {}).get("namespace_function_count") or 0)
            ns_html = ""
            if ns_scope and ns_cnt > 0:
                ns_html = (
                    f'<p class="small">Found <strong>{ns_cnt}</strong> functions under namespace/scope '
                    f'<code class="mono">{ui.esc(ns_scope)}</code> (not a PDB struct) — '
                    f'<a href="/facts?q={ui.esc(urllib.parse.quote(ns_scope))}">search functions &rarr;</a></p>'
                )
            diff_html = (
                f'<div class="notice warn">No PDB type layout found for <code class="mono">{ui.esc(name_q)}</code>. '
                f'<span class="small muted">Mounted type databases: {ui.esc(avail_note)}.</span>'
                + ns_html
                + (f'<div class="rev-strip">{hlinks}</div>' if hlinks else "")
                + '</div>'
            )
        else:
            # Summary card comparing size, inheritance bases, field count, and method count per game
            sum_rows = []
            base_sz = matched[0]["size"] if isinstance(matched[0].get("size"), int) else None
            for mp in matched:
                sz = mp.get("size")
                sz_cell = f"{mp['size_hex']} ({sz:,} B)" if isinstance(sz, int) else "?"
                if base_sz is not None and isinstance(sz, int) and sz != base_sz:
                    d_sz = sz - base_sz
                    sz_cell += f" [{'+' if d_sz > 0 else '-'}0x{abs(d_sz):x}]"
                bases_s = ", ".join(mp.get("bases") or []) or "—"
                view_href = f"/facts?project={urllib.parse.quote(mp['project'])}&type={urllib.parse.quote(mp['name'])}"
                hdr_href = f"/facts/types/diff?name={urllib.parse.quote(mp['name'])}&header={urllib.parse.quote(mp['project'])}" + ("&flatten=1" if flatten_q else "")
                sum_rows.append(
                    f"<tr><td><strong>{ui.esc(mp['title'])}</strong> <span class='pill sec'>{ui.esc(mp['project'])}</span></td>"
                    f"<td class='mono'>{ui.esc(mp['kind'])}</td>"
                    f"<td class='mono'><strong>{ui.esc(sz_cell)}</strong></td>"
                    f"<td class='mono small'>{ui.esc(bases_s)}</td>"
                    f"<td class='r num'>{mp['field_count']}</td>"
                    f"<td class='r num'>{mp['method_count'] if mp.get('method_count') is not None else '—'}</td>"
                    f"<td class='r'><a class='btn sm' href='{ui.esc(hdr_href)}#cpp-header'>C++ Header</a> <a class='btn sm' href='{ui.esc(view_href)}'>Inspect</a></td></tr>"
                )
            summary_card = (
                '<div class="card"><header>'
                f'<h2>Size &amp; Inheritance Overview: <code class="mono">{ui.esc(matched[0]["name"])}</code></h2>'
                f'<div class="pg-res-actions">'
                f'<span class="pill ok">{len(matched)} game{"s" if len(matched) != 1 else ""}</span>'
                + (f'<span class="pill warn">{st_counts.get("SHIFTED", 0)} shifted</span>' if st_counts.get("SHIFTED") else "")
                + (f'<span class="pill cert">{st_counts.get("MATCH", 0)} matched</span>' if st_counts.get("MATCH") else "")
                + f'<a class="btn sm" href="/facts/twins?q={ui.esc(urllib.parse.quote(matched[0]["name"]))}&amp;min=1">Method Twins &rarr;</a>'
                '</div></header><div class="body"><div class="tablewrap">'
                '<table class="grid"><thead><tr><th>Game / PDB</th><th>Kind</th><th>Size</th><th>Base Classes</th><th class="r">Fields</th><th class="r">Methods</th><th></th></tr></thead>'
                f'<tbody>{"".join(sum_rows)}</tbody></table></div></div></div>'
            )

            # Side-by-side aligned member layout table
            th_projs = "".join(f'<th>{ui.esc(mp["title"])}</th>' for mp in matched)
            f_rows_html = []
            _ST_BADGE = {
                "MATCH": ("ok", "MATCH"),
                "SHIFTED": ("warn", "SHIFTED"),
                "TYPE_DIFF": ("cert", "TYPE DIFF"),
                "ONLY_IN": ("sec", "UNIQUE"),
                "SINGLE": ("sec", "SINGLE"),
            }
            for fr in field_rows:
                cls_pill, lbl = _ST_BADGE.get(fr["status"], ("", fr["status"]))
                if fr["status"] == "SHIFTED" and fr.get("max_shift"):
                    lbl = f"SHIFT +0x{fr['max_shift']:x}"
                cells = []
                for idx_p, mp in enumerate(matched):
                    cell = (fr.get("projects") or {}).get(mp["project"])
                    if not cell:
                        cells.append('<td class="muted small">—</td>')
                        continue
                    delta_s = ""
                    if idx_p > 0 and cell.get("delta"):
                        delta_s = f' <span class="pill warn">{ui.esc(cell["delta_hex"])}</span>'
                    cells.append(
                        f'<td class="mono small"><strong>+{ui.esc(cell["offset"])}</strong>{delta_s}'
                        f'<div class="muted">{ui.esc(cell["type"])}</div></td>'
                    )
                owner_cell = f'<td class="mono small muted">{ui.esc(fr.get("owner") or "")}</td>' if flatten_q else ""
                f_rows_html.append(
                    f'<tr><td class="mono"><strong>{ui.esc(fr["field"])}</strong></td>'
                    f'{owner_cell}'
                    f'<td><span class="pill {cls_pill}">{ui.esc(lbl)}</span></td>'
                    f'{"".join(cells)}</tr>'
                )

            fields_card = (
                '<div class="card"><header>'
                f'<h2>{"Flattened " if flatten_q else ""}Aligned Member Offsets ({len(field_rows)} fields)</h2>'
                f'<div class="pg-res-actions">'
                f'<button type="button" class="btn sm" data-copy-table-md="type-diff-grid" data-copy-title="ODL Struct Layout Diff: {ui.esc(matched[0]["name"])}">Copy Markdown</button>'
                '</div></header><div class="body"><div class="tablewrap">'
                '<table id="type-diff-grid" class="grid"><thead><tr>'
                f'<th>Member Field</th>{"<th>Owner Class</th>" if flatten_q else ""}<th>Diff</th>{th_projs}'
                '</tr></thead><tbody>'
                + ("".join(f_rows_html) or f'<tr><td colspan="{(3 if flatten_q else 2) + len(matched)}" class="muted">No direct data members (click <strong>Flatten Bases</strong> above to inspect inherited base fields).</td></tr>')
                + '</tbody></table></div></div></div>'
            )

            # Auto-generate C++ layout stub card for the selected (or first) project
            sel_hdr_proj = header_proj if any(m["project"] == header_proj for m in matched) else matched[0]["project"]
            header_card = ""
            try:
                hdr_obj = factsm.generate_cpp_header(self.facts_path, matched[0]["name"], project=sel_hdr_proj, flatten=True)
                raw_api_href = f"/api/v1/facts/header?name={urllib.parse.quote(matched[0]['name'])}&project={urllib.parse.quote(sel_hdr_proj)}&flatten=1&raw=1"
                chain_pill = " &rarr; ".join(ui.esc(c["name"]) for c in (hdr_obj.get("inheritance_chain") or []))
                header_card = (
                    '<div id="cpp-header" class="card"><header>'
                    f'<h2>Generated C++ Layout Stub (<code class="mono">{ui.esc(sel_hdr_proj)}</code>)</h2>'
                    f'<div class="pg-res-actions">'
                    f'<button type="button" class="btn sm primary" data-copy-pre="cpp-header-stub">Copy C++ Header</button>'
                    f'<a class="btn sm" href="{ui.esc(raw_api_href)}">Raw .h</a>'
                    '</div></header><div class="body">'
                    + (f'<p class="small muted">Inheritance chain: <span class="mono">{chain_pill}</span></p>' if chain_pill else '')
                    + f'<pre id="cpp-header-stub" class="code">{ui.esc(hdr_obj["header_cpp"])}</pre>'
                    '</div></div>'
                )
            except store.StoreError:
                pass

            diff_html = summary_card + fields_card + header_card

        body = (
            '<div class="head"><div><h1>Cross-Game Struct Layout Diff</h1>'
            '<div class="sub">Track how Gamebryo, Bethesda Creation, and Havok C++ structs shift across 32-bit, Xbox 360 PowerPC, and 64-bit engine generations.</div></div>'
            '<div class="side"><a class="btn sm" href="/facts">&larr; Symbols</a><a class="btn sm" href="/facts/twins">Method Twins &rarr;</a></div></div>'
            + search_card
            + diff_html
        )
        return self._page(f"Layout Diff: {name_q}", body, "facts", theme, density, user=user)

    def render_api_docs(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        spec = openapim.build_openapi_spec(self.base_url)
        rows = []
        for path_k, methods in spec["paths"].items():
            for meth, meta in methods.items():
                tags = ", ".join(meta.get("tags") or [])
                auth_badge = '<span class="pill warn">BEARER</span>' if meta.get("security") else '<span class="pill ok">PUBLIC</span>'
                rows.append(
                    f"<tr><td><span class='pill sec mono'>{ui.esc(meth.upper())}</span></td>"
                    f"<td class='mono'><strong>{ui.esc(path_k)}</strong></td>"
                    f"<td>{auth_badge}</td>"
                    f"<td class='small muted'>{ui.esc(tags)}</td>"
                    f"<td class='small'>{ui.esc(meta.get('summary') or '')}</td></tr>"
                )
        body = (
            '<div class="head"><div><h1>REST &amp; Streamable HTTP MCP API Reference</h1>'
            '<div class="sub">Zero-leak public read API, air-gapped Playground &amp; Matrix, Symbol Atlas, and JSON-RPC 2.0 MCP endpoints.</div></div>'
            '<div class="side"><a class="btn primary sm" href="/openapi.json">OpenAPI 3.1 JSON &rarr;</a><a class="btn sm" href="/start.md">start.md</a><a class="btn sm" href="/skill.md">SKILL.md</a></div></div>'
            '<div class="card"><header><h2>Quick Agent &amp; CLI Setup</h2><span class="pill ok">NO API KEY FOR READS</span></header><div class="body">'
            f'<pre class="code mono">claude mcp add --transport http odl-commons {ui.esc(self.base_url.rstrip("/"))}/mcp\n'
            f'codex mcp add odl-commons --url {ui.esc(self.base_url.rstrip("/"))}/mcp\n'
            f'opencode mcp add --global --url {ui.esc(self.base_url.rstrip("/"))}/mcp odl-commons\n'
            'pip install open-decomp-library &amp;&amp; odl doctor</pre>'
            '</div></div>'
            '<div class="card"><header><h2>All Endpoints</h2>'
            f'<span class="small muted">{len(rows)} endpoints · OpenAPI {ui.esc(spec["openapi"])}</span></header><div class="body"><div class="tablewrap">'
            '<table class="grid" data-sort><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Group</th><th>Summary</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div></div></div>'
        )
        return self._page("API Docs", body, "docs", theme, density, user=user)

    def render_atom_feed(self, section_slug: str = "") -> bytes:
        conn = self._conn()
        try:
            events = store.list_feed_events(conn, section_slug=section_slug, limit=60)
        finally:
            conn.close()
        base = self.base_url.rstrip("/")
        sec = (section_slug or "").strip()
        self_href = f"{base}/section/{urllib.parse.quote(sec, safe='/')}/feed.xml" if sec else f"{base}/feed.xml"
        alt_href = f"{base}/catalog?section={urllib.parse.quote(sec)}" if sec else f"{base}/catalog"
        feed_title = f"{self.profile.title} — {sec}" if sec else self.profile.title
        updated = events[0]["ts"] if events else store.utc_now()
        entries = []
        for ev in events:
            ref = str(ev.get("ref_id") or "")
            if store.ID_RE.match(ref):
                link = f"{base}/claim/{ref}"
            elif store.ROADMAP_ID_RE.match(ref):
                link = f"{base}/roadmap/{ref}"
            elif ref.startswith(("0x", "unit:", "sym:")):
                link = f"{base}/fn/{urllib.parse.quote(ref, safe=':')}"
            else:
                link = alt_href
            entries.append(
                "<entry>"
                f"<id>{ui.esc(base)}/events/{ev['id']}</id>"
                f"<title>{ui.esc(ev['summary'])}</title>"
                f"<link href=\"{ui.esc(link)}\" rel=\"alternate\"/>"
                f"<updated>{ui.esc(ev['ts'])}</updated>"
                f"<author><name>{ui.esc(ev.get('author') or 'system')}</name></author>"
                f"<category term=\"{ui.esc(ev['type'])}\"/>"
                f"<summary type=\"text\">{ui.esc(ev['summary'])}</summary>"
                "</entry>"
            )
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<feed xmlns="http://www.w3.org/2005/Atom">'
            f'<id>{ui.esc(self_href)}</id>'
            f'<title>{ui.esc(feed_title)}</title>'
            f'<updated>{ui.esc(updated)}</updated>'
            f'<link href="{ui.esc(self_href)}" rel="self" type="application/atom+xml"/>'
            f'<link href="{ui.esc(alt_href)}" rel="alternate" type="text/html"/>'
            + "".join(entries)
            + "</feed>\n"
        )
        return _XML_BAD_RE.sub("", xml).encode("utf-8")

    def render_rubric_html(self, theme: str, density: str, *, user: dict[str, Any] | None = None) -> bytes:
        r = self.profile.rubric or {}
        rows = "".join(
            f"<tr><td class='mono'><strong>{ui.esc(c['id'])}</strong></td><td><span class='pill'>{ui.esc(c.get('severity',''))}</span></td>"
            f"<td><strong>{ui.esc(c['title'])}</strong><div class='small muted'>{ui.esc(c['rule'])}</div></td></tr>"
            for c in r.get("checks") or []
        )
        body = (
            f'<div class="head"><div><h1>Adversarial Review Rubric</h1><div class="sub">Version {ui.esc(r.get("version","1.0"))} — {ui.esc(r.get("summary",""))}</div></div></div>'
            f'<div class="card"><div class="body"><div class="tablewrap"><table class="grid"><thead><tr><th>ID</th><th>Severity</th><th>Rule</th></tr></thead><tbody>{rows}</tbody></table></div></div></div>'
        )
        return self._page("Rubric", body, "rubric", theme, density, user=user)

    def render_login(
        self,
        theme: str,
        density: str,
        *,
        user: dict[str, Any] | None = None,
        notice: tuple[str, str] | None = None,
        next_path: str = "/",
    ) -> bytes:
        nxt = safe_next(next_path)
        if user:
            body = (
                '<div class="head"><div><h1>Signed In</h1>'
                f'<div class="sub">Authenticated as <span class="mono">{ui.esc(user["login"])}</span></div></div></div>'
                '<div class="card"><div class="body">'
                '<p>You are signed in and ready to post claims, confirm findings, create roadmaps, or manage API keys.</p>'
                '<p><a class="btn primary" href="/keys">Manage API keys</a> <a class="btn" href="/new">+ New claim</a> <a class="btn" href="/">Back to projects</a></p>'
                '</div></div>'
            )
            return self._page("Sign in", body, "login", theme, density, user=user, notice=notice)

        cards = []
        if self.auth_cfg.github_configured:
            gh_href = "/auth/github" + (f"?next={urllib.parse.quote(nxt)}" if nxt != "/" else "")
            cards.append(
                '<div class="card"><header><h2>Sign in with GitHub</h2></header><div class="body">'
                '<p class="small muted">Uses OAuth scope <code class="mono">read:user</code> only to read your GitHub username and numeric ID. '
                'GitHub&rsquo;s access token is discarded immediately and never stored.</p>'
                f'<a class="btn primary" href="{ui.esc(gh_href)}">Continue with GitHub</a>'
                '</div></div>'
            )
        else:
            cb = f"{self.base_url}/auth/callback"
            cards.append(
                '<div class="card"><header><h2>GitHub OAuth Setup Required</h2></header><div class="body">'
                '<p class="small">GitHub sign-in is not configured on this instance yet. Set <code class="mono">GITHUB_CLIENT_ID</code> and '
                '<code class="mono">GITHUB_CLIENT_SECRET</code> in the container environment with callback URL:</p>'
                f'<pre>{ui.esc(cb)}</pre>'
                '<p class="small muted">Browsing projects, reading claims, and connecting read-only MCP clients still work without signing in.</p>'
                '</div></div>'
            )

        if self.auth_cfg.dev_login:
            cards.append(
                '<div class="card"><header><h2>Local Development Sign-In</h2><span class="pill warn">127.0.0.1 only</span></header><div class="body">'
                '<p class="small muted">Enabled only because <code class="mono">ODL_DEV_LOGIN=1</code> is bound to loopback.</p>'
                '<form class="f" method="post" action="/dev-login">'
                f'<input type="hidden" name="next" value="{ui.esc(nxt)}">'
                '<label class="fld">Username<input type="text" name="login" required value="dev" placeholder="alice"></label>'
                '<div><button type="submit" class="btn primary">Sign in locally</button></div>'
                '</form></div></div>'
            )

        body = (
            '<div class="head"><div><h1>Sign In</h1><div class="sub">Authenticate to contribute claims, confirm probes, create roadmaps, and mint agent API keys.</div></div></div>'
            f'<div class="stack">{"".join(cards)}</div>'
        )
        return self._page("Sign in", body, "login", theme, density, user=None, notice=notice)

    def render_audit(self, theme: str, density: str, *, user: dict[str, Any]) -> bytes:
        conn = self._conn()
        try:
            entries = store.list_audit(conn, limit=200)
            # Lines written before `odl sync` renumbered a mirror name ids as they were then: shown, not linked.
            renum_cut = int(store.get_meta(conn, "sync_renumber_audit_id", "0") or 0)
        finally:
            conn.close()
        rows = []
        for a in entries:
            st_pill = '<span class="pill ok">ok</span>' if a["ok"] else '<span class="pill bad">err</span>'
            tgt = a["target"] or ""
            linked = re.match(r"^L\d{4,}$", tgt) and int(a["id"]) > renum_cut
            tgt_html = f"<a class='mono' href='/claim/{ui.esc(tgt)}'>{ui.esc(tgt)}</a>" if linked else f"<span class='mono'>{ui.esc(tgt or '—')}</span>"
            who = a["login"] or "—"
            if a.get("key_label"):
                who = f"{who} ({a['key_label']})"
            rows.append(
                f"<tr><td class='small muted mono'>{ui.esc((a['ts'] or '')[:19].replace('T', ' '))}</td>"
                f"<td class='small'>{ui.esc(who)}</td>"
                f"<td class='mono small'>{ui.esc(a['action'])}</td>"
                f"<td>{tgt_html}</td><td>{st_pill}</td>"
                f"<td class='small muted'>{ui.esc(a['detail'] or '')}</td></tr>"
            )
        body = (
            '<div class="head"><div><h1>Admin Audit Log</h1><div class="sub">Append-only record of logins, API writes, retirements, and challenges (latest 200).</div></div>'
            '<div class="side"><a class="btn sm" href="/workers#mcp-telemetry">MCP Query Telemetry &rarr;</a></div></div>'
            '<div class="card"><div class="body"><div class="tablewrap">'
            '<table class="grid"><thead><tr><th>UTC Time</th><th>Actor / Key</th><th>Action</th><th>Target</th><th>Status</th><th>Detail</th></tr></thead>'
            f'<tbody>{"".join(rows) or "<tr><td colspan=6 class=muted>No audit records yet.</td></tr>"}</tbody></table>'
            '</div></div></div>'
        )
        return self._page("Audit", body, "audit", theme, density, user=user)

    def render_keys(
        self,
        theme: str,
        density: str,
        *,
        user: dict[str, Any],
        reveal: tuple[str, str] | None = None,
        notice: tuple[str, str] | None = None,
    ) -> bytes:
        conn = self._conn()
        try:
            keys = store.list_api_keys(conn, int(user["id"]))
        finally:
            conn.close()

        reveal_html = ""
        if reveal:
            raw_key, key_id = reveal
            reveal_html = (
                '<div class="notice ok">'
                f'<strong>New API key created (<span class="mono">{ui.esc(key_id)}</span>) — copy it now, it will not be shown again:</strong>'
                f'<div class="key-reveal">{ui.esc(raw_key)}</div>'
                '<div class="small muted">Reloading this page clears the secret from memory. Store it in <code class="mono">ODL_API_KEY</code>.</div>'
                '</div>'
            )

        csrf_in = f'<input type="hidden" name="csrf" value="{ui.esc(user["csrf"])}">'
        checker_opt = (
            '<label class="chk"><input type="checkbox" name="is_checker" value="1"> Grant automated checker role (post_check)</label>'
            if user["is_admin"] else ""
        )

        rows = []
        for k in keys:
            role_pill = '<span class="pill ok">checker</span>' if k["is_checker"] else '<span class="pill">agent</span>'
            if k["revoked_at"]:
                st_cell = f'<span class="pill bad">revoked {ui.uk_date(k["revoked_at"])}</span>'
                act_cell = "—"
            else:
                st_cell = '<span class="pill ok">active</span>'
                act_cell = (
                    f'<form method="post" action="/keys/revoke">{csrf_in}'
                    f'<input type="hidden" name="key_id" value="{ui.esc(k["key_id"])}">'
                    '<button type="submit" class="btn bad sm">Revoke</button></form>'
                )
            rows.append(
                f"<tr><td class='mono'><strong>{ui.esc(k['key_id'])}</strong></td>"
                f"<td>{ui.esc(k['label'])}</td><td>{role_pill}</td><td>{st_cell}</td>"
                f"<td class='r small muted'>{ui.uk_date(k['last_used_at'])}</td>"
                f"<td class='r small muted'>{ui.uk_date(k['created_at'])}</td><td class='r'>{act_cell}</td></tr>"
            )

        body = (
            f'<div class="head"><div><h1>API Keys</h1><div class="sub">Bearer keys for CLI agents, MCP write tools, and <span class="mono">odl checker</span> daemons ({ui.esc(user["login"])}).</div></div></div>'
            + reveal_html
            + '<div class="split"><div class="stack">'
            + '<div class="card"><header><h2>Your Keys</h2></header><div class="body"><div class="tablewrap">'
            + '<table class="grid"><thead><tr><th>Key ID</th><th>Label</th><th>Role</th><th>Status</th><th class="r">Last used</th><th class="r">Created</th><th class="r">Action</th></tr></thead>'
            + f'<tbody>{"".join(rows) or "<tr><td colspan=7 class=muted>No keys minted yet.</td></tr>"}</tbody></table></div></div></div>'
            + '<div class="card"><header><h2>CLI &amp; Agent Usage</h2></header><div class="body">'
            + f'<pre>export ODL_URL={ui.esc(self.base_url)}\nexport ODL_API_KEY=odl_...\npython -m odl diff --isa {ui.esc(self.profile.default_isa)} diff.json --query</pre>'
            + '</div></div>'
            + '</div><div class="stack">'
            + '<div class="card"><header><h3>Mint New API Key</h3></header><div class="body">'
            + f'<form class="f" method="post" action="/keys/create">{csrf_in}'
            + '<label class="fld">Label<input type="text" name="label" required maxlength="64" placeholder="claude-code / pc-checker"></label>'
            + checker_opt
            + '<button type="submit" class="btn primary">Create key</button></form></div></div>'
            + '</div></div>'
        )
        return self._page("API Keys", body, "keys", theme, density, user=user, notice=notice)


def make_handler(app: LibraryApp):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "odl"
        sys_version = ""

        timeout = SOCKET_TIMEOUT_SECONDS
        _gate: Gate | None = None

        def version_string(self):
            return "odl"

        def log_message(self, fmt, *args):
            pass

        def log_request(self, code="-", size="-"):
            self._status = int(code)      # send_response calls this for every answer, also for those of the base class

        def send_header(self, keyword, value):
            super().send_header(keyword, value)
            if keyword == "Content-Length":
                self._length = int(value)

        def send_error(self, code, message=None, explain=None):
            """The base class answers a request it cannot read on its own, past _send: count that body too."""
            super().send_error(code, message, explain)
            if self.command != "HEAD":
                self._body_sent = self._length

        def parse_request(self):
            ok = super().parse_request()
            self._began = time.perf_counter()      # from here on, so that a client slow to ask does not count
            return ok

        def _log_finished(self) -> None:
            if app.request_log is None or self._status is None:      # (no answer: the client left first)
                return
            try:
                took = time.perf_counter() - self._began
                headers = getattr(self, "headers", None)      # a request that could not be read has none
                app.request_log.write(
                    self.command, getattr(self, "path", ""), self._status, took, self._body_sent,
                    headers.get("User-Agent") if headers is not None else None, self._peer_ip() if headers is not None else None)
            except Exception:
                pass      # the request is answered; the log must not turn that into a fault

        def _peer_ip(self) -> str:
            return app.client_ip(self.headers, self.client_address[0] if self.client_address else "127.0.0.1")

        def _send(self, status: int, body: bytes, ctype: str, extra_headers: list[tuple[str, str]] | None = None):
            self._leave_gate()      # the page is built; a slow reader must not keep others out
            self._answered = True
            self.send_response(status)
            if status != 304:      # a 304 has no body, and a length would be read as that of the full answer
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            hdrs = list(extra_headers or ())
            if not any(k.lower() == "cache-control" for k, _ in hdrs):
                self.send_header("Cache-Control", "no-store")
            for k, v in hdrs:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and status != 304:
                try:
                    self.wfile.write(body)
                    self._body_sent = len(body)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    self.close_connection = True

        def do_HEAD(self):
            self._send(405, b"", "text/plain; charset=utf-8", [("Allow", "GET, POST")])

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD

        def _redirect(self, location: str, status: int = 303, extra_headers: list[tuple[str, str]] | None = None):
            hdrs = [("Location", location)] + list(extra_headers or ())
            self._send(status, b"", "text/plain; charset=utf-8", hdrs)

        def _send_json(self, status: int, obj: Any, extra_headers: list[tuple[str, str]] | None = None):
            self._send(status, json.dumps(obj, indent=1, ensure_ascii=False).encode("utf-8", "replace"),      # (a reply never fails on one character)
                       "application/json; charset=utf-8", extra_headers)

        def _read_body(self) -> tuple[bytes, bool]:
            said = (self.headers.get("Content-Length") or "0").strip()
            if not (said.isascii() and said.isdigit()):
                self.close_connection = True      # where this body ends is not known
                raise BadRequest("Content-Length must be a whole number")
            n = int(said)
            if n > 256 * 1024:
                return b"", True
            return (self.rfile.read(n) if n > 0 else b""), False

        def _parse_form(self, raw: bytes) -> dict[str, list[str]]:
            return urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)

        def _require_web_post(self, form: dict[str, list[str]], theme: str, density: str) -> tuple[dict[str, Any] | None, str]:
            user, tok = app.current_session(self.headers)
            if not user:
                self._send(403, app._page("Sign in required", '<div class="card"><div class="body">Sign in first to perform this action.</div></div>', "login", theme, density), "text/html; charset=utf-8")
                return None, ""
            if not app.verify_csrf(user, form):
                self._send(403, app._page("Invalid CSRF token", '<div class="card"><div class="body">Security token missing or expired. Reload the page and try again.</div></div>', "login", theme, density, user=user), "text/html; charset=utf-8")
                return None, ""
            ok, wait = app.limiter.allow(("web", user["id"]), app.auth_cfg.writes_per_min)
            if not ok:
                self._send(429, app._page("Rate limited", f'<div class="card"><div class="body">Too many writes; retry in {wait} seconds.</div></div>', "catalog", theme, density, user=user), "text/html; charset=utf-8", [("Retry-After", str(wait))])
                return None, ""
            return user, tok

        def handle_one_request(self):
            self._answered = False
            self._status: int | None = None
            self._body_sent = self._length = 0
            self._began = time.perf_counter()
            try:
                super().handle_one_request()
            finally:
                self._log_finished()

        def do_GET(self):
            self._guarded(self._do_get)

        def do_POST(self):
            self._guarded(self._do_post)

        def _guarded(self, serve) -> None:
            """Every request gets an answer, also one that runs into a fault of ours."""
            try:
                serve()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
                self.close_connection = True      # the client went away
            except Exception as e:
                if self._answered:
                    self.close_connection = True
                    _unexpected(f"{self.command} {self.path[:200]!r}, after the answer had begun")
                    return
                bad = isinstance(e, (BadRequest, RecursionError))
                self.close_connection = True
                self._send_json(400 if bad else 500, {"ok": False, "error": (
                    "the request is nested too deeply" if isinstance(e, RecursionError) else str(e)) if bad else _unexpected(f"{self.command} {self.path[:200]!r}")})

        def _do_get(self):
            if len(self.path) > 4096:
                return self._send(414, b"URI too long", "text/plain; charset=utf-8")
            u = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(u.path) or "/"
            if path in UNGATED or path.startswith(UNGATED_PREFIXES) or path == EXPORT_PATH:
                return self._get(u, path)
            gate = app.gate_for(path, u.query)
            if not gate.enter():
                return self._send_busy()
            self._gate = gate
            try:
                self._get(u, path)
            finally:
                self._leave_gate()

        def _send_busy(self) -> None:
            self._send(503, b"The library is busy. Please try again in a minute.\n", "text/plain; charset=utf-8", [("Retry-After", "60")])

        def _send_export(self) -> None:
            """The caller has checked that this client may read the library."""
            got = app.export_bundle()
            if got is None:
                return self._send_busy()
            etag, plain, packed = got
            hdrs = [
                ("Cache-Control", "public, max-age=300" if app.profile.public_read else "private, no-store"),
                ("ETag", etag), ("Vary", "Accept-Encoding"),
            ]
            ctype = "application/json; charset=utf-8"
            if _etag_matches(",".join(self.headers.get_all("If-None-Match") or ()), etag):
                return self._send(304, b"", ctype, hdrs)
            if _accepts_gzip(",".join(self.headers.get_all("Accept-Encoding") or ())):
                return self._send(200, packed, ctype, [*hdrs, ("Content-Encoding", "gzip")])
            self._send(200, plain, ctype, hdrs)

        def _leave_gate(self) -> None:
            gate, self._gate = self._gate, None
            if gate is not None:
                gate.leave()

        def _get(self, u: urllib.parse.SplitResult, path: str):
            query = urllib.parse.parse_qs(u.query)
            theme, density = _read_prefs(self.headers)

            if path == "/robots.txt":
                return self._send(200, ROBOTS_TXT, "text/plain; charset=utf-8", [("Cache-Control", "public, max-age=86400")])

            if path in ("/favicon.ico", "/apple-touch-icon.png"):
                st_res = app.get_static(path[1:])
                if st_res is None:
                    return self._send(404, b"Not found", "text/plain; charset=utf-8")
                blob, ctype, cache_ctl = st_res
                return self._send(200, blob, ctype, [("Cache-Control", cache_ctl)])

            if (
                path.startswith("/api/v1/")
                and path not in ("/api/v1/workers", "/api/v1/telemetry", "/api/v1/c2_passes", "/api/v1/passes", "/api/v1/playground_presets", "/api/v1/facts/twins", "/api/v1/facts/type_diff", "/api/v1/facts/header")
                and not path.startswith(("/api/v1/claim_status/", "/api/v1/playground_job/", "/api/v1/playground_matrix/"))
            ) or path == "/mcp":
                return self._send_json(405, {"ok": False, "error": "use POST with a JSON body"}, [("Allow", "POST")])

            if path.startswith("/static/"):
                st_res = app.get_static(path[8:])
                if st_res is None:
                    return self._send(404, b"Not found", "text/plain; charset=utf-8")
                blob, ctype, cache_ctl = st_res
                return self._send(200, blob, ctype, [("Cache-Control", cache_ctl)])

            if path == "/healthz":
                conn = app._conn()
                try:
                    counts = app.library_counts(conn)
                    s_cnt = conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0]
                finally:
                    conn.close()
                # claims / machine_verified are the footer's numbers; duplicates are reported beside them.
                payload: dict[str, Any] = {
                    "ok": True, "profile": app.profile.id, "claims": counts["claims"], "sections": s_cnt,
                    "machine_verified": counts["machine_verified"], "duplicates": counts["duplicates"],
                }
                if app.backup_scheduler is not None:
                    payload["backups"] = app.backup_scheduler.status()
                return self._send_json(200, payload)

            if path == "/start.md":
                conn = app._conn()
                try:
                    rms = store.list_roadmaps(conn, status="active")
                finally:
                    conn.close()
                md = render_start_md(app.profile, app.base_url, rms)
                return self._send(200, md.encode("utf-8"), "text/markdown; charset=utf-8")

            if path == "/skill.md":
                return self._send(200, render_skill_md().encode("utf-8"), "text/markdown; charset=utf-8", [("Cache-Control", "public, max-age=300")])

            if path == "/openapi.json":
                return self._send_json(200, openapim.build_openapi_spec(app.base_url), [("Cache-Control", "public, max-age=300")])

            if path == "/docs":
                user, _ = app.current_session(self.headers)
                return self._send(200, app.render_api_docs(theme, density, user=user), "text/html; charset=utf-8")

            if path == "/rubric":
                if "application/json" in (self.headers.get("Accept") or ""):
                    return self._send_json(200, {"ok": True, "profile": app.profile.id, "rubric": app.profile.rubric})
                user, _ = app.current_session(self.headers)
                return self._send(200, app.render_rubric_html(theme, density, user=user), "text/html; charset=utf-8")

            user, session_tok = app.current_session(self.headers)

            # Auth endpoints (always reachable, even on private shelves)
            if path == "/login":
                nxt = safe_next((query.get("next") or ["/"])[0])
                return self._send(200, app.render_login(theme, density, user=user, next_path=nxt), "text/html; charset=utf-8")

            if path == "/auth/github":
                if not app.auth_cfg.github_configured:
                    return self._send(503, app.render_login(theme, density, notice=("bad", "GitHub OAuth is not configured on this server.")), "text/html; charset=utf-8")
                state = secrets.token_urlsafe(24)
                nxt = safe_next((query.get("next") or ["/"])[0])
                nxt_b64 = base64.urlsafe_b64encode(nxt.encode("utf-8")).decode("ascii").rstrip("=")
                url = authm.github_authorize_url(app.auth_cfg, state)
                ck = app.make_cookie(app.auth_cfg.oauth_cookie_name, f"{state}.{nxt_b64}", max_age=600)
                return self._redirect(url, status=302, extra_headers=[("Set-Cookie", ck)])

            if path == "/auth/callback":
                clr_oauth = ("Set-Cookie", app.clear_cookie(app.auth_cfg.oauth_cookie_name))
                if not app.auth_cfg.github_configured:
                    return self._send(503, app.render_login(theme, density, notice=("bad", "GitHub OAuth is not configured.")), "text/html; charset=utf-8", [clr_oauth])
                if query.get("error"):
                    err_txt = (query.get("error_description") or query.get("error") or ["OAuth denied"])[0]
                    return self._send(400, app.render_login(theme, density, notice=("bad", f"GitHub sign-in cancelled: {err_txt}")), "text/html; charset=utf-8", [clr_oauth])
                code = (query.get("code") or [""])[0].strip()
                state = (query.get("state") or [""])[0].strip()
                raw_cookie = _read_cookies(self.headers).get(app.auth_cfg.oauth_cookie_name) or ""
                want_state, _, nxt_b64 = raw_cookie.partition(".")
                if not code or not state or not want_state or not hmac.compare_digest(state, want_state):
                    return self._send(400, app.render_login(theme, density, notice=("bad", "Invalid or expired OAuth state. Please try signing in again.")), "text/html; charset=utf-8", [clr_oauth])
                try:
                    nxt = safe_next(base64.urlsafe_b64decode(nxt_b64 + "=" * (-len(nxt_b64) % 4)).decode("utf-8")) if nxt_b64 else "/"
                except Exception:
                    nxt = "/"
                try:
                    gid, login, gh_created = authm.exchange_github_code(app.auth_cfg, code, opener=app.oauth_opener)
                except Exception as e:
                    return self._send(502, app.render_login(theme, density, notice=("bad", f"GitHub authentication failed: {e}")), "text/html; charset=utf-8", [clr_oauth])
                if not isinstance(login, str) or not login or not isinstance(gid, int) or gid <= 0:
                    return self._send(502, app.render_login(theme, density, notice=("bad", "GitHub returned an unexpected user record.")), "text/html; charset=utf-8", [clr_oauth])
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        member = store.upsert_github_member(
                            conn, gid, login, gh_created,
                            admins=app.auth_cfg.admins,
                            allowed_users=app.auth_cfg.allowed_users,
                            open_membership=app.auth_cfg.open_membership,
                            trust_all=app.auth_cfg.trust_all,
                        )
                        raw_tok, _ = store.create_session(conn, int(member["id"]), days=app.auth_cfg.session_days)
                        actor = store.Actor(member_id=int(member["id"]), login=login, is_admin=bool(member["is_admin"]), via="web")
                        store.log_audit(conn, actor, "login.github", login, True, self._peer_ip())
                        conn.execute("COMMIT")
                    except store.StoreError as e:
                        conn.execute("ROLLBACK")
                        conn.execute("BEGIN IMMEDIATE")
                        store.log_audit(conn, None, "login.refused", login, False, e.message)
                        conn.execute("COMMIT")
                        return self._send(e.status, app.render_login(theme, density, notice=("bad", e.message)), "text/html; charset=utf-8", [clr_oauth])
                    finally:
                        conn.close()
                set_sess = ("Set-Cookie", app.make_cookie(app.auth_cfg.session_cookie_name, raw_tok, max_age=app.auth_cfg.session_days * 86400))
                return self._redirect(nxt, status=303, extra_headers=[clr_oauth, set_sess])

            # Private shelf gate (allows Bearer key OR valid browser session)
            if not app.profile.public_read and app.authenticate(self.headers) is None and user is None:
                if "text/html" in (self.headers.get("Accept") or ""):
                    return self._redirect("/login?next=" + urllib.parse.quote(path), status=303)
                return self._send_json(401, {"ok": False, "error": "private shelf: pass Authorization: Bearer <key>"})

            if path == "/keys":
                if not user:
                    return self._redirect("/login?next=/keys", status=303)
                reveal = app.take_new_key(session_tok)
                return self._send(200, app.render_keys(theme, density, user=user, reveal=reveal), "text/html; charset=utf-8", [("Cache-Control", "no-store")])

            if path == "/audit":
                if not user:
                    return self._redirect("/login?next=/audit", status=303)
                if not user.get("is_admin"):
                    return self._send(403, app._page("Forbidden", '<div class="card"><div class="body">Only an admin can view the audit log.</div></div>', "audit", theme, density, user=user), "text/html; charset=utf-8")
                return self._send(200, app.render_audit(theme, density, user=user), "text/html; charset=utf-8")

            if path == "/new":
                if not user:
                    return self._redirect("/login?next=" + urllib.parse.quote(self.path), status=303)
                tpl_q = (query.get("tpl") or [""])[0].strip()
                return self._send(200, app.render_new_claim(theme, density, user=user, tpl=tpl_q), "text/html; charset=utf-8")

            if path == "/workers":
                return self._send(200, app.render_workers(theme, density, user=user), "text/html; charset=utf-8", [("Cache-Control", "no-store")])

            if path == "/playground":
                return self._send(200, app.render_playground(theme, density, user=user), "text/html; charset=utf-8")

            if path == "/api/v1/playground_presets":
                conn = app._conn()
                try:
                    w_info = store.list_workers(conn)
                finally:
                    conn.close()
                online_set: set[str] = set()
                for c in w_info["compilers"]:
                    if c.get("online"):
                        online_set.add(str(c["id"]))
                        for a in (c.get("aliases") or ()):
                            online_set.add(str(a))
                return self._send_json(200, {
                    "ok": True,
                    "online_compilers": sorted(online_set),
                    "presets": list(pgm.PLAYGROUND_PRESETS),
                    "matrix_presets": list(pgm.MATRIX_PRESETS),
                    "bisect_profiles": bisectm.BISECT_PROFILES,
                }, [("Cache-Control", "no-store")])

            if path.startswith("/api/v1/playground_matrix/"):
                mid = path[len("/api/v1/playground_matrix/"):].strip("/")
                conn = app._conn()
                try:
                    mx = store.get_playground_matrix(conn, mid)
                    mx["summary"] = pgm.summarize_matrix(mx["cells"])
                    return self._send_json(200, {"ok": True, "matrix": mx}, [("Cache-Control", "no-store")])
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
                finally:
                    conn.close()

            if path.startswith("/api/v1/playground_job/"):
                jid = path[len("/api/v1/playground_job/"):].strip("/")
                conn = app._conn()
                try:
                    job = store.get_playground_job(conn, jid)
                    enriched = app.enrich_playground_job(conn, job)
                    return self._send_json(200, {"ok": True, "job": enriched}, [("Cache-Control", "no-store")])
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
                finally:
                    conn.close()

            if path == "/c2-passes":
                return self._send(200, app.render_c2_passes(theme, density, user=user, pass_id=(query.get("pass_id") or [""])[0]), "text/html; charset=utf-8")

            if path == "/passes":
                return self._send(200, app.render_passes(query, theme, density, user=user), "text/html; charset=utf-8")

            if path == "/api/v1/passes":
                conn = app._conn()
                try:
                    cid_q = (query.get("claim_id") or [""])[0].strip()
                    if cid_q:
                        c = store.get_claim(conn, cid_q)
                        return self._send_json(200, {
                            "ok": True,
                            "claim_id": c["id"],
                            "title": c["title"],
                            "family": passm.detect_claim_family(c) or "",
                            "passes": passm.match_claim_passes(c, max_passes=5),
                        })
                    fam_q = (query.get("family") or [""])[0].strip().lower()
                    pid_q = (query.get("pass_id") or query.get("pass") or [""])[0].strip().lower()
                    atlas = app.pass_atlas(conn, family=fam_q, pass_id=pid_q)
                    return self._send_json(200, {"ok": True, **atlas})
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
                finally:
                    conn.close()

            if path == "/api/v1/c2_passes":
                conn = app._conn()
                try:
                    cid_q = (query.get("claim_id") or [""])[0].strip()
                    if cid_q:
                        c = store.get_claim(conn, cid_q)
                        return self._send_json(200, {"ok": True, **c2pm.claim_passes(c)})
                    idx = app.c2_pass_index(conn)
                    pid_q = (query.get("pass_id") or [""])[0].strip().lower()
                    if pid_q:
                        idx["passes"] = [p for p in idx["passes"] if p["id"] == pid_q]
                        idx["pass_count"] = len(idx["passes"])
                    return self._send_json(200, {"ok": True, **idx})
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
                finally:
                    conn.close()

            if path == "/api/v1/workers":
                conn = app._conn()
                try:
                    return self._send_json(200, {"ok": True, **store.list_workers(conn)}, [("Cache-Control", "no-store")])
                finally:
                    conn.close()

            if path == "/api/v1/telemetry":
                try:
                    days_q = int((query.get("days") or ["14"])[0])
                except ValueError:
                    days_q = 14
                conn = app._conn()
                try:
                    return self._send_json(200, {"ok": True, **store.query_telemetry_summary(conn, days=days_q)}, [("Cache-Control", "no-store")])
                finally:
                    conn.close()

            if path.startswith("/api/v1/claim_status/"):
                cid = path[len("/api/v1/claim_status/"):].strip("/")
                conn = app._conn()
                try:
                    return self._send_json(200, store.claim_verification_status(conn, cid), [("Cache-Control", "no-store")])
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
                finally:
                    conn.close()

            if path == "/roadmaps/new":
                if not user:
                    return self._redirect("/login?next=/roadmaps/new", status=303)
                return self._send(200, app.render_new_roadmap(theme, density, user=user), "text/html; charset=utf-8")

            if path == "/feed.xml":
                return self._send(200, app.render_atom_feed(), "application/atom+xml; charset=utf-8", [("Cache-Control", "public, max-age=120" if app.profile.public_read else "private, no-store")])
            if path.startswith("/section/") and path.endswith("/feed.xml"):
                sec_slug = path[9:-9].strip("/")
                return self._send(200, app.render_atom_feed(sec_slug), "application/atom+xml; charset=utf-8", [("Cache-Control", "public, max-age=120" if app.profile.public_read else "private, no-store")])
            if path == EXPORT_PATH:
                return self._send_export()
            if path == "/facts":
                return self._send(200, app.render_facts(query, theme, density, user=user), "text/html; charset=utf-8")
            if path == "/facts/twins":
                return self._send(200, app.render_facts_twins(query, theme, density, user=user), "text/html; charset=utf-8")
            if path == "/facts/types/diff":
                return self._send(200, app.render_facts_type_diff(query, theme, density, user=user), "text/html; charset=utf-8")
            if path == "/api/v1/facts/type_diff":
                nm_t = (query.get("name") or query.get("q") or [""])[0].strip()
                fl_t = (query.get("flatten") or ["0"])[0].strip().lower() in ("1", "true", "yes", "on")
                try:
                    out_td = factsm.diff_type_layouts(app.facts_path, nm_t, flatten=fl_t)
                    return self._send_json(200, {"ok": True, **out_td})
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message, **e.extra})
            if path == "/api/v1/facts/header":
                nm_h = (query.get("name") or query.get("q") or [""])[0].strip()
                pr_h = (query.get("project") or [""])[0].strip()
                fl_h = (query.get("flatten") or ["1"])[0].strip().lower() not in ("0", "false", "no", "off")
                raw_h = (query.get("raw") or ["0"])[0].strip().lower() in ("1", "true", "yes")
                try:
                    out_h = factsm.generate_cpp_header(app.facts_path, nm_h, project=pr_h, flatten=fl_h)
                    if raw_h:
                        return self._send(200, out_h["header_cpp"].encode("utf-8"), "text/plain; charset=utf-8")
                    return self._send_json(200, {"ok": True, **out_h})
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message, **e.extra})
            if path == "/api/v1/facts/twins":
                q_t = (query.get("q") or query.get("query") or [""])[0].strip()
                try:
                    min_p = int((query.get("min") or query.get("min_projects") or ["2"])[0])
                except ValueError:
                    min_p = 2
                try:
                    lim = int((query.get("limit") or ["40"])[0])
                except ValueError:
                    lim = 40
                try:
                    out_t = factsm.find_twins(app.facts_path, q_t, min_projects=min_p, limit=lim)
                    return self._send_json(200, {"ok": True, **out_t})
                except store.StoreError as e:
                    return self._send_json(e.status, {"ok": False, "error": e.message})
            if path == "/jump.json":
                return self._send_json(200, app.build_jump_index(), [("Cache-Control", "private, max-age=60")])
            if path == "/wall.json":
                return self._send_json(200, app.build_wall_index(), [("Cache-Control", "private, max-age=60")])
            if path == "/isa_packs.json":
                return self._send_json(200, app.build_isa_packs_json(), [("Cache-Control", "public, max-age=3600")])
            if path == "/search":
                return self._send(200, app.render_search(query, theme, density, user=user), "text/html; charset=utf-8")
            if path in ("/", "/shelves"):
                if (query.get("view") or [""])[0] == "catalog" or query.get("section") or query.get("isa"):
                    return self._send(200, app.render_catalog(query, theme, density, user=user), "text/html; charset=utf-8")
                return self._send(200, app.render_shelves(theme, density, user=user), "text/html; charset=utf-8")
            if path == "/catalog":
                return self._send(200, app.render_catalog(query, theme, density, user=user), "text/html; charset=utf-8")
            if path.startswith("/shelf/"):
                st, body = app.render_shelf_detail(path[7:].strip("/"), theme, density, user=user)
                return self._send(st, body, "text/html; charset=utf-8")
            if path == "/sections":
                return self._send(200, app.render_sections(theme, density, user=user), "text/html; charset=utf-8")
            if path == "/cross-checks":
                st, body = app.render_cross_checks(query, theme, density, user=user)
                return self._send(st, body, "text/html; charset=utf-8")
            if path.startswith("/claim/"):
                rest = path[7:].strip("/")
                parts = rest.split("/")
                if len(parts) == 2 and parts[1] == "edit":
                    if not user:
                        return self._redirect("/login?next=" + urllib.parse.quote(path), status=303)
                    st, body = app.render_edit_claim(parts[0], theme, density, user=user)
                    return self._send(st, body, "text/html; charset=utf-8")
                if len(parts) == 3 and parts[1] == "rev" and re.fullmatch(r"[0-9]{1,9}", parts[2]):
                    st, body = app.render_claim_rev(parts[0], int(parts[2]), theme, density, user=user)
                    return self._send(st, body, "text/html; charset=utf-8")
                st, body = app.render_claim(rest, theme, density, user=user)
                return self._send(st, body, "text/html; charset=utf-8")
            if path == "/roadmaps":
                return self._send(200, app.render_roadmaps(theme, density, user=user), "text/html; charset=utf-8")
            if path.startswith("/roadmap/"):
                st, body = app.render_roadmap(path[9:], theme, density, user=user)
                return self._send(st, body, "text/html; charset=utf-8")
            if path.startswith("/fn/"):
                fproj = (query.get("project") or [""])[0].strip()
                st, body = app.render_fn(path[4:], theme, density, project=fproj, user=user)
                return self._send(st, body, "text/html; charset=utf-8")
            if not path.startswith(("/api/", "/static/", "/export/", "/mcp", "/.well-known/")) and not _FILE_NAME_RE.search(path):
                return self._send(404, app.render_not_found(path, theme, density, user=user), "text/html; charset=utf-8")
            return self._send(404, b"Not found", "text/plain; charset=utf-8")

        def _do_post(self):
            if len(self.path) > 4096:
                return self._send(414, b"URI too long", "text/plain; charset=utf-8")
            u = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(u.path) or "/"
            raw, too_large = self._read_body()
            if too_large:
                return self._send_json(413, {"ok": False, "error": "request body too large (max 256 KB)"})

            peer_ip = self._peer_ip()

            # 1. MCP & JSON API routes (Bearer auth + named sliding-window rate limits)
            if path == "/mcp":
                key = app.authenticate(self.headers)
                if not app.profile.public_read and key is None:
                    return self._send_json(401, {"ok": False, "error": "Authorization: Bearer <key> required for private shelf"},
                                           [("WWW-Authenticate", f'Bearer realm="odl-{app.profile.id}"')])
                ok, wait, which = app.check_rate_limit(key, peer_ip, is_write=False)
                if not ok:
                    return self._send_json(429, app.limit_error(which, wait), [("Retry-After", str(wait))])
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    return self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                def exec_fn(tname: str, targs: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                    t0 = time.perf_counter()
                    st_m, obj_m = app.execute_tool(tname, targs, key, client_ip=peer_ip)
                    app.log_query_telemetry("mcp", tname, targs, st_m, obj_m, int((time.perf_counter() - t0) * 1000))
                    return st_m, obj_m
                note = (app.profile.policy or {}).get("forbidden_note", "")
                if isinstance(payload, list):
                    if not 1 <= len(payload) <= MCP_BATCH_MAX:
                        return self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {
                            "code": -32600, "message": f"a batch holds 1 to {MCP_BATCH_MAX} requests, this one has {len(payload)}"}})
                    outs = [
                        r for r in (
                            mcpm.handle_rpc_message(m, profile_id=app.profile.id, profile_title=app.profile.title,
                                                    forbidden_note=note, read_tools=READ_TOOLS, executor=exec_fn)
                            for m in payload
                        ) if r is not None
                    ]
                    if not outs:
                        return self._send(202, b"", "application/json")
                    return self._send_json(200, outs)
                out = mcpm.handle_rpc_message(payload, profile_id=app.profile.id, profile_title=app.profile.title,
                                              forbidden_note=note, read_tools=READ_TOOLS, executor=exec_fn)
                if out is None:
                    return self._send(202, b"", "application/json")
                return self._send_json(200, out)

            if path == "/api/v1/playground_compile":
                key = app.authenticate(self.headers)
                user, _ = app.current_session(self.headers)
                if not app.profile.public_read and key is None and user is None:
                    return self._send_json(401, {"ok": False, "error": "private shelf: sign in or pass Authorization: Bearer <key>"})
                ok, wait = app.limiter.allow(("pg", peer_ip), 12, 60.0)
                if not ok:
                    return self._send_json(429, {"ok": False, "error": f"playground compile rate limit reached (12/min); retry in {wait}s", "retry_after": wait}, [("Retry-After", str(wait))])
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, ValueError) as e:
                    return self._send_json(400, {"ok": False, "error": f"invalid JSON: {e}"})
                try:
                    pg_req = pgm.validate_playground_request(data)
                except (ValueError, probem.ProbeError) as e:
                    return self._send_json(400, {"ok": False, "error": str(e)})
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        job, cached = store.submit_playground_job(conn, pg_req, skip_cache=bool(data.get("no_cache")))
                        conn.execute("COMMIT")
                        enriched = app.enrich_playground_job(conn, job) if cached else job
                    except store.StoreError as e:
                        conn.execute("ROLLBACK")
                        return self._send_json(e.status, {"ok": False, "error": e.message})
                    finally:
                        conn.close()
                if not cached:
                    with app.pg_cond:
                        app.pg_cond.notify_all()
                return self._send_json(200 if cached else 202, {"ok": True, "cached": cached, "job": enriched})

            if path == "/api/v1/playground_matrix":
                key = app.authenticate(self.headers)
                user, _ = app.current_session(self.headers)
                if not app.profile.public_read and key is None and user is None:
                    return self._send_json(401, {"ok": False, "error": "private shelf: sign in or pass Authorization: Bearer <key>"})
                ok, wait = app.limiter.allow(("pg_mx", peer_ip), 8, 60.0)
                if not ok:
                    return self._send_json(429, {"ok": False, "error": f"playground matrix rate limit reached (8/min); retry in {wait}s", "retry_after": wait}, [("Retry-After", str(wait))])
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, ValueError) as e:
                    return self._send_json(400, {"ok": False, "error": f"invalid JSON: {e}"})
                try:
                    mx_req = pgm.validate_matrix_request(data)
                except (ValueError, probem.ProbeError) as e:
                    return self._send_json(400, {"ok": False, "error": str(e)})
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        mx, newly_queued = store.submit_playground_matrix(conn, mx_req, skip_cache=bool(data.get("no_cache")))
                        conn.execute("COMMIT")
                        mx["summary"] = pgm.summarize_matrix(mx["cells"])
                    except store.StoreError as e:
                        conn.execute("ROLLBACK")
                        return self._send_json(e.status, {"ok": False, "error": e.message})
                    finally:
                        conn.close()
                if newly_queued > 0:
                    with app.pg_cond:
                        app.pg_cond.notify_all()
                return self._send_json(200 if newly_queued == 0 else 202, {"ok": True, "queued": newly_queued, "matrix": mx})

            if path == "/api/v1/playground_pending":
                key = app.authenticate(self.headers)
                if key is None:
                    return self._send_json(401, {"ok": False, "error": "playground_pending requires Authorization: Bearer <checker_key>"})
                if not key.get("is_checker") and not key.get("is_admin"):
                    return self._send_json(403, {"ok": False, "error": "playground_pending requires a checker key or admin"})
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, ValueError):
                    data = {}
                try:
                    tcs = data.get("toolchains") if isinstance(data.get("toolchains"), list) else None
                    lim = int(data.get("limit") or 4)
                    wait_s = max(0.0, min(15.0, float(data.get("wait_seconds") or 0.0)))
                except (AttributeError, TypeError, ValueError, OverflowError):
                    return self._send_json(400, {"ok": False, "error": "body must be a JSON object; 'limit' and 'wait_seconds' must be numbers"})

                def _try_claim() -> list[dict[str, Any]]:
                    with app.write_lock:
                        conn = app._conn()
                        try:
                            conn.execute("BEGIN IMMEDIATE")
                            out_jobs = store.claim_playground_jobs(conn, toolchains=tcs, limit=lim)
                            conn.execute("COMMIT")
                            return out_jobs
                        except Exception:
                            conn.execute("ROLLBACK")
                            raise
                        finally:
                            conn.close()

                jobs = _try_claim()
                if not jobs and wait_s > 0:
                    with app.pg_cond:
                        app.pg_cond.wait(timeout=wait_s)
                    jobs = _try_claim()
                return self._send_json(200, {"ok": True, "jobs": jobs})

            if path == "/api/v1/playground_result":
                key = app.authenticate(self.headers)
                if key is None:
                    return self._send_json(401, {"ok": False, "error": "playground_result requires Authorization: Bearer <checker_key>"})
                if not key.get("is_checker") and not key.get("is_admin"):
                    return self._send_json(403, {"ok": False, "error": "playground_result requires a checker key or admin"})
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, ValueError) as e:
                    return self._send_json(400, {"ok": False, "error": f"invalid JSON: {e}"})
                if not isinstance(data, dict):
                    return self._send_json(400, {"ok": False, "error": "body must be a JSON object"})
                jid = str(data.get("id") or "").strip()
                res_obj = data.get("result")
                if not jid or not isinstance(res_obj, dict):
                    return self._send_json(400, {"ok": False, "error": "'id' and 'result' object are required"})
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        job = store.complete_playground_job(conn, jid, res_obj)
                        conn.execute("COMMIT")
                        return self._send_json(200, {"ok": True, "job": job})
                    except store.StoreError as e:
                        conn.execute("ROLLBACK")
                        return self._send_json(e.status, {"ok": False, "error": e.message})
                    finally:
                        conn.close()

            if path.startswith("/api/v1/"):
                key = app.authenticate(self.headers)
                tool = path[8:].strip("/")
                ok, wait, which = app.check_rate_limit(key, peer_ip, is_write=(tool in WRITE_TOOLS))
                if not ok:
                    return self._send_json(429, app.limit_error(which, wait), [("Retry-After", str(wait))])
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, ValueError) as e:
                    return self._send_json(400, {"ok": False, "error": f"invalid JSON: {e}"})
                if not isinstance(data, dict):
                    return self._send_json(400, {"ok": False, "error": "body must be a JSON object"})
                t0_api = time.perf_counter()
                st, obj = app.execute_tool(tool, data, key, client_ip=peer_ip)
                app.log_query_telemetry("api", tool, data, st, obj, int((time.perf_counter() - t0_api) * 1000))
                return self._send_json(st, obj)

            # 2. Browser HTML form POST routes (session cookie + CSRF)
            theme, density = _read_prefs(self.headers)
            form = self._parse_form(raw)

            if path == "/dev-login":
                if not app.auth_cfg.dev_login:
                    return self._send(404, b"Not found", "text/plain; charset=utf-8")
                login = _f1(form, "login", "dev")
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        is_adm = login.lower() in app.auth_cfg.admins or login.lower() == "admin"
                        m = store.ensure_member(conn, login, trusted=True, is_admin=is_adm)
                        raw_tok, _ = store.create_session(conn, int(m["id"]), days=app.auth_cfg.session_days)
                        conn.execute("COMMIT")
                    except store.StoreError as e:
                        conn.execute("ROLLBACK")
                        return self._send(e.status, app.render_login(theme, density, notice=("bad", e.message)), "text/html; charset=utf-8")
                    finally:
                        conn.close()
                ck = app.make_cookie(app.auth_cfg.session_cookie_name, raw_tok, max_age=app.auth_cfg.session_days * 86400)
                return self._redirect(safe_next(_f1(form, "next", "/")), status=303, extra_headers=[("Set-Cookie", ck)])

            if path == "/logout":
                user, tok = self._require_web_post(form, theme, density)
                if not user:
                    return
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        store.delete_session(conn, tok)
                        conn.execute("COMMIT")
                    finally:
                        conn.close()
                return self._redirect("/", status=303, extra_headers=[("Set-Cookie", app.clear_cookie(app.auth_cfg.session_cookie_name))])

            if path == "/keys/create":
                user, tok = self._require_web_post(form, theme, density)
                if not user:
                    return
                label = _f1(form, "label", "agent")
                want_chk = bool(_f1(form, "is_checker")) and bool(user["is_admin"])
                with app.write_lock:
                    conn = app._conn()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        raw_key, row = store.create_api_key(conn, str(user["login"]), label=label, is_checker=want_chk)
                        conn.execute("COMMIT")
                    finally:
                        conn.close()
                app.stash_new_key(tok, raw_key, str(row["key_id"]))
                return self._redirect("/keys", status=303)

            if path == "/keys/revoke":
                user, _ = self._require_web_post(form, theme, density)
                if not user:
                    return
                key_id = _f1(form, "key_id")
                try:
                    with app.write_lock:
                        conn = app._conn()
                        try:
                            conn.execute("BEGIN IMMEDIATE")
                            store.revoke_api_key(conn, int(user["id"]), key_id, is_admin=bool(user["is_admin"]))
                            conn.execute("COMMIT")
                        except Exception:
                            conn.execute("ROLLBACK")
                            raise
                        finally:
                            conn.close()
                except store.StoreError as e:
                    return self._send(e.status, app.render_keys(theme, density, user=user, notice=("bad", e.message)), "text/html; charset=utf-8")
                return self._redirect("/keys", status=303)

            if path == "/new":
                user, _ = self._require_web_post(form, theme, density)
                if not user:
                    return
                secs = list(dict.fromkeys((form.get("section_cb") or []) + _split_csv(_f1(form, "sections_csv"))))
                vals = {
                    "title": _f1(form, "title"),
                    "kind": _f1(form, "kind", "inferred"),
                    "isa": _f1(form, "isa", app.profile.default_isa),
                    "fix": _f1(form, "fix"),
                    "body": _fraw(form, "body").strip(),
                    "sections_list": secs,
                    "sections_csv": _f1(form, "sections_csv"),
                    "tags": _f1(form, "tags"),
                    "symptoms": _f1(form, "symptoms"),
                    "patterns": _f1(form, "patterns"),
                    "probe_toolchain": _f1(form, "probe_toolchain"),
                    "probe_flags": _f1(form, "probe_flags"),
                    "probe_flags_b": _f1(form, "probe_flags_b"),
                    "probe_symbol": _f1(form, "probe_symbol"),
                    "probe_summary": _f1(form, "probe_summary"),
                    "probe_source_a": _fraw(form, "probe_source_a").strip(),
                    "probe_source_b": _fraw(form, "probe_source_b").strip(),
                    "probe_a_has": _fraw(form, "probe_a_has").strip(),
                    "probe_a_lacks": _fraw(form, "probe_a_lacks").strip(),
                    "probe_b_has": _fraw(form, "probe_b_has").strip(),
                    "probe_b_lacks": _fraw(form, "probe_b_lacks").strip(),
                }
                payload: dict[str, Any] = {
                    "title": vals["title"],
                    "kind": vals["kind"],
                    "isa": vals["isa"],
                    "fix": vals["fix"],
                    "body": vals["body"],
                    "sections": secs,
                    "tags": _split_csv(vals["tags"]),
                    "symptoms": _split_csv(vals["symptoms"]),
                    "patterns": _split_csv(vals["patterns"]),
                }
                if vals["kind"] == "measured" or vals["probe_source_a"]:
                    expect: dict[str, Any] = {"asm_differs": True}
                    if vals["probe_summary"]:
                        expect["summary"] = vals["probe_summary"]
                    for k, fk in (("a_contains", "probe_a_has"), ("a_absent", "probe_a_lacks"), ("b_contains", "probe_b_has"), ("b_absent", "probe_b_lacks")):
                        lines = [ln.strip() for ln in vals[fk].splitlines() if ln.strip()]
                        if lines:
                            expect[k] = lines
                    pr_obj: dict[str, Any] = {
                        "mode": "synthetic",
                        "toolchain": vals["probe_toolchain"],
                        "flags": vals["probe_flags"],
                        "symbol": vals["probe_symbol"],
                        "source_a": vals["probe_source_a"],
                        "expect": expect,
                    }
                    if vals["probe_flags_b"]:
                        pr_obj["flags_b"] = vals["probe_flags_b"]
                    if vals["probe_source_b"]:
                        pr_obj["source_b"] = vals["probe_source_b"]
                    payload["probe"] = pr_obj
                try:
                    claim = app.run_web_write(user, lambda conn, actor: store.post_claim(conn, app.profile, actor, payload))
                except store.StoreError as e:
                    return self._send(e.status, app.render_new_claim(theme, density, user=user, vals=vals, notice=("bad", e.message)), "text/html; charset=utf-8")
                return self._redirect(f"/claim/{claim['id']}", status=303)

            if path.startswith("/claim/"):
                rest = path[7:]
                parts = rest.split("/", 1)
                if len(parts) == 2 and parts[1] in ("confirm", "applied", "withdraw", "challenge", "retire", "edit", "duplicate"):
                    cid, act = parts
                    user, _ = self._require_web_post(form, theme, density)
                    if not user:
                        return
                    try:
                        if act == "confirm":
                            app.run_web_write(user, lambda conn, actor: store.confirm_claim(conn, actor, {"id": cid, "note": _f1(form, "note")}, is_machine=False))
                        elif act == "applied":
                            app.run_web_write(user, lambda conn, actor: store.record_applied(conn, actor, {
                                "id": cid,
                                "target": _f1(form, "target"),
                                "verdict": _f1(form, "verdict"),
                                "note": _f1(form, "note"),
                            }))
                        elif act == "withdraw":
                            kind, _, rec_id = _f1(form, "record").partition(":")
                            if kind == "applied":
                                app.run_web_write(user, lambda conn, actor: store.withdraw_applied(conn, actor, {
                                    "id": cid, "record_id": rec_id, "reason": _f1(form, "reason")}))
                            elif kind == "match":
                                app.run_web_write(user, lambda conn, actor: store.withdraw_match(conn, actor, {
                                    "id": cid, "record_id": rec_id, "reason": _f1(form, "reason")}))
                            else:
                                raise store.StoreError(400, "choose a record to withdraw.")
                        elif act == "retire":
                            app.run_web_write(user, lambda conn, actor: store.retire_claim(conn, actor, {
                                "id": cid,
                                "reason": _f1(form, "reason"),
                            }))
                        elif act == "duplicate":
                            app.run_web_write(user, lambda conn, actor: store.mark_duplicate(conn, actor, {
                                "id": cid,
                                "duplicate_of": _f1(form, "duplicate_of"),
                                "note": _f1(form, "note"),
                            }))
                        elif act == "edit":
                            vals = {
                                "title": _f1(form, "title"),
                                "fix": _f1(form, "fix"),
                                "body": _fraw(form, "body").strip(),
                                "symptoms": _f1(form, "symptoms"),
                                "patterns": _f1(form, "patterns"),
                                "reason": _f1(form, "reason"),
                            }
                            try:
                                app.run_web_write(user, lambda conn, actor: store.amend_claim(conn, actor, {
                                    "id": cid,
                                    "title": vals["title"],
                                    "fix": vals["fix"],
                                    "body": vals["body"],
                                    "symptoms": _split_csv(vals["symptoms"]),
                                    "patterns": _split_csv(vals["patterns"]),
                                    "reason": vals["reason"],
                                }))
                            except store.StoreError as e:
                                st, body = app.render_edit_claim(cid, theme, density, user=user, vals=vals, notice=("bad", e.message))
                                return self._send(e.status if st == 200 else st, body, "text/html; charset=utf-8")
                            return self._redirect(f"/claim/{cid}", status=303)
                        elif act == "challenge":
                            cp_raw = _fraw(form, "counter_probe_json").strip()
                            cp_obj = None
                            if cp_raw:
                                try:
                                    cp_obj = json.loads(cp_raw)
                                except ValueError as je:
                                    raise store.StoreError(400, f"invalid counter_probe JSON: {je}") from je
                            app.run_web_write(user, lambda conn, actor: store.challenge_claim(conn, actor, {
                                "id": cid,
                                "reason": _fraw(form, "reason").strip(),
                                "counter_probe": cp_obj,
                            }))
                    except store.StoreError as e:
                        st, body = app.render_claim(cid, theme, density, user=user, notice=("bad", e.message))
                        return self._send(e.status if st == 200 else st, body, "text/html; charset=utf-8")
                    return self._redirect(f"/claim/{cid}", status=303)

            if path == "/roadmaps/new":
                user, _ = self._require_web_post(form, theme, density)
                if not user:
                    return
                vals = {
                    "title": _f1(form, "title"),
                    "section": _f1(form, "section"),
                    "status": _f1(form, "status", "active"),
                    "spec_md": _fraw(form, "spec_md").strip(),
                    "suggested_header": _fraw(form, "suggested_header").strip(),
                    "targets": _fraw(form, "targets").strip(),
                }
                targets = []
                for ln in vals["targets"].splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    toks = s.rsplit(None, 1)
                    if len(toks) == 2 and toks[1].isdigit():
                        targets.append({"target": toks[0], "size": int(toks[1])})
                    else:
                        targets.append(s)
                try:
                    rm = app.run_web_write(user, lambda conn, actor: store.create_roadmap(conn, actor, {
                        "title": vals["title"],
                        "section": vals["section"],
                        "status": vals["status"],
                        "spec_md": vals["spec_md"],
                        "suggested_header": vals["suggested_header"],
                        "targets": targets,
                    }))
                except store.StoreError as e:
                    return self._send(e.status, app.render_new_roadmap(theme, density, user=user, vals=vals, notice=("bad", e.message)), "text/html; charset=utf-8")
                return self._redirect(f"/roadmap/{rm['id']}", status=303)

            if path.startswith("/fn/") and (path.endswith("/tried") or path.endswith("/match")):
                act = "tried" if path.endswith("/tried") else "match"
                tgt = path[4:-6]
                user, _ = self._require_web_post(form, theme, density)
                if not user:
                    return
                try:
                    if act == "tried":
                        app.run_web_write(user, lambda conn, actor: store.record_tried(conn, actor, {
                            "target": tgt,
                            "what_tried": _fraw(form, "what_tried").strip(),
                            "still_differs": _f1(form, "still_differs"),
                            "suspected_cause": _f1(form, "suspected_cause"),
                        }))
                    else:
                        app.run_web_write(user, lambda conn, actor: store.record_match(conn, actor, {
                            "target": tgt,
                            "technique": _f1(form, "technique"),
                            "verdict": _f1(form, "verdict", "MATCH"),
                            "claims": _split_csv(_f1(form, "claims")),
                            "note": _f1(form, "note"),
                        }))
                except store.StoreError as e:
                    st, body = app.render_fn(tgt, theme, density, user=user, notice=("bad", e.message))
                    return self._send(e.status if st == 200 else st, body, "text/html; charset=utf-8")
                return self._redirect(f"/fn/{urllib.parse.quote(tgt, safe=':')}", status=303)

            return self._send_json(404, {"ok": False, "error": f"unknown endpoint {path!r}"})

    return Handler


class ODLServer(http.server.ThreadingHTTPServer):
    """One thread for each request, up to MAX_REQUESTS_AT_ONCE.

    Without a limit a flood starts threads until every file the process may open is taken, and then nothing is
    answered any more, not even after the flood has ended.
    """

    daemon_threads = True
    request_queue_size = 128
    request_log: reqlogm.RequestLog | None = None

    def __init__(self, *args, **kwargs):
        self._places = threading.BoundedSemaphore(MAX_REQUESTS_AT_ONCE)
        self._leaving: collections.deque[tuple[Any, float]] = collections.deque()      # (connection, when to close it)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._places.acquire(blocking=False):
            self._turn_away(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:       # no thread was started, so none gives the place back
            self._places.release()
            raise

    def _turn_away(self, request) -> None:
        """Answer that the server is busy, and leave the connection open for a moment. Closing it while the request is
        still arriving makes the system reset it, and the client then loses the answer."""
        if self.request_log is not None:
            self.request_log.write_turned_away(len(BUSY_REPLY.partition(b"\r\n\r\n")[2]))
        try:
            request.settimeout(1)
            request.sendall(BUSY_REPLY)
            request.shutdown(socket.SHUT_WR)
            request.setblocking(False)
        except OSError:
            self.close_request(request)
            return
        self._leaving.append((request, time.monotonic() + LEAVING_SECONDS))
        if len(self._leaving) > MAX_LEAVING:
            self.close_request(self._leaving.popleft()[0])

    def service_actions(self):
        """Called by the accept loop after every request and twice a second: read what turned-away clients still send,
        without waiting, and close those that are done or out of time."""
        super().service_actions()
        now = time.monotonic()
        for _ in range(len(self._leaving)):
            request, until = self._leaving.popleft()
            try:
                more = now < until and bool(request.recv(65536))
            except BlockingIOError:
                more = True
            except OSError:
                more = False
            if more:
                self._leaving.append((request, until))
            else:
                self.close_request(request)

    def server_close(self):
        super().server_close()
        while self._leaving:
            self.close_request(self._leaving.popleft()[0])

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()


def create_server(app: LibraryApp, host: str = "127.0.0.1", port: int = 8080) -> http.server.ThreadingHTTPServer:
    srv = ODLServer((host, port), make_handler(app))
    srv.request_log = app.request_log
    return srv
