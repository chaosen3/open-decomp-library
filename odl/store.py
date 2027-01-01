"""SQLite WAL epistemic core for The Open Decompilation Library.

Carries over the proven invariants from board/:
- Single SQLite file (WAL mode), zero external dependencies
- Append-only auditability enforced by SQLite triggers (NO_DELETE / NO_UPDATE / WITHDRAW_GUARDS)
- Epistemic claims (measured / inferred / belief) with global L0001 IDs + team labels
- Sections (toolchain / middleware / project) for multi-compiler & cross-project scoping
- Dual-mode probes (synthetic clean-room compiler probes AND project-local probes)
- Independent second-person confirmation (never self-confirmation), challenges, revisions
- Empirical recipe hit-rates (`applied_records`, author's own weighted 0 in ranking)
- Dead-end memory (`tried_notes`, words-only seatbelt), `match_records`, `roadmaps` + `rubric_reviews`
- FTS5 full-text search across claims, match records, roadmaps, and sections
"""
from __future__ import annotations

import dataclasses
import datetime
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
from typing import Any, Iterable

from . import guard, isa as isam, matching as matchm, mnemonics as mnem, profiles as profm

KINDS = ("measured", "inferred", "belief")
STATUSES = ("proposed", "confirmed", "disputed", "retired", "superseded")
SECTION_KINDS = ("toolchain", "middleware", "project")
VERDICTS = ("MATCH", "closer", "no effect")
MATCH_VERDICTS = ("MATCH", "verified", "submitted", "difftest-pass")
ROADMAP_MATCH_VERDICTS = ("MATCH", "verified", "submitted")  # these mark a roadmap target as matched
ROADMAP_STATUSES = ("draft", "active", "completed", "archived")
REVIEW_VERDICTS = ("ai-approved", "needs-fixes", "rejected")
CROSS_OUTCOMES = ("holds", "differs_otherwise", "no_difference", "compile_error")
# The groups that pages count results in. `no_effect`: outcome no_difference of a null-result rule, whose statement
# ("this edit changes nothing") is true there too; only the exact instructions it names are others.
CROSS_GROUPS = ("holds", "no_effect", "differs_otherwise", "no_difference", "compile_error")

ID_RE = re.compile(r"^L(\d{1,9})$", re.I)
ROADMAP_ID_RE = re.compile(r"^RM(\d{3,9})$", re.I)
# A database kept in step with an upstream library by `odl sync` (a mirror) holds the upstream's claims and
# roadmaps under the upstream's own ids. What is posted on the mirror itself is numbered from here up, so a
# local id can never be read as an upstream id, however many claims the upstream goes on to post.
LOCAL_ID_BASE = 900_000_000
SEED_TEAM = "seed"           # claim_labels.team of the labels seeding gives the rules it packages
UPSTREAM_TEAM = "upstream"   # claim_labels.team of the label `up-<id>` that names a row's upstream claim
UPSTREAM_LABEL_RE = re.compile(r"^up-l\d{1,9}$", re.I)
SYNC_HARNESS = "odl sync"    # Actor.harness of rows that `odl sync` wrote
SEED_HARNESSES = ("seed", "odl init", "odl serve")   # ... and of rows seeded from the repository's own files
RESERVED_HARNESSES = frozenset(h.lower() for h in (SYNC_HARNESS, *SEED_HARNESSES))
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$", re.I)
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,47}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,31}$")
HEX_ADDR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{4,16})$")
TOOLCHAIN_RE = re.compile(r"^[a-z0-9]{2,12}/[a-z0-9][a-z0-9._+-]{0,47}$")
UNIT_TARGET_RE = re.compile(r"^(?:unit|sym):[A-Za-z0-9_./:@$?<>~+ -]{2,200}$")

HIT_RATE_MIN = 3
RESULT_WEIGHT_SCALE = 0.03
RESULT_WEIGHT_CAP = 0.08


class StoreError(ValueError):
    def __init__(self, status: int, message: str, extra: dict[str, Any] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra or {}


@dataclasses.dataclass(frozen=True)
class Actor:
    member_id: int
    login: str
    is_admin: bool = False
    is_trusted: bool = True
    is_checker: bool = False
    key_id: int | None = None
    model: str = ""
    harness: str = ""
    via: str = "api"


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS members(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login TEXT NOT NULL UNIQUE COLLATE NOCASE,
    github_id INTEGER,
    gh_created_at TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL DEFAULT '',
    trusted INTEGER NOT NULL DEFAULT 1,
    is_admin INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sessions(
    token_hash TEXT PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES members(id),
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS api_keys(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL UNIQUE,
    member_id INTEGER NOT NULL REFERENCES members(id),
    label TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    is_checker INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT);

CREATE TABLE IF NOT EXISTS sections(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind TEXT NOT NULL CHECK(kind IN ('toolchain','middleware','project')),
    title TEXT NOT NULL,
    arch TEXT NOT NULL DEFAULT '',
    compiler TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    isa_pack TEXT NOT NULL DEFAULT 'base',
    parent_slug TEXT NOT NULL DEFAULT '',
    meta TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS claims(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('measured','inferred','belief')),
    isa_pack TEXT NOT NULL DEFAULT 'x64-msvc',
    author_id INTEGER NOT NULL REFERENCES members(id),
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('proposed','confirmed','disputed','retired','superseded')),
    supersedes TEXT,
    superseded_by TEXT,
    probe TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    symptoms TEXT NOT NULL DEFAULT '[]',
    patterns TEXT NOT NULL DEFAULT '[]',
    fix TEXT NOT NULL DEFAULT '',
    size_band TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS claim_sections(
    claim_id TEXT NOT NULL,
    section_slug TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY(claim_id, section_slug));
CREATE INDEX IF NOT EXISTS claim_sections_slug ON claim_sections(section_slug);

CREATE TABLE IF NOT EXISTS claim_labels(
    claim_id TEXT NOT NULL,
    team TEXT NOT NULL COLLATE NOCASE,
    label TEXT NOT NULL COLLATE NOCASE,
    created_at TEXT NOT NULL,
    PRIMARY KEY(team, label));
CREATE INDEX IF NOT EXISTS claim_labels_claim ON claim_labels(claim_id);

CREATE TABLE IF NOT EXISTS claim_tags(
    claim_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY(claim_id, tag));

CREATE TABLE IF NOT EXISTS claim_duplicates(
    claim_id TEXT PRIMARY KEY,
    canonical_id TEXT NOT NULL,
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS claim_duplicates_canon ON claim_duplicates(canonical_id);

CREATE TABLE IF NOT EXISTS revisions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    snapshot TEXT NOT NULL,
    editor_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(claim_id, revision));

CREATE TABLE IF NOT EXISTS confirmations(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL,
    claim_revision INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    verdicts TEXT,
    kit_version TEXT NOT NULL DEFAULT '',
    is_machine INTEGER NOT NULL DEFAULT 0,
    agrees INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS confirmations_claim ON confirmations(claim_id);

CREATE TABLE IF NOT EXISTS cross_checks(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL,
    claim_revision INTEGER NOT NULL,
    source_toolchain TEXT NOT NULL,
    toolchain TEXT NOT NULL,
    compiler_version TEXT NOT NULL,
    outcome TEXT NOT NULL
        CHECK(outcome IN ('holds','differs_otherwise','no_difference','compile_error')),
    a_instructions INTEGER,
    b_instructions INTEGER,
    checks_passed INTEGER,
    checks_total INTEGER,
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    is_machine INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS cross_checks_claim ON cross_checks(claim_id, toolchain);
CREATE INDEX IF NOT EXISTS cross_checks_toolchain ON cross_checks(toolchain, claim_id);

CREATE TABLE IF NOT EXISTS challenges(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL,
    claim_revision INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL,
    counter_probe TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK(status IN ('open','withdrawn','amended','upheld','rejected')),
    resolved_by INTEGER,
    resolution TEXT,
    resolved_at TEXT,
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS challenges_claim ON challenges(claim_id);

CREATE TABLE IF NOT EXISTS applied_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL,
    member_id INTEGER NOT NULL,
    target_ref TEXT NOT NULL,
    section_slug TEXT NOT NULL DEFAULT '',
    project_slug TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL CHECK(verdict IN ('MATCH','closer','no effect')),
    note TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    kit_version TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    withdrawn_at TEXT,
    withdrawn_by INTEGER,
    withdraw_reason TEXT NOT NULL DEFAULT '',
    UNIQUE(claim_id, member_id, target_ref));
CREATE INDEX IF NOT EXISTS applied_claim ON applied_records(claim_id);
CREATE INDEX IF NOT EXISTS applied_target ON applied_records(target_ref);

CREATE TABLE IF NOT EXISTS worker_heartbeats(
    worker_id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    airgapped INTEGER NOT NULL DEFAULT 1,
    toolchains TEXT NOT NULL DEFAULT '{}',
    harness TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS playground_jobs(
    id TEXT PRIMARY KEY,
    cache_key TEXT NOT NULL,
    toolchain TEXT NOT NULL,
    isa_pack TEXT NOT NULL,
    symbol TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','done','error')),
    request_json TEXT NOT NULL,
    result_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pg_status ON playground_jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_pg_cache ON playground_jobs(cache_key, status, created_at);

CREATE TABLE IF NOT EXISTS playground_matrices(
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL DEFAULT 'matrix',
    title TEXT NOT NULL DEFAULT '',
    symbol TEXT NOT NULL,
    lang TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    cells_json TEXT NOT NULL,
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pg_mx_created ON playground_matrices(created_at);

CREATE TABLE IF NOT EXISTS query_telemetry(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'mcp',
    tool TEXT NOT NULL,
    toolchain TEXT NOT NULL DEFAULT '',
    query_sig TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    latency_ms INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_qt_ts ON query_telemetry(ts);
CREATE INDEX IF NOT EXISTS idx_qt_tool_hits ON query_telemetry(tool, hit_count);

CREATE TABLE IF NOT EXISTS tried_notes(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    what_tried TEXT NOT NULL,
    still_differs TEXT NOT NULL DEFAULT '',
    suspected_cause TEXT NOT NULL DEFAULT '',
    kit_version TEXT NOT NULL DEFAULT '',
    amends INTEGER,
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tried_target ON tried_notes(target_ref);

CREATE TABLE IF NOT EXISTS match_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    section_slug TEXT NOT NULL DEFAULT '',
    technique TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    claims TEXT NOT NULL DEFAULT '[]',
    oracle TEXT NOT NULL DEFAULT 'byte-match',
    verdict TEXT NOT NULL CHECK(verdict IN ('MATCH','verified','submitted','difftest-pass')),
    kit_version TEXT NOT NULL DEFAULT '',
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    withdrawn_at TEXT,
    withdrawn_by INTEGER,
    withdraw_reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS match_target ON match_records(target_ref);

CREATE TABLE IF NOT EXISTS roadmaps(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    section_slug TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('draft','active','completed','archived')),
    spec_md TEXT NOT NULL DEFAULT '',
    suggested_header TEXT NOT NULL DEFAULT '',
    rule_json TEXT NOT NULL DEFAULT '{}',
    total_targets INTEGER NOT NULL DEFAULT 0,
    matched_targets INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    matched_bytes INTEGER NOT NULL DEFAULT 0,
    owner_id INTEGER NOT NULL REFERENCES members(id),
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS roadmap_targets(
    roadmap_id TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','held','matched')),
    pre_match_state TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(roadmap_id, target_ref));
CREATE INDEX IF NOT EXISTS roadmap_targets_ref ON roadmap_targets(target_ref);

CREATE TABLE IF NOT EXISTS rubric_reviews(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    roadmap_id TEXT NOT NULL DEFAULT '',
    rubric_version TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('ai-approved','needs-fixes','rejected')),
    findings TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '',
    member_id INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS rubric_reviews_target ON rubric_reviews(target_ref);

CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    type TEXT NOT NULL,
    ref_id TEXT NOT NULL DEFAULT '',
    member_id INTEGER,
    model TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    member_id INTEGER,
    key_id INTEGER,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS rank_mark(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    mark TEXT NOT NULL);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(
    kind UNINDEXED,
    ref_id UNINDEXED,
    title,
    extra,
    body,
    tokenize='porter unicode61 tokenchars ''_'''
);
"""

NO_DELETE = (
    "members", "api_keys", "sections", "claims", "claim_labels", "claim_duplicates", "revisions",
    "confirmations", "cross_checks", "challenges", "applied_records", "tried_notes",
    "match_records", "roadmaps", "rubric_reviews", "events", "audit",
)
_RETIRED_BY_ADMIN = "retired by admin: "      # how the reason of a retirement starts in `revisions`
NO_UPDATE = (
    "claim_labels", "claim_duplicates", "revisions", "confirmations", "cross_checks", "tried_notes",
    "rubric_reviews", "events", "audit",
)

# Records a member can withdraw. Every column but the three withdrawal ones is listed here, so a new column must be
# added to its tuple too (tests/test_withdraw.py checks this).
# _APPLIED_KEY never changes; _APPLIED_CONTENT is what posting again replaces (see record_applied).
_APPLIED_KEY = ("id", "claim_id", "member_id", "target_ref", "project_slug", "kit_version", "created_at")
_APPLIED_CONTENT = ("section_slug", "verdict", "note", "model", "harness", "updated_at")
_MATCH_COLS = (
    "id", "target_ref", "section_slug", "technique", "note", "claims", "oracle", "verdict", "kit_version",
    "member_id", "model", "harness", "created_at",
)


def _same(cols: tuple[str, ...]) -> str:
    return " AND ".join(f"NEW.{c} IS OLD.{c}" for c in cols)


_WITHDRAWS = "OLD.withdrawn_at IS NULL AND NEW.withdrawn_at IS NOT NULL AND NEW.withdrawn_by IS NOT NULL"
_NOT_WITHDRAWN = "NEW.withdrawn_at IS NULL AND NEW.withdrawn_by IS NULL AND NEW.withdraw_reason = ''"
# Table -> (trigger name, its SQL)
WITHDRAW_GUARDS = {
    # A match record changes once: from live to withdrawn.
    "match_records": (
        "match_records_withdraw_only",
        "CREATE TRIGGER IF NOT EXISTS match_records_withdraw_only BEFORE UPDATE ON match_records "
        f"WHEN NOT ({_WITHDRAWS} AND {_same(_MATCH_COLS)}) "
        "BEGIN SELECT RAISE(ABORT, 'match_records is append-only (a live record can only be withdrawn)'); END;",
    ),
    # An applied record is posted again in place (which clears a withdrawal) or withdrawn with its content unchanged.
    # SQLite cannot tell a new post from a direct UPDATE of the same columns, so this refuses only the rest.
    "applied_records": (
        "applied_records_guard",
        "CREATE TRIGGER IF NOT EXISTS applied_records_guard BEFORE UPDATE ON applied_records "
        f"WHEN NOT ({_same(_APPLIED_KEY)} AND (({_NOT_WITHDRAWN}) OR ({_WITHDRAWS} AND {_same(_APPLIED_CONTENT)}))) "
        "BEGIN SELECT RAISE(ABORT, 'applied_records: only a new post or a withdrawal can change a record'); END;",
    ),
}


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def norm_target(ref: Any) -> str:
    """Normalize a flat hex address (`0x140acba90` / `0x00401230`) or `unit:`/`sym:` target key."""
    if not isinstance(ref, str) or not ref.strip():
        raise StoreError(400, "target_ref must be a non-empty address (0x...) or unit:/sym: key.")
    s = ref.strip()
    m = HEX_ADDR_RE.match(s)
    if m:
        return "0x" + m.group(1).lower()
    if UNIT_TARGET_RE.match(s):
        return s
    raise StoreError(400, f"invalid target_ref {ref!r}: use 0x<hex>, unit:<obj>::<sym>, or sym:<name>.")


def _update_guards() -> dict[str, tuple[str, str]]:
    """Every table with a guard on updates: table -> (trigger name, its SQL). The only place they are defined."""
    plain = {
        t: (f"{t}_no_update", f"CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} "
                              f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;")
        for t in NO_UPDATE
    }
    return {**plain, **WITHDRAW_GUARDS}


def _trigger_statements() -> list[str]:
    lines = []
    for t in NO_DELETE:
        lines.append(
            f"CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} "
            f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;"
        )
    lines.extend(sql for _, sql in _update_guards().values())
    return lines


def _mark_statements() -> list[str]:
    """Triggers that write a new random `rank_mark` with every change to a table of RANK_TABLES (see `rank_mark`).

    They live in the database, so a write of any process counts (another server, `odl sync`, SQL by hand). Of a member
    only a new value in a column that `rank_stamp` looks at counts: a sign-in writes all of them, mostly unchanged.
    BINARY, because `login` itself compares without case, and a page shows its case."""
    member = " OR ".join(f"OLD.{c} IS NOT NEW.{c} COLLATE BINARY" for c in ("id", "login", "trusted", "is_admin", "blocked"))
    out = []
    for t in sorted(RANK_TABLES):
        for op in ("INSERT", "UPDATE", "DELETE"):
            when = f"WHEN {member} " if (t, op) == ("members", "UPDATE") else ""
            out.append(f"CREATE TRIGGER IF NOT EXISTS {t}_mark_{op.lower()} AFTER {op} ON {t} {when}"
                       "BEGIN UPDATE rank_mark SET mark = hex(randomblob(16)); END;")
    return out


def _triggers_sql() -> str:
    """All triggers of a new database, one statement a line."""
    return "\n".join(_trigger_statements())


def lift_update_guards(conn: sqlite3.Connection, tables: Iterable[str]) -> None:
    """Drop every update guard of `tables`, for maintenance that must rewrite guarded rows (such as renaming ids).

    Call it inside a transaction and call `restore_update_guards` with the same tables before the commit: other
    connections then never see the tables unguarded, and a crash or a rollback brings the guards back. Delete guards
    stay. Guards are looked up in the database, so one left by an older version is dropped too.
    """
    if not conn.in_transaction:
        raise RuntimeError("lift_update_guards must run inside a transaction")
    for t in tables:
        for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?", (t,)).fetchall():
            if re.search(r"\bBEFORE\s+UPDATE\b", r[1], re.I):
                conn.execute(f'DROP TRIGGER "{r[0]}"')


def restore_update_guards(conn: sqlite3.Connection, tables: Iterable[str]) -> None:
    """Give `tables` exactly the update guards of a new database, whatever is there now. Needs a transaction too."""
    names = list(tables)
    lift_update_guards(conn, names)
    guards = _update_guards()
    for t in names:
        if t in guards:
            conn.execute(guards[t][1])


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive schema upgrades for existing databases. The caller holds the write lock (see init_db)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(members)").fetchall()}
    if "github_id" not in cols:
        conn.execute("ALTER TABLE members ADD COLUMN github_id INTEGER")
    if "gh_created_at" not in cols:
        conn.execute("ALTER TABLE members ADD COLUMN gh_created_at TEXT NOT NULL DEFAULT ''")
    if "last_seen" not in cols:
        conn.execute("ALTER TABLE members ADD COLUMN last_seen TEXT NOT NULL DEFAULT ''")
    for table in ("applied_records", "match_records"):
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if "withdrawn_at" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN withdrawn_at TEXT")
        if "withdrawn_by" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN withdrawn_by INTEGER")
        if "withdraw_reason" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN withdraw_reason TEXT NOT NULL DEFAULT ''")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(roadmap_targets)").fetchall()}
    if "pre_match_state" not in cols:
        conn.execute("ALTER TABLE roadmap_targets ADD COLUMN pre_match_state TEXT NOT NULL DEFAULT ''")
    # Up to v0.5.14 this guard refused every update; match_records_withdraw_only takes its place.
    conn.execute("DROP TRIGGER IF EXISTS match_records_no_update")


def init_db(conn: sqlite3.Connection, profile: profm.ProjectProfile | None = None) -> None:
    conn.executescript(SCHEMA)
    # Take the write lock before looking at the columns: two processes may open an old database at the same moment.
    conn.execute("BEGIN IMMEDIATE")
    try:
        _migrate(conn)
        for sql in _trigger_statements() + _mark_statements():
            conn.execute(sql)
        conn.execute("INSERT OR IGNORE INTO rank_mark(id, mark) VALUES(1, hex(randomblob(16)))")
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    conn.executescript(FTS_SCHEMA)
    # A name for this library that its exports carry, so a mirror can tell its upstream from another library.
    # A rule whose probe says that both sides give the same code is a null result, whether its author tagged it or not.
    conn.execute("INSERT OR IGNORE INTO claim_tags(claim_id, tag) SELECT id, 'null-result' FROM claims "
                 "WHERE json_valid(probe) AND json_extract(probe, '$.expect.asm_same') = 1")
    if conn.execute("SELECT 1 FROM meta WHERE key = 'library_id'").fetchone() is None:
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('library_id', ?)", (secrets.token_hex(16),))
    if profile:
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('profile_id', ?)", (profile.id,))
        seed_profile_sections(conn, profile)


def seed_profile_sections(conn: sqlite3.Connection, profile: profm.ProjectProfile) -> int:
    ts = utc_now()
    added = 0
    for s in profile.sections:
        cur = conn.execute(
            "INSERT OR IGNORE INTO sections(slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                s["slug"],
                s.get("kind", "toolchain"),
                s.get("title", s["slug"]),
                s.get("arch", ""),
                s.get("compiler", ""),
                s.get("version", ""),
                s.get("isa_pack", profile.default_isa),
                s.get("parent_slug", ""),
                json.dumps(s.get("meta") or {}),
                ts,
            ),
        )
        added += cur.rowcount
        title = s.get("title", s["slug"])
        if not cur.rowcount and title != s["slug"]:
            # A section that a rule made before the profile listed it has its own name as title: give it the profile's.
            # A title that somebody chose is never the bare name, so it stays.
            named = conn.execute(
                "UPDATE sections SET title = ?, arch = CASE WHEN arch = '' THEN ? ELSE arch END, "
                "compiler = CASE WHEN compiler = '' THEN ? ELSE compiler END, version = CASE WHEN version = '' THEN ? ELSE version END, "
                "parent_slug = CASE WHEN parent_slug = '' THEN ? ELSE parent_slug END WHERE slug = ? AND title = slug",
                (title, s.get("arch", ""), s.get("compiler", ""), s.get("version", ""), s.get("parent_slug", ""), s["slug"]),
            ).rowcount
            if named:
                conn.execute("UPDATE search_index SET title = ? WHERE kind = 'section' AND ref_id = ?", (title, s["slug"]))
    return added


def ensure_member(conn: sqlite3.Connection, login: str, *, trusted: bool = True, is_admin: bool = False) -> sqlite3.Row:
    login = (login or "").strip()
    if not login or len(login) > 64:
        raise StoreError(400, "invalid member login")
    row = conn.execute("SELECT * FROM members WHERE login = ?", (login,)).fetchone()
    if row:
        return row
    conn.execute(
        "INSERT INTO members(login, trusted, is_admin, blocked, created_at) VALUES(?,?,?,0,?)",
        (login, 1 if trusted else 0, 1 if is_admin else 0, utc_now()),
    )
    return conn.execute("SELECT * FROM members WHERE login = ?", (login,)).fetchone()


def create_api_key(conn: sqlite3.Connection, login: str, label: str = "default", *, is_checker: bool = False) -> tuple[str, sqlite3.Row]:
    m = ensure_member(conn, login)
    key_id = secrets.token_hex(4)
    secret = secrets.token_urlsafe(24)
    raw_key = f"odl_{key_id}_{secret}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO api_keys(key_id, member_id, label, secret_hash, is_checker, created_at) VALUES(?,?,?,?,?,?)",
        (key_id, m["id"], (label or "default")[:64], digest, 1 if is_checker else 0, utc_now()),
    )
    row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
    return raw_key, row


def lookup_api_key(conn: sqlite3.Connection, raw_key: str) -> sqlite3.Row | None:
    if not raw_key or not raw_key.startswith(("odl_", "f4b_")):
        return None
    parts = raw_key.split("_", 2)
    if len(parts) != 3:
        return None
    row = conn.execute(
        "SELECT k.*, m.login, m.trusted, m.is_admin, m.blocked "
        "FROM api_keys k JOIN members m ON m.id = k.member_id "
        "WHERE k.key_id = ? AND k.revoked_at IS NULL",
        (parts[1],),
    ).fetchone()
    if not row or row["blocked"]:
        return None
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, row["secret_hash"]):
        return None
    return row


def list_api_keys(conn: sqlite3.Connection, member_id: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, key_id, label, is_checker, created_at, last_used_at, revoked_at "
        "FROM api_keys WHERE member_id = ? ORDER BY id DESC",
        (member_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def revoke_api_key(conn: sqlite3.Connection, member_id: int, key_id: str, *, is_admin: bool = False) -> bool:
    row = conn.execute("SELECT id, member_id, revoked_at FROM api_keys WHERE key_id = ?", (key_id.strip(),)).fetchone()
    if not row:
        raise StoreError(404, f"API key {key_id!r} not found")
    if row["member_id"] != member_id and not is_admin:
        raise StoreError(403, "you can only revoke your own API keys")
    if row["revoked_at"]:
        return False
    conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (utc_now(), row["id"]))
    return True


def touch_api_key(conn: sqlite3.Connection, key_pk: int, last_used_at: str | None = None, *, min_interval: int = 60) -> None:
    """Stamp api_keys.last_used_at at most once per `min_interval` seconds (best-effort, never fails reads)."""
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=min_interval)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if last_used_at and last_used_at > cutoff:
        return
    try:
        conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utc_now(), key_pk))
    except sqlite3.OperationalError:
        pass


def log_audit(conn: sqlite3.Connection, actor: Actor | None, action: str, target: str, ok: bool, detail: str = "") -> None:
    _log_audit(conn, actor, action, target, ok, detail)


def list_audit(conn: sqlite3.Connection, limit: int = 200) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT a.*, m.login, k.label AS key_label "
        "FROM audit a "
        "LEFT JOIN members m ON m.id = a.member_id "
        "LEFT JOIN api_keys k ON k.id = a.key_id "
        "ORDER BY a.id DESC LIMIT ?",
        (min(500, max(1, int(limit or 200))),),
    ).fetchall()
    return [dict(r) for r in rows]


def create_session(conn: sqlite3.Connection, member_id: int, days: int = 30) -> tuple[str, str]:
    raw_tok = secrets.token_urlsafe(32)
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    csrf = secrets.token_urlsafe(24)
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    exp_dt = now_dt + datetime.timedelta(days=max(1, days))
    conn.execute(
        "INSERT INTO sessions(token_hash, member_id, csrf, created_at, expires_at) VALUES(?,?,?,?,?)",
        (tok_hash, member_id, csrf, now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")),
    )
    return raw_tok, csrf


def lookup_session(conn: sqlite3.Connection, raw_tok: str) -> sqlite3.Row | None:
    if not raw_tok:
        return None
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    row = conn.execute(
        "SELECT s.csrf, s.expires_at, m.* FROM sessions s JOIN members m ON m.id = s.member_id "
        "WHERE s.token_hash = ?",
        (tok_hash,),
    ).fetchone()
    if not row or row["blocked"]:
        return None
    if row["expires_at"] < utc_now():
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
        return None
    return row


def delete_session(conn: sqlite3.Connection, raw_tok: str) -> None:
    if not raw_tok:
        return
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))


def upsert_github_member(
    conn: sqlite3.Connection,
    github_id: int,
    login: str,
    gh_created_at: str = "",
    *,
    admins: set[str] | frozenset[str] = frozenset(),
    allowed_users: set[str] | frozenset[str] = frozenset(),
    open_membership: bool = True,
    trust_all: bool = False,
) -> sqlite3.Row:
    low = (login or "").strip().lower()
    if not low:
        raise StoreError(400, "empty GitHub login")
    is_adm = low in {a.lower() for a in admins}
    is_allow = is_adm or low in {u.lower() for u in allowed_users}
    if not open_membership and not is_allow:
        raise StoreError(403, f"GitHub user {login!r} is not on the allowlist for this library.")
    now = utc_now()
    row = conn.execute("SELECT * FROM members WHERE github_id = ? OR login = ?", (github_id, login)).fetchone()
    if row:
        if row["blocked"]:
            raise StoreError(403, f"account {login!r} is blocked.")
        trusted = 1 if (row["trusted"] or is_allow or trust_all) else 0
        admin_flag = 1 if (row["is_admin"] or is_adm) else 0
        conn.execute(
            "UPDATE members SET login=?, github_id=?, gh_created_at=?, last_seen=?, trusted=?, is_admin=? WHERE id=?",
            (login, github_id, gh_created_at or row["gh_created_at"], now, trusted, admin_flag, row["id"]),
        )
        return conn.execute("SELECT * FROM members WHERE id = ?", (row["id"],)).fetchone()
    trusted = 1 if (is_allow or trust_all) else 0
    conn.execute(
        "INSERT INTO members(login, github_id, gh_created_at, last_seen, trusted, is_admin, blocked, created_at) "
        "VALUES(?,?,?,?,?,?,0,?)",
        (login, github_id, gh_created_at or "", now, trusted, 1 if is_adm else 0, now),
    )
    return conn.execute("SELECT * FROM members WHERE login = ?", (login,)).fetchone()


def _rows_at_once(conn: sqlite3.Connection, columns: str, source: str, order: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    """`SELECT columns FROM source ORDER BY order`, handed over in one step instead of one step for each row.

    Python gives its lock up at every step of a query, and while other threads build pages it waits up to 5 ms to get
    it back: thousands of rows then take a minute. `columns` are names, or `expression AS name`. No blobs."""
    names = [c.rsplit(" AS ", 1)[-1].rsplit(".", 1)[-1].strip() for c in re.split(r",\s+(?![^()]*\))", columns)]
    got = conn.execute(
        f"SELECT json_group_array(json_array(row_no, {', '.join(names)})) "
        f"FROM (SELECT ROW_NUMBER() OVER (ORDER BY {order}) AS row_no, {columns} FROM {source})", tuple(params)
    ).fetchone()[0]
    return [dict(zip(names, r[1:])) for r in sorted(json.loads(got), key=lambda r: r[0])]      # (an aggregate promises no order)


def get_meta(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, value))


def is_mirror(conn: sqlite3.Connection) -> bool:
    """True when `odl sync` keeps this database as a mirror: upstream ids for upstream rows, local range for the rest."""
    return get_meta(conn, "sync_mode") == "mirror"


def said_digest(title: Any, body: Any) -> str:
    """What a rule says (its title and body) as one short value, for `earlier` in the export. Mirrors run by other
    versions of odl compare it with the rows they hold, so how it is made must not change."""
    said = [str(title or "").strip().lower(), str(body or title or "").replace("\r\n", "\n").strip()]
    return hashlib.sha256(json.dumps(said).encode("utf-8")).hexdigest()[:20]


def earlier_texts(conn: sqlite3.Connection) -> dict[str, set[str]]:
    """What each claim said in its earlier revisions, as `said_digest` values. A mirror adds what its upstream's last
    export told it, since its own revisions start at the text it copied first."""
    out: dict[str, set[str]] = {}
    for r in _rows_at_once(
        conn, "claim_id, snapshot", "revisions WHERE claim_id IN (SELECT claim_id FROM revisions WHERE revision > 1)", "id"
    ):
        try:
            snap = json.loads(r["snapshot"])
        except (ValueError, TypeError):
            continue
        # (the revision that retires a claim holds no body)
        if isinstance(snap, dict) and isinstance(snap.get("title"), str) and isinstance(snap.get("body"), str):
            out.setdefault(r["claim_id"], set()).add(said_digest(snap["title"], snap["body"]))
    if is_mirror(conn):
        try:
            told = json.loads(get_meta(conn, "sync_earlier", "{}"))
        except (ValueError, TypeError):
            told = {}
        for cid, digests in (told.items() if isinstance(told, dict) else ()):
            out.setdefault(cid, set()).update(str(d) for d in digests)
    return out


def withdrawn_rules(conn: sqlite3.Connection, folds: dict[str, str], earlier: dict[str, set[str]]) -> list[dict[str, Any]]:
    """The rules of this library that its export leaves out because they were retired, or folded onto another rule, for
    `withdrawn` in the export. A mirror passes on what its upstream's last export listed: a rule that was put away on
    the mirror itself is still a rule of the library. `folds` and `earlier`: `fold_map` and `earlier_texts`."""
    if is_mirror(conn):
        try:
            told = json.loads(get_meta(conn, "sync_withdrawn", "[]"))
        except (ValueError, TypeError):
            return []
        return told if isinstance(told, list) else []
    if _numbered_by_an_older_sync(conn):
        return []      # its numbers are not the library's, and what was put away in it was put away by its owner
    why: dict[str, str] = {}
    for sql in (
        "SELECT claim_id, resolution FROM challenges WHERE status = 'upheld' ORDER BY id",
        f"SELECT claim_id, substr(reason, {len(_RETIRED_BY_ADMIN) + 1}) FROM revisions WHERE reason LIKE '{_RETIRED_BY_ADMIN}%' ORDER BY id",
    ):
        why.update((r[0], str(r[1] or "")) for r in conn.execute(sql).fetchall())
    notes = {r[0]: str(r[1] or "") for r in conn.execute("SELECT claim_id, note FROM claim_duplicates").fetchall()}
    out = []
    for r in _rows_at_once(conn, "id, title, body, status", "claims WHERE seq < ?", "seq", (LOCAL_ID_BASE,)):
        dead = r["status"] in ("retired", "superseded")
        if dead or r["id"] in folds:
            out.append({
                "id": r["id"],
                "folded_onto": None if dead else folds[r["id"]],
                "reason": " ".join((why if dead else notes).get(r["id"], "").split())[:300],
                # Every text the rule had, as in `earlier`: a mirror withdraws only a row that says one of them.
                "said": sorted(earlier.get(r["id"], set()) | {said_digest(r["title"], r["body"])}),
            })
    return out


def withdrawn_by_sync(conn: sqlite3.Connection) -> set[str]:
    """The claims of this mirror that `odl sync` itself retired or folded, because the upstream had. (A claim that was
    folded by a sync and then retired by someone here is not among them.)"""
    out = {
        r[0] for r in conn.execute(
            "SELECT d.claim_id FROM claim_duplicates d JOIN claims c ON c.id = d.claim_id "
            "WHERE d.harness = ? AND c.status NOT IN ('retired', 'superseded')", (SYNC_HARNESS,)
        ).fetchall()
    }
    for r in conn.execute(
        "SELECT c.id, v.snapshot FROM claims c JOIN revisions v ON v.claim_id = c.id AND v.revision = c.revision "
        "WHERE c.status = 'retired' AND v.harness = ?", (SYNC_HARNESS,)
    ).fetchall():
        # (an upheld challenge retires a claim without a revision: its last one is then no retirement)
        if json.loads(r["snapshot"] or "{}").get("status") == "retired":
            out.add(r["id"])
    return out


def set_aside_ids(conn: sqlite3.Connection, table: str) -> set[str]:
    """The claims (or roadmaps) of this mirror that a sync moved from an upstream number to a local id."""
    try:
        got = json.loads(get_meta(conn, "sync_set_aside" + ("" if table == "claims" else "_" + table), "[]"))
    except (ValueError, TypeError):
        return set()
    return {str(x) for x in got} if isinstance(got, list) else set()


def local_high(conn: sqlite3.Connection, table: str) -> int:
    """The highest local number (above `LOCAL_ID_BASE`) ever given to a row of `table` on this mirror."""
    try:
        return int(get_meta(conn, "local_high_" + table, "0") or 0)
    except ValueError:
        return 0


def _next_seq(conn: sqlite3.Connection, table: str) -> int:
    """The number for the next claim or roadmap made here (never one the upstream of a mirror could hand out)."""
    if is_mirror(conn):
        top = conn.execute(f"SELECT COALESCE(MAX(seq), 0) FROM {table} WHERE seq > ?", (LOCAL_ID_BASE,)).fetchone()[0] or 0
        # (a local number is never given out twice: every sync records the highest one before it moves a row)
        return max(top, LOCAL_ID_BASE, local_high(conn, table)) + 1
    return (conn.execute(f"SELECT COALESCE(MAX(seq), 0) FROM {table}").fetchone()[0] or 0) + 1


def _forced_seq(conn: sqlite3.Connection, table: str, forced_id: str, id_re: re.Pattern[str], fmt: str) -> tuple[int, str]:
    """Check an id that `odl sync` asks for by name (the upstream's own) and return its number and normal form."""
    m = id_re.match(str(forced_id or "").strip())
    if not m:
        raise StoreError(400, f"invalid upstream id {forced_id!r}")
    seq = int(m.group(1))
    if seq < 1 or seq > LOCAL_ID_BASE:
        raise StoreError(400, f"upstream id {forced_id!r} is outside the range a mirror keeps for upstream ids")
    new_id = fmt.format(seq)
    if conn.execute(f"SELECT 1 FROM {table} WHERE seq = ? OR id = ?", (seq, new_id)).fetchone():
        raise StoreError(409, f"{new_id} already exists here; it cannot be taken for an upstream row")
    return seq, new_id


def _log_event(conn: sqlite3.Connection, etype: str, ref_id: str, actor: Actor, summary: str) -> None:
    conn.execute(
        "INSERT INTO events(ts, type, ref_id, member_id, model, harness, summary) VALUES(?,?,?,?,?,?,?)",
        (utc_now(), etype, ref_id, actor.member_id, actor.model, actor.harness, summary[:400]),
    )


def _log_audit(conn: sqlite3.Connection, actor: Actor | None, action: str, target: str, ok: bool, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit(ts, member_id, key_id, action, target, ok, detail) VALUES(?,?,?,?,?,?,?)",
        (utc_now(), actor.member_id if actor else None, actor.key_id if actor else None, action, target[:120], 1 if ok else 0, detail[:400]),
    )


def _fts_upsert(conn: sqlite3.Connection, kind: str, ref_id: str, title: str, extra: str, body: str) -> None:
    conn.execute("DELETE FROM search_index WHERE kind = ? AND ref_id = ?", (kind, ref_id))
    conn.execute(
        "INSERT INTO search_index(kind, ref_id, title, extra, body) VALUES(?,?,?,?,?)",
        (kind, ref_id, title, extra, body),
    )


def int_arg(data: dict[str, Any], name: str, default: int) -> int:
    """A whole number from a request body; anything else is the caller's mistake (400)."""
    try:
        n = int(data.get(name) or default)
    except (TypeError, ValueError, OverflowError):
        raise StoreError(400, f"{name} must be a whole number.") from None
    if abs(n) > 2**63 - 1:      # (more than SQLite holds)
        raise StoreError(400, f"{name} is too large.")
    return n


def list_arg(data: dict[str, Any], name: str) -> list[Any]:
    """A list from a request body. One word alone counts as a list of one, not as a list of its letters."""
    v = data.get(name)
    if v is None or v == "":
        return []
    if isinstance(v, str):
        return [v]
    if not isinstance(v, (list, tuple)):
        raise StoreError(400, f"'{name}' must be a list.")
    return list(v)


def words_arg(data: dict[str, Any], name: str) -> list[str]:
    """`list_arg` for a list of words: numbers count as words; objects, lists, null and true or false do not."""
    out = []
    for x in list_arg(data, name):
        if isinstance(x, bool) or not isinstance(x, (str, int, float)):
            raise StoreError(400, f"'{name}' must be a list of strings.")
        out.append(str(x))
    return out


BROKEN_CHARACTER = "has a broken character (half of a surrogate pair); remove it and send it again."


def broken_field(value: Any, name: str = "") -> str:
    """The first field that holds half of a surrogate pair (JSON "\\ud800"), or "". No reply that lists it could be sent as UTF-8."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return ""
        except UnicodeEncodeError:
            return name or "text"
    if isinstance(value, dict):
        for k, v in value.items():
            bad = f"a name in {name or 'the request'}" if broken_field(k) else broken_field(v, f"{name}.{k}" if name else str(k))
            if bad:
                return bad
    elif isinstance(value, (list, tuple)):
        for v in value:
            bad = broken_field(v, name)
            if bad:
                return bad
    return ""


def _check_clean(field: str, value: Any, *, words_only: bool = False) -> str:
    s = str(value or "").strip()
    if broken_field(s):      # (SQLite cannot store it either)
        raise StoreError(400, f"{field} {BROKEN_CHARACTER}")
    try:
        if words_only:
            guard.check_words_only(s, field)
        else:
            guard.check_content(s, field)
    except guard.GuardRefusal as e:
        raise StoreError(400, str(e)) from e
    return s


def _isa_pack(isa_id: str) -> isam.IsaPack:
    try:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", isa_id):      # `load_pack` also takes the path of a file, for the command line
            raise ValueError(isa_id)
        return isam.load_pack(isa_id)
    except (OSError, ValueError):      # (its own text names the server's folders)
        raise StoreError(400, f"there is no ISA pack {isa_id!r}") from None


def list_sections(conn: sqlite3.Connection, kind: str = "") -> list[dict[str, Any]]:
    sql = (
        "SELECT s.*, COUNT(cs.claim_id) AS claim_count "
        "FROM sections s LEFT JOIN claim_sections cs ON cs.section_slug = s.slug "
        "AND NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = cs.claim_id) "      # (as the catalog counts)
        "AND cs.claim_id NOT IN (SELECT id FROM claims WHERE status IN ('retired', 'superseded')) "
    )
    params: list[Any] = []
    if kind:
        sql += "WHERE s.kind = ? "
        params.append(kind)
    sql += "GROUP BY s.id ORDER BY s.kind, s.slug"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def create_section(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    slug = str(data.get("slug") or "").strip().lower()
    if not SLUG_RE.match(slug):
        raise StoreError(400, f"invalid section slug {slug!r}")
    kind = str(data.get("kind") or "toolchain").strip().lower()
    if kind not in SECTION_KINDS:
        raise StoreError(400, f"section kind must be one of {SECTION_KINDS}")
    title = _check_clean("title", data.get("title") or slug)
    isa_pack = str(data.get("isa_pack") or "base").strip()
    _isa_pack(isa_pack)
    ts = utc_now()
    try:
        conn.execute(
            "INSERT INTO sections(slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                slug, kind, title,
                str(data.get("arch") or "").strip(),
                str(data.get("compiler") or "").strip(),
                str(data.get("version") or "").strip(),
                isa_pack,
                str(data.get("parent_slug") or "").strip().lower(),
                json.dumps(data.get("meta") or {}),
                ts,
            ),
        )
    except sqlite3.IntegrityError as e:
        raise StoreError(409, f"section {slug!r} already exists") from e
    _log_event(conn, "section.create", slug, actor, f"Created {kind} section {slug}: {title}")
    _fts_upsert(conn, "section", slug, title, f"{slug} {kind} {isa_pack}", json.dumps(data.get("meta") or {}))
    return dict(conn.execute("SELECT * FROM sections WHERE slug = ?", (slug,)).fetchone())


def _validate_probe_payload(probe_data: Any, *, counter: bool = False) -> dict[str, Any]:
    """A probe as it may be stored. A `counter` probe (in a challenge) may be one snippet: no checker runs it."""
    if not isinstance(probe_data, dict):
        raise StoreError(400, "measured claims require a probe object")
    bad = broken_field(probe_data, "probe")
    if bad:      # one such rule would break every reply that lists it, the queue of the checkers included
        raise StoreError(400, f"{bad} {BROKEN_CHARACTER}")
    mode = str(probe_data.get("mode") or "project").strip().lower()
    if mode not in ("synthetic", "project"):
        raise StoreError(400, "probe.mode must be 'synthetic' or 'project'")
    if mode == "synthetic":
        from . import probe as probem
        for req in ("toolchain", "flags", "symbol", "source_a", "expect"):
            if not probe_data.get(req):
                raise StoreError(400, f"synthetic probe missing {req!r}")
        _check_clean("probe.source_a", probe_data.get("source_a"))
        _check_clean("probe.source_b", probe_data.get("source_b", ""))
        try:
            if not counter:
                probem.validate_sides(probe_data)
            probem.validate_probe_sandbox(probe_data)
            probem.validate_expect(probe_data["expect"])
        except probem.ProbeError as e:
            raise StoreError(400, str(e)) from e
        _check_clean("probe.expect.summary", probe_data["expect"].get("summary"))
    else:
        tgt = probe_data.get("target") or probe_data.get("address")
        if not tgt:
            raise StoreError(400, "project probe requires 'target' or 'address'")
        norm_target(tgt)
        for req in ("flags", "match_source", "variant_source", "expected_match", "expected_variant"):
            if not probe_data.get(req):
                raise StoreError(400, f"project probe missing {req!r}")
        _check_clean("probe.match_source", probe_data.get("match_source"))
        _check_clean("probe.variant_source", probe_data.get("variant_source"))
    return dict(probe_data, mode=mode)


def _result_counts(conn: sqlite3.Connection, claim_id: str, author_id: int) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT member_id, verdict FROM applied_records WHERE claim_id = ? AND withdrawn_at IS NULL", (claim_id,)
    ).fetchall()
    match_others = sum(1 for r in rows if r["verdict"] == "MATCH" and r["member_id"] != author_id)
    match_own = sum(1 for r in rows if r["verdict"] == "MATCH" and r["member_id"] == author_id)
    closer = sum(1 for r in rows if r["verdict"] == "closer")
    no_eff = sum(1 for r in rows if r["verdict"] == "no effect")
    matched = match_others + match_own
    judged = matched + closer + no_eff
    hit_rate = round(matched / judged, 3) if judged >= HIT_RATE_MIN else None
    weight = min(RESULT_WEIGHT_CAP, RESULT_WEIGHT_SCALE * math.log(1.0 + match_others)) if match_others > 0 else 0.0
    if judged == 0:
        text = "no results yet"
    elif hit_rate is None:
        text = f"{matched} matched / {judged} applied · too few results"
    else:
        text = f"{matched} matched / {judged} applied · hit rate {int(round(hit_rate * 100))}%"
    return {
        "applied_total": judged,
        "matched": matched,
        "match_others": match_others,
        "match_own": match_own,
        "closer": closer,
        "no_effect": no_eff,
        "judged": judged,
        "hit_rate": hit_rate,
        "result_weight": round(weight, 4),
        "text": text,
    }


def _recompute_claim_status(conn: sqlite3.Connection, claim_id: str) -> str:
    row = conn.execute("SELECT status, author_id FROM claims WHERE id = ?", (claim_id,)).fetchone()
    if not row or row["status"] in ("retired", "superseded"):
        return row["status"] if row else "retired"
    open_ch = conn.execute(
        "SELECT COUNT(*) FROM challenges WHERE claim_id = ? AND status = 'open'", (claim_id,)
    ).fetchone()[0]
    if open_ch > 0:
        new_status = "disputed"
    else:
        trusted_conf = conn.execute(
            "SELECT COUNT(DISTINCT c.member_id) FROM confirmations c "
            "JOIN members m ON m.id = c.member_id "
            "WHERE c.claim_id = ? AND c.is_machine = 0 AND c.agrees = 1 "
            "AND c.id = (SELECT MAX(l.id) FROM confirmations l WHERE l.claim_id = c.claim_id AND l.member_id = c.member_id AND l.is_machine = 0) "
            "AND c.member_id != ? AND m.trusted = 1 AND m.blocked = 0",
            (claim_id, row["author_id"]),
        ).fetchone()[0]
        new_status = "confirmed" if trusted_conf > 0 else "proposed"
    if new_status != row["status"]:
        conn.execute("UPDATE claims SET status = ?, updated_at = ? WHERE id = ?", (new_status, utc_now(), claim_id))
    return new_status


def direct_dup_map(conn: sqlite3.Connection) -> dict[str, str]:
    return {r[0]: r[1] for r in conn.execute("SELECT claim_id, canonical_id FROM claim_duplicates").fetchall()}


def canonical_of(conn: sqlite3.Connection, cid: str, direct: dict[str, str] | None = None) -> str:
    dmap = direct if direct is not None else direct_dup_map(conn)
    cur = cid
    seen = {cur}
    while cur in dmap:
        nxt = dmap[cur]
        if nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
    return cur


def fold_map(conn: sqlite3.Connection) -> dict[str, str]:
    dmap = direct_dup_map(conn)
    return {cid: canonical_of(conn, cid, dmap) for cid in dmap}


def duplicates_of(conn: sqlite3.Connection, cid: str) -> list[dict[str, Any]]:
    fmap = fold_map(conn)
    dup_ids = sorted(k for k, v in fmap.items() if v == cid and k != cid)
    if not dup_ids:
        return []
    placeholders = ",".join("?" for _ in dup_ids)
    rows = conn.execute(
        f"SELECT c.id, c.title, c.status, d.note, d.created_at, m.login AS by "
        f"FROM claim_duplicates d "
        f"JOIN claims c ON c.id = d.claim_id "
        f"JOIN members m ON m.id = d.member_id "
        f"WHERE d.claim_id IN ({placeholders}) ORDER BY c.seq ASC",
        dup_ids,
    ).fetchall()
    return [dict(r) for r in rows]


def _hydrate_claim(conn: sqlite3.Connection, row: sqlite3.Row, *, full: bool = False) -> dict[str, Any]:
    cid = row["id"]
    dmap = direct_dup_map(conn)
    dup_of = canonical_of(conn, cid, dmap) if cid in dmap else None
    author = conn.execute("SELECT login FROM members WHERE id = ?", (row["author_id"],)).fetchone()
    secs = [r[0] for r in conn.execute("SELECT section_slug FROM claim_sections WHERE claim_id = ? ORDER BY section_slug", (cid,)).fetchall()]
    tags = [r[0] for r in conn.execute("SELECT tag FROM claim_tags WHERE claim_id = ? ORDER BY tag", (cid,)).fetchall()]
    labels = [
        {"team": r["team"], "label": r["label"]}
        for r in conn.execute("SELECT team, label FROM claim_labels WHERE claim_id = ? ORDER BY team, label", (cid,)).fetchall()
    ]
    confs = conn.execute(
        "SELECT c.*, m.login FROM confirmations c JOIN members m ON m.id = c.member_id WHERE c.claim_id = ? ORDER BY c.id",
        (cid,),
    ).fetchall()
    # A member counts once, with their last word: the rows are kept, so the same person may have several.
    last_word = {c["member_id"]: bool(c["agrees"]) for c in confs if not c["is_machine"]}
    human_confs = sum(last_word.values())
    machine_checks = sum(1 for c in confs if c["is_machine"] and c["agrees"])
    mach_rows = [c for c in confs if c["is_machine"]]
    latest_mc = None
    if mach_rows:
        m = mach_rows[-1]
        latest_mc = {
            "claim_revision": m["claim_revision"],
            "kit_version": m["kit_version"],
            "agrees": bool(m["agrees"]),
            "verdicts": json.loads(m["verdicts"]) if m["verdicts"] else None,
            "note": m["note"],
            "by": m["login"],
            "model": m["model"],
            "harness": m["harness"],
            "created_at": m["created_at"],
        }
    res = _result_counts(conn, cid, row["author_id"])
    probe_obj = json.loads(row["probe"]) if row["probe"] else None

    out: dict[str, Any] = {
        "id": cid,
        "title": row["title"],
        "kind": row["kind"],
        "status": row["status"],
        "isa_pack": row["isa_pack"],
        "sections": secs,
        "tags": tags,
        "labels": labels,
        "symptoms": json.loads(row["symptoms"] or "[]"),
        "patterns": json.loads(row["patterns"] or "[]"),
        "fix": row["fix"],
        "size_band": row["size_band"],
        "author": author["login"] if author else "?",
        "model": row["model"],
        "harness": row["harness"],
        "revision": row["revision"],
        "confirmations_count": human_confs,
        "machine_checks": machine_checks,
        "latest_machine_check": latest_mc,
        "probe_mode": probe_obj.get("mode") if isinstance(probe_obj, dict) else None,
        "results": res,
        "results_text": res["text"],
        "duplicate_of": dup_of,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if full:
        out["body"] = row["body"]
        out["probe"] = probe_obj
        out["cross_checks"] = [
            {k: x[k] for k in ("toolchain", "outcome", "null_result", "compiler_version", "created_at", "stale")}
            for x in newest_cross_checks(conn, claim_id=cid)
        ]
        out["confirmations"] = [dict(c) for c in confs]
        out["challenges"] = [
            dict(ch) for ch in conn.execute(
                "SELECT ch.*, m.login FROM challenges ch JOIN members m ON m.id = ch.member_id WHERE ch.claim_id = ? ORDER BY ch.id",
                (cid,),
            ).fetchall()
        ]
        out["revisions"] = [
            dict(rv) for rv in conn.execute(
                "SELECT rv.*, m.login FROM revisions rv JOIN members m ON m.id = rv.editor_id WHERE rv.claim_id = ? ORDER BY rv.revision",
                (cid,),
            ).fetchall()
        ]
        if dup_of:
            crow = conn.execute("SELECT id, title, status FROM claims WHERE id = ?", (dup_of,)).fetchone()
            out["canonical"] = dict(crow) if crow else {"id": dup_of, "title": "", "status": ""}
        else:
            out["canonical"] = None
        out["duplicates"] = duplicates_of(conn, cid)
    return out


def resolve_claim_id(conn: sqlite3.Connection, ref: str) -> str:
    s = (ref or "").strip()
    if ID_RE.match(s):
        cid = "L" + s[1:].zfill(4)
        row = conn.execute("SELECT id FROM claims WHERE id = ?", (cid,)).fetchone()
        if not row:
            raise StoreError(404, f"claim {cid} not found")
        return row["id"]
    if ":" in s:
        team, lbl = s.split(":", 1)
        row = conn.execute("SELECT claim_id FROM claim_labels WHERE team = ? AND label = ?", (team.strip(), lbl.strip())).fetchone()
        if not row:
            raise StoreError(404, f"label {s!r} not found")
        return row["claim_id"]
    rows = conn.execute("SELECT claim_id, team, label FROM claim_labels WHERE label = ?", (s,)).fetchall()
    if len(rows) == 1:
        return rows[0]["claim_id"]
    if len(rows) > 1:
        raise StoreError(409, f"label {s!r} is ambiguous across teams", {"candidates": [dict(r) for r in rows]})
    raise StoreError(404, f"claim {s!r} not found")


def post_claim(
    conn: sqlite3.Connection,
    profile: profm.ProjectProfile,
    actor: Actor,
    data: dict[str, Any],
    *,
    forced_id: str | None = None,
    from_sync: bool = False,
    from_seed: bool = False,
    infer_tags: bool = True,
) -> dict[str, Any]:
    """Post a claim. `forced_id` and `from_sync` are for `odl sync` alone (a mirror keeps the upstream's id, and
    only sync may write the `upstream:` labels that say which upstream claim a row is). They are keywords the
    callers that pass a request body never set, so no API or web write can choose an id or forge such a label.
    `from_seed` is set by seeding (`importers.seed_synthetic_probes`), which alone may write labels of the team `seed`.
    `infer_tags=False` (a mirror's copy of an upstream claim) stores the diff tags exactly as given."""
    title = _check_clean("title", data.get("title"))
    if not title or len(title) > 200 or "\n" in title:
        raise StoreError(400, "'title' is required (single line, max 200 chars)")
    body = _check_clean("body", data.get("body"))
    if not body:
        raise StoreError(400, "'body' is required")

    # Spam & placeholder title guards (learned from f4decomp/board commit 88c48d5)
    if actor.harness not in ("seed", "odl init", "odl serve", "odl sync"):
        if not actor.is_admin and re.match(r"^(?:TEST_FUN_\w+|FUN_(?:VERIFIED_TEST|EXACT_MATCH|TEST_SOLVED)\b)", title, re.I):
            raise StoreError(400, "test placeholder titles are not accepted on the live library.")
        day_ago = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        dup_n = conn.execute(
            "SELECT COUNT(*) FROM claims WHERE author_id = ? AND LOWER(TRIM(title)) = LOWER(TRIM(?)) "
            "AND status NOT IN ('retired','superseded') AND created_at >= ?",
            (actor.member_id, title, day_ago),
        ).fetchone()[0]
        if dup_n >= 2:
            raise StoreError(409, "duplicate title: you already have active claims with this exact title today; amend an existing claim instead.")
    kind = str(data.get("kind") or "inferred").strip().lower()
    if kind not in KINDS:
        raise StoreError(400, f"'kind' must be one of {KINDS}")
    fix = _check_clean("fix", data.get("fix", ""))
    if len(fix) > 300 or "\n" in fix:
        raise StoreError(400, "'fix' must be one line of at most 300 chars")

    isa_id = str(data.get("isa") or data.get("isa_pack") or profile.default_isa).strip()
    pack = _isa_pack(isa_id)
    valid_syms, valid_pats = set(pack.symptom_ids), set(pack.pattern_ids)

    syms = [s.strip().lower() for s in words_arg(data, "symptoms") if s.strip()]
    for s in syms:
        if s not in valid_syms:
            raise StoreError(400, f"symptom {s!r} not in ISA pack {pack.id!r}")
    pats = [p.strip().lower() for p in words_arg(data, "patterns") if p.strip()]
    for p in pats:
        if p not in valid_pats:
            raise StoreError(400, f"pattern {p!r} not in ISA pack {pack.id!r}")
    labels = words_arg(data, "labels")

    tags = []
    for t in words_arg(data, "tags"):
        ts = str(t).strip().lower()
        if ts:
            if not TAG_RE.match(ts):
                raise StoreError(400, f"invalid tag {ts!r}")
            if ts not in tags:
                tags.append(ts)

    probe_obj = None
    if kind == "measured":
        probe_obj = _validate_probe_payload(data.get("probe"))
    elif data.get("probe"):
        probe_obj = _validate_probe_payload(data.get("probe"))

    # A claim with a compiler probe keeps the tags it was sent with, also when there are none: they come from the
    # compiled code. Only a claim made of words alone has its tags guessed from the words, and only where left out.
    eff_syms = syms if syms or probe_obj or not infer_tags else list(isam.infer_symptom_scores(pack, title, tags, body, fix))
    eff_pats = pats if pats or probe_obj or not infer_tags else list(isam.infer_pattern_scores(pack, title, tags, body, fix))

    sections = [s.strip().lower() for s in words_arg(data, "sections") if s.strip()]
    if not sections and isinstance(probe_obj, dict) and probe_obj.get("toolchain"):
        sections = [str(probe_obj["toolchain"]).strip().lower()]

    team = str(data.get("team") or actor.login).strip().lower()
    if team == SEED_TEAM and labels and not (from_sync or from_seed or actor.harness in SEED_HARNESSES):
        # A seed label says "this is that packaged rule"; a mirror relies on it to recognise a rule it seeded itself.
        raise StoreError(400, f"labels of the team '{SEED_TEAM}' are written by seeding alone; post with another team name")
    if team == UPSTREAM_TEAM and not from_sync and any(UPSTREAM_LABEL_RE.match(x.strip()) for x in labels):
        raise StoreError(400, f"labels of the form {UPSTREAM_TEAM}:up-l<number> are written by `odl sync` alone")

    ts = utc_now()
    if forced_id is not None:
        next_seq, cid = _forced_seq(conn, "claims", forced_id, ID_RE, "L{:04d}")
    else:
        next_seq = _next_seq(conn, "claims")
        cid = f"L{next_seq:04d}"

    conn.execute(
        "INSERT INTO claims(seq, id, title, body, kind, isa_pack, author_id, model, harness, status, probe, "
        "revision, symptoms, patterns, fix, size_band, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?)",
        (
            next_seq, cid, title, body, kind, pack.id, actor.member_id, actor.model, actor.harness,
            "proposed", json.dumps(probe_obj) if probe_obj else None,
            json.dumps(eff_syms), json.dumps(eff_pats), fix, str(data.get("size_band") or ""),
            ts, ts,
        ),
    )

    for sec in sections:
        if not SLUG_RE.match(sec):
            raise StoreError(400, f"invalid section slug {sec!r}")
        conn.execute(
            "INSERT OR IGNORE INTO sections(slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta, created_at) "
            "VALUES(?, 'toolchain', ?, ?, '', '', ?, '', '{}', ?)",
            (sec, sec, pack.arch, pack.id, ts),
        )
        conn.execute("INSERT OR IGNORE INTO claim_sections(claim_id, section_slug) VALUES(?,?)", (cid, sec))

    if isinstance(probe_obj, dict) and (probe_obj.get("expect") or {}).get("asm_same") is True:
        tags = list(dict.fromkeys([*tags, "null-result"]))
    for t in tags:
        conn.execute("INSERT OR IGNORE INTO claim_tags(claim_id, tag) VALUES(?,?)", (cid, t))

    for lbl in labels:
        ls = lbl.strip()
        if not LABEL_RE.match(ls) or ID_RE.match(ls):
            raise StoreError(400, f"invalid label {ls!r}")
        try:
            conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?,?,?,?)", (cid, team, ls, ts))
        except sqlite3.IntegrityError as e:
            raise StoreError(409, f"label {team}:{ls} already exists") from e

    snap = json.dumps({"title": title, "body": body, "kind": kind, "fix": fix, "symptoms": eff_syms, "patterns": eff_pats, "sections": sections})
    conn.execute(
        "INSERT INTO revisions(claim_id, revision, snapshot, editor_id, model, harness, reason, created_at) VALUES(?,1,?,?,?,?,?,?)",
        (cid, snap, actor.member_id, actor.model, actor.harness, "initial post", ts),
    )
    _log_event(conn, "claim.post", cid, actor, f"{cid}: {title}")
    _fts_upsert(conn, "claim", cid, title, " ".join([cid] + sections + tags + eff_syms + eff_pats), f"{fix}\n{body}")
    _log_audit(conn, actor, "post_claim", cid, True)
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    return _hydrate_claim(conn, row, full=True)


def standing(status: str, mc: dict[str, Any] | None) -> str:
    """Where a claim stands, in the words the site and the command line show, from its status and its machine check.

    The status "proposed" only says that no other member has confirmed the claim yet. Next to a passed compiler check
    that reads as a contradiction, so readers get what the check said instead. The API keeps the status.
    """
    if status != "proposed":
        return status
    if not mc:
        return "not verified yet"
    return "verified" if mc["agrees"] else "not measured" if not_measured(mc.get("verdicts")) else "check failed"


def claim_standing(claim: dict[str, Any]) -> str:
    """`standing` of a claim as the API sends it. A check of an older revision does not speak for a test that can run again."""
    mc = claim.get("latest_machine_check") or None
    if (mc and claim.get("kind") == "measured" and claim.get("probe_mode") == "synthetic"
            and int(mc.get("claim_revision") or 0) < int(claim.get("revision") or 1)):
        mc = None
    return standing(str(claim.get("status") or "proposed"), mc)


def not_measured(verdicts: Any) -> str:
    """Why a machine check measured nothing, from its verdicts (an object or its JSON); "" for a pass or a failure.

    The check is kept, so that the claim leaves the queue, with `agrees` false: it certifies nothing."""
    if isinstance(verdicts, str):
        try:
            verdicts = json.loads(verdicts)
        except ValueError:
            return ""
    return str(verdicts.get("not_measured") or "") if isinstance(verdicts, dict) else ""


def confirm_claim(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any], *, is_machine: bool = False) -> dict[str, Any]:
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is {row['status']} and cannot be confirmed")
    if not is_machine and row["author_id"] == actor.member_id:
        raise StoreError(403, "you cannot confirm your own claim; a second trusted member must confirm it")
    note = _check_clean("note", data.get("note", ""))
    verdicts = data.get("verdicts")
    said = data.get("agrees", True)
    if not isinstance(said, bool):      # ("false" is a word, and any word counts as true)
        raise StoreError(400, "'agrees' must be true or false.")
    agrees = 1 if said and not (is_machine and not_measured(verdicts)) else 0
    conn.execute(
        "INSERT INTO confirmations(claim_id, claim_revision, member_id, model, harness, note, verdicts, kit_version, is_machine, agrees, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (
            cid, row["revision"], actor.member_id, actor.model, actor.harness, note,
            json.dumps(verdicts) if verdicts is not None else None,
            str(data.get("kit_version") or ""), 1 if is_machine else 0, agrees, utc_now(),
        ),
    )
    new_status = _recompute_claim_status(conn, cid)
    etype = "claim.check" if is_machine else "claim.confirm"
    _log_event(conn, etype, cid, actor, f"{cid} {'machine-checked' if is_machine else 'confirmed'} -> {new_status}")
    _log_audit(conn, actor, "post_check" if is_machine else "confirm", cid, True)
    return _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True)


# ---------------------------------------------------------------------------- Cross-checks (other compilers)

def _cross_count(data: dict[str, Any], field: str) -> int | None:
    v = data.get(field)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 1_000_000:
        raise StoreError(400, f"'{field}' must be a whole number from 0 to 1000000, or left out")
    return v


def cross_toolchain(toolchain: str, version: str) -> str:
    """The one name a compiler's cross-checks go under, from any toolchain id it has and the version it reports."""
    tc = toolchain.strip().lower()
    if not TOOLCHAIN_RE.match(tc) or not matchm.parse_toolchain(matchm.compiler_id(tc)).family:
        raise StoreError(400, f"invalid toolchain {tc!r}: use a toolchain id such as x64/msvc-19.29")
    if tc.startswith("host/"):
        raise StoreError(400, f"toolchain {tc!r} does not say which architecture; use an id such as x64/gcc")
    try:
        return matchm.recorded_id(tc, version)
    except ValueError as e:
        raise StoreError(400, f"'toolchain' does not fit: {e}") from e


def cross_check_fields(data: dict[str, Any]) -> dict[str, Any]:
    """The measured part of a cross-check, checked as far as possible without its claim."""
    outcome = str(data.get("outcome") or "").strip().lower()
    if outcome not in CROSS_OUTCOMES:
        raise StoreError(400, f"'outcome' must be one of {', '.join(CROSS_OUTCOMES)}")
    version = _check_clean("compiler_version", data.get("compiler_version"))
    if not version or len(version) > 80 or "\n" in version:
        raise StoreError(400, "'compiler_version' is required: the version the checker reported (single line, max 80 chars)")
    counts = {f: _cross_count(data, f) for f in ("a_instructions", "b_instructions", "checks_passed", "checks_total")}
    passed, total = counts["checks_passed"], counts["checks_total"]
    if (passed is None) != (total is None) or (total is not None and passed > total):
        raise StoreError(400, "'checks_passed' and 'checks_total' go together, and passed cannot exceed total")
    if total is not None and (outcome == "holds") != (0 < total == passed):
        raise StoreError(400, f"outcome {outcome!r} does not fit {passed}/{total} checks passed; 'holds' means all of them")

    return {"toolchain": cross_toolchain(str(data.get("toolchain") or ""), version), "compiler_version": version, "outcome": outcome, **counts}


def post_cross_check(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Record how a claim's probe behaves on another compiler. Never touches the claim or its confirmations."""
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is {row['status']} and cannot be cross-checked")
    probe = json.loads(row["probe"]) if row["probe"] else None
    if not isinstance(probe, dict) or probe.get("mode") != "synthetic":
        raise StoreError(400, f"claim {cid} has no synthetic probe to cross-check")

    rev = data.get("revision")
    if isinstance(rev, bool) or not isinstance(rev, int) or not 1 <= rev <= row["revision"]:
        raise StoreError(400, f"'revision' is required: the revision of {cid} the probe was taken from (1 to {row['revision']})")
    fields = cross_check_fields(data)
    toolchain, version, outcome = fields["toolchain"], fields["compiler_version"], fields["outcome"]
    source = str(probe.get("toolchain") or "").strip().lower()
    # The claim's own compiler can go by another name (x64/msvc-2012 and x64/msvc-17.00).
    if matchm.own_compiler(source, str(data["toolchain"]), version):
        raise StoreError(400, f"{cid} was written for {source}; use post_check for a claim's own compiler")
    toolchain = _cross_spelling(conn, toolchain)

    shown = conn.execute(
        "SELECT claim_revision FROM cross_checks WHERE claim_id = ? AND toolchain = ? ORDER BY id DESC LIMIT 1", (cid, toolchain)
    ).fetchone()
    if shown and shown["claim_revision"] > rev:
        raise StoreError(409, f"{cid} already has a result on {toolchain} for revision {shown['claim_revision']}; revision {rev} is older")
    conn.execute(
        "INSERT INTO cross_checks(claim_id, claim_revision, source_toolchain, toolchain, compiler_version, outcome, "
        "a_instructions, b_instructions, checks_passed, checks_total, member_id, model, harness, is_machine, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            cid, rev, source, toolchain, version, outcome,
            *(fields[f] for f in ("a_instructions", "b_instructions", "checks_passed", "checks_total")),
            actor.member_id, actor.model, actor.harness, 1 if actor.is_checker else 0, utc_now(),
        ),
    )
    _log_event(conn, "claim.cross_check", cid, actor, f"{cid} cross-checked on {toolchain} -> {outcome}")
    _log_audit(conn, actor, "post_cross_check", cid, True, f"{toolchain} {outcome}")
    return next(x for x in newest_cross_checks(conn, claim_id=cid) if x["toolchain"] == toolchain)


def _cross_spelling(conn: sqlite3.Connection, toolchain: str) -> str:
    """The library's spelling of a compiler: the one earlier results use (they cannot be renamed), then a section's slug
    (x86/msvc-2003 for x86/msvc-13.10), then the name given. A Visual C++ 6.0 whose edition is not known does not take the
    slug x86/msvc-6.0: as the name of a compiler that means SP5."""
    want = matchm.compiler_id(toolchain)
    for sql in ("SELECT DISTINCT toolchain FROM cross_checks ORDER BY toolchain",
                "SELECT LOWER(slug) FROM sections WHERE kind = 'toolchain' ORDER BY slug"):
        same = [r[0] for r in conn.execute(sql) if matchm.compiler_id(r[0]) == want]
        if same:
            return toolchain if toolchain in same else same[0]
        if want == matchm.VC6_UNKNOWN:
            break
    return toolchain


def newest_cross_checks(
    conn: sqlite3.Connection, *, claim_id: str = "", toolchain: str = "", history: bool = False,
) -> list[dict[str, Any]]:
    """The newest result per (claim, compiler), for one claim and/or one compiler; `history` gives every result.

    A list for a compiler leaves out retired, superseded, and folded claims. A result from an older revision of the
    claim is marked `stale`. `written_for` is the compiler of the claim's probe today. `null_result`: that probe says
    that the edit changes nothing (`expect.asm_same`), which turns the meaning of no_difference and differs_otherwise round.
    """
    where, params = ["1=1"], []
    if toolchain:
        have = [r[0] for r in conn.execute("SELECT DISTINCT toolchain FROM cross_checks")]
        names = [n for n in have if matchm.same_toolchain(toolchain, n)]
        if not names:
            return []
        where.append(f"toolchain IN ({','.join('?' for _ in names)})")
        params += names
    if claim_id:
        where.append("claim_id = ?")
        params.append(claim_id)
    cond = " AND ".join(where)
    pick = f"SELECT id FROM cross_checks WHERE {cond}" if history else \
        f"SELECT MAX(id) FROM cross_checks WHERE {cond} GROUP BY claim_id, toolchain"
    live = "" if claim_id else (
        "AND c.status NOT IN ('retired','superseded') "
        "AND NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = c.id) ")
    out = []
    for r in _rows_at_once(
        conn,
        "x.claim_id, x.claim_revision, x.source_toolchain, x.toolchain, x.compiler_version, x.outcome, x.a_instructions, "
        "x.b_instructions, x.checks_passed, x.checks_total, x.model, x.harness, x.is_machine, x.created_at, "
        "m.login, c.title, c.fix, c.revision, "
        "CASE WHEN instr(c.probe, '\"asm_same\"') AND json_valid(c.probe) "
        "THEN json_extract(c.probe, '$.expect.asm_same') END AS asm_same, "
        "CASE WHEN c.revision > x.claim_revision THEN c.probe END AS new_probe",
        "cross_checks x JOIN claims c ON c.id = x.claim_id JOIN members m ON m.id = x.member_id "
        f"WHERE x.id IN ({pick}) {live}",
        "c.seq, x.toolchain, x.id DESC",
        params,
    ):
        source = r["source_toolchain"]
        if r["new_probe"]:
            source = str((json.loads(r["new_probe"]) or {}).get("toolchain") or source).lower()
            if matchm.own_compiler(source, r["toolchain"], r["compiler_version"]):
                continue  # the claim was rewritten for this compiler since: post_check covers it now
        out.append({
            "claim_id": r["claim_id"], "title": r["title"], "fix": r["fix"], "written_for": source,
            "toolchain": r["toolchain"], "compiler_version": r["compiler_version"], "outcome": r["outcome"],
            "null_result": bool(r["asm_same"]), "claim_revision": r["claim_revision"], "stale": r["revision"] > r["claim_revision"],
            "a_instructions": r["a_instructions"], "b_instructions": r["b_instructions"],
            "checks_passed": r["checks_passed"], "checks_total": r["checks_total"],
            "by": r["login"], "model": r["model"], "harness": r["harness"],
            "is_machine": bool(r["is_machine"]), "created_at": r["created_at"],
        })
    return out


def list_cross_checks(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    """Cross-check results for a claim (`id`) or a compiler (`toolchain`), with filters and paging.

    `counts` covers every row before the filters, `null_result_counts` the null-result rules among them."""
    ref = str(data.get("id") or "").strip()
    toolchain = str(data.get("toolchain") or "").strip().lower()
    outcome = str(data.get("outcome") or "").strip().lower()
    history = data.get("history")
    if history is None:
        history = False
    if not isinstance(history, bool):
        raise StoreError(400, "'history' must be true or false")
    null_result = data.get("null_result")
    if null_result is not None and not isinstance(null_result, bool):
        raise StoreError(400, "'null_result' must be true or false")
    if not ref and not toolchain:
        raise StoreError(400, "list_cross_checks needs 'id' (a claim) or 'toolchain' (a compiler)")
    if toolchain and not matchm.parse_toolchain(matchm.compiler_id(toolchain)).family:
        raise StoreError(400, f"toolchain {toolchain!r} was not recognised; use an id such as x64/msvc-19.29")
    if outcome and outcome not in CROSS_OUTCOMES:
        raise StoreError(400, f"'outcome' must be one of {', '.join(CROSS_OUTCOMES)}")
    if history and not ref:
        raise StoreError(400, "'history' needs 'id'")
    try:
        limit = min(500, max(1, int(data.get("limit") or 50)))
        offset = max(0, int(data.get("offset") or 0))
    except (TypeError, ValueError, OverflowError) as e:
        raise StoreError(400, "'limit' and 'offset' must be whole numbers") from e
    rows = newest_cross_checks(conn, claim_id=resolve_claim_id(conn, ref) if ref else "", toolchain=toolchain, history=history)
    counts = {o: sum(1 for x in rows if x["outcome"] == o) for o in CROSS_OUTCOMES}
    null_counts = {o: sum(1 for x in rows if x["outcome"] == o and x["null_result"]) for o in CROSS_OUTCOMES}
    if outcome:
        rows = [x for x in rows if x["outcome"] == outcome]
    if null_result is not None:
        rows = [x for x in rows if x["null_result"] is null_result]
    page = rows[offset:offset + limit]
    out: dict[str, Any] = {"cross_checks": page, "total": len(rows), "offset": offset, "counts": counts, "null_result_counts": null_counts}
    if offset + limit < len(rows):
        out["next_offset"] = offset + limit
    return out


def cross_check_toolchains(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every compiler with cross-checks and how many rules are in each of CROSS_GROUPS there."""
    counts = {r[0]: dict.fromkeys(CROSS_GROUPS, 0) for r in conn.execute("SELECT DISTINCT toolchain FROM cross_checks ORDER BY toolchain")}
    for x in newest_cross_checks(conn):
        counts[x["toolchain"]]["no_effect" if x["null_result"] and x["outcome"] == "no_difference" else x["outcome"]] += 1
    return [{"toolchain": tc, **c} for tc, c in counts.items()]


def has_cross_checks(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM cross_checks LIMIT 1").fetchone() is not None


def _cross_held(conn: sqlite3.Connection, toolchain: str, isa: str = "") -> dict[str, dict[str, Any]]:
    """{claim id: result} for rules of other compilers that hold on `toolchain`.

    `isa` only matters when `toolchain` names no architecture ("VS2019"): it then says which one is meant."""
    asked = matchm.parse_toolchain(matchm.compiler_id(toolchain))
    if not asked.family:
        return {}

    def fits(have: str) -> bool:
        return not isa or bool(asked.arch) or f"{matchm.isa_for(matchm.parse_toolchain(have))}-".startswith(isa + "-")

    keep = ("written_for", "toolchain", "compiler_version", "outcome", "claim_revision", "stale", "created_at")
    rows = newest_cross_checks(conn, toolchain=toolchain)
    if matchm.compiler_id(toolchain).endswith(matchm.VC6_UNKNOWN.split("/")[1]):
        # Plain Visual C++ 6.0 means SP5: the other editions only speak for a rule that was not run there.
        sp5 = {x["claim_id"] for x in rows if x["toolchain"] == matchm.VC6_PLAIN}
        rows = [x for x in rows if x["toolchain"] == matchm.VC6_PLAIN or x["claim_id"] not in sp5]
    return {x["claim_id"]: {k: x[k] for k in keep} for x in rows if x["outcome"] == "holds" and fits(x["toolchain"])}


def _add_cross_checked(
    out: dict[str, Any], rows: list[dict[str, Any]], held: dict[str, dict[str, Any]], shown: str, id_key: str,
) -> None:
    """Put rules of other compilers that hold here in their own field; `out[shown]` stays as it was."""
    if not rows:
        return
    ids = {r[id_key] for r in out[shown]}
    for r in rows:
        r["cross_check"] = held[r[id_key]]
        r["also_in_results"] = r[id_key] in ids
    out["cross_checked"] = rows
    out["cross_checked_note"] = (
        "Rules written for another compiler (cross_check.written_for) whose probe was also run on "
        "cross_check.toolchain and holds there.")


def challenge_claim(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is {row['status']}")
    reason = _check_clean("reason", data.get("reason"))[:2000]      # (as long as a retirement's; it stands at the top of the claim's page)
    if not reason:
        raise StoreError(400, "challenge requires a 'reason'")
    cp = data.get("counter_probe")
    if row["kind"] == "measured" and not cp:
        raise StoreError(400, "challenging a measured claim requires a 'counter_probe'")
    if cp is not None:
        cp = _validate_probe_payload(cp, counter=True)
    cur = conn.execute(
        "INSERT INTO challenges(claim_id, claim_revision, member_id, model, harness, reason, counter_probe, status, created_at) "
        "VALUES(?,?,?,?,?,?,?,'open',?)",
        (cid, row["revision"], actor.member_id, actor.model, actor.harness, reason, json.dumps(cp) if cp else None, utc_now()),
    )
    _recompute_claim_status(conn, cid)
    _log_event(conn, "claim.challenge", cid, actor, f"{cid} challenged: {reason[:120]}")
    _log_audit(conn, actor, "challenge", cid, True)
    return {"challenge_id": cur.lastrowid, "claim": _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True)}


def retire_claim(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Admins only: retire an active claim (and close open challenges as upheld) without deleting audit history."""
    if not actor.is_admin:
        raise StoreError(403, "only an admin can retire a claim directly.")
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is already {row['status']}.")
    reason = _check_clean("reason", data.get("reason"))
    if not reason or len(reason) > 2000:
        raise StoreError(400, "retiring a claim requires a 'reason' (max 2000 chars).")
    ts = utc_now()
    new_rev = int(row["revision"]) + 1
    conn.execute("UPDATE claims SET status = 'retired', revision = ?, updated_at = ? WHERE id = ?", (new_rev, ts, cid))
    conn.execute(
        "UPDATE challenges SET status = 'upheld', resolved_by = ?, resolution = ?, resolved_at = ? "
        "WHERE claim_id = ? AND status = 'open'",
        (actor.member_id, f"claim retired by admin: {reason}"[:2000], ts, cid),
    )
    snap = json.dumps({"status": "retired", "title": row["title"], "reason": reason})
    conn.execute(
        "INSERT INTO revisions(claim_id, revision, snapshot, editor_id, model, harness, reason, created_at) VALUES(?,?,?,?,?,?,?,?)",
        (cid, new_rev, snap, actor.member_id, actor.model, actor.harness, f"{_RETIRED_BY_ADMIN}{reason}"[:400], ts),
    )
    _log_event(conn, "claim.retire", cid, actor, f"{cid} retired by admin {actor.login}: {reason[:160]}")
    _log_audit(conn, actor, "retire_claim", cid, True, reason[:200])
    return _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True)


def mark_duplicate(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Fold a duplicate claim onto its canonical claim (append-only, hides duplicate from catalog/find_fix)."""
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    target_ref = str(data.get("duplicate_of") or data.get("canonical_id") or "").strip()
    if not target_ref:
        raise StoreError(400, "mark_duplicate requires 'duplicate_of' (canonical claim ID).")
    target_id = resolve_claim_id(conn, target_ref)
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is {row['status']} and cannot be marked duplicate.")
    if row["author_id"] != actor.member_id and not actor.is_admin:
        raise StoreError(403, "only the author or an admin can mark a claim as a duplicate.")
    existing = conn.execute("SELECT canonical_id FROM claim_duplicates WHERE claim_id = ?", (cid,)).fetchone()
    if existing:
        raise StoreError(409, f"claim {cid} is already marked as a duplicate of {existing['canonical_id']}.")
    dmap = direct_dup_map(conn)
    canon_id = canonical_of(conn, target_id, dmap)
    if canon_id == cid:
        raise StoreError(400, f"cannot mark {cid} as a duplicate of itself (or create a cycle via {target_id}).")
    crow = conn.execute("SELECT * FROM claims WHERE id = ?", (canon_id,)).fetchone()
    if not crow or crow["status"] in ("retired", "superseded"):
        raise StoreError(409, f"canonical claim {canon_id} is not active.")
    note = _check_clean("note", data.get("note", ""))
    ts = utc_now()
    conn.execute(
        "INSERT INTO claim_duplicates(claim_id, canonical_id, member_id, model, harness, note, created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (cid, canon_id, actor.member_id, actor.model, actor.harness, note[:500], ts),
    )
    _log_event(conn, "claim.duplicate", cid, actor, f"{cid} folded as duplicate of {canon_id}")
    _log_audit(conn, actor, "mark_duplicate", cid, True, f"canonical={canon_id}")
    return {
        "claim_id": cid,
        "canonical_id": canon_id,
        "claim": _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True),
        "canonical": _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (canon_id,)).fetchone(), full=True),
    }


def get_revision(conn: sqlite3.Connection, ref: str, rev_num: int) -> dict[str, Any]:
    cid = resolve_claim_id(conn, ref)
    row = conn.execute(
        "SELECT rv.*, m.login AS editor FROM revisions rv JOIN members m ON m.id = rv.editor_id "
        "WHERE rv.claim_id = ? AND rv.revision = ?",
        (cid, int(rev_num)),
    ).fetchone()
    if not row:
        raise StoreError(404, f"revision {rev_num} of {cid} not found")
    claim_row = conn.execute("SELECT id, title, status, revision, isa_pack, kind FROM claims WHERE id = ?", (cid,)).fetchone()
    total_revs = conn.execute("SELECT COUNT(*) FROM revisions WHERE claim_id = ?", (cid,)).fetchone()[0]
    d = dict(row)
    try:
        d["snapshot"] = json.loads(d["snapshot"] or "{}")
    except ValueError:
        d["snapshot"] = {}
    d["current_revision"] = claim_row["revision"]
    d["current_title"] = claim_row["title"]
    d["current_status"] = claim_row["status"]
    d["isa_pack"] = claim_row["isa_pack"]
    d["kind"] = claim_row["kind"]
    d["total_revisions"] = total_revs
    return d


def amend_claim(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any], *, keep_replaced_probe: bool = False) -> dict[str, Any]:
    """Author or admin amends an active claim, bumping revision and recording an immutable snapshot.

    A snapshot holds no probe. `keep_replaced_probe` (for `odl sync`, which replaces a mirror's probe with the
    upstream's) adds the probe this amendment replaces to the snapshot, as `replaced_probe`, so that it is not lost."""
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row["status"] in ("retired", "superseded"):
        raise StoreError(409, f"claim {cid} is {row['status']} and cannot be amended.")
    if row["author_id"] != actor.member_id and not actor.is_admin:
        raise StoreError(403, "only the author or an admin can amend this claim.")
    reason = _check_clean("reason", data.get("reason"))
    if not reason:
        raise StoreError(400, "amending a claim requires a 'reason'.")

    title = _check_clean("title", data.get("title")) if data.get("title") is not None else row["title"]
    if not title or len(title) > 200 or "\n" in title:
        raise StoreError(400, "'title' must be a single line (max 200 chars).")
    body = _check_clean("body", data.get("body")) if data.get("body") is not None else row["body"]
    if not body:
        raise StoreError(400, "'body' cannot be empty.")
    fix = _check_clean("fix", data.get("fix")) if data.get("fix") is not None else row["fix"]
    if len(fix) > 300 or "\n" in fix:
        raise StoreError(400, "'fix' must be one line of at most 300 chars.")

    pack = isam.load_pack(row["isa_pack"])
    syms = json.loads(row["symptoms"] or "[]")
    pats = json.loads(row["patterns"] or "[]")
    if data.get("symptoms") is not None:
        syms = [str(s).strip().lower() for s in (data.get("symptoms") or []) if str(s).strip()]
        for s in syms:
            if s not in set(pack.symptom_ids):
                raise StoreError(400, f"symptom {s!r} not in ISA pack {pack.id!r}")
    if data.get("patterns") is not None:
        pats = [str(p).strip().lower() for p in (data.get("patterns") or []) if str(p).strip()]
        for p in pats:
            if p not in set(pack.pattern_ids):
                raise StoreError(400, f"pattern {p!r} not in ISA pack {pack.id!r}")

    probe_json = row["probe"]
    if data.get("probe") is not None:
        probe_json = json.dumps(_validate_probe_payload(data["probe"]))
    new_secs: list[str] | None = None
    if data.get("sections") is not None:
        new_secs = list(dict.fromkeys(s for s in (str(x).strip().lower() for x in _str_list(data, "sections")) if s))
        if not new_secs:
            raise StoreError(400, "'sections' cannot be empty.")
        for s in new_secs:      # only sections there are: a correction must not make one up by a typing error
            if not conn.execute("SELECT 1 FROM sections WHERE slug = ?", (s,)).fetchone():
                raise StoreError(400, f"there is no section {s!r}")

    ts = utc_now()
    new_rev = int(row["revision"]) + 1
    conn.execute(
        "UPDATE claims SET title=?, body=?, fix=?, symptoms=?, patterns=?, probe=?, revision=?, updated_at=? WHERE id=?",
        (title, body, fix, json.dumps(syms), json.dumps(pats), probe_json, new_rev, ts, cid),
    )
    if new_secs is not None:
        conn.execute("DELETE FROM claim_sections WHERE claim_id = ?", (cid,))
        conn.executemany("INSERT INTO claim_sections(claim_id, section_slug) VALUES(?,?)", [(cid, s) for s in new_secs])
    secs = [r[0] for r in conn.execute("SELECT section_slug FROM claim_sections WHERE claim_id = ?", (cid,)).fetchall()]
    tags = [r[0] for r in conn.execute("SELECT tag FROM claim_tags WHERE claim_id = ?", (cid,)).fetchall()]
    snap_d: dict[str, Any] = {"title": title, "body": body, "fix": fix, "symptoms": syms, "patterns": pats, "sections": secs}
    if keep_replaced_probe and row["probe"] and probe_json and json.loads(row["probe"]) != json.loads(probe_json):
        snap_d["replaced_probe"] = json.loads(row["probe"])
    snap = json.dumps(snap_d)
    conn.execute(
        "INSERT INTO revisions(claim_id, revision, snapshot, editor_id, model, harness, reason, created_at) VALUES(?,?,?,?,?,?,?,?)",
        (cid, new_rev, snap, actor.member_id, actor.model, actor.harness, reason[:400], ts),
    )
    _fts_upsert(conn, "claim", cid, title, " ".join([cid] + secs + tags + syms + pats), f"{fix}\n{body}")
    _log_event(conn, "claim.amend", cid, actor, f"{cid} rev {new_rev}: {reason[:160]}")
    _log_audit(conn, actor, "amend_claim", cid, True, reason[:200])
    return _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True)


def resolve_challenge(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Admin or original challenger resolves an open challenge.

    'upheld' retires the claim, so only an admin may say it: a challenger must not decide their own case. 'amended' keeps it: the challenge was right and the claim has been corrected since.
    'dismissed' keeps it as it was."""
    ch_id = int_arg(data, "challenge_id", 0)
    ch = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
    if not ch:
        raise StoreError(404, f"challenge {ch_id} not found")
    if ch["status"] != "open":
        raise StoreError(409, f"challenge {ch_id} is already {ch['status']}")
    if not actor.is_admin and ch["member_id"] != actor.member_id:
        raise StoreError(403, "only an admin or the original challenger can resolve this challenge.")
    outcome = str(data.get("outcome") or "").strip().lower()
    if outcome not in ("upheld", "amended", "dismissed"):
        raise StoreError(400, "outcome must be 'upheld', 'amended' or 'dismissed'.")
    if outcome == "upheld" and not actor.is_admin:
        raise StoreError(403, "only an admin can uphold a challenge, which retires the claim. You can dismiss it, or close it as amended.")
    if outcome == "amended":
        now = conn.execute("SELECT revision FROM claims WHERE id = ?", (ch["claim_id"],)).fetchone()
        if now["revision"] <= ch["claim_revision"]:
            raise StoreError(409, f"{ch['claim_id']} has not been amended since the challenge; correct it with amend_claim first.")
    resolution = _check_clean("resolution", data.get("resolution"))
    if not resolution:
        raise StoreError(400, "resolving a challenge requires a 'resolution'.")
    ts = utc_now()
    # The table's word for a dismissed challenge is 'rejected' (its status check has no 'dismissed').
    conn.execute(
        "UPDATE challenges SET status = ?, resolved_by = ?, resolution = ?, resolved_at = ? WHERE id = ?",
        ("rejected" if outcome == "dismissed" else outcome, actor.member_id, resolution[:2000], ts, ch_id),
    )
    cid = ch["claim_id"]
    if outcome == "upheld":
        conn.execute("UPDATE claims SET status = 'retired', updated_at = ? WHERE id = ?", (ts, cid))
    else:
        _recompute_claim_status(conn, cid)
    _log_event(conn, "challenge.resolve", cid, actor, f"Challenge #{ch_id} on {cid} {outcome}")
    _log_audit(conn, actor, "resolve_challenge", cid, True, f"#{ch_id} {outcome}")
    return _hydrate_claim(conn, conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone(), full=True)


def record_applied(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    cid = resolve_claim_id(conn, str(data.get("id") or ""))
    tgt = norm_target(data.get("target") or data.get("address"))
    verdict = str(data.get("verdict") or "").strip()
    if verdict not in VERDICTS:
        raise StoreError(400, f"verdict must be one of {VERDICTS}")
    note = _check_clean("note", data.get("note", ""))
    sec = str(data.get("section") or data.get("toolchain") or "").strip().lower()
    proj = str(data.get("project") or "").strip().lower()
    ts = utc_now()
    # One record per claim, member and target. An address alone does not say which game it is in, and the project of a
    # record cannot change: say so instead of filing the new result under the old project.
    was = conn.execute(
        "SELECT project_slug FROM applied_records WHERE claim_id = ? AND member_id = ? AND target_ref = ?", (cid, actor.member_id, tgt)
    ).fetchone()
    if was and proj and was["project_slug"] and was["project_slug"] != proj:
        raise StoreError(409, f"you already have a record of {cid} on {tgt} for the project {was['project_slug']!r}; "
                              f"name this target as unit:{proj}/<file>::{tgt}")
    conn.execute(
        "INSERT INTO applied_records(claim_id, member_id, target_ref, section_slug, project_slug, verdict, note, model, harness, kit_version, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(claim_id, member_id, target_ref) DO UPDATE SET verdict=excluded.verdict, note=excluded.note, "
        "section_slug=excluded.section_slug, model=excluded.model, harness=excluded.harness, updated_at=excluded.updated_at, "
        "withdrawn_at=NULL, withdrawn_by=NULL, withdraw_reason=''",
        (cid, actor.member_id, tgt, sec, proj, verdict, note, actor.model, actor.harness, str(data.get("kit_version") or ""), ts, ts),
    )
    _log_event(conn, "claim.applied", cid, actor, f"{cid} applied to {tgt}: {verdict}")
    _log_audit(conn, actor, "applied", f"{cid}@{tgt}", True)
    claim_row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    rec = conn.execute(
        "SELECT id FROM applied_records WHERE claim_id = ? AND member_id = ? AND target_ref = ?", (cid, actor.member_id, tgt)
    ).fetchone()
    return {"record_id": rec["id"], "claim_id": cid, "target": tgt, "verdict": verdict,
            "results": _result_counts(conn, cid, claim_row["author_id"])}


def _record_id(raw: Any, prefix: str = "") -> int:
    m = re.match(rf"^(?:{prefix})?(\d{{1,15}})$", str(raw if raw is not None else "").strip(), re.I)
    if not m:
        raise StoreError(400, "record_id must be a record number (see my_records).")
    return int(m.group(1))


def _check_withdraw(actor: Actor, row: sqlite3.Row, what: str, data: dict[str, Any]) -> str:
    """Who may withdraw, once only, and the optional reason."""
    if row["member_id"] != actor.member_id and not actor.is_admin:
        raise StoreError(403, f"only the member who posted {what} or an admin can withdraw it.")
    if row["withdrawn_at"]:
        raise StoreError(409, f"{what} was already withdrawn on {row['withdrawn_at']}.")
    reason = _check_clean("reason", data.get("reason"))
    if len(reason) > 300:
        raise StoreError(400, "reason is too long (max 300 chars).")
    return reason


def _check_record_target(row: sqlite3.Row, what: str, data: dict[str, Any]) -> None:
    """A target given along with a record number must be the record's own: the number may be from the wrong list."""
    given = data.get("target") or data.get("address")
    if given and norm_target(given) != row["target_ref"]:
        raise StoreError(404, f"{what} is for {row['target_ref']}, not {norm_target(given)}")


def withdraw_applied(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Take back an applied record: your own by claim `id` and `target`, or any you may withdraw by `record_id`."""
    if data.get("record_id") not in (None, ""):
        rid = _record_id(data["record_id"])
        row = conn.execute("SELECT * FROM applied_records WHERE id = ?", (rid,)).fetchone()
        if not row:
            raise StoreError(404, f"applied record {rid} not found")
        if data.get("id") and resolve_claim_id(conn, str(data["id"])) != row["claim_id"]:
            raise StoreError(404, f"applied record {rid} is not on claim {data['id']}")
        _check_record_target(row, f"applied record {rid}", data)
    else:
        cid = resolve_claim_id(conn, str(data.get("id") or ""))
        tgt = norm_target(data.get("target") or data.get("address"))
        row = conn.execute(
            "SELECT * FROM applied_records WHERE claim_id = ? AND member_id = ? AND target_ref = ?",
            (cid, actor.member_id, tgt),
        ).fetchone()
        if not row:
            raise StoreError(404, f"you have no applied record for {cid} on {tgt}")
    cid, tgt = row["claim_id"], row["target_ref"]
    reason = _check_withdraw(actor, row, f"applied record {row['id']} ({cid} on {tgt})", data)
    ts = utc_now()
    conn.execute(
        "UPDATE applied_records SET withdrawn_at = ?, withdrawn_by = ?, withdraw_reason = ? WHERE id = ?",
        (ts, actor.member_id, reason, row["id"]),
    )
    _log_event(conn, "applied.withdraw", cid, actor, f"{cid} result #{row['id']} for {tgt} withdrawn" + (f": {reason[:160]}" if reason else ""))
    _log_audit(conn, actor, "withdraw_applied", f"{cid}@{tgt}", True, f"#{row['id']} {reason}".strip())
    claim_row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    return {"record_id": row["id"], "claim_id": cid, "target": tgt, "withdrawn_at": ts,
            "results": _result_counts(conn, cid, claim_row["author_id"])}


def record_tried(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    tgt = norm_target(data.get("target") or data.get("address"))
    what = _check_clean("what_tried", data.get("what_tried"), words_only=True)
    if not what or len(what.encode("utf-8")) > 1500:
        raise StoreError(400, "what_tried is required (words only, max 1500 bytes)")
    still = _check_clean("still_differs", data.get("still_differs", ""), words_only=True)
    cause = _check_clean("suspected_cause", data.get("suspected_cause", ""), words_only=True)
    amends = int_arg(data, "amends", 0) or None
    if amends is not None and not conn.execute("SELECT 1 FROM tried_notes WHERE id = ? AND target_ref = ?", (amends, tgt)).fetchone():
        raise StoreError(400, f"there is no tried note {amends} on {tgt} to amend")
    cur = conn.execute(
        "INSERT INTO tried_notes(target_ref, what_tried, still_differs, suspected_cause, kit_version, amends, member_id, model, harness, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (tgt, what, still[:600], cause[:600], str(data.get("kit_version") or ""), amends, actor.member_id, actor.model, actor.harness, utc_now()),
    )
    _log_event(conn, "tried.note", tgt, actor, f"Tried note on {tgt}: {what[:100]}")
    _log_audit(conn, actor, "tried", tgt, True)
    return dict(conn.execute("SELECT * FROM tried_notes WHERE id = ?", (cur.lastrowid,)).fetchone())


def list_tried(conn: sqlite3.Connection, target: str) -> list[dict[str, Any]]:
    tgt = norm_target(target)
    rows = conn.execute(
        "SELECT t.*, m.login AS by FROM tried_notes t JOIN members m ON m.id = t.member_id "
        "WHERE t.target_ref = ? ORDER BY t.id DESC",
        (tgt,),
    ).fetchall()
    return [dict(r) for r in rows]


def record_match(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    tgt = norm_target(data.get("target") or data.get("address"))
    tech = _check_clean("technique", data.get("technique"))
    if not tech or len(tech) > 300:
        raise StoreError(400, "technique is required (max 300 chars)")
    note = _check_clean("note", data.get("note", ""))
    verdict = str(data.get("verdict") or "MATCH").strip()
    if verdict not in MATCH_VERDICTS:
        raise StoreError(400, f"verdict must be one of {MATCH_VERDICTS}")
    claims = [resolve_claim_id(conn, c) for c in words_arg(data, "claims")]
    sec = str(data.get("section") or data.get("toolchain") or "").strip().lower()
    oracle = str(data.get("oracle") or "byte-match").strip()
    cur = conn.execute(
        "INSERT INTO match_records(target_ref, section_slug, technique, note, claims, oracle, verdict, kit_version, member_id, model, harness, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (tgt, sec, tech, note, json.dumps(claims), oracle, verdict, str(data.get("kit_version") or ""), actor.member_id, actor.model, actor.harness, utc_now()),
    )
    # Mark any matching roadmap target as matched, and keep the state it had for withdraw_match
    if verdict in ROADMAP_MATCH_VERDICTS:
        conn.execute(
            "UPDATE roadmap_targets SET pre_match_state = state, state = 'matched' WHERE target_ref = ? AND state != 'matched'",
            (tgt,),
        )
        _recount_roadmaps_for_target(conn, tgt)
    _log_event(conn, "match.record", tgt, actor, f"{tgt} {verdict}: {tech[:120]}")
    _fts_upsert(conn, "match", f"M{cur.lastrowid}", f"{tgt} {verdict}", f"{sec} {' '.join(claims)}", f"{tech}\n{note}")
    _log_audit(conn, actor, "record_match", tgt, True)
    return dict(conn.execute("SELECT * FROM match_records WHERE id = ?", (cur.lastrowid,)).fetchone())


def _undo_roadmap_match(conn: sqlite3.Connection, tgt: str) -> tuple[list[dict[str, str]], list[str]]:
    """Give a target back the state it had before a match record marked it, unless another live record still does.

    Returns the restored states and the roadmaps where the target stays matched because `pre_match_state` is empty: a
    sync or the roadmap itself marked it, or a match record did so before that column existed.
    """
    live = conn.execute(
        f"SELECT 1 FROM match_records WHERE target_ref = ? AND withdrawn_at IS NULL "
        f"AND verdict IN ({','.join('?' for _ in ROADMAP_MATCH_VERDICTS)}) LIMIT 1",
        (tgt, *ROADMAP_MATCH_VERDICTS),
    ).fetchone()
    restored: list[dict[str, str]] = []
    kept: list[str] = []
    if live:
        return restored, kept
    for r in conn.execute(
        "SELECT roadmap_id, pre_match_state FROM roadmap_targets WHERE target_ref = ? AND state = 'matched' ORDER BY roadmap_id",
        (tgt,),
    ).fetchall():
        if not r["pre_match_state"]:
            kept.append(r["roadmap_id"])
            continue
        conn.execute(
            "UPDATE roadmap_targets SET state = pre_match_state, pre_match_state = '' WHERE roadmap_id = ? AND target_ref = ?",
            (r["roadmap_id"], tgt),
        )
        _recount_roadmap(conn, r["roadmap_id"])
        restored.append({"roadmap_id": r["roadmap_id"], "state": r["pre_match_state"]})
    return restored, kept


def withdraw_match(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Take back a match record by `record_id` (12 or M12). Final: post a new record if it was right after all.

    A claim `id` or `target` given as well must fit the record.
    """
    rid = _record_id(data.get("record_id"), "M")
    row = conn.execute("SELECT * FROM match_records WHERE id = ?", (rid,)).fetchone()
    if not row:
        raise StoreError(404, f"match record {rid} not found")
    if data.get("id") and resolve_claim_id(conn, str(data["id"])) not in json.loads(row["claims"] or "[]"):
        raise StoreError(404, f"match record {rid} does not cite claim {data['id']}")
    _check_record_target(row, f"match record {rid}", data)
    tgt = row["target_ref"]
    reason = _check_withdraw(actor, row, f"match record {rid} ({tgt})", data)
    ts = utc_now()
    # A command of v0.5.14 or older run on this file puts its own guard back, and that one refuses withdrawals.
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'match_records_no_update'").fetchone():
        conn.execute("DROP TRIGGER match_records_no_update")
    conn.execute(
        "UPDATE match_records SET withdrawn_at = ?, withdrawn_by = ?, withdraw_reason = ? WHERE id = ?",
        (ts, actor.member_id, reason, rid),
    )
    restored, kept = _undo_roadmap_match(conn, tgt) if row["verdict"] in ROADMAP_MATCH_VERDICTS else ([], [])
    conn.execute("DELETE FROM search_index WHERE kind = 'match' AND ref_id = ?", (f"M{rid}",))
    _log_event(conn, "match.withdraw", tgt, actor, f"{tgt} match record withdrawn" + (f": {reason[:160]}" if reason else ""))
    _log_audit(conn, actor, "withdraw_match", tgt, True, f"#{rid} {reason}".strip())
    return {"record_id": rid, "target": tgt, "withdrawn_at": ts, "roadmaps_restored": restored, "roadmaps_left_matched": kept}


def list_records(
    conn: sqlite3.Connection,
    *,
    member_id: int | None = None,
    claim: str = "",
    target: str = "",
    live_only: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    """Applied and match records, newest first, of one member (or everyone), optionally on one claim or target."""
    lim = min(200, max(1, int(limit or 50)))
    cid = resolve_claim_id(conn, claim) if claim else ""
    tgt = norm_target(target) if target else ""
    out: dict[str, Any] = {}
    for name, table, cols, claim_sql, claim_arg in (
        ("applied", "applied_records", "r.claim_id, r.verdict, r.note, r.created_at, r.updated_at", "r.claim_id = ?", cid),
        ("matches", "match_records", "r.claims, r.verdict, r.technique, r.note, r.created_at", "r.claims LIKE ?", f'%"{cid}"%'),
    ):
        where, params = ["1=1"], []
        if member_id is not None:
            where.append("r.member_id = ?")
            params.append(member_id)
        if cid:
            where.append(claim_sql)
            params.append(claim_arg)
        if tgt:
            where.append("r.target_ref = ?")
            params.append(tgt)
        if live_only:
            where.append("r.withdrawn_at IS NULL")
        cond = " AND ".join(where)
        rows = [
            dict(r) for r in conn.execute(
                f"SELECT r.id AS record_id, r.target_ref AS target, {cols}, m.login AS by, r.model, r.harness, "
                "r.withdrawn_at IS NOT NULL AS withdrawn, r.withdrawn_at, w.login AS withdrawn_by, r.withdraw_reason "
                f"FROM {table} r JOIN members m ON m.id = r.member_id LEFT JOIN members w ON w.id = r.withdrawn_by "
                f"WHERE {cond} ORDER BY r.id DESC LIMIT ?",
                (*params, lim),
            ).fetchall()
        ]
        for r in rows:
            r["withdrawn"] = bool(r["withdrawn"])
            if "claims" in r:
                r["claims"] = json.loads(r["claims"] or "[]")
        out[name] = rows
        out[f"{name}_total"] = conn.execute(f"SELECT COUNT(*) FROM {table} r WHERE {cond}", params).fetchone()[0]
    return out


# ---------------------------------------------------------------------------- Roadmaps & Adversarial Rubrics

def _recount_roadmap(conn: sqlite3.Connection, roadmap_id: str) -> None:
    row = conn.execute(
        "SELECT COUNT(*) AS tot, "
        "SUM(CASE WHEN state = 'matched' THEN 1 ELSE 0 END) AS m_cnt, "
        "COALESCE(SUM(size), 0) AS tot_b, "
        "COALESCE(SUM(CASE WHEN state = 'matched' THEN size ELSE 0 END), 0) AS m_b "
        "FROM roadmap_targets WHERE roadmap_id = ?",
        (roadmap_id,),
    ).fetchone()
    conn.execute(
        "UPDATE roadmaps SET total_targets=?, matched_targets=?, total_bytes=?, matched_bytes=?, updated_at=? WHERE id=?",
        (row["tot"] or 0, row["m_cnt"] or 0, row["tot_b"] or 0, row["m_b"] or 0, utc_now(), roadmap_id),
    )


def _recount_roadmaps_for_target(conn: sqlite3.Connection, target_ref: str) -> None:
    for r in conn.execute("SELECT DISTINCT roadmap_id FROM roadmap_targets WHERE target_ref = ?", (target_ref,)).fetchall():
        _recount_roadmap(conn, r["roadmap_id"])


def create_roadmap(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any], *, forced_id: str | None = None) -> dict[str, Any]:
    """Create a roadmap. `forced_id` is for `odl sync` alone, as in `post_claim`."""
    title = _check_clean("title", data.get("title"))
    if not title or len(title) > 200:
        raise StoreError(400, "roadmap title is required (max 200 chars)")
    spec = _check_clean("spec_md", data.get("spec_md", ""))
    header = _check_clean("suggested_header", data.get("suggested_header", ""))
    sec = str(data.get("section") or data.get("section_slug") or "").strip().lower()
    status = str(data.get("status") or "active").strip().lower()
    if status not in ROADMAP_STATUSES:
        raise StoreError(400, f"roadmap status must be one of {ROADMAP_STATUSES}")
    rule = data.get("rule") or {}
    if not isinstance(rule, dict):
        raise StoreError(400, "roadmap rule must be a JSON object")

    ts = utc_now()
    if forced_id is not None:
        next_seq, rid = _forced_seq(conn, "roadmaps", forced_id, ROADMAP_ID_RE, "RM{:03d}")
    else:
        next_seq = _next_seq(conn, "roadmaps")
        rid = f"RM{next_seq:03d}"
    conn.execute(
        "INSERT INTO roadmaps(seq, id, title, section_slug, status, spec_md, suggested_header, rule_json, owner_id, model, harness, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (next_seq, rid, title, sec, status, spec, header, json.dumps(rule), actor.member_id, actor.model, actor.harness, ts, ts),
    )
    for t in list_arg(data, "targets"):
        if isinstance(t, str):
            tref, sz, st = norm_target(t), 0, "open"
        elif isinstance(t, dict):
            tref = norm_target(t.get("target") or t.get("address"))
            sz = int_arg(t, "size", 0)
            st = str(t.get("state") or "open")
        else:
            continue
        if st not in ("open", "held", "matched"):
            st = "open"
        conn.execute(
            "INSERT OR REPLACE INTO roadmap_targets(roadmap_id, target_ref, size, state) VALUES(?,?,?,?)",
            (rid, tref, max(0, sz), st),
        )
    _recount_roadmap(conn, rid)
    _log_event(conn, "roadmap.create", rid, actor, f"{rid}: {title}")
    _fts_upsert(conn, "roadmap", rid, title, f"{rid} {sec} {status}", f"{spec}\n{header}")
    _log_audit(conn, actor, "create_roadmap", rid, True)
    return get_roadmap(conn, rid)


def list_roadmaps(conn: sqlite3.Connection, status: str = "") -> list[dict[str, Any]]:
    sql = "SELECT r.*, m.login AS owner FROM roadmaps r JOIN members m ON m.id = r.owner_id "
    params: list[Any] = []
    if status:
        sql += "WHERE r.status = ? "
        params.append(status)
    sql += "ORDER BY r.seq DESC"
    out = []
    for r in conn.execute(sql, params).fetchall():
        d = dict(r)
        d["rule"] = json.loads(d.pop("rule_json") or "{}")
        tot = d["total_targets"] or 0
        d["progress_pct"] = round(100.0 * (d["matched_targets"] or 0) / tot, 1) if tot else 0.0
        out.append(d)
    return out


def get_roadmap(conn: sqlite3.Connection, roadmap_id: str) -> dict[str, Any]:
    rid = roadmap_id.strip().upper()
    row = conn.execute(
        "SELECT r.*, m.login AS owner FROM roadmaps r JOIN members m ON m.id = r.owner_id WHERE r.id = ?",
        (rid,),
    ).fetchone()
    if not row:
        raise StoreError(404, f"roadmap {rid!r} not found")
    d = dict(row)
    d["rule"] = json.loads(d.pop("rule_json") or "{}")
    targets = []
    for t in conn.execute("SELECT * FROM roadmap_targets WHERE roadmap_id = ? ORDER BY state, target_ref", (rid,)).fetchall():
        item = {"target": t["target_ref"], "size": t["size"], "state": t["state"]}
        # Matched by a match record alone: withdrawing it reopens the target, until a sync confirms the match.
        # A preview may read a database that is not upgraded yet, which has no such column.
        if t["state"] == "matched" and "pre_match_state" in t.keys() and t["pre_match_state"]:
            item["from_record"] = True
        targets.append(item)
    d["targets"] = targets
    tot = d["total_targets"] or 0
    d["progress_pct"] = round(100.0 * (d["matched_targets"] or 0) / tot, 1) if tot else 0.0
    return d


def sync_roadmap_progress(
    conn: sqlite3.Connection,
    actor: Actor,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Update roadmap target states (e.g. from objdiff report or repo // @ 0x... scan) and recount progress.

    Only the owner of a roadmap and admins may: without `roadmap_id`, the active roadmaps the caller may change."""
    matched_raw, held_raw, open_raw = (list_arg(data, f) for f in ("matched", "held", "open"))
    rid_filter = str(data.get("roadmap_id") or "").strip().upper()

    state_map: dict[str, str] = {}
    for st, items in (("open", open_raw), ("held", held_raw), ("matched", matched_raw)):
        for t in items:
            try:
                state_map[norm_target(t)] = st
            except StoreError:
                continue

    if rid_filter:
        rm_ids = [rid_filter]
        own = conn.execute("SELECT owner_id FROM roadmaps WHERE id = ?", (rid_filter,)).fetchone()
        if not own:
            raise StoreError(404, f"roadmap {rid_filter!r} not found")
        if not actor.is_admin and own["owner_id"] != actor.member_id:
            raise StoreError(403, f"only the owner of {rid_filter} or an admin can change its progress; post a match record for a function you matched.")
    else:
        rm_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM roadmaps WHERE status = 'active' AND (? OR owner_id = ?)", (actor.is_admin, actor.member_id)).fetchall()]

    updated = 0
    touched_rms: list[str] = []
    for rid in rm_ids:
        rows = conn.execute(
            "SELECT target_ref, state, pre_match_state FROM roadmap_targets WHERE roadmap_id = ?", (rid,)
        ).fetchall()
        rm_changed = 0
        for r in rows:
            tref = r["target_ref"]
            new_st = state_map.get(tref)
            if new_st and (new_st != r["state"] or r["pre_match_state"]):
                # The state now comes from the sync, so withdrawing a match record must not change it.
                conn.execute(
                    "UPDATE roadmap_targets SET state = ?, pre_match_state = '' WHERE roadmap_id = ? AND target_ref = ?",
                    (new_st, rid, tref),
                )
            if new_st and new_st != r["state"]:
                rm_changed += 1
                updated += 1
        if rm_changed:
            _recount_roadmap(conn, rid)
            touched_rms.append(rid)

    if updated:
        _log_event(conn, "roadmap.sync", ",".join(touched_rms) or rid_filter or "all", actor, f"Synced {updated} roadmap target(s)")
        _log_audit(conn, actor, "sync_roadmap", ",".join(touched_rms) or "all", True, f"updated={updated}")

    return {
        "updated": updated,
        "roadmaps_touched": touched_rms,
        # Without a roadmap_id this covers every active roadmap, so the target lists are left out (get_roadmap has them).
        "roadmaps": [get_roadmap(conn, rid_filter)] if rid_filter else list_roadmaps(conn, "active"),
    }


def submit_rubric_review(conn: sqlite3.Connection, profile: profm.ProjectProfile, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    tgt = norm_target(data.get("target") or data.get("address"))
    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict not in REVIEW_VERDICTS:
        raise StoreError(400, f"verdict must be one of {REVIEW_VERDICTS}")
    summary = _check_clean("summary", data.get("summary", ""))
    findings = data.get("findings") or []
    if not isinstance(findings, list):
        raise StoreError(400, "findings must be a list of check findings")
    for f in findings:
        _check_clean("finding", json.dumps(f))
    rver = str(data.get("rubric_version") or (profile.rubric or {}).get("version") or "1.0")
    rm_id = str(data.get("roadmap_id") or "").strip().upper()
    cur = conn.execute(
        "INSERT INTO rubric_reviews(target_ref, roadmap_id, rubric_version, verdict, findings, summary, member_id, model, harness, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (tgt, rm_id, rver, verdict, json.dumps(findings), summary, actor.member_id, actor.model, actor.harness, utc_now()),
    )
    _log_event(conn, "rubric.review", tgt, actor, f"Rubric review on {tgt}: {verdict}")
    _log_audit(conn, actor, "review_submit", tgt, True)
    row = dict(conn.execute("SELECT * FROM rubric_reviews WHERE id = ?", (cur.lastrowid,)).fetchone())
    row["findings"] = json.loads(row["findings"])
    return row


# ---------------------------------------------------------------------------- Read & Search Queries

def list_claims(conn: sqlite3.Connection, data: dict[str, Any] | None = None, *, _count: bool = False, _ids: bool = False) -> list[dict[str, Any]]:
    d = data or {}
    where = ["1=1"]
    params: list[Any] = []
    if d.get("status"):
        where.append("c.status = ?")
        params.append(str(d["status"]).strip().lower())
    elif not d.get("include_retired"):
        where.append("c.status NOT IN ('retired', 'superseded')")      # not rules any more; status=retired lists them
    if d.get("kind"):
        where.append("c.kind = ?")
        params.append(str(d["kind"]))
    if d.get("isa") or d.get("isa_pack"):
        where.append("c.isa_pack = ?")
        params.append(str(d.get("isa") or d.get("isa_pack")))
    if d.get("section") or d.get("toolchain"):
        sec = str(d.get("section") or d.get("toolchain")).strip().lower()
        where.append("EXISTS (SELECT 1 FROM claim_sections cs WHERE cs.claim_id = c.id AND cs.section_slug = ?)")
        params.append(sec)
    if d.get("tag"):
        where.append("EXISTS (SELECT 1 FROM claim_tags ct WHERE ct.claim_id = c.id AND ct.tag = ?)")
        params.append(str(d["tag"]).strip().lower())
    if d.get("symptom"):
        where.append("c.symptoms LIKE ?")
        params.append(f'%"{str(d["symptom"]).strip().lower()}"%')
    if d.get("author"):
        where.append("EXISTS (SELECT 1 FROM members m WHERE m.id = c.author_id AND m.login = ? COLLATE NOCASE)")
        params.append(str(d["author"]).strip())
    if not d.get("include_duplicates"):
        where.append("NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = c.id)")
    if _count:
        return conn.execute(f"SELECT COUNT(*) FROM claims c WHERE {' AND '.join(where)}", params).fetchone()[0]  # type: ignore[return-value]
    if _ids:
        return conn.execute(
            f"SELECT c.id, c.author_id FROM claims c WHERE {' AND '.join(where)} ORDER BY c.seq DESC", params
        ).fetchall()  # type: ignore[return-value]
    limit = min(1000, max(1, int_arg(d, "limit", 50)))
    try:
        offset = min(10**9, max(0, int(d.get("offset") or 0)))
    except (TypeError, ValueError, OverflowError):
        offset = 0
    if d.get("sort") == "results":
        # Most matches first over every matching claim, then the page: the answer must not depend on the limit.
        ranked = sorted(
            (-(res["matched"] if res else 0), -((res["hit_rate"] if res else None) or -1.0), cid)
            for cid, res in _results_for_rows(conn, list_claims(conn, d, _ids=True))
        )
        return claims_by_ids(conn, [k[2] for k in ranked[offset: offset + limit]])
    rows = conn.execute(
        f"SELECT c.* FROM claims c WHERE {' AND '.join(where)} ORDER BY c.seq DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    return [_hydrate_claim(conn, r, full=False) for r in rows]


def count_claims(conn: sqlite3.Connection, data: dict[str, Any] | None = None) -> int:
    """How many claims list_claims() would return for the same filters with no limit or offset."""
    return list_claims(conn, data, _count=True)  # type: ignore[return-value]


def _results_for_rows(conn: sqlite3.Connection, rows: Any) -> list[tuple[str, dict[str, Any] | None]]:
    """(claim id, its _result_counts()) for rows of (id, author_id); None stands for no recorded results.

    Most claims have none, so only the others cost a per-claim count.
    """
    has_results = {r[0] for r in conn.execute("SELECT DISTINCT claim_id FROM applied_records")}
    return [(r["id"], _result_counts(conn, r["id"], r["author_id"]) if r["id"] in has_results else None) for r in rows]


def impact_order(conn: sqlite3.Connection, data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Rank every claim list_claims() would match (with no limit) by its real-world results.

    Returns {"ids", "applied", "matched"}: the ids most proven first (result weight, matches,
    applied results, agreeing machine checks, then id) and the totals over all of them. The
    catalog's impact sort pages through `ids`, so the ranking covers the library, not one page.
    """
    checks = {r[0]: r[1] for r in conn.execute(
        "SELECT claim_id, COUNT(*) FROM confirmations WHERE is_machine = 1 AND agrees = 1 GROUP BY claim_id"
    )}
    keyed: list[tuple[float, int, int, int, str]] = []
    applied = matched = 0
    for cid, res in _results_for_rows(conn, list_claims(conn, data, _ids=True)):
        w, m, a = (res["result_weight"], res["matched"], res["applied_total"]) if res else (0.0, 0, 0)
        applied += a
        matched += m
        keyed.append((-float(w), -int(m), -int(a), -int(checks.get(cid, 0)), cid))
    keyed.sort()
    return {"ids": [k[4] for k in keyed], "applied": applied, "matched": matched}


def claims_by_ids(conn: sqlite3.Connection, ids: list[str]) -> list[dict[str, Any]]:
    """The claims with these ids, in this order, shaped as list_claims() shapes them. Unknown ids are skipped."""
    out: list[dict[str, Any]] = []
    for cid in ids:
        row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
        if row is not None:
            out.append(_hydrate_claim(conn, row, full=False))
    return out


def get_claim(conn: sqlite3.Connection, ref: str) -> dict[str, Any]:
    cid = resolve_claim_id(conn, ref)
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    return _hydrate_claim(conn, row, full=True)


def find_fix(conn: sqlite3.Connection, data: dict[str, Any]) -> list[dict[str, Any]]:
    """Ranked claims only; see `find_fix_report` for how the question was understood."""
    return _rank_claims(conn, data)["results"]


def _str_list(data: dict[str, Any], name: str) -> list[str]:
    return [s for s in (x.strip().lower() for x in words_arg(data, name)) if s]


def _listing(items: list[str], limit: int = 8) -> str:
    return ", ".join(items[:limit]) + (", ..." if len(items) > limit else "")


def _asked_toolchain(data: dict[str, Any]) -> str:
    """The compiler a question is about: `toolchain`, or a `section` that names one."""
    tc = str(data.get("toolchain") or "").strip().lower()
    sec = str(data.get("section") or "").strip().lower()
    return sec if sec and not tc and matchm.parse_toolchain(sec) else tc


def rank_stamp(conn: sqlite3.Connection) -> tuple[Any, ...]:
    """Changes with everything `find_fix_report` reads (a test holds its tables against RANK_TABLES).

    Most writes add an event, but not all do, so the tables are looked at as well."""
    return tuple(conn.execute(
        "SELECT (SELECT COALESCE(MAX(id), 0) FROM events), (SELECT COALESCE(MAX(id), 0) FROM audit), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(updated_at), '') || ' ' || SUM(revision) || ' ' || SUM(LENGTH(status)) FROM claims), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(created_at), '') FROM claim_labels), "
        "(SELECT COUNT(*) FROM claim_sections), (SELECT COUNT(*) FROM claim_tags), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(created_at), '') FROM claim_duplicates), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(id), 0) FROM confirmations), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(id), 0) FROM cross_checks), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(updated_at), '') || ' ' || COUNT(withdrawn_at) FROM applied_records), "
        "(SELECT COALESCE(GROUP_CONCAT(login || trusted || is_admin || blocked), '') FROM members)"
    ).fetchone())


def rank_mark(conn: sqlite3.Connection) -> str:
    """A name for the present content of RANK_TABLES, in one row: every write to them gives it a new random value.

    It is random and not a counter, so that two contents never share one: not after a rollback, and not when an older
    copy of the database is put in place. "" when this database does not keep it (`init_db` of an older version)."""
    try:
        row = conn.execute("SELECT mark FROM rank_mark").fetchone()
    except sqlite3.OperationalError as e:
        if "no such table" not in str(e):
            raise
        return ""
    return row[0] if row else ""


#: What `rank_stamp` and `rank_mark` watch.
RANK_TABLES = frozenset({
    "applied_records", "claim_duplicates", "claim_labels", "claim_sections", "claim_tags", "claims", "confirmations",
    "cross_checks", "members",
})


#: Every `meta` value `export_clean_bundle` reads.
EXPORT_META = (
    "library_id", "sync_mode", "sync_library_id", "sync_numbering_token", "sync_upstream_epoch", "sync_inline_claims",
    "sync_inline_roadmaps", "sync_set_aside", "sync_set_aside_roadmaps", "sync_withdrawn", "sync_earlier",
)


def export_stamp(conn: sqlite3.Connection) -> tuple[Any, ...]:
    """Changes with everything `export_clean_bundle` reads (a test holds its tables against EXPORT_TABLES). Read both in
    one read transaction: a write in between would put the old stamp on the new bundle, or the other way round.

    Small columns are compared as they are, not by count: a sync moves labels and puts rules back within one second.
    SQLite joins them, so that reading them is one call and not one for each row.
    The long texts of a claim (body, fix, symptoms, probe) and of its revisions are not read here: every write that
    changes them gives the claim a new `revision`. Checks, cross-checks and revisions are only ever added, so the count
    and the newest id stand for them. Only an edit by hand in SQL can get past that, and it shows when the kept file is
    too old (EXPORT_CACHE_SECONDS in server.py)."""
    more = conn.execute(
        "SELECT (SELECT GROUP_CONCAT(json_array(id, status, revision, updated_at, kind, isa_pack, size_band, title, patterns), x'0a') FROM claims), "
        "(SELECT GROUP_CONCAT(claim_id || ' ' || section_slug, x'0a') FROM claim_sections), "
        "(SELECT GROUP_CONCAT(claim_id || ' ' || tag, x'0a') FROM claim_tags), "
        "(SELECT GROUP_CONCAT(claim_id || ' ' || team || ' ' || label, x'0a') FROM claim_labels), "
        "(SELECT GROUP_CONCAT(claim_id || ' ' || canonical_id, x'0a') FROM claim_duplicates), "
        "(SELECT COUNT(*) || ' ' || COALESCE(MAX(id), 0) FROM revisions), "
        "(SELECT GROUP_CONCAT(id || ' ' || status || ' ' || COALESCE(resolved_at, ''), x'0a') FROM challenges), "
        "(SELECT GROUP_CONCAT(json_array(slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta), x'0a') FROM sections), "
        "(SELECT GROUP_CONCAT(json_array(id, status, revision, updated_at, title, section_slug, spec_md, suggested_header, rule_json), x'0a') FROM roadmaps), "
        "(SELECT GROUP_CONCAT(json_array(roadmap_id, target_ref, size, state, pre_match_state), x'0a') FROM roadmap_targets), "
        f"(SELECT GROUP_CONCAT(key || ' ' || value, x'0a') FROM meta WHERE key IN ({','.join('?' for _ in EXPORT_META)}))",
        EXPORT_META,
    ).fetchone()
    h = hashlib.sha256()
    for part in more:
        h.update(str(part).encode("utf-8", "replace") + b"\0")
    return (*rank_stamp(conn), h.hexdigest())


#: What `export_stamp` watches.
EXPORT_TABLES = RANK_TABLES | {"challenges", "meta", "revisions", "roadmap_targets", "roadmaps", "sections"}


def find_fix_report(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    """`_rank_claims`, plus rules of other compilers that were cross-checked on the asked one, in `cross_checked`."""
    tables = _ClaimTables(conn)
    out = _rank_claims(conn, data, tables=tables)
    held = _cross_held(conn, _asked_toolchain(data), str(data.get("isa") or "").strip().lower())
    if held:
        _add_cross_checked(out, _rank_claims(conn, data, only=held, tables=tables)["results"], held, "results", "id")
    return out


class _ClaimTables:
    """What ranking reads for every question. Two passes over the same claims share it and what they worked out."""

    def __init__(self, conn: sqlite3.Connection):
        self.folds = fold_map(conn)
        self.sections: dict[str, list[str]] = {}
        for r in conn.execute("SELECT claim_id, section_slug FROM claim_sections"):
            self.sections.setdefault(r["claim_id"], []).append(r["section_slug"].lower())
        self.tags: dict[str, list[str]] = {}
        for r in conn.execute("SELECT claim_id, tag FROM claim_tags"):
            self.tags.setdefault(r["claim_id"], []).append(r["tag"])
        self.rows = conn.execute("SELECT * FROM claims WHERE status NOT IN ('retired','superseded')").fetchall()
        self._hays: dict[str, str] = {}
        self._claims: dict[str, dict[str, Any]] = {}

    def hay(self, row: sqlite3.Row) -> str:
        """Every word of a rule that a question is compared with."""
        cid = row["id"]
        if cid not in self._hays:
            self._hays[cid] = " ".join([
                row["title"], row["fix"], row["body"], *self.tags.get(cid, []),
                *json.loads(row["symptoms"] or "[]"), *json.loads(row["patterns"] or "[]")]).lower()
        return self._hays[cid]

    def claim(self, conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        """A copy the caller may add fields to."""
        if row["id"] not in self._claims:
            self._claims[row["id"]] = _hydrate_claim(conn, row, full=False)
        return dict(self._claims[row["id"]])


#: What a rule gets that names every instruction that differs. A symptom counts 1. Measured on 30 December 2026 with the diffs
#: of 1,689 rules: the rule itself is among the first ten for 59% of them, without this for 45%.
_NEAR_WEIGHT = 0.8


def _rank_claims(
    conn: sqlite3.Connection, data: dict[str, Any], only: dict[str, Any] | None = None, tables: _ClaimTables | None = None,
) -> dict[str, Any]:
    """Rank live claims for a symptom list, and say plainly how the question was read and what was left out.

    - `symptoms` / `patterns` take vocabulary IDs or plain words; plain words are mapped to IDs where possible.
    - `toolchain` (slug or free text) and `isa` are filters: claims for another compiler or architecture never appear.
    - A claim needs a symptom, pattern, or term hit, or most of the informative words of one phrase. Generic words
      ("order", "after", "swapped") never make a match on their own.
    - `near` names rules the client found by the instructions that differ (`instruction_words`), with 0 to 1 for each.
    - `only` ranks just those claim IDs, whatever compiler and architecture they were written for.
    - `tables` is `_ClaimTables(conn)` when the caller already has it.
    """
    ask_terms = _str_list(data, "terms")[:30]
    ask_tc = _asked_toolchain(data)
    ask_sec = str(data.get("section") or "").strip().lower()
    limit = min(50, max(1, int_arg(data, "limit", 10)))
    tcid = matchm.parse_toolchain(ask_tc)
    ask_isa = str(data.get("isa") or "").strip().lower()
    eff_isa = ask_isa or matchm.isa_for(tcid)

    # Each phrase is read once; every ID keeps the weight of its strongest reading.
    phrases = [matchm.understand(x, eff_isa) for x in dict.fromkeys(
        _str_list(data, "symptoms") + _str_list(data, "patterns"))]
    sym_w: dict[str, float] = {}
    pat_w: dict[str, float] = {}
    for a in phrases:
        for ids, table, exact_w in ((a.symptoms, sym_w, 1.0), (a.patterns, pat_w, 0.3)):
            for i in ids:
                table[i] = max(table.get(i, 0.0), exact_w * (1.0 if a.exact else 0.8))
    # Plain words are also compared with the claim text, except a phrase that is just one informative word for a
    # symptom already understood ("operand order swapped"): that would match every claim that says "operand".
    plain = [
        (a, info, generic)
        for a in phrases if not a.exact
        for info, generic in (matchm.query_stems(a.phrase),)
        if len(info) >= 2 or not a.symptoms
    ]
    near = _near(data)
    asked_anything = bool(phrases or ask_terms or near)

    tables = tables or _ClaimTables(conn)
    fmap, secs_by_claim, tags_by_claim, rows = tables.folds, tables.sections, tables.tags, tables.rows
    row_by_id = {r["id"]: r for r in rows}
    if only is not None:
        rows = [r for r in rows if r["id"] in only]

    # What a word tells is weighed over the whole library, whatever part of it is ranked.
    weights = matchm.word_weights(
        (s for _a, info, _g in plain for s in info), [matchm.stems_of(tables.hay(r)) for r in row_by_id.values()]) if plain else None

    best_by_canon: dict[str, dict[str, Any]] = {}
    matched_phrases: set[str] = set()
    elsewhere: set[str] = set()
    for r in rows:
        secs = secs_by_claim.get(r["id"], [])
        tier = matchm.toolchain_tier(tcid, secs) if tcid and only is None else 0
        isa_ok = not ask_isa or r["isa_pack"].lower() == ask_isa or r["isa_pack"].lower().startswith(ask_isa + "-")
        eligible = only is not None or ((tier > 0 if tcid else True) and (isa_ok or tier == 3 or bool(ask_sec and ask_sec in secs)))
        csyms = json.loads(r["symptoms"] or "[]")
        cpats = json.loads(r["patterns"] or "[]")
        sym_hits = [x for x in sym_w if x in csyms]
        pat_hits = [x for x in pat_w if x in cpats]
        term_hits: list[str] = []
        text_hits: list[tuple[str, matchm.TextMatch]] = []
        text_score = 0.0
        if ask_terms or plain:
            hay = tables.hay(r)
            term_hits = [t for t in ask_terms if t in hay]
            if plain:
                stems = matchm.stems_of(hay)
                for a, info, generic in plain:
                    tm = matchm.text_match(info, generic, stems, weights)
                    if tm.ok:
                        text_hits.append((a.phrase, tm))
                        head = matchm.text_match(info, generic, matchm.stems_of(f"{r['title']} {r['fix']}"), weights)
                        text_score += 0.8 * tm.coverage + 0.4 * head.coverage
        eff_id = fmap.get(r["id"], r["id"])
        closeness = near.get(eff_id, 0.0)
        if asked_anything and not (sym_hits or pat_hits or term_hits or text_hits or closeness):
            continue
        if not eligible:
            if asked_anything:
                elsewhere.add(eff_id)
            continue
        crow = row_by_id.get(eff_id)
        if not crow:
            continue

        score = (
            sum(sym_w[x] for x in sym_hits)
            + sum(pat_w[x] for x in pat_hits)
            + min(0.3, 0.1 * len(term_hits))
            + min(1.2, text_score)
            + _NEAR_WEIGHT * closeness
        )
        why = []
        if sym_hits:
            why.append(f"symptoms: {', '.join(sym_hits)}")
        if pat_hits:
            why.append(f"patterns: {', '.join(pat_hits)}")
        if term_hits:
            why.append(f"terms: {', '.join(term_hits)}")
        if closeness:
            why.append("names the instructions that differ")
        if text_hits:
            why.append("words: " + ", ".join(dict.fromkeys(
                w for p, tm in text_hits for w in matchm.raw_words(p) if matchm.stem(w) in tm.matched)))
        # Symptoms are measured from the A/B listing, so a sign-extension claim can carry "register-swap".
        # Prefer claims whose own words are about the symptom.
        if sym_hits:
            tags = " ".join(t.replace("-", " ") for t in tags_by_claim.get(r["id"], []))
            if set(sym_hits) & matchm.about(r["isa_pack"], f"{r['title']} {tags}", r["body"], r["fix"]):
                score += 0.1
                why.append("about this symptom")
        if tier == 3 or (ask_sec and ask_sec in secs):
            score += 0.15
            why.append(f"exact section {ask_sec or ask_tc}")
        elif tier == 2:
            score += 0.05
            why.append("same compiler family")
        elif tier == 1:
            why.append("another version of this compiler")

        c = tables.claim(conn, r)
        # Empirical hit-rate refinement (never outvotes a symptom step)
        rw = c["results"]["result_weight"]
        if rw > 0:
            score += rw
            why.append(f"matched {c['results']['match_others']} for others")
        if eff_id != r["id"]:
            c = tables.claim(conn, crow)
            why.append(f"folded from duplicate {r['id']}")

        for a in phrases:
            if set(a.symptoms) & set(sym_hits) or set(a.patterns) & set(pat_hits):
                matched_phrases.add(a.phrase)
        matched_phrases.update(p for p, _tm in text_hits)
        if "null-result" in tags_by_claim.get(r["id"], []):
            score -= 0.25
            why.append("null result: says what does not help")
        if "diagnostic-only" in tags_by_claim.get(r["id"], []):
            why.append("diagnostic only: check project rubric before shipping dead/padding locals")
        c["overlap"] = round(score, 3)
        c["matched_symptoms"] = sym_hits
        c["matched_patterns"] = pat_hits
        c["matched_terms"] = term_hits
        c["match"] = "symptom" if sym_hits else ("text" if text_hits else ("pattern" if pat_hits else ("instruction" if closeness else "term")))
        c["why"] = "; ".join(why)
        prev = best_by_canon.get(eff_id)
        if prev is None or c["overlap"] > prev["overlap"]:
            best_by_canon[eff_id] = c

    scored = sorted(best_by_canon.values(), key=lambda x: (
        -x["overlap"], -x["confirmations_count"], -x["results"]["matched"],
        len(x["symptoms"]),  # a claim about fewer symptoms is the more specific answer
        x["id"],
    ))
    if plain and scored:  # plain words can graze many claims; keep only those near the best answer
        scored = [c for c in scored if c["overlap"] >= 0.3 * scored[0]["overlap"]]
    out: dict[str, Any] = {
        "results": scored[:limit],
        "total": len(scored),
        "understood": {a.phrase: [*a.symptoms, *a.patterns] for a in phrases if not a.exact and (a.symptoms or a.patterns)},
        "nothing_for": [a.phrase for a in phrases if a.phrase not in matched_phrases],
        "other_toolchains": len(elsewhere - set(best_by_canon)),
    }
    notes = []
    if ask_tc and not tcid:
        known = sorted(x["slug"] for x in list_sections(conn, kind="toolchain"))
        notes.append(f"Toolchain {ask_tc!r} was not recognised, so it was ignored. Known: {', '.join(known)}.")
    if asked_anything and not scored:
        where = f" for {ask_tc or ask_isa}" if (tcid or ask_isa) else ""
        notes.append(f"Nothing relevant is recorded{where}.")
        if not (sym_w or pat_w):
            notes.append(f"Symptom words that work here: {', '.join(matchm.vocabulary(eff_isa))}.")
    elif out["nothing_for"]:
        notes.append(f"Nothing recorded for: {_listing(out['nothing_for'])}.")
    if out["other_toolchains"] and len(scored) < 3:
        notes.append(f"{out['other_toolchains']} claims for other compilers were left out; ask without toolchain and isa to see them.")
    out["note"] = " ".join(notes)
    return out


def instruction_words(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    """For each live rule for `toolchain` and `isa`: its id, the instructions its title and fix name, and those only its body names.

    A client compares the instructions that differ in its own diff with this, and so need not send them."""
    tcid = matchm.parse_toolchain(_asked_toolchain(data))
    ask_isa = str(data.get("isa") or "").strip().lower() or matchm.isa_for(tcid)
    tables, arch_of = _ClaimTables(conn), {}
    rules = []
    for r in tables.rows:
        pack_id = r["isa_pack"].lower()
        if tcid:
            if matchm.toolchain_tier(tcid, tables.sections.get(r["id"], [])) <= 0:
                continue
        elif ask_isa and pack_id != ask_isa and not pack_id.startswith(ask_isa + "-"):
            continue
        if pack_id not in arch_of:
            try:
                arch_of[pack_id] = isam.load_pack(pack_id).arch
            except (FileNotFoundError, ValueError):
                arch_of[pack_id] = ""
        head, body = (mnem.named_in(text, arch_of[pack_id]) for text in (f"{r['title']} {r['fix']}", r["body"]))
        if head or body:
            rules.append([tables.folds.get(r["id"], r["id"]), " ".join(sorted(head)), " ".join(sorted(body - head))])
    return {"rules": rules}


def _near(data: dict[str, Any]) -> dict[str, float]:
    """`near` of a question: rule ids a client found itself, each with 0 to 1."""
    raw = data.get("near")
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > 100:
        raise StoreError(400, "'near' must be an object of at most 100 rule ids, each with a number from 0 to 1")
    out = {}
    for k, v in raw.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            raise StoreError(400, "'near' must be an object of at most 100 rule ids, each with a number from 0 to 1")
        out[str(k).strip().upper()] = float(v)
    return out


def search_terms(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for r in conn.execute("SELECT title, fix, body FROM claims WHERE status NOT IN ('retired','superseded')").fetchall():
        seen = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", f"{r['title']} {r['fix']} {r['body']}"))
        for tok in seen:
            k = tok.lower()
            counts[k] = counts.get(k, 0) + 1
    return [{"term": k, "claims": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:2000]]


def search_library(conn: sqlite3.Connection, q: str, limit: int = 20) -> list[dict[str, Any]]:
    """Hits only; see `search_report` for how they were found."""
    return _search(conn, q, limit)["hits"]


def search_report(conn: sqlite3.Connection, q: str, limit: int = 20, toolchain: str = "") -> dict[str, Any]:
    """`_search`, plus hits among rules of other compilers that were cross-checked on `toolchain`, in `cross_checked`."""
    out = _search(conn, q, limit, toolchain)
    held = _cross_held(conn, toolchain) if toolchain else {}
    if held:
        _add_cross_checked(out, _search(conn, q, limit, toolchain, only=held)["hits"], held, "hits", "ref_id")
    return out


def _search(
    conn: sqlite3.Connection, q: str, limit: int = 20, toolchain: str = "", only: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Full-text search: every word first, then the informative words of a natural question, then a plain "nothing"."""
    words = re.findall(r"[A-Za-z0-9_]{2,}", q or "")
    if not words:
        raise StoreError(400, "query 'q' must contain at least one searchable word")
    lim = min(100, max(1, int(limit or 20)))
    tcid = matchm.parse_toolchain(toolchain)
    sql = (
        "SELECT kind, ref_id, title, extra, body, snippet(search_index, 4, '[', ']', '...', 18) AS snippet, "
        "-bm25(search_index, 0.0, 0.0, 8.0, 3.0, 1.0) AS score "
        "FROM search_index WHERE search_index MATCH ? ORDER BY score DESC"
    )
    claims = {r["id"]: r for r in conn.execute("SELECT id, status, kind, fix FROM claims")}
    secs: dict[str, list[str]] = {}
    if tcid and only is None:
        for r in conn.execute("SELECT claim_id, section_slug FROM claim_sections"):
            secs.setdefault(r["claim_id"], []).append(r["section_slug"])

    def visible(r: sqlite3.Row) -> bool:
        if only is not None:
            return r["kind"] == "claim" and r["ref_id"] in only
        if r["kind"] == "claim":
            c = claims.get(r["ref_id"])
            if c is not None and c["status"] in ("retired", "superseded"):
                return False
            if tcid and matchm.toolchain_tier(tcid, secs.get(r["ref_id"], ())) <= 0:
                return False
        return True

    def hit(r: sqlite3.Row, score: float, matched: tuple[str, ...] = ()) -> dict[str, Any]:
        h = {"kind": r["kind"], "ref_id": r["ref_id"], "title": r["title"], "snippet": r["snippet"], "score": score}
        c = claims.get(r["ref_id"]) if r["kind"] == "claim" else None
        if c:
            h.update(status=c["status"], claim_kind=c["kind"], fix=c["fix"])
        if matched:
            h["matched_words"] = list(matched)
        return h

    strict = " AND ".join(f'"{w}"*' if i == len(words) - 1 else f'"{w}"' for i, w in enumerate(words))
    found = [hit(r, r["score"]) for r in conn.execute(sql, (strict,)) if visible(r)]
    out: dict[str, Any] = {"hits": found[:lim], "total": len(found), "mode": "all words", "note": ""}
    if found:
        return out

    info, generic = matchm.query_stems(q)
    out["mode"] = "main words"
    if info:
        ranked = []
        weights = matchm.word_weights(info, [
            matchm.stems_of(f"{r['title']} {r['extra']} {r['body']}") for r in conn.execute("SELECT title, extra, body FROM search_index")])
        for r in conn.execute(sql, (" OR ".join(f'"{t}"' for t in matchm.fts_terms(q)),)):
            if not visible(r) or (r["kind"] == "claim" and claims.get(r["ref_id"]) is not None
                                  and claims[r["ref_id"]]["status"] in ("retired", "superseded")):
                continue
            head = matchm.text_match(info, generic, matchm.stems_of(r["title"] + " " + r["extra"]), weights)
            tm = matchm.text_match(info, generic, matchm.stems_of(f"{r['title']} {r['extra']} {r['body']}"), weights)
            if tm.ok:
                ranked.append((tm.coverage + 0.5 * head.coverage, hit(r, round(tm.coverage + 0.5 * head.coverage, 3), tm.matched)))
        ranked.sort(key=lambda x: -x[0])  # stable: bm25 order decides ties
        ranked = [x for x in ranked if x[0] >= 0.7 * ranked[0][0]]
        out["hits"] = [h for _s, h in ranked[:lim]]
        out["total"] = len(ranked)
    where = f" for {toolchain}" if tcid else ""
    if out["hits"]:
        out["note"] = "No entry has every word; these have most of the main words."
        return _note_toolchain(out, toolchain, tcid)
    # Last step: read the question as a symptom ("register swap after inlining") and list claims about it.
    by_sym = _rank_claims(conn, {"symptoms": [q], "toolchain": toolchain if tcid else "", "limit": min(lim, 5)}, only)
    if by_sym["results"]:
        out["mode"] = "by symptom"
        out["total"] = by_sym["total"]
        out["hits"] = [
            {"kind": "claim", "ref_id": c["id"], "title": c["title"], "snippet": "", "score": c["overlap"],
             "status": c["status"], "claim_kind": c["kind"], "fix": c["fix"]}
            for c in by_sym["results"]
        ]
        ids = [i for v in by_sym["understood"].values() for i in v]
        out["note"] = f"No entry has these words; these are claims about {', '.join(ids) or 'the same symptom'}."
    else:
        out["mode"] = "none"
        out["note"] = f"Nothing is recorded on this{where}. Symptom words the library uses: {', '.join(matchm.vocabulary())}."
    return _note_toolchain(out, toolchain, tcid)


def _note_toolchain(out: dict[str, Any], toolchain: str, tcid: matchm.ToolchainId) -> dict[str, Any]:
    if toolchain and not tcid:
        out["note"] = (out["note"] + f" Toolchain {toolchain!r} was not recognised and was ignored.").strip()
    return out


def _asked_compiler(toolchain: str) -> str:
    """One name for a compiler, where plain Visual C++ 6.0 means SP5."""
    name = matchm.compiler_id(toolchain)
    return matchm.compiler_id(matchm.VC6_PLAIN) if name == matchm.VC6_UNKNOWN else name


def pending_checks(conn: sqlite3.Connection, toolchain: str = "", limit: int = 50) -> list[dict[str, Any]]:
    """Measured synthetic claims that have no machine check for their current revision yet."""
    tc_f = (toolchain or "").strip().lower()
    # SQL leaves out the checked claims, so a well-checked library does not cost one query and one probe parse per claim.
    rows = conn.execute(
        "SELECT c.id, c.title, c.isa_pack, c.revision, c.symptoms, c.patterns, c.probe FROM claims c "
        "WHERE c.kind = 'measured' AND c.status NOT IN ('retired','superseded') AND c.probe IS NOT NULL "
        "AND NOT EXISTS (SELECT 1 FROM confirmations cf WHERE cf.claim_id = c.id AND cf.claim_revision = c.revision "
        "AND cf.is_machine = 1) ORDER BY c.seq ASC"
    )
    out = []
    for r in rows:
        pr = json.loads(r["probe"])
        if not isinstance(pr, dict) or pr.get("mode") != "synthetic":
            continue
        if tc_f and _asked_compiler(str(pr.get("toolchain") or "")) != _asked_compiler(tc_f):
            continue
        if not tc_f and matchm.stays_local(str(pr.get("toolchain") or "")):
            continue        # no farm has it; its owner asks for it by name
        out.append({
            "id": r["id"],
            "title": r["title"],
            "isa": r["isa_pack"],
            "revision": r["revision"],
            "symptoms": json.loads(r["symptoms"] or "[]"),
            "patterns": json.loads(r["patterns"] or "[]"),
            "probe": pr,
        })
        if len(out) >= min(200, max(1, int(limit or 50))):
            break
    return out


# Events that a withdrawal took back. An applied event is hidden when its record was withdrawn after it, also if the
# member has posted on that claim and target again since; the withdrawal event names the record (see withdraw_applied).
# A match event carries no record number, so it is found by its member and exact summary (see record_match). If the same
# member has a live match record with the same words, the event stays.
_LIVE_EVENTS = (
    "NOT (e.type = 'claim.applied' AND EXISTS (SELECT 1 FROM applied_records ar JOIN events w "
    "ON w.type = 'applied.withdraw' AND w.ref_id = ar.claim_id AND w.id > e.id "
    "AND substr(w.summary, instr(w.summary, ' result #')) LIKE ' result #' || ar.id || ' for %' "
    "WHERE ar.claim_id = e.ref_id AND ar.member_id = e.member_id "
    "AND substr(e.summary, instr(e.summary, ' applied to ')) IN ("
    + ", ".join(f"' applied to ' || ar.target_ref || ': {v}'" for v in VERDICTS) + "))) "
    "AND NOT (e.type = 'match.record' AND 1 = (SELECT COALESCE(MIN(mr.withdrawn_at IS NOT NULL), 0) FROM match_records mr "
    "WHERE mr.target_ref = e.ref_id AND mr.member_id = e.member_id "
    "AND e.summary = mr.target_ref || ' ' || mr.verdict || ': ' || substr(mr.technique, 1, 120)))"
)


def list_feed_events(conn: sqlite3.Connection, section_slug: str = "", limit: int = 60) -> list[dict[str, Any]]:
    """Recent library events for Atom feeds (/feed.xml and /section/<slug>/feed.xml).

    Cross-checks are left out: one run posts hundreds and would push every claim out of the feed."""
    lim = min(100, max(1, int(limit or 60)))
    sec = (section_slug or "").strip().lower()
    if sec:
        rows = conn.execute(
            "SELECT e.*, COALESCE(m.login, 'system') AS author "
            "FROM events e LEFT JOIN members m ON m.id = e.member_id "
            f"WHERE e.type != 'claim.cross_check' AND {_LIVE_EVENTS} "
            "AND (EXISTS (SELECT 1 FROM claim_sections cs WHERE cs.claim_id = e.ref_id AND cs.section_slug = ?) "
            "   OR EXISTS (SELECT 1 FROM roadmaps r WHERE r.id = e.ref_id AND LOWER(r.section_slug) = ?) "
            "   OR LOWER(e.ref_id) = ?) "
            "ORDER BY e.id DESC LIMIT ?",
            (sec, sec, sec, lim),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT e.*, COALESCE(m.login, 'system') AS author "
            "FROM events e LEFT JOIN members m ON m.id = e.member_id "
            f"WHERE e.type != 'claim.cross_check' AND {_LIVE_EVENTS} "
            "ORDER BY e.id DESC LIMIT ?",
            (lim,),
        ).fetchall()
    return [dict(r) for r in rows]


def _numbered_by_an_older_sync(conn: sqlite3.Connection) -> bool:
    """A database an older `odl sync` filled and numbered itself, not yet told how it is kept: its rows carry the
    upstream's id as a label only. Rows of another system's bundle (`src-` labels) are this library's own from the
    start."""
    return not get_meta(conn, "sync_mode") and conn.execute(
        "SELECT 1 FROM claims c JOIN claim_labels l ON l.claim_id = c.id WHERE c.harness = ? AND l.team = ? AND l.label GLOB 'up-l[0-9]*' LIMIT 1",
        (SYNC_HARNESS, UPSTREAM_TEAM),
    ).fetchone() is not None


def _export_library_id(conn: sqlite3.Connection) -> str:
    if is_mirror(conn):
        return get_meta(conn, "sync_library_id")
    if _numbered_by_an_older_sync(conn):
        return ""
    return get_meta(conn, "library_id")


def _export_numbering_epoch(conn: sqlite3.Connection) -> str:
    if not is_mirror(conn):
        # The numbers of a database an older sync numbered itself are neither a library's nor the upstream's, and
        # they change when it is converted or made afresh: its export says so, so that a mirror of it notices.
        return ("unconverted/" + get_meta(conn, "library_id")) if _numbered_by_an_older_sync(conn) else ""
    tok = get_meta(conn, "sync_numbering_token", "")
    return get_meta(conn, "sync_upstream_epoch", "") + (f"/{tok}" if tok else "")


def _mirror_inline(conn: sqlite3.Connection, kind: str) -> set[str] | None:
    """On a mirror, the ids its upstream's last bundle had (None for a library, and for a mirror with no record)."""
    if not is_mirror(conn):
        return None
    raw = get_meta(conn, "sync_inline_" + kind, "")
    if not raw:
        return None
    try:
        return {str(x) for x in json.loads(raw)}
    except (ValueError, TypeError):
        return None


_CROSS_COUNTS = ("a_instructions", "b_instructions", "checks_passed", "checks_total")


def _export_cross_checks(conn: sqlite3.Connection, ids: set[str]) -> list[dict[str, Any]]:
    """The newest cross-check results of the claims `ids`, without who posted them. A mirror counts revisions on its
    own, so a result says only whether it was measured on the claim's present revision (`stale`)."""
    keep = ("toolchain", "compiler_version", "outcome", "stale", "is_machine", "created_at")
    return [
        {"id": x["claim_id"], **{k: x[k] for k in keep}, **{k: x[k] for k in _CROSS_COUNTS if x[k] is not None}}
        for x in newest_cross_checks(conn) if x["claim_id"] in ids
    ]


def mirror_cross_checks(
    conn: sqlite3.Connection, actor: Actor, results: list[Any], claims: dict[str, tuple[str, Any]],
) -> dict[str, int]:
    """Add the cross-check results of an export that are not here yet. `claims`: {upstream id: (id here, the upstream's
    probe)}. The table is append-only: a result the upstream measured again, or marks as older (`stale`) where this
    database does not, or the other way round, is a new row. A result posted here that is as new as the upstream's for the same rule and
    compiler stands in its place.

    A result is about a probe, so a claim whose probe is another one here gets none. `claim_revision` is the claim's
    revision here, or 0 for a result that is `stale` upstream: a revision this database never had."""
    done = {"added": 0, "left_out": 0}
    rows: dict[str, tuple[str, int, str]] = {}      # upstream id -> (id here, revision here, the probe's compiler)
    for sid, (cid, probe) in claims.items():
        r = conn.execute("SELECT revision, probe FROM claims WHERE id = ?", (cid,)).fetchone()
        have = json.loads(r["probe"]) if r is not None and r["probe"] else None
        if isinstance(have, dict) and have.get("mode") == "synthetic" and have == probe:
            rows[sid] = (cid, r["revision"], str(have.get("toolchain") or "").strip().lower())
    cols = ("compiler_version", "outcome", *_CROSS_COUNTS, "is_machine", "created_at")
    copied: dict[tuple[str, str], sqlite3.Row] = {}      # the last row a sync wrote for a claim and compiler
    own: dict[tuple[str, str], str] = {}                 # when the newest result posted here was made
    for r in conn.execute("SELECT * FROM cross_checks ORDER BY id"):
        at = (r["claim_id"], r["toolchain"])
        if r["harness"] == SYNC_HARNESS:
            copied[at] = r
        else:
            own[at] = max(own.get(at, ""), r["created_at"])
    spelled: dict[str, str] = {}
    seen: set[tuple[str, str]] = set()
    for x in results:
        sid = x.get("id") if isinstance(x, dict) else None
        try:
            if not isinstance(sid, str) or sid not in rows:
                raise StoreError(404, "no such rule here, or another probe")
            cid, revision, source = rows[sid]
            f = cross_check_fields(x)
            when = str(x.get("created_at") or "")
            if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", when, re.ASCII):
                raise StoreError(400, "'created_at' is not a time")
            if matchm.own_compiler(source, f["toolchain"], f["compiler_version"]):
                raise StoreError(400, "the rule's own compiler")
        except StoreError:      # often: a compiler this odl does not know yet
            done["left_out"] += 1
            continue
        tc = f["toolchain"]
        if tc not in spelled:
            spelled[tc] = _cross_spelling(conn, tc)
        at = (cid, spelled[tc])
        if at in seen:
            continue
        seen.add(at)
        stale = x.get("stale") is True
        new = (f["compiler_version"], f["outcome"], *(f[k] for k in _CROSS_COUNTS), 1 if x.get("is_machine") is True else 0, when)
        last = copied.get(at)
        if own.get(at, "") >= when or (
            last is not None and tuple(last[c] for c in cols) == new and stale == (last["claim_revision"] < revision)
        ):
            continue
        conn.execute(
            f"INSERT INTO cross_checks(claim_id, claim_revision, source_toolchain, toolchain, member_id, model, harness, {', '.join(cols)}) "
            f"VALUES(?,?,?,?,?,?,?,{','.join('?' for _ in cols)})",
            (cid, 0 if stale else revision, source, at[1], actor.member_id, actor.model, SYNC_HARNESS, *new),
        )
        done["added"] += 1
    return done


def export_clean_bundle(conn: sqlite3.Connection, profile: profm.ProjectProfile) -> dict[str, Any]:
    """Export strictly clean-room public knowledge (sections, active claims, roadmaps) for self-hosted `odl sync`.
    Never exports secrets, API keys, sessions, audit logs, local tried notes, or local facts.sqlite3."""
    secs = []
    for d in _rows_at_once(conn, "slug, kind, title, arch, compiler, version, isa_pack, parent_slug, meta", "sections", "kind, slug"):
        try:
            d["meta"] = json.loads(d.get("meta") or "{}")
        except ValueError:
            d["meta"] = {}
        secs.append(d)

    fmap = fold_map(conn)
    # A mirror passes on, under upstream numbers, only what its upstream's last bundle had: a row left under such a
    # number from an earlier numbering or another source is not the library's rule of that number.
    keep = {k: _mirror_inline(conn, k) for k in ("claims", "roadmaps")}
    # rows a sync set aside are stale copies or another library's rows: not this library's to pass on
    aside = set_aside_ids(conn, "claims") if is_mirror(conn) else set()
    aside_rms = set_aside_ids(conn, "roadmaps") if is_mirror(conn) else set()
    earlier = earlier_texts(conn)
    # Each of these is read once for all claims: asking per claim (`_hydrate_claim`) took eleven statements for each.
    links: dict[str, list[str]] = {}
    for x in _rows_at_once(conn, "claim_id, section_slug", "claim_sections", "claim_id, section_slug"):
        links.setdefault(x["claim_id"], []).append(x["section_slug"])
    tags: dict[str, list[str]] = {}
    for x in _rows_at_once(conn, "claim_id, tag", "claim_tags", "claim_id, tag"):
        tags.setdefault(x["claim_id"], []).append(x["tag"])
    labels: dict[str, list[dict[str, str]]] = {}
    for x in _rows_at_once(conn, "claim_id, team, label", "claim_labels", "claim_id, team, label"):
        labels.setdefault(x["claim_id"], []).append({"team": x["team"], "label": x["label"]})
    machine_checks = {
        x["claim_id"]: x["n"] for x in _rows_at_once(
            conn, "c.claim_id, COUNT(*) AS n",
            "confirmations c JOIN members m ON m.id = c.member_id WHERE c.is_machine AND c.agrees GROUP BY c.claim_id", "c.claim_id",
        )
    }
    claims_out = []
    for r in _rows_at_once(
        conn, "seq, id, title, body, kind, isa_pack, status, symptoms, patterns, fix, size_band, probe, updated_at",
        "claims WHERE status NOT IN ('retired','superseded')", "seq",
    ):
        if r["id"] in fmap or r["id"] in aside or (keep["claims"] is not None and r["seq"] < LOCAL_ID_BASE and r["id"] not in keep["claims"]):
            continue
        claims_out.append({
            "id": r["id"],
            "title": r["title"],
            "body": r["body"],
            "kind": r["kind"],
            "isa": r["isa_pack"],
            "status": r["status"],
            "sections": links.get(r["id"], []),
            "tags": tags.get(r["id"], []),
            "labels": labels.get(r["id"], []),
            "symptoms": json.loads(r["symptoms"] or "[]"),
            "patterns": json.loads(r["patterns"] or "[]"),
            "fix": r["fix"],
            "size_band": r["size_band"],
            "probe": json.loads(r["probe"]) if r["probe"] else None,
            "machine_checks": machine_checks.get(r["id"], 0),
            "updated_at": r["updated_at"],
            # What this claim said before (`said_digest`): a mirror that still holds one of these texts under this id
            # knows by it that its row is this claim, however much of it was rewritten.
            "earlier": sorted(earlier.get(r["id"], set()) - {said_digest(r["title"], r["body"])}),
        })

    rms_out = []
    for rm in list_roadmaps(conn):
        if rm["status"] == "archived" or rm["id"] in aside_rms:
            continue
        if keep["roadmaps"] is not None and re.fullmatch(r"RM\d+", rm["id"]) and int(rm["id"][2:]) < LOCAL_ID_BASE and rm["id"] not in keep["roadmaps"]:
            continue
        full_rm = get_roadmap(conn, rm["id"])
        rms_out.append({
            "id": full_rm["id"],
            "title": full_rm["title"],
            "section": full_rm["section_slug"],
            "status": full_rm["status"],
            "spec_md": full_rm["spec_md"],
            "suggested_header": full_rm["suggested_header"],
            "rule": full_rm["rule"],
            "targets": full_rm["targets"],
        })

    return {
        "schema": "odl.bundle.v1",
        "exported_at": utc_now(),
        "profile": profile.id,
        # A mirror's ids are its upstream's, so it passes on its upstream's name, or none while that is unknown;
        # its own name would make its ids look like another library's. The same holds for a database an older
        # `odl sync` filled and numbered itself, until it has been told how it is kept.
        "library_id": _export_library_id(conn),
        # Changes whenever a sync changed the id of a row of this mirror (it was converted, it followed an upstream
        # that renumbered, or it set a row aside). A mirror of this one that sees a new value goes by exact text
        # alone for that sync. Empty for a library, which never renumbers; `unconverted/...` for a database an older
        # sync numbered itself.
        "numbering_epoch": _export_numbering_epoch(conn),
        "sections": secs,
        "claims": claims_out,
        # The rules that are left out because they were retired or folded, so that a mirror can follow.
        "withdrawn": withdrawn_rules(conn, fmap, earlier),
        # How these rules behave on other compilers: the newest result for each rule and compiler.
        "cross_checks": _export_cross_checks(conn, {c["id"] for c in claims_out}),
        "roadmaps": rms_out,
    }


# ---------------------------------------------------------------------------- Mirror id renumbering (`odl sync`)

_ID_TOKEN_RE = re.compile(r"\b(?:L\d{1,9}|RM\d{3,9})\b")

# (table, column) pairs that name a claim or a roadmap by id. `match_records.claims` (a JSON list), `events` and
# the search index are handled apart.
_CLAIM_ID_COLUMNS = (
    ("claim_sections", "claim_id"), ("claim_labels", "claim_id"), ("claim_tags", "claim_id"),
    ("claim_duplicates", "claim_id"), ("claim_duplicates", "canonical_id"), ("revisions", "claim_id"),
    ("confirmations", "claim_id"), ("cross_checks", "claim_id"), ("challenges", "claim_id"), ("applied_records", "claim_id"),
    ("claims", "supersedes"), ("claims", "superseded_by"),
)
_ROADMAP_ID_COLUMNS = (("roadmap_targets", "roadmap_id"), ("rubric_reviews", "roadmap_id"))


def _reindex_claim(conn: sqlite3.Connection, cid: str) -> None:
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if not row:
        return
    secs = [r[0] for r in conn.execute("SELECT section_slug FROM claim_sections WHERE claim_id = ?", (cid,)).fetchall()]
    tags = [r[0] for r in conn.execute("SELECT tag FROM claim_tags WHERE claim_id = ?", (cid,)).fetchall()]
    syms = json.loads(row["symptoms"] or "[]")
    pats = json.loads(row["patterns"] or "[]")
    _fts_upsert(conn, "claim", cid, row["title"], " ".join([cid] + secs + tags + syms + pats), f"{row['fix']}\n{row['body']}")


def renumber_ids(
    conn: sqlite3.Connection,
    actor: Actor,
    claim_map: dict[str, str],
    roadmap_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Give claims and roadmaps new ids everywhere this database names them. For `odl sync` alone: it turns a mirror
    that numbered upstream rows itself into one that carries the upstream's ids. Never reachable from the API.

    The caller holds the transaction. The append-only triggers on the tables that name an id are lifted for the
    rename and put back before returning; a rollback restores them too. The audit log is left as written and gets
    one new line; the old-to-new table is kept in `meta` under `sync_renumbered`."""
    cmap = {o: n for o, n in (claim_map or {}).items() if o != n}
    rmap = {o: n for o, n in (roadmap_map or {}).items() if o != n}
    if not cmap and not rmap:
        return {"claims": {}, "roadmaps": {}}

    def _check(table: str, mapping: dict[str, str], id_re: re.Pattern[str]) -> None:
        have = {r[0] for r in conn.execute(f"SELECT id FROM {table}").fetchall()}
        for old, new in mapping.items():
            if old not in have:
                raise StoreError(404, f"cannot renumber {old}: not in {table}")
            if not id_re.match(new):
                raise StoreError(400, f"cannot renumber {old} to {new!r}: not a valid id")
        after = [mapping.get(i, i) for i in have]
        if len(set(after)) != len(after):
            dup = sorted({i for i in after if after.count(i) > 1})
            raise StoreError(409, f"renumbering would give two rows the same id: {dup[:5]}")

    _check("claims", cmap, ID_RE)
    _check("roadmaps", rmap, ROADMAP_ID_RE)

    # Every table whose rows the rename rewrites and that has a guard on updates (the plain append-only ones, and
    # the two that allow a withdrawal only).
    lifted = (
        "claim_labels", "claim_duplicates", "revisions", "confirmations", "cross_checks", "applied_records",
        "match_records", "rubric_reviews", "events",
    )
    lift_update_guards(conn, lifted)
    try:
        tmp = "~"   # no id starts with it, so a half-renamed row can never collide with a real one
        for table, mapping, cols in (("claims", cmap, _CLAIM_ID_COLUMNS), ("roadmaps", rmap, _ROADMAP_ID_COLUMNS)):
            if not mapping:
                continue
            id_re = ID_RE if table == "claims" else ROADMAP_ID_RE
            for old in mapping:
                conn.execute(f"UPDATE {table} SET id = ?, seq = -seq WHERE id = ?", (tmp + old, old))
            for old, new in mapping.items():
                conn.execute(f"UPDATE {table} SET id = ?, seq = ? WHERE id = ?", (new, int(id_re.match(new).group(1)), tmp + old))
            for t, col in cols:
                held = {r[0] for r in conn.execute(f"SELECT DISTINCT {col} FROM {t}").fetchall()}
                olds = [old for old in mapping if old in held]      # an UPDATE for an id the column does not hold reads the whole table for nothing
                for old in olds:
                    conn.execute(f"UPDATE {t} SET {col} = ? WHERE {col} = ?", (tmp + old, old))
                for old in olds:
                    conn.execute(f"UPDATE {t} SET {col} = ? WHERE {col} = ?", (mapping[old], tmp + old))

        both = dict(cmap)
        both.update(rmap)

        touched_matches = []
        if cmap:
            for r in conn.execute("SELECT id, claims FROM match_records WHERE claims != '[]'").fetchall():
                try:
                    ids = json.loads(r["claims"] or "[]")
                except ValueError:
                    continue
                new_ids = [cmap.get(str(i), i) for i in ids]
                if new_ids != ids:
                    conn.execute("UPDATE match_records SET claims = ? WHERE id = ?", (json.dumps(new_ids), r["id"]))
                    touched_matches.append(r["id"])

        # Events: the id the row is about, and the ids this library itself wrote into the summary. Which words
        # of a summary are ids is known from the event's type; titles, reasons and target names someone typed are
        # never touched, even where they look like an id.
        def _lead(text: str) -> str:
            m = _ID_TOKEN_RE.match(text)
            return both.get(m.group(0), m.group(0)) + text[m.end():] if m else text

        def _summary(etype: str, text: str) -> str:
            if etype == "claim.duplicate":
                m = re.match(r"^(L\d{1,9}) folded as duplicate of (L\d{1,9})$", text)
                return f"{cmap.get(m.group(1), m.group(1))} folded as duplicate of {cmap.get(m.group(2), m.group(2))}" if m else text
            if etype == "challenge.resolve":
                m = re.match(r"^(Challenge #\d+ on )(L\d{1,9})\b", text)
                return m.group(1) + cmap.get(m.group(2), m.group(2)) + text[m.end():] if m else text
            if etype.startswith("claim.") or etype in ("applied.withdraw", "roadmap.create"):
                return _lead(text)
            return text

        for r in conn.execute("SELECT id, type, ref_id, summary FROM events").fetchall():
            parts = [x.strip() for x in str(r["ref_id"]).split(",")]
            new_ref = ",".join(both.get(x, x) for x in parts)
            new_sum = _summary(str(r["type"]), str(r["summary"])) if (new_ref != r["ref_id"] or r["type"] == "claim.duplicate") else r["summary"]
            if new_ref != r["ref_id"] or new_sum != r["summary"]:
                conn.execute("UPDATE events SET ref_id = ?, summary = ? WHERE id = ?", (new_ref, new_sum, r["id"]))

        for old in cmap:
            conn.execute("DELETE FROM search_index WHERE kind = 'claim' AND ref_id = ?", (old,))
        for new in cmap.values():
            _reindex_claim(conn, new)
        for mid in touched_matches:
            m = conn.execute("SELECT * FROM match_records WHERE id = ?", (mid,)).fetchone()
            if m["withdrawn_at"] is not None:
                continue      # a withdrawn record is not searchable
            _fts_upsert(
                conn, "match", f"M{mid}", f"{m['target_ref']} {m['verdict']}",
                f"{m['section_slug']} {' '.join(json.loads(m['claims'] or '[]'))}", f"{m['technique']}\n{m['note']}",
            )
        for old in rmap:
            conn.execute("DELETE FROM search_index WHERE kind = 'roadmap' AND ref_id = ?", (old,))
        for new in rmap.values():
            rm = conn.execute("SELECT * FROM roadmaps WHERE id = ?", (new,)).fetchone()
            _fts_upsert(conn, "roadmap", new, rm["title"], f"{new} {rm['section_slug']} {rm['status']}", f"{rm['spec_md']}\n{rm['suggested_header']}")
    finally:
        restore_update_guards(conn, lifted)

    try:
        log = json.loads(get_meta(conn, "sync_renumbered", "[]"))
    except ValueError:
        log = []
    log.append({"at": utc_now(), "claims": cmap, "roadmaps": rmap})
    set_meta(conn, "sync_renumbered", json.dumps(log))
    _log_event(conn, "sync.renumber", "", actor, f"Renumbered {len(cmap)} claim(s) and {len(rmap)} roadmap(s) to match the upstream library's ids")
    _log_audit(conn, actor, "sync.renumber", f"{len(cmap)} claims, {len(rmap)} roadmaps", True, "old-to-new table is in meta 'sync_renumbered'")
    # Audit lines up to this one name ids as they were; the audit page must not link them to today's holders.
    set_meta(conn, "sync_renumber_audit_id", str(conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit").fetchone()[0]))
    return {"claims": cmap, "roadmaps": rmap}


PUT_BACK = "odl sync: an active rule in the upstream's export again"      # the reason of the revision `put_back` writes


def put_back(conn: sqlite3.Connection, actor: Actor, cid: str) -> None:
    """Make a claim active again that a sync had retired or folded (for `odl sync` alone, inside its transaction, and
    only for a claim of `withdrawn_by_sync`: the upstream's export holds it as an active rule after all). Challenges
    that the sync closed with it are open again. The append-only guard of `claim_duplicates` is lifted for it and put
    back."""
    row = conn.execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    conn.execute("DROP TRIGGER IF EXISTS claim_duplicates_no_delete")
    try:
        conn.execute("DELETE FROM claim_duplicates WHERE claim_id = ? AND harness = ?", (cid, SYNC_HARNESS))
    finally:
        for line in _triggers_sql().splitlines():
            if " claim_duplicates_no_delete " in line:
                conn.execute(line)
    ts = utc_now()
    new_rev = int(row["revision"]) + 1
    conn.execute("UPDATE claims SET status = 'proposed', revision = ?, updated_at = ? WHERE id = ?", (new_rev, ts, cid))
    secs = [r[0] for r in conn.execute("SELECT section_slug FROM claim_sections WHERE claim_id = ?", (cid,)).fetchall()]
    snap = {"title": row["title"], "body": row["body"], "fix": row["fix"], "symptoms": json.loads(row["symptoms"] or "[]"),
            "patterns": json.loads(row["patterns"] or "[]"), "sections": secs}
    conn.execute(
        "INSERT INTO revisions(claim_id, revision, snapshot, editor_id, model, harness, reason, created_at) VALUES(?,?,?,?,?,?,?,?)",
        (cid, new_rev, json.dumps(snap), actor.member_id, actor.model, actor.harness, PUT_BACK, ts),
    )
    conn.execute(
        "UPDATE challenges SET status = 'open', resolved_by = NULL, resolution = NULL, resolved_at = NULL "
        "WHERE claim_id = ? AND status = 'upheld' AND resolution LIKE 'claim retired by admin: odl sync: %'", (cid,)
    )
    _recompute_claim_status(conn, cid)
    _log_event(conn, "claim.amend", cid, actor, f"{cid} rev {new_rev}: {PUT_BACK}")
    _log_audit(conn, actor, "put_back", cid, True, PUT_BACK)


def reset_upstream_labels(conn: sqlite3.Connection) -> int:
    """On a mirror every claim below `LOCAL_ID_BASE` is the upstream's and carries the label `upstream:up-<its id>`,
    and no other claim carries a label of that form. Puts the labels in that state (for `odl sync` alone, inside its
    transaction; the append-only guard of `claim_labels` is lifted for it and put back). Returns the rows changed."""
    want = {(r["id"], f"up-{r['id'].lower()}") for r in conn.execute("SELECT id FROM claims WHERE seq < ?", (LOCAL_ID_BASE,)).fetchall()}
    have = {
        (r["claim_id"], str(r["label"]).lower())
        for r in conn.execute("SELECT claim_id, label FROM claim_labels WHERE team = ?", (UPSTREAM_TEAM,)).fetchall()
        if UPSTREAM_LABEL_RE.match(str(r["label"]))
    }
    drop, add = have - want, want - have
    if not drop and not add:
        return 0
    conn.execute("DROP TRIGGER IF EXISTS claim_labels_no_delete")
    try:
        for _cid, lbl in drop:
            conn.execute("DELETE FROM claim_labels WHERE team = ? AND label = ?", (UPSTREAM_TEAM, lbl))
        ts = utc_now()
        for cid, lbl in sorted(add):
            conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, ?, ?, ?)", (cid, UPSTREAM_TEAM, lbl, ts))
    finally:
        for line in _triggers_sql().splitlines():
            if " claim_labels_no_delete " in line:
                conn.execute(line)
    return len(drop) + len(add)


def move_label(conn: sqlite3.Connection, team: str, label: str, claim_id: str) -> None:
    """Put an existing label on another claim (for `odl sync` alone, inside its transaction: a label the upstream gives
    its claim goes to that claim when the row that carried it here was set aside). The append-only guards of
    `claim_labels` are lifted for it and put back."""
    names = ("claim_labels_no_update", "claim_labels_no_delete")
    for n in names:
        conn.execute(f"DROP TRIGGER IF EXISTS {n}")
    try:
        conn.execute("DELETE FROM claim_labels WHERE team = ? AND label = ?", (team, label))
        conn.execute("INSERT INTO claim_labels(claim_id, team, label, created_at) VALUES(?, ?, ?, ?)", (claim_id, team, label, utc_now()))
    finally:
        for line in _triggers_sql().splitlines():
            if any(f" {n} " in line for n in names):
                conn.execute(line)


# ---------------------------------------------------------------------------- Live Compiler Worker Heartbeats & Claim Status

def record_worker_heartbeat(conn: sqlite3.Connection, actor: Actor, data: dict[str, Any]) -> dict[str, Any]:
    """Record a live capability heartbeat from a checker or air-gapped relay (zero paths/secrets stored)."""
    wid = str(data.get("worker_id") or "").strip().lower()
    if not wid or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,47}", wid):
        raise StoreError(400, "worker_id must be 1-48 alphanumeric/dash/underscore chars")
    label = str(data.get("label") or wid).strip()[:80]
    airgapped = 1 if data.get("airgapped", True) else 0
    raw_tcs = data.get("toolchains") or {}
    if not isinstance(raw_tcs, dict):
        raise StoreError(400, "toolchains must be a JSON object")
    clean_tcs: dict[str, dict[str, Any]] = {}
    for tid, meta in raw_tcs.items():
        if not isinstance(meta, dict):
            continue
        slug = str(meta.get("id") or tid).strip().lower()[:64]
        if not slug or matchm.stays_local(slug, str(meta.get("driver") or "")):
            continue
        clean_tcs[slug] = {
            "id": slug,
            "driver": str(meta.get("driver") or "")[:32],
            "arch": str(meta.get("arch") or "")[:32],
            "version": str(meta.get("version") or "")[:48],
            "aliases": [str(a).strip().lower()[:64] for a in (meta.get("aliases") or []) if str(a).strip()][:8],
        }
    harness = str(data.get("harness") or actor.harness or "")[:80]
    ts = utc_now()
    conn.execute(
        "INSERT INTO worker_heartbeats(worker_id, label, airgapped, toolchains, harness, last_seen) "
        "VALUES(?,?,?,?,?,?) "
        "ON CONFLICT(worker_id) DO UPDATE SET label=excluded.label, airgapped=excluded.airgapped, "
        "toolchains=excluded.toolchains, harness=excluded.harness, last_seen=excluded.last_seen",
        (wid, label, airgapped, json.dumps(clean_tcs, sort_keys=True), harness, ts),
    )
    return {
        "worker_id": wid,
        "label": label,
        "airgapped": bool(airgapped),
        "compiler_count": len(clean_tcs),
        "last_seen": ts,
    }


def _iso_age_seconds(iso_ts: str) -> int:
    try:
        dt = datetime.datetime.strptime(iso_ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        return max(0, int((now - dt).total_seconds()))
    except ValueError:
        return 999999


ONLINE_WINDOW_S = 180       # a worker counts as online this long after its last heartbeat


def online_compiler_count(conn: sqlite3.Connection, *, online_window_s: int = ONLINE_WINDOW_S) -> int:
    """`list_workers(conn)["online_compilers"]` and nothing else: every page prints this number in its frame."""
    n = 0
    for r in conn.execute("SELECT last_seen, toolchains FROM worker_heartbeats").fetchall():
        if _iso_age_seconds(r["last_seen"]) > online_window_s:
            continue
        try:
            n += len(json.loads(r["toolchains"] or "{}"))
        except ValueError:
            continue
    return n


def list_workers(conn: sqlite3.Connection, *, online_window_s: int = ONLINE_WINDOW_S) -> dict[str, Any]:
    """Return live & recently seen compiler workers, compiler matrix, pending queue, and recent checks."""
    rows = conn.execute("SELECT * FROM worker_heartbeats ORDER BY worker_id ASC").fetchall()

    # Count machine-verified claims per probe toolchain (direct or alias)
    ver_by_tc: dict[str, int] = {}
    for r in conn.execute(
        "SELECT c.probe FROM claims c "
        "WHERE c.kind = 'measured' AND c.probe IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM confirmations cf WHERE cf.claim_id = c.id AND cf.is_machine = 1 AND cf.agrees = 1) "
        "AND NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = c.id)"
    ).fetchall():
        try:
            pr = json.loads(r["probe"] or "{}")
            tc = str(pr.get("toolchain") or "").strip().lower()
            if tc:
                ver_by_tc[tc] = ver_by_tc.get(tc, 0) + 1
        except ValueError:
            continue

    workers_out: list[dict[str, Any]] = []
    compilers_out: list[dict[str, Any]] = []
    online_workers = 0
    online_compilers = 0

    for r in rows:
        age = _iso_age_seconds(r["last_seen"])
        online = age <= online_window_s
        if online:
            online_workers += 1
        try:
            tmap = json.loads(r["toolchains"] or "{}")
        except ValueError:
            tmap = {}
        tlist = []
        for tid in sorted(tmap):
            m = tmap[tid]
            aliases = list(m.get("aliases") or [])
            vcnt = ver_by_tc.get(tid, 0) + sum(ver_by_tc.get(a, 0) for a in aliases if a != tid)
            entry = {
                "id": tid,
                "driver": m.get("driver", ""),
                "arch": m.get("arch", ""),
                "version": m.get("version", ""),
                "aliases": aliases,
                "worker_id": r["worker_id"],
                "worker_label": r["label"],
                "airgapped": bool(r["airgapped"]),
                "online": online,
                "age_seconds": age,
                "last_seen": r["last_seen"],
                "verified_claims": vcnt,
            }
            tlist.append(entry)
            compilers_out.append(entry)
            if online:
                online_compilers += 1
        workers_out.append({
            "worker_id": r["worker_id"],
            "label": r["label"],
            "airgapped": bool(r["airgapped"]),
            "harness": r["harness"],
            "online": online,
            "age_seconds": age,
            "last_seen": r["last_seen"],
            "compiler_count": len(tlist),
            "toolchains": tlist,
        })

    compilers_out.sort(key=lambda c: (not c["online"], c["id"]))
    pend = pending_checks(conn, limit=30)
    recent_checks = [
        dict(r) for r in conn.execute(
            "SELECT cf.claim_id, cf.claim_revision, cf.agrees, cf.kit_version, cf.verdicts, cf.note, cf.created_at, "
            "c.title, m.login AS checker_login "
            "FROM confirmations cf JOIN claims c ON c.id = cf.claim_id JOIN members m ON m.id = cf.member_id "
            "WHERE cf.is_machine = 1 ORDER BY cf.id DESC LIMIT 15"
        ).fetchall()
    ]
    for rc in recent_checks:
        try:
            rc["verdicts"] = json.loads(rc["verdicts"]) if rc.get("verdicts") else {}
        except ValueError:
            rc["verdicts"] = {}

    return {
        "workers": workers_out,
        "compilers": compilers_out,
        "online_workers": online_workers,
        "online_compilers": online_compilers,
        "total_compilers": len(compilers_out),
        "pending_count": len(pend),
        "pending": [{"id": p["id"], "title": p["title"], "toolchain": (p.get("probe") or {}).get("toolchain", ""), "isa": p["isa"]} for p in pend],
        "recent_checks": recent_checks,
    }


def latest_machine_check_for_revision(c: dict[str, Any]) -> dict[str, Any] | None:
    """Return the latest normalized machine check matching the claim's current revision, or None."""
    cur_rev = int(c.get("revision") or 1)
    confs = c.get("confirmations")
    if isinstance(confs, list):
        matches = [
            cf for cf in confs
            if cf.get("is_machine") and int(cf.get("claim_revision") or 0) == cur_rev
        ]
        if matches:
            m = matches[-1]
            raw_vd = m.get("verdicts")
            if isinstance(raw_vd, str):
                try:
                    vd = json.loads(raw_vd) if raw_vd else None
                except ValueError:
                    vd = None
            else:
                vd = raw_vd
            return {
                "claim_revision": int(m.get("claim_revision") or cur_rev),
                "kit_version": m.get("kit_version") or "",
                "agrees": bool(m.get("agrees")),
                "verdicts": vd,
                "note": m.get("note") or "",
                "by": m.get("login") or m.get("by") or "",
                "model": m.get("model") or "",
                "harness": m.get("harness") or "",
                "created_at": m.get("created_at") or "",
            }
    lmc = c.get("latest_machine_check")
    if isinstance(lmc, dict) and int(lmc.get("claim_revision") or 0) == cur_rev:
        return lmc
    return None


def claim_verification_status(conn: sqlite3.Connection, cid: str) -> dict[str, Any]:
    """Return lightweight public verification state for live polling on `/claim/<id>`."""
    c = get_claim(conn, cid)
    pr = c.get("probe") if isinstance(c.get("probe"), dict) else {}
    is_synth = c.get("kind") == "measured" and pr.get("mode") == "synthetic"
    cur_rev = int(c.get("revision") or 1)
    # Match latest machine check on current revision (so amended probes re-poll until re-checked!)
    latest_cur = latest_machine_check_for_revision(c)
    verified = bool(latest_cur and latest_cur.get("agrees"))
    unmeasured = bool(latest_cur and not verified and not_measured(latest_cur.get("verdicts")))
    failed = bool(latest_cur and not verified and not unmeasured)
    return {
        "ok": True,
        "id": c["id"],
        "revision": cur_rev,
        "status": c["status"],
        "is_synthetic": is_synth,
        "toolchain": str(pr.get("toolchain") or ""),
        "machine_verified": verified,
        "machine_failed": failed,
        "machine_not_measured": unmeasured,
        "pending": bool(is_synth and latest_cur is None and c["status"] not in ("retired", "superseded")),
        "latest_machine_check": latest_cur,
    }


# ---------------------------------------------------------------------------- Ephemeral Playground Compile Queue


def _hydrate_pg_job(row: sqlite3.Row) -> dict[str, Any]:
    req = {}
    res = None
    try:
        req = json.loads(row["request_json"] or "{}")
    except ValueError:
        req = {}
    if row["result_json"]:
        try:
            res = json.loads(row["result_json"])
        except ValueError:
            res = None
    return {
        "id": row["id"],
        "cache_key": row["cache_key"],
        "toolchain": row["toolchain"],
        "isa_pack": row["isa_pack"],
        "symbol": row["symbol"],
        "status": row["status"],
        "probe": req,
        "result": res,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _expire_stale_playground_jobs(conn: sqlite3.Connection, timeout_s: int = 90) -> None:
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=timeout_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts = utc_now()
    err_json = json.dumps({"ok": False, "error": "compile timed out waiting for air-gapped compiler worker"})
    conn.execute(
        "UPDATE playground_jobs SET status = 'error', result_json = ?, updated_at = ? "
        "WHERE status IN ('queued','running') AND updated_at < ?",
        (err_json, ts, cutoff),
    )


def submit_playground_job(
    conn: sqlite3.Connection,
    pg_req: dict[str, Any],
    *,
    max_queued: int = 40,
    skip_cache: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Enqueue a clean-room A/B playground compile job or return a cached completed run."""
    _expire_stale_playground_jobs(conn)
    ckey = str(pg_req["cache_key"])
    want_tc = str(pg_req["toolchain"]).strip().lower()
    if matchm.stays_local(want_tc):
        raise StoreError(403, f"{want_tc} is not in the Playground, because its licence does not let one copy serve other people. "
                              "With a copy of your own, run `odl prove --local`.")

    if not skip_cache:
        week_ago = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cached = conn.execute(
            "SELECT * FROM playground_jobs WHERE cache_key = ? AND status = 'done' AND created_at >= ? "
            "ORDER BY created_at DESC LIMIT 1",
            (ckey, week_ago),
        ).fetchone()
        if cached is not None:
            return _hydrate_pg_job(cached), True

    # If live workers have reported heartbeats, fail fast when requested toolchain isn't advertised online
    w_info = list_workers(conn)
    if w_info["online_workers"] > 0:
        advertised: set[str] = set()
        for c in w_info["compilers"]:
            if c.get("online"):
                advertised.add(str(c["id"]).lower())
                for a in (c.get("aliases") or ()):
                    advertised.add(str(a).lower())
        if want_tc not in advertised:
            raise StoreError(
                400,
                f"Toolchain {want_tc!r} is not currently online on the air-gapped compiler farm. "
                f"Check /workers for the {w_info['online_compilers']} live compilers.",
            )

    in_flight = conn.execute("SELECT COUNT(*) FROM playground_jobs WHERE status IN ('queued','running')").fetchone()[0]
    if in_flight >= max_queued:
        raise StoreError(429, "Compiler playground queue is busy; retry in a few seconds.")

    jid = "pg_" + secrets.token_hex(6)
    ts = utc_now()
    conn.execute(
        "INSERT INTO playground_jobs(id, cache_key, toolchain, isa_pack, symbol, status, request_json, result_json, created_at, updated_at) "
        "VALUES(?,?,?,?,?,'queued',?,NULL,?,?)",
        (jid, ckey, want_tc, str(pg_req["isa_pack"]), str(pg_req["symbol"]), json.dumps(pg_req["probe"]), ts, ts),
    )

    # Keep ephemeral table bounded to the newest 500 runs
    conn.execute(
        "DELETE FROM playground_jobs WHERE status IN ('done','error') "
        "AND id NOT IN (SELECT id FROM playground_jobs ORDER BY created_at DESC LIMIT 500)"
    )
    row = conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (jid,)).fetchone()
    return _hydrate_pg_job(row), False


def claim_playground_jobs(
    conn: sqlite3.Connection,
    *,
    toolchains: list[str] | None = None,
    limit: int = 4,
) -> list[dict[str, Any]]:
    """Atomically claim queued playground jobs for the air-gapped relay."""
    _expire_stale_playground_jobs(conn)
    lim = max(1, min(10, int(limit or 4)))
    tc_set = {str(t).strip().lower() for t in (toolchains or []) if str(t).strip()}
    rows = conn.execute(
        "SELECT * FROM playground_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 30"
    ).fetchall()
    claimed: list[dict[str, Any]] = []
    ts = utc_now()
    for r in rows:
        if tc_set and str(r["toolchain"]).lower() not in tc_set:
            continue
        conn.execute(
            "UPDATE playground_jobs SET status = 'running', updated_at = ? WHERE id = ? AND status = 'queued'",
            (ts, r["id"]),
        )
        updated = conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (r["id"],)).fetchone()
        if updated:
            claimed.append(_hydrate_pg_job(updated))
        if len(claimed) >= lim:
            break
    return claimed


def complete_playground_job(conn: sqlite3.Connection, job_id: str, result: dict[str, Any]) -> dict[str, Any]:
    """Store sanitized compilation output from the air-gapped worker."""
    jid = str(job_id or "").strip()
    row = conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (jid,)).fetchone()
    if row is None:
        raise StoreError(404, f"playground job {jid!r} not found")
    ok = bool(result.get("ok"))
    clean_res = {
        "ok": ok,
        "toolchain": str(result.get("toolchain") or row["toolchain"])[:64],
        "driver": str(result.get("driver") or "")[:32],
        "compiler_version": str(result.get("compiler_version") or "")[:64],
        "symbol": str(result.get("symbol") or row["symbol"])[:128],
        "asm_differs": bool(result.get("asm_differs")),
        "a_instructions": [str(x)[:180] for x in (result.get("a_instructions") or [])[:200]],
        "b_instructions": [str(x)[:180] for x in (result.get("b_instructions") or [])[:200]],
        "a_count": int(result.get("a_count") or 0),
        "b_count": int(result.get("b_count") or 0),
        "a_truncated": bool(result.get("a_truncated")),
        "b_truncated": bool(result.get("b_truncated")),
        "elapsed_ms": int(result.get("elapsed_ms") or 0),
        "error": str(result.get("error") or "")[:600],
    }
    if "asm_same" in result:    # an older worker does not measure it
        clean_res["asm_same"] = bool(result["asm_same"])
    if result.get("not_measured"):      # the compiler dropped a flag: this is not the code that was asked for
        clean_res["not_measured"] = str(result["not_measured"])[:400]
    ts = utc_now()
    conn.execute(
        "UPDATE playground_jobs SET status = ?, result_json = ?, updated_at = ? WHERE id = ?",
        ("done" if ok else "error", json.dumps(clean_res), ts, jid),
    )
    return _hydrate_pg_job(conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (jid,)).fetchone())


def get_playground_job(conn: sqlite3.Connection, job_id: str) -> dict[str, Any]:
    jid = str(job_id or "").strip()
    if not re.match(r"^pg_[0-9a-f]{6,24}$", jid):
        raise StoreError(404, f"playground job {jid!r} not found")
    _expire_stale_playground_jobs(conn)
    row = conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (jid,)).fetchone()
    if row is None:
        raise StoreError(404, f"playground job {jid!r} not found")
    return _hydrate_pg_job(row)


def submit_playground_matrix(
    conn: sqlite3.Connection,
    matrix_req: dict[str, Any],
    *,
    skip_cache: bool = False,
) -> tuple[dict[str, Any], int]:
    """Fan out a Multi-Compiler Matrix / Flag Bisector run into cached playground_jobs."""
    _expire_stale_playground_jobs(conn)
    cell_records: list[dict[str, Any]] = []
    newly_queued = 0
    ok_or_queued = 0
    for c in matrix_req["cells"]:
        rec: dict[str, Any] = {
            "index": int(c["index"]),
            "label": str(c["label"]),
            "toolchain": str(c["toolchain"]),
            "flags": str(c["flags"]),
            "isa_pack": str(c["isa_pack"]),
            "job_id": "",
            "cached": False,
            "error": "",
        }
        try:
            job, was_cached = submit_playground_job(conn, c["pg_req"], skip_cache=skip_cache)
            rec["job_id"] = job["id"]
            rec["cached"] = bool(was_cached)
            ok_or_queued += 1
            if not was_cached:
                newly_queued += 1
        except StoreError as e:
            if e.status == 429:
                raise
            rec["error"] = e.message
        cell_records.append(rec)

    if ok_or_queued == 0:
        first_err = next((c["error"] for c in cell_records if c["error"]), "no requested toolchains are online")
        raise StoreError(400, first_err)

    mid = "mx_" + secrets.token_hex(6)
    ts = utc_now()
    conn.execute(
        "INSERT INTO playground_matrices(id, mode, title, symbol, lang, source, cells_json, created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (
            mid,
            str(matrix_req.get("mode") or "matrix"),
            str(matrix_req.get("title") or ""),
            str(matrix_req["symbol"]),
            str(matrix_req.get("lang") or ""),
            str(matrix_req["source"]),
            json.dumps(cell_records),
            ts,
        ),
    )
    conn.execute(
        "DELETE FROM playground_matrices WHERE id NOT IN "
        "(SELECT id FROM playground_matrices ORDER BY created_at DESC LIMIT 120)"
    )
    return get_playground_matrix(conn, mid), newly_queued


def get_playground_matrix(conn: sqlite3.Connection, matrix_id: str) -> dict[str, Any]:
    mid = str(matrix_id or "").strip()
    if not re.match(r"^mx_[0-9a-f]{6,24}$", mid):
        raise StoreError(404, f"playground matrix {mid!r} not found")
    _expire_stale_playground_jobs(conn)
    row = conn.execute("SELECT * FROM playground_matrices WHERE id = ?", (mid,)).fetchone()
    if row is None:
        raise StoreError(404, f"playground matrix {mid!r} not found")
    raw_cells = json.loads(row["cells_json"] or "[]")
    cells: list[dict[str, Any]] = []
    statuses: list[str] = []
    for c in raw_cells:
        jid = str(c.get("job_id") or "")
        entry = {
            "index": int(c.get("index") or 0),
            "label": str(c.get("label") or ""),
            "toolchain": str(c.get("toolchain") or ""),
            "flags": str(c.get("flags") or ""),
            "isa_pack": str(c.get("isa_pack") or "base"),
            "job_id": jid,
            "cached": bool(c.get("cached")),
            "status": "error",
            "result": None,
        }
        if jid:
            jrow = conn.execute("SELECT * FROM playground_jobs WHERE id = ?", (jid,)).fetchone()
            if jrow is not None:
                hyd = _hydrate_pg_job(jrow)
                entry["status"] = hyd["status"]
                entry["result"] = hyd["result"]
            else:
                entry["result"] = {"ok": False, "error": "compiled cell expired from cache"}
        else:
            entry["result"] = {"ok": False, "error": str(c.get("error") or "toolchain unavailable")}
        statuses.append(entry["status"])
        cells.append(entry)

    if any(s == "running" for s in statuses):
        agg = "running"
    elif any(s == "queued" for s in statuses):
        agg = "queued"
    elif any(s == "done" for s in statuses):
        agg = "done"
    else:
        agg = "error"

    return {
        "id": row["id"],
        "mode": row["mode"],
        "title": row["title"],
        "symbol": row["symbol"],
        "lang": row["lang"],
        "source": row["source"],
        "status": agg,
        "cells": cells,
        "created_at": row["created_at"],
    }


# ---------------------------------------------------------------------------- Anonymised MCP / API Query Telemetry

TELEMETRY_LOOKUP_TOOLS = frozenset({
    "find_fix", "search_library", "brief", "brief_many", "get_claim",
    "facts_function", "facts_type", "facts_type_diff", "facts_header",
    "facts_unit", "facts_search", "facts_twins",
})


def _clean_telemetry_text(raw: str, max_len: int = 96) -> str:
    txt = re.sub(r"\s+", " ", (raw or "").strip())
    if not txt:
        return ""
    if len(txt) > max_len:
        txt = txt[: max_len - 1].rstrip() + "…"
    # Guard strictly: never persist anything resembling secrets, raw hex dumps, or disassembly
    try:
        guard.check_words_only(txt, "query")
    except guard.GuardRefusal:
        return "[redacted]"
    return txt


def record_query_telemetry(
    conn: sqlite3.Connection,
    *,
    channel: str,
    tool: str,
    toolchain: str = "",
    query_sig: str = "",
    hit_count: int = 0,
    ok: bool = True,
    latency_ms: int = 0,
    max_rows: int = 5000,
) -> None:
    """Append one anonymised query telemetry row (zero IP/PII/code) and keep a bounded ring buffer."""
    ch = "mcp" if str(channel or "").lower() == "mcp" else "api"
    tl = re.sub(r"[^a-z0-9_/-]", "", str(tool or "").lower())[:48]
    if not tl:
        return
    tc = _clean_telemetry_text(toolchain, max_len=48)
    qs = _clean_telemetry_text(query_sig, max_len=96)
    cur = conn.execute(
        "INSERT INTO query_telemetry(ts, channel, tool, toolchain, query_sig, hit_count, ok, latency_ms) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (utc_now(), ch, tl, tc, qs, max(0, int(hit_count)), 1 if ok else 0, max(0, int(latency_ms))),
    )
    rid = cur.lastrowid or 0
    if max_rows > 0 and rid > max_rows and (rid % 100 == 0):
        conn.execute(
            "DELETE FROM query_telemetry WHERE id <= ?",
            (rid - max_rows,),
        )


def query_telemetry_summary(
    conn: sqlite3.Connection,
    *,
    days: int = 14,
    recent_limit: int = 25,
    miss_limit: int = 20,
) -> dict[str, Any]:
    """Aggregate anonymised MCP/API usage stats and top 0-hit queries (probe & layout backlog)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cut_24h = (now - datetime.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cut_7d = (now - datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cut_win = (now - datetime.timedelta(days=min(3650, max(1, int(days))))).strftime("%Y-%m-%dT%H:%M:%SZ")

    tot_row = conn.execute(
        "SELECT COUNT(*) AS total, "
        "SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS c24h, "
        "SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS c7d, "
        "SUM(CASE WHEN channel = 'mcp' THEN 1 ELSE 0 END) AS mcp_c, "
        "SUM(CASE WHEN channel != 'mcp' THEN 1 ELSE 0 END) AS api_c "
        "FROM query_telemetry",
        (cut_24h, cut_7d),
    ).fetchone()
    total_calls = int((tot_row["total"] if tot_row else 0) or 0)
    calls_24h = int((tot_row["c24h"] if tot_row else 0) or 0)
    calls_7d = int((tot_row["c7d"] if tot_row else 0) or 0)
    mcp_calls = int((tot_row["mcp_c"] if tot_row else 0) or 0)
    api_calls = int((tot_row["api_c"] if tot_row else 0) or 0)

    by_tool_rows = conn.execute(
        "SELECT tool, COUNT(*) AS calls, "
        "SUM(CASE WHEN hit_count > 0 THEN 1 ELSE 0 END) AS hits, "
        "SUM(CASE WHEN hit_count = 0 THEN 1 ELSE 0 END) AS misses, "
        "ROUND(AVG(latency_ms), 1) AS avg_ms "
        "FROM query_telemetry WHERE ts >= ? GROUP BY tool ORDER BY calls DESC, tool ASC",
        (cut_win,),
    ).fetchall()
    by_tool = []
    lookup_calls = 0
    lookup_hits = 0
    lookup_misses = 0
    for r in by_tool_rows:
        c = int(r["calls"] or 0)
        h = int(r["hits"] or 0)
        m = int(r["misses"] or 0)
        if r["tool"] in TELEMETRY_LOOKUP_TOOLS:
            lookup_calls += c
            lookup_hits += h
            lookup_misses += m
        by_tool.append({
            "tool": r["tool"],
            "calls": c,
            "hits": h,
            "misses": m,
            "hit_rate_pct": round(100.0 * h / c, 1) if c else 0.0,
            "avg_ms": float(r["avg_ms"] or 0.0),
        })

    ph = ",".join("?" for _ in TELEMETRY_LOOKUP_TOOLS)
    miss_rows = conn.execute(
        f"SELECT tool, toolchain, query_sig, COUNT(*) AS cnt, MAX(ts) AS last_ts "
        f"FROM query_telemetry "
        f"WHERE ts >= ? AND hit_count = 0 AND query_sig != '' AND query_sig != '[redacted]' "
        f"AND tool IN ({ph}) "
        f"GROUP BY tool, toolchain, LOWER(query_sig) "
        f"ORDER BY cnt DESC, last_ts DESC LIMIT ?",
        (cut_win, *sorted(TELEMETRY_LOOKUP_TOOLS), max(1, min(100, int(miss_limit)))),
    ).fetchall()
    top_misses = [
        {
            "tool": r["tool"],
            "toolchain": r["toolchain"],
            "query_sig": r["query_sig"],
            "count": int(r["cnt"] or 0),
            "last_ts": r["last_ts"],
        }
        for r in miss_rows
    ]

    recent_rows = conn.execute(
        "SELECT ts, channel, tool, toolchain, query_sig, hit_count, ok, latency_ms "
        "FROM query_telemetry ORDER BY id DESC LIMIT ?",
        (max(1, min(100, int(recent_limit))),),
    ).fetchall()
    recent = [dict(r) for r in recent_rows]

    return {
        "window_days": max(1, int(days)),
        "total_calls": total_calls,
        "calls_24h": calls_24h,
        "calls_7d": calls_7d,
        "mcp_calls": mcp_calls,
        "api_calls": api_calls,
        "lookup_calls": lookup_calls,
        "lookup_hits": lookup_hits,
        "lookup_misses": lookup_misses,
        "hit_rate_pct": round(100.0 * lookup_hits / lookup_calls, 1) if lookup_calls else 0.0,
        "by_tool": by_tool,
        "top_misses": top_misses,
        "recent": recent,
    }
