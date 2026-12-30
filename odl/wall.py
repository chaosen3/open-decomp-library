"""Whole-library reads and the home page "claim wall".

store.list_claims() runs several queries per claim and stops at 1,000 rows, so anything that must
see every claim (the wall, per-project totals, the jump index) reads through claim_cells() instead:
three queries however large the library is.
"""

from __future__ import annotations

import collections
import json
import re
import sqlite3
from typing import Any, Callable

from . import store, ui

_NOT_DUP = "NOT EXISTS (SELECT 1 FROM claim_duplicates cd WHERE cd.claim_id = c.id)"

#: How many symptom chips the wall offers (the most common ones).
TOP_SYMPTOMS = 12
#: A compiler group with more claims than this takes a full row of the wall.
BIG_GROUP = 200
#: Longest fix text sent to the wall's detail readout.
FIX_CHARS = 240


def _json_list(text: str | None) -> list[str]:
    try:
        return [str(s) for s in json.loads(text or "[]")]
    except ValueError:
        return []


def claim_cells(conn: sqlite3.Connection, *, detail: bool = False) -> list[dict[str, Any]]:
    """Every non-duplicate claim, oldest first, as a small dict.

    Keys: id, title, fix, status, isa_pack, sections, symptoms, verified, check, kit.
    `verified` means at least one agreeing machine check, the same test the page footer counts. `check` is what
    the newest machine check said ("ok", "failed", or "" for none or one that measured nothing): what the claim's own page and the catalog show.
    `kit` is the compiler of that newest check when it agreed.

    With detail=True each dict also has tags, patterns and latest_machine_check ({"agrees",
    "kit_version"} or None), named as store.list_claims() names them: what the compiler-pass
    matchers read.
    """
    secs: dict[str, list[str]] = {}
    for cid, slug in conn.execute("SELECT claim_id, section_slug FROM claim_sections ORDER BY section_slug"):
        secs.setdefault(cid, []).append(slug)
    agreed: set[str] = set()
    conf_ok: dict[str, set[tuple[Any, ...]]] = {}      # who agrees, and for a machine with which compiler: a repeat adds nothing
    latest: dict[str, dict[str, Any]] = {}
    unmeasured: set[str] = set()
    for cid, member, agrees, is_mach, kit, verdicts in conn.execute(
        "SELECT claim_id, member_id, agrees, is_machine, kit_version, CASE WHEN agrees = 0 THEN verdicts END FROM confirmations ORDER BY id"
    ):
        who = (member, kit or "") if is_mach else (member,)
        if agrees:
            conf_ok.setdefault(cid, set()).add(who)
        else:
            conf_ok.get(cid, set()).discard(who)      # the newest answer counts
        if is_mach:
            latest[cid] = {"agrees": bool(agrees), "kit_version": kit or ""}
            (unmeasured.add if store.not_measured(verdicts) else unmeasured.discard)(cid)
            if agrees:
                agreed.add(cid)
    cross_holds: dict[str, int] = dict(conn.execute(
        "SELECT claim_id, COUNT(DISTINCT toolchain) FROM cross_checks WHERE outcome = 'holds' GROUP BY claim_id"
    ))
    applied_tot: dict[str, int] = {}
    applied_match: dict[str, int] = {}
    for cid, tot_n, match_n in conn.execute(
        "SELECT claim_id, COUNT(*), SUM(CASE WHEN verdict = 'MATCH' THEN 1 ELSE 0 END) FROM applied_records WHERE withdrawn_at IS NULL GROUP BY claim_id"
    ):
        applied_tot[cid] = int(tot_n or 0)
        applied_match[cid] = int(match_n or 0)
    tags: dict[str, list[str]] = {}
    if detail:
        for cid, tag in conn.execute("SELECT claim_id, tag FROM claim_tags ORDER BY tag"):
            tags.setdefault(cid, []).append(tag)
    out: list[dict[str, Any]] = []
    for r in conn.execute(
        f"SELECT c.id, c.title, c.fix, c.status, c.isa_pack, c.symptoms, c.patterns FROM claims c WHERE {_NOT_DUP} ORDER BY c.seq"
    ):
        cid = r[0]
        syms = list(dict.fromkeys(_json_list(r[5])))      # (a post may name one symptom many times; it counts once)
        csecs = secs.get(cid, [])
        last = latest.get(cid)
        ch_n = cross_holds.get(cid, 0)
        ap_n = applied_tot.get(cid, 0)
        am_n = applied_match.get(cid, 0)
        cf_n = len(conf_ok.get(cid, ()))
        # 4-step ODL verification depth (pending -> compiler-verified -> cross-checked -> field-proven)
        if am_n >= 1 or ch_n >= 5 or cf_n >= 3:
            lv = 4
        elif ap_n >= 1 or ch_n >= 3 or (r[3] or "") == "confirmed":
            lv = 3
        elif ch_n >= 1 or cf_n >= 2:
            lv = 2
        else:
            lv = 1
        out.append({
            "id": cid,
            "title": r[1] or "",
            "fix": r[2] or "",
            "status": r[3] or "",
            "isa_pack": r[4] or "",
            "sections": csecs,
            "symptoms": syms,
            "verified": cid in agreed and (r[3] or "") not in ("retired", "superseded"),
            "check": "" if last is None or cid in unmeasured else ("ok" if last["agrees"] else "failed"),
            "kit": last["kit_version"] if last and last["agrees"] else "",
            "level": lv,
        })
        if detail:
            out[-1].update(tags=tags.get(cid, []), patterns=_json_list(r[6]), latest_machine_check=latest.get(cid))
    return out


def group_cells(cells: list[dict[str, Any]], sections: list[dict[str, Any]]) -> list[tuple[str, str, list[dict[str, Any]]]]:
    """Group claims by compiler: (slug, title, claims), largest group first.

    A claim goes under its first toolchain section that names a compiler version, else its first
    toolchain section, else its ISA pack.
    """
    by_slug = {s["slug"]: s for s in sections}
    groups: dict[str, list[dict[str, Any]]] = collections.OrderedDict()
    for c in cells:
        tcs = [s for s in c["sections"] if s in by_slug and by_slug[s]["kind"] == "toolchain"]
        leaf = [s for s in tcs if by_slug[s].get("version")]
        key = (leaf or tcs or [c["isa_pack"] or "other"])[0]
        groups.setdefault(key, []).append(c)
    order = sorted(groups, key=lambda g: (-len(groups[g]), g))
    return [(g, str((by_slug.get(g) or {}).get("title") or g), groups[g]) for g in order]


def shown_as(cell: dict[str, Any]) -> str:
    """How a claim is drawn: "x" retired, "d" disputed, "v" its newest compiler check agrees, "f" that check failed,
    "" no check yet. A retired claim is never drawn as verified, whatever its checks said."""
    if cell["status"] in ("retired", "superseded"):
        return "x"
    if cell["status"] == "disputed":
        return "d"
    return {"ok": "v", "failed": "f"}.get(cell["check"], "")


def live_cells(cells: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The cells that count: a retired rule keeps its square on the wall, but no number includes it."""
    return [c for c in cells if shown_as(c) != "x"]


def symptom_counts(cells: list[dict[str, Any]]) -> list[tuple[str, int]]:
    """How many live claims name each symptom, most common first."""
    cnt: collections.Counter[str] = collections.Counter(s for c in live_cells(cells) for s in c["symptoms"])
    return sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))


def render_wall(cells: list[dict[str, Any]], sections: list[dict[str, Any]], *, short_kit: Callable[[str], str] = str) -> str:
    """The home page claim wall: one small square per claim, grouped by compiler."""
    esc = ui.esc
    live = live_cells(cells)
    total = len(live)
    ver = sum(1 for c in cells if c["verified"])
    disputed = sum(1 for c in cells if c["status"] == "disputed")
    groups = group_cells(cells, sections)
    pct = f"{100.0 * ver / total:.1f}%" if total else "0%"
    # Groups that name a compiler. (A claim without one is grouped by its ISA, or by a section somebody made up.)
    # This is not the number of compilers online, which the menu shows: not every compiler online has a rule yet.
    with_rules = {g[0] for g in group_cells(live, sections)}
    compilers = sum(1 for s in sections if s["slug"] in with_rules and s["kind"] == "toolchain" and s.get("compiler"))

    kpis = (
        '<div class="wall-kpis">'
        f'<a class="kpi" href="/catalog"><span class="k">CLAIMS</span><span class="n">{total:,}</span></a>'
        f'<div class="kpi cert"><span class="k">COMPILER-VERIFIED</span><span class="n">{ver:,}</span><span class="f">{pct}</span></div>'
        f'<a class="kpi" href="/sections"><span class="k">COMPILERS WITH RULES</span><span class="n">{compilers}</span></a>'
        f'<div class="kpi{" bad" if disputed else ""}"><span class="k">DISPUTED</span><span class="n">{disputed}</span></div>'
        '</div>'
    )

    chips = [f'<button type="button" class="wchip" data-wall-sym="" aria-pressed="true">All <b>{total:,}</b></button>']
    for sym, n in symptom_counts(cells)[:TOP_SYMPTOMS]:
        chips.append(f'<button type="button" class="wchip" data-wall-sym="{esc(sym)}" aria-pressed="false">{esc(sym)} <b>{n:,}</b></button>')

    extra_sw = (
        ('<span><i class="wsw d"></i> disputed</span>' if any(shown_as(c) == "d" for c in cells) else "")
        + ('<span><i class="wsw f"></i> last check failed</span>' if any(shown_as(c) == "f" for c in cells) else "")
        + ('<span><i class="wsw x"></i> retired</span>' if any(shown_as(c) == "x" for c in cells) else "")
    )
    legend = (
        '<div class="wall-foot">'
        '<span class="wall-hint" id="odl-wall-hint">One square is one claim, ordered oldest to newest. Arrow keys move, Enter opens.</span>'
        '<div class="wall-legend">'
        f'{extra_sw}'
        '<span class="wall-scale" title="Verification depth: pending → verified → cross-checked → real-world match">'
        'Less'
        '<i class="wsw" title="Pending check"></i>'
        '<i class="wsw v" data-lv="1" title="Verified by compiler"></i>'
        '<i class="wsw v" data-lv="2" title="Verified + cross-checked (1+ other compiler) or 2+ checks"></i>'
        '<i class="wsw v" data-lv="3" title="Confirmed, field-tried, or cross-checked on 3+ compilers"></i>'
        '<i class="wsw v" data-lv="4" title="Battle-tested (real-world MATCH / 5+ compilers)"></i>'
        'More'
        '</span>'
        '</div></div>'
    )

    newest = cells[-1]["id"] if cells else ""
    blocks: list[str] = []
    for slug, title, cs in groups:
        links: list[str] = []
        for c in cs:
            cls = shown_as(c)
            lv_attr = f' data-lv="{int(c.get("level") or 1)}"' if cls == "v" else ""
            if c["id"] == newest:
                cls = (cls + " cur").strip()
            cid = esc(c["id"])
            links.append(
                "<a"
                + (f' class="{cls}"' if cls else "")
                + f' href="/claim/{cid}" aria-label="{cid}"'
                + lv_attr
                + (f' data-s="{esc(" ".join(c["symptoms"]))}"' if c["symptoms"] else "")
                + (' tabindex="0"' if c["id"] == newest else ' tabindex="-1"')
                + "></a>"
            )
        short_title = re.sub(r"\s*\([^)]*\)\s*", " ", title).strip()
        short_title = short_title.replace("Metrowerks CodeWarrior", "CodeWarrior").replace("Visual C++ .NET", "VC .NET")
        is_section = any(s["slug"] == slug for s in sections)
        name = (
            f'<a class="wg-name" href="/catalog?section={esc(slug)}" title="{esc(title)} [{esc(slug)}]">{esc(short_title)}</a>'
            if is_section
            else f'<a class="wg-name" href="/catalog?isa={esc(slug)}" title="{esc(title)}">{esc(short_title)}</a>'
        )
        g_cls = "wg" + (" big" if len(cs) > BIG_GROUP else "")
        blocks.append(
            f'<div class="{g_cls}" data-wall-group="{esc(slug)}">'
            f'<div class="wg-head">{name}<span class="wg-slug">{esc(slug)}</span>'
            f'<span class="wg-ct"><b>{len(live_cells(cs)):,}</b></span></div>'
            f'<div class="wg-cells">{"".join(links)}</div></div>'
        )

    first = cells[-1] if cells else None
    f_id = first["id"] if first else "ODL"
    f_title = first["title"] if first else "No claims cataloged yet"
    f_fix = (first["fix"] or "Open the claim to inspect the clean-room A/B compiler probe.") if first else ""
    f_href = f"/claim/{first['id']}" if first else "/catalog"
    f_cert = ""
    if first and shown_as(first) == "v":
        kit = short_kit(first["kit"])
        f_cert = f' <span class="pill cert">VERIFIED{(" · " + esc(kit)) if kit else ""}</span>'
    deck = (
        '<div class="tape-deck" aria-live="polite">'
        '<div>'
        f'<div class="rd-eyebrow" id="odl-rd-eyebrow"><strong>{esc(f_id)}</strong>{f_cert}</div>'
        f'<h3 class="rd-title" id="odl-rd-title">{esc(f_title)}</h3>'
        f'<p class="rd-fix" id="odl-rd-fix">{esc(_cut(f_fix))}</p>'
        '</div>'
        '<div class="rd-actions">'
        '<button type="button" class="btn ghost sm" id="odl-rd-prev" aria-label="Previous claim">&laquo;</button>'
        '<button type="button" class="btn ghost sm" id="odl-rd-next" aria-label="Next claim">&raquo;</button>'
        f'<a class="btn tinted sm" id="odl-rd-open" href="{esc(f_href)}">&#9656; Open claim</a>'
        '</div></div>'
    )

    return (
        f'<section class="wall hero-zone" id="odl-claim-wall" aria-label="Every claim in the library" data-first="{esc(f_id)}">'
        '<div class="wall-head"><div class="wall-title">'
        '<h2>Claim wall</h2>'
        f'<span class="tui-count">[{total:,}]</span></div>'
        f'{kpis}</div>'
        '<div class="wall-bar">'
        f'<div class="wall-chips" role="group" aria-label="Light up claims by symptom">{"".join(chips)}'
        '<span class="wall-lit-ct" id="odl-wall-count" aria-live="polite"></span></div>'
        '</div>'
        '<div class="wall-canvas">'
        '<div class="wall-body" id="odl-wall-body" role="group" aria-describedby="odl-wall-hint">'
        f'{"".join(blocks) or "<div class=muted>No claims yet.</div>"}</div>'
        f'{legend}'
        '</div>'
        f'{deck}</section>'
    )


def _cut(text: str, limit: int = FIX_CHARS) -> str:
    t = " ".join((text or "").split())
    return t if len(t) <= limit else t[: limit - 1].rstrip() + "…"


def wall_index(cells: list[dict[str, Any]], *, short_kit: Callable[[str], str] = str) -> dict[str, Any]:
    """Titles and fix lines for the wall's readout, fetched once by the page script (/wall.json).

    Each value is [title, fix, isa_pack, kit, sections]; kit is empty unless the claim is drawn as verified.
    """
    return {
        "claims": {
            c["id"]: [c["title"], _cut(c["fix"]), c["isa_pack"], short_kit(c["kit"]) if shown_as(c) == "v" else "", c["sections"]]
            for c in cells
        }
    }
