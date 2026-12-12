"""
Grounding check (plan AI-04). Every sentence must cite ids that were in the request, and every recommendation must be
an action from the catalog against one of its candidate targets. Anything else is dropped and reported, never repaired
by guessing.
"""

from __future__ import annotations

from .models import AnalyzeRequest, Cited, Dropped, Grounding, Recommendation
from .text import clean

MAX_TEXT = 600
LIVE = {"proposed", "awaiting_approval", "approved", "executing", "succeeded"}


def _txt(s: str) -> str:
    s = clean(s).strip()
    return s if len(s) <= MAX_TEXT else s[: MAX_TEXT - 1] + "…"


def ground(
    req: AnalyzeRequest, summary: Cited, narrative: list[Cited], recs: list[Recommendation]
) -> tuple[Cited, list[Cited], list[Recommendation], Grounding]:
    valid = {e.ref for e in req.events} | {m.ref for m in req.matches}
    for m in req.matches:
        valid |= {s.event_id for s in m.explanation if s.event_id}
    for c in req.catalog:
        for cand in c.candidates:
            valid |= set(cand.evidence)
    dropped: list[Dropped] = []
    notes: list[str] = []
    checked = 0

    def keep_cites(c: list[str]) -> tuple[list[str], list[str]]:
        good = [x for x in dict.fromkeys(c) if x in valid]
        return good, [x for x in c if x not in valid]

    checked += 1
    s_c, bad = keep_cites(summary.citations)
    if bad:
        dropped.append(Dropped(item="summary citations", why=f"{len(bad)} id(s) not in the incident"))
    out_summary = Cited(text=_txt(summary.text), citations=s_c)
    if not s_c:
        notes.append("summary cites no incident event")

    out_narr: list[Cited] = []
    for i, n in enumerate(narrative):
        checked += 1
        good, bad = keep_cites(n.citations)
        if not good:
            dropped.append(Dropped(item=f"narrative[{i}]", why="cites no event or match from the incident"))
            continue
        if bad:
            notes.append(f"narrative[{i}]: dropped {len(bad)} unknown citation(s)")
        out_narr.append(Cited(text=_txt(n.text), citations=good))

    catalog = {c.action_type: {cand.id: cand for cand in c.candidates} for c in req.catalog}
    existing = {(a.action_type, a.target_id) for a in req.actions if a.status in LIVE}
    seen: set[tuple[str, str]] = set()
    out_recs: list[Recommendation] = []
    for i, r in enumerate(recs):
        checked += 1
        label = f"recommendation[{i}] {r.action_type}"
        if r.action_type not in catalog:
            dropped.append(Dropped(item=label, why="action is not in the catalog"))
            continue
        cand = catalog[r.action_type].get(r.target_id)
        if cand is None:
            dropped.append(Dropped(item=label, why="target is not a candidate for this action"))
            continue
        key = (r.action_type, r.target_id)
        if key in existing:
            notes.append(f"{label}: skipped, an action like this is already open or done")
            continue
        if key in seen:
            continue
        good, _ = keep_cites(r.citations)
        if not good:
            good = cand.evidence[:5]
        if not good:
            dropped.append(Dropped(item=label, why="no evidence cited"))
            continue
        seen.add(key)
        out_recs.append(
            Recommendation(
                action_type=r.action_type,
                target_id=cand.id,
                target_label=_txt(cand.label),  # the label always comes from TRACEA, never from the model
                reason=_txt(r.reason),
                citations=good,
                urgency=r.urgency,
            )
        )

    grounded = bool(s_c) and not dropped
    return out_summary, out_narr, out_recs, Grounding(grounded=grounded, checked=checked, dropped=dropped, notes=notes)
