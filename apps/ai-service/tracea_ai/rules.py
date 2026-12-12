"""
Deterministic analyst (the default provider). It needs no GPU and no outside service, and it only ever says what the
records say: the summary and story come from the incident, its correlation explanations and its events; the
recommendations come from fixed rules over the catalog TRACEA already built for this incident.
"""

from __future__ import annotations

from .models import AnalyzeRequest, Cited, Recommendation

CRED = ("T1003", "T1558", "T1110", "T1555", "T1552", "T1550")
LATERAL = ("T1021", "T1570", "T1047", "T1569")


def _has(techs: list[str], prefixes: tuple[str, ...]) -> bool:
    return any(t.startswith(p) for t in techs for p in prefixes)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def summarize(req: AnalyzeRequest) -> Cited:
    inc = req.incident
    hosts = sorted({e.name for e in req.entities if e.type == "asset"})
    users = sorted({e.name for e in req.entities if e.type == "identity"})
    triggers = [e.ref for e in req.events if e.role == "trigger"] or [e.ref for e in req.events]
    parts = [f"{inc.title}."]
    scope = []
    if hosts:
        scope.append(f"{_plural(len(hosts), 'host')} ({', '.join(hosts[:4])}{'…' if len(hosts) > 4 else ''})")
    if users:
        scope.append(f"{_plural(len(users), 'account')} ({', '.join(users[:4])}{'…' if len(users) > 4 else ''})")
    if scope:
        parts.append("It involves " + " and ".join(scope) + ".")
    if inc.techniques:
        parts.append("ATT&CK techniques seen: " + ", ".join(inc.techniques[:8]) + ".")
    if inc.tactics:
        parts.append("Attack stages: " + ", ".join(inc.tactics) + ".")
    if inc.risk_score is not None:
        top = sorted(req.risk_factors, key=lambda f: -f.contribution)[:2]
        why = "; ".join(f.reason for f in top)
        parts.append(f"Risk {inc.risk_score:.0f}/100" + (f", mostly because {why}." if why else "."))
    return Cited(text=" ".join(parts), citations=triggers[:5])


def narrate(req: AnalyzeRequest) -> list[Cited]:
    out: list[Cited] = []
    seen: set[str] = set()
    said: set[str] = set()
    events = {e.ref: e for e in req.events}
    for m in req.matches:
        for s in m.explanation:
            if not s.event_id or s.event_id in seen:
                continue
            seen.add(s.event_id)
            if s.summary in said:  # the same step repeated by several matches is told once
                continue
            said.add(s.summary)
            ev = events.get(s.event_id)
            when = f"{ev.time} " if ev else ""
            out.append(Cited(text=f"{when}{s.summary}", citations=[s.event_id, m.ref]))
    if not out:
        for e in [e for e in req.events if e.role == "trigger"][:12]:
            out.append(Cited(text=f"{e.time} {e.summary}", citations=[e.ref]))
    out.sort(key=lambda c: c.text)
    return out[:15]


def recommend(req: AnalyzeRequest) -> list[Recommendation]:
    techs = req.incident.techniques
    severe = req.incident.severity in ("high", "critical")
    cred = _has(techs, CRED)
    lateral = _has(techs, LATERAL)
    out: list[Recommendation] = []
    live = {"proposed", "awaiting_approval", "approved", "executing", "succeeded"}
    done = {(a.action_type, a.target_id) for a in req.actions if a.status in live}

    def add(action: str, cand, reason: str, urgency: str) -> None:
        # Without an event tying the target to this incident there is nothing to cite, so nothing is proposed.
        if (action, cand.id) in done or not cand.evidence:
            return
        out.append(
            Recommendation(
                action_type=action,
                target_id=cand.id,
                target_label=cand.label,
                reason=reason,
                citations=cand.evidence[:5],
                urgency=urgency,  # type: ignore[arg-type]
            )
        )

    for entry in req.catalog:
        for c in entry.candidates:
            f = c.facts or {}
            a = entry.action_type
            if a == "collect_triage":
                add(a, c, f"Collect triage data from {c.label} before anything is changed on it.", "now")
            elif a == "isolate_host" and (severe or lateral) and c.evidence:
                add(a, c, f"{c.label} ran attacker activity; isolating it stops further spread.", "now" if severe else "soon")
            elif a == "kill_process" and c.evidence:
                add(a, c, f"Process {c.label} is part of the attack chain.", "now")
            elif a == "quarantine_file" and c.evidence:
                add(a, c, f"File {c.label} was dropped or run by the attacker.", "soon")
            elif a == "reset_password" and (cred or f.get("privileged")):
                why = "credentials were dumped or abused" if cred else "it is a privileged account used in the incident"
                add(a, c, f"Reset {c.label}: {why}.", "now" if f.get("privileged") or cred else "soon")
            elif a == "revoke_sessions" and (cred or lateral):
                add(a, c, f"Revoke {c.label}'s sessions so stolen tokens stop working.", "now" if cred else "soon")
            elif a == "disable_account" and f.get("created"):
                add(a, c, f"{c.label} was created during the incident and looks like attacker persistence.", "now")
            elif a == "block_ip" and f.get("external", True) is not False:
                add(a, c, f"Block {c.label}: the incident talked to it from inside the network.", "soon")
            elif a == "remove_group_member":
                add(a, c, f"Undo the group change {c.label} made during the incident.", "soon")
    order = {"now": 0, "soon": 1, "consider": 2}
    out.sort(key=lambda r: order[r.urgency])
    return out[:12]
