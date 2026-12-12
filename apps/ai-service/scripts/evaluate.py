"""
AI evaluation (AI-04, AI-10, AI-16). Scores one provider on the evaluation set that
`pnpm --filter @tracea/worker ai:eval-set` captured from the real worker (datasets/ai-eval/<split>/*.json).

    python scripts/evaluate.py [--split validation] [--json docs/ai/evaluation-results.json]
    python scripts/evaluate.py --split test --final --json docs/ai/evaluation-results-test.json   (held out, once)

The provider comes from the same environment the service reads (AI_PROVIDER, AI_MODEL, AI_BASE_URL, AI_API_KEY), so
a local model is scored with AI_PROVIDER=ollama. Every check is independent of the service's own grounding code:

  grounded         share of answers the service itself marked grounded
  fallback         share of answers where the configured model failed and the rules provider answered
  dropped          items the grounding check removed (made-up ids, actions or targets)
  citations valid  share of cited ids that exist in the request
  unsupported      identifiers in the text (ATT&CK ids, DOMAIN\\account, IPv4, risk score) that the request does not
                   contain: the hallucination check
  key facts        on incidents about the labeled attack: labeled technique named, labeled tactic named, every
                   host and account of the incident named in the summary
  expected action  on incidents about the labeled attack: an action of a kind an analyst expects for that category
                   (datasets/ai-eval answer key) is recommended by the AI or already planned by the playbooks;
                   the AI never proposes again what is already planned, so both are reported
  valid actions    share of recommendations that are a catalog action against one of its candidates
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "apps" / "ai-service"))

from tracea_ai.models import AnalyzeRequest  # noqa: E402
from tracea_ai.providers import Settings, analyze  # noqa: E402

TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
ACCOUNT = re.compile(r"\b[A-Za-z0-9_-]+\\[A-Za-z0-9_.$-]+")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RISK = re.compile(r"\bRisk (\d+)/100\b")
LIVE = {"proposed", "awaiting_approval", "approved", "executing", "succeeded"}


def parent(t: str) -> str:
    return t.split(".")[0]


def unsupported(text: str, req: AnalyzeRequest) -> list[str]:
    blob = json.dumps(req.model_dump(), ensure_ascii=False).lower().replace("\\\\", "\\")
    bad = [m for m in TECH.findall(text) + ACCOUNT.findall(text) + IPV4.findall(text) if m.lower() not in blob]
    for r in RISK.findall(text):
        if req.incident.risk_score is None or int(r) != round(req.incident.risk_score):
            bad.append(f"Risk {r}/100")
    return bad


def known(fact: str, req: AnalyzeRequest) -> bool:
    """Whether TRACEA gave the fact to the AI at all; a fact it never detected is a detection miss, not an AI miss."""
    kind, value = fact.split(" ", 1)
    if kind == "technique":
        return any(parent(t) == parent(value) for t in req.incident.techniques)
    if kind == "tactic":
        return value in req.incident.tactics
    return True


def key_facts(text: str, summary: str, req: AnalyzeRequest, expected: dict) -> dict[str, bool]:
    low = text.lower()
    facts: dict[str, bool] = {}
    for t in expected["techniques"]:
        facts[f"technique {t}"] = parent(t) in text
    tactic = expected["tactic"]
    if tactic not in ("multi-stage", "other"):
        facts[f"tactic {tactic}"] = tactic in low or tactic.replace("-", " ") in low
    for e in req.entities:
        if e.type in ("asset", "identity") and e.role != "created":
            facts[f"{e.type} {e.name}"] = e.name.split(".")[0].lower() in summary.lower()
    return facts


def pct(xs: list[float], p: float) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(round(p / 100 * len(s) + 0.5)) - 1))] if s else 0.0


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="validation")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--final", action="store_true", help="allow the held-out test split, once tuning is over")
    a = ap.parse_args()
    if a.split == "test" and not a.final:
        raise SystemExit("the test split is frozen; pass --final only for the one held-out run after tuning")
    settings = Settings.from_env()
    files = sorted((ROOT / "datasets" / "ai-eval" / a.split).glob("*.json"))
    rows = []
    for f in files:
        item = json.loads(f.read_text(encoding="utf-8"))
        for r in item["requests"]:
            req = AnalyzeRequest.model_validate(r["request"])
            t0 = time.perf_counter()
            out = await analyze(req, settings)
            secs = time.perf_counter() - t0
            text = " ".join([out.summary.text] + [n.text for n in out.narrative])
            valid_ids = {e.ref for e in req.events} | {m.ref for m in req.matches}
            for m in req.matches:
                valid_ids |= {s.event_id for s in m.explanation if s.event_id}
            for c in req.catalog:
                for cand in c.candidates:
                    valid_ids |= set(cand.evidence)
            cites = out.summary.citations + [c for n in out.narrative for c in n.citations]
            cites += [c for x in out.recommendations for c in x.citations]
            allowed = {(c.action_type, cand.id) for c in req.catalog for cand in c.candidates}
            rows.append(
                {
                    "file": f.name,
                    "incident": req.incident.number,
                    "category": item["category"],
                    "about_label": r["about_label"],
                    "provider": out.provider,
                    "grounded": out.grounding.grounded,
                    "dropped": len(out.grounding.dropped),
                    "citations": len(cites),
                    "citations_valid": sum(c in valid_ids for c in cites),
                    "unsupported": unsupported(text, req),
                    "key_facts": key_facts(text, out.summary.text, req, item["expected"]) if r["about_label"] else {},
                    "known": {k: known(k, req) for k in key_facts(text, out.summary.text, req, item["expected"])}
                    if r["about_label"]
                    else {},
                    "expected_action": any(
                        x.action_type in item["expected"]["actions"]
                        for x in [*out.recommendations, *(a for a in req.actions if a.status in LIVE)]
                    )
                    if r["about_label"]
                    else None,
                    "expected_action_by_ai": any(x.action_type in item["expected"]["actions"] for x in out.recommendations)
                    if r["about_label"]
                    else None,
                    "recommendations": len(out.recommendations),
                    "recommendations_valid": sum((x.action_type, x.target_id) in allowed for x in out.recommendations),
                    "seconds": secs,
                }
            )

    def share(n: int, d: int) -> float:
        return round(n / d, 3) if d else 0.0

    about = [r for r in rows if r["about_label"]]
    facts = [v for r in about for v in r["key_facts"].values()]
    by_kind: dict[str, list[bool]] = {}
    for r in about:
        for k, v in r["key_facts"].items():
            by_kind.setdefault(k.split(" ")[0], []).append(v)
    result = {
        "split": a.split,
        "provider": settings.provider,
        "model": settings.model or "rules-v1",
        "recordings": len(files),
        "incidents": len(rows),
        "incidents_about_label": len(about),
        "grounded": share(sum(r["grounded"] for r in rows), len(rows)),
        "fallback": share(sum(r["provider"] != settings.provider for r in rows), len(rows)),
        "dropped_items": sum(r["dropped"] for r in rows),
        "citations_valid": share(sum(r["citations_valid"] for r in rows), sum(r["citations"] for r in rows)),
        "unsupported_identifiers": sum(len(r["unsupported"]) for r in rows),
        "key_fact_coverage": share(sum(facts), len(facts)),
        "key_fact_coverage_by_kind": {k: share(sum(v), len(v)) for k, v in sorted(by_kind.items())},
        # The same, counting only facts TRACEA detected and handed to the AI: what the AI itself left out.
        "key_fact_coverage_of_known": share(
            sum(v for r in about for k, v in r["key_facts"].items() if r["known"][k]),
            sum(1 for r in about for k in r["key_facts"] if r["known"][k]),
        ),
        "expected_action_rate": share(sum(bool(r["expected_action"]) for r in about), len(about)),
        "expected_action_added_by_ai": share(sum(bool(r["expected_action_by_ai"]) for r in about), len(about)),
        "recommendations_valid": share(
            sum(r["recommendations_valid"] for r in rows), sum(r["recommendations"] for r in rows)
        ),
        "recommendations_per_incident": round(statistics.mean(r["recommendations"] for r in rows), 1) if rows else 0,
        "latency_ms": {"p50": round(pct([r["seconds"] for r in rows], 50) * 1000, 1),
                       "p95": round(pct([r["seconds"] for r in rows], 95) * 1000, 1)},
        "missed_facts": sorted(
            {
                f"{r['file']}#{r['incident']}: {k}{'' if r['known'][k] else ' (not detected, so not in the request)'}"
                for r in about
                for k, v in r["key_facts"].items()
                if not v
            }
        ),
        "missed_actions": sorted(f"{r['file']}#{r['incident']} ({r['category']})" for r in about if not r["expected_action"]),
        "unsupported": sorted({f"{r['file']}#{r['incident']}: {u}" for r in rows for u in r["unsupported"]}),
    }
    print(json.dumps(result, indent=2))
    if a.json:
        a.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
