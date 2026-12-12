"""
Providers (ADR-0005). `rules` is the default and needs nothing. `ollama` runs a local model; `openai_compatible` and
`anthropic` call a hosted model and get a pseudonymised request. A model answer that cannot be parsed or grounded
falls back to the rules provider, and the grounding report says so.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass

import httpx

from . import PROMPT_VERSION, rules
from .grounding import ground
from .models import AnalyzeRequest, AnalyzeResponse, Cited, Recommendation
from .prompt import SYSTEM, user_message
from .redact import Redactor, redact_request


@dataclass
class Settings:
    provider: str = "rules"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    timeout_s: float = 60.0
    redact: bool | None = None  # None: redact for every provider that leaves the deployment

    @classmethod
    def from_env(cls) -> "Settings":
        provider = os.getenv("AI_PROVIDER", "rules").strip().lower()
        defaults = {
            "ollama": ("qwen2.5:3b-instruct", "http://ollama:11434"),
            "openai_compatible": ("gpt-4o-mini", "https://api.openai.com/v1"),
            "anthropic": ("claude-sonnet-5-5", "https://api.anthropic.com"),
        }
        model, url = defaults.get(provider, ("", ""))
        r = os.getenv("AI_REDACT")
        return cls(
            provider=provider,
            model=os.getenv("AI_MODEL", model),
            base_url=os.getenv("AI_BASE_URL", url).rstrip("/"),
            api_key=os.getenv("AI_API_KEY", ""),
            timeout_s=float(os.getenv("AI_TIMEOUT_S", "60")),
            redact=None if r is None else r.lower() in ("1", "true", "yes"),
        )

    @property
    def must_redact(self) -> bool:
        if self.redact is not None:
            return self.redact
        return self.provider in ("openai_compatible", "anthropic")


def inputs_hash(req: AnalyzeRequest) -> str:
    return hashlib.sha256(json.dumps(req.model_dump(), sort_keys=True).encode()).hexdigest()


def _extract_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{") :]
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start : end + 1])


async def _call_model(s: Settings, system: str, user: str, client: httpx.AsyncClient) -> str:
    if s.provider == "ollama":
        r = await client.post(
            f"{s.base_url}/api/chat",
            json={
                "model": s.model,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            },
        )
        r.raise_for_status()
        return r.json()["message"]["content"]
    if s.provider == "openai_compatible":
        r = await client.post(
            f"{s.base_url}/chat/completions",
            headers={"authorization": f"Bearer {s.api_key}"},
            json={
                "model": s.model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            },
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    if s.provider == "anthropic":
        r = await client.post(
            f"{s.base_url}/v1/messages",
            headers={"x-api-key": s.api_key, "anthropic-version": "2023-06-01"},
            json={
                "model": s.model,
                "max_tokens": 2000,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json()["content"] if b.get("type") == "text")
    raise ValueError(f"unknown AI_PROVIDER {s.provider!r}")


def _parse(obj: dict, red: Redactor | None) -> tuple[Cited, list[Cited], list[Recommendation]]:
    back = red.restore if red else (lambda x: x)

    def cited(o: dict) -> Cited:
        return Cited(text=back(str(o.get("text", ""))), citations=[str(c) for c in o.get("citations", [])])

    summary = cited(obj.get("summary") or {})
    narrative = [cited(n) for n in obj.get("narrative") or [] if isinstance(n, dict)]
    recs = []
    for r in obj.get("recommendations") or []:
        if not isinstance(r, dict):
            continue
        urg = r.get("urgency") if r.get("urgency") in ("now", "soon", "consider") else "soon"
        recs.append(
            Recommendation(
                action_type=str(r.get("action_type", "")),
                target_id=str(r.get("target_id", "")),
                reason=back(str(r.get("reason", ""))),
                citations=[str(c) for c in r.get("citations", [])],
                urgency=urg,
            )
        )
    return summary, narrative, recs


async def analyze(req: AnalyzeRequest, s: Settings, client: httpx.AsyncClient | None = None) -> AnalyzeResponse:
    t0 = time.perf_counter()
    h = inputs_hash(req)
    provider, model = "rules", "rules-v1"
    notes: list[str] = []
    summary, narrative, recs = rules.summarize(req), rules.narrate(req), rules.recommend(req)

    if s.provider != "rules":
        sent, red = (redact_request(req) if s.must_redact else (req, None))
        own = client is None
        client = client or httpx.AsyncClient(timeout=s.timeout_s)
        try:
            text = await _call_model(s, SYSTEM, user_message(sent), client)
            m_summary, m_narr, m_recs = _parse(_extract_json(text), red)
            g_sum, g_narr, g_recs, g = ground(req, m_summary, m_narr, m_recs)
            if not g_sum.citations and not g_narr:
                raise ValueError("model answer cites nothing from the incident")
            provider, model = s.provider, s.model
            summary, narrative = m_summary, m_narr
            if g_recs:
                recs = m_recs
            else:
                notes.append("model gave no usable recommendation; rules recommendations used")
            if red:
                notes.append("request was pseudonymised before it left the deployment")
        except Exception as e:  # noqa: BLE001 — any failure falls back to the rules provider
            notes.append(f"{s.provider} failed ({type(e).__name__}); rules provider used")
        finally:
            if own:
                await client.aclose()

    summary, narrative, recs, grounding = ground(req, summary, narrative, recs)
    grounding.notes = notes + grounding.notes
    return AnalyzeResponse(
        provider=provider,
        model=model,
        prompt_version=PROMPT_VERSION,
        latency_ms=int((time.perf_counter() - t0) * 1000),
        inputs_hash=h,
        summary=summary,
        narrative=narrative,
        recommendations=recs,
        grounding=grounding,
    )
