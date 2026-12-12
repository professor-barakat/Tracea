"""AI-15 per-tenant model budget and AI-20 metrics."""

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from tracea_ai.app import app
from tracea_ai.models import AnalyzeRequest
from tracea_ai.providers import Settings, analyze
from tracea_ai.usage import BUDGET, METRICS, TenantBudget

ANSWER = {"summary": {"text": "LSASS was read.", "citations": ["e2"]}, "narrative": [], "recommendations": []}


@pytest.fixture(autouse=True)
def _fresh():
    BUDGET.reset()
    METRICS.reset()
    yield
    BUDGET.reset()
    METRICS.reset()


def anthropic_model(calls: list) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": json.dumps(ANSWER)}], "usage": {"input_tokens": 1000, "output_tokens": 200}},
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_budget_window():
    now = [0.0]
    b = TenantBudget(clock=lambda: now[0])
    assert [b.allow("t1", 2) for _ in range(3)] == [True, True, False]
    assert b.allow("t2", 2)  # another tenant has its own budget
    now[0] = 3599
    assert not b.allow("t1", 2)
    now[0] = 3600
    assert b.allow("t1", 2) and b.used("t1") == 1
    assert all(b.allow("t3", 0) for _ in range(500))  # 0 = no limit


def test_tenant_over_budget_gets_rules_answer(req: AnalyzeRequest):
    s = Settings(provider="anthropic", model="m", base_url="http://x", api_key="k", tenant_calls_per_hour=2)
    calls: list = []
    outs = [asyncio.run(analyze(req, s, anthropic_model(calls))) for _ in range(3)]
    assert [o.provider for o in outs] == ["anthropic", "anthropic", "rules"]
    assert len(calls) == 2
    assert any("model calls for this hour" in n for n in outs[2].grounding.notes)
    other = req.model_copy(update={"tenant_id": "t2"})
    assert asyncio.run(analyze(other, s, anthropic_model(calls))).provider == "anthropic"


def test_metrics_count_tokens_cost_and_outcomes(req: AnalyzeRequest):
    s = Settings(
        provider="anthropic",
        model="m",
        base_url="http://x",
        api_key="k",
        tenant_calls_per_hour=1,
        cost_input_per_mtok=3.0,
        cost_output_per_mtok=15.0,
    )
    calls: list = []
    asyncio.run(analyze(req, s, anthropic_model(calls)))
    asyncio.run(analyze(req, s, anthropic_model(calls)))  # over budget
    broken = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    BUDGET.reset()
    asyncio.run(analyze(req, s, broken))
    text = TestClient(app).get("/metrics").text
    assert 'tracea_ai_requests_total{provider="anthropic",outcome="model"} 1' in text
    assert 'tracea_ai_requests_total{provider="anthropic",outcome="limited"} 1' in text
    assert 'tracea_ai_requests_total{provider="anthropic",outcome="fallback"} 1' in text
    assert 'tracea_ai_model_errors_total{provider="anthropic",error="HTTPStatusError"} 1' in text
    assert 'tracea_ai_tokens_total{provider="anthropic",direction="input"} 1000' in text
    assert 'tracea_ai_tokens_total{provider="anthropic",direction="output"} 200' in text
    # 1000 × $3/M + 200 × $15/M = $0.006
    assert 'tracea_ai_cost_usd_total{provider="anthropic"} 0.006000' in text
    assert 'tracea_ai_request_seconds_count 3' in text


def test_rules_provider_is_never_limited(req: AnalyzeRequest):
    s = Settings(tenant_calls_per_hour=1)
    assert all(asyncio.run(analyze(req, s)).provider == "rules" for _ in range(5))
    assert 'outcome="rules"} 5' in METRICS.render()
