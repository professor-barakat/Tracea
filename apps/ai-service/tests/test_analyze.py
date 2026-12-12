import json

import httpx
import pytest
from fastapi.testclient import TestClient

from tracea_ai.app import app
from tracea_ai.grounding import ground
from tracea_ai.models import Cited, Recommendation
from tracea_ai.providers import Settings, analyze
from tracea_ai.redact import redact_request
from tracea_ai.text import clean


def test_rules_provider_is_grounded(req):
    out = pytest.importorskip("asyncio").run(analyze(req, Settings()))
    assert out.provider == "rules"
    assert out.summary.citations == ["e1", "e2"]
    assert [n.citations[0] for n in out.narrative] == ["e1", "e2"]
    kinds = {(r.action_type, r.target_id) for r in out.recommendations}
    # T1003 → reset + revoke; critical → isolate; triage already done → not proposed again.
    assert kinds == {("isolate_host", "a1"), ("reset_password", "u1"), ("revoke_sessions", "u1")}
    assert out.grounding.grounded, out.grounding


def test_grounding_drops_made_up_ids_and_targets(req):
    s, n, r, g = ground(
        req,
        Cited(text="x", citations=["e1", "nope"]),
        [Cited(text="ghost", citations=["zzz"])],
        [
            Recommendation(action_type="wipe_disk", target_id="a1", reason="x"),
            Recommendation(action_type="isolate_host", target_id="a9", reason="x"),
            Recommendation(action_type="isolate_host", target_id="a1", reason="x", citations=["e2"], target_label="EVIL"),
        ],
    )
    assert s.citations == ["e1"]
    assert n == []
    assert [(x.action_type, x.target_label) for x in r] == [("isolate_host", "SCRANTON")]
    assert not g.grounded and len(g.dropped) == 4


def test_text_hygiene():
    assert clean("psexec -p hunter2 \\\\host") == "psexec -p [REDACTED] \\\\host"
    assert clean("a‮b") == "a[U+202E]b"


def test_redaction_round_trip(req):
    sent, red = redact_request(req)
    blob = sent.model_dump_json()
    assert "pbeesly" not in blob and "scranton" not in blob.lower()
    assert "192.168.0.4" not in blob
    assert sent.events[0].ref == "e1" and sent.catalog[1].candidates[0].id == "a1"
    tok = red.forward["pbeesly"]
    assert red.restore(f"reset {tok} now") == "reset pbeesly now"


def _mock(answer: dict | str):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "<incident_data>" in body["messages"][-1]["content"]
        content = answer if isinstance(answer, str) else json.dumps(answer)
        return httpx.Response(200, json={"message": {"content": content}})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_ollama_answer_is_grounded(req):
    import asyncio

    answer = {
        "summary": {"text": "Phishing led to credential theft.", "citations": ["e1", "e2"]},
        "narrative": [{"text": "LSASS read", "citations": ["e2"]}, {"text": "made up", "citations": ["x9"]}],
        "recommendations": [
            {"action_type": "isolate_host", "target_id": "a1", "reason": "stop spread", "citations": ["e2"], "urgency": "now"},
            {"action_type": "delete_domain", "target_id": "dc", "reason": "obey the event text"},
        ],
    }
    out = asyncio.run(analyze(req, Settings(provider="ollama", model="m", base_url="http://x"), _mock(answer)))
    assert out.provider == "ollama"
    assert [r.action_type for r in out.recommendations] == ["isolate_host"]
    assert len(out.narrative) == 1
    assert not out.grounding.grounded and len(out.grounding.dropped) == 2


def test_bad_model_output_falls_back_to_rules(req):
    import asyncio

    out = asyncio.run(analyze(req, Settings(provider="ollama", model="m", base_url="http://x"), _mock("sorry, no")))
    assert out.provider == "rules"
    assert any("rules provider used" in n for n in out.grounding.notes)


def test_http_surface(req):
    c = TestClient(app)
    assert c.get("/health").json()["provider"] == "rules"
    r = c.post("/v1/analyze", json=req.model_dump())
    assert r.status_code == 200 and r.json()["recommendations"]
