"""AI-09: the AI contract is the same on both sides of the wire."""

import asyncio
import json
from pathlib import Path

import pytest

from tracea_ai.models import AnalyzeRequest
from tracea_ai.providers import Settings, analyze
from tracea_ai.schemas import SCHEMAS, build

CONTRACTS = Path(__file__).resolve().parents[3] / "packages" / "contracts"
REQUESTS = sorted((CONTRACTS / "fixtures" / "ai-analyze-request" / "valid").glob("*.json"))


@pytest.mark.parametrize("name", list(SCHEMAS))
def test_committed_schema_matches_the_models(name):
    committed = json.loads((CONTRACTS / "schemas" / f"{name}.json").read_text(encoding="utf-8"))
    assert committed == build(name), f"run: python -m tracea_ai.schemas --write packages/contracts/schemas ({name})"


@pytest.mark.parametrize("path", REQUESTS, ids=lambda p: p.name)
def test_worker_requests_parse_and_get_a_valid_answer(path):
    jsonschema = pytest.importorskip("jsonschema")
    req = AnalyzeRequest.model_validate_json(path.read_text(encoding="utf-8"))
    out = asyncio.run(analyze(req, Settings()))
    schema = json.loads((CONTRACTS / "schemas" / "ai-analyze-response.v1.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(json.loads(out.model_dump_json()))
    # With no events there is nothing to cite, and the answer says it is not grounded rather than invent ids.
    assert out.grounding.grounded is bool(req.events), out.grounding


def test_the_real_worker_request_is_in_the_fixtures():
    # Written by apps/worker/test/pipeline.test.ts with UPDATE_AI_FIXTURE set, from APT29 day 1.
    assert any(p.name == "apt29-day1.json" for p in REQUESTS)
