"""JSON Schemas of the AI contract (AI-02), generated from the pydantic models so the two never drift.

    python -m tracea_ai.schemas --write ../../packages/contracts/schemas

writes ai-analyze-request.v1.json and ai-analyze-response.v1.json. tests/test_contract.py fails when the committed
files differ from what the models produce, so a model change has to ship with its schema.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pydantic import BaseModel

from .models import AnalyzeRequest, AnalyzeResponse

SCHEMAS: dict[str, tuple[type[BaseModel], str, str]] = {
    "ai-analyze-request.v1": (
        AnalyzeRequest,
        "AnalyzeRequest",
        "Body of POST /v1/analyze (AI-02). Built by the worker from TRACEA's own records: the incident, its entities, "
        "up to 400 events, correlation matches, risk factors, existing actions and the catalog of response actions "
        "the AI may choose from. Every id the AI may cite is in this document.",
    ),
    "ai-analyze-response.v1": (
        AnalyzeResponse,
        "AnalyzeResponse",
        "Answer of POST /v1/analyze (AI-02). Every sentence and recommendation carries the ids of the events or "
        "matches it rests on; the grounding block lists what the service dropped because it was not supported by "
        "the request.",
    ),
}


def build(name: str) -> dict:
    model, title, description = SCHEMAS[name]
    body = model.model_json_schema(mode="validation" if name.endswith("request.v1") else "serialization")
    body.pop("title", None)
    body.pop("description", None)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://tracea.local/schemas/{name}.json",
        "title": title,
        "description": description,
        **body,
    }


def render(name: str) -> str:
    return json.dumps(build(name), indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--write", type=Path, required=True, help="directory to write the schema files to")
    out = p.parse_args().write
    for name in SCHEMAS:
        (out / f"{name}.json").write_text(render(name), encoding="utf-8")
        print(f"wrote {out / f'{name}.json'}")


if __name__ == "__main__":
    main()
