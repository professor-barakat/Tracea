"""Python side of @tracea/contracts: the same JSON Schemas, validated with jsonschema (Draft 2020-12)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
SCHEMA_NAMES = (
    "ingestion-envelope.v1",
    "normalized-event.v1",
    "graph-projection-command.v1",
    "ai-analyze-request.v1",
    "ai-analyze-response.v1",
)


class ContractError(ValueError):
    def __init__(self, schema: str, issues: list[dict[str, str]]):
        self.schema = schema
        self.issues = issues
        super().__init__(f"{schema} validation failed: " + "; ".join(f"{i['path']} {i['message']}" for i in issues))


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    if name not in SCHEMA_NAMES and not (SCHEMA_DIR / f"{name}.json").exists():
        raise KeyError(name)
    schema = json.loads((SCHEMA_DIR / f"{name}.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def issues(name: str, data: Any) -> list[dict[str, str]]:
    return [
        {"path": "/" + "/".join(str(p) for p in e.absolute_path), "message": e.message}
        for e in validator(name).iter_errors(data)
    ]


def is_valid(name: str, data: Any) -> bool:
    return not issues(name, data)


def assert_valid(name: str, data: Any) -> Any:
    found = issues(name, data)
    if found:
        raise ContractError(name, found)
    return data
