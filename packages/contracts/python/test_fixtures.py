import json
from pathlib import Path

import pytest

from tracea_contracts import SCHEMA_NAMES, ContractError, assert_valid, is_valid

ROOT = Path(__file__).resolve().parents[1] / "fixtures"
CASES = [
    (name, kind, f)
    for name in SCHEMA_NAMES
    for kind in ("valid", "invalid")
    for f in sorted((ROOT / name.rsplit(".", 1)[0] / kind).glob("*.json"))
]


@pytest.mark.parametrize("name,kind,path", CASES, ids=lambda c: getattr(c, "name", str(c)))
def test_fixture(name, kind, path):
    assert is_valid(name, json.loads(path.read_text(encoding="utf-8"))) is (kind == "valid")


def test_assert_valid_raises():
    with pytest.raises(ContractError):
        assert_valid("ingestion-envelope.v1", {"schema_version": "1.0"})
