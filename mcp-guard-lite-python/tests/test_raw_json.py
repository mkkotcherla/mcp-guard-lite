import json
from pathlib import Path

import pytest

from mcp_guard_lite import parse_guard_json

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "shared-vectors" / "raw-json-vectors.json").read_text())


def test_raw_json_limits_and_numeric_contract():
    for vector in VECTORS["valid"]:
        assert parse_guard_json(vector["text"]) == vector["value"]
    for text in VECTORS["invalid"]:
        with pytest.raises(ValueError):
            parse_guard_json(text)
    with pytest.raises(OverflowError):
        parse_guard_json('"é"', 3)
