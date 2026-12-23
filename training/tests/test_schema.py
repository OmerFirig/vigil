# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "training/schema/event.schema.json").read_text())
FIXTURE = ROOT / "crates/vigil-proto/tests/fixtures/events.jsonl"


def test_rust_fixture_validates_against_schema():
    lines = [l for l in FIXTURE.read_text().splitlines() if l.strip()]
    assert len(lines) >= 4
    for line in lines:
        jsonschema.validate(json.loads(line), SCHEMA)


def test_unknown_type_is_rejected():
    event = json.loads(FIXTURE.read_text().splitlines()[0])
    event["type"] = "teleport"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(event, SCHEMA)


def test_exec_without_image_is_rejected():
    for line in FIXTURE.read_text().splitlines():
        event = json.loads(line)
        if event["type"] == "exec":
            del event["image"]
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(event, SCHEMA)
            return
    pytest.fail("fixture has no exec event")
