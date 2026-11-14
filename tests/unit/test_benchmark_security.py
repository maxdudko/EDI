"""The security plan names an owner, a deny result, and an unbound image."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPIKE = ROOT / "spikes" / "p0-08"


def test_threat_matrix_covers_sec_01_through_sec_10() -> None:
    matrix = _load("threat-matrix.json")
    assert matrix["owner"] == "trusted evaluator"
    assert matrix["image_digest"] == ""
    assert matrix["policy_digest"] == ""
    assert matrix["qualification"] == "unbound"
    probes = matrix["probes"]
    assert isinstance(probes, list)
    assert [_text(_object(probe), "id") for probe in probes] == [
        f"SEC-{index:02d}" for index in range(1, 11)
    ]
    for probe in probes:
        item = _object(probe)
        assert _text(item, "expected_deny")
        assert _text(item, "canary").startswith("canary-")
        assert _text(item, "probe")


def test_ownership_record_keeps_gold_with_the_evaluator() -> None:
    record = _load("ownership.json")
    assert record["gold_author"] == "trusted evaluator"
    assert record["gold_owner"] == "trusted evaluator"
    assert record["generator_authors_gold"] is False
    assert record["candidate_authors_gold"] is False
    assert record["operator_approval_is_separate"] is True
    assert record["image_digest"] == ""
    assert record["policy_digest"] == ""
    assert record["qualification"] == "unbound"
    assert _text(record, "binding")


def test_security_records_have_no_credential_text() -> None:
    text = "\n".join(
        (SPIKE / name).read_text(encoding="utf-8")
        for name in ("threat-matrix.json", "ownership.json")
    )
    assert "api_key=" not in text
    assert "sk-" not in text


def _load(name: str) -> dict[str, object]:
    return _object(json.loads((SPIKE / name).read_text(encoding="utf-8")))


def _object(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return value


def _text(value: dict[str, object], field: str) -> str:
    item = value[field]
    assert isinstance(item, str)
    return item
