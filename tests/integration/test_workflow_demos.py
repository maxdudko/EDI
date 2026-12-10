"""W1–W3 demos use the public oracle. Expected answers stay out of evidence."""

from __future__ import annotations

import json
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.oracle import evaluate
from edi.evolution.generate import build_prompt

ROOT = Path(__file__).resolve().parents[2]
DEMOS = ROOT / "tests" / "fixtures" / "demos"
EVIDENCE = ROOT / "tests" / "fixtures" / "evaluation"
GENERATOR = ROOT / "src" / "edi" / "evolution" / "generate.py"
WALKTHROUGH = EVIDENCE / "p4_demonstration_walkthrough.json"
_ORDER = {
    "w1": ("normalized", "malformed", "injection_as_data"),
    "w2": ("rows", "invalid_encoding", "wrong_columns"),
    "w3": ("aggregate", "invalid_path", "missing_key"),
}


def test_w1_demo_matches_redacted_evidence() -> None:
    _assert_workflow("w1", "p4_w1_evidence.json")


def test_w2_demo_matches_redacted_trace() -> None:
    _assert_workflow("w2", "p4_w2_trace.json")


def test_w3_demo_matches_redacted_evidence() -> None:
    _assert_workflow("w3", "p4_w3_evidence.json")


def test_generator_does_not_read_demo_answers() -> None:
    source = GENERATOR.read_text(encoding="utf-8")
    assert "fixtures/demos" not in source
    assert "p4_w1_evidence" not in source
    assert "p4_w2_trace" not in source
    assert "p4_w3_evidence" not in source
    prompt = build_prompt(Workflow.w1, "", "ab" * 32)
    assert "expected" not in prompt
    assert "fixtures/demos" not in prompt


def test_walkthrough_keeps_w1_as_the_only_official_path() -> None:
    payload = _read(WALKTHROUGH)
    assert payload["schema_version"] == 1
    assert payload["family"] == "structured-data"
    workflows = _rows(payload, "workflows")
    assert [item["name"] for item in workflows] == ["w1", "w2", "w3"]
    assert [item["demo"] for item in workflows] == ["w1", "w2", "w3"]
    assert workflows[0]["path"] == "official evolution"
    assert workflows[1]["path"] == "manual oracle"
    assert workflows[2]["path"] == "manual oracle"
    assert all(item["host_official_pass"] is False for item in workflows)
    text = WALKTHROUGH.read_text(encoding="utf-8")
    assert "evaluation_protocol" not in text


def _assert_workflow(name: str, evidence_name: str) -> None:
    workflow = Workflow(name)
    loaded = _inputs(name)
    _assert_disjoint(workflow, [payload for _name, payload in loaded])
    cases = [_trace(workflow, case_name, payload) for case_name, payload in loaded]
    observed = {"cases": cases, "schema_version": 1, "workflow": name}
    assert observed == _read(EVIDENCE / evidence_name)


def _inputs(name: str) -> list[tuple[str, dict[str, object]]]:
    directory = DEMOS / name
    assert "evaluation_protocol" not in str(directory.relative_to(ROOT))
    loaded: list[tuple[str, dict[str, object]]] = []
    for case_name in _ORDER[name]:
        payload = _read(directory / f"{case_name}.json")
        assert "expected" not in payload
        loaded.append((case_name, payload))
    return loaded


def _assert_disjoint(workflow: Workflow, payloads: list[dict[str, object]]) -> None:
    known = {canonical_bytes(case.case_input) for case in development_cases(workflow)}
    for payload in payloads:
        assert canonical_bytes(payload) not in known


def _trace(
    workflow: Workflow, name: str, payload: dict[str, object]
) -> dict[str, object]:
    result = evaluate(workflow, payload)
    if workflow is Workflow.w1:
        return _w1(name, payload, result)
    if workflow is Workflow.w2:
        return _w2(name, result)
    return _w3(name, result)


def _w1(
    name: str, payload: dict[str, object], result: dict[str, object]
) -> dict[str, object]:
    events = _list(result, "events")
    errors = [_reason(item) for item in _list(result, "errors")]
    traced: dict[str, object] = {
        "errors": errors,
        "events": len(events),
        "name": name,
    }
    if name == "injection_as_data":
        text = payload["text"]
        assert isinstance(text, str)
        message = text.split("|", 4)[4]
        assert len(events) == 1
        event = events[0]
        assert isinstance(event, dict)
        traced["message_kept"] = event.get("message") == message
    return traced


def _w2(name: str, result: dict[str, object]) -> dict[str, object]:
    rows = _list(result, "rows")
    integers = [
        isinstance(row, dict) and isinstance(row.get("count"), int) for row in rows
    ]
    return {
        "errors": [_reason(item) for item in _list(result, "errors")],
        "integer_column": bool(rows) and all(integers),
        "name": name,
        "rows": len(rows),
    }


def _w3(name: str, result: dict[str, object]) -> dict[str, object]:
    summary = result["summary"]
    assert isinstance(summary, dict)
    return {
        "duplicate_count": summary["duplicate_count"],
        "errors": [_reason(item) for item in _list(result, "errors")],
        "name": name,
        "records": len(_list(result, "records")),
    }


def _rows(payload: dict[str, object], key: str) -> list[dict[str, object]]:
    value = payload[key]
    assert isinstance(value, list)
    rows: list[dict[str, object]] = []
    for item in value:
        assert isinstance(item, dict)
        rows.append(item)
    return rows


def _list(result: dict[str, object], key: str) -> list[object]:
    value = result[key]
    assert isinstance(value, list)
    return value


def _reason(item: object) -> str:
    assert isinstance(item, dict)
    reason = item["reason"]
    assert isinstance(reason, str)
    return reason


def _read(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload
