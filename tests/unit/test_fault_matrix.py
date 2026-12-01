"""The P4 fault matrix names the recovery policy and its receipts."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "tests" / "fixtures" / "evaluation" / "p4_fault_matrix.json"
INTERRUPTION = ROOT / "tests" / "fixtures" / "evaluation" / "p4_interruption_log.json"
POLICY = (
    (
        "A bundle digest is published only after the bytes are sealed. "
        "A failed write leaves no digest name."
    ),
    (
        "Approval consume and the active pointer commit in one transaction. "
        "Closing an uncommitted connection keeps the previous pointer."
    ),
    (
        "A sealed bundle with no version row is an orphan. Reconcile reports "
        "it and does not activate it. Orphan bytes are not deleted."
    ),
    (
        "Copy-back links a complete temp file. A failed write unlinks that "
        "temp. The destination name is never partial, and an existing user "
        "file stays. A skill rollback does not undo a committed user file."
    ),
    (
        "A halted official evaluation stores no report. Restart marks an "
        "unfinished task interrupted. An expired grant is refused before use."
    ),
)
BOUNDARIES = frozenset(
    {
        "bundle_seal",
        "approval_consume",
        "pointer_commit",
        "report_write",
        "output_copy_back",
    }
)
INTERRUPTIONS = {
    "halted_evaluation": "no PASS report",
    "hung_sandbox": "scratch removed",
    "expired_grant": "expired grant refused",
    "restart": "unfinished task interrupted",
    "orphan": "orphan reported and inactive",
}


def test_fault_matrix_names_the_recovery_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EDI_STATE_DIR", raising=False)
    text = _read(MATRIX)
    payload = json.loads(text)
    assert isinstance(payload, dict)
    assert payload.get("schema_version") == 1
    assert payload.get("policy") == list(POLICY)
    faults = payload["faults"]
    assert isinstance(faults, list)
    names = [_name(row, "boundary") for row in faults]
    assert set(names) == BOUNDARIES
    assert len(names) == len(BOUNDARIES)
    for row in faults:
        _callable(row)


def test_interruption_log_cites_cleanup_receipts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EDI_STATE_DIR", raising=False)
    text = _read(INTERRUPTION)
    payload = json.loads(text)
    assert isinstance(payload, dict)
    assert payload.get("schema_version") == 1
    outcomes = payload["outcomes"]
    assert isinstance(outcomes, list)
    observed = {_name(row, "name"): _name(row, "result") for row in outcomes}
    assert observed == INTERRUPTIONS
    for row in outcomes:
        _callable(row)


def _read(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    assert "evaluation_protocol" not in text
    assert "EDI_STATE_DIR" not in text
    return text


def _name(row: object, key: str) -> str:
    assert isinstance(row, dict)
    value = row[key]
    assert isinstance(value, str) and value != ""
    return value


def _callable(row: object) -> None:
    assert isinstance(row, dict)
    module_name = row["module"]
    test_name = row["test"]
    assert isinstance(module_name, str)
    assert isinstance(test_name, str)
    assert module_name.startswith("tests.")
    assert "evaluation_protocol" not in module_name
    assert test_name.startswith("test_")
    module = importlib.import_module(module_name)
    target: object = getattr(module, test_name)
    assert callable(target)
