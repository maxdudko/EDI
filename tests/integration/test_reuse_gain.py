"""A later task can reuse one promoted digest and count that gain once."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from edi.application.reuse import gain_kind, reuse_promoted, summarize_gains
from edi.application.runtime import create_task
from edi.application.state import TrustedState
from edi.domain.errors import DomainError
from edi.domain.models import Task
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.security.bounded import ProcessResult
from tests.integration.test_evolution_consent import NOW
from tests.integration.test_evolution_promotion import _approved, _digest, _install
from tests.unit.sandbox_double import script_runner, scripted

LATER = "EVT|1732000000000|info|reuse-app|second-task"
FRESH = {"schema_version": 1, "text": LATER}
CORPUS = {
    "schema_version": 1,
    "text": "EVT|1800000000000|info|vault|w1-development-01",
}
ACK = b'{"acknowledged":"looks good","schema_version":1}'


def test_gain_kind_follows_the_baseline() -> None:
    assert gain_kind("unsupported") == "new_capability"
    assert gain_kind("ab" * 32) == "verified_improvement"


def test_promoted_digest_is_selected_once(tmp_path: Path) -> None:
    state, run_id = _promoted(tmp_path)
    digest = _digest(state)
    calls = _count(state, "audit_events", "action = 'model.call'")
    attempts = _count(state, "evolution_attempts")
    versions = _count(state, "skill_versions")
    first = _task(state, "Convert another table")
    result = reuse_promoted(
        state,
        run_id,
        first.id,
        FRESH,
        "later-reuse-1",
        tmp_path / "evaluator",
        now=NOW,
        runner=script_runner(tmp_path / "first"),
    )
    assert result.outcome == "verified"
    assert result.skill_digest == digest
    assert result.new_capabilities == 1
    assert result.verified_improvements == 0
    assert _count(state, "audit_events", "action = 'model.call'") == calls
    assert _count(state, "evolution_attempts") == attempts
    assert _count(state, "skill_versions") == versions
    ran = _evidence(state, "skill.run", first.id)
    assert ran["digest"] == digest
    selected = _evidence(state, "reuse.selected", first.id)
    assert selected["digest"] == digest
    assert selected["source_ref"] == "later-reuse-1"
    assert LATER not in json.dumps(selected)
    assert _evidence(state, "reuse.verified", first.id)["outcome"] == "verified"
    second = _task(state, "Convert a third table")
    again = reuse_promoted(
        state,
        run_id,
        second.id,
        FRESH,
        "later-reuse-2",
        tmp_path / "evaluator",
        now=NOW,
        runner=script_runner(tmp_path / "second"),
    )
    assert again.outcome == "verified"
    assert again.new_capabilities == 1
    assert again.verified_improvements == 0
    assert _count(state, "reuse_evidence") == 2
    assert _count(state, "capability_gains") == 1
    state.close()


def test_fixtures_and_the_source_request_are_refused(tmp_path: Path) -> None:
    state, run_id = _promoted(tmp_path)
    source = state.connection.execute(
        "SELECT task_id, request FROM evolution_runs JOIN tasks ON tasks.id = task_id"
    ).fetchone()
    assert source is not None
    fresh = _task(state, "Convert another table")
    with pytest.raises(DomainError, match="source"):
        reuse_promoted(
            state,
            run_id,
            str(source[0]),
            FRESH,
            "later-reuse-1",
            tmp_path / "evaluator",
            now=NOW,
            runner=_unused,
        )
    with pytest.raises(DomainError, match="source"):
        reuse_promoted(
            state,
            run_id,
            fresh.id,
            {"schema_version": 1, "text": str(source[1])},
            "later-reuse-1",
            tmp_path / "evaluator",
            now=NOW,
            runner=_unused,
        )
    fixture = development_cases(Workflow.w1)[0]
    with pytest.raises(DomainError, match="fixture"):
        reuse_promoted(
            state,
            run_id,
            fresh.id,
            fixture.case_input,
            "later-reuse-1",
            tmp_path / "evaluator",
            now=NOW,
            runner=_unused,
        )
    another = _task(state, "Convert a held case")
    with pytest.raises(DomainError, match="fixture"):
        reuse_promoted(
            state,
            run_id,
            another.id,
            CORPUS,
            "later-reuse-1",
            tmp_path / "evaluator",
            now=NOW,
            runner=_unused,
        )
    assert _count(state, "reuse_evidence") == 0
    assert summarize_gains(state).new_capabilities == 0
    assert summarize_gains(state).verified_improvements == 0
    state.close()


def test_incorrect_result_does_not_count(tmp_path: Path) -> None:
    state, run_id = _promoted(tmp_path)
    task = _task(state, "Convert another table")
    result = reuse_promoted(
        state,
        run_id,
        task.id,
        FRESH,
        "later-reuse-1",
        tmp_path / "evaluator",
        now=NOW,
        runner=scripted(ACK),
    )
    assert result.outcome == "incorrect"
    assert result.new_capabilities == 0
    assert result.verified_improvements == 0
    stored = _evidence(state, "reuse.incorrect", task.id)
    assert stored["outcome"] == "incorrect"
    assert "acknowledged" not in json.dumps(stored)
    assert _count(state, "capability_gains") == 0
    state.close()


def test_unpromoted_run_counts_zero(tmp_path: Path) -> None:
    state, run_id, _approval = _approved(tmp_path)
    assert summarize_gains(state).new_capabilities == 0
    assert summarize_gains(state).verified_improvements == 0
    with pytest.raises(DomainError, match="promoted"):
        reuse_promoted(
            state,
            run_id,
            "00000000-0000-4000-8000-000000000099",
            FRESH,
            "later-reuse-1",
            tmp_path / "evaluator",
            now=NOW,
            runner=_unused,
        )
    assert summarize_gains(state).new_capabilities == 0
    assert summarize_gains(state).verified_improvements == 0
    assert _count(state, "reuse_evidence") == 0
    state.close()


def test_reuse_module_does_not_call_the_model() -> None:
    text = (
        Path(__file__).resolve().parents[2] / "src" / "edi" / "application" / "reuse.py"
    ).read_text(encoding="utf-8")
    assert "model_gateway" not in text
    assert "generate_candidate" not in text


def _promoted(tmp_path: Path) -> tuple[TrustedState, str]:
    state, run_id, _approval = _approved(tmp_path)
    _install(state, run_id, tmp_path)
    return state, run_id


def _task(state: TrustedState, request: str) -> Task:
    row = state.connection.execute(
        "SELECT workspace_grant_id FROM evolution_runs"
    ).fetchone()
    assert row is not None
    return create_task(state, str(row[0]), request, now=NOW)


def _unused(_command: Sequence[str], _stdin: bytes = b"") -> ProcessResult:
    raise AssertionError("runner")


def _count(state: TrustedState, table: str, where: str = "") -> int:
    suffix = f" WHERE {where}" if where else ""
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}{suffix}").fetchone()
    assert row is not None
    return int(row[0])


def _evidence(state: TrustedState, action: str, task_id: str) -> dict[str, object]:
    row = state.connection.execute(
        """
        SELECT evidence FROM audit_events
        WHERE action = ? AND task_id = ?
        """,
        (action, task_id),
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed
