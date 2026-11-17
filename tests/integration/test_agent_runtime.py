"""Persisted task outcomes for the bounded runtime."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from edi.agent.loop import OperatorCancel
from edi.application.runtime import begin_task, create_task, run_task, workspace_host
from edi.application.state import TrustedState, load_task, open_state
from edi.application.workspace import create_workspace_grant
from edi.domain.models import FailureClassification, PermissionGrant, TaskStatus

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURE = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
SCOPE = "workspace/logs"
MARKER = "beta-record"


class _Script:
    def __init__(self, steps: tuple[str, ...]) -> None:
        self.steps = steps
        self.calls = 0

    def propose(self, step: int) -> str:
        self.calls += 1
        return self.steps[step]


def test_authorized_workflow_records_observed_output(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    shutil.copy(FIXTURE, root / "records.jsonl")
    grant = _grant(state, root, ["read", "stage_input"])
    task = create_task(state, grant.id, "Summarize the records", now=NOW)
    script = _Script(
        (
            '{"tool":"workspace.list","arguments":{}}',
            '{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}',
        )
    )

    result = run_task(
        state,
        task.id,
        script,
        workspace_host(state, grant.id, tmp_path / "stage", NOW),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )

    assert result.status is TaskStatus.succeeded
    assert result.names == ("records.jsonl",)
    assert result.records == 2
    assert script.calls == 2
    assert load_task(state, task.id).task.status is TaskStatus.succeeded
    outcomes = state.executions.list_for_task(state.connection, task.id)
    assert tuple(item.outcome for item in outcomes) == ("ok", "ok")
    text = _text(state)
    assert MARKER not in text
    assert "gamma-record" not in text
    body = _outcome(state)
    assert body["status"] == "succeeded"
    assert body["authorizes_skill"] is False
    assert _evolution_rows(state) == 0
    state.close()


def test_grant_denial_does_not_authorize_a_skill(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    shutil.copy(FIXTURE, root / "records.jsonl")
    grant = _grant(state, root, ["read"])
    task = create_task(state, grant.id, "Summarize the records", now=NOW)
    script = _Script(
        (
            (
                '{"tool":"structured.summarize","arguments":'
                '{"path":"records.jsonl","classification":"capability_gap"}}'
            ),
        )
    )

    result = run_task(
        state,
        task.id,
        script,
        workspace_host(state, grant.id, tmp_path / "stage", NOW),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )

    assert result.status is TaskStatus.failed
    assert result.classification is FailureClassification.permission_denied
    assert result.authorizes_skill is False
    assert script.calls == 1
    body = _outcome(state)
    assert body["classification"] == "permission_denied"
    assert body["authorizes_skill"] is False
    assert MARKER not in _text(state)
    assert _evolution_rows(state) == 0
    state.close()


def test_restart_marks_a_running_task_interrupted(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    root = _workspace(tmp_path)
    grant = _grant(state, root, ["read"])
    task = create_task(state, grant.id, "Leave this running", now=NOW)
    begin_task(state, task.id, now=NOW)
    assert load_task(state, task.id).task.status is TaskStatus.running
    state.close()

    reopened = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    assert load_task(reopened, task.id).task.status is TaskStatus.interrupted
    reopened.close()


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _workspace(tmp_path: Path) -> Path:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    return root


def _grant(state: TrustedState, root: Path, actions: list[str]) -> PermissionGrant:
    return create_workspace_grant(
        state, root, SCOPE, actions, actor="operator", now=NOW
    )


def _text(state: TrustedState) -> str:
    rows = state.connection.execute(
        "SELECT outcome FROM executions UNION ALL SELECT evidence FROM audit_events"
    ).fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _outcome(state: TrustedState) -> dict[str, object]:
    row = state.connection.execute(
        """
        SELECT evidence FROM audit_events
        WHERE action = 'task.outcome'
        ORDER BY rowid DESC
        LIMIT 1
        """
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed


def _evolution_rows(state: TrustedState) -> int:
    row = state.connection.execute(
        """
        SELECT COUNT(*) FROM audit_events
        WHERE action LIKE 'evolution.%'
        """
    ).fetchone()
    table = state.connection.execute(
        "SELECT name FROM sqlite_master WHERE name = 'evolution_runs'"
    ).fetchone()
    assert row is not None
    assert table is None
    return int(row[0])
