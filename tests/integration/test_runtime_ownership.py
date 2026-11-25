"""Live task ownership, per-send audit, and stop reasons through the real task path."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.application.inspection import inspect_task
from edi.application.runtime import run_structured_task
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, load_task, open_state
from edi.application.workspace import create_workspace_grant, revoke_workspace_grant
from edi.domain.models import PermissionGrant, TaskStatus
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import PriceSnapshot, price_from_mapping
from edi.persistence.sqlite.repositories import reconcile_tasks
from edi.persistence.sqlite.store import PersistenceError, transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
RECORDS = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
PRICE = ROOT / "tests" / "fixtures" / "provider" / "gpt_5_6_luna.json"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MARKER = "local-provider-fixture"
MODEL = "gpt-5.6-luna"
SUMMARIZE = json.dumps(
    {"schema_version": 1, "tool": "structured.summarize", "path": "records.jsonl"}
)


def test_reopening_state_mid_run_does_not_take_the_live_task(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input", "commit_output"))

    def show() -> None:
        other = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
        other.close()

    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=_price(),
        transport=_Script([_ok()], before=show),
        output="summary.json",
    )
    assert run.result.status is TaskStatus.succeeded
    assert run.output_path == "summary.json"
    actions = _actions(state, run.task_id)
    assert "task.interrupted" not in actions
    assert actions[-1] == "task.outcome"
    state.close()


def test_a_row_taken_by_recovery_stops_the_loop_without_output(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input", "commit_output"))

    def recover() -> None:
        with transaction(state.connection):
            reconcile_tasks(state.connection, now=NOW)

    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=_price(),
        transport=_Script([_ok()], before=recover),
        output="summary.json",
    )
    assert load_task(state, run.task_id).task.status is TaskStatus.interrupted
    assert run.output_path is None
    assert not (tmp_path / "workspace" / "logs" / "summary.json").exists()
    actions = _actions(state, run.task_id)
    assert "workspace.commit" not in actions
    assert "task.step" not in actions
    outcome = _evidence(state, run.task_id, "task.outcome")
    assert outcome["status"] == "interrupted"
    assert outcome["authorizes_skill"] is False
    state.close()


def test_rate_limit_storm_audits_every_send_and_the_stop(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input"))
    script = _Script([ProviderResponse("", status_code=429) for _ in range(9)])
    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=_price(),
        transport=script,
    )
    assert run.result.status is TaskStatus.budget_exceeded
    assert script.calls == 8
    calls = _all_evidence(state, run.task_id, "model.call")
    assert len(calls) == script.calls
    assert {call["outcome"] for call in calls} == {"rate_limited"}
    assert [call["retry_count"] for call in calls] == list(range(8))
    assert all(call["estimated_usd"] != "0" for call in calls)
    stopped = _evidence(state, run.task_id, "model.stopped")
    assert stopped == {"reason": "over_cap", "sends": 8}
    trace = inspect_task(state, run.task_id)
    assert trace.denial_reason == "over_cap"
    assert len(trace.model_calls) == 8
    state.close()


def test_a_transport_exception_closes_the_task_with_unknown_usage(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input"))
    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=_price(),
        transport=_Raising(),
    )
    assert run.result.status is TaskStatus.failed
    stored = load_task(state, run.task_id)
    assert stored.task.status is TaskStatus.failed
    call = _evidence(state, run.task_id, "model.call")
    assert call["outcome"] == "transport_error"
    assert call["usage_status"] == "unknown"
    assert call["estimated_usd"] != "0"
    outcome = _evidence(state, run.task_id, "task.outcome")
    assert outcome["classification"] == "environment_failure"
    state.close()


def test_a_missing_transport_names_the_stop_reason(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input"))
    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=_price(),
    )
    assert run.result.status is TaskStatus.budget_exceeded
    assert _actions(state, run.task_id).count("model.call") == 0
    assert inspect_task(state, run.task_id).denial_reason == "missing_transport"
    state.close()


def test_grant_and_revoke_are_audited_once(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read", "stage_input"))
    revoke_workspace_grant(state, grant.id, now=NOW)
    with pytest.raises(PersistenceError):
        revoke_workspace_grant(state, grant.id, now=NOW)
    rows = state.connection.execute(
        "SELECT actor, action, target, evidence FROM audit_events "
        "WHERE target = ? ORDER BY rowid",
        (grant.id,),
    ).fetchall()
    assert [(row[0], row[1]) for row in rows] == [
        ("operator", "workspace.grant"),
        ("operator", "workspace.revoke"),
    ]
    assert json.loads(rows[0][3]) == {
        "actions": "read,stage_input",
        "scope": "workspace/logs",
    }
    state.close()


def test_a_killed_process_is_recovered_only_after_it_dies(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, tmp_path, ("read",))
    state.close()
    child = subprocess.Popen(
        [sys.executable, "-c", _CHILD, str(tmp_path), grant.id, str(MIGRATIONS)],
        stdout=subprocess.PIPE,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        assert child.stdout is not None
        task_id = child.stdout.readline().strip()
        assert task_id != ""
        alive = _open(tmp_path)
        assert load_task(alive, task_id).task.status is TaskStatus.running
        alive.close()
    finally:
        child.send_signal(signal.SIGKILL)
        child.wait(timeout=10)
    reopened = _open(tmp_path)
    assert load_task(reopened, task_id).task.status is TaskStatus.interrupted
    assert "task.interrupted" in _actions(reopened, task_id)
    reopened.close()


_CHILD = textwrap.dedent(
    """
    import sys, time
    from datetime import UTC, datetime
    from pathlib import Path
    from uuid import uuid4
    from edi.application.lease import TaskLease
    from edi.application.runtime import begin_task, create_task
    from edi.application.state import open_state

    root, grant_id, migrations = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    now = datetime.now(UTC)
    state = open_state(root / "state", root / "config", migrations, now=now)
    task_id = str(uuid4())
    lease = TaskLease(state.state_dir, task_id).acquire()
    create_task(state, grant_id, "Killed mid-run", now=now, task_id=task_id)
    begin_task(state, task_id, now=now)
    print(task_id, flush=True)
    time.sleep(120)
    """
)


class _Script:
    def __init__(
        self,
        responses: list[ProviderResponse],
        before: Callable[[], None] | None = None,
    ) -> None:
        self._responses = responses
        self._before = before
        self.calls = 0

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.calls += 1
        if self._before is not None:
            self._before()
        if not self._responses:
            raise AssertionError("transport was called again")
        return self._responses.pop(0)


class _Raising:
    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        raise ConnectionResetError("connection dropped")


def _ok() -> ProviderResponse:
    return ProviderResponse(SUMMARIZE, model_id=MODEL, input_tokens=8, output_tokens=4)


def _actions(state: TrustedState, task_id: str) -> list[str]:
    return [e.action for e in state.audit.ordered_for_task(state.connection, task_id)]


def _all_evidence(
    state: TrustedState, task_id: str, action: str
) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for event in state.audit.ordered_for_task(state.connection, task_id):
        if event.action == action:
            value = json.loads(event.evidence)
            assert isinstance(value, dict)
            found.append(value)
    return found


def _evidence(state: TrustedState, task_id: str, action: str) -> dict[str, object]:
    found = _all_evidence(state, task_id, action)
    assert found, action
    return found[-1]


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, MARKER)
    return state


def _grant(
    state: TrustedState, tmp_path: Path, actions: tuple[str, ...]
) -> PermissionGrant:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True, exist_ok=True)
    if not (root / "records.jsonl").exists():
        (root / "records.jsonl").write_bytes(RECORDS.read_bytes())
    return create_workspace_grant(
        state, root, "workspace/logs", actions, actor="operator", now=NOW
    )


def _price() -> PriceSnapshot:
    value = json.loads(PRICE.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price
