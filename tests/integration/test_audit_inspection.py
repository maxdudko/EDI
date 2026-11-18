"""Inspection reads a task trace and does not change it."""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from edi.agent.loop import OperatorCancel
from edi.application.inspection import inspect_task, list_events, list_tasks
from edi.application.model_gateway import call_model
from edi.application.runtime import create_task, run_task, workspace_host
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, load_task, open_state
from edi.application.workspace import create_workspace_grant
from edi.audit.trace import render_trace
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, FailureClassification
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import (
    BudgetScope,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    price_from_mapping,
)
from edi.persistence.sqlite.store import PersistenceError, transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURES = ROOT / "tests" / "fixtures" / "provider"
RECORDS = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MARKER = "local-provider-fixture"
SCOPE = "workspace/logs"
MODEL = "gpt-5.6-luna"


class _Script:
    def __init__(self, steps: tuple[str, ...]) -> None:
        self.steps = steps

    def propose(self, step: int) -> str:
        return self.steps[step]


class _Transport:
    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        assert secret == MARKER
        assert MARKER not in json.dumps(payload)
        body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
        return ProviderResponse(body, model_id=MODEL)


def test_payload_key_is_refused_before_insert(tmp_path: Path) -> None:
    state = _open(tmp_path)
    before = _counts(state)
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="task.step",
        target=state.identity.id,
        event_time=NOW,
        task_id=None,
        evidence=canonical_bytes({"body": "beta-record"}).decode("utf-8"),
    )
    with (
        pytest.raises(PersistenceError, match="payload") as caught,
        transaction(state.connection),
    ):
        state.audit.append(state.connection, event)
    assert "beta-record" not in str(caught.value)
    assert _counts(state) == before
    state.close()


def test_inspected_trace_keeps_unknown_usage_and_the_denial(tmp_path: Path) -> None:
    state = _open(tmp_path)
    install_secret(tmp_path / "state", MARKER)
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    grant = create_workspace_grant(
        state, root, SCOPE, ["read"], actor="operator", now=NOW
    )
    task = create_task(state, grant.id, f"Summarize {MARKER}", now=NOW)
    run_task(
        state,
        task.id,
        _Script(
            (
                '{"tool":"workspace.list","arguments":{}}',
                '{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}',
            )
        ),
        workspace_host(state, grant.id, tmp_path / "stage", NOW, task.id),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )
    call_model(
        state,
        Ledger(BudgetScope.task),
        grant.id,
        "status",
        (),
        _price(),
        TokenCeiling(8, 4),
        _Transport(),
        now=NOW,
        started_at=NOW,
        step=0,
        task_id=task.id,
    )

    before = _counts(state)
    status = load_task(state, task.id).task.status
    trace = inspect_task(state, task.id)
    rendered = render_trace(trace)

    assert trace.status == "failed"
    assert trace.classification == FailureClassification.permission_denied.value
    assert trace.authorizes_skill is False
    assert trace.denial_reason == "operation_denied"
    assert tuple(step.tool for step in trace.steps) == (
        "workspace.list",
        "structured.summarize",
    )
    assert trace.steps[1].decision == "denied"
    assert trace.model_calls[0].provider == "openai"
    assert trace.model_calls[0].model_id == MODEL
    assert trace.model_calls[0].usage_status == "unknown"
    assert trace.model_calls[0].estimated_usd != "0"
    assert "[redacted]" in trace.request
    assert MARKER not in rendered
    assert "beta-record" not in rendered
    assert "gamma-record" not in rendered
    executions = state.executions.list_for_task(state.connection, task.id)
    assert tuple(item.duration_ms for item in executions) == (0, 0)
    assert all(item.cost_usd is None for item in executions)

    again = inspect_task(state, task.id)
    assert again.status == trace.status
    assert load_task(state, task.id).task.status is status
    assert _counts(state) == before
    first = list_events(state, task.id, limit=2)
    assert len(first.events) == 2
    assert first.next_cursor == first.events[-1].event_id
    second = list_events(state, task.id, limit=2, after=first.next_cursor)
    assert second.events[0].event_id != first.events[0].event_id
    assert _counts(state) == before
    state.close()


def test_task_pages_do_not_overlap_or_change_status(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    grant = create_workspace_grant(
        state, root, SCOPE, ["read"], actor="operator", now=NOW
    )
    created = tuple(
        create_task(state, grant.id, f"Task {index}", now=NOW) for index in range(3)
    )
    before = _counts(state)
    status = load_task(state, created[0].id).task.status
    first = list_tasks(state, limit=2)
    assert first.next_cursor == created[1].id
    second = list_tasks(state, limit=2, after=first.next_cursor)
    seen = tuple(item.task_id for item in first.tasks + second.tasks)
    assert seen == tuple(item.id for item in created)
    assert second.next_cursor is None
    assert load_task(state, created[0].id).task.status is status
    assert _counts(state) == before
    with pytest.raises(PersistenceError, match="cursor"):
        list_tasks(state, after=str(uuid4()))
    with pytest.raises(PersistenceError, match="page limit"):
        list_tasks(state, limit=0)
    state.close()


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _counts(state: TrustedState) -> tuple[int, int, int]:
    row = state.connection.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM tasks),
            (SELECT COUNT(*) FROM executions),
            (SELECT COUNT(*) FROM audit_events)
        """
    ).fetchone()
    assert row is not None
    return (int(row[0]), int(row[1]), int(row[2]))


def _price() -> PriceSnapshot:
    value = json.loads((FIXTURES / "gpt_5_6_luna.json").read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price
