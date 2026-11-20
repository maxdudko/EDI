"""The user task sends through the injected gateway and stops before the next call."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.agent.loop import LoopResult, OperatorCancel
from edi.application.runtime import (
    cancel_task,
    create_task,
    gateway_proposal,
    run_structured_task,
    run_task,
)
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.domain.models import FailureClassification, PermissionGrant, TaskStatus
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import (
    TASK_WALL_CLOCK,
    PriceSnapshot,
    price_from_mapping,
)
from edi.persistence.sqlite.store import transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURES = ROOT / "tests" / "fixtures" / "provider"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MODEL = "gpt-5.6-luna"


def test_deadline_stops_before_the_second_send(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    script = _Script([_timeout()])

    def clock() -> datetime:
        if script.sent:
            return NOW + TASK_WALL_CLOCK
        return NOW

    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=clock,
        price=_published(),
        transport=script,
    )
    assert script.sent == 1
    encoded = json.dumps(script.payloads)
    assert "beta-record" not in encoded
    assert "workspace.list" in encoded
    assert "structured.summarize" in encoded
    assert "records.jsonl" in encoded
    assert run.result.status is TaskStatus.budget_exceeded
    assert run.result.calls == 0
    assert run.result.authorizes_skill is False
    state.close()


def test_second_connection_keeps_cancelled(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    script = _Script(
        [
            _proposal("workspace.list", ""),
            _proposal("structured.summarize", "records.jsonl"),
        ]
    )
    task = create_task(state, grant.id, "List the records", now=NOW)
    host = _CancelHost(tmp_path, task.id)
    flag = OperatorCancel(observe=lambda: _cancelled(state, task.id))
    result = run_task(
        state,
        task.id,
        gateway_proposal(
            state,
            grant.id,
            "List the records",
            "records.jsonl",
            task.id,
            started_at=NOW,
            clock=lambda: NOW,
            cancel=flag,
            price=_published(),
            transport=script,
        ),
        host,
        flag,
        started_at=NOW,
        clock=lambda: NOW,
    )
    stored = state.tasks.get(state.connection, task.id)
    assert script.sent == 1
    assert host.staged is False
    assert result.status is TaskStatus.cancelled
    assert result.calls == 1
    assert stored.task.status is TaskStatus.cancelled
    outcome = _outcome(state, task.id)
    assert outcome["status"] == "cancelled"
    state.close()


def test_missing_price_does_not_send(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    script = _Script([_proposal("workspace.list", "")])
    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=lambda: NOW,
        price=None,
        transport=script,
    )
    assert script.sent == 0
    assert run.result.status is TaskStatus.budget_exceeded
    assert run.result.authorizes_skill is False
    state.close()


def test_shell_and_other_path_are_not_staged(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    shell = _run_proposal(state, grant.id, "shell", "records.jsonl")
    assert shell.host.listed is False
    assert shell.host.staged is False
    assert shell.script.sent == 1
    assert shell.result.classification is FailureClassification.permission_denied
    assert shell.result.status is TaskStatus.failed

    other = _run_proposal(state, grant.id, "structured.summarize", "other.jsonl")
    assert other.host.listed is False
    assert other.host.staged is False
    assert other.script.sent == 1
    assert other.result.classification is FailureClassification.planning_failure
    stage = state.state_dir / "stage"
    assert not stage.exists() or not any(stage.rglob("*"))
    state.close()


def test_unknown_usage_blocks_the_next_send(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    listed = json.dumps({"path": "", "schema_version": 1, "tool": "workspace.list"})
    script = _Script(
        [
            ProviderResponse(listed, model_id=MODEL),
            _proposal("structured.summarize", "records.jsonl"),
        ]
    )
    host = _Spy()
    task = create_task(state, grant.id, "Summarize the records", now=NOW)
    flag = OperatorCancel()
    result = run_task(
        state,
        task.id,
        gateway_proposal(
            state,
            grant.id,
            "Summarize the records",
            "records.jsonl",
            task.id,
            started_at=NOW,
            clock=lambda: NOW,
            cancel=flag,
            price=_published(),
            transport=script,
        ),
        host,
        flag,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert script.sent == 1
    assert host.staged is False
    assert result.status is TaskStatus.budget_exceeded
    assert result.authorizes_skill is False
    state.close()


class _Held:
    def __init__(self, result: LoopResult, host: _Spy, script: _Script) -> None:
        self.result = result
        self.host = host
        self.script = script


def _run_proposal(state: TrustedState, grant_id: str, tool: str, path: str) -> _Held:
    script = _Script([_proposal(tool, path)])
    host = _Spy()
    task = create_task(state, grant_id, "Summarize the records", now=NOW)
    flag = OperatorCancel()
    result = run_task(
        state,
        task.id,
        gateway_proposal(
            state,
            grant_id,
            "Summarize the records",
            "records.jsonl",
            task.id,
            started_at=NOW,
            clock=lambda: NOW,
            cancel=flag,
            price=_published(),
            transport=script,
        ),
        host,
        flag,
        started_at=NOW,
        clock=lambda: NOW,
    )
    return _Held(result, host, script)


class _Spy:
    def __init__(self) -> None:
        self.listed = False
        self.staged = False

    def list_names(self, relative: str) -> tuple[str, ...]:
        self.listed = True
        return ("records.jsonl",)

    def read_staged(self, relative: str) -> str:
        self.staged = True
        raise AssertionError("staged")


class _CancelHost:
    def __init__(self, root: Path, task_id: str) -> None:
        self._root = root
        self._task_id = task_id
        self.staged = False

    def list_names(self, relative: str) -> tuple[str, ...]:
        other = open_state(
            self._root / "state",
            self._root / "config",
            MIGRATIONS,
            now=NOW,
            reconcile=False,
        )
        try:
            cancel_task(other, self._task_id, now=NOW)
        finally:
            other.close()
        return ("records.jsonl",)

    def read_staged(self, relative: str) -> str:
        self.staged = True
        raise AssertionError("staged after cancel")


class _Script:
    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = responses
        self.payloads: list[Mapping[str, object]] = []

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        if not isinstance(secret, str) or not self._responses:
            raise AssertionError("transport was called again")
        return self._responses.pop(0)

    @property
    def sent(self) -> int:
        return len(self.payloads)


def _proposal(tool: str, path: str) -> ProviderResponse:
    body = json.dumps(
        {"path": path, "schema_version": 1, "status": "succeeded", "tool": tool}
    )
    return ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4)


def _timeout() -> ProviderResponse:
    return ProviderResponse("", timed_out=True, model_id=MODEL)


def _cancelled(state: TrustedState, task_id: str) -> bool:
    return (
        state.tasks.get(state.connection, task_id).task.status is TaskStatus.cancelled
    )


def _outcome(state: TrustedState, task_id: str) -> dict[str, object]:
    for event in reversed(state.audit.ordered_for_task(state.connection, task_id)):
        if event.action == "task.outcome":
            parsed = json.loads(event.evidence)
            assert isinstance(parsed, dict)
            return parsed
    raise AssertionError("missing outcome")


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, "local-provider-fixture")
    return state


def _grant(state: TrustedState) -> PermissionGrant:
    grant = PermissionGrant(
        schema_version=1,
        id=str(uuid4()),
        subject=state.identity.id,
        resource_scope="workspace/logs",
        actions=["read", "stage_input"],
        expires_at=None,
        revoked_at=None,
    )
    with transaction(state.connection):
        state.permissions.insert(
            state.connection, grant, edi_instance_id=state.identity.id
        )
    return grant


def _published() -> PriceSnapshot:
    value = json.loads((FIXTURES / "gpt_5_6_luna.json").read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price
