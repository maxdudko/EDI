"""Task runtime. The application records steps and does not accept a model stop."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from edi.agent.loop import LoopResult, OperatorCancel, ProposalSource, run_loop
from edi.agent.tools import Observation, ToolHost
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState, set_task_status
from edi.application.workspace import list_workspace, stage_workspace
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, Execution, Task, TaskStatus
from edi.persistence.sqlite.repositories import StoredTask
from edi.persistence.sqlite.store import PersistenceError, transaction


def create_task(
    state: TrustedState, grant_id: str, request: str, *, now: datetime
) -> Task:
    """Insert a created task for a grant that already exists."""
    stored = state.permissions.get(state.connection, grant_id)
    if stored.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    task = Task(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        request=request,
        status=TaskStatus.created,
        workspace_grant_id=grant_id,
        created_at=now,
    )
    evidence = {"status": TaskStatus.created.value}
    with transaction(state.connection):
        state.tasks.insert(state.connection, task)
        state.audit.append(
            state.connection,
            _event(state, "task.created", "application", task.id, now, evidence),
            secret=stored_secret(state.state_dir),
        )
    return task


def begin_task(state: TrustedState, task_id: str, *, now: datetime) -> StoredTask:
    """Move a created task to running and leave it there."""
    current = state.tasks.get(state.connection, task_id)
    if current.task.status is not TaskStatus.created:
        raise PersistenceError("task is not open")
    return set_task_status(state, task_id, TaskStatus.running, "application", now=now)


def workspace_host(
    state: TrustedState,
    grant_id: str,
    stage_root: Path,
    now: datetime,
    task_id: str | None = None,
) -> ToolHost:
    """Bind the two registered tools to the live workspace grant."""
    return _WorkspaceHost(state, grant_id, stage_root, now, task_id)


@dataclass(frozen=True)
class StructuredRun:
    """The task id and the host result of one structured-data run."""

    task_id: str
    result: LoopResult


class _StructuredProposal:
    """Host proposals for one file. The model does not choose the tool."""

    def __init__(self, relative: str) -> None:
        self._steps = (
            '{"tool":"workspace.list","arguments":{}}',
            json.dumps(
                {"tool": "structured.summarize", "arguments": {"path": relative}}
            ),
        )

    def propose(self, step: int) -> str:
        return self._steps[step]


def run_structured_task(
    state: TrustedState,
    grant_id: str,
    request: str,
    relative: str,
    *,
    cancel: bool,
    now: datetime,
) -> StructuredRun:
    """Run list and summarize for one relative file, or stop when cancelled."""
    task = create_task(state, grant_id, request, now=now)
    result = run_task(
        state,
        task.id,
        _StructuredProposal(relative),
        workspace_host(
            state, grant_id, state.state_dir / "stage" / task.id, now, task.id
        ),
        OperatorCancel(requested=cancel),
        started_at=now,
        clock=lambda: now,
    )
    return StructuredRun(task.id, result)


def cancel_task(state: TrustedState, task_id: str, *, now: datetime) -> StoredTask:
    """Cancel a created task. Interrupted and finished tasks keep their status."""
    current = state.tasks.get(state.connection, task_id)
    if current.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    if current.task.status is TaskStatus.created:
        begin_task(state, task_id, now=now)
        return set_task_status(
            state, task_id, TaskStatus.cancelled, "operator", now=now
        )
    if current.task.status is TaskStatus.running:
        return set_task_status(
            state, task_id, TaskStatus.cancelled, "operator", now=now
        )
    return current


def run_task(
    state: TrustedState,
    task_id: str,
    source: ProposalSource,
    host: ToolHost,
    cancel: OperatorCancel,
    *,
    started_at: datetime,
    clock: Callable[[], datetime],
) -> LoopResult:
    """Run until the host stops, then store the outcome. No evolution row is written."""
    begin_task(state, task_id, now=clock())

    def record(step: int, observation: Observation, duration_ms: int) -> None:
        execution = Execution(
            schema_version=1,
            id=str(uuid4()),
            task_id=task_id,
            step=step,
            tool_digest=observation.digest,
            outcome=observation.code,
            duration_ms=duration_ms,
        )
        evidence: dict[str, str | int] = {
            "decision": observation.code,
            "duration_ms": duration_ms,
            "tool": observation.tool,
        }
        with transaction(state.connection):
            state.executions.insert(state.connection, execution)
            state.audit.append(
                state.connection,
                _event(state, "task.step", "application", task_id, clock(), evidence),
                secret=stored_secret(state.state_dir),
            )

    result = run_loop(source, host, cancel, record, started_at=started_at, clock=clock)
    _finish(state, task_id, result, clock())
    return result


def _finish(
    state: TrustedState, task_id: str, result: LoopResult, now: datetime
) -> None:
    if result.status is TaskStatus.cancelled:
        set_task_status(state, task_id, result.status, "operator", now=now)
    elif result.status is not TaskStatus.running:
        set_task_status(state, task_id, result.status, "application", now=now)
    classification = "none"
    if result.classification is not None:
        classification = result.classification.value
    evidence: dict[str, str | bool] = {
        "authorizes_skill": result.authorizes_skill,
        "classification": classification,
        "status": result.status.value,
    }
    with transaction(state.connection):
        state.audit.append(
            state.connection,
            _event(state, "task.outcome", "application", task_id, now, evidence),
            secret=stored_secret(state.state_dir),
        )


class _WorkspaceHost:
    def __init__(
        self,
        state: TrustedState,
        grant_id: str,
        stage_root: Path,
        now: datetime,
        task_id: str | None,
    ) -> None:
        self._state = state
        self._grant_id = grant_id
        self._stage_root = stage_root
        self._now = now
        self._task_id = task_id
        self._count = 0

    def list_names(self, relative: str) -> tuple[str, ...]:
        return list_workspace(
            self._state,
            self._grant_id,
            relative,
            now=self._now,
            task_id=self._task_id,
        )

    def read_staged(self, relative: str) -> str:
        self._count += 1
        dest = self._stage_root / str(self._count)
        dest.mkdir(parents=True)
        stage_workspace(
            self._state,
            self._grant_id,
            [relative],
            dest,
            now=self._now,
            task_id=self._task_id,
        )
        target = dest / relative
        if ".." in Path(relative).parts or not target.is_relative_to(dest):
            raise OSError("staged path left the stage directory")
        return target.read_text(encoding="utf-8")


def _event(
    state: TrustedState,
    action: str,
    actor: str,
    target: str,
    when: datetime,
    evidence: Mapping[str, str | bool | int],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor=_actor(actor),
        action=action,
        target=target,
        event_time=when,
        task_id=target,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


AuditActor = Literal["application", "operator", "evaluator", "host_recovery"]
_ACTORS = frozenset({"application", "operator", "evaluator", "host_recovery"})


def _actor(value: str) -> AuditActor:
    if value not in _ACTORS:
        raise PersistenceError("audit actor is not recognized")
    return cast(AuditActor, value)
