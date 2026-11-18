"""Task runtime. The application records steps and does not accept a model stop."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from edi.agent.loop import (
    LoopHalt,
    LoopResult,
    OperatorCancel,
    ProposalSource,
    run_loop,
)
from edi.agent.tools import Observation, ToolHost
from edi.application.model_gateway import failure_for, propose_for_task
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState, set_task_status
from edi.application.workspace import list_workspace, stage_workspace
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, Execution, Task, TaskStatus
from edi.model_gateway.adapter import (
    ModelError,
    ProviderTransport,
    RefusingTransport,
    SendStopped,
)
from edi.model_gateway.budget import (
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
)
from edi.persistence.sqlite.repositories import StoredTask
from edi.persistence.sqlite.store import PersistenceError, transaction

# One proposal reservation. The frozen task caps stay in the ledger.
_PROPOSAL_CEILING = TokenCeiling(2_000, 200)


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


class _GatewayProposal:
    """One injected proposal per step. File bytes stay out of the prompt."""

    def __init__(
        self,
        state: TrustedState,
        ledger: Ledger,
        grant_id: str,
        request: str,
        relative: str,
        price: PriceSnapshot | None,
        ceiling: TokenCeiling,
        transport: ProviderTransport,
        started_at: datetime,
        clock: Callable[[], datetime],
        cancel: OperatorCancel,
        task_id: str,
    ) -> None:
        self._state = state
        self._ledger = ledger
        self._grant_id = grant_id
        self._request = request
        self._relative = relative
        self._price = price
        self._ceiling = ceiling
        self._transport = transport
        self._started_at = started_at
        self._clock = clock
        self._cancel = cancel
        self._task_id = task_id

    def propose(self, step: int) -> str:
        try:
            result = propose_for_task(
                self._state,
                self._ledger,
                self._grant_id,
                self._request,
                self._price,
                self._ceiling,
                self._transport,
                now=self._clock(),
                started_at=self._started_at,
                step=step,
                clock=self._clock,
                halt=self._cancel.stopped,
                task_id=self._task_id,
            )
        except SendStopped:
            raise LoopHalt(TaskStatus.cancelled) from None
        except BudgetStop:
            raise LoopHalt(TaskStatus.budget_exceeded) from None
        except ModelError as exc:
            raise LoopHalt(TaskStatus.failed, failure_for(exc.kind), False) from None
        tool = result.parsed["tool"]
        path = result.parsed["path"]
        if not isinstance(tool, str) or not isinstance(path, str):
            raise LoopHalt(TaskStatus.failed, failure_for("schema_invalid"), False)
        return _proposal_text(tool, path, self._relative)


def default_transport() -> ProviderTransport:
    """The transport used when the caller does not inject one."""
    return RefusingTransport()


def gateway_proposal(
    state: TrustedState,
    grant_id: str,
    request: str,
    relative: str,
    task_id: str,
    *,
    started_at: datetime,
    clock: Callable[[], datetime],
    cancel: OperatorCancel,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None = None,
    transport: ProviderTransport | None = None,
    ledger: Ledger | None = None,
) -> ProposalSource:
    """Build the proposal source for one task. The same ledger is reused."""
    return _GatewayProposal(
        state,
        Ledger(BudgetScope.task) if ledger is None else ledger,
        grant_id,
        request,
        relative,
        price,
        _PROPOSAL_CEILING if ceiling is None else ceiling,
        default_transport() if transport is None else transport,
        started_at,
        clock,
        cancel,
        task_id,
    )


def run_structured_task(
    state: TrustedState,
    grant_id: str,
    request: str,
    relative: str,
    *,
    cancel: bool,
    now: datetime,
    clock: Callable[[], datetime] | None = None,
    price: PriceSnapshot | None = None,
    ceiling: TokenCeiling | None = None,
    transport: ProviderTransport | None = None,
) -> StructuredRun:
    """Run one granted file through the injected gateway."""
    moment = _live_clock if clock is None else clock
    task = create_task(state, grant_id, request, now=now)
    flag = OperatorCancel(
        requested=cancel, observe=lambda: _row_cancelled(state, task.id)
    )
    source = gateway_proposal(
        state,
        grant_id,
        request,
        relative,
        task.id,
        started_at=now,
        clock=moment,
        cancel=flag,
        price=price,
        ceiling=ceiling,
        transport=transport,
    )
    result = run_task(
        state,
        task.id,
        source,
        workspace_host(
            state, grant_id, state.state_dir / "stage" / task.id, now, task.id
        ),
        flag,
        started_at=now,
        clock=moment,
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
    current = state.tasks.get(state.connection, task_id).task.status
    status = result.status
    classification = "none"
    authorizes = result.authorizes_skill
    if result.classification is not None:
        classification = result.classification.value
    if current is TaskStatus.cancelled:
        status = TaskStatus.cancelled
        classification = "none"
        authorizes = False
    elif status is not TaskStatus.running:
        actor = "operator" if status is TaskStatus.cancelled else "application"
        try:
            set_task_status(state, task_id, status, actor, now=now)
        except PersistenceError:
            latest = state.tasks.get(state.connection, task_id).task.status
            if latest is not TaskStatus.cancelled:
                raise
            status = TaskStatus.cancelled
            classification = "none"
            authorizes = False
    evidence: dict[str, str | bool] = {
        "authorizes_skill": authorizes,
        "classification": classification,
        "status": status.value,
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


def _proposal_text(tool: str, path: str, allowed: str) -> str:
    if tool == "structured.summarize":
        if path != allowed:
            return json.dumps({"tool": tool, "arguments": {}})
        return json.dumps({"tool": tool, "arguments": {"path": path}})
    if tool == "workspace.list":
        return json.dumps({"tool": tool, "arguments": {}})
    arguments: dict[str, object] = {}
    if path != "":
        arguments["path"] = path
    return json.dumps({"tool": tool, "arguments": arguments})


def _row_cancelled(state: TrustedState, task_id: str) -> bool:
    stored = state.tasks.get(state.connection, task_id)
    return stored.task.status is TaskStatus.cancelled


def _live_clock() -> datetime:
    return datetime.now(UTC)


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
