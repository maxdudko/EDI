"""Host model calls. The application records the receipt and does not keep the payload."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from edi.application.secrets import stored_secret
from edi.application.state import TrustedState, set_task_status
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, FailureClassification, TaskStatus
from edi.model_gateway.adapter import (
    Excerpt,
    ModelError,
    ModelReceipt,
    ModelResult,
    ProviderTransport,
    generate,
    propose_tool,
)
from edi.model_gateway.budget import BudgetStop, Ledger, PriceSnapshot, TokenCeiling
from edi.model_gateway.smoke import redact
from edi.persistence.sqlite.store import PersistenceError, transaction


def call_model(
    state: TrustedState,
    ledger: Ledger,
    grant_id: str,
    request: str,
    excerpts: Sequence[Excerpt],
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    task_id: str | None = None,
) -> ModelResult:
    """Load the live grant, call the gateway, and store a redacted receipt."""
    stored = state.permissions.get(state.connection, grant_id)
    if stored.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    secret = stored_secret(state.state_dir) or ""
    attempts = _Attempts(state, grant_id, now, secret, task_id)
    try:
        return generate(
            ledger,
            price,
            ceiling,
            request,
            excerpts,
            stored.grant,
            secret,
            transport,
            now=now,
            started_at=started_at,
            step=step,
            observe=attempts.record,
        )
    except ModelError as exc:
        attempts.ensure(exc.receipt)
        raise
    except BudgetStop as exc:
        attempts.stopped(exc.reason)
        raise


def propose_for_task(
    state: TrustedState,
    ledger: Ledger,
    grant_id: str,
    request: str,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
    task_id: str | None = None,
) -> ModelResult:
    """Ask the gateway for one proposal and store the redacted receipt."""
    stored = state.permissions.get(state.connection, grant_id)
    if stored.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    secret = stored_secret(state.state_dir) or ""
    attempts = _Attempts(state, grant_id, now, secret, task_id)
    try:
        return propose_tool(
            ledger,
            price,
            ceiling,
            request,
            secret,
            transport,
            now=now,
            started_at=started_at,
            step=step,
            clock=clock,
            halt=halt,
            observe=attempts.record,
        )
    except ModelError as exc:
        attempts.ensure(exc.receipt)
        raise
    except BudgetStop as exc:
        attempts.stopped(exc.reason)
        raise


class _Attempts:
    """Audit each provider send once, and the reason a send was refused."""

    def __init__(
        self,
        state: TrustedState,
        grant_id: str,
        now: datetime,
        secret: str,
        task_id: str | None,
    ) -> None:
        self._state = state
        self._grant_id = grant_id
        self._now = now
        self._secret = secret
        self._task_id = task_id
        self._seen: list[ModelReceipt] = []

    def record(self, receipt: ModelReceipt) -> None:
        _audit(
            self._state, self._grant_id, receipt, self._now, self._secret, self._task_id
        )
        self._seen.append(receipt)

    def ensure(self, receipt: ModelReceipt) -> None:
        """A disclosure refusal is raised before any send and has no receipt yet."""
        if not any(seen is receipt for seen in self._seen):
            self.record(receipt)

    def stopped(self, reason: str) -> None:
        event = AuditEvent(
            schema_version=1,
            id=str(uuid4()),
            edi_instance_id=self._state.identity.id,
            actor="application",
            action="model.stopped",
            target=self._grant_id,
            event_time=self._now,
            task_id=self._task_id,
            evidence=canonical_bytes(
                {"reason": redact(reason, self._secret), "sends": len(self._seen)}
            ).decode("utf-8"),
        )
        with transaction(self._state.connection):
            self._state.audit.append(
                self._state.connection,
                event,
                secret=stored_secret(self._state.state_dir),
            )


@dataclass(frozen=True)
class ModelStep:
    """The task status after one host model step. An ok call stays running."""

    status: TaskStatus
    outcome: str
    classification: str
    usage_status: str


def record_model_step(
    state: TrustedState,
    ledger: Ledger,
    grant_id: str,
    task_id: str,
    request: str,
    excerpts: Sequence[Excerpt],
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
) -> ModelStep:
    """Call the gateway once and close the task when the host must stop."""
    current = state.tasks.get(state.connection, task_id)
    if current.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    if current.task.status is not TaskStatus.running:
        raise PersistenceError("task is not running")
    try:
        result = call_model(
            state,
            ledger,
            grant_id,
            request,
            excerpts,
            price,
            ceiling,
            transport,
            now=now,
            started_at=started_at,
            step=step,
            task_id=task_id,
        )
    except BudgetStop as exc:
        _close(state, task_id, TaskStatus.budget_exceeded, "none", now)
        return ModelStep(TaskStatus.budget_exceeded, exc.reason, "none", "")
    except ModelError as exc:
        classification = failure_for(exc.kind)
        _close(state, task_id, TaskStatus.failed, classification.value, now)
        return ModelStep(
            TaskStatus.failed, exc.kind, classification.value, exc.receipt.usage_status
        )
    return ModelStep(
        TaskStatus.running,
        result.receipt.outcome,
        "none",
        result.receipt.usage_status,
    )


def failure_for(kind: str) -> FailureClassification:
    """Map a model failure. The model text does not choose the class."""
    if kind == "disclosure_denied":
        return FailureClassification.permission_denied
    return FailureClassification.environment_failure


def _close(
    state: TrustedState,
    task_id: str,
    status: TaskStatus,
    classification: str,
    now: datetime,
) -> None:
    set_task_status(state, task_id, status, "application", now=now)
    evidence: dict[str, str | bool] = {
        "authorizes_skill": False,
        "classification": classification,
        "status": status.value,
    }
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="task.outcome",
        target=task_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )


def _audit(
    state: TrustedState,
    grant_id: str,
    receipt: ModelReceipt,
    now: datetime,
    secret: str,
    task_id: str | None,
) -> None:
    evidence: dict[str, str | int] = {
        "estimated_usd": redact(receipt.estimated_usd, secret),
        "input_tokens": receipt.input_tokens,
        "model_id": redact(receipt.model_id, secret),
        "outcome": receipt.outcome,
        "output_tokens": receipt.output_tokens,
        "payload_digest": receipt.payload_digest,
        "provider": redact(receipt.provider, secret),
        "retry_count": receipt.retry_count,
        "usage_status": receipt.usage_status,
    }
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="model.call",
        target=grant_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )
