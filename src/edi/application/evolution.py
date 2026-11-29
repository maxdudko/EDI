"""Open a pinned evolution run and record experiment consent.

This module does not call a model, seal a candidate, or move the active pointer.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from uuid import uuid4

from edi.application.gap import assess_gap
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import (
    AuditEvent,
    EvolutionRunState,
    ImprovementProposal,
    TaskStatus,
)
from edi.domain.transitions import transition_evolution_run
from edi.evaluation.contracts import w1_contract
from edi.evaluation.protocol import (
    EVOLUTION_CONCURRENT,
    EVOLUTION_WALL_CLOCK_SECONDS,
    frozen_evolution_budget,
)
from edi.evolution.proposal import (
    build_evolution_proposal,
    permission_digest,
    proposal_digest,
    protocol_target_digest,
)
from edi.model_gateway.budget import BudgetScope, Ledger
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    StoredEvolutionRun,
    StoredExperimentApproval,
)
from edi.persistence.sqlite.store import PersistenceError, transaction

_EXPECTED: Literal["generate-skill"] = "generate-skill"
_CANCELLABLE = frozenset(
    {
        EvolutionRunState.awaiting_experiment_approval.value,
        EvolutionRunState.generating.value,
        EvolutionRunState.candidate_ready.value,
        EvolutionRunState.evaluating.value,
        EvolutionRunState.awaiting_promotion_approval.value,
    }
)


@dataclass(frozen=True)
class ExperimentReview:
    """Operator display. The values are the pins stored on the run."""

    run_id: str
    state: str
    baseline: str
    budget_usd: str
    budget_calls: int
    budget_steps: int
    wall_clock_seconds: int
    attempts: int
    workspace_scope: str
    workspace_actions: tuple[str, ...]
    expected_action: Literal["generate-skill"]
    network: Literal["none"]
    deadline: datetime
    model_ref: str
    protocol_digest: str
    proposal_digest: str
    permission_digest: str


def open_evolution_run(
    state: TrustedState,
    proposal: ImprovementProposal,
    *,
    now: datetime,
) -> StoredEvolutionRun:
    """Pin one run from a stored gap proposal. No model request is made."""
    stored = state.tasks.get(state.connection, proposal.task_id)
    if stored.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    if stored.task.status is not TaskStatus.failed:
        raise PersistenceError("task did not fail")
    _match_stored_proposal(state, proposal)
    grant = state.permissions.get(state.connection, stored.task.workspace_grant_id)
    if grant.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    scoped = build_evolution_proposal(proposal, list(grant.grant.actions))
    if list(scoped.workspace_actions) != sorted(set(grant.grant.actions)):
        raise PersistenceError("proposal workspace is wider than the grant")
    body = canonical_bytes(scoped.model_dump(mode="json")).decode("utf-8")
    budget = canonical_bytes(frozen_evolution_budget().model_dump(mode="json")).decode(
        "utf-8"
    )
    run = StoredEvolutionRun(
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        task_id=proposal.task_id,
        classification=scoped.classification.value,
        baseline=scoped.baseline,
        proposal_digest=proposal_digest(scoped),
        evidence_digest=scoped.evidence_digest,
        protocol_digest=protocol_target_digest(),
        model_ref=state.instances.model_ref(state.connection),
        workspace_grant_id=grant.grant.id,
        permission_digest=permission_digest(scoped),
        proposal=body,
        budget=budget,
        deadline=now + timedelta(seconds=EVOLUTION_WALL_CLOCK_SECONDS),
        state=EvolutionRunState.proposed.value,
        created_at=now,
    )
    repository = EvolutionRepository()
    with transaction(state.connection):
        if (
            repository.count_open(state.connection, state.identity.id)
            >= EVOLUTION_CONCURRENT
        ):
            raise PersistenceError("evolution run is already open")
        repository.insert_run(state.connection, run)
        target = transition_evolution_run(
            EvolutionRunState.proposed,
            EvolutionRunState.awaiting_experiment_approval,
            "application",
        )
        repository.update_state(
            state.connection,
            run.id,
            EvolutionRunState.proposed.value,
            target.value,
        )
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.opened",
                "application",
                run.id,
                proposal.task_id,
                now,
                {
                    "baseline": run.baseline,
                    "deadline": run.deadline.isoformat(),
                    "model_ref": run.model_ref,
                    "protocol_digest": run.protocol_digest,
                    "run_id": run.id,
                    "state": target.value,
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    return repository.get_run(state.connection, run.id)


def open_from_gap(
    state: TrustedState, task_id: str, *, now: datetime
) -> StoredEvolutionRun:
    """Record gap evidence and open a run. This does not approve the experiment."""
    assessment = assess_gap(state, task_id, w1_contract(), now=now)
    if assessment.proposal is None:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            assessment.decision.classification.value,
        )
    return open_evolution_run(state, assessment.proposal, now=now)


def review_experiment(state: TrustedState, run_id: str) -> ExperimentReview:
    """Return the pinned budget, workspace, and expected action."""
    run = _owned(state, run_id)
    grant = state.permissions.get(state.connection, run.workspace_grant_id)
    proposal = json.loads(run.proposal)
    budget = json.loads(run.budget)
    if not isinstance(proposal, dict) or not isinstance(budget, dict):
        raise PersistenceError("evolution pin is not canonical")
    capabilities = proposal.get("requested_capabilities")
    actions = proposal.get("workspace_actions")
    if not isinstance(capabilities, dict) or not isinstance(actions, list):
        raise PersistenceError("evolution pin is not canonical")
    network = capabilities.get("network")
    if network != "none" or any(not isinstance(item, str) for item in actions):
        raise PersistenceError("evolution pin is not canonical")
    return ExperimentReview(
        run_id=run.id,
        state=run.state,
        baseline=run.baseline,
        budget_usd=_text(budget, "usd"),
        budget_calls=_whole(budget.get("calls")),
        budget_steps=_whole(budget.get("steps")),
        wall_clock_seconds=_whole(budget.get("wall_clock_seconds")),
        attempts=_whole(budget.get("attempts")),
        workspace_scope=grant.grant.resource_scope,
        workspace_actions=tuple(str(item) for item in actions),
        expected_action=_EXPECTED,
        network="none",
        deadline=run.deadline,
        model_ref=run.model_ref,
        protocol_digest=run.protocol_digest,
        proposal_digest=run.proposal_digest,
        permission_digest=run.permission_digest,
    )


def decide_experiment(
    state: TrustedState,
    run_id: str,
    decision: str,
    *,
    actor: str,
    now: datetime,
    expires_at: datetime | None = None,
) -> StoredEvolutionRun:
    """Approve or deny generation. Expiry does not enter generating."""
    if actor != "operator":
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )
    if decision not in {"approve", "deny"}:
        raise PersistenceError("experiment decision is not recognized")
    run = _owned(state, run_id)
    if run.state != EvolutionRunState.awaiting_experiment_approval.value:
        raise PersistenceError("evolution run is not awaiting approval")
    if decision == "deny":
        return _cancel(state, run, now)
    if expires_at is None or expires_at <= now:
        _record_decision(state, run, "expired", "", now)
        raise PersistenceError("experiment approval is expired")
    if expires_at > run.deadline:
        _record_decision(state, run, "expired", "", now)
        raise PersistenceError("experiment approval exceeds the deadline")
    return _approve(state, run, expires_at, now)


def cancel_evolution(
    state: TrustedState, run_id: str, *, now: datetime
) -> StoredEvolutionRun:
    """Move an open run to cancelled. The active pointer stays unchanged."""
    repository = EvolutionRepository()
    run = _owned(state, run_id)
    if run.state not in _CANCELLABLE:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "evolution run cannot be cancelled",
        )
    with transaction(state.connection):
        current = repository.get_run(state.connection, run.id)
        target = transition_evolution_run(
            current.state, EvolutionRunState.cancelled, "operator"
        )
        repository.update_state(state.connection, run.id, current.state, target.value)
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.decided",
                "operator",
                run.id,
                run.task_id,
                now,
                {
                    "approval_id": "",
                    "decision": "cancelled",
                    "run_id": run.id,
                    "state": target.value,
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    return repository.get_run(state.connection, run.id)


def load_usage(state: TrustedState, run_id: str) -> Ledger:
    """Return the spend already stored for this run."""
    text = EvolutionRepository().usage_text(state.connection, run_id)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PersistenceError("evolution usage is unreadable") from exc
    if not isinstance(parsed, dict):
        raise PersistenceError("evolution usage is unreadable")
    try:
        return Ledger.restore(BudgetScope.evolution, parsed)
    except ValueError as exc:
        raise PersistenceError("evolution usage is unreadable") from exc


def save_usage(state: TrustedState, run_id: str, ledger: Ledger) -> None:
    """Store the run's counters. A task ledger cannot be saved here."""
    if ledger.scope is not BudgetScope.evolution:
        raise PersistenceError("ledger scope is not evolution")
    text = canonical_bytes(ledger.snapshot()).decode("utf-8")
    with transaction(state.connection):
        EvolutionRepository().save_usage(state.connection, run_id, text)


def note_deadline(state: TrustedState, run: StoredEvolutionRun, now: datetime) -> bool:
    """Record one stop when the run deadline has passed. The pointer stays put."""
    if now <= run.deadline:
        return False
    if state.audit.recorded(state.connection, "evolution.stopped", run.id):
        return True
    with transaction(state.connection):
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.stopped",
                "application",
                run.id,
                run.task_id,
                now,
                {"reason": "over_cap"},
            ),
            secret=stored_secret(state.state_dir),
        )
    return True


def expire_promotion_waits(state: TrustedState, *, now: datetime) -> tuple[str, ...]:
    """Expire promotion waits whose deadline has passed. The pointer stays put."""
    repository = EvolutionRepository()
    waiting = [
        run
        for run in repository.list_in_state(
            state.connection, EvolutionRunState.awaiting_promotion_approval.value
        )
        if run.edi_instance_id == state.identity.id and run.deadline <= now
    ]
    if not waiting:
        return ()
    expired: list[str] = []
    with transaction(state.connection):
        for run in waiting:
            current = repository.get_run(state.connection, run.id)
            if (
                current.state != EvolutionRunState.awaiting_promotion_approval.value
                or current.deadline > now
            ):
                continue
            target = transition_evolution_run(
                current.state, EvolutionRunState.expired, "host_recovery"
            )
            repository.update_state(
                state.connection, run.id, current.state, target.value
            )
            state.audit.append(
                state.connection,
                _event(
                    state,
                    "evolution.stopped",
                    "host_recovery",
                    run.id,
                    run.task_id,
                    now,
                    {"reason": "over_cap"},
                ),
                secret=stored_secret(state.state_dir),
            )
            expired.append(run.id)
    return tuple(expired)


def _approve(
    state: TrustedState,
    run: StoredEvolutionRun,
    expires_at: datetime,
    now: datetime,
) -> StoredEvolutionRun:
    repository = EvolutionRepository()
    approval = StoredExperimentApproval(
        id=str(uuid4()),
        run_id=run.id,
        proposal_digest=run.proposal_digest,
        protocol_digest=run.protocol_digest,
        permission_digest=run.permission_digest,
        actor="operator",
        decision="APPROVED",
        expires_at=expires_at,
        consumed_at=now,
    )
    with transaction(state.connection):
        current = repository.get_run(state.connection, run.id)
        target = transition_evolution_run(
            current.state,
            EvolutionRunState.generating,
            "operator",
        )
        repository.insert_approval(state.connection, approval)
        repository.update_state(state.connection, run.id, current.state, target.value)
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.decided",
                "operator",
                run.id,
                run.task_id,
                now,
                {
                    "approval_id": approval.id,
                    "decision": "approved",
                    "run_id": run.id,
                    "state": target.value,
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    return repository.get_run(state.connection, run.id)


def _cancel(
    state: TrustedState, run: StoredEvolutionRun, now: datetime
) -> StoredEvolutionRun:
    repository = EvolutionRepository()
    approval = StoredExperimentApproval(
        id=str(uuid4()),
        run_id=run.id,
        proposal_digest=run.proposal_digest,
        protocol_digest=run.protocol_digest,
        permission_digest=run.permission_digest,
        actor="operator",
        decision="REJECTED",
        expires_at=now,
        consumed_at=None,
    )
    with transaction(state.connection):
        current = repository.get_run(state.connection, run.id)
        target = transition_evolution_run(
            current.state,
            EvolutionRunState.cancelled,
            "operator",
        )
        repository.insert_approval(state.connection, approval)
        repository.update_state(state.connection, run.id, current.state, target.value)
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.decided",
                "operator",
                run.id,
                run.task_id,
                now,
                {
                    "approval_id": approval.id,
                    "decision": "rejected",
                    "run_id": run.id,
                    "state": target.value,
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    return repository.get_run(state.connection, run.id)


def _record_decision(
    state: TrustedState,
    run: StoredEvolutionRun,
    decision: str,
    approval_id: str,
    now: datetime,
) -> None:
    with transaction(state.connection):
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.decided",
                "operator",
                run.id,
                run.task_id,
                now,
                {
                    "approval_id": approval_id,
                    "decision": decision,
                    "run_id": run.id,
                    "state": run.state,
                },
            ),
            secret=stored_secret(state.state_dir),
        )


def _owned(state: TrustedState, run_id: str) -> StoredEvolutionRun:
    run = EvolutionRepository().get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    return run


def _match_stored_proposal(state: TrustedState, proposal: ImprovementProposal) -> None:
    evidence_digest = ""
    summary: dict[str, object] | None = None
    events = state.audit.ordered_for_task(state.connection, proposal.task_id)
    for event in events:
        parsed = json.loads(event.evidence)
        if not isinstance(parsed, dict):
            continue
        if event.action == "gap.evidence":
            digest = parsed.get("evidence_digest")
            if isinstance(digest, str):
                evidence_digest = digest
        if event.action == "gap.proposal":
            summary = parsed
    if evidence_digest == "" or summary is None:
        raise PersistenceError("gap proposal is absent")
    if proposal.evidence_digest != evidence_digest:
        raise PersistenceError("proposal evidence does not match the stored gap")
    if proposal.baseline != summary.get("baseline"):
        raise PersistenceError("proposal baseline does not match the stored gap")
    if proposal.classification.value != summary.get("classification"):
        raise PersistenceError("proposal classification does not match the stored gap")
    if proposal.success_metric.value != summary.get("success_metric"):
        raise PersistenceError("proposal metric does not match the stored gap")


def _event(
    state: TrustedState,
    action: str,
    actor: Literal["application", "operator", "host_recovery"],
    run_id: str,
    task_id: str,
    now: datetime,
    evidence: dict[str, str],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor=actor,
        action=action,
        target=run_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _text(payload: dict[str, object], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise PersistenceError("evolution pin is not canonical")
    return value


def _whole(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PersistenceError("evolution pin is not canonical")
    return value
