"""Separate Task, EvolutionRun, and SkillVersion transition tables.

Rollback changes the skill pointer. It does not add a rolled_back EvolutionRun state.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import EvaluationReport, EvolutionRunState, TaskStatus, Verdict


class Actor(StrEnum):
    application = "application"
    operator = "operator"
    evaluator = "evaluator"
    host_recovery = "host_recovery"


class SkillVersionState(StrEnum):
    draft = "draft"
    packaged = "packaged"
    evaluated_pass = "evaluated_pass"
    evaluated_fail = "evaluated_fail"
    awaiting_approval = "awaiting_approval"
    active = "active"
    rejected = "rejected"
    inactive = "inactive"


_DENIED_ACTORS = frozenset({"model", "skill", "cli"})

TASK_EDGES: dict[tuple[TaskStatus, TaskStatus], Actor] = {
    (TaskStatus.created, TaskStatus.running): Actor.application,
    (TaskStatus.running, TaskStatus.succeeded): Actor.application,
    (TaskStatus.running, TaskStatus.failed): Actor.application,
    (TaskStatus.running, TaskStatus.cancelled): Actor.operator,
    (TaskStatus.running, TaskStatus.budget_exceeded): Actor.application,
    (TaskStatus.created, TaskStatus.interrupted): Actor.host_recovery,
    (TaskStatus.running, TaskStatus.interrupted): Actor.host_recovery,
    (TaskStatus.interrupted, TaskStatus.running): Actor.host_recovery,
}

EVOLUTION_EDGES: dict[tuple[EvolutionRunState, EvolutionRunState], Actor] = {
    (
        EvolutionRunState.proposed,
        EvolutionRunState.awaiting_experiment_approval,
    ): Actor.application,
    (
        EvolutionRunState.awaiting_experiment_approval,
        EvolutionRunState.generating,
    ): Actor.operator,
    (
        EvolutionRunState.generating,
        EvolutionRunState.candidate_ready,
    ): Actor.application,
    (EvolutionRunState.candidate_ready, EvolutionRunState.evaluating): Actor.evaluator,
    (EvolutionRunState.evaluating, EvolutionRunState.failed): Actor.evaluator,
    (EvolutionRunState.evaluating, EvolutionRunState.inconclusive): Actor.evaluator,
    (
        EvolutionRunState.evaluating,
        EvolutionRunState.awaiting_promotion_approval,
    ): Actor.evaluator,
    (
        EvolutionRunState.awaiting_promotion_approval,
        EvolutionRunState.promoted,
    ): Actor.operator,
    (
        EvolutionRunState.awaiting_promotion_approval,
        EvolutionRunState.rejected,
    ): Actor.operator,
    (
        EvolutionRunState.awaiting_promotion_approval,
        EvolutionRunState.expired,
    ): Actor.host_recovery,
    (EvolutionRunState.proposed, EvolutionRunState.cancelled): Actor.operator,
    (
        EvolutionRunState.awaiting_experiment_approval,
        EvolutionRunState.cancelled,
    ): Actor.operator,
    (EvolutionRunState.generating, EvolutionRunState.cancelled): Actor.operator,
    (EvolutionRunState.candidate_ready, EvolutionRunState.cancelled): Actor.operator,
    (EvolutionRunState.evaluating, EvolutionRunState.cancelled): Actor.operator,
    (
        EvolutionRunState.awaiting_promotion_approval,
        EvolutionRunState.cancelled,
    ): Actor.operator,
}

SKILL_EDGES: dict[tuple[SkillVersionState, SkillVersionState], Actor] = {
    (SkillVersionState.draft, SkillVersionState.packaged): Actor.application,
    (SkillVersionState.packaged, SkillVersionState.evaluated_pass): Actor.evaluator,
    (SkillVersionState.packaged, SkillVersionState.evaluated_fail): Actor.evaluator,
    (
        SkillVersionState.evaluated_pass,
        SkillVersionState.awaiting_approval,
    ): Actor.application,
    (SkillVersionState.awaiting_approval, SkillVersionState.active): Actor.operator,
    (SkillVersionState.awaiting_approval, SkillVersionState.rejected): Actor.operator,
    (SkillVersionState.active, SkillVersionState.inactive): Actor.host_recovery,
    (SkillVersionState.inactive, SkillVersionState.active): Actor.host_recovery,
}

_EVOLUTION_REPORT_EDGES = frozenset(
    {
        (EvolutionRunState.evaluating, EvolutionRunState.awaiting_promotion_approval),
        (EvolutionRunState.awaiting_promotion_approval, EvolutionRunState.promoted),
    }
)
_SKILL_REPORT_EDGES = frozenset(
    {
        (SkillVersionState.awaiting_approval, SkillVersionState.active),
        (SkillVersionState.inactive, SkillVersionState.active),
    }
)


def transition_task(current: object, target: object, actor: str) -> TaskStatus:
    return _move(
        TASK_EDGES, TaskStatus, current, target, actor, frozenset(), None, None
    )


def transition_evolution_run(
    current: object,
    target: object,
    actor: str,
    *,
    report: EvaluationReport | None = None,
    candidate_digest: str | None = None,
) -> EvolutionRunState:
    return _move(
        EVOLUTION_EDGES,
        EvolutionRunState,
        current,
        target,
        actor,
        _EVOLUTION_REPORT_EDGES,
        report,
        candidate_digest,
    )


def transition_skill_version(
    current: object,
    target: object,
    actor: str,
    *,
    report: EvaluationReport | None = None,
    candidate_digest: str | None = None,
) -> SkillVersionState:
    return _move(
        SKILL_EDGES,
        SkillVersionState,
        current,
        target,
        actor,
        _SKILL_REPORT_EDGES,
        report,
        candidate_digest,
    )


def _actor(actor: str) -> Actor:
    if actor in _DENIED_ACTORS:
        raise DomainError(
            DomainErrorCode.invalid_transition, "actor cannot apply a transition"
        )
    try:
        return Actor(actor)
    except ValueError as exc:
        raise DomainError(
            DomainErrorCode.invalid_transition, "actor is not recognized"
        ) from exc


def _parse[State: StrEnum](enum_cls: type[State], value: object) -> State:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError as exc:
            raise DomainError(
                DomainErrorCode.invalid_transition,
                "state is not in this lifecycle",
            ) from exc
    raise DomainError(
        DomainErrorCode.invalid_transition, "state is not in this lifecycle"
    )


def _eligible(report: EvaluationReport | None, candidate_digest: str | None) -> None:
    if report is None or report.verdict is not Verdict.PASS:
        raise DomainError(DomainErrorCode.ineligible_promotion, "PASS report required")
    if candidate_digest is None or report.candidate_digest != candidate_digest:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "candidate digest does not match the report",
        )


def _move[State: StrEnum](
    table: Mapping[tuple[State, State], Actor],
    enum_cls: type[State],
    current: object,
    target: object,
    actor: str,
    report_edges: frozenset[tuple[State, State]],
    report: EvaluationReport | None,
    candidate_digest: str | None,
) -> State:
    resolved = _actor(actor)
    current_state = _parse(enum_cls, current)
    target_state = _parse(enum_cls, target)
    expected = table.get((current_state, target_state))
    if expected is None or expected != resolved:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "transition is not allowed for this actor",
        )
    if (current_state, target_state) in report_edges:
        _eligible(report, candidate_digest)
    return target_state
