"""Pure transition tests for the three domain lifecycles."""

from __future__ import annotations

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import (
    EvaluationReport,
    EvolutionRunState,
    TaskStatus,
    Verdict,
)
from edi.domain.transitions import (
    EVOLUTION_EDGES,
    SKILL_EDGES,
    TASK_EDGES,
    SkillVersionState,
    transition_evolution_run,
    transition_skill_version,
    transition_task,
)

CANDIDATE = "ab" * 32
PASS_REPORT = EvaluationReport.model_validate(
    {
        "schema_version": 1,
        "id": "00000000-0000-4000-8000-000000000005",
        "run_id": "00000000-0000-4000-8000-000000000004",
        "candidate_digest": CANDIDATE,
        "baseline": "unsupported",
        "protocol_digest": "cd" * 32,
        "image_digest": "ef" * 32,
        "verdict": "PASS",
    }
)


def test_every_task_edge_is_allowed() -> None:
    for (current, target), actor in TASK_EDGES.items():
        assert transition_task(current, target, actor) is target


def test_every_evolution_edge_is_allowed() -> None:
    for (current, target), actor in EVOLUTION_EDGES.items():
        assert (
            transition_evolution_run(
                current,
                target,
                actor,
                report=PASS_REPORT,
                candidate_digest=CANDIDATE,
            )
            is target
        )


def test_every_skill_edge_is_allowed() -> None:
    for (current, target), actor in SKILL_EDGES.items():
        assert (
            transition_skill_version(
                current,
                target,
                actor,
                report=PASS_REPORT,
                candidate_digest=CANDIDATE,
            )
            is target
        )


def test_skipped_task_edge_is_rejected() -> None:
    with pytest.raises(DomainError) as caught:
        transition_task(TaskStatus.created, TaskStatus.succeeded, "application")
    assert caught.value.code is DomainErrorCode.invalid_transition


def test_cross_machine_state_is_rejected() -> None:
    with pytest.raises(DomainError) as caught:
        transition_task("promoted", "active", "application")
    assert caught.value.code is DomainErrorCode.invalid_transition


def test_model_actor_is_rejected() -> None:
    with pytest.raises(DomainError) as caught:
        transition_task(TaskStatus.running, TaskStatus.cancelled, "model")
    assert caught.value.code is DomainErrorCode.invalid_transition


def test_experiment_approval_does_not_promote() -> None:
    reached = transition_evolution_run(
        EvolutionRunState.awaiting_experiment_approval,
        EvolutionRunState.generating,
        "operator",
    )
    assert reached is EvolutionRunState.generating
    with pytest.raises(DomainError) as caught:
        transition_evolution_run(
            EvolutionRunState.awaiting_experiment_approval,
            EvolutionRunState.promoted,
            "operator",
            report=PASS_REPORT,
            candidate_digest=CANDIDATE,
        )
    assert caught.value.code is DomainErrorCode.invalid_transition


def test_promotion_without_eligible_report_is_rejected() -> None:
    with pytest.raises(DomainError) as missing:
        transition_evolution_run(
            EvolutionRunState.evaluating,
            EvolutionRunState.awaiting_promotion_approval,
            "evaluator",
            candidate_digest=CANDIDATE,
        )
    assert missing.value.code is DomainErrorCode.ineligible_promotion

    failed = PASS_REPORT.model_copy(update={"verdict": Verdict.FAIL})
    with pytest.raises(DomainError) as wrong_verdict:
        transition_evolution_run(
            EvolutionRunState.awaiting_promotion_approval,
            EvolutionRunState.promoted,
            "operator",
            report=failed,
            candidate_digest=CANDIDATE,
        )
    assert wrong_verdict.value.code is DomainErrorCode.ineligible_promotion

    with pytest.raises(DomainError) as wrong_digest:
        transition_skill_version(
            SkillVersionState.awaiting_approval,
            SkillVersionState.active,
            "operator",
            report=PASS_REPORT,
            candidate_digest="cd" * 32,
        )
    assert wrong_digest.value.code is DomainErrorCode.ineligible_promotion


def test_direct_skill_promotion_is_rejected() -> None:
    with pytest.raises(DomainError) as drafted:
        transition_skill_version(
            SkillVersionState.draft, SkillVersionState.active, "operator"
        )
    assert drafted.value.code is DomainErrorCode.invalid_transition
    with pytest.raises(DomainError) as failed:
        transition_skill_version(
            SkillVersionState.evaluated_fail,
            SkillVersionState.active,
            "operator",
            report=PASS_REPORT,
            candidate_digest=CANDIDATE,
        )
    assert failed.value.code is DomainErrorCode.invalid_transition


def test_rollback_does_not_rewrite_the_run() -> None:
    with pytest.raises(DomainError) as caught:
        transition_evolution_run(
            EvolutionRunState.promoted, "rolled_back", "host_recovery"
        )
    assert caught.value.code is DomainErrorCode.invalid_transition
    assert (
        transition_skill_version(
            SkillVersionState.active,
            SkillVersionState.inactive,
            "host_recovery",
        )
        is SkillVersionState.inactive
    )


def test_skill_version_has_no_inconclusive_state() -> None:
    with pytest.raises(ValueError):
        SkillVersionState("inconclusive")
