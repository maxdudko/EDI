"""Route host evidence. Model prose does not choose the class or start a skill."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from edi.domain.models import (
    FailureClassification,
    GapEvidence,
    ImprovementProposal,
    SuccessMetric,
)

PROTOCOL_ID: Literal["edi-skill-eval/v1"] = "edi-skill-eval/v1"


class GapReason(StrEnum):
    no_permitted_equivalent = "no_permitted_equivalent"
    permitted_skill_unused = "permitted_skill_unused"
    skill_failed = "skill_failed"
    permission_denied = "permission_denied"
    planning_failure = "planning_failure"
    environment_unavailable = "environment_unavailable"
    unattributed_defect = "unattributed_defect"
    model_assertion_ignored = "model_assertion_ignored"


@dataclass(frozen=True)
class GapDecision:
    """A host route. Neither flag grants a permission or installs a skill."""

    classification: FailureClassification
    reason: GapReason
    initiates_new_skill: bool
    initiates_repair: bool


def classify_evidence(
    evidence: GapEvidence, invoked_digest: str | None = None
) -> GapDecision:
    """Route one evidence record. The observation code is the host code."""
    code = evidence.observation_code
    if code == "denied":
        return _decision(
            FailureClassification.permission_denied, GapReason.permission_denied
        )
    if code == "bad_arguments":
        return _decision(
            FailureClassification.planning_failure, GapReason.planning_failure
        )
    if code in {"missing_file", "unreadable"}:
        return _decision(
            FailureClassification.environment_failure,
            GapReason.environment_unavailable,
        )
    if code == "gap":
        if evidence.permitted_digests:
            return _decision(
                FailureClassification.planning_failure,
                GapReason.permitted_skill_unused,
            )
        if evidence.tool not in evidence.available_tools:
            return _decision(
                FailureClassification.capability_gap,
                GapReason.no_permitted_equivalent,
                new_skill=True,
            )
        return _decision(
            FailureClassification.unknown, GapReason.model_assertion_ignored
        )
    if code == "defect":
        if invoked_digest is not None and invoked_digest in evidence.permitted_digests:
            return _decision(
                FailureClassification.skill_defect,
                GapReason.skill_failed,
                repair=True,
            )
        return _decision(FailureClassification.unknown, GapReason.unattributed_defect)
    return _decision(FailureClassification.unknown, GapReason.model_assertion_ignored)


def build_proposal(
    evidence: GapEvidence,
    decision: GapDecision,
    evidence_digest: str,
    invoked_digest: str | None = None,
) -> ImprovementProposal | None:
    """Build a review proposal only for an evidence-backed gap or repair."""
    if decision.initiates_new_skill and _gap_is_proven(evidence, decision):
        return ImprovementProposal(
            schema_version=1,
            task_id=evidence.task_id,
            classification=FailureClassification.capability_gap,
            evidence_digest=evidence_digest,
            contract=evidence.contract,
            missing_function=evidence.tool,
            baseline="unsupported",
            success_metric=SuccessMetric.functional_holdout,
            protocol_id=PROTOCOL_ID,
            requested_actions=[],
        )
    if (
        decision.initiates_repair
        and invoked_digest is not None
        and _repair_is_proven(evidence, decision, invoked_digest)
    ):
        return ImprovementProposal(
            schema_version=1,
            task_id=evidence.task_id,
            classification=FailureClassification.skill_defect,
            evidence_digest=evidence_digest,
            contract=evidence.contract,
            missing_function=invoked_digest,
            baseline=invoked_digest,
            success_metric=SuccessMetric.paired_correctness,
            protocol_id=PROTOCOL_ID,
            requested_actions=[],
        )
    return None


def _gap_is_proven(evidence: GapEvidence, decision: GapDecision) -> bool:
    return (
        decision.classification is FailureClassification.capability_gap
        and not decision.initiates_repair
        and evidence.observation_code == "gap"
        and evidence.permitted_digests == []
        and evidence.tool not in evidence.available_tools
    )


def _repair_is_proven(
    evidence: GapEvidence, decision: GapDecision, invoked_digest: str | None
) -> bool:
    return (
        decision.classification is FailureClassification.skill_defect
        and not decision.initiates_new_skill
        and evidence.observation_code == "defect"
        and invoked_digest is not None
        and invoked_digest in evidence.permitted_digests
    )


def _decision(
    classification: FailureClassification,
    reason: GapReason,
    *,
    new_skill: bool = False,
    repair: bool = False,
) -> GapDecision:
    return GapDecision(classification, reason, new_skill, repair)
