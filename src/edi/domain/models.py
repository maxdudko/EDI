"""Versioned domain contracts. These models do not compute evaluation gates."""

from __future__ import annotations

import json
import re
from datetime import datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from edi.domain.canonical import canonical_bytes
from edi.domain.ids import (
    BaselineRef,
    Digest,
    EntityId,
    GrantAction,
    RelativePath,
    SkillId,
    Version,
)

_ENTRYPOINT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*:[A-Za-z_][A-Za-z0-9_]*")


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timezone-aware datetime required")
    return value


AwareDatetime = Annotated[datetime, AfterValidator(_aware)]


class DomainModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]


class TaskStatus(StrEnum):
    created = "created"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"
    cancelled = "cancelled"
    budget_exceeded = "budget_exceeded"
    interrupted = "interrupted"


class FailureClassification(StrEnum):
    capability_gap = "capability_gap"
    skill_defect = "skill_defect"
    planning_failure = "planning_failure"
    environment_failure = "environment_failure"
    permission_denied = "permission_denied"
    unknown = "unknown"


class SuccessMetric(StrEnum):
    functional_holdout = "functional_holdout"
    paired_correctness = "paired_correctness"


class EvolutionRunState(StrEnum):
    proposed = "proposed"
    awaiting_experiment_approval = "awaiting_experiment_approval"
    generating = "generating"
    candidate_ready = "candidate_ready"
    evaluating = "evaluating"
    failed = "failed"
    inconclusive = "inconclusive"
    awaiting_promotion_approval = "awaiting_promotion_approval"
    promoted = "promoted"
    rejected = "rejected"
    expired = "expired"
    cancelled = "cancelled"


class Verdict(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class ArtifactRole(StrEnum):
    candidate = "candidate"
    baseline = "baseline"
    protocol = "protocol"
    report = "report"
    image = "image"


class ApprovalDecision(StrEnum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class LineageEvent(DomainModel):
    """A recorded model reference. It does not change the instance id."""

    recorded_at: AwareDatetime
    model_ref: str


class InstanceIdentity(DomainModel):
    """Stable local instance. Model changes append lineage."""

    id: EntityId
    created_at: AwareDatetime
    lineage: list[LineageEvent] = Field(min_length=1)


class Task(DomainModel):
    id: EntityId
    edi_instance_id: EntityId
    request: str = Field(min_length=1)
    status: TaskStatus
    workspace_grant_id: EntityId
    created_at: AwareDatetime


class PermissionGrant(DomainModel):
    id: EntityId
    subject: EntityId
    resource_scope: RelativePath
    actions: list[GrantAction] = Field(min_length=1)
    expires_at: AwareDatetime | None = None
    revoked_at: AwareDatetime | None = None


class Execution(DomainModel):
    """One observed tool step. A missing cost stays unset."""

    id: EntityId
    task_id: EntityId
    step: int = Field(ge=0)
    tool_digest: Digest | None = None
    outcome: str = Field(min_length=1)
    duration_ms: int | None = Field(default=None, ge=0)
    cost_usd: str | None = None

    @field_validator("cost_usd")
    @classmethod
    def cost_is_non_negative_decimal(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            amount = Decimal(value)
        except InvalidOperation as exc:
            raise PydanticCustomError(
                "invalid_permission", "cost is not a decimal"
            ) from exc
        if not amount.is_finite() or amount < 0:
            raise PydanticCustomError("invalid_permission", "cost is not a decimal")
        return format(amount, "f")


class AuditEvent(DomainModel):
    """Append-only redacted record. Evidence is canonical JSON."""

    id: EntityId
    edi_instance_id: EntityId
    actor: Literal["application", "operator", "evaluator", "host_recovery"]
    action: str = Field(min_length=1)
    target: str = Field(min_length=1)
    event_time: AwareDatetime
    task_id: EntityId | None = None
    evidence: str = Field(min_length=1)

    @field_validator("evidence")
    @classmethod
    def evidence_is_canonical_object(cls, value: str) -> str:
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise PydanticCustomError(
                "digest_mismatch", "audit evidence is not canonical JSON"
            ) from exc
        if not isinstance(parsed, dict):
            raise PydanticCustomError(
                "digest_mismatch", "audit evidence is not canonical JSON"
            )
        try:
            canonical = canonical_bytes(parsed).decode("utf-8")
        except TypeError as exc:
            raise PydanticCustomError(
                "digest_mismatch", "audit evidence is not canonical JSON"
            ) from exc
        if value != canonical:
            raise PydanticCustomError(
                "digest_mismatch", "audit evidence is not canonical JSON"
            )
        return value


class FilesystemCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: Literal["read-only-staged"]
    output: Literal["scratch-only"]


class RequestedCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filesystem: FilesystemCapability
    network: Literal["none"]


class SkillManifest(DomainModel):
    skill_id: SkillId
    version: Version
    entrypoint: str
    runtime: Literal["python"]
    input_schema: RelativePath
    output_schema: RelativePath
    purpose: str = Field(min_length=1)
    requested_capabilities: RequestedCapabilities
    limits_profile: Literal["standard-offline"]

    @field_validator("entrypoint")
    @classmethod
    def entrypoint_is_callable(cls, value: str) -> str:
        if _ENTRYPOINT.fullmatch(value) is None:
            raise PydanticCustomError(
                "invalid_permission", "entrypoint is not a module:callable"
            )
        return value


class ArtifactRef(DomainModel):
    digest: Digest
    role: ArtifactRole


class EvolutionRun(DomainModel):
    id: EntityId
    edi_instance_id: EntityId
    task_id: EntityId
    failure_classification: FailureClassification
    hypothesis: str = Field(min_length=1)
    baseline: BaselineRef
    candidate_digest: Digest | None = None
    state: EvolutionRunState


class EvaluationReport(DomainModel):
    id: EntityId
    run_id: EntityId
    candidate_digest: Digest
    baseline: BaselineRef
    protocol_digest: Digest
    image_digest: Digest
    verdict: Verdict


class Approval(DomainModel):
    id: EntityId
    run_id: EntityId
    candidate_digest: Digest
    report_digest: Digest
    permission_digest: Digest
    decision: ApprovalDecision
    expires_at: AwareDatetime
    consumed_at: AwareDatetime | None = None


class ReuseEvidence(DomainModel):
    id: EntityId
    skill_digest: Digest
    report_id: EntityId
    approval_id: EntityId
    source_task_id: EntityId
    reuse_task_id: EntityId
    input_digest: Digest
    source_ref: str = Field(min_length=1)
    oracle_digest: Digest
    outcome: Literal["verified", "incorrect"]

    @model_validator(mode="after")
    def reuse_task_differs(self) -> Self:
        if self.source_task_id == self.reuse_task_id:
            raise PydanticCustomError(
                "invalid_permission",
                "reuse task must differ from the source task",
            )
        return self


class CapabilityContract(DomainModel):
    """The capability a host search can match. Model text does not supply it."""

    purpose: str = Field(min_length=1)
    input_schema_digest: Digest
    output_schema_digest: Digest


class GapEvidence(DomainModel):
    """Facts collected before a gap can be proposed."""

    task_id: EntityId
    tool: str = Field(min_length=1)
    observation_code: str = Field(min_length=1)
    available_tools: list[str] = Field(min_length=1)
    grant_actions: list[GrantAction] = Field(min_length=1)
    contract: CapabilityContract
    permitted_digests: list[Digest]
    model_text_used: Literal[False]

    @field_validator("available_tools", "grant_actions", "permitted_digests")
    @classmethod
    def values_are_sorted(cls, value: list[str]) -> list[str]:
        if any(item == "" for item in value):
            raise PydanticCustomError(
                "invalid_permission", "evidence list contains an empty value"
            )
        if value != sorted(value) or len(value) != len(set(value)):
            raise PydanticCustomError(
                "invalid_permission", "evidence list is not sorted"
            )
        return value


class ImprovementProposal(DomainModel):
    """Operator review input. It grants nothing and installs nothing."""

    task_id: EntityId
    classification: FailureClassification
    evidence_digest: Digest
    contract: CapabilityContract
    missing_function: str = Field(min_length=1)
    baseline: BaselineRef
    success_metric: SuccessMetric
    protocol_id: Literal["edi-skill-eval/v1"]
    requested_actions: list[GrantAction] = Field(default_factory=list, max_length=0)

    @model_validator(mode="after")
    def bindings_match_the_classification(self) -> Self:
        if self.requested_actions:
            raise PydanticCustomError("invalid_permission", "proposal carries a grant")
        if self.classification is FailureClassification.capability_gap:
            if self.baseline != "unsupported":
                raise PydanticCustomError(
                    "invalid_permission",
                    "new-skill baseline is unsupported",
                )
            if self.success_metric is not SuccessMetric.functional_holdout:
                raise PydanticCustomError(
                    "invalid_permission",
                    "new-skill metric is the functional holdout",
                )
            return self
        if self.classification is FailureClassification.skill_defect:
            if self.baseline == "unsupported" or self.missing_function != self.baseline:
                raise PydanticCustomError(
                    "invalid_permission",
                    "repair baseline is the invoked skill digest",
                )
            if self.success_metric is not SuccessMetric.paired_correctness:
                raise PydanticCustomError(
                    "invalid_permission",
                    "repair metric is paired correctness",
                )
            return self
        raise PydanticCustomError(
            "invalid_permission",
            "proposal classification cannot initiate a skill",
        )


class EvolutionProposal(DomainModel):
    """A skill experiment request. It does not install a skill or widen a grant."""

    task_id: EntityId
    classification: FailureClassification
    evidence_digest: Digest
    contract: CapabilityContract
    missing_function: str = Field(min_length=1)
    baseline: BaselineRef
    success_metric: SuccessMetric
    protocol_id: Literal["edi-skill-eval/v1"]
    target: Literal["skill"]
    task_class: Literal["structured-data"]
    runtime: Literal["python"]
    limits_profile: Literal["standard-offline"]
    requested_capabilities: RequestedCapabilities
    workspace_actions: list[GrantAction] = Field(min_length=1)

    @field_validator("workspace_actions")
    @classmethod
    def actions_are_sorted(cls, value: list[str]) -> list[str]:
        if any(item == "" for item in value):
            raise PydanticCustomError(
                "invalid_permission", "evidence list contains an empty value"
            )
        if value != sorted(value) or len(value) != len(set(value)):
            raise PydanticCustomError(
                "invalid_permission", "evidence list is not sorted"
            )
        return value

    @model_validator(mode="after")
    def scope_matches_the_classification(self) -> Self:
        if self.classification is FailureClassification.capability_gap:
            if self.baseline != "unsupported":
                raise PydanticCustomError(
                    "invalid_permission",
                    "new-skill baseline is unsupported",
                )
            if self.success_metric is not SuccessMetric.functional_holdout:
                raise PydanticCustomError(
                    "invalid_permission",
                    "new-skill metric is the functional holdout",
                )
            return self
        if self.classification is FailureClassification.skill_defect:
            if self.baseline == "unsupported" or self.missing_function != self.baseline:
                raise PydanticCustomError(
                    "invalid_permission",
                    "repair baseline is the invoked skill digest",
                )
            if self.success_metric is not SuccessMetric.paired_correctness:
                raise PydanticCustomError(
                    "invalid_permission",
                    "repair metric is paired correctness",
                )
            return self
        raise PydanticCustomError(
            "invalid_permission",
            "proposal classification cannot initiate a skill",
        )
