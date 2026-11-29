"""Later reuse of one promoted skill.

The active digest is selected for a new task. The trusted W1 oracle decides
whether that use is a capability gain. A caller acknowledgement is not a result.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import ValidationError

from edi.application.catalog import artifact_dir
from edi.application.registry import discover
from edi.application.reports import load_report
from edi.application.secrets import stored_secret
from edi.application.skill_run import run_active_skill
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent, EvolutionRunState, ReuseEvidence
from edi.evaluation.contracts import W1Input, Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.oracle import evaluate
from edi.evaluation.revision import fixture_marks
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    PromotionRepository,
    RegisteredVersion,
    ReuseRepository,
    SkillRepository,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    transaction,
)
from edi.security.qualification import Binding, Qualification
from edi.skills.execute import Runner

GainKind = Literal["new_capability", "verified_improvement"]


@dataclass(frozen=True)
class GainSummary:
    """Separate counters. A repeated use of one digest does not increase them."""

    new_capabilities: int
    verified_improvements: int


@dataclass(frozen=True)
class ReuseResult:
    """One later task. ``outcome`` is the oracle result, not a caller note."""

    outcome: Literal["verified", "incorrect"]
    skill_digest: str
    new_capabilities: int
    verified_improvements: int


def gain_kind(baseline: str) -> GainKind:
    """Map a report baseline to the ledger bucket."""
    if baseline == "unsupported":
        return "new_capability"
    return "verified_improvement"


def summarize_gains(state: TrustedState) -> GainSummary:
    """Count stored gains for this instance. An empty ledger is zero."""
    new_capabilities, verified_improvements = ReuseRepository().counts(
        state.connection, state.identity.id
    )
    return GainSummary(new_capabilities, verified_improvements)


def reuse_promoted(
    state: TrustedState,
    run_id: str,
    task_id: str,
    payload: Mapping[str, object],
    source_ref: str,
    vault: Path,
    *,
    now: datetime,
    runner: Runner | None = None,
) -> ReuseResult:
    """Run the promoted digest on one new task and record the oracle outcome."""
    if source_ref == "":
        raise DomainError(DomainErrorCode.invalid_permission, "reuse source is absent")
    try:
        accepted = W1Input.model_validate(dict(payload))
    except ValidationError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse input is not the w1 contract",
        ) from exc
    body = accepted.model_dump()
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    if run.state != EvolutionRunState.promoted.value:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "evolution run is not promoted",
        )
    approval = PromotionRepository().promotion_for_run(state.connection, run.id)
    if approval is None or approval.consumed_at is None:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "promotion approval is missing",
        )
    stored = load_report(state, approval.report_digest)
    report = stored.report
    if (
        not stored.official
        or report.verdict != "PASS"
        or report.candidate_digest != approval.candidate_digest
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    reuse_task = state.tasks.get(state.connection, task_id)
    source_task = state.tasks.get(state.connection, run.task_id)
    if reuse_task.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match")
    if task_id == run.task_id:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse task must differ from the source task",
        )
    if accepted.text == source_task.task.request:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse input repeats the source request",
        )
    input_digest = seal(body)[1]
    _distinct(vault, source_ref, input_digest)
    if ReuseRepository().evidence_exists(state.connection, task_id):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse task is already recorded",
        )
    version = _selected(state, stored.skill_id, report.candidate_digest)
    _audit(
        state,
        "reuse.selected",
        task_id,
        now,
        {
            "digest": version.digest,
            "input_digest": input_digest,
            "source_ref": source_ref,
            "task_id": task_id,
        },
    )
    qualification, binding, traces = _qualification(vault)
    ran = run_active_skill(
        state,
        artifact_dir(state.state_dir),
        skill_id=version.skill_id,
        task_id=task_id,
        qualification=qualification,
        binding=binding,
        traces=traces,
        payload=body,
        scratch=state.state_dir / "reuse" / task_id,
        now=now,
        runner=runner,
    )
    if ran.digest != version.digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "active bundle does not match the promoted digest",
        )
    reference = evaluate(Workflow.w1, body)
    outcome: Literal["verified", "incorrect"] = (
        "verified"
        if _observed(ran.receipt.result, ran.receipt.denial) == reference
        else "incorrect"
    )
    evidence = ReuseEvidence(
        schema_version=1,
        id=str(uuid4()),
        skill_digest=version.digest,
        report_id=stored.id,
        approval_id=approval.id,
        source_task_id=run.task_id,
        reuse_task_id=task_id,
        input_digest=input_digest,
        source_ref=source_ref,
        oracle_digest=seal(reference)[1],
        outcome=outcome,
    )
    action = "reuse.verified" if outcome == "verified" else "reuse.incorrect"
    gains = ReuseRepository()
    with transaction(state.connection):
        gains.insert_evidence(
            state.connection,
            evidence,
            edi_instance_id=state.identity.id,
            created_at=now,
        )
        if outcome == "verified" and not gains.gain_exists(
            state.connection,
            capability_class=version.purpose,
            skill_digest=version.digest,
            protocol_digest=report.protocol_digest,
        ):
            gains.insert_gain(
                state.connection,
                gain_id=str(uuid4()),
                edi_instance_id=state.identity.id,
                capability_class=version.purpose,
                skill_digest=version.digest,
                protocol_digest=report.protocol_digest,
                kind=gain_kind(report.baseline),
                evidence_id=evidence.id,
            )
        _audit(
            state,
            action,
            task_id,
            now,
            {
                "digest": version.digest,
                "oracle_digest": evidence.oracle_digest,
                "outcome": outcome,
                "task_id": task_id,
            },
            own_transaction=False,
        )
    summary = summarize_gains(state)
    return ReuseResult(
        outcome,
        version.digest,
        summary.new_capabilities,
        summary.verified_improvements,
    )


def _selected(state: TrustedState, skill_id: str, digest: str) -> RegisteredVersion:
    pointer = active_version_id(state.connection, skill_id)
    if pointer is None:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "skill has no active version",
        )
    chosen: RegisteredVersion | None = None
    for version in SkillRepository().list_versions(state.connection, skill_id):
        if version.version_id == pointer:
            chosen = version
            break
    if (
        chosen is None
        or chosen.digest != digest
        or chosen.status != "active"
        or chosen.input_schema_digest is None
        or chosen.output_schema_digest is None
    ):
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "active digest does not match the promoted report",
        )
    found = discover(
        state.connection,
        chosen.purpose,
        chosen.input_schema_digest,
        chosen.output_schema_digest,
    )
    if not any(
        item.version_id == chosen.version_id and item.digest == chosen.digest
        for item in found
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "promoted skill is not the active contract match",
        )
    return chosen


def _distinct(vault: Path, source_ref: str, input_digest: str) -> None:
    marks = fixture_marks(vault / "corpus")
    source_ids = set(marks.source_ids)
    digests = set(marks.input_digests)
    for workflow in Workflow:
        for case in development_cases(workflow):
            source_ids.add(case.source_id)
            digests.add(seal(case.case_input)[1])
    if source_ref in source_ids:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse source is a fixture",
        )
    if input_digest in digests:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "reuse input is a fixture",
        )


def _observed(result: bytes | None, denial: str | None) -> object:
    if denial is not None or result is None:
        return None
    try:
        return json.loads(result)
    except json.JSONDecodeError:
        return None


def _qualification(vault: Path) -> tuple[Qualification, Binding, dict[str, bytes]]:
    folder = vault / "qualification"
    try:
        report = Qualification.model_validate_json(
            (folder / "report.json").read_text(encoding="utf-8")
        )
        binding = Binding.model_validate_json(
            (folder / "binding.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "qualification record is invalid",
        ) from exc
    if report.binding != binding:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "qualification binding does not match",
        )
    traces: dict[str, bytes] = {}
    for check in report.checks.values():
        path = folder / check.trace
        if path.is_symlink() or not path.is_file():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "qualification trace is missing",
            )
        traces[check.trace] = path.read_bytes()
    return report, binding, traces


def _audit(
    state: TrustedState,
    action: str,
    task_id: str,
    now: datetime,
    evidence: Mapping[str, str],
    *,
    own_transaction: bool = True,
) -> None:
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action=action,
        target=task_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(dict(evidence)).decode("utf-8"),
    )
    if own_transaction:
        with transaction(state.connection):
            state.audit.append(
                state.connection, event, secret=stored_secret(state.state_dir)
            )
        return
    state.audit.append(state.connection, event, secret=stored_secret(state.state_dir))
