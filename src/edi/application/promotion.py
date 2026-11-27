"""Stored experiment and promotion consent.

An experiment approval cannot move the active pointer. The pointer update,
consumed approval, and audit event commit together.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.lease import TaskLease
from edi.application.reports import load_report
from edi.application.state import TrustedState, recover_promotions
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import (
    AuditEvent,
    EvaluationReport,
    EvolutionRunState,
    SkillManifest,
    Verdict,
)
from edi.domain.transitions import (
    SkillVersionState,
    transition_evolution_run,
    transition_skill_version,
)
from edi.evaluation.verdict import VerdictReport, accept_promotion
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    PromotionRepository,
    StoredApproval,
    StoredAttempt,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    transaction,
    version_status,
)

_KINDS = frozenset({"experiment", "promotion"})


def capability_digest(manifest: SkillManifest) -> str:
    """Digest the manifest's requested capabilities. A broader profile will not match."""
    return seal(manifest.requested_capabilities.model_dump(mode="json"))[1]


def grant_approval(
    state: TrustedState,
    *,
    kind: str,
    run_id: str,
    candidate_digest: str,
    report_digest: str,
    protocol_digest: str,
    permission_digest: str,
    expires_at: datetime,
    actor: str,
    now: datetime,
) -> StoredApproval:
    """Insert and audit one consent row. The active pointer stays unchanged."""
    if actor != "operator" or kind not in _KINDS:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )
    row = StoredApproval(
        id=str(uuid4()),
        kind=kind,
        run_id=run_id,
        candidate_digest=candidate_digest,
        report_digest=report_digest,
        protocol_digest=protocol_digest,
        permission_digest=permission_digest,
        actor="operator",
        expires_at=expires_at,
        consumed_at=None,
    )
    event = _granted(state, row, now)
    with transaction(state.connection):
        PromotionRepository().insert_approval(state.connection, row)
        state.audit.append(state.connection, event)
    return row


def stage_promotion(
    state: TrustedState,
    *,
    approval_id: str,
    skill_id: str,
    version_id: str,
    digest: str,
) -> str:
    """Record a staged attempt. This does not move the active pointer."""
    approval = _required(state, approval_id)
    if approval.kind != "promotion":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "experiment approval cannot stage installation",
        )
    existing = PromotionRepository().open_attempt(state.connection, approval_id)
    if existing is not None:
        return existing.id
    attempt = StoredAttempt(
        id=str(uuid4()),
        skill_id=skill_id,
        version_id=version_id,
        digest=digest,
        approval_id=approval_id,
        state="staged",
    )
    with transaction(state.connection):
        PromotionRepository().insert_attempt(state.connection, attempt)
    return attempt.id


def promote(
    state: TrustedState,
    store: Path,
    *,
    approval_id: str,
    skill_id: str,
    version_id: str,
    now: datetime,
    evolution_run_id: str | None = None,
) -> None:
    """Consume one promotion approval and move the pointer in one transaction.

    The report comes from the evaluator store, not from the caller. When
    ``evolution_run_id`` is set, that run becomes promoted in the same commit.
    """
    approval = _required(state, approval_id)
    stored = load_report(state, approval.report_digest)
    if stored.skill_id != skill_id or stored.version_id != version_id:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report does not belong to this version",
        )
    report = stored.report
    _eligible(approval, report, now)
    data = read_bundle(store, report.candidate_digest)
    if capability_digest(_manifest(data)) != approval.permission_digest:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "permission profile does not match the approval",
        )
    if report.protocol_digest != approval.protocol_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "protocol digest does not match the approval",
        )
    if (
        version_status(state.connection, version_id)
        != SkillVersionState.awaiting_approval.value
    ):
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "version is not awaiting approval",
        )
    accept_promotion(report, approval.report_digest, approval.candidate_digest)
    if evolution_run_id is not None and report.run_id != evolution_run_id:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report does not belong to this run",
        )
    with TaskLease(state.state_dir, approval_id):
        _commit(
            state,
            approval,
            report,
            skill_id,
            version_id,
            now,
            evolution_run_id=evolution_run_id,
        )


def _commit(
    state: TrustedState,
    approval: StoredApproval,
    report: VerdictReport,
    skill_id: str,
    version_id: str,
    now: datetime,
    *,
    evolution_run_id: str | None,
) -> None:
    if evolution_run_id is not None:
        run = EvolutionRepository().get_run(state.connection, evolution_run_id)
        if (
            run.edi_instance_id != state.identity.id
            or run.state != EvolutionRunState.awaiting_promotion_approval.value
        ):
            raise DomainError(
                DomainErrorCode.invalid_transition,
                "evolution run is not awaiting promotion",
            )
    attempt_id = stage_promotion(
        state,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=version_id,
        digest=approval.candidate_digest,
    )
    domain_report = domain_pass(report)
    previous = active_version_id(state.connection, skill_id)
    previous_status = (
        None if previous is None else version_status(state.connection, previous)
    )
    transition_skill_version(
        SkillVersionState.awaiting_approval,
        SkillVersionState.active,
        "operator",
        report=domain_report,
        candidate_digest=report.candidate_digest,
    )
    if previous is not None and previous_status is not None:
        transition_skill_version(
            previous_status, SkillVersionState.inactive, "host_recovery"
        )
    event = _event(state, approval, now)
    repository = PromotionRepository()
    with transaction(state.connection):
        repository.point(
            state.connection,
            skill_id=skill_id,
            version_id=version_id,
            digest=approval.candidate_digest,
            expected_status=SkillVersionState.awaiting_approval.value,
            previous_id=previous,
            previous_status=previous_status,
        )
        repository.consume(state.connection, approval.id, now=now)
        repository.mark_attempt(state.connection, attempt_id, "committed")
        state.audit.append(state.connection, event)
        if evolution_run_id is not None:
            _mark_promoted(state, evolution_run_id, report, approval, now)


def domain_pass(report: VerdictReport) -> EvaluationReport:
    """The domain view of a stored PASS report for a pointer transition."""
    return EvaluationReport(
        schema_version=1,
        id=report.run_id,
        run_id=report.run_id,
        candidate_digest=report.candidate_digest,
        baseline=report.baseline,
        protocol_digest=report.protocol_digest,
        image_digest=report.image_digest,
        verdict=Verdict(report.verdict),
    )


def reconcile_promotion(
    state: TrustedState, store: Path, *, now: datetime
) -> tuple[str, ...]:
    """Run promotion recovery on demand. ``open_state`` also runs it."""
    return recover_promotions(state, store, now=now)


def _eligible(approval: StoredApproval, report: VerdictReport, now: datetime) -> None:
    if approval.kind != "promotion":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "experiment approval cannot install a skill",
        )
    if approval.consumed_at is not None or approval.expires_at <= now:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "approval is expired or already consumed",
        )
    if (
        approval.candidate_digest != report.candidate_digest
        or approval.report_digest != report.digest
    ):
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "approval digest does not match the report",
        )


def _required(state: TrustedState, approval_id: str) -> StoredApproval:
    row = PromotionRepository().get_approval(state.connection, approval_id)
    if row is None:
        raise PersistenceError("approval is missing")
    return row


def _manifest(data: bytes) -> SkillManifest:
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise PersistenceError("bundle is not a package")
    members = parsed.get("members")
    if not isinstance(members, list):
        raise PersistenceError("bundle is not a package")
    for member in members:
        if not isinstance(member, dict) or member.get("path") != "manifest.json":
            continue
        body = member.get("body")
        if not isinstance(body, str):
            break
        return SkillManifest.model_validate_json(base64.b64decode(body))
    raise PersistenceError("manifest is absent")


def _mark_promoted(
    state: TrustedState,
    run_id: str,
    report: VerdictReport,
    approval: StoredApproval,
    now: datetime,
) -> None:
    """Move the evolution run inside the caller's transaction. The bundle stays."""
    repository = EvolutionRepository()
    transition_evolution_run(
        EvolutionRunState.awaiting_promotion_approval,
        EvolutionRunState.promoted,
        "operator",
        report=domain_pass(report),
        candidate_digest=report.candidate_digest,
    )
    repository.update_state(
        state.connection,
        run_id,
        EvolutionRunState.awaiting_promotion_approval.value,
        EvolutionRunState.promoted.value,
    )
    state.audit.append(state.connection, _promoted(state, run_id, approval, now))


def _promoted(
    state: TrustedState, run_id: str, approval: StoredApproval, now: datetime
) -> AuditEvent:
    evidence = {
        "approval_id": approval.id,
        "candidate_digest": approval.candidate_digest,
        "report_digest": approval.report_digest,
    }
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="operator",
        action="evolution.promoted",
        target=run_id,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _event(state: TrustedState, approval: StoredApproval, now: datetime) -> AuditEvent:
    evidence = {
        "approval_id": approval.id,
        "candidate_digest": approval.candidate_digest,
        "report_digest": approval.report_digest,
    }
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="operator",
        action="promotion.committed",
        target=approval.id,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _granted(state: TrustedState, row: StoredApproval, now: datetime) -> AuditEvent:
    evidence = {
        "candidate_digest": row.candidate_digest,
        "expires_at": row.expires_at.isoformat(),
        "kind": row.kind,
        "report_digest": row.report_digest,
    }
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="operator",
        action="approval.granted",
        target=row.id,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
