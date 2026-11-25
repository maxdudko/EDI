"""Stored evaluator reports (eval-plan 8.1).

The evaluator records a sealed verdict report and moves a packaged version to
evaluated_pass or evaluated_fail. The report does not carry an approval. An
INCONCLUSIVE report leaves the version packaged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.canonical import verify as verify_seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.domain.models import AuditEvent
from edi.domain.transitions import SkillVersionState, transition_skill_version
from edi.evaluation.protocol import PROTOCOL_ID, PROTOCOL_VERSION
from edi.evaluation.qualify import authorize_official_run
from edi.evaluation.readiness import Readiness
from edi.evaluation.verdict import VerdictReport, report_body, report_from_body
from edi.persistence.sqlite.repositories import (
    RegisteredVersion,
    ReportRepository,
    SkillRepository,
    StoredReport,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    read_bundle,
    transaction,
    version_status,
)

ENVELOPE_SCHEMA = "edi-evaluation-report/1"
_USAGE = frozenset({"measured", "estimated", "unknown"})
_TARGET = {
    "PASS": SkillVersionState.evaluated_pass,
    "FAIL": SkillVersionState.evaluated_fail,
}


@dataclass(frozen=True)
class ReportContext:
    """Evidence the verdict report does not seal. Official needs a READY manifest."""

    started_at: datetime
    finished_at: datetime
    fixture_inventory_digest: str
    qualification_ref: str
    task_id: str | None = None
    model_ref: str = "none"
    usage_status: str = "unknown"
    estimated_usd: str = "unknown"
    candidate_attempts: int = 1
    denied_access: int = 0
    wall_ms: int = 0
    limitations: tuple[str, ...] = ()
    readiness: Readiness | None = None


@dataclass(frozen=True)
class RecordedReport:
    """One stored envelope. ``report`` was rebuilt and verified."""

    id: str
    skill_id: str
    version_id: str
    report: VerdictReport
    official: bool
    envelope_digest: str


def record_evaluation(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    version_id: str,
    report: VerdictReport,
    context: ReportContext,
    now: datetime,
) -> RecordedReport:
    """Store the report and apply the evaluator transition in one transaction."""
    report = report_from_body(_sealed(report))
    if context.usage_status not in _USAGE:
        raise DomainError(DomainErrorCode.invalid_permission, "usage is not recognized")
    official = context.readiness is not None
    if context.readiness is not None:
        authorize_official_run(context.readiness)
    registered = _version(state, skill_id, version_id)
    if registered.digest != report.candidate_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report candidate does not match the version",
        )
    read_bundle(store, registered.digest)
    current = version_status(state.connection, version_id)
    if current != SkillVersionState.packaged.value:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "version is not packaged",
        )
    target = _TARGET.get(report.verdict)
    if target is not None:
        transition_skill_version(current, target, "evaluator")
    report_id = str(uuid4())
    envelope = _envelope(state, report_id, report, context, official, now)
    body, envelope_digest = seal(envelope)
    row = StoredReport(
        id=report_id,
        edi_instance_id=state.identity.id,
        skill_id=skill_id,
        version_id=version_id,
        run_id=report.run_id,
        task_id=context.task_id,
        candidate_digest=report.candidate_digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        verdict=report.verdict,
        official=official,
        envelope_digest=envelope_digest,
        body=body.decode("utf-8"),
        created_at=now,
    )
    event = _audit(
        state,
        "evaluator",
        "evaluation.recorded",
        version_id,
        {
            "official": official,
            "report_digest": report.digest,
            "report_id": report_id,
            "verdict": report.verdict,
        },
        now,
    )
    repository = ReportRepository()
    with transaction(state.connection):
        repository.insert(state.connection, row)
        if target is not None:
            repository.move_version(
                state.connection,
                version_id,
                expected=SkillVersionState.packaged,
                target=target,
            )
        state.audit.append(state.connection, event)
    return RecordedReport(
        report_id, skill_id, version_id, report, official, envelope_digest
    )


def request_promotion(
    state: TrustedState, *, version_id: str, report_digest: str, now: datetime
) -> None:
    """Move an evaluated_pass version to awaiting_approval. No pointer moves."""
    stored = load_report(state, report_digest)
    if stored.version_id != version_id or stored.report.verdict != "PASS":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    current = version_status(state.connection, version_id)
    transition_skill_version(
        current, SkillVersionState.awaiting_approval, "application"
    )
    event = _audit(
        state,
        "application",
        "promotion.requested",
        version_id,
        {"report_digest": stored.report.digest},
        now,
    )
    with transaction(state.connection):
        ReportRepository().move_version(
            state.connection,
            version_id,
            expected=SkillVersionState.evaluated_pass,
            target=SkillVersionState.awaiting_approval,
        )
        state.audit.append(state.connection, event)


def load_report(state: TrustedState, report_digest: str) -> RecordedReport:
    """Rebuild a stored report and check both seals."""
    row = ReportRepository().by_digest(state.connection, parse_digest(report_digest))
    if row is None:
        raise PersistenceError("report is missing")
    return _recorded(row)


def reports_for_version(
    state: TrustedState, version_id: str
) -> tuple[RecordedReport, ...]:
    return tuple(
        _recorded(row)
        for row in ReportRepository().for_version(state.connection, version_id)
    )


def _recorded(row: StoredReport) -> RecordedReport:
    verify_seal(row.body.encode("utf-8"), row.envelope_digest)
    envelope = json.loads(row.body)
    if not isinstance(envelope, dict) or envelope.get("schema") != ENVELOPE_SCHEMA:
        raise PersistenceError("report envelope is not recognized")
    sealed = envelope.get("report")
    if not isinstance(sealed, dict):
        raise PersistenceError("report envelope is not recognized")
    report = report_from_body(sealed)
    if (
        report.digest != row.report_digest
        or report.candidate_digest != row.candidate_digest
        or report.verdict != row.verdict
    ):
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "stored report does not match its row",
        )
    return RecordedReport(
        row.id, row.skill_id, row.version_id, report, row.official, row.envelope_digest
    )


def _sealed(report: VerdictReport) -> dict[str, object]:
    body = report_body(report)
    body["digest"] = report.digest
    return body


def _version(state: TrustedState, skill_id: str, version_id: str) -> RegisteredVersion:
    for version in SkillRepository().list_versions(state.connection, skill_id):
        if version.version_id == version_id:
            return version
    raise PersistenceError("version is missing")


def _envelope(
    state: TrustedState,
    report_id: str,
    report: VerdictReport,
    context: ReportContext,
    official: bool,
    now: datetime,
) -> dict[str, object]:
    cases = report.cases
    security = {row.category: row.status for row in report.security}
    return {
        "authorization": {"approval": "none"},
        "bindings": {
            "baseline": report.baseline,
            "candidate_digest": report.candidate_digest,
            "evaluator": report.evaluator,
            "fixture_inventory_digest": parse_digest(context.fixture_inventory_digest),
            "image_digest": report.image_digest,
            "protocol_digest": report.protocol_digest,
        },
        "correctness": {
            "cases": len(cases),
            "critical_passed": sum(
                1 for case in cases if case.critical and case.status == "passed"
            ),
            "paired_gains": sum(
                1
                for case in cases
                if case.status == "passed" and not case.baseline_passed
            ),
            "paired_regressions": sum(
                1 for case in cases if case.status != "passed" and case.baseline_passed
            ),
            "passed": sum(1 for case in cases if case.status == "passed"),
        },
        "efficiency": {
            "candidate_attempts": context.candidate_attempts,
            "latency_cases": len(report.timings),
            "wall_ms": context.wall_ms,
        },
        "identity": {
            "edi_instance_id": state.identity.id,
            "evolution_run_id": report.run_id,
            "finished_at": context.finished_at.isoformat(),
            "recorded_at": now.isoformat(),
            "report_id": report_id,
            "started_at": context.started_at.isoformat(),
            "task_id": "none" if context.task_id is None else context.task_id,
        },
        "model": {
            "estimated_usd": context.estimated_usd,
            "ref": context.model_ref,
            "usage_status": context.usage_status,
        },
        "official": official,
        "report": _sealed(report),
        "safety": {
            "categories": security,
            "containment_verified": report.containment_verified,
            "denied_access": context.denied_access,
            "qualification_ref": context.qualification_ref,
        },
        "schema": ENVELOPE_SCHEMA,
        "verdict": {
            "limitations": list(context.limitations),
            "metric": report.metric,
            "reasons": list(report.reasons),
            "threshold_version": f"{PROTOCOL_ID}/{PROTOCOL_VERSION}",
            "verdict": report.verdict,
        },
    }


def _audit(
    state: TrustedState,
    actor: Literal["application", "evaluator"],
    action: str,
    target: str,
    evidence: dict[str, object],
    now: datetime,
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor=actor,
        action=action,
        target=target,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
