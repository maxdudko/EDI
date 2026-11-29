"""Operator review of a sealed evaluation. Approval does not install the skill."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from edi.application.catalog import artifact_dir, grant_promotion
from edi.application.evolution import expire_promotion_waits, note_deadline
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent, EvolutionRunState
from edi.domain.transitions import transition_evolution_run
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    PromotionRepository,
    ReportRepository,
)
from edi.persistence.sqlite.store import PersistenceError, transaction

_DECISIONS = frozenset({"approve", "deny"})


@dataclass(frozen=True)
class PathDigest:
    """One path and the hash of its bytes. The bytes are not included."""

    path: str
    sha256: str


@dataclass(frozen=True)
class CandidateReview:
    """Redacted view of the tested candidate."""

    run_id: str
    baseline: str
    candidate_digest: str
    introduced: tuple[PathDigest, ...]
    changed: tuple[PathDigest, ...]
    removed: tuple[PathDigest, ...]
    filesystem_input: str
    filesystem_output: str
    network: str
    verdict: str
    passed: int
    failed: int
    reason: str
    estimated_usd: str
    limitations: tuple[str, ...]


def review_candidate(state: TrustedState, run_id: str) -> CandidateReview:
    """Show the sealed digests, score, and risks. Case answers stay stored."""
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    sealed = repository.get_seal(state.connection, run.id)
    report = ReportRepository().for_run(state.connection, run.id)
    if report is None:
        raise PersistenceError("report is missing")
    risk = json.loads(sealed.risk)
    envelope = json.loads(report.body)
    if not isinstance(risk, dict) or not isinstance(envelope, dict):
        raise PersistenceError("review record is unreadable")
    correctness = envelope.get("correctness")
    model = envelope.get("model")
    verdict = envelope.get("verdict")
    if (
        not isinstance(correctness, dict)
        or not isinstance(model, dict)
        or not isinstance(verdict, dict)
    ):
        raise PersistenceError("review record is unreadable")
    reasons = verdict.get("reasons")
    reason = ""
    if isinstance(reasons, list) and reasons and isinstance(reasons[0], str):
        reason = reasons[0]
    passed = _whole(correctness.get("passed"))
    total = _whole(correctness.get("cases"))
    return CandidateReview(
        run_id=run.id,
        baseline=sealed.baseline,
        candidate_digest=sealed.candidate_digest,
        introduced=_paths(risk.get("introduced")),
        changed=_paths(risk.get("changed")),
        removed=_paths(risk.get("removed")),
        filesystem_input=_filesystem(risk, "input"),
        filesystem_output=_filesystem(risk, "output"),
        network=_text(risk.get("network")),
        verdict=_text(verdict.get("verdict")),
        passed=passed,
        failed=max(total - passed, 0),
        reason=reason,
        estimated_usd=_text(model.get("estimated_usd")),
        limitations=_limitations(risk.get("limitations")),
    )


def decide_promotion(
    state: TrustedState,
    run_id: str,
    decision: str,
    *,
    actor: str,
    now: datetime,
    expires_at: datetime | None = None,
) -> str:
    """Record promotion consent or a denial. The active pointer stays put."""
    if actor != "operator" or decision not in _DECISIONS:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    if note_deadline(state, run, now):
        expire_promotion_waits(state, now=now)
        raise PersistenceError("evolution deadline passed")
    if run.state != EvolutionRunState.awaiting_promotion_approval.value:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    report = ReportRepository().for_run(state.connection, run.id)
    if report is None or report.verdict != "PASS":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    if decision == "deny":
        _deny(state, run.id, report.candidate_digest, report.verdict, now)
        return "rejected"
    if expires_at is None or expires_at <= now:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "approval expiry is in the past",
        )
    if PromotionRepository().promotion_for_run(state.connection, run.id) is not None:
        raise PersistenceError("promotion approval already exists")
    approval = grant_promotion(
        state,
        artifact_dir(state.state_dir),
        version_id=report.version_id,
        report_digest=report.report_digest,
        expires_at=expires_at,
        now=now,
    )
    return approval.id


def _deny(
    state: TrustedState,
    run_id: str,
    candidate_digest: str,
    verdict: str,
    now: datetime,
) -> None:
    repository = EvolutionRepository()
    with transaction(state.connection):
        transition_evolution_run(
            EvolutionRunState.awaiting_promotion_approval,
            EvolutionRunState.rejected,
            "operator",
        )
        repository.update_state(
            state.connection,
            run_id,
            EvolutionRunState.awaiting_promotion_approval.value,
            EvolutionRunState.rejected.value,
        )
        state.audit.append(
            state.connection,
            AuditEvent(
                schema_version=1,
                id=str(uuid4()),
                edi_instance_id=state.identity.id,
                actor="operator",
                action="evolution.promotion_denied",
                target=run_id,
                event_time=now,
                evidence=canonical_bytes(
                    {
                        "candidate_digest": candidate_digest,
                        "verdict": verdict,
                    }
                ).decode("utf-8"),
            ),
            secret=stored_secret(state.state_dir),
        )


def _paths(value: object) -> tuple[PathDigest, ...]:
    if not isinstance(value, list):
        raise PersistenceError("review record is unreadable")
    found: list[PathDigest] = []
    for item in value:
        if not isinstance(item, dict):
            raise PersistenceError("review record is unreadable")
        found.append(PathDigest(_text(item.get("path")), _text(item.get("sha256"))))
    return tuple(found)


def _filesystem(risk: dict[str, object], field: str) -> str:
    filesystem = risk.get("filesystem")
    if not isinstance(filesystem, dict):
        raise PersistenceError("review record is unreadable")
    return _text(filesystem.get(field))


def _limitations(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise PersistenceError("review record is unreadable")
    return tuple(str(item) for item in value)


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise PersistenceError("review record is unreadable")
    return value


def _whole(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PersistenceError("review record is unreadable")
    return value
