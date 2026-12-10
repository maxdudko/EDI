"""Reactivate a previously promoted skill digest.

The committed promotion row stays as it was. User files are not restored.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.promotion import capability_digest, domain_pass
from edi.application.reports import load_report
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent, SkillManifest
from edi.domain.transitions import SkillVersionState, transition_skill_version
from edi.evaluation.provenance import host_cycle_receipt
from edi.persistence.sqlite.repositories import PromotionRepository, StoredAttempt
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    transaction,
    version_status,
)

USER_FILE_WARNING = (
    "Rollback restores the skill version only. It does not undo committed user files."
)


@dataclass(frozen=True)
class RollbackReport:
    """Compatibility result. The warning is present for every outcome."""

    eligible: bool
    digest: str
    checks: tuple[tuple[str, str], ...]
    warning: str = USER_FILE_WARNING


def cycle_receipt(state: TrustedState, root: Path) -> dict[str, object]:
    """Build the public cycle receipt from rollback audit rows.

    A digest is shown only when ``rollback.operator`` recorded it. This does
    not score a holdout.
    """
    rows = tuple(
        event.evidence
        for event in state.audit.list_for_instance(state.connection, state.identity.id)
        if event.action == "rollback.operator"
    )
    return host_cycle_receipt(root, rows)


def rollback_targets(state: TrustedState, skill_id: str) -> tuple[str, ...]:
    """Return digests with a committed promotion attempt for this skill."""
    return tuple(
        attempt.digest
        for attempt in PromotionRepository().list_attempts(
            state.connection, "committed"
        )
        if attempt.skill_id == skill_id
    )


def qualify_rollback(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    digest: str,
    image_digest: str,
) -> RollbackReport:
    """Check a prior digest. This does not change the active pointer."""
    attempt = _committed(state, skill_id, digest)
    if attempt is None:
        return _report(digest, (("attempt", "missing"),))
    try:
        data = read_bundle(store, digest)
    except (PersistenceError, DomainError, OSError):
        return _report(digest, (("attempt", "pass"), ("bundle", "unavailable")))
    approval = PromotionRepository().get_approval(state.connection, attempt.approval_id)
    if approval is None:
        return _report(
            digest, (("attempt", "pass"), ("bundle", "pass"), ("permission", "missing"))
        )
    manifest = _manifest(data)
    permission = (
        "pass"
        if capability_digest(manifest) == approval.permission_digest
        else "mismatch"
    )
    image = "pass" if _lock_image(data) == image_digest else "mismatch"
    checks = (
        ("attempt", "pass"),
        ("bundle", "pass"),
        ("permission", permission),
        ("image", image),
        ("report", _stored_pass(state, approval.report_digest, digest)),
    )
    return _report(digest, checks)


def rollback(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    digest: str,
    image_digest: str,
    actor: str,
    now: datetime,
) -> RollbackReport:
    """Switch the active pointer to a qualified prior digest."""
    if actor != "operator":
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )
    report = qualify_rollback(
        state, store, skill_id=skill_id, digest=digest, image_digest=image_digest
    )
    if not report.eligible:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "rollback target is not eligible",
        )
    attempt = _committed(state, skill_id, digest)
    if attempt is None:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "rollback target is not eligible",
        )
    current = active_version_id(state.connection, skill_id)
    if current is None or current == attempt.version_id:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "version is already active",
        )
    current_status = version_status(state.connection, current)
    target_status = version_status(state.connection, attempt.version_id)
    approval = PromotionRepository().get_approval(state.connection, attempt.approval_id)
    if approval is None:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "rollback target is not eligible",
        )
    domain_report = domain_pass(load_report(state, approval.report_digest).report)
    transition_skill_version(
        current_status, SkillVersionState.inactive, "host_recovery"
    )
    transition_skill_version(
        target_status,
        SkillVersionState.active,
        "host_recovery",
        report=domain_report,
        candidate_digest=digest,
    )
    previous_digest = _digest_for_version(state, current)
    event = _event(state, previous_digest, digest, now)
    with transaction(state.connection):
        PromotionRepository().point(
            state.connection,
            skill_id=skill_id,
            version_id=attempt.version_id,
            digest=digest,
            expected_status=target_status,
            previous_id=current,
            previous_status=current_status,
        )
        state.audit.append(state.connection, event)
    return report


def _stored_pass(state: TrustedState, report_digest: str, digest: str) -> str:
    try:
        stored = load_report(state, report_digest)
    except (PersistenceError, DomainError):
        return "missing"
    report = stored.report
    if report.verdict != "PASS" or report.candidate_digest != digest:
        return "mismatch"
    return "pass"


def _committed(state: TrustedState, skill_id: str, digest: str) -> StoredAttempt | None:
    for attempt in PromotionRepository().list_attempts(state.connection, "committed"):
        if attempt.skill_id == skill_id and attempt.digest == digest:
            return attempt
    return None


def _report(digest: str, checks: tuple[tuple[str, str], ...]) -> RollbackReport:
    eligible = all(status == "pass" for _name, status in checks)
    return RollbackReport(eligible, digest, checks)


def _manifest(data: bytes) -> SkillManifest:
    return SkillManifest.model_validate_json(_member(data, "manifest.json"))


def _lock_image(data: bytes) -> str:
    parsed = json.loads(_member(data, "dependencies.lock"))
    if not isinstance(parsed, dict):
        return ""
    image = parsed.get("image_digest")
    if not isinstance(image, str):
        return ""
    return image


def _member(data: bytes, path: str) -> bytes:
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise PersistenceError("bundle is not a package")
    members = parsed.get("members")
    if not isinstance(members, list):
        raise PersistenceError("bundle is not a package")
    for member in members:
        if not isinstance(member, dict) or member.get("path") != path:
            continue
        body = member.get("body")
        if isinstance(body, str):
            return base64.b64decode(body)
    raise PersistenceError("bundle member is absent")


def _digest_for_version(state: TrustedState, version_id: str) -> str:
    row = state.connection.execute(
        "SELECT digest FROM skill_versions WHERE id = ?",
        (version_id,),
    ).fetchone()
    if row is None:
        raise PersistenceError("version is missing")
    return str(row[0])


def _event(
    state: TrustedState, previous_digest: str, restored_digest: str, now: datetime
) -> AuditEvent:
    evidence = {
        "actor": "operator",
        "previous_digest": previous_digest,
        "restored_digest": restored_digest,
    }
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="operator",
        action="rollback.operator",
        target=restored_digest,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
