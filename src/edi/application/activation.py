"""Install one approved evolution candidate.

Checks finish before any promotion write. The pointer, the consumed approval,
and the promoted run commit together. Restart can finish a run whose pointer
already names the approved digest, and it does not move that pointer.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.baseline import load_baseline
from edi.application.catalog import artifact_dir
from edi.application.evolution import expire_promotion_waits, note_deadline
from edi.application.promotion import capability_digest, domain_pass, promote
from edi.application.reports import RecordedReport, load_report
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent, EvolutionRunState, SkillManifest
from edi.domain.transitions import SkillVersionState, transition_evolution_run
from edi.evaluation.revision import load_revision, revision_digest
from edi.evaluation.verdict import accept_promotion
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    PromotionRepository,
    SkillRepository,
    StoredApproval,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    transaction,
    version_status,
)
from edi.security.qualification import Binding


@dataclass(frozen=True)
class InstalledCandidate:
    """The active version after one evolution install. The bundle is unchanged."""

    run_id: str
    skill_id: str
    version_id: str
    candidate_digest: str


def install_candidate(
    state: TrustedState,
    run_id: str,
    vault: Path,
    repo: Path,
    *,
    now: datetime,
) -> InstalledCandidate:
    """Recheck the sealed PASS, then install that exact digest."""
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    if note_deadline(state, run, now):
        expire_promotion_waits(state, now=now)
        raise PersistenceError("evolution deadline passed")
    approval = PromotionRepository().promotion_for_run(state.connection, run.id)
    if approval is not None and (
        approval.consumed_at is not None or approval.expires_at <= now
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "approval is expired or already consumed",
        )
    if run.state != EvolutionRunState.awaiting_promotion_approval.value:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "evolution run is not awaiting promotion",
        )
    if approval is None or approval.actor != "operator":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "promotion approval is missing",
        )
    stored = load_report(state, approval.report_digest)
    report = stored.report
    if (
        not stored.official
        or report.verdict != "PASS"
        or report.digest != approval.report_digest
        or report.candidate_digest != approval.candidate_digest
        or report.protocol_digest != approval.protocol_digest
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    sealed = repository.get_seal(state.connection, run.id)
    if (
        sealed.candidate_digest != report.candidate_digest
        or sealed.image_digest != report.image_digest
        or sealed.permission_digest != approval.permission_digest
        or sealed.baseline != report.baseline
        or sealed.baseline != run.baseline
    ):
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "seal does not match the report",
        )
    store = artifact_dir(state.state_dir)
    data = read_bundle(store, report.candidate_digest)
    if capability_digest(_manifest(data)) != approval.permission_digest:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "permission profile does not match the approval",
        )
    binding = _binding(vault)
    image = binding.image_digest.removeprefix("sha256:")
    if image != report.image_digest or image != sealed.image_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "image digest does not match the approval",
        )
    record = load_revision(
        vault / "corpus",
        repo,
        image_digest=sealed.image_digest,
        policy_digest=binding.policy_digest,
        created_at=_created(vault),
    )
    if revision_digest(record) != report.protocol_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "protocol digest does not match the approval",
        )
    baseline = _baseline(vault)
    if baseline != report.baseline or baseline != sealed.baseline:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "baseline does not match the report",
        )
    _current_baseline(state, stored.skill_id, baseline)
    if (
        version_status(state.connection, stored.version_id)
        != SkillVersionState.awaiting_approval.value
    ):
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "version is not awaiting approval",
        )
    accept_promotion(report, approval.report_digest, approval.candidate_digest)
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=stored.skill_id,
        version_id=stored.version_id,
        now=now,
        evolution_run_id=run.id,
    )
    return InstalledCandidate(
        run.id, stored.skill_id, stored.version_id, report.candidate_digest
    )


def finish_committed_runs(state: TrustedState, *, now: datetime) -> tuple[str, ...]:
    """Mark runs promoted when the pointer already names the approved digest.

    The active pointer is not moved.
    """
    repository = EvolutionRepository()
    ready: list[tuple[str, StoredApproval, RecordedReport]] = []
    for run in repository.list_in_state(
        state.connection, EvolutionRunState.awaiting_promotion_approval.value
    ):
        if run.edi_instance_id != state.identity.id:
            continue
        approval = PromotionRepository().promotion_for_run(state.connection, run.id)
        if approval is None or approval.consumed_at is None:
            continue
        try:
            stored = load_report(state, approval.report_digest)
        except PersistenceError:
            continue
        if (
            stored.report.verdict != "PASS"
            or stored.report.candidate_digest != approval.candidate_digest
        ):
            continue
        pointer = active_version_id(state.connection, stored.skill_id)
        if pointer != stored.version_id:
            continue
        if version_status(state.connection, stored.version_id) != "active":
            continue
        if _version_digest(state, stored.skill_id, stored.version_id) != (
            approval.candidate_digest
        ):
            continue
        ready.append((run.id, approval, stored))
    if not ready:
        return ()
    finished: list[str] = []
    with transaction(state.connection):
        for run_id, approval, stored in ready:
            current = repository.get_run(state.connection, run_id)
            if current.state != EvolutionRunState.awaiting_promotion_approval.value:
                continue
            if (
                active_version_id(state.connection, stored.skill_id)
                != stored.version_id
            ):
                continue
            transition_evolution_run(
                EvolutionRunState.awaiting_promotion_approval,
                EvolutionRunState.promoted,
                "operator",
                report=domain_pass(stored.report),
                candidate_digest=stored.report.candidate_digest,
            )
            repository.update_state(
                state.connection,
                run_id,
                EvolutionRunState.awaiting_promotion_approval.value,
                EvolutionRunState.promoted.value,
            )
            state.audit.append(
                state.connection,
                _promoted(state, run_id, approval, now),
                secret=stored_secret(state.state_dir),
            )
            finished.append(run_id)
    return tuple(finished)


def _current_baseline(state: TrustedState, skill_id: str, baseline: str) -> None:
    pointer = active_version_id(state.connection, skill_id)
    if baseline == "unsupported":
        if pointer is not None:
            raise DomainError(
                DomainErrorCode.digest_mismatch,
                "baseline does not match the report",
            )
        return
    if pointer is None or _version_digest(state, skill_id, pointer) != baseline:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "baseline does not match the report",
        )


def _version_digest(state: TrustedState, skill_id: str, version_id: str) -> str:
    for version in SkillRepository().list_versions(state.connection, skill_id):
        if version.version_id == version_id:
            return version.digest
    raise PersistenceError("version is missing")


def _binding(vault: Path) -> Binding:
    return Binding.model_validate_json(
        (vault / "qualification" / "binding.json").read_text(encoding="utf-8")
    )


def _created(vault: Path) -> str:
    payload = json.loads((vault / "revision.json").read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise DomainError(DomainErrorCode.invalid_permission, "revision time is absent")
    created = payload.get("created_at")
    if not isinstance(created, str) or created == "":
        raise DomainError(DomainErrorCode.invalid_permission, "revision time is absent")
    return created


def _baseline(vault: Path) -> str:
    payload = load_baseline(vault)
    baseline = payload.get("baseline")
    if not isinstance(baseline, str):
        raise DomainError(DomainErrorCode.invalid_permission, "baseline is absent")
    return baseline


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
