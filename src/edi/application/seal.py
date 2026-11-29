"""Seal one validated attempt. This does not evaluate or install the skill."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.catalog import artifact_dir
from edi.application.evolution import note_deadline
from edi.application.promotion import capability_digest
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_relative_path
from edi.domain.models import AuditEvent, EvolutionRunState
from edi.domain.transitions import SkillVersionState, transition_evolution_run
from edi.evolution.seal import risk_summary, risk_text, validated_members
from edi.persistence.sqlite.repositories import (
    EvolutionRepository,
    SkillRepository,
    StoredCandidateSeal,
    StoredEvolutionRun,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    read_bundle,
    store_bundle,
    transaction,
)
from edi.skills.bundle import canonical_package
from edi.skills.contract import ReviewedImage


@dataclass(frozen=True)
class SealResult:
    """The sealed digest and the host risk text. File bodies are not included."""

    run_id: str
    candidate_digest: str
    state: str
    risk: str


def seal_candidate(
    state: TrustedState,
    run_id: str,
    image: ReviewedImage,
    *,
    now: datetime,
) -> SealResult:
    """Validate the latest package, store its digest, and mark the run ready."""
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    if run.state != EvolutionRunState.generating.value:
        raise PersistenceError("evolution run is not generating")
    if note_deadline(state, run, now):
        raise PersistenceError("evolution deadline passed")
    attempt = repository.valid_attempt(state.connection, run.id)
    files = _read_attempt(state.state_dir, run.id, attempt)
    package = validated_members(files, image)
    if package.image_digest != image.image_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "package image does not match the reviewed image",
        )
    members = dict(package.members)
    data, digest = canonical_package(members)
    if digest != package.digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "package digest does not match the canonical bytes",
        )
    baseline_members = _baseline_members(state.state_dir, run.baseline)
    summary = risk_summary(members, baseline_members, package.contract.manifest)
    risk = risk_text(summary)
    store_bundle(artifact_dir(state.state_dir), data, digest)
    version_id = str(uuid4())
    seal = StoredCandidateSeal(
        run_id=run.id,
        candidate_digest=digest,
        proposal_digest=run.proposal_digest,
        baseline=run.baseline,
        model_ref=run.model_ref,
        image_digest=package.image_digest,
        protocol_digest=run.protocol_digest,
        permission_digest=capability_digest(package.contract.manifest),
        attempt_count=repository.count_attempts(state.connection, run.id),
        risk=risk,
        sealed_at=now,
    )
    with transaction(state.connection):
        current = repository.get_run(state.connection, run.id)
        if current.state != EvolutionRunState.generating.value:
            raise PersistenceError("evolution run is not generating")
        manifest = package.contract.manifest
        skills = SkillRepository()
        skills.insert_skill(state.connection, manifest.skill_id, manifest.purpose)
        skills.insert_version(
            state.connection,
            version_id,
            manifest.skill_id,
            digest,
            SkillVersionState.packaged.value,
            package.contract.input_schema_digest,
            package.contract.output_schema_digest,
            now,
        )
        repository.insert_seal(state.connection, seal)
        target = transition_evolution_run(
            EvolutionRunState.generating,
            EvolutionRunState.candidate_ready,
            "application",
        )
        repository.update_state(
            state.connection,
            run.id,
            EvolutionRunState.generating.value,
            target.value,
        )
        state.audit.append(
            state.connection,
            _event(
                state,
                run,
                now,
                {
                    "baseline": run.baseline,
                    "candidate_digest": digest,
                    "file_count": len(members),
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    stored = repository.get_seal(state.connection, run.id)
    return SealResult(run.id, stored.candidate_digest, target.value, stored.risk)


def _read_attempt(state_dir: Path, run_id: str, attempt: int) -> dict[str, str]:
    directory = state_dir / "experiments" / run_id / f"attempt-{attempt}"
    if not directory.is_dir():
        raise PersistenceError("candidate package is absent")
    files: dict[str, str] = {}
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "path escaped the worktree",
            )
        relative = path.relative_to(directory).as_posix()
        parse_relative_path(relative)
        files[relative] = path.read_text(encoding="utf-8")
    if not files:
        raise PersistenceError("candidate package is absent")
    return files


def _baseline_members(state_dir: Path, baseline: str) -> dict[str, bytes] | None:
    if baseline == "unsupported":
        return None
    data = read_bundle(artifact_dir(state_dir), baseline)
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise PersistenceError("baseline bundle is unreadable")
    entries = parsed.get("members")
    if not isinstance(entries, list):
        raise PersistenceError("baseline bundle is unreadable")
    members: dict[str, bytes] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise PersistenceError("baseline bundle is unreadable")
        path = entry.get("path")
        body = entry.get("body")
        if not isinstance(path, str) or not isinstance(body, str):
            raise PersistenceError("baseline bundle is unreadable")
        members[parse_relative_path(path)] = base64.b64decode(body, validate=True)
    return members


def _event(
    state: TrustedState,
    run: StoredEvolutionRun,
    now: datetime,
    evidence: dict[str, str | int],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="evolution.sealed",
        target=run.id,
        event_time=now,
        task_id=run.task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
