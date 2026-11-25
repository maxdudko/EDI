"""Run the active skill version for a task.

Only the active pointer is used. The bundle comes from the artifact store and
is validated again before it reaches the sandbox. A run does not change the
pointer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent
from edi.domain.transitions import SkillVersionState
from edi.persistence.sqlite.repositories import RegisteredVersion, SkillRepository
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    transaction,
)
from edi.security.qualification import Binding, Qualification
from edi.skills.bundle import open_sealed
from edi.skills.contract import ReviewedImage
from edi.skills.execute import Runner, SkillRunReceipt, execute


@dataclass(frozen=True)
class ActiveRun:
    """One run of the active version. ``receipt.denial`` is set on refusal."""

    skill_id: str
    version_id: str
    digest: str
    receipt: SkillRunReceipt


def run_active_skill(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    task_id: str,
    qualification: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
    payload: object,
    scratch: Path,
    now: datetime,
    runner: Runner | None = None,
) -> ActiveRun:
    """Load the active digest, run it in the sandbox, and audit it on the task."""
    state.tasks.get(state.connection, task_id)
    version = _active(state, skill_id)
    package = open_sealed(
        read_bundle(store, version.digest),
        ReviewedImage(
            image_digest=binding.image_digest.removeprefix("sha256:"), packages=[]
        ),
    )
    if package.digest != version.digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "active bundle does not match the pointer",
        )
    try:
        receipt = execute(
            package,
            binding,
            qualification,
            traces,
            scratch,
            role="promoted",
            payload=payload,
            runner=runner,
        )
    except BaseException:
        _record(state, version, task_id, "failed", now)
        raise
    outcome = "ok" if receipt.denial is None else "denied"
    _record(state, version, task_id, outcome, now)
    return ActiveRun(skill_id, version.version_id, version.digest, receipt)


def _active(state: TrustedState, skill_id: str) -> RegisteredVersion:
    pointer = active_version_id(state.connection, skill_id)
    if pointer is None:
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "skill has no active version",
        )
    for version in SkillRepository().list_versions(state.connection, skill_id):
        if version.version_id != pointer:
            continue
        if version.disabled:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "skill is disabled",
            )
        if version.status != SkillVersionState.active.value:
            raise DomainError(
                DomainErrorCode.invalid_transition,
                "active pointer does not name an active version",
            )
        return version
    raise PersistenceError("active version is missing")


def _record(
    state: TrustedState,
    version: RegisteredVersion,
    task_id: str,
    outcome: str,
    now: datetime,
) -> None:
    evidence = {
        "digest": version.digest,
        "outcome": outcome,
        "version_id": version.version_id,
    }
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="skill.run",
        target=version.skill_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(state.connection, event)
