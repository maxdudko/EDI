"""Host registry use cases.

CLI handlers, skill source, and model output do not call these functions.
This module never moves the active pointer. Only ``promotion.promote`` and
``rollback.rollback`` do.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.transitions import SkillVersionState
from edi.persistence.sqlite.repositories import RegisteredVersion, SkillRepository
from edi.persistence.sqlite.store import store_bundle, transaction
from edi.skills.bundle import ValidatedPackage, canonical_package

_ENABLE_ACTORS = frozenset({"application", "operator"})


def seal_package(
    connection: sqlite3.Connection,
    store: Path,
    package: ValidatedPackage,
    version_id: str,
    created_at: datetime,
) -> str:
    """Store the canonical bytes and record a packaged version.

    The active pointer stays unset.
    """
    data, digest = canonical_package(dict(package.members))
    if digest != package.digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "package digest does not match the canonical bytes",
        )
    store_bundle(store, data, digest)
    manifest = package.contract.manifest
    skills = SkillRepository()
    with transaction(connection):
        skills.insert_skill(connection, manifest.skill_id, manifest.purpose)
        skills.insert_version(
            connection,
            version_id,
            manifest.skill_id,
            digest,
            SkillVersionState.packaged.value,
            package.contract.input_schema_digest,
            package.contract.output_schema_digest,
            created_at,
        )
    return digest


def discover(
    connection: sqlite3.Connection,
    purpose: str,
    input_schema_digest: str,
    output_schema_digest: str,
) -> tuple[RegisteredVersion, ...]:
    """Return enabled active versions for this purpose and contract."""
    return SkillRepository().discover(
        connection, purpose, input_schema_digest, output_schema_digest
    )


def list_versions(
    connection: sqlite3.Connection, skill_id: str
) -> tuple[RegisteredVersion, ...]:
    """Return every stored version, including historical ones."""
    return SkillRepository().list_versions(connection, skill_id)


def set_enabled(
    connection: sqlite3.Connection,
    skill_id: str,
    enabled: bool,
    actor: str,
) -> None:
    """Enable or disable a skill without changing its active pointer."""
    if actor not in _ENABLE_ACTORS:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )
    with transaction(connection):
        SkillRepository().set_disabled(connection, skill_id, not enabled)
