"""Persist a W1 baseline receipt for Evaluation Readiness.

The receipt is sealed against the protocol, inventory, and image. A changed
case hash invalidates it. This module does not grant a PASS or promotion.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.registry import discover
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.domain.models import AuditEvent
from edi.evaluation.baseline import BaselineReceipt, baseline_receipt
from edi.evaluation.protocol import ProtocolRecord
from edi.evaluation.revision import RevisionRecord, revision_digest
from edi.persistence.sqlite.store import transaction


@dataclass(frozen=True)
class BaselineRecord:
    """One persisted unsupported or active baseline."""

    receipt: BaselineReceipt
    evidence: dict[str, object]
    path: Path


def record_unsupported_baseline(
    state: TrustedState,
    *,
    record: ProtocolRecord | RevisionRecord,
    image_digest: str,
    purpose: str,
    input_schema_digest: str,
    output_schema_digest: str,
    vault: Path,
    now: datetime,
) -> BaselineRecord:
    """Seal unsupported after a registry search finds no permitted skill."""
    found = discover(
        state.connection,
        purpose,
        parse_digest(input_schema_digest),
        parse_digest(output_schema_digest),
    )
    if found:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "active skill blocks an unsupported baseline",
        )
    sealed = _seal(record, status="unsupported", skill_digest=None, image=image_digest)
    evidence = {
        "baseline": "unsupported",
        "digest": sealed.digest,
        "image_digest": sealed.image_digest,
        "inventory_digest": sealed.inventory_digest,
        "protocol_digest": sealed.protocol_digest,
        "purpose": purpose,
        "registry_matches": 0,
        "status": "unsupported",
    }
    return _persist(state, vault, sealed, evidence, now)


def record_active_baseline(
    state: TrustedState,
    *,
    record: ProtocolRecord,
    skill_digest: str,
    image_digest: str,
    vault: Path,
    now: datetime,
) -> BaselineRecord:
    """Seal one active skill digest against the protocol and image."""
    sealed = baseline_receipt(
        record,
        status="active",
        skill_digest=skill_digest,
        image_digest=image_digest,
    )
    evidence: dict[str, object] = {
        "baseline": sealed.skill_digest,
        "digest": sealed.digest,
        "image_digest": sealed.image_digest,
        "inventory_digest": sealed.inventory_digest,
        "protocol_digest": sealed.protocol_digest,
        "status": "active",
    }
    return _persist(state, vault, sealed, evidence, now)


def load_baseline(vault: Path) -> dict[str, object]:
    """Read the vault baseline receipt. Missing or malformed files raise."""
    path = vault / "baseline.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or "baseline" not in payload:
        raise DomainError(DomainErrorCode.invalid_permission, "baseline is absent")
    return payload


def _seal(
    record: ProtocolRecord | RevisionRecord,
    *,
    status: str,
    skill_digest: str | None,
    image: str,
) -> BaselineReceipt:
    image_digest = parse_digest(image)
    if isinstance(record, RevisionRecord):
        protocol = revision_digest(record)
        inventory = protocol
        skill = "unsupported" if status == "unsupported" else parse_digest(skill_digest)
        body = {
            "image_digest": image_digest,
            "inventory_digest": inventory,
            "protocol_digest": protocol,
            "skill_digest": skill,
            "status": status,
        }
        return BaselineReceipt(
            status="unsupported" if status == "unsupported" else "active",
            skill_digest=None
            if status == "unsupported"
            else parse_digest(skill_digest),
            protocol_digest=protocol,
            inventory_digest=inventory,
            image_digest=image_digest,
            digest=seal(body)[1],
        )
    if status == "unsupported":
        return baseline_receipt(
            record,
            status="unsupported",
            skill_digest=None,
            image_digest=image_digest,
        )
    return baseline_receipt(
        record,
        status="active",
        skill_digest=skill_digest,
        image_digest=image_digest,
    )


def _persist(
    state: TrustedState,
    vault: Path,
    receipt: BaselineReceipt,
    evidence: dict[str, object],
    now: datetime,
) -> BaselineRecord:
    if vault.exists() and (vault.is_symlink() or not vault.is_dir()):
        raise DomainError(DomainErrorCode.invalid_permission, "vault is invalid")
    vault.mkdir(parents=True, exist_ok=True)
    path = vault / "baseline.json"
    body = canonical_bytes(evidence)
    path.write_bytes(body)
    path.chmod(0o600)
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="evaluator",
        action="baseline.recorded",
        target=receipt.digest,
        event_time=now,
        task_id=None,
        evidence=body.decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(state.connection, event)
    return BaselineRecord(receipt, evidence, path)
