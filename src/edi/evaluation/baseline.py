"""Baseline receipt pinned to one protocol, inventory, and image.

A changed case hash changes the protocol digest, so the old receipt no longer matches.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.evaluation.protocol import ProtocolRecord, protocol_digest

BaselineStatus = Literal["unsupported", "active"]


@dataclass(frozen=True)
class BaselineReceipt:
    """Provenance for one baseline. The digest covers the pins, not a verdict."""

    status: BaselineStatus
    skill_digest: str | None
    protocol_digest: str
    inventory_digest: str
    image_digest: str
    digest: str


def baseline_receipt(
    record: ProtocolRecord,
    *,
    status: BaselineStatus,
    skill_digest: str | None,
    image_digest: str,
) -> BaselineReceipt:
    """Seal unsupported or one active skill digest against this protocol."""
    if status == "unsupported":
        if skill_digest is not None:
            _refuse("unsupported baseline has no skill digest")
        sealed_skill = "unsupported"
        stored_skill = None
    else:
        if skill_digest is None:
            _refuse("active baseline requires a skill digest")
        sealed_skill = parse_digest(skill_digest)
        stored_skill = sealed_skill
    image = parse_digest(image_digest)
    protocol = protocol_digest(record)
    inventory = inventory_digest(record)
    body = {
        "image_digest": image,
        "inventory_digest": inventory,
        "protocol_digest": protocol,
        "skill_digest": sealed_skill,
        "status": status,
    }
    return BaselineReceipt(
        status=status,
        skill_digest=stored_skill,
        protocol_digest=protocol,
        inventory_digest=inventory,
        image_digest=image,
        digest=seal(body)[1],
    )


def inventory_digest(record: ProtocolRecord) -> str:
    """Digest the case ids and content hashes. Gate numbers stay in the protocol."""
    body = {
        "cases": [
            {"case_id": case.case_id, "content_hash": case.content_hash}
            for case in sorted(record.cases, key=lambda case: case.case_id)
        ]
    }
    return seal(body)[1]


def same_pin(left: BaselineReceipt, right: BaselineReceipt) -> bool:
    """True only when both receipts name the same protocol, inventory, and image."""
    return (
        left.protocol_digest == right.protocol_digest
        and left.inventory_digest == right.inventory_digest
        and left.image_digest == right.image_digest
    )


def _refuse(message: str) -> None:
    raise DomainError(DomainErrorCode.invalid_permission, message)
