"""A baseline receipt is pinned to the protocol, inventory, and image."""

from __future__ import annotations

from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.baseline import baseline_receipt, same_pin
from edi.evaluation.protocol import ProtocolRecord, build_protocol, protocol_digest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "ab" * 32


def test_unsupported_and_active_receipts_pin_the_same_protocol() -> None:
    record = build_protocol(ROOT)
    unsupported = baseline_receipt(
        record, status="unsupported", skill_digest=None, image_digest=IMAGE
    )
    active = baseline_receipt(
        record,
        status="active",
        skill_digest="cd" * 32,
        image_digest=IMAGE,
    )
    assert unsupported.skill_digest is None
    assert active.skill_digest == "cd" * 32
    assert same_pin(unsupported, active)
    assert unsupported.protocol_digest == protocol_digest(record)
    again = baseline_receipt(
        record, status="unsupported", skill_digest=None, image_digest=IMAGE
    )
    assert again.digest == unsupported.digest


def test_changed_case_hash_invalidates_the_baseline_pin() -> None:
    record = build_protocol(ROOT)
    original = baseline_receipt(
        record, status="unsupported", skill_digest=None, image_digest=IMAGE
    )
    cases = list(record.cases)
    cases[0] = cases[0].model_copy(update={"content_hash": "0" * 64})
    changed = record.model_copy(update={"cases": cases})
    assert isinstance(changed, ProtocolRecord)
    updated = baseline_receipt(
        changed, status="unsupported", skill_digest=None, image_digest=IMAGE
    )
    assert updated.digest != original.digest
    assert not same_pin(original, updated)


def test_baseline_status_requires_the_matching_digest() -> None:
    record = build_protocol(ROOT)
    with pytest.raises(DomainError) as caught:
        baseline_receipt(
            record, status="unsupported", skill_digest="cd" * 32, image_digest=IMAGE
        )
    assert caught.value.code is DomainErrorCode.invalid_permission
    with pytest.raises(DomainError):
        baseline_receipt(record, status="active", skill_digest=None, image_digest=IMAGE)
    other_image = baseline_receipt(
        record, status="unsupported", skill_digest=None, image_digest="ef" * 32
    )
    pinned = baseline_receipt(
        record, status="unsupported", skill_digest=None, image_digest=IMAGE
    )
    assert not same_pin(pinned, other_image)
