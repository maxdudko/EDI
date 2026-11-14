"""Canonical test vectors and post-seal digest checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from edi.domain.canonical import ProvenanceLink, canonical_bytes, seal, verify
from edi.domain.errors import DomainError, DomainErrorCode

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "domain"
# SHA-256 of the canonical test vector, not a credential.
# pragma: allowlist nextline secret
EXPECTED_DIGEST = "206056c590afe23d6967f4bc59225d5b017da0643ee0ddae2a650f656a806e42"
OTHER_DIGEST = "3434343434343434343434343434343434343434343434343434343434343434"


def _load(name: str) -> dict[str, object]:
    payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def test_reordered_keys_seal_to_the_same_digest() -> None:
    first, digest_a = seal(_load("canonical_a.json"))
    second, digest_b = seal(_load("canonical_b.json"))
    assert first == second
    assert digest_a == digest_b == EXPECTED_DIGEST
    verify(first, EXPECTED_DIGEST)


def test_post_seal_byte_change_mismatches() -> None:
    data, digest = seal(_load("canonical_a.json"))
    mutated = bytearray(data)
    mutated[0] ^= 0x01
    with pytest.raises(DomainError) as caught:
        verify(bytes(mutated), digest)
    assert caught.value.code is DomainErrorCode.digest_mismatch


def test_linked_digest_change_changes_provenance_digest() -> None:
    link = ProvenanceLink.model_validate(_load("canonical_a.json"))
    _, original = seal(link.model_dump(mode="json"))
    assert original == EXPECTED_DIGEST
    for field in (
        "candidate_digest",
        "baseline",
        "protocol_digest",
        "report_digest",
        "image_digest",
    ):
        changed = link.model_copy(update={field: OTHER_DIGEST})
        _, updated = seal(changed.model_dump(mode="json"))
        assert updated != original


def test_float_and_null_are_rejected() -> None:
    with pytest.raises(TypeError):
        canonical_bytes({"value": 1.5})
    with pytest.raises(TypeError):
        canonical_bytes({"value": None})
