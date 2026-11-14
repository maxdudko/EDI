"""Canonical JSON seals and provenance digests.

UTF-8, object keys sorted by Unicode code point, array order preserved,
separators (',', ':'), ensure_ascii false. The sealed value contains strings,
integers, booleans, arrays, and objects. SHA-256 is lowercase hex of those bytes.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import BaselineRef, Digest


class ProvenanceLink(BaseModel):
    """Bindings checked together at evaluation, approval, and installation."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    candidate_digest: Digest
    baseline: BaselineRef
    protocol_digest: Digest
    report_digest: Digest
    image_digest: Digest


def canonical_bytes(value: object) -> bytes:
    _reject_noncanonical(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def seal(value: object) -> tuple[bytes, str]:
    data = canonical_bytes(value)
    return data, hashlib.sha256(data).hexdigest()


def verify(data: bytes, expected: str) -> None:
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise DomainError(
            DomainErrorCode.digest_mismatch, "sealed bytes do not match the digest"
        )


def _reject_noncanonical(value: object) -> None:
    if isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise TypeError("canonical JSON rejects floats")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("canonical JSON object keys must be strings")
            _reject_noncanonical(item)
        return
    if isinstance(value, list):
        for item in value:
            _reject_noncanonical(item)
        return
    raise TypeError("canonical JSON rejects this value")
