"""Canonical skill bundles keep one digest, and a changed byte is rejected."""

from __future__ import annotations

from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.persistence.sqlite.store import read_bundle, store_bundle
from edi.skills.bundle import canonical_package, content_digest, validate_package
from tests.unit.skill_samples import load_members, offline_image, pack


def test_identical_members_seal_to_one_digest(tmp_path: Path) -> None:
    members = load_members()
    package = validate_package(pack(members), offline_image())
    first, digest = canonical_package(members)
    second, again = canonical_package(dict(reversed(tuple(members.items()))))
    assert first == second
    assert digest == again
    assert digest == content_digest(members)
    assert digest == package.digest
    store = tmp_path / "bundles"
    store_bundle(store, first, digest)
    store_bundle(store, second, digest)
    assert read_bundle(store, digest) == first


def test_tampered_bundle_is_rejected(tmp_path: Path) -> None:
    data, digest = canonical_package(load_members())
    store = tmp_path / "bundles"
    store_bundle(store, data, digest)
    path = store / digest
    flipped = bytearray(path.read_bytes())
    flipped[0] ^= 0x01
    path.write_bytes(bytes(flipped))
    with pytest.raises(DomainError) as caught:
        read_bundle(store, digest)
    assert caught.value.code is DomainErrorCode.digest_mismatch
