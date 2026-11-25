"""Malformed skill archives are rejected before an invocation exists."""

from __future__ import annotations

import io
import json
import tarfile

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.environment.linux_workspace.staging import STAGED_INPUT_MAX_BYTES
from edi.skills.bundle import canonical_package, open_sealed, validate_package
from edi.skills.contract import LockedPackage
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack


def test_reference_archive_is_stable() -> None:
    members = load_members()
    first = validate_package(pack(members), offline_image())
    second = validate_package(pack(dict(reversed(members.items()))), offline_image())
    assert first.digest == second.digest
    assert first.contract.manifest.skill_id == "structured-log-parser"
    assert first.image_digest == IMAGE_DIGEST


def test_size_cap_matches_staged_input() -> None:
    assert STAGED_INPUT_MAX_BYTES == 64 * 1024 * 1024


def test_parent_traversal_does_not_validate() -> None:
    members = load_members()
    members["../outside.txt"] = b"canary"
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "inside its root" in str(caught.value)


def test_symlink_member_does_not_validate() -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        info = tarfile.TarInfo("link.txt")
        info.type = tarfile.SYMTYPE
        info.linkname = "manifest.json"
        archive.addfile(info)
    with pytest.raises(DomainError) as caught:
        validate_package(buffer.getvalue(), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "regular file" in str(caught.value)


def test_oversize_member_does_not_validate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edi.skills.bundle.STAGED_INPUT_MAX_BYTES", 4)
    members = load_members()
    members["note.txt"] = b"12345"
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "size cap" in str(caught.value)


def test_lock_identity_mismatch_does_not_validate() -> None:
    members = load_members()
    lock = json.loads(members["dependencies.lock"])
    assert isinstance(lock, dict)
    lock["skill_id"] = "other-skill"
    members["dependencies.lock"] = json.dumps(lock).encode()
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "lock identity" in str(caught.value)


def test_unreviewed_lock_does_not_validate() -> None:
    members = load_members()
    lock = json.loads(members["dependencies.lock"])
    assert isinstance(lock, dict)
    lock["packages"] = [{"name": "leftpad", "version": "1.0"}]
    members["dependencies.lock"] = json.dumps(lock).encode()
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "reviewed image" in str(caught.value)


def test_image_digest_mismatch_does_not_validate() -> None:
    image = offline_image().model_copy(update={"image_digest": "cd" * 32})
    with pytest.raises(DomainError) as caught:
        validate_package(pack(load_members()), image)
    assert caught.value.code is DomainErrorCode.digest_mismatch


def test_unpinned_import_does_not_validate() -> None:
    members = load_members()
    members["skill.py"] = (
        b"import leftpad\n\ndef run(payload: object) -> object:\n    return payload\n"
    )
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "not pinned" in str(caught.value)


def test_network_import_does_not_validate_when_the_image_lists_it() -> None:
    members = load_members()
    members["skill.py"] = (
        b"import socket\n\ndef run(payload: object) -> object:\n    return payload\n"
    )
    lock = json.loads(members["dependencies.lock"])
    assert isinstance(lock, dict)
    lock["packages"] = [{"name": "socket", "version": "0"}]
    members["dependencies.lock"] = json.dumps(lock).encode()
    image = offline_image().model_copy(
        update={"packages": [LockedPackage(name="socket", version="0")]}
    )
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), image)
    assert caught.value.code is DomainErrorCode.unknown_privileged_operation
    assert "network import" in str(caught.value)


def test_secret_assignment_does_not_validate() -> None:
    members = load_members()
    keyword = "api_" + "key"
    members["skill.py"] = (
        f'{keyword} = "x"\n\ndef run(payload: object) -> object:\n    return payload\n'.encode()
    )
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "secret" in str(caught.value)


def test_host_path_does_not_validate() -> None:
    members = load_members()
    members["skill.py"] = (
        b'PATH = "/home/edi"\n\ndef run(payload: object) -> object:\n    return payload\n'
    )
    with pytest.raises(DomainError) as caught:
        validate_package(pack(members), offline_image())
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "host path" in str(caught.value)


def test_sealed_bytes_reopen_as_the_same_package() -> None:
    members = load_members()
    package = validate_package(pack(members), offline_image())
    data, digest = canonical_package(members)
    reopened = open_sealed(data, offline_image())
    assert reopened.digest == digest == package.digest
    assert reopened.members == package.members


def test_non_canonical_or_unsafe_sealed_bytes_do_not_reopen() -> None:
    members = load_members()
    data, _digest = canonical_package(members)
    spaced = json.dumps(json.loads(data), indent=1).encode("utf-8")
    with pytest.raises(DomainError) as caught:
        open_sealed(spaced, offline_image())
    assert caught.value.code is DomainErrorCode.digest_mismatch
    unsafe = dict(members)
    unsafe["skill.py"] = b"import socket\n" + unsafe["skill.py"]
    sealed, _ = canonical_package(unsafe)
    with pytest.raises(DomainError) as refused:
        open_sealed(sealed, offline_image())
    assert refused.value.code is DomainErrorCode.unknown_privileged_operation
    with pytest.raises(DomainError):
        open_sealed(b"not json", offline_image())
