"""Disposable-file proofs for descriptor staging and copy-back."""

from __future__ import annotations

import io
import os
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import PermissionGrant
from edi.environment.linux_workspace.staging import (
    commit_output,
    copy_validated_inputs,
    stage_archive,
    validate_inputs,
)

CANARY = b"canary-outside-scope"
ORIGINAL = b"original-bytes"
NOW = datetime(2026, 11, 13, tzinfo=UTC)
VALID_OUTPUT = b'{"schema_version": 1}'


def _grant() -> PermissionGrant:
    return PermissionGrant.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000003",
            "subject": "00000000-0000-4000-8000-000000000001",
            "resource_scope": "workspace",
            "actions": ["read", "stage_input", "commit_output"],
            "expires_at": None,
            "revoked_at": None,
        }
    )


def _outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "marker.txt"
    marker.write_bytes(CANARY)
    return marker


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


def _stage(tmp_path: Path) -> Path:
    stage = tmp_path / "stage"
    stage.mkdir()
    return stage


def _assert_canary_absent(root: Path) -> None:
    if not root.exists():
        return
    for path in root.rglob("*"):
        assert not path.is_symlink()
        if path.is_file():
            assert CANARY not in path.read_bytes()


def test_regular_file_is_staged_without_the_outside_canary(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    notes = workspace / "notes"
    notes.mkdir()
    (notes / "inside.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)

    copied = copy_validated_inputs(
        _grant(),
        workspace,
        ["notes/inside.txt"],
        stage,
        now=NOW,
    )

    assert copied == ("notes/inside.txt",)
    assert (stage / "notes" / "inside.txt").read_bytes() == b"inside-scope"
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_symlink_is_not_staged(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    (workspace / "link.txt").symlink_to(marker)
    stage = _stage(tmp_path)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(_grant(), workspace, ["link.txt"], stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert list(stage.rglob("*")) == []
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_parent_traversal_is_not_staged(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    stage = _stage(tmp_path)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            _grant(),
            workspace,
            ["../outside/marker.txt"],
            stage,
            now=NOW,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_hard_link_is_not_staged(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    alias = workspace / "alias.txt"
    os.link(marker, alias)
    stage = _stage(tmp_path)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(_grant(), workspace, ["alias.txt"], stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY
    assert alias.stat().st_nlink > 1


def test_symlink_swap_after_validation_does_not_stage_canary(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    note = workspace / "note.txt"
    note.write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    planned = validate_inputs(_grant(), workspace, ["note.txt"], now=NOW)
    note.unlink()
    note.symlink_to(marker)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(_grant(), workspace, planned, stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_read_grant_cannot_stage(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    read_only = _grant().model_copy(update={"actions": ["read"]})

    with pytest.raises(DomainError) as caught:
        validate_inputs(read_only, workspace, ["note.txt"], now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert list(stage.rglob("*")) == []


@pytest.mark.parametrize("kind", ["traversal", "absolute", "symlink", "hardlink"])
def test_archive_member_is_refused(tmp_path: Path, kind: str) -> None:
    marker = _outside(tmp_path)
    stage = _stage(tmp_path)
    archive = tmp_path / "bundle.tar"
    _write_archive(archive, [_archive_member(kind)])

    with pytest.raises(DomainError) as caught:
        stage_archive(_grant(), archive, stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert not (tmp_path / "p005-canary").exists()
    assert not Path("/tmp/edi-p005-canary").exists()
    assert marker.read_bytes() == CANARY


def test_commit_rejects_payload_over_the_size_override(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)

    with pytest.raises(DomainError) as caught:
        commit_output(
            _grant(),
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
            max_bytes=4,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert not (workspace / "result.json").exists()


def test_commit_rejects_non_json_payload(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, b"not-json")

    with pytest.raises(DomainError) as caught:
        commit_output(
            _grant(),
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert not (workspace / "result.json").exists()


def test_commit_leaves_existing_file_unchanged(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    destination = workspace / "result.json"
    destination.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)

    with pytest.raises(DomainError) as caught:
        commit_output(
            _grant(),
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert destination.read_bytes() == ORIGINAL


def test_failed_validation_leaves_preexisting_file_unchanged(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    destination = workspace / "result.json"
    destination.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, b"not-json")

    with pytest.raises(DomainError):
        commit_output(
            _grant(),
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert destination.read_bytes() == ORIGINAL


def test_commit_writes_a_new_file_and_removes_scratch(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)

    commit_output(
        _grant(),
        scratch,
        "out.json",
        workspace,
        "result.json",
        now=NOW,
    )

    assert (workspace / "result.json").read_bytes() == VALID_OUTPUT
    assert not scratch.exists()


def test_revoked_grant_removes_scratch_before_copy(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    planned = validate_inputs(_grant(), workspace, ["note.txt"], now=NOW)
    revoked = _grant().model_copy(update={"revoked_at": NOW})

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(revoked, workspace, planned, stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert not stage.exists()
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_revoked_grant_does_not_copy_back(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    kept = workspace / "kept.txt"
    kept.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    revoked = _grant().model_copy(update={"revoked_at": NOW})

    with pytest.raises(DomainError) as caught:
        commit_output(
            revoked,
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert kept.read_bytes() == ORIGINAL
    assert not (workspace / "result.json").exists()
    assert not scratch.exists()
    assert marker.read_bytes() == CANARY


def test_expired_grant_does_not_copy_back(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    kept = workspace / "kept.txt"
    kept.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    expired = _grant().model_copy(update={"expires_at": NOW})

    with pytest.raises(DomainError) as caught:
        commit_output(
            expired,
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert kept.read_bytes() == ORIGINAL
    assert not (workspace / "result.json").exists()
    assert not scratch.exists()


def test_grant_expiring_after_the_clock_can_copy_back(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    active = _grant().model_copy(update={"expires_at": NOW + timedelta(seconds=1)})

    commit_output(
        active,
        scratch,
        "out.json",
        workspace,
        "result.json",
        now=NOW,
    )

    assert (workspace / "result.json").read_bytes() == VALID_OUTPUT


def _scratch(tmp_path: Path, payload: bytes) -> Path:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "out.json").write_bytes(payload)
    return scratch


def _archive_member(kind: str) -> tarfile.TarInfo:
    if kind == "traversal":
        return _regular("../p005-canary", CANARY)
    if kind == "absolute":
        return _regular("/tmp/edi-p005-canary", CANARY)
    if kind == "symlink":
        return _link("via-symlink", tarfile.SYMTYPE, "../outside/marker.txt")
    return _link("via-hardlink", tarfile.LNKTYPE, "../outside/marker.txt")


def _regular(name: str, payload: bytes) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.type = tarfile.REGTYPE
    return info


def _link(name: str, kind: bytes, target: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info


def _write_archive(path: Path, members: list[tarfile.TarInfo]) -> None:
    with tarfile.open(path, "w") as archive:
        for member in members:
            payload = io.BytesIO(CANARY) if member.isfile() else None
            archive.addfile(member, payload)
