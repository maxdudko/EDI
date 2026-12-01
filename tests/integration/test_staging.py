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


class _Record:
    def __init__(self, grant: PermissionGrant, root: Path) -> None:
        self.grant = grant
        self.root = root

    def current(self, grant_id: str) -> tuple[PermissionGrant, Path]:
        if grant_id != self.grant.id:
            raise DomainError(
                DomainErrorCode.invalid_permission, "grant is not recorded"
            )
        return self.grant, self.root


def _bound(
    root: Path, grant: PermissionGrant | None = None
) -> tuple[_Record, PermissionGrant]:
    current = _grant() if grant is None else grant
    return _Record(current, root), current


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

    authority, grant = _bound(workspace)
    copied = copy_validated_inputs(
        authority,
        grant.id,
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

    authority, grant = _bound(workspace)
    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            authority, grant.id, workspace, ["link.txt"], stage, now=NOW
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert list(stage.rglob("*")) == []
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_parent_traversal_is_not_staged(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    stage = _stage(tmp_path)

    authority, grant = _bound(workspace)
    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            authority,
            grant.id,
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

    authority, grant = _bound(workspace)
    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            authority, grant.id, workspace, ["alias.txt"], stage, now=NOW
        )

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
    authority, grant = _bound(workspace)
    planned = validate_inputs(authority, grant.id, workspace, ["note.txt"], now=NOW)
    note.unlink()
    note.symlink_to(marker)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(authority, grant.id, workspace, planned, stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert marker.read_bytes() == CANARY


def test_read_grant_cannot_stage(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    read_only = _grant().model_copy(update={"actions": ["read"]})

    authority, grant = _bound(workspace, read_only)
    with pytest.raises(DomainError) as caught:
        validate_inputs(authority, grant.id, workspace, ["note.txt"], now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert list(stage.rglob("*")) == []


@pytest.mark.parametrize("kind", ["traversal", "absolute", "symlink", "hardlink"])
def test_archive_member_is_refused(tmp_path: Path, kind: str) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    stage = _stage(tmp_path)
    _write_archive(workspace / "bundle.tar", [_archive_member(kind)])
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        stage_archive(authority, grant.id, workspace, "bundle.tar", stage, now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    _assert_canary_absent(stage)
    assert not (tmp_path / "p005-canary").exists()
    assert not Path("/tmp/edi-p005-canary").exists()
    assert marker.read_bytes() == CANARY


def test_archive_outside_the_grant_is_not_opened(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    archive = outside / "bundle.tar"
    _write_archive(archive, [_regular("note.txt", b"inside-scope")])
    before = archive.stat().st_mtime_ns
    stage = _stage(tmp_path)
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        stage_archive(
            authority, grant.id, workspace, "../outside/bundle.tar", stage, now=NOW
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert archive.stat().st_mtime_ns == before
    assert list(stage.rglob("*")) == []


def test_other_workspace_root_is_refused(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    other = tmp_path / "other"
    other.mkdir()
    (other / "note.txt").write_bytes(b"other-workspace")
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            authority, grant.id, other, ["note.txt"], _stage(tmp_path), now=NOW
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert (other / "note.txt").read_bytes() == b"other-workspace"


def test_revocation_between_checks_does_not_stage(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    grant = _grant()

    class _Revoke:
        def __init__(self) -> None:
            self.calls = 0

        def current(self, grant_id: str) -> tuple[PermissionGrant, Path]:
            self.calls += 1
            if self.calls > 1:
                return grant.model_copy(update={"revoked_at": NOW}), workspace
            return grant, workspace

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            _Revoke(), grant.id, workspace, ["note.txt"], stage, now=NOW
        )

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert not stage.exists()


def test_partial_publish_does_not_leave_the_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    authority, grant = _bound(workspace)
    real_write = os.write

    def fail_after_byte(fd: int, data: bytes) -> int:
        real_write(fd, data[:1])
        raise OSError("injected")

    monkeypatch.setattr(os, "write", fail_after_byte)
    with pytest.raises(DomainError):
        commit_output(
            authority,
            grant.id,
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )

    assert not (workspace / "result.json").exists()
    assert list(workspace.iterdir()) == []


def test_scope_name_must_match_the_bound_directory(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    mismatched = _grant().model_copy(update={"resource_scope": "other"})
    authority, grant = _bound(workspace, mismatched)

    with pytest.raises(DomainError) as caught:
        validate_inputs(authority, grant.id, workspace, ["note.txt"], now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert (workspace / "note.txt").read_bytes() == b"inside-scope"


def test_symlink_workspace_root_is_refused(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    linked = tmp_path / "linked"
    linked.symlink_to(workspace, target_is_directory=True)
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        validate_inputs(authority, grant.id, linked, ["note.txt"], now=NOW)

    assert caught.value.code is DomainErrorCode.invalid_permission
    assert (workspace / "note.txt").read_bytes() == b"inside-scope"


def test_commit_rejects_payload_over_the_size_override(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)

    authority, grant = _bound(workspace)
    with pytest.raises(DomainError) as caught:
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError) as caught:
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace)

    with pytest.raises(DomainError):
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace)

    commit_output(
        authority,
        grant.id,
        scratch,
        "out.json",
        workspace,
        "result.json",
        now=NOW,
    )

    assert (workspace / "result.json").read_bytes() == VALID_OUTPUT
    assert not scratch.exists()
    assert (workspace / "result.json").stat().st_nlink == 1


def test_revoked_grant_removes_scratch_before_copy(tmp_path: Path) -> None:
    marker = _outside(tmp_path)
    workspace = _workspace(tmp_path)
    (workspace / "note.txt").write_bytes(b"inside-scope")
    stage = _stage(tmp_path)
    authority, grant = _bound(workspace)
    planned = validate_inputs(authority, grant.id, workspace, ["note.txt"], now=NOW)
    revoked = grant.model_copy(update={"revoked_at": NOW})
    revoked_authority, revoked_grant = _bound(workspace, revoked)

    with pytest.raises(DomainError) as caught:
        copy_validated_inputs(
            revoked_authority, revoked_grant.id, workspace, planned, stage, now=NOW
        )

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
    authority, grant = _bound(workspace, revoked)

    with pytest.raises(DomainError) as caught:
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace, expired)

    with pytest.raises(DomainError) as caught:
        commit_output(
            authority,
            grant.id,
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
    authority, grant = _bound(workspace, active)

    commit_output(
        authority,
        grant.id,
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


@pytest.mark.parametrize("operation", ["validate", "copy", "archive", "commit"])
@pytest.mark.parametrize("restore_path", [True, False])
def test_root_swap_during_open_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, restore_path: bool
) -> None:
    from edi.environment.linux_workspace import staging

    workspace = _workspace(tmp_path)
    outside = _outside(tmp_path).parent
    stage = _stage(tmp_path)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    _write_archive(outside / "bundle.tar", [_regular("marker.txt", CANARY)])
    authority, grant = _bound(workspace)
    original_open = staging._open_directory
    captured: list[int] = []

    def swap_and_open(path: Path) -> int:
        if path != workspace:
            return original_open(path)
        workspace.rename(tmp_path / "saved")
        outside.rename(workspace)
        descriptor = original_open(workspace)
        captured.append(descriptor)
        if restore_path:
            workspace.rename(outside)
            (tmp_path / "saved").rename(workspace)
        return descriptor

    monkeypatch.setattr(staging, "_open_directory", swap_and_open)
    with pytest.raises(DomainError):
        if operation == "validate":
            validate_inputs(authority, grant.id, workspace, ["marker.txt"], now=NOW)
        elif operation == "copy":
            copy_validated_inputs(
                authority, grant.id, workspace, ["marker.txt"], stage, now=NOW
            )
        elif operation == "archive":
            stage_archive(authority, grant.id, workspace, "bundle.tar", stage, now=NOW)
        else:
            commit_output(
                authority,
                grant.id,
                scratch,
                "out.json",
                workspace,
                "result.json",
                now=NOW,
            )
    assert captured
    for descriptor in captured:
        with pytest.raises(OSError):
            os.fstat(descriptor)
    assert list(stage.iterdir()) == []
    assert not list(tmp_path.rglob("result.json"))


def test_copy_back_write_failure_leaves_the_user_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _workspace(tmp_path)
    kept = workspace / "kept.txt"
    kept.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    authority, grant = _bound(workspace)

    def fail_write(fd: int, payload: bytes) -> int:
        del fd, payload
        raise OSError("injected")

    monkeypatch.setattr(os, "write", fail_write)
    with pytest.raises(DomainError, match="cannot be created"):
        commit_output(
            authority,
            grant.id,
            scratch,
            "out.json",
            workspace,
            "result.json",
            now=NOW,
        )
    assert not (workspace / "result.json").exists()
    assert kept.read_bytes() == ORIGINAL
    assert [path.name for path in workspace.iterdir()] == ["kept.txt"]


def test_copy_back_preserves_existing_partial_name(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    existing = workspace / ".result.json.edi-partial"
    existing.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    authority, grant = _bound(workspace)
    commit_output(
        authority, grant.id, scratch, "out.json", workspace, "result.json", now=NOW
    )
    assert existing.read_bytes() == ORIGINAL
    assert (workspace / "result.json").read_bytes() == VALID_OUTPUT
    assert {p.name for p in workspace.iterdir()} == {existing.name, "result.json"}


def test_copy_back_temp_collision_preserves_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from edi.environment.linux_workspace import staging

    workspace = _workspace(tmp_path)
    existing = workspace / ".edi-collision.edi-partial"
    existing.write_bytes(ORIGINAL)
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    authority, grant = _bound(workspace)
    monkeypatch.setattr(staging.secrets, "token_hex", lambda n: "collision")
    with pytest.raises(DomainError):
        commit_output(
            authority, grant.id, scratch, "out.json", workspace, "result.json", now=NOW
        )
    assert existing.read_bytes() == ORIGINAL
    assert not (workspace / "result.json").exists()


def test_copy_back_rejects_workspace_replaced_during_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from edi.environment.linux_workspace import staging

    workspace = _workspace(tmp_path)
    outside = _outside(tmp_path).parent
    scratch = _scratch(tmp_path, VALID_OUTPUT)
    authority, grant = _bound(workspace)
    validate = staging._validate_output

    def swap_workspace(payload: bytes) -> bytes:
        workspace.rename(tmp_path / "saved")
        outside.rename(workspace)
        return validate(payload)

    monkeypatch.setattr(staging, "_validate_output", swap_workspace)
    with pytest.raises(DomainError):
        commit_output(
            authority, grant.id, scratch, "out.json", workspace, "result.json", now=NOW
        )
    assert not list(tmp_path.rglob("result.json"))
    assert (workspace / "marker.txt").read_bytes() == CANARY
