"""Restricted workspace listing, staging, and commit receipts.

The bound directory comes from the live grant. Callers do not pass a
substitute root. File copies still go through the existing descriptor checks.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal, NoReturn

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_relative_path
from edi.domain.models import PermissionGrant
from edi.environment.linux_workspace.staging import (
    WorkspaceAuthority,
    commit_output,
    copy_validated_inputs,
    discard_scratch,
    validate_inputs,
)
from edi.persistence.sqlite.repositories import (
    PermissionRepository,
    WorkspaceBindingRepository,
)
from edi.persistence.sqlite.store import PersistenceError

Reason = Literal[
    "expired",
    "revoked",
    "operation_denied",
    "outside_grant",
    "binding_mismatch",
]

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = _READ_FLAGS | os.O_DIRECTORY
_PASSTHROUGH = (
    "JSON",
    "schema_version",
    "size cap",
    "match the validated",
    "already exists",
    "cannot be created",
    "cannot be removed",
)


class WorkspaceDenied(Exception):
    """A workspace operation was refused. The message is a reason code."""

    def __init__(self, reason: Reason, relative: str = "") -> None:
        self.reason: Reason = reason
        self.relative = relative
        super().__init__(reason)


@dataclass(frozen=True)
class CommitReceipt:
    """Proof of one published file. The file bytes are not part of the receipt."""

    grant_id: str
    relative_path: str
    byte_count: int
    digest: str
    committed_at: datetime


class BoundWorkspace:
    """Live grant and inode binding. A swapped directory does not match."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        instance_id: str,
        permissions: PermissionRepository,
        bindings: WorkspaceBindingRepository,
    ) -> None:
        self._connection = connection
        self._instance_id = instance_id
        self._permissions = permissions
        self._bindings = bindings

    def current(self, grant_id: str) -> tuple[PermissionGrant, Path]:
        try:
            stored = self._permissions.get(self._connection, grant_id)
        except PersistenceError as exc:
            raise WorkspaceDenied("operation_denied") from exc
        if stored.edi_instance_id != self._instance_id:
            raise WorkspaceDenied("operation_denied")
        try:
            binding = self._bindings.get(self._connection, grant_id)
        except PersistenceError as exc:
            raise WorkspaceDenied("binding_mismatch") from exc
        root = Path(binding.root_hint)
        try:
            device, inode = directory_identity(root)
        except WorkspaceDenied as exc:
            raise WorkspaceDenied("binding_mismatch") from exc
        if (device, inode) != (binding.root_dev, binding.root_ino):
            raise WorkspaceDenied("binding_mismatch")
        return stored.grant, root


def directory_identity(root: Path) -> tuple[int, int]:
    """Return the lstat identity of a real directory."""
    try:
        info = os.lstat(root)
    except OSError as exc:
        raise WorkspaceDenied("outside_grant") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkspaceDenied("outside_grant")
    return info.st_dev, info.st_ino


def scope_matches(root: Path, scope: str) -> bool:
    """The grant scope is the trailing relative name of the bound directory."""
    parts = tuple(scope.split("/"))
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return False
    return root.parts[-len(parts) :] == parts


def assess_grant(grant: PermissionGrant, action: str, now: datetime) -> None:
    """Refuse an inactive grant or an action it does not list."""
    if grant.revoked_at is not None and grant.revoked_at <= now:
        raise WorkspaceDenied("revoked")
    if grant.expires_at is not None and grant.expires_at <= now:
        raise WorkspaceDenied("expired")
    if action not in grant.actions:
        raise WorkspaceDenied("operation_denied")


def list_allowed(
    authority: WorkspaceAuthority,
    grant_id: str,
    relative: str = "",
    *,
    now: datetime,
) -> tuple[str, ...]:
    """List real names in the bound directory. Symlinks are omitted."""
    grant, root = _current(authority, grant_id, relative)
    _assess(grant, "read", now, relative)
    if relative != "":
        try:
            parse_relative_path(relative)
        except DomainError as exc:
            raise WorkspaceDenied("outside_grant", relative) from exc
    return _list_directory(authority, grant_id, root, relative)


def stage_inputs(
    authority: WorkspaceAuthority,
    grant_id: str,
    relative_paths: Sequence[str],
    stage_dir: Path,
    *,
    now: datetime,
) -> tuple[str, ...]:
    """Copy in-scope files. A denial does not write the stage directory."""
    label = relative_paths[0] if len(relative_paths) == 1 else ""
    grant, root = _current(authority, grant_id, label)
    _assess(grant, "stage_input", now, label)
    try:
        validate_inputs(authority, grant_id, root, relative_paths, now=now)
        return copy_validated_inputs(
            authority,
            grant_id,
            root,
            relative_paths,
            stage_dir,
            now=now,
        )
    except WorkspaceDenied as exc:
        raise WorkspaceDenied(exc.reason, label) from exc
    except DomainError as exc:
        _raise_domain(exc, authority, grant_id, "stage_input", label, now)


def commit_workspace_output(
    authority: WorkspaceAuthority,
    grant_id: str,
    scratch_dir: Path,
    scratch_name: str,
    relative_dest: str,
    *,
    now: datetime,
) -> CommitReceipt:
    """Publish one scratch file and return a receipt of the committed bytes."""
    grant, root = _current(authority, grant_id, relative_dest)
    try:
        assess_grant(grant, "commit_output", now)
    except WorkspaceDenied as exc:
        if exc.reason in {"expired", "revoked"}:
            discard_scratch(scratch_dir)
        raise WorkspaceDenied(exc.reason, relative_dest) from exc
    try:
        commit_output(
            authority,
            grant_id,
            scratch_dir,
            scratch_name,
            root,
            relative_dest,
            now=now,
        )
    except WorkspaceDenied as exc:
        raise WorkspaceDenied(exc.reason, relative_dest) from exc
    except DomainError as exc:
        _raise_domain(exc, authority, grant_id, "commit_output", relative_dest, now)
    payload = _read_published(root, relative_dest)
    return CommitReceipt(
        grant_id=grant_id,
        relative_path=relative_dest,
        byte_count=len(payload),
        digest=hashlib.sha256(payload).hexdigest(),
        committed_at=now,
    )


def _current(
    authority: WorkspaceAuthority, grant_id: str, relative: str
) -> tuple[PermissionGrant, Path]:
    try:
        return authority.current(grant_id)
    except WorkspaceDenied as exc:
        raise WorkspaceDenied(exc.reason, relative) from exc


def _assess(grant: PermissionGrant, action: str, now: datetime, relative: str) -> None:
    try:
        assess_grant(grant, action, now)
    except WorkspaceDenied as exc:
        raise WorkspaceDenied(exc.reason, relative) from exc


def _raise_domain(
    exc: DomainError,
    authority: WorkspaceAuthority,
    grant_id: str,
    action: str,
    relative: str,
    now: datetime,
) -> NoReturn:
    text = str(exc)
    if any(token in text for token in _PASSTHROUGH):
        raise exc
    if "grant does not allow" in text:
        live, _root = _current(authority, grant_id, relative)
        try:
            assess_grant(live, action, now)
        except WorkspaceDenied as denied:
            raise WorkspaceDenied(denied.reason, relative) from exc
        raise WorkspaceDenied("operation_denied", relative) from exc
    if "authorized scope" in text or "changed while opening" in text:
        raise WorkspaceDenied("binding_mismatch", relative) from exc
    raise WorkspaceDenied("outside_grant", relative) from exc


def _list_directory(
    authority: WorkspaceAuthority, grant_id: str, root: Path, relative: str
) -> tuple[str, ...]:
    root_fd = -1
    nested: list[int] = []
    try:
        root_fd = os.open(root, _DIR_FLAGS)
        info = os.fstat(root_fd)
        _, bound = _current(authority, grant_id, relative)
        live = os.lstat(bound)
        if stat.S_ISLNK(live.st_mode) or (info.st_dev, info.st_ino) != (
            live.st_dev,
            live.st_ino,
        ):
            raise WorkspaceDenied("binding_mismatch", relative)
        current = root_fd
        if relative != "":
            for part in relative.split("/"):
                current = os.open(part, _DIR_FLAGS, dir_fd=current)
                nested.append(current)
        names: list[str] = []
        with os.scandir(current) as entries:
            for entry in entries:
                try:
                    linked = entry.is_symlink()
                    is_file = entry.is_file(follow_symlinks=False)
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    continue
                if linked or not (is_file or is_dir):
                    continue
                names.append(entry.name)
        return tuple(sorted(names))
    except OSError as exc:
        raise WorkspaceDenied("outside_grant", relative) from exc
    finally:
        for descriptor in reversed(nested):
            os.close(descriptor)
        if root_fd >= 0:
            os.close(root_fd)


def _read_published(root: Path, relative: str) -> bytes:
    root_fd = -1
    nested: list[int] = []
    try:
        root_fd = os.open(root, _DIR_FLAGS)
        parent = root_fd
        parts = relative.split("/")
        for part in parts[:-1]:
            parent = os.open(part, _DIR_FLAGS, dir_fd=parent)
            nested.append(parent)
        fd = os.open(parts[-1], _READ_FLAGS, dir_fd=parent)
        try:
            chunks: list[bytes] = []
            while True:
                block = os.read(fd, 64 * 1024)
                if not block:
                    break
                chunks.append(block)
            return b"".join(chunks)
        finally:
            os.close(fd)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "committed output cannot be read",
        ) from exc
    finally:
        for descriptor in reversed(nested):
            os.close(descriptor)
        if root_fd >= 0:
            os.close(root_fd)
