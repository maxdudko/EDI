"""Trusted input staging and copy-back on the host.

This module copies disposable files through directory file descriptors.
``os.open(..., dir_fd=)`` is the ``openat`` call, used with ``O_NOFOLLOW``.
A caller supplies a grant id and a directory. The live authority must return
that same directory, and the directory name must end with the grant scope.
Publication writes a temp file in the destination directory, fsyncs it, and
links it to the final name. ``link`` stays on one filesystem. A crash during
the write leaves the temp name, not the final name. Several files are not one
transaction. It does not start a process, import SQLite, or qualify the sandbox.
Size defaults match the sandbox test-job caps in docs/plan.md and are not a new gate.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import stat
import tarfile
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import NoReturn, Protocol

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import PermissionGrant


class WorkspaceAuthority(Protocol):
    """Live grant record. Callers do not choose the workspace directory."""

    def current(self, grant_id: str) -> tuple[PermissionGrant, Path]:
        """Return the current grant and the real directory bound to it."""


# Sandbox test-job caps recorded in docs/plan.md.
STAGED_INPUT_MAX_BYTES = 64 * 1024 * 1024
SCRATCH_MAX_BYTES = 128 * 1024 * 1024
STRUCTURED_OUTPUT_MAX_BYTES = 10 * 1024 * 1024

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = _READ_FLAGS | os.O_DIRECTORY
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def validate_inputs(
    authority: WorkspaceAuthority,
    grant_id: str,
    root: Path,
    relative_paths: Sequence[str],
    *,
    now: datetime,
) -> tuple[str, ...]:
    """Record in-scope regular files. The returned paths are copied later."""
    root_fd = _open_authorized_workspace(authority, grant_id, root, now, "stage_input")
    try:
        accepted: list[str] = []
        for relative in relative_paths:
            fd = _open_regular(root_fd, relative)
            os.close(fd)
            accepted.append(relative)
        return tuple(accepted)
    finally:
        os.close(root_fd)


def copy_validated_inputs(
    authority: WorkspaceAuthority,
    grant_id: str,
    root: Path,
    relative_paths: Sequence[str],
    stage_dir: Path,
    *,
    now: datetime,
    max_bytes: int = STAGED_INPUT_MAX_BYTES,
) -> tuple[str, ...]:
    """Copy each recorded path by opening it again with ``dir_fd``."""
    try:
        root_fd = _open_authorized_workspace(
            authority, grant_id, root, now, "stage_input"
        )
        try:
            stage_fd = _open_directory(stage_dir)
            try:
                return _copy_from_fds(root_fd, stage_fd, relative_paths, max_bytes)
            finally:
                os.close(stage_fd)
        finally:
            os.close(root_fd)
    except DomainError:
        _discard_if_inactive(authority, grant_id, now, stage_dir)
        raise


def _copy_from_fds(
    root_fd: int,
    stage_fd: int,
    relative_paths: Sequence[str],
    max_bytes: int,
) -> tuple[str, ...]:
    copied: list[str] = []
    total = 0
    for relative in relative_paths:
        fd = _open_regular(root_fd, relative)
        try:
            payload = _read_fd(fd, max_bytes)
        finally:
            os.close(fd)
        total += len(payload)
        if total > max_bytes:
            _refuse("staged input exceeds the size cap")
        _write_tree(stage_fd, relative, payload)
        copied.append(relative)
    return tuple(copied)


def stage_archive(
    authority: WorkspaceAuthority,
    grant_id: str,
    root: Path,
    relative_archive: str,
    stage_dir: Path,
    *,
    now: datetime,
    max_bytes: int = STAGED_INPUT_MAX_BYTES,
) -> tuple[str, ...]:
    """Copy regular archive members. The archive must already be inside the grant."""
    root_fd = _open_authorized_workspace(authority, grant_id, root, now, "stage_input")
    stream = None
    archive_fd = -1
    try:
        archive_fd = _open_regular(root_fd, relative_archive)
        stream = os.fdopen(archive_fd, "rb")
        with tarfile.open(fileobj=stream, mode="r:") as archive_file:
            staged = _read_archive_members(archive_file, max_bytes)
    finally:
        if stream is None and archive_fd >= 0:
            os.close(archive_fd)
        elif stream is not None and not stream.closed:
            stream.close()
        os.close(root_fd)
    stage_fd = _open_directory(stage_dir)
    try:
        for name, payload in staged:
            _write_tree(stage_fd, name, payload)
    finally:
        os.close(stage_fd)
    return tuple(name for name, _payload in staged)


def commit_output(
    authority: WorkspaceAuthority,
    grant_id: str,
    scratch_dir: Path,
    scratch_name: str,
    workspace_root: Path,
    relative_dest: str,
    *,
    now: datetime,
    max_bytes: int = STRUCTURED_OUTPUT_MAX_BYTES,
) -> None:
    """Stage, validate, authorize, publish, and verify one scratch output."""
    try:
        expected = _revalidate(
            authority, grant_id, workspace_root, now, "commit_output"
        )
        payload = _read_named(
            scratch_dir, scratch_name, min(max_bytes, SCRATCH_MAX_BYTES)
        )
        validated = _validate_output(payload)
        root_fd = _open_authorized_workspace(
            authority, grant_id, workspace_root, now, "commit_output"
        )
        try:
            info = os.fstat(root_fd)
            if (info.st_dev, info.st_ino) != expected:
                _refuse("workspace changed during output validation")
            _commit_new(root_fd, relative_dest, validated)
        finally:
            os.close(root_fd)
    except DomainError:
        _discard_if_inactive(authority, grant_id, now, scratch_dir)
        raise
    discard_scratch(scratch_dir)


def discard_scratch(scratch_dir: Path) -> None:
    """Remove a private scratch directory without following a symlink."""
    if not os.path.lexists(scratch_dir):
        return
    if scratch_dir.is_symlink():
        scratch_dir.unlink()
        return
    shutil.rmtree(scratch_dir)


def _revalidate(
    authority: WorkspaceAuthority,
    grant_id: str,
    root: Path,
    now: datetime,
    action: str,
) -> tuple[int, int]:
    """Read the live grant and refuse a root other than its bound directory."""
    grant, bound = authority.current(grant_id)
    if (
        grant.id != grant_id
        or action not in grant.actions
        or _grant_inactive(grant, now)
    ):
        _refuse("grant does not allow this file operation")
    return _same_workspace(root, bound, grant)


def _open_authorized_workspace(
    authority: WorkspaceAuthority,
    grant_id: str,
    root: Path,
    now: datetime,
    action: str,
) -> int:
    """Bind the live grant to the descriptor used for every subsequent access."""
    expected = _revalidate(authority, grant_id, root, now, action)
    descriptor = _open_directory(root)
    try:
        info = os.fstat(descriptor)
        current = _revalidate(authority, grant_id, root, now, action)
        if (info.st_dev, info.st_ino) != expected or current != expected:
            _refuse("workspace changed while opening the authorized scope")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _discard_if_inactive(
    authority: WorkspaceAuthority,
    grant_id: str,
    now: datetime,
    scratch_dir: Path,
) -> None:
    try:
        grant, _bound = authority.current(grant_id)
    except DomainError:
        return
    if _grant_inactive(grant, now):
        discard_scratch(scratch_dir)


def _same_workspace(
    offered: Path, bound: Path, grant: PermissionGrant
) -> tuple[int, int]:
    identity = _directory_identity(bound)
    if _directory_identity(offered) != identity:
        _refuse("workspace root is not the authorized scope")
    parts = tuple(grant.resource_scope.split("/"))
    if bound.parts[-len(parts) :] != parts:
        _refuse("workspace root is not the authorized scope")
    return identity


def _directory_identity(path: Path) -> tuple[int, int]:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "workspace root is not the authorized scope",
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _refuse("workspace root is not the authorized scope")
    return info.st_dev, info.st_ino


def _grant_inactive(grant: PermissionGrant, now: datetime) -> bool:
    if grant.revoked_at is not None and grant.revoked_at <= now:
        return True
    return grant.expires_at is not None and grant.expires_at <= now


def _validate_output(payload: bytes) -> bytes:
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output is not a JSON object",
        ) from exc
    version = value.get("schema_version") if isinstance(value, dict) else None
    if isinstance(version, bool) or version != 1:
        _refuse("output schema_version must be 1")
    return payload


def _commit_new(root_fd: int, relative: str, payload: bytes) -> None:
    parent_fd = -1
    owns_parent = False
    try:
        parent_fd, name = _open_parent(root_fd, relative)
        owns_parent = parent_fd != root_fd
        _refuse_existing(parent_fd, name)
        _write_new(parent_fd, name, payload)
        try:
            _verify(parent_fd, name, payload)
        except DomainError:
            _unlink(parent_fd, name)
            raise
    finally:
        if owns_parent:
            os.close(parent_fd)


def _verify(parent_fd: int, name: str, payload: bytes) -> None:
    fd = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
    try:
        committed = _read_fd(fd, len(payload))
    finally:
        os.close(fd)
    if committed != payload:
        _refuse("committed output does not match the validated bytes")


def _read_archive_members(
    archive_file: tarfile.TarFile,
    max_bytes: int,
) -> list[tuple[str, bytes]]:
    staged: list[tuple[str, bytes]] = []
    total = 0
    for member in archive_file.getmembers():
        _reject_member(member)
        if member.size > max_bytes:
            _refuse("archive member exceeds the size cap")
        handle = archive_file.extractfile(member)
        if handle is None:
            _refuse("archive member is not a regular file")
        payload = handle.read(max_bytes + 1)
        if len(payload) > max_bytes:
            _refuse("archive member exceeds the size cap")
        total += len(payload)
        if total > max_bytes:
            _refuse("staged input exceeds the size cap")
        staged.append((member.name, payload))
    return staged


def _reject_member(member: tarfile.TarInfo) -> None:
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        _refuse("archive member is a link")
    if not member.isfile():
        _refuse("archive member is not a regular file")
    _components(member.name)


def _open_directory(path: Path) -> int:
    try:
        return os.open(path, _DIR_FLAGS)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "directory is outside the grant",
        ) from exc


def _open_regular(root_fd: int, relative: str) -> int:
    parent_fd, name = _open_parent(root_fd, relative)
    try:
        observed = _stat_at(parent_fd, name)
        if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
            _refuse("path is not a single regular file")
        try:
            fd = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "path is outside the grant",
            ) from exc
    finally:
        if parent_fd != root_fd:
            os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_ino != observed.st_ino
            or info.st_dev != observed.st_dev
        ):
            _refuse("path is not a single regular file")
    except DomainError:
        os.close(fd)
        raise
    return fd


def _stat_at(parent_fd: int, name: str) -> os.stat_result:
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "path is outside the grant",
        ) from exc


def _open_parent(root_fd: int, relative: str) -> tuple[int, str]:
    parts = _components(relative)
    parent_parts, name = parts[:-1], parts[-1]
    current = root_fd
    opened = False
    try:
        for part in parent_parts:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=current)
            if opened:
                os.close(current)
            current = nxt
            opened = True
    except OSError as exc:
        if opened and current != root_fd:
            os.close(current)
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "path is outside the grant",
        ) from exc
    return current, name


def _read_named(directory: Path, name: str, max_bytes: int) -> bytes:
    _components(name)
    root_fd = _open_directory(directory)
    try:
        fd = _open_regular(root_fd, name)
    finally:
        os.close(root_fd)
    try:
        return _read_fd(fd, max_bytes)
    finally:
        os.close(fd)


def _read_fd(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        block = os.read(fd, 64 * 1024)
        if not block:
            break
        total += len(block)
        if total > max_bytes:
            _refuse("file exceeds the size cap")
        chunks.append(block)
    return b"".join(chunks)


def _write_tree(root_fd: int, relative: str, payload: bytes) -> None:
    parts = _components(relative)
    current = root_fd
    opened: list[int] = []
    try:
        for part in parts[:-1]:
            current = _open_or_create_dir(current, part)
            opened.append(current)
        _write_new(current, parts[-1], payload)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _open_or_create_dir(parent_fd: int, name: str) -> int:
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        try:
            os.mkdir(name, dir_fd=parent_fd)
            return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "path is outside the grant",
            ) from exc
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "path is outside the grant",
        ) from exc


def _write_new(parent_fd: int, name: str, payload: bytes) -> None:
    """Publish bytes by linking a complete temp file. The final name is never partial."""
    _refuse_existing(parent_fd, name)
    temporary = f".edi-{secrets.token_hex(16)}.edi-partial"
    try:
        fd = os.open(temporary, _CREATE_FLAGS, 0o644, dir_fd=parent_fd)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output destination cannot be created",
        ) from exc
    try:
        _write_all(fd, payload)
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        _unlink(parent_fd, temporary)
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output destination cannot be created",
        ) from exc
    os.close(fd)
    try:
        os.link(
            temporary,
            name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
            follow_symlinks=False,
        )
    except FileExistsError:
        _unlink(parent_fd, temporary)
        _refuse("output destination already exists")
    except OSError as exc:
        _unlink(parent_fd, temporary)
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output destination cannot be created",
        ) from exc
    _unlink(parent_fd, temporary)
    os.fsync(parent_fd)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written == 0:
            raise OSError("output write stalled")
        view = view[written:]


def _refuse_existing(parent_fd: int, name: str) -> None:
    try:
        fd = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output destination already exists",
        ) from exc
    os.close(fd)
    _refuse("output destination already exists")


def _unlink(parent_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=parent_fd)
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "output destination cannot be removed",
        ) from exc


def _components(relative: str) -> tuple[str, ...]:
    if relative.startswith(("/", "\\")) or "\\" in relative:
        _refuse("path is outside the grant")
    parts = tuple(relative.split("/"))
    if not parts or any(part in {"", ".", ".."} for part in parts):
        _refuse("path is outside the grant")
    return parts


def _refuse(message: str) -> NoReturn:
    raise DomainError(DomainErrorCode.invalid_permission, message)
