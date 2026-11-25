"""Ownership leases. A task or promotion held by a live process is not recovered.

The lease is an exclusive ``flock`` on a private file. The kernel drops it when
the owning process exits, so a crashed run leaves a stale file that any later
process can acquire.
"""

from __future__ import annotations

import errno
import fcntl
import os
from pathlib import Path
from types import TracebackType
from typing import Self

from edi.application.paths import ensure_private_directory
from edi.domain.ids import parse_entity_id

_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC


class LeaseHeld(Exception):
    """Another live process holds this task or approval."""


def lease_dir(state_dir: Path) -> Path:
    return state_dir / "leases"


class TaskLease:
    """Hold one task or promotion approval until the outcome is recorded."""

    def __init__(self, state_dir: Path, task_id: str) -> None:
        self._path = lease_dir(state_dir) / f"{parse_entity_id(task_id)}.lock"
        self._descriptor: int | None = None
        ensure_private_directory(lease_dir(state_dir))

    def acquire(self) -> Self:
        descriptor = os.open(self._path, _FLAGS, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                raise LeaseHeld(self._path.stem) from None
            raise
        self._descriptor = descriptor
        return self

    def release(self) -> None:
        if self._descriptor is None:
            return
        self._path.unlink(missing_ok=True)
        os.close(self._descriptor)
        self._descriptor = None

    def __enter__(self) -> Self:
        return self.acquire()

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


def lease_held(state_dir: Path, task_id: str) -> bool:
    """Return True only while a live process holds the lease."""
    path = lease_dir(state_dir) / f"{task_id}.lock"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
            return True
        raise
    finally:
        os.close(descriptor)
    return False
