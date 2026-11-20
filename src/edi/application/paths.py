"""Local state and config locations.

Directory selection does not grant filesystem, network, or shell access.
New directories are mode 0700. An existing directory that is writable by
group or other is refused.
"""

from __future__ import annotations

import errno
import os
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class LayoutError(Exception):
    """A state or config directory cannot hold private files."""

    def __init__(self, path: Path, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__(f"{reason}: {path}")


def state_dir(
    environ: Mapping[str, str] | None = None, *, home: Path | None = None
) -> Path:
    """Return the instance state directory. This does not create it."""
    return _located("EDI_STATE_DIR", "XDG_DATA_HOME", ".local/share", environ, home)


def migration_dir() -> Path:
    """Return the repository migrations directory. This does not create it."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "migrations"
        if (candidate / "0002_trusted_state.sql").is_file():
            return candidate
    raise LayoutError(Path("migrations"), "migrations directory is missing")


def config_dir(
    environ: Mapping[str, str] | None = None, *, home: Path | None = None
) -> Path:
    """Return the nonsecret config directory. This does not create it."""
    return _located("EDI_CONFIG_DIR", "XDG_CONFIG_HOME", ".config", environ, home)


def ensure_private_directory(path: Path) -> None:
    """Create a mode-0700 directory, or refuse one that is group or other writable."""
    if path.is_symlink():
        raise LayoutError(path, "directory is a symlink")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise LayoutError(path, "path is not a directory")
        if info.st_mode & 0o022:
            raise LayoutError(path, "directory is writable by group or other")
        return
    try:
        path.mkdir(mode=0o700)
    except FileNotFoundError as exc:
        raise LayoutError(path, "parent directory is missing") from exc
    path.chmod(0o700)
    if path.lstat().st_mode & 0o022:
        raise LayoutError(path, "directory is writable by group or other")


def read_private(path: Path) -> bytes:
    """Read a regular file without following a symlink."""
    if path.is_symlink():
        raise OSError(errno.ELOOP, "refusing to follow symlink", str(path))
    descriptor = os.open(path, _READ_FLAGS)
    try:
        chunks: list[bytes] = []
        while True:
            block = os.read(descriptor, 64 * 1024)
            if not block:
                return b"".join(chunks)
            chunks.append(block)
    finally:
        os.close(descriptor)


def write_private(path: Path, data: bytes) -> None:
    """Replace a file with a complete mode-0600 temp file. A crash leaves the temp name."""
    if path.is_symlink():
        raise OSError(errno.ELOOP, "refusing to follow symlink", str(path))
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.partial")
    descriptor = os.open(temporary, _CREATE_FLAGS, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written == 0:
                raise OSError("private file write stalled")
            view = view[written:]
        os.fsync(descriptor)
    except OSError:
        os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise
    os.close(descriptor)
    os.chmod(temporary, 0o600)
    try:
        os.replace(temporary, path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _located(
    override_name: str,
    xdg_name: str,
    default_parts: str,
    environ: Mapping[str, str] | None,
    home: Path | None,
) -> Path:
    env = os.environ if environ is None else environ
    override = env.get(override_name, "")
    if override != "":
        return Path(override)
    root = env.get(xdg_name, "")
    if root != "":
        return Path(root) / "edi"
    base = Path.home() if home is None else home
    return base.joinpath(*default_parts.split("/"), "edi")
