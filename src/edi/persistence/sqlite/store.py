"""Disposable SQLite pointer and write-once bundle store.

``busy_timeout`` is the connection setting for this spike, not a new gate.
Journal mode stays the SQLite default. WAL is not enabled.
"""

from __future__ import annotations

import os
import secrets
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from edi.domain.canonical import seal, verify
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest, parse_entity_id, parse_skill_id
from edi.domain.models import Approval, ApprovalDecision, EvaluationReport
from edi.domain.transitions import SkillVersionState, transition_skill_version

BUSY_TIMEOUT_MS = 5000

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class PersistenceError(Exception):
    """The activation store rejected a row or a file operation."""


@dataclass(frozen=True)
class Reconciliation:
    """Active digest, corrupt names, and unreferenced bundle files."""

    active_digest: str | None
    corrupt: tuple[str, ...]
    orphans: tuple[str, ...]


def sqlite_library_version() -> str:
    """Return the linked SQLite version. This does not open a database."""
    return sqlite3.sqlite_version


def open_connection(path: Path) -> sqlite3.Connection:
    """Open one host connection with foreign keys and a busy timeout."""
    connection = sqlite3.connect(path, isolation_level=None)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
    return connection


def apply_migrations(connection: sqlite3.Connection, directory: Path) -> None:
    """Apply each SQL file once and record its name."""
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    applied = {
        str(row[0])
        for row in connection.execute("SELECT version FROM schema_migrations")
    }
    for path in sorted(directory.glob("*.sql")):
        if path.name in applied:
            continue
        connection.executescript(path.read_text(encoding="utf-8"))
        connection.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (path.name, datetime.now(UTC).isoformat()),
        )


def applied_migrations(connection: sqlite3.Connection) -> tuple[str, ...]:
    """Return applied migration filenames in order. This is the schema report."""
    names = {
        str(row[0])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if "schema_migrations" not in names:
        return ()
    rows = connection.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    ).fetchall()
    return tuple(str(row[0]) for row in rows)


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Own one immediate transaction. Repositories do not commit."""
    if connection.in_transaction:
        raise PersistenceError("transaction is already open")
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
        connection.execute("COMMIT")
    except sqlite3.IntegrityError as exc:
        _rollback(connection)
        raise PersistenceError("row violates a constraint") from exc
    except Exception:
        _rollback(connection)
        raise


def add_skill(connection: sqlite3.Connection, skill_id: str) -> None:
    skill_id = parse_skill_id(skill_id)
    try:
        connection.execute(
            "INSERT INTO skills (id, active_version_id) VALUES (?, NULL)",
            (skill_id,),
        )
    except sqlite3.IntegrityError as exc:
        raise PersistenceError("skill row violates a constraint") from exc


def add_version(
    connection: sqlite3.Connection,
    version_id: str,
    skill_id: str,
    digest: str,
    status: str,
) -> None:
    version_id = parse_entity_id(version_id)
    skill_id = parse_skill_id(skill_id)
    digest = parse_digest(digest)
    try:
        state = SkillVersionState(status)
    except ValueError as exc:
        raise PersistenceError("version status is not recognized") from exc
    try:
        connection.execute(
            """
            INSERT INTO skill_versions (id, skill_id, digest, status)
            VALUES (?, ?, ?, ?)
            """,
            (version_id, skill_id, digest, state.value),
        )
    except sqlite3.IntegrityError as exc:
        raise PersistenceError("version row violates a constraint") from exc


def active_version_id(connection: sqlite3.Connection, skill_id: str) -> str | None:
    skill_id = parse_skill_id(skill_id)
    row = connection.execute(
        "SELECT active_version_id FROM skills WHERE id = ?",
        (skill_id,),
    ).fetchone()
    if row is None:
        raise PersistenceError("skill is missing")
    if row[0] is None:
        return None
    return str(row[0])


def version_status(connection: sqlite3.Connection, version_id: str) -> str:
    version_id = parse_entity_id(version_id)
    row = connection.execute(
        "SELECT status FROM skill_versions WHERE id = ?",
        (version_id,),
    ).fetchone()
    if row is None:
        raise PersistenceError("version is missing")
    return str(row[0])


def store_bundle(store: Path, data: bytes, digest: str) -> None:
    """Write canonical bytes once. Different bytes for that digest are refused."""
    digest = parse_digest(digest)
    verify(data, digest)
    store.mkdir(parents=True, exist_ok=True)
    path = store / digest
    try:
        _write_exclusive(path, data)
    except FileExistsError:
        current = _read_nofollow(path)
        if current != data:
            raise DomainError(
                DomainErrorCode.digest_mismatch,
                "sealed bundle already has different bytes",
            ) from None


def read_bundle(store: Path, digest: str) -> bytes:
    """Read a sealed bundle and reject bytes that do not match its name."""
    digest = parse_digest(digest)
    path = store / digest
    try:
        data = _read_nofollow(path)
    except OSError as exc:
        raise PersistenceError("bundle is missing") from exc
    verify(data, digest)
    return data


def activate(
    connection: sqlite3.Connection,
    store: Path,
    skill_id: str,
    version_id: str,
    digest: str,
    report: EvaluationReport,
    approval: Approval,
    now: datetime,
) -> None:
    """Verify sealed bytes, approval, and skill ownership, then commit.

    This P0-06 spike proof checks the approval object. It does not store or
    consume it, so no production module may call it. Promotion goes through
    ``application.promotion.promote``.
    """
    skill_id = parse_skill_id(skill_id)
    version_id = parse_entity_id(version_id)
    digest = parse_digest(digest)
    _require_approval(approval, report, digest, now)
    read_bundle(store, digest)
    current = _version(connection, skill_id, version_id)
    if current[0] != digest:
        raise PersistenceError("version digest does not match the bundle")
    transition_skill_version(
        current[1],
        SkillVersionState.active,
        "operator",
        report=report,
        candidate_digest=digest,
    )
    previous = active_version_id(connection, skill_id)
    previous_status: str | None = None
    if previous is not None:
        previous_status = version_status(connection, previous)
        transition_skill_version(
            previous_status,
            SkillVersionState.inactive,
            "host_recovery",
        )

    def write() -> None:
        if previous is not None and previous_status is not None:
            _require_row(
                connection.execute(
                    """
                    UPDATE skill_versions
                    SET status = ?
                    WHERE id = ? AND status = ?
                    """,
                    (SkillVersionState.inactive.value, previous, previous_status),
                )
            )
        _require_row(
            connection.execute(
                """
                UPDATE skill_versions
                SET status = ?
                WHERE id = ? AND skill_id = ? AND digest = ? AND status = ?
                """,
                (
                    SkillVersionState.active.value,
                    version_id,
                    skill_id,
                    digest,
                    current[1],
                ),
            )
        )
        _require_row(
            connection.execute(
                """
                UPDATE skills
                SET active_version_id = ?
                WHERE id = ? AND active_version_id IS ?
                """,
                (version_id, skill_id, previous),
            )
        )

    _in_transaction(connection, write)


def backup(connection: sqlite3.Connection, store: Path, dest: Path) -> None:
    """Copy the database and the artifact files into one directory."""
    if connection.in_transaction:
        raise PersistenceError("backup requires a finished transaction")
    dest.mkdir(parents=True)
    artifacts = dest / "artifacts"
    artifacts.mkdir()
    target = open_connection(dest / "state.sqlite")
    try:
        connection.backup(target, pages=-1, sleep=0)
    finally:
        target.close()
    if not store.exists():
        return
    for path in sorted(store.iterdir()):
        if path.is_symlink() or not path.is_file():
            raise PersistenceError("artifact store entry is not a regular file")
        _write_exclusive(artifacts / path.name, _read_nofollow(path))


def restore(backup_dir: Path, database: Path, store: Path) -> sqlite3.Connection:
    """Rebuild a database and artifact directory from one backup."""
    if database.exists() or store.exists():
        raise PersistenceError("restore targets must be absent")
    database.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(backup_dir / "state.sqlite", database)
    store.mkdir()
    for path in sorted((backup_dir / "artifacts").iterdir()):
        _write_exclusive(store / path.name, _read_nofollow(path))
    return open_connection(database)


def reconcile(
    connection: sqlite3.Connection,
    store: Path,
    skill_id: str,
) -> Reconciliation:
    """Report the active digest only when its sealed bytes still match."""
    skill_id = parse_skill_id(skill_id)
    pointer = active_version_id(connection, skill_id)
    referenced = {
        str(row[0]) for row in connection.execute("SELECT digest FROM skill_versions")
    }
    corrupt: set[str] = set()
    orphans: list[str] = []
    readable: set[str] = set()
    if store.exists():
        for path in sorted(store.iterdir()):
            name = path.name
            if path.is_symlink() or not path.is_file():
                corrupt.add(name)
                continue
            try:
                verify(_read_nofollow(path), name)
            except (DomainError, OSError):
                corrupt.add(name)
                continue
            readable.add(name)
            if name not in referenced:
                orphans.append(name)
    active_digest: str | None = None
    if pointer is not None:
        version = connection.execute(
            """
            SELECT digest, status
            FROM skill_versions
            WHERE id = ? AND skill_id = ?
            """,
            (pointer, skill_id),
        ).fetchone()
        if version is None or str(version[1]) != SkillVersionState.active.value:
            corrupt.add(pointer)
        else:
            digest = str(version[0])
            if digest in readable and digest not in corrupt:
                active_digest = digest
            else:
                corrupt.add(digest)
    return Reconciliation(active_digest, tuple(sorted(corrupt)), tuple(orphans))


def _version(
    connection: sqlite3.Connection,
    skill_id: str,
    version_id: str,
) -> tuple[str, str]:
    row = connection.execute(
        """
        SELECT digest, status
        FROM skill_versions
        WHERE id = ? AND skill_id = ?
        """,
        (version_id, skill_id),
    ).fetchone()
    if row is None:
        raise PersistenceError("version is missing")
    return str(row[0]), str(row[1])


def _require_approval(
    approval: Approval,
    report: EvaluationReport,
    digest: str,
    now: datetime,
) -> None:
    report_digest = seal(report.model_dump(mode="json"))[1]
    if (
        approval.decision is not ApprovalDecision.APPROVED
        or approval.consumed_at is not None
        or approval.expires_at <= now
        or approval.candidate_digest != digest
        or approval.run_id != report.run_id
        or approval.report_digest != report_digest
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "approval does not authorize this activation",
        )


def _require_row(cursor: sqlite3.Cursor) -> None:
    if cursor.rowcount != 1:
        raise PersistenceError("activation row was not updated")


def _in_transaction(connection: sqlite3.Connection, write: Callable[[], None]) -> None:
    connection.execute("BEGIN IMMEDIATE")
    try:
        write()
        connection.execute("COMMIT")
    except sqlite3.IntegrityError as exc:
        _rollback(connection)
        raise PersistenceError("active pointer violates a foreign key") from exc
    except Exception:
        _rollback(connection)
        raise


def _rollback(connection: sqlite3.Connection) -> None:
    if connection.in_transaction:
        connection.execute("ROLLBACK")


def _read_nofollow(path: Path) -> bytes:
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


def _write_exclusive(path: Path, data: bytes) -> None:
    """Link a complete temp file into the digest name. A crash leaves no partial digest."""
    temporary = path.with_name(f".edi-{secrets.token_hex(16)}.edi-partial")
    descriptor = os.open(temporary, _CREATE_FLAGS, 0o644)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written == 0:
                raise OSError("bundle write stalled")
            view = view[written:]
        os.fsync(descriptor)
    except OSError as exc:
        os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise PersistenceError("bundle write failed") from exc
    os.close(descriptor)
    try:
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError:
        temporary.unlink(missing_ok=True)
        raise
    temporary.unlink()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
