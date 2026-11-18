"""Trusted-state use cases.

The application owns each transaction. CLI and agent modules do not issue SQL.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from edi.application.config import model_ref
from edi.application.identity import (
    InstanceIdentity,
    identity_path,
    load_identity,
    open_instance,
)
from edi.application.paths import ensure_private_directory, read_private, write_private
from edi.application.secrets import stored_secret
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, PermissionGrant, Task, TaskStatus
from edi.persistence.sqlite.repositories import (
    AuditRepository,
    ExecutionRepository,
    InstanceRepository,
    PermissionRepository,
    StoredTask,
    TaskRepository,
    reconcile_tasks,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    apply_migrations,
    open_connection,
    transaction,
)

DATABASE_FILENAME = "state.sqlite3"
AuditActor = Literal["application", "operator", "evaluator", "host_recovery"]
_ACTORS = frozenset({"application", "operator", "evaluator", "host_recovery"})


@dataclass
class TrustedState:
    """One open database bound to the identity file."""

    connection: sqlite3.Connection
    state_dir: Path
    identity: InstanceIdentity
    instances: InstanceRepository
    tasks: TaskRepository
    executions: ExecutionRepository
    permissions: PermissionRepository
    audit: AuditRepository

    def close(self) -> None:
        self.connection.close()


def open_state(
    state: Path,
    config: Path,
    migrations: Path,
    *,
    now: datetime | None = None,
    reconcile: bool = True,
) -> TrustedState:
    """Open identity, migrate the database, and bind that same instance id."""
    moment = datetime.now(UTC) if now is None else now
    opened = open_instance(state, config, now=moment)
    connection = open_connection(state / DATABASE_FILENAME)
    apply_migrations(connection, migrations)
    ref = model_ref(opened.config.provider, opened.config.model_id)
    try:
        with transaction(connection):
            InstanceRepository().bind(connection, opened.identity, ref)
            if reconcile:
                reconcile_tasks(connection, now=moment)
    except Exception:
        connection.close()
        raise
    return TrustedState(
        connection,
        state,
        opened.identity,
        InstanceRepository(),
        TaskRepository(),
        ExecutionRepository(),
        PermissionRepository(),
        AuditRepository(),
    )


def save_task(state: TrustedState, task: Task, grant: PermissionGrant) -> StoredTask:
    """Persist a created task and its grant in one transaction."""
    if task.status is not TaskStatus.created:
        raise PersistenceError("task insert must be created")
    if task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    if task.workspace_grant_id != grant.id:
        raise PersistenceError("task grant does not match the permission grant")
    event = _event(
        state,
        action="task.created",
        actor="application",
        target=task.id,
        task_id=task.id,
        when=task.created_at,
        evidence={"status": TaskStatus.created.value},
    )
    with transaction(state.connection):
        state.permissions.insert(
            state.connection, grant, edi_instance_id=state.identity.id
        )
        state.tasks.insert(state.connection, task)
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )
    return state.tasks.get(state.connection, task.id)


def load_task(state: TrustedState, task_id: str) -> StoredTask:
    return state.tasks.get(state.connection, task_id)


def set_task_status(
    state: TrustedState,
    task_id: str,
    target: TaskStatus,
    actor: str,
    *,
    now: datetime,
) -> StoredTask:
    """Change status through the task transition table and append an audit event."""
    with transaction(state.connection):
        current = state.tasks.get(state.connection, task_id)
        updated = state.tasks.update_status(
            state.connection, task_id, target, actor, updated_at=now
        )
        state.audit.append(
            state.connection,
            _event(
                state,
                action="task.status",
                actor=actor,
                target=task_id,
                task_id=task_id,
                when=now,
                evidence={"from": current.task.status.value, "to": target.value},
            ),
            secret=stored_secret(state.state_dir),
        )
    return updated


def reconcile_state(state: TrustedState, *, now: datetime) -> tuple[StoredTask, ...]:
    """Reopen bookkeeping: unfinished tasks become interrupted, not succeeded."""
    with transaction(state.connection):
        return reconcile_tasks(state.connection, now=now)


def backup_state(state: TrustedState, dest: Path) -> None:
    """Copy the database and identity file. The provider secret stays behind."""
    if state.connection.in_transaction:
        raise PersistenceError("backup requires a finished transaction")
    if dest.exists():
        raise PersistenceError("backup target must be absent")
    dest.mkdir()
    target = open_connection(dest / DATABASE_FILENAME)
    try:
        state.connection.backup(target)
    finally:
        target.close()
    write_private(dest / "identity.json", read_private(identity_path(state.state_dir)))


def restore_state(backup_dir: Path, state_dir: Path) -> sqlite3.Connection:
    """Rebuild an empty state directory. The instance id must match the identity file."""
    database = state_dir / DATABASE_FILENAME
    identity = identity_path(state_dir)
    if database.exists() or identity.exists() or identity.is_symlink():
        raise PersistenceError("restore targets must be absent")
    ensure_private_directory(state_dir)
    if database.exists() or identity.exists():
        raise PersistenceError("restore targets must be absent")
    write_private(identity, read_private(backup_dir / "identity.json"))
    source = open_connection(backup_dir / DATABASE_FILENAME)
    connection = open_connection(database)
    try:
        source.backup(connection)
        source.close()
        bound = InstanceRepository().bound_id(connection)
        loaded = load_identity(identity)
    except Exception:
        connection.close()
        raise
    if bound != loaded.id:
        connection.close()
        raise PersistenceError("restored instance does not match identity")
    return connection


def _event(
    state: TrustedState,
    *,
    action: str,
    actor: str,
    target: str,
    task_id: str,
    when: datetime,
    evidence: dict[str, str],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor=_actor(actor),
        action=action,
        target=target,
        event_time=when,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _actor(value: str) -> AuditActor:
    if value not in _ACTORS:
        raise PersistenceError("audit actor is not recognized")
    return cast(AuditActor, value)
