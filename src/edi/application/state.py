"""Trusted-state use cases.

The application owns each transaction. CLI and agent modules do not issue SQL.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from edi.application.config import (
    ConfigError,
    LocalConfig,
    config_path,
    dump_config,
    load_config,
    model_ref,
)
from edi.application.identity import (
    InstanceIdentity,
    identity_path,
    load_identity,
    open_instance,
)
from edi.application.lease import lease_held
from edi.application.paths import ensure_private_directory, read_private, write_private
from edi.application.secrets import stored_secret
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.domain.models import AuditEvent, PermissionGrant, Task, TaskStatus
from edi.persistence.sqlite.repositories import (
    AuditRepository,
    ExecutionRepository,
    InstanceRepository,
    PermissionRepository,
    PromotionRepository,
    StoredAttempt,
    StoredTask,
    TaskRepository,
    reconcile_tasks,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    apply_migrations,
    open_connection,
    read_bundle,
    store_bundle,
    transaction,
)

DATABASE_FILENAME = "state.sqlite3"
ARTIFACT_DIRNAME = "artifacts"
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
                reconcile_tasks(connection, now=moment, live=_live_lease(state))
    except Exception:
        connection.close()
        raise
    trusted = TrustedState(
        connection,
        state,
        opened.identity,
        InstanceRepository(),
        TaskRepository(),
        ExecutionRepository(),
        PermissionRepository(),
        AuditRepository(),
    )
    if reconcile:
        try:
            recover_promotions(trusted, state / ARTIFACT_DIRNAME, now=moment)
            from edi.application.activation import finish_committed_runs

            finish_committed_runs(trusted, now=moment)
            from edi.application.evolution import expire_promotion_waits

            expire_promotion_waits(trusted, now=moment)
        except Exception:
            connection.close()
            raise
    return trusted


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
        return reconcile_tasks(
            state.connection, now=now, live=_live_lease(state.state_dir)
        )


def recover_promotions(
    state: TrustedState, store: Path, *, now: datetime
) -> tuple[str, ...]:
    """Fail abandoned staged attempts and report a missing committed bundle.

    The active pointer is not moved, and a staged digest is not installed. An
    attempt whose approval lease is held by a live process is left alone. A
    missing bundle is audited once per attempt.
    """
    repository = PromotionRepository()
    staged = repository.list_attempts(state.connection, "staged")
    committed = repository.list_attempts(state.connection, "committed")
    corrupt: list[str] = []
    with transaction(state.connection):
        for attempt in staged:
            if lease_held(state.state_dir, attempt.approval_id):
                continue
            repository.mark_attempt(state.connection, attempt.id, "failed")
            state.audit.append(
                state.connection, _recovery(state, attempt, "promotion.failed", now)
            )
        for attempt in committed:
            try:
                read_bundle(store, attempt.digest)
            except (PersistenceError, DomainError, OSError):
                corrupt.append(attempt.digest)
                if state.audit.recorded(
                    state.connection, "promotion.corrupt", attempt.id
                ):
                    continue
                state.audit.append(
                    state.connection,
                    _recovery(state, attempt, "promotion.corrupt", now),
                )
    return tuple(corrupt)


def backup_state(
    state: TrustedState, dest: Path, *, config_dir: Path | None = None
) -> None:
    """Copy the database, identity file, and sealed bundles.

    The provider secret stays behind. A bundle whose bytes do not match its
    digest name stops the backup. When config_dir is set, only the validated
    config file is copied.
    """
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
    _copy_bundles(state.state_dir / ARTIFACT_DIRNAME, dest / ARTIFACT_DIRNAME)
    if config_dir is not None:
        _copy_config(config_dir, dest)


def restore_state(
    backup_dir: Path, state_dir: Path, *, config_dir: Path | None = None
) -> sqlite3.Connection:
    """Rebuild an empty state directory. The instance id must match the identity file."""
    prepared = _backup_config(backup_dir, config_dir)
    database = state_dir / DATABASE_FILENAME
    identity = identity_path(state_dir)
    artifacts = state_dir / ARTIFACT_DIRNAME
    if (
        database.exists()
        or identity.exists()
        or identity.is_symlink()
        or artifacts.exists()
        or artifacts.is_symlink()
    ):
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
        _copy_bundles(backup_dir / ARTIFACT_DIRNAME, artifacts)
    except Exception:
        connection.close()
        raise
    if bound != loaded.id:
        connection.close()
        raise PersistenceError("restored instance does not match identity")
    if prepared is not None:
        if config_dir is None or prepared.instance_id != loaded.id:
            connection.close()
            raise PersistenceError("restored config does not match identity")
        try:
            _write_restored_config(config_dir, prepared)
        except Exception:
            connection.close()
            raise
    return connection


def _copy_config(config_dir: Path, dest: Path) -> None:
    """Copy one validated config file. Other config-directory files stay put."""
    path = config_path(config_dir)
    if path.is_symlink() or not path.is_file():
        raise PersistenceError("config file is not a regular file")
    try:
        loaded = load_config(path)
    except ConfigError as exc:
        raise PersistenceError("config file is not usable") from exc
    write_private(dest / path.name, dump_config(loaded))


def _backup_config(backup_dir: Path, config_dir: Path | None) -> LocalConfig | None:
    """Validate a saved config before the restore writes any state."""
    path = backup_dir / "config.json"
    if config_dir is None and not path.exists():
        return None
    if config_dir is None or path.is_symlink() or not path.is_file():
        raise PersistenceError("backup config is not a regular file")
    target = config_path(config_dir)
    if target.exists() or target.is_symlink():
        raise PersistenceError("restore config target must be absent")
    try:
        return load_config(path)
    except ConfigError as exc:
        raise PersistenceError("config file is not usable") from exc


def _write_restored_config(config_dir: Path, config: LocalConfig) -> None:
    ensure_private_directory(config_dir)
    write_private(config_path(config_dir), dump_config(config))


def _copy_bundles(source: Path, dest: Path) -> None:
    """Copy published bundles only. A partial temp name is not a bundle."""
    dest.mkdir()
    if not source.exists():
        return
    if source.is_symlink() or not source.is_dir():
        raise PersistenceError("artifact store is not a directory")
    for path in sorted(source.iterdir()):
        if path.name.startswith("."):
            continue
        if path.is_symlink() or not path.is_file():
            raise PersistenceError("artifact store entry is not a regular file")
        try:
            store_bundle(dest, read_bundle(source, path.name), path.name)
        except DomainError as exc:
            raise PersistenceError("artifact bytes do not match the digest") from exc


def _live_lease(state_dir: Path) -> Callable[[str], bool]:
    def live(task_id: str) -> bool:
        return lease_held(state_dir, task_id)

    return live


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


def _recovery(
    state: TrustedState, attempt: StoredAttempt, action: str, now: datetime
) -> AuditEvent:
    evidence = {
        "attempt_id": attempt.id,
        "digest": attempt.digest,
        "state": attempt.state,
    }
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="host_recovery",
        action=action,
        target=attempt.id,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _actor(value: str) -> AuditActor:
    if value not in _ACTORS:
        raise PersistenceError("audit actor is not recognized")
    return cast(AuditActor, value)
