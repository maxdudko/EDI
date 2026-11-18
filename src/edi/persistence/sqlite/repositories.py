"""Typed repositories for trusted state.

Methods execute SQL and do not commit. The application use case owns
``transaction``. Audit rows are append-only.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from pydantic import ValidationError

from edi.audit.redact import PayloadRefusal, refuse_payload
from edi.domain.canonical import canonical_bytes
from edi.domain.models import (
    AuditEvent,
    Execution,
    InstanceIdentity,
    PermissionGrant,
    Task,
    TaskStatus,
)
from edi.domain.transitions import transition_task
from edi.persistence.sqlite.store import PersistenceError

_OPEN = (TaskStatus.created.value, TaskStatus.running.value)
_AUDIT_COLUMNS = (
    "id, edi_instance_id, actor, action, target, event_time, task_id, evidence"
)


@dataclass(frozen=True)
class StoredTask:
    """A task row plus the bookkeeping timestamp that is not part of the domain task."""

    task: Task
    updated_at: datetime


@dataclass(frozen=True)
class StoredGrant:
    """A grant row bound to one instance."""

    grant: PermissionGrant
    edi_instance_id: str


@dataclass(frozen=True)
class WorkspaceBinding:
    """Inode captured for one operator grant. The hint is not authority."""

    grant_id: str
    actor: str
    root_dev: int
    root_ino: int
    root_hint: str
    created_at: datetime


class InstanceRepository:
    """Record the identity-file id. A different id is refused."""

    def bind(
        self, connection: sqlite3.Connection, identity: InstanceIdentity, model_ref: str
    ) -> None:
        lineage = canonical_bytes(
            [event.model_dump(mode="json") for event in identity.lineage]
        ).decode("utf-8")
        rows = connection.execute("SELECT id FROM edi_instances").fetchall()
        if not rows:
            connection.execute(
                """
                INSERT INTO edi_instances (
                    id, created_at, schema_version, model_ref, lineage
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    identity.id,
                    _stamp(identity.created_at),
                    identity.schema_version,
                    model_ref,
                    lineage,
                ),
            )
            return
        if len(rows) != 1 or str(rows[0][0]) != identity.id:
            raise PersistenceError("instance id is already bound")
        connection.execute(
            """
            UPDATE edi_instances
            SET model_ref = ?, lineage = ?
            WHERE id = ?
            """,
            (model_ref, lineage, identity.id),
        )

    def bound_id(self, connection: sqlite3.Connection) -> str:
        rows = connection.execute("SELECT id, created_at FROM edi_instances").fetchall()
        if len(rows) != 1:
            raise PersistenceError("instance row is not unique")
        return str(rows[0][0])

    def model_ref(self, connection: sqlite3.Connection) -> str:
        rows = connection.execute("SELECT model_ref FROM edi_instances").fetchall()
        if len(rows) != 1:
            raise PersistenceError("instance row is not unique")
        return str(rows[0][0])

    def created_at(self, connection: sqlite3.Connection) -> datetime:
        rows = connection.execute("SELECT created_at FROM edi_instances").fetchall()
        if len(rows) != 1:
            raise PersistenceError("instance row is not unique")
        return _parse_stamp(str(rows[0][0]))


class PermissionRepository:
    def insert(
        self,
        connection: sqlite3.Connection,
        grant: PermissionGrant,
        *,
        edi_instance_id: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO permission_grants (
                id, edi_instance_id, subject, resource_scope, actions,
                expires_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                grant.id,
                edi_instance_id,
                grant.subject,
                grant.resource_scope,
                canonical_bytes(grant.actions).decode("utf-8"),
                _optional_stamp(grant.expires_at),
                _optional_stamp(grant.revoked_at),
            ),
        )

    def revoke(
        self, connection: sqlite3.Connection, grant_id: str, *, when: datetime
    ) -> PermissionGrant:
        current = self.get(connection, grant_id)
        if current.grant.revoked_at is not None:
            raise PersistenceError("grant is already revoked")
        connection.execute(
            """
            UPDATE permission_grants
            SET revoked_at = ?
            WHERE id = ? AND revoked_at IS NULL
            """,
            (_stamp(when), grant_id),
        )
        updated = self.get(connection, grant_id)
        if updated.grant.revoked_at != when:
            raise PersistenceError("grant was not revoked")
        return updated.grant

    def get(self, connection: sqlite3.Connection, grant_id: str) -> StoredGrant:
        row = connection.execute(
            """
            SELECT id, edi_instance_id, subject, resource_scope, actions,
                   expires_at, revoked_at
            FROM permission_grants
            WHERE id = ?
            """,
            (grant_id,),
        ).fetchone()
        if row is None:
            raise PersistenceError("grant is missing")
        return _stored_grant(row)

    def list_for_instance(
        self, connection: sqlite3.Connection, instance_id: str
    ) -> tuple[StoredGrant, ...]:
        rows = connection.execute(
            """
            SELECT id, edi_instance_id, subject, resource_scope, actions,
                   expires_at, revoked_at
            FROM permission_grants
            WHERE edi_instance_id = ?
            ORDER BY rowid
            """,
            (instance_id,),
        ).fetchall()
        return tuple(_stored_grant(row) for row in rows)


class WorkspaceBindingRepository:
    def insert(self, connection: sqlite3.Connection, binding: WorkspaceBinding) -> None:
        if binding.actor != "operator":
            raise PersistenceError("workspace binding actor must be operator")
        connection.execute(
            """
            INSERT INTO workspace_bindings (
                grant_id, actor, root_dev, root_ino, root_hint, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                binding.grant_id,
                binding.actor,
                binding.root_dev,
                binding.root_ino,
                binding.root_hint,
                _stamp(binding.created_at),
            ),
        )

    def get(self, connection: sqlite3.Connection, grant_id: str) -> WorkspaceBinding:
        row = connection.execute(
            """
            SELECT grant_id, actor, root_dev, root_ino, root_hint, created_at
            FROM workspace_bindings
            WHERE grant_id = ?
            """,
            (grant_id,),
        ).fetchone()
        if row is None:
            raise PersistenceError("binding is missing")
        return WorkspaceBinding(
            grant_id=str(row[0]),
            actor=str(row[1]),
            root_dev=int(row[2]),
            root_ino=int(row[3]),
            root_hint=str(row[4]),
            created_at=_parse_stamp(str(row[5])),
        )


class TaskRepository:
    def insert(self, connection: sqlite3.Connection, task: Task) -> None:
        if task.status is not TaskStatus.created:
            raise PersistenceError("task insert must be created")
        connection.execute(
            """
            INSERT INTO tasks (
                id, edi_instance_id, request, status, workspace_grant_id,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task.id,
                task.edi_instance_id,
                task.request,
                task.status.value,
                task.workspace_grant_id,
                _stamp(task.created_at),
                _stamp(task.created_at),
            ),
        )

    def get(self, connection: sqlite3.Connection, task_id: str) -> StoredTask:
        row = connection.execute(
            """
            SELECT id, edi_instance_id, request, status, workspace_grant_id,
                   created_at, updated_at
            FROM tasks
            WHERE id = ?
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            raise PersistenceError("task is missing")
        return _stored_task(row)

    def page(
        self,
        connection: sqlite3.Connection,
        instance_id: str,
        *,
        limit: int,
        after_id: str | None,
    ) -> tuple[StoredTask, ...]:
        if after_id is None:
            rows = connection.execute(
                """
                SELECT id, edi_instance_id, request, status, workspace_grant_id,
                       created_at, updated_at
                FROM tasks
                WHERE edi_instance_id = ?
                ORDER BY rowid
                LIMIT ?
                """,
                (instance_id, limit),
            ).fetchall()
        else:
            anchor = connection.execute(
                """
                SELECT rowid FROM tasks
                WHERE id = ? AND edi_instance_id = ?
                """,
                (after_id, instance_id),
            ).fetchone()
            if anchor is None:
                raise PersistenceError("task cursor is unknown")
            rows = connection.execute(
                """
                SELECT id, edi_instance_id, request, status, workspace_grant_id,
                       created_at, updated_at
                FROM tasks
                WHERE edi_instance_id = ? AND rowid > ?
                ORDER BY rowid
                LIMIT ?
                """,
                (instance_id, int(anchor[0]), limit),
            ).fetchall()
        return tuple(_stored_task(row) for row in rows)

    def update_status(
        self,
        connection: sqlite3.Connection,
        task_id: str,
        target: TaskStatus,
        actor: str,
        *,
        updated_at: datetime,
    ) -> StoredTask:
        current = self.get(connection, task_id)
        status = transition_task(current.task.status, target, actor)
        cursor = connection.execute(
            """
            UPDATE tasks
            SET status = ?, updated_at = ?
            WHERE id = ? AND status = ?
            """,
            (
                status.value,
                _stamp(updated_at),
                current.task.id,
                current.task.status.value,
            ),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("task status was not updated")
        return self.get(connection, task_id)


class ExecutionRepository:
    def insert(self, connection: sqlite3.Connection, execution: Execution) -> None:
        connection.execute(
            """
            INSERT INTO executions (
                id, task_id, step, tool_digest, outcome, duration_ms, cost_usd
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                execution.id,
                execution.task_id,
                execution.step,
                execution.tool_digest,
                execution.outcome,
                execution.duration_ms,
                execution.cost_usd,
            ),
        )

    def list_for_task(
        self, connection: sqlite3.Connection, task_id: str
    ) -> tuple[Execution, ...]:
        rows = connection.execute(
            """
            SELECT id, task_id, step, tool_digest, outcome, duration_ms, cost_usd
            FROM executions
            WHERE task_id = ?
            ORDER BY step
            """,
            (task_id,),
        ).fetchall()
        found: list[Execution] = []
        for row in rows:
            try:
                found.append(
                    Execution.model_validate(
                        {
                            "schema_version": 1,
                            "id": row[0],
                            "task_id": row[1],
                            "step": row[2],
                            "tool_digest": row[3],
                            "outcome": row[4],
                            "duration_ms": row[5],
                            "cost_usd": row[6],
                        }
                    )
                )
            except ValidationError as exc:
                raise PersistenceError("execution row is not valid") from exc
        return tuple(found)


class AuditRepository:
    """Append-only audit. There is no update or delete method."""

    def append(
        self,
        connection: sqlite3.Connection,
        event: AuditEvent,
        *,
        secret: str | None = None,
    ) -> None:
        try:
            refuse_payload(event.evidence)
        except PayloadRefusal as exc:
            raise PersistenceError("audit evidence contains a payload") from exc
        _reject_secret(event, secret)
        connection.execute(
            """
            INSERT INTO audit_events (
                id, edi_instance_id, actor, action, target, event_time, task_id, evidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.id,
                event.edi_instance_id,
                event.actor,
                event.action,
                event.target,
                _stamp(event.event_time),
                event.task_id,
                event.evidence,
            ),
        )

    def list_for_task(
        self, connection: sqlite3.Connection, task_id: str
    ) -> tuple[AuditEvent, ...]:
        rows = connection.execute(
            """
            SELECT id, edi_instance_id, actor, action, target, event_time, task_id, evidence
            FROM audit_events
            WHERE task_id = ?
            ORDER BY event_time, id
            """,
            (task_id,),
        ).fetchall()
        return tuple(_audit(row) for row in rows)

    def ordered_for_task(
        self, connection: sqlite3.Connection, task_id: str
    ) -> tuple[AuditEvent, ...]:
        rows = connection.execute(
            f"""
            SELECT {_AUDIT_COLUMNS}
            FROM audit_events
            WHERE task_id = ?
            ORDER BY rowid
            """,
            (task_id,),
        ).fetchall()
        return tuple(_audit(row) for row in rows)

    def page_for_task(
        self,
        connection: sqlite3.Connection,
        task_id: str,
        *,
        limit: int,
        after_id: str | None,
    ) -> tuple[AuditEvent, ...]:
        if after_id is None:
            rows = connection.execute(
                f"""
                SELECT {_AUDIT_COLUMNS}
                FROM audit_events
                WHERE task_id = ?
                ORDER BY rowid
                LIMIT ?
                """,
                (task_id, limit),
            ).fetchall()
        else:
            anchor = connection.execute(
                """
                SELECT rowid FROM audit_events
                WHERE id = ? AND task_id = ?
                """,
                (after_id, task_id),
            ).fetchone()
            if anchor is None:
                raise PersistenceError("audit cursor is unknown")
            rows = connection.execute(
                f"""
                SELECT {_AUDIT_COLUMNS}
                FROM audit_events
                WHERE task_id = ? AND rowid > ?
                ORDER BY rowid
                LIMIT ?
                """,
                (task_id, int(anchor[0]), limit),
            ).fetchall()
        return tuple(_audit(row) for row in rows)


def reconcile_tasks(
    connection: sqlite3.Connection, *, now: datetime
) -> tuple[StoredTask, ...]:
    """Mark created and running tasks interrupted and record the audit event.

    The caller owns the transaction. Terminal statuses are left unchanged.
    """
    rows = connection.execute(
        """
        SELECT id, status
        FROM tasks
        WHERE status IN (?, ?)
        ORDER BY id
        """,
        _OPEN,
    ).fetchall()
    tasks = TaskRepository()
    audit = AuditRepository()
    changed: list[StoredTask] = []
    for task_id, status in rows:
        previous = str(status)
        stored = tasks.update_status(
            connection,
            str(task_id),
            TaskStatus.interrupted,
            "host_recovery",
            updated_at=now,
        )
        audit.append(
            connection,
            AuditEvent(
                schema_version=1,
                id=str(uuid4()),
                edi_instance_id=stored.task.edi_instance_id,
                actor="host_recovery",
                action="task.interrupted",
                target=stored.task.id,
                event_time=now,
                task_id=stored.task.id,
                evidence=canonical_bytes(
                    {"from": previous, "to": TaskStatus.interrupted.value}
                ).decode("utf-8"),
            ),
        )
        changed.append(stored)
    return tuple(changed)


def _stored_grant(row: tuple[object, ...]) -> StoredGrant:
    try:
        actions = json.loads(str(row[4]))
    except json.JSONDecodeError as exc:
        raise PersistenceError("grant actions are unreadable") from exc
    try:
        grant = PermissionGrant.model_validate(
            {
                "schema_version": 1,
                "id": row[0],
                "subject": row[2],
                "resource_scope": row[3],
                "actions": actions,
                "expires_at": row[5],
                "revoked_at": row[6],
            }
        )
    except ValidationError as exc:
        raise PersistenceError("grant row is not a valid grant") from exc
    return StoredGrant(grant, str(row[1]))


def _stored_task(row: tuple[object, ...]) -> StoredTask:
    try:
        task = Task.model_validate(
            {
                "schema_version": 1,
                "id": row[0],
                "edi_instance_id": row[1],
                "request": row[2],
                "status": row[3],
                "workspace_grant_id": row[4],
                "created_at": row[5],
            }
        )
    except ValidationError as exc:
        raise PersistenceError("task row is not a valid task") from exc
    return StoredTask(task, _parse_stamp(str(row[6])))


def _audit(row: tuple[object, ...]) -> AuditEvent:
    try:
        return AuditEvent.model_validate(
            {
                "schema_version": 1,
                "id": row[0],
                "edi_instance_id": row[1],
                "actor": row[2],
                "action": row[3],
                "target": row[4],
                "event_time": row[5],
                "task_id": row[6],
                "evidence": row[7],
            }
        )
    except ValidationError as exc:
        raise PersistenceError("audit row is not valid") from exc


def _reject_secret(event: AuditEvent, secret: str | None) -> None:
    if secret is None or secret == "":
        return
    fields = (
        event.actor,
        event.action,
        event.target,
        event.evidence,
        event.id,
        event.edi_instance_id,
        event.task_id or "",
    )
    if any(secret in field for field in fields):
        raise PersistenceError("audit evidence contains a secret")


def _stamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PersistenceError("timestamp must be timezone-aware")
    return value.isoformat()


def _optional_stamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _stamp(value)


def _parse_stamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise PersistenceError("timestamp is unreadable") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PersistenceError("timestamp must be timezone-aware")
    return parsed
