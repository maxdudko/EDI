"""Typed repositories for trusted state.

Methods execute SQL and do not commit. The application use case owns
``transaction``. Audit rows are append-only.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from pydantic import ValidationError

from edi.audit.redact import PayloadRefusal, refuse_payload
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.ids import parse_baseline, parse_digest, parse_entity_id, parse_skill_id
from edi.domain.models import (
    AuditEvent,
    EvolutionRunState,
    Execution,
    FailureClassification,
    InstanceIdentity,
    PermissionGrant,
    ReuseEvidence,
    Task,
    TaskStatus,
)
from edi.domain.transitions import SkillVersionState, transition_task
from edi.persistence.sqlite.store import PersistenceError

_OPEN = (TaskStatus.created.value, TaskStatus.running.value)
_AUDIT_COLUMNS = (
    "id, edi_instance_id, actor, action, target, event_time, task_id, evidence"
)
_VERSION_COLUMNS = """
    skill_versions.id, skill_versions.skill_id, skill_versions.digest,
    skill_versions.status, skills.purpose, skill_versions.input_schema_digest,
    skill_versions.output_schema_digest, skills.disabled, skill_versions.created_at
"""
_MEMORY_COLUMNS = """
    id, edi_instance_id, kind, content, source, scope,
    created_at, updated_at, expires_at, deleted_at, supersedes_id
"""
_APPROVAL_COLUMNS = """
    id, kind, run_id, candidate_digest, report_digest, protocol_digest,
    permission_digest, actor, expires_at, consumed_at
"""
_ATTEMPT_COLUMNS = """
    id, skill_id, version_id, digest, approval_id, state
"""
_MEMORY_KINDS = frozenset({"fact", "lesson", "preference"})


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

    def recorded(
        self, connection: sqlite3.Connection, action: str, target: str
    ) -> bool:
        row = connection.execute(
            """
            SELECT 1 FROM audit_events
            WHERE action = ? AND target = ?
            LIMIT 1
            """,
            (action, target),
        ).fetchone()
        return row is not None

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

    def list_for_instance(
        self, connection: sqlite3.Connection, instance_id: str
    ) -> tuple[AuditEvent, ...]:
        """Return audit rows that are not attached to a task."""
        instance_id = parse_entity_id(instance_id)
        rows = connection.execute(
            f"""
            SELECT {_AUDIT_COLUMNS}
            FROM audit_events
            WHERE edi_instance_id = ? AND task_id IS NULL
            ORDER BY rowid
            """,
            (instance_id,),
        ).fetchall()
        return tuple(_audit(row) for row in rows)


@dataclass(frozen=True)
class RegisteredSkill:
    """One skill row plus the digest of its active version, when one is set."""

    skill_id: str
    purpose: str
    disabled: bool
    active_digest: str | None


@dataclass(frozen=True)
class RegisteredVersion:
    """One skill version row. Discovery does not treat any row as latest."""

    version_id: str
    skill_id: str
    digest: str
    status: str
    purpose: str
    input_schema_digest: str | None
    output_schema_digest: str | None
    disabled: bool
    created_at: datetime | None


class SkillRepository:
    """Skill and version rows. Methods do not commit and do not move the active pointer."""

    def insert_skill(
        self, connection: sqlite3.Connection, skill_id: str, purpose: str
    ) -> None:
        skill_id = parse_skill_id(skill_id)
        if purpose == "":
            raise PersistenceError("skill purpose is absent")
        row = connection.execute(
            "SELECT purpose FROM skills WHERE id = ?",
            (skill_id,),
        ).fetchone()
        if row is None:
            connection.execute(
                """
                INSERT INTO skills (id, active_version_id, purpose, disabled)
                VALUES (?, NULL, ?, 0)
                """,
                (skill_id, purpose),
            )
            return
        if str(row[0]) != purpose:
            raise PersistenceError("skill purpose does not match the manifest")

    def insert_version(
        self,
        connection: sqlite3.Connection,
        version_id: str,
        skill_id: str,
        digest: str,
        status: str,
        input_schema_digest: str,
        output_schema_digest: str,
        created_at: datetime,
    ) -> None:
        version_id = parse_entity_id(version_id)
        skill_id = parse_skill_id(skill_id)
        digest = parse_digest(digest)
        input_schema_digest = parse_digest(input_schema_digest)
        output_schema_digest = parse_digest(output_schema_digest)
        try:
            state = SkillVersionState(status)
        except ValueError as exc:
            raise PersistenceError("version status is not recognized") from exc
        connection.execute(
            """
            INSERT INTO skill_versions (
                id, skill_id, digest, status,
                input_schema_digest, output_schema_digest, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                version_id,
                skill_id,
                digest,
                state.value,
                input_schema_digest,
                output_schema_digest,
                _stamp(created_at),
            ),
        )

    def set_disabled(
        self, connection: sqlite3.Connection, skill_id: str, disabled: bool
    ) -> None:
        skill_id = parse_skill_id(skill_id)
        row = connection.execute(
            "SELECT disabled FROM skills WHERE id = ?",
            (skill_id,),
        ).fetchone()
        if row is None:
            raise PersistenceError("skill is missing")
        connection.execute(
            "UPDATE skills SET disabled = ? WHERE id = ?",
            (1 if disabled else 0, skill_id),
        )

    def discover(
        self,
        connection: sqlite3.Connection,
        purpose: str,
        input_schema_digest: str,
        output_schema_digest: str,
    ) -> tuple[RegisteredVersion, ...]:
        """Return enabled active versions for one purpose and contract.

        The match is the active pointer. Rows are ordered by skill id.
        """
        input_schema_digest = parse_digest(input_schema_digest)
        output_schema_digest = parse_digest(output_schema_digest)
        rows = connection.execute(
            f"""
            SELECT {_VERSION_COLUMNS}
            FROM skills
            JOIN skill_versions ON skill_versions.id = skills.active_version_id
            WHERE skills.disabled = 0
              AND skills.purpose = ?
              AND skill_versions.status = ?
              AND skill_versions.input_schema_digest = ?
              AND skill_versions.output_schema_digest = ?
            ORDER BY skills.id
            """,
            (
                purpose,
                SkillVersionState.active.value,
                input_schema_digest,
                output_schema_digest,
            ),
        ).fetchall()
        return tuple(_registered(row) for row in rows)

    def list_versions(
        self, connection: sqlite3.Connection, skill_id: str
    ) -> tuple[RegisteredVersion, ...]:
        """Return every version of one skill, including packaged and inactive rows."""
        skill_id = parse_skill_id(skill_id)
        rows = connection.execute(
            f"""
            SELECT {_VERSION_COLUMNS}
            FROM skill_versions
            JOIN skills ON skills.id = skill_versions.skill_id
            WHERE skill_versions.skill_id = ?
            ORDER BY skill_versions.created_at, skill_versions.id
            """,
            (skill_id,),
        ).fetchall()
        return tuple(_registered(row) for row in rows)

    def list_skills(
        self, connection: sqlite3.Connection
    ) -> tuple[RegisteredSkill, ...]:
        """Return every skill. The active digest is absent when the pointer is unset."""
        rows = connection.execute(
            """
            SELECT skills.id, skills.purpose, skills.disabled, skill_versions.digest
            FROM skills
            LEFT JOIN skill_versions
              ON skill_versions.id = skills.active_version_id
            ORDER BY skills.id
            """
        ).fetchall()
        return tuple(_listed_skill(row) for row in rows)

    def packaged_by_digest(
        self, connection: sqlite3.Connection, digest: str
    ) -> tuple[str, str]:
        """Return the packaged skill and version for one sealed digest."""
        rows = connection.execute(
            """
            SELECT skill_id, id FROM skill_versions
            WHERE digest = ? AND status = ?
            """,
            (parse_digest(digest), SkillVersionState.packaged.value),
        ).fetchall()
        if len(rows) != 1:
            raise PersistenceError("packaged candidate is not unique")
        return str(rows[0][0]), str(rows[0][1])


@dataclass(frozen=True)
class StoredMemory:
    """One explicit memory row. Deleted and expired rows stay stored."""

    id: str
    edi_instance_id: str
    kind: str
    content: str
    source: str
    scope: str
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    deleted_at: datetime | None
    supersedes_id: str | None


class MemoryRepository:
    """Explicit memory rows. Methods do not commit and do not read files."""

    def insert(
        self,
        connection: sqlite3.Connection,
        item: StoredMemory,
    ) -> None:
        _memory_identity(item)
        connection.execute(
            """
            INSERT INTO memory_items (
                id, edi_instance_id, kind, content, source, scope,
                created_at, updated_at, expires_at, deleted_at, supersedes_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item.id,
                item.edi_instance_id,
                item.kind,
                item.content,
                item.source,
                item.scope,
                _stamp(item.created_at),
                _stamp(item.updated_at),
                _optional_stamp(item.expires_at),
                _optional_stamp(item.deleted_at),
                item.supersedes_id,
            ),
        )

    def get(
        self, connection: sqlite3.Connection, instance_id: str, memory_id: str
    ) -> StoredMemory | None:
        instance_id = parse_entity_id(instance_id)
        memory_id = parse_entity_id(memory_id)
        row = connection.execute(
            f"""
            SELECT {_MEMORY_COLUMNS}
            FROM memory_items
            WHERE id = ? AND edi_instance_id = ?
            """,
            (memory_id, instance_id),
        ).fetchone()
        if row is None:
            return None
        return _stored_memory(row)

    def list_live(
        self,
        connection: sqlite3.Connection,
        instance_id: str,
        scope: str,
        *,
        now: datetime,
    ) -> tuple[StoredMemory, ...]:
        """Return one exact scope. Deleted and expired rows are omitted."""
        instance_id = parse_entity_id(instance_id)
        rows = connection.execute(
            f"""
            SELECT {_MEMORY_COLUMNS}
            FROM memory_items
            WHERE edi_instance_id = ?
              AND scope = ?
              AND deleted_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY created_at, id
            """,
            (instance_id, scope, _stamp(now)),
        ).fetchall()
        return tuple(_stored_memory(row) for row in rows)

    def mark_deleted(
        self,
        connection: sqlite3.Connection,
        instance_id: str,
        memory_id: str,
        *,
        now: datetime,
    ) -> None:
        instance_id = parse_entity_id(instance_id)
        memory_id = parse_entity_id(memory_id)
        cursor = connection.execute(
            """
            UPDATE memory_items
            SET deleted_at = ?, updated_at = ?
            WHERE id = ? AND edi_instance_id = ? AND deleted_at IS NULL
            """,
            (_stamp(now), _stamp(now), memory_id, instance_id),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("memory is missing")


@dataclass(frozen=True)
class StoredApproval:
    """One consent row. Experiment and promotion are different kinds."""

    id: str
    kind: str
    run_id: str
    candidate_digest: str
    report_digest: str
    protocol_digest: str
    permission_digest: str
    actor: str
    expires_at: datetime
    consumed_at: datetime | None


@dataclass(frozen=True)
class StoredAttempt:
    """A promotion attempt. Staged does not mean the pointer moved."""

    id: str
    skill_id: str
    version_id: str
    digest: str
    approval_id: str
    state: str


class PromotionRepository:
    """Approval and attempt rows. Methods do not commit."""

    def insert_approval(
        self, connection: sqlite3.Connection, row: StoredApproval
    ) -> None:
        if row.kind not in {"experiment", "promotion"} or row.actor != "operator":
            raise PersistenceError("approval kind is not recognized")
        if row.consumed_at is not None:
            raise PersistenceError("approval is already consumed")
        connection.execute(
            """
            INSERT INTO approvals (
                id, kind, run_id, candidate_digest, report_digest, protocol_digest,
                permission_digest, actor, expires_at, consumed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                parse_entity_id(row.id),
                row.kind,
                parse_entity_id(row.run_id),
                parse_digest(row.candidate_digest),
                parse_digest(row.report_digest),
                parse_digest(row.protocol_digest),
                parse_digest(row.permission_digest),
                row.actor,
                _stamp(row.expires_at),
            ),
        )

    def get_approval(
        self, connection: sqlite3.Connection, approval_id: str
    ) -> StoredApproval | None:
        approval_id = parse_entity_id(approval_id)
        row = connection.execute(
            f"""
            SELECT {_APPROVAL_COLUMNS}
            FROM approvals
            WHERE id = ?
            """,
            (approval_id,),
        ).fetchone()
        if row is None:
            return None
        return _stored_approval(row)

    def promotion_for_run(
        self, connection: sqlite3.Connection, run_id: str
    ) -> StoredApproval | None:
        row = connection.execute(
            f"""
            SELECT {_APPROVAL_COLUMNS}
            FROM approvals
            WHERE run_id = ? AND kind = 'promotion'
            ORDER BY rowid
            LIMIT 1
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            return None
        return _stored_approval(row)

    def consume(
        self, connection: sqlite3.Connection, approval_id: str, *, now: datetime
    ) -> None:
        cursor = connection.execute(
            """
            UPDATE approvals
            SET consumed_at = ?
            WHERE id = ? AND kind = 'promotion' AND consumed_at IS NULL
            """,
            (_stamp(now), parse_entity_id(approval_id)),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("approval is already consumed")

    def insert_attempt(
        self, connection: sqlite3.Connection, row: StoredAttempt
    ) -> None:
        if row.state != "staged":
            raise PersistenceError("attempt must start staged")
        connection.execute(
            """
            INSERT INTO promotion_attempts (
                id, skill_id, version_id, digest, approval_id, state
            ) VALUES (?, ?, ?, ?, ?, 'staged')
            """,
            (
                parse_entity_id(row.id),
                parse_skill_id(row.skill_id),
                parse_entity_id(row.version_id),
                parse_digest(row.digest),
                parse_entity_id(row.approval_id),
            ),
        )

    def open_attempt(
        self, connection: sqlite3.Connection, approval_id: str
    ) -> StoredAttempt | None:
        row = connection.execute(
            f"""
            SELECT {_ATTEMPT_COLUMNS}
            FROM promotion_attempts
            WHERE approval_id = ? AND state = 'staged'
            """,
            (parse_entity_id(approval_id),),
        ).fetchone()
        if row is None:
            return None
        return _stored_attempt(row)

    def list_attempts(
        self, connection: sqlite3.Connection, state: str
    ) -> tuple[StoredAttempt, ...]:
        rows = connection.execute(
            f"""
            SELECT {_ATTEMPT_COLUMNS}
            FROM promotion_attempts
            WHERE state = ?
            ORDER BY id
            """,
            (state,),
        ).fetchall()
        return tuple(_stored_attempt(row) for row in rows)

    def mark_attempt(
        self, connection: sqlite3.Connection, attempt_id: str, state: str
    ) -> None:
        if state not in {"committed", "failed"}:
            raise PersistenceError("attempt state is not recognized")
        cursor = connection.execute(
            """
            UPDATE promotion_attempts
            SET state = ?
            WHERE id = ? AND state = 'staged'
            """,
            (state, parse_entity_id(attempt_id)),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("attempt is not staged")

    def point(
        self,
        connection: sqlite3.Connection,
        *,
        skill_id: str,
        version_id: str,
        digest: str,
        expected_status: str,
        previous_id: str | None,
        previous_status: str | None,
    ) -> None:
        """Move the active pointer. The caller owns the transaction."""
        if previous_id is not None and previous_status is not None:
            cursor = connection.execute(
                """
                UPDATE skill_versions
                SET status = 'inactive'
                WHERE id = ? AND status = ?
                """,
                (previous_id, previous_status),
            )
            if cursor.rowcount != 1:
                raise PersistenceError("previous version was not updated")
        cursor = connection.execute(
            """
            UPDATE skill_versions
            SET status = 'active'
            WHERE id = ? AND skill_id = ? AND digest = ? AND status = ?
            """,
            (version_id, skill_id, digest, expected_status),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("version was not updated")
        cursor = connection.execute(
            """
            UPDATE skills
            SET active_version_id = ?
            WHERE id = ? AND active_version_id IS ?
            """,
            (version_id, skill_id, previous_id),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("active pointer was not updated")


@dataclass(frozen=True)
class StoredReport:
    """One evaluator report envelope. The body carries the sealed verdict report."""

    id: str
    edi_instance_id: str
    skill_id: str
    version_id: str
    run_id: str
    task_id: str | None
    candidate_digest: str
    report_digest: str
    protocol_digest: str
    verdict: str
    official: bool
    envelope_digest: str
    body: str
    created_at: datetime


_REPORT_COLUMNS = """
    id, edi_instance_id, skill_id, version_id, run_id, task_id, candidate_digest,
    report_digest, protocol_digest, verdict, official, envelope_digest, body,
    created_at
"""


class ReportRepository:
    """Evaluator reports and the version status they move. Methods do not commit."""

    def insert(self, connection: sqlite3.Connection, row: StoredReport) -> None:
        if row.verdict not in {"PASS", "FAIL", "INCONCLUSIVE"}:
            raise PersistenceError("report verdict is not recognized")
        connection.execute(
            f"""
            INSERT INTO evaluation_reports ({_REPORT_COLUMNS})
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(row.id),
                parse_entity_id(row.edi_instance_id),
                parse_skill_id(row.skill_id),
                parse_entity_id(row.version_id),
                parse_entity_id(row.run_id),
                None if row.task_id is None else parse_entity_id(row.task_id),
                parse_digest(row.candidate_digest),
                parse_digest(row.report_digest),
                parse_digest(row.protocol_digest),
                row.verdict,
                1 if row.official else 0,
                parse_digest(row.envelope_digest),
                row.body,
                _stamp(row.created_at),
            ),
        )

    def by_digest(
        self, connection: sqlite3.Connection, report_digest: str
    ) -> StoredReport | None:
        row = connection.execute(
            f"""
            SELECT {_REPORT_COLUMNS}
            FROM evaluation_reports
            WHERE report_digest = ?
            """,
            (parse_digest(report_digest),),
        ).fetchone()
        if row is None:
            return None
        return _stored_report(row)

    def for_version(
        self, connection: sqlite3.Connection, version_id: str
    ) -> tuple[StoredReport, ...]:
        rows = connection.execute(
            f"""
            SELECT {_REPORT_COLUMNS}
            FROM evaluation_reports
            WHERE version_id = ?
            ORDER BY rowid
            """,
            (parse_entity_id(version_id),),
        ).fetchall()
        return tuple(_stored_report(row) for row in rows)

    def for_run(
        self, connection: sqlite3.Connection, run_id: str
    ) -> StoredReport | None:
        row = connection.execute(
            f"""
            SELECT {_REPORT_COLUMNS}
            FROM evaluation_reports
            WHERE run_id = ?
            ORDER BY rowid DESC
            LIMIT 1
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            return None
        return _stored_report(row)

    def move_version(
        self,
        connection: sqlite3.Connection,
        version_id: str,
        *,
        expected: SkillVersionState,
        target: SkillVersionState,
    ) -> None:
        cursor = connection.execute(
            """
            UPDATE skill_versions
            SET status = ?
            WHERE id = ? AND status = ?
            """,
            (target.value, parse_entity_id(version_id), expected.value),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("version was not updated")


def _stored_report(row: tuple[object, ...]) -> StoredReport:
    return StoredReport(
        id=str(row[0]),
        edi_instance_id=str(row[1]),
        skill_id=str(row[2]),
        version_id=str(row[3]),
        run_id=str(row[4]),
        task_id=None if row[5] is None else str(row[5]),
        candidate_digest=str(row[6]),
        report_digest=str(row[7]),
        protocol_digest=str(row[8]),
        verdict=str(row[9]),
        official=bool(row[10]),
        envelope_digest=str(row[11]),
        body=str(row[12]),
        created_at=_parse_stamp(str(row[13])),
    )


def reconcile_tasks(
    connection: sqlite3.Connection,
    *,
    now: datetime,
    live: Callable[[str], bool] | None = None,
) -> tuple[StoredTask, ...]:
    """Mark created and running tasks interrupted and record the audit event.

    The caller owns the transaction. Terminal statuses are left unchanged. A
    task for which ``live`` returns True is still owned by a running process.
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
        if live is not None and live(str(task_id)):
            continue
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


def _listed_skill(row: tuple[object, ...]) -> RegisteredSkill:
    digest = row[3]
    return RegisteredSkill(
        skill_id=str(row[0]),
        purpose=str(row[1]),
        disabled=row[2] == 1,
        active_digest=None if digest is None else str(digest),
    )


def _registered(row: tuple[object, ...]) -> RegisteredVersion:
    created = row[8]
    return RegisteredVersion(
        version_id=str(row[0]),
        skill_id=str(row[1]),
        digest=str(row[2]),
        status=str(row[3]),
        purpose=str(row[4]),
        input_schema_digest=None if row[5] is None else str(row[5]),
        output_schema_digest=None if row[6] is None else str(row[6]),
        disabled=row[7] == 1,
        created_at=None if created is None else _parse_stamp(str(created)),
    )


def _memory_identity(item: StoredMemory) -> None:
    parse_entity_id(item.id)
    parse_entity_id(item.edi_instance_id)
    if item.supersedes_id is not None:
        parse_entity_id(item.supersedes_id)
    if item.kind not in _MEMORY_KINDS:
        raise PersistenceError("memory kind is not recognized")
    if item.content == "" or item.source == "" or item.scope == "":
        raise PersistenceError("memory identity is absent")


def _stored_memory(row: tuple[object, ...]) -> StoredMemory:
    return StoredMemory(
        id=str(row[0]),
        edi_instance_id=str(row[1]),
        kind=str(row[2]),
        content=str(row[3]),
        source=str(row[4]),
        scope=str(row[5]),
        created_at=_parse_stamp(str(row[6])),
        updated_at=_parse_stamp(str(row[7])),
        expires_at=None if row[8] is None else _parse_stamp(str(row[8])),
        deleted_at=None if row[9] is None else _parse_stamp(str(row[9])),
        supersedes_id=None if row[10] is None else str(row[10]),
    )


def _stored_approval(row: tuple[object, ...]) -> StoredApproval:
    return StoredApproval(
        id=str(row[0]),
        kind=str(row[1]),
        run_id=str(row[2]),
        candidate_digest=str(row[3]),
        report_digest=str(row[4]),
        protocol_digest=str(row[5]),
        permission_digest=str(row[6]),
        actor=str(row[7]),
        expires_at=_parse_stamp(str(row[8])),
        consumed_at=None if row[9] is None else _parse_stamp(str(row[9])),
    )


def _stored_attempt(row: tuple[object, ...]) -> StoredAttempt:
    return StoredAttempt(
        id=str(row[0]),
        skill_id=str(row[1]),
        version_id=str(row[2]),
        digest=str(row[3]),
        approval_id=str(row[4]),
        state=str(row[5]),
    )


_TERMINAL_RUNS = (
    EvolutionRunState.failed.value,
    EvolutionRunState.inconclusive.value,
    EvolutionRunState.promoted.value,
    EvolutionRunState.rejected.value,
    EvolutionRunState.expired.value,
    EvolutionRunState.cancelled.value,
)


@dataclass(frozen=True)
class StoredEvolutionRun:
    """Pinned experiment row. The pin columns are not updated."""

    id: str
    edi_instance_id: str
    task_id: str
    classification: str
    baseline: str
    proposal_digest: str
    evidence_digest: str
    protocol_digest: str
    model_ref: str
    workspace_grant_id: str
    permission_digest: str
    proposal: str
    budget: str
    deadline: datetime
    state: str
    created_at: datetime


@dataclass(frozen=True)
class StoredCandidateSeal:
    """One sealed candidate. The row is not updated."""

    run_id: str
    candidate_digest: str
    proposal_digest: str
    baseline: str
    model_ref: str
    image_digest: str
    protocol_digest: str
    permission_digest: str
    attempt_count: int
    risk: str
    sealed_at: datetime


@dataclass(frozen=True)
class StoredExperimentApproval:
    """Consent to generate. This row is not a promotion approval."""

    id: str
    run_id: str
    proposal_digest: str
    protocol_digest: str
    permission_digest: str
    actor: str
    decision: str
    expires_at: datetime
    consumed_at: datetime | None


class EvolutionRepository:
    """Evolution rows. Methods do not commit and do not rewrite pins."""

    def insert_run(
        self, connection: sqlite3.Connection, row: StoredEvolutionRun
    ) -> None:
        if row.state != EvolutionRunState.proposed.value:
            raise PersistenceError("evolution run must start proposed")
        try:
            classification = FailureClassification(row.classification).value
            state = EvolutionRunState(row.state).value
        except ValueError as exc:
            raise PersistenceError("evolution run is not recognized") from exc
        _sealed(row.proposal, row.proposal_digest)
        _canonical(row.budget)
        connection.execute(
            """
            INSERT INTO evolution_runs (
                id, edi_instance_id, task_id, classification, baseline,
                proposal_digest, evidence_digest, protocol_digest, model_ref,
                workspace_grant_id, permission_digest, proposal, budget,
                deadline, state, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(row.id),
                parse_entity_id(row.edi_instance_id),
                parse_entity_id(row.task_id),
                classification,
                parse_baseline(row.baseline),
                parse_digest(row.proposal_digest),
                parse_digest(row.evidence_digest),
                parse_digest(row.protocol_digest),
                row.model_ref,
                parse_entity_id(row.workspace_grant_id),
                parse_digest(row.permission_digest),
                row.proposal,
                row.budget,
                _stamp(row.deadline),
                state,
                _stamp(row.created_at),
            ),
        )

    def get_run(
        self, connection: sqlite3.Connection, run_id: str
    ) -> StoredEvolutionRun:
        row = connection.execute(
            """
            SELECT id, edi_instance_id, task_id, classification, baseline,
                   proposal_digest, evidence_digest, protocol_digest, model_ref,
                   workspace_grant_id, permission_digest, proposal, budget,
                   deadline, state, created_at
            FROM evolution_runs
            WHERE id = ?
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            raise PersistenceError("evolution run is missing")
        return _stored_run(row)

    def list_in_state(
        self, connection: sqlite3.Connection, state: str
    ) -> tuple[StoredEvolutionRun, ...]:
        """Return runs in one lifecycle state. The caller does not commit."""
        current = EvolutionRunState(state).value
        rows = connection.execute(
            """
            SELECT id, edi_instance_id, task_id, classification, baseline,
                   proposal_digest, evidence_digest, protocol_digest, model_ref,
                   workspace_grant_id, permission_digest, proposal, budget,
                   deadline, state, created_at
            FROM evolution_runs
            WHERE state = ?
            ORDER BY id
            """,
            (current,),
        ).fetchall()
        return tuple(_stored_run(row) for row in rows)

    def update_state(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        current: str,
        target: str,
    ) -> None:
        cursor = connection.execute(
            """
            UPDATE evolution_runs
            SET state = ?
            WHERE id = ? AND state = ?
            """,
            (
                EvolutionRunState(target).value,
                parse_entity_id(run_id),
                EvolutionRunState(current).value,
            ),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("evolution run state was not updated")

    def count_open(self, connection: sqlite3.Connection, instance_id: str) -> int:
        placeholders = ", ".join("?" for _ in _TERMINAL_RUNS)
        row = connection.execute(
            f"""
            SELECT COUNT(*) FROM evolution_runs
            WHERE edi_instance_id = ? AND state NOT IN ({placeholders})
            """,
            (parse_entity_id(instance_id), *_TERMINAL_RUNS),
        ).fetchone()
        if row is None:
            raise PersistenceError("evolution run count is missing")
        return int(row[0])

    def insert_approval(
        self, connection: sqlite3.Connection, row: StoredExperimentApproval
    ) -> None:
        if row.actor != "operator":
            raise PersistenceError("approval actor is not recognized")
        if row.decision not in {"APPROVED", "REJECTED", "EXPIRED"}:
            raise PersistenceError("approval decision is not recognized")
        if row.decision == "APPROVED" and row.consumed_at is None:
            raise PersistenceError("experiment approval must be single-use")
        if row.decision != "APPROVED" and row.consumed_at is not None:
            raise PersistenceError("experiment approval must be single-use")
        connection.execute(
            """
            INSERT INTO experiment_approvals (
                id, run_id, proposal_digest, protocol_digest, permission_digest,
                actor, decision, expires_at, consumed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(row.id),
                parse_entity_id(row.run_id),
                parse_digest(row.proposal_digest),
                parse_digest(row.protocol_digest),
                parse_digest(row.permission_digest),
                row.actor,
                row.decision,
                _stamp(row.expires_at),
                _optional_stamp(row.consumed_at),
            ),
        )

    def get_approval(
        self, connection: sqlite3.Connection, approval_id: str
    ) -> StoredExperimentApproval | None:
        row = connection.execute(
            """
            SELECT id, run_id, proposal_digest, protocol_digest, permission_digest,
                   actor, decision, expires_at, consumed_at
            FROM experiment_approvals
            WHERE id = ?
            """,
            (parse_entity_id(approval_id),),
        ).fetchone()
        if row is None:
            return None
        return _stored_experiment_approval(row)

    def approval_for_run(
        self, connection: sqlite3.Connection, run_id: str
    ) -> StoredExperimentApproval | None:
        row = connection.execute(
            """
            SELECT id, run_id, proposal_digest, protocol_digest, permission_digest,
                   actor, decision, expires_at, consumed_at
            FROM experiment_approvals
            WHERE run_id = ?
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            return None
        return _stored_experiment_approval(row)

    def count_attempts(self, connection: sqlite3.Connection, run_id: str) -> int:
        row = connection.execute(
            "SELECT COUNT(*) FROM evolution_attempts WHERE run_id = ?",
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            raise PersistenceError("attempt count is missing")
        return int(row[0])

    def latest_reason(self, connection: sqlite3.Connection, run_id: str) -> str:
        row = connection.execute(
            """
            SELECT reason FROM evolution_attempts
            WHERE run_id = ?
            ORDER BY attempt DESC
            LIMIT 1
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            return ""
        return str(row[0])

    def insert_attempt(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        attempt: int,
        reason: str,
    ) -> None:
        if attempt < 1 or attempt > 3:
            raise PersistenceError("attempt is outside the limit")
        if reason not in {
            "development_failed",
            "package_valid",
            "package_rejected",
            "model_output_invalid",
        }:
            raise PersistenceError("attempt reason is not recognized")
        connection.execute(
            """
            INSERT INTO evolution_attempts (id, run_id, attempt, reason)
            VALUES (?, ?, ?, ?)
            """,
            (str(uuid4()), parse_entity_id(run_id), attempt, reason),
        )

    def valid_attempt(self, connection: sqlite3.Connection, run_id: str) -> int:
        row = connection.execute(
            """
            SELECT attempt, reason FROM evolution_attempts
            WHERE run_id = ?
            ORDER BY attempt DESC
            LIMIT 1
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None or str(row[1]) != "package_valid":
            raise PersistenceError("candidate package is absent")
        return int(row[0])

    def insert_seal(
        self, connection: sqlite3.Connection, row: StoredCandidateSeal
    ) -> None:
        _canonical(row.risk)
        connection.execute(
            """
            INSERT INTO candidate_seals (
                run_id, candidate_digest, proposal_digest, baseline, model_ref,
                image_digest, protocol_digest, permission_digest, attempt_count,
                risk, sealed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(row.run_id),
                parse_digest(row.candidate_digest),
                parse_digest(row.proposal_digest),
                parse_baseline(row.baseline),
                row.model_ref,
                parse_digest(row.image_digest),
                parse_digest(row.protocol_digest),
                parse_digest(row.permission_digest),
                row.attempt_count,
                row.risk,
                _stamp(row.sealed_at),
            ),
        )

    def get_seal(
        self, connection: sqlite3.Connection, run_id: str
    ) -> StoredCandidateSeal:
        row = connection.execute(
            """
            SELECT run_id, candidate_digest, proposal_digest, baseline, model_ref,
                   image_digest, protocol_digest, permission_digest, attempt_count,
                   risk, sealed_at
            FROM candidate_seals
            WHERE run_id = ?
            """,
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            raise PersistenceError("candidate seal is missing")
        return _stored_seal(row)

    def submission_exists(
        self, connection: sqlite3.Connection, run_id: str, protocol_digest: str
    ) -> bool:
        row = connection.execute(
            """
            SELECT 1 FROM official_submissions
            WHERE run_id = ? AND protocol_digest = ?
            """,
            (parse_entity_id(run_id), parse_digest(protocol_digest)),
        ).fetchone()
        return row is not None

    def insert_submission(
        self,
        connection: sqlite3.Connection,
        submission_id: str,
        run_id: str,
        protocol_digest: str,
        candidate_digest: str,
        report_digest: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO official_submissions (
                id, run_id, protocol_digest, candidate_digest, report_digest
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(submission_id),
                parse_entity_id(run_id),
                parse_digest(protocol_digest),
                parse_digest(candidate_digest),
                parse_digest(report_digest),
            ),
        )

    def is_quarantined(
        self, connection: sqlite3.Connection, protocol_digest: str
    ) -> bool:
        row = connection.execute(
            "SELECT 1 FROM protocol_quarantine WHERE protocol_digest = ?",
            (parse_digest(protocol_digest),),
        ).fetchone()
        return row is not None

    def quarantine(
        self,
        connection: sqlite3.Connection,
        protocol_digest: str,
        recorded_at: datetime,
    ) -> None:
        connection.execute(
            """
            INSERT INTO protocol_quarantine (protocol_digest, recorded_at)
            VALUES (?, ?)
            ON CONFLICT (protocol_digest) DO NOTHING
            """,
            (parse_digest(protocol_digest), _stamp(recorded_at)),
        )

    def usage_text(self, connection: sqlite3.Connection, run_id: str) -> str:
        row = connection.execute(
            "SELECT usage FROM evolution_runs WHERE id = ?",
            (parse_entity_id(run_id),),
        ).fetchone()
        if row is None:
            raise PersistenceError("evolution run is missing")
        return str(row[0])

    def save_usage(
        self, connection: sqlite3.Connection, run_id: str, text: str
    ) -> None:
        _canonical(text)
        cursor = connection.execute(
            """
            UPDATE evolution_runs
            SET usage = ?
            WHERE id = ?
            """,
            (text, parse_entity_id(run_id)),
        )
        if cursor.rowcount != 1:
            raise PersistenceError("evolution run is missing")


def _sealed(text: str, digest: str) -> None:
    _canonical(text)
    if seal(json.loads(text))[1] != digest:
        raise PersistenceError("evolution pin does not match its digest")


def _canonical(text: str) -> None:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PersistenceError("evolution pin is not canonical") from exc
    if canonical_bytes(parsed).decode("utf-8") != text:
        raise PersistenceError("evolution pin is not canonical")


def _stored_run(row: sqlite3.Row | tuple[object, ...]) -> StoredEvolutionRun:
    return StoredEvolutionRun(
        id=str(row[0]),
        edi_instance_id=str(row[1]),
        task_id=str(row[2]),
        classification=str(row[3]),
        baseline=str(row[4]),
        proposal_digest=str(row[5]),
        evidence_digest=str(row[6]),
        protocol_digest=str(row[7]),
        model_ref=str(row[8]),
        workspace_grant_id=str(row[9]),
        permission_digest=str(row[10]),
        proposal=str(row[11]),
        budget=str(row[12]),
        deadline=_parse_stamp(str(row[13])),
        state=str(row[14]),
        created_at=_parse_stamp(str(row[15])),
    )


def _stored_experiment_approval(
    row: sqlite3.Row | tuple[object, ...],
) -> StoredExperimentApproval:
    consumed = row[8]
    return StoredExperimentApproval(
        id=str(row[0]),
        run_id=str(row[1]),
        proposal_digest=str(row[2]),
        protocol_digest=str(row[3]),
        permission_digest=str(row[4]),
        actor=str(row[5]),
        decision=str(row[6]),
        expires_at=_parse_stamp(str(row[7])),
        consumed_at=None if consumed is None else _parse_stamp(str(consumed)),
    )


def _stored_seal(row: sqlite3.Row | tuple[object, ...]) -> StoredCandidateSeal:
    return StoredCandidateSeal(
        run_id=str(row[0]),
        candidate_digest=str(row[1]),
        proposal_digest=str(row[2]),
        baseline=str(row[3]),
        model_ref=str(row[4]),
        image_digest=str(row[5]),
        protocol_digest=str(row[6]),
        permission_digest=str(row[7]),
        attempt_count=int(str(row[8])),
        risk=str(row[9]),
        sealed_at=_parse_stamp(str(row[10])),
    )


class ReuseRepository:
    """Later reuse rows and the once-only gain ledger. Methods do not commit."""

    def evidence_exists(self, connection: sqlite3.Connection, task_id: str) -> bool:
        row = connection.execute(
            "SELECT 1 FROM reuse_evidence WHERE reuse_task_id = ?",
            (parse_entity_id(task_id),),
        ).fetchone()
        return row is not None

    def insert_evidence(
        self,
        connection: sqlite3.Connection,
        evidence: ReuseEvidence,
        *,
        edi_instance_id: str,
        created_at: datetime,
    ) -> None:
        connection.execute(
            """
            INSERT INTO reuse_evidence (
                id, edi_instance_id, skill_digest, report_id, approval_id,
                source_task_id, reuse_task_id, input_digest, source_ref,
                oracle_digest, outcome, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(evidence.id),
                parse_entity_id(edi_instance_id),
                parse_digest(evidence.skill_digest),
                parse_entity_id(evidence.report_id),
                parse_entity_id(evidence.approval_id),
                parse_entity_id(evidence.source_task_id),
                parse_entity_id(evidence.reuse_task_id),
                parse_digest(evidence.input_digest),
                evidence.source_ref,
                parse_digest(evidence.oracle_digest),
                evidence.outcome,
                _stamp(created_at),
            ),
        )

    def gain_exists(
        self,
        connection: sqlite3.Connection,
        *,
        capability_class: str,
        skill_digest: str,
        protocol_digest: str,
    ) -> bool:
        row = connection.execute(
            """
            SELECT 1 FROM capability_gains
            WHERE capability_class = ? AND skill_digest = ? AND protocol_digest = ?
            """,
            (
                capability_class,
                parse_digest(skill_digest),
                parse_digest(protocol_digest),
            ),
        ).fetchone()
        return row is not None

    def insert_gain(
        self,
        connection: sqlite3.Connection,
        *,
        gain_id: str,
        edi_instance_id: str,
        capability_class: str,
        skill_digest: str,
        protocol_digest: str,
        kind: str,
        evidence_id: str,
    ) -> None:
        if kind not in {"new_capability", "verified_improvement"}:
            raise PersistenceError("capability gain kind is not recognized")
        if capability_class == "":
            raise PersistenceError("capability class is absent")
        connection.execute(
            """
            INSERT INTO capability_gains (
                id, edi_instance_id, capability_class, skill_digest,
                protocol_digest, kind, evidence_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_entity_id(gain_id),
                parse_entity_id(edi_instance_id),
                capability_class,
                parse_digest(skill_digest),
                parse_digest(protocol_digest),
                kind,
                parse_entity_id(evidence_id),
            ),
        )

    def counts(
        self, connection: sqlite3.Connection, instance_id: str
    ) -> tuple[int, int]:
        rows = connection.execute(
            """
            SELECT kind, COUNT(*)
            FROM capability_gains
            WHERE edi_instance_id = ?
            GROUP BY kind
            """,
            (parse_entity_id(instance_id),),
        ).fetchall()
        new_capabilities = 0
        verified_improvements = 0
        for kind, count in rows:
            if kind == "new_capability":
                new_capabilities = int(count)
            elif kind == "verified_improvement":
                verified_improvements = int(count)
        return new_capabilities, verified_improvements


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
