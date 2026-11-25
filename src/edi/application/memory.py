"""Operator memory use cases.

Creation is explicit. These functions do not read workspace files.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import uuid4

from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_entity_id, parse_relative_path
from edi.domain.models import AuditEvent
from edi.memory.context import ContextItem, TaskLine, select_context
from edi.persistence.sqlite.repositories import MemoryRepository, StoredMemory
from edi.persistence.sqlite.store import PersistenceError, transaction

Kind = Literal["fact", "lesson", "preference"]
Predecessor = Literal["none", "absent", "present"]
_KINDS = frozenset({"fact", "lesson", "preference"})


@dataclass(frozen=True)
class MemoryInspection:
    """One stored row and whether its predecessor row is still stored."""

    item: StoredMemory
    predecessor: Predecessor


def create_memory(
    state: TrustedState,
    *,
    kind: str,
    content: str,
    source: str,
    scope: str,
    now: datetime,
    actor: str,
    expires_at: datetime | None = None,
) -> StoredMemory:
    """Insert one sourced row and an audit digest. The content stays out of the audit."""
    _operator(actor)
    item = StoredMemory(
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        kind=_kind(kind),
        content=_text(content, "content"),
        source=_text(source, "source"),
        scope=_scope(scope),
        created_at=now,
        updated_at=now,
        expires_at=expires_at,
        deleted_at=None,
        supersedes_id=None,
    )
    with transaction(state.connection):
        MemoryRepository().insert(state.connection, item)
        state.audit.append(state.connection, _audit(state, item, "memory.create", now))
    return item


def list_memory(
    state: TrustedState, scope: str, *, now: datetime
) -> tuple[StoredMemory, ...]:
    """Return live rows for this instance and the exact scope."""
    return MemoryRepository().list_live(
        state.connection, state.identity.id, _scope(scope), now=now
    )


def inspect_memory(state: TrustedState, memory_id: str) -> MemoryInspection:
    """Return a row even when it is deleted or expired."""
    item = _required(state, memory_id)
    prior = None
    if item.supersedes_id is not None:
        prior = MemoryRepository().get(
            state.connection, state.identity.id, item.supersedes_id
        )
    return MemoryInspection(
        item,
        predecessor_state(item.supersedes_id, prior is not None),
    )


def correct_memory(
    state: TrustedState,
    memory_id: str,
    *,
    content: str,
    source: str,
    now: datetime,
    actor: str,
    kind: str | None = None,
    expires_at: datetime | None = None,
) -> StoredMemory:
    """Store a new row and mark the previous row deleted in one transaction."""
    _operator(actor)
    previous = _required(state, memory_id)
    if previous.deleted_at is not None:
        raise PersistenceError("memory is deleted")
    item = StoredMemory(
        id=str(uuid4()),
        edi_instance_id=previous.edi_instance_id,
        kind=_kind(previous.kind if kind is None else kind),
        content=_text(content, "content"),
        source=_text(source, "source"),
        scope=previous.scope,
        created_at=now,
        updated_at=now,
        expires_at=expires_at,
        deleted_at=None,
        supersedes_id=previous.id,
    )
    with transaction(state.connection):
        MemoryRepository().insert(state.connection, item)
        MemoryRepository().mark_deleted(
            state.connection, state.identity.id, previous.id, now=now
        )
        state.audit.append(state.connection, _audit(state, item, "memory.correct", now))
    return item


def delete_memory(
    state: TrustedState, memory_id: str, *, now: datetime, actor: str
) -> StoredMemory:
    """Mark one row deleted. A later live list omits it."""
    _operator(actor)
    _required(state, memory_id)
    with transaction(state.connection):
        MemoryRepository().mark_deleted(
            state.connection, state.identity.id, memory_id, now=now
        )
        item = _required(state, memory_id)
        state.audit.append(state.connection, _audit(state, item, "memory.delete", now))
    return item


def context_for(state: TrustedState, scope: str, *, now: datetime) -> str:
    """Format live memory for one scope. Other scopes are not included."""
    chosen = _scope(scope)
    items = MemoryRepository().list_live(
        state.connection, state.identity.id, chosen, now=now
    )
    lines = select_context(
        tuple(
            ContextItem(
                item.id,
                item.source,
                item.content,
                item.deleted_at,
                item.expires_at,
            )
            for item in items
        ),
        _task_line(state, chosen),
        now=now,
    )
    return "\n".join(lines)


def predecessor_state(supersedes_id: str | None, found: bool) -> Predecessor:
    """Name the predecessor without hiding the live row."""
    if supersedes_id is None:
        return "none"
    if not found:
        return "absent"
    return "present"


def _required(state: TrustedState, memory_id: str) -> StoredMemory:
    item = MemoryRepository().get(state.connection, state.identity.id, memory_id)
    if item is None:
        raise PersistenceError("memory is missing")
    return item


def _task_line(state: TrustedState, scope: str) -> TaskLine | None:
    if not scope.startswith("task:"):
        return None
    try:
        task_id = parse_entity_id(scope.removeprefix("task:"))
    except DomainError:
        return None
    try:
        stored = state.tasks.get(state.connection, task_id)
    except PersistenceError:
        return None
    if stored.task.edi_instance_id != state.identity.id:
        return None
    return TaskLine(stored.task.id, stored.task.status.value)


def _audit(
    state: TrustedState, item: StoredMemory, action: str, now: datetime
) -> AuditEvent:
    evidence = {
        "content_sha256": hashlib.sha256(item.content.encode("utf-8")).hexdigest(),
        "id": item.id,
        "scope": item.scope,
        "source": item.source,
    }
    if item.supersedes_id is not None:
        evidence["supersedes"] = item.supersedes_id
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="operator",
        action=action,
        target=item.id,
        event_time=now,
        task_id=None,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _operator(actor: str) -> None:
    if actor != "operator":
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "actor cannot apply a transition",
        )


def _kind(value: str) -> Kind:
    if value not in _KINDS:
        raise PersistenceError("memory kind is not recognized")
    if value == "fact":
        return "fact"
    if value == "lesson":
        return "lesson"
    return "preference"


def _text(value: str, label: str) -> str:
    if value == "":
        raise PersistenceError(f"memory {label} is absent")
    return value


def _scope(value: str) -> str:
    return parse_relative_path(value)
