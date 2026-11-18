"""Read task history. These functions do not change domain state."""

from __future__ import annotations

from dataclasses import dataclass

from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.audit.trace import EventView, TaskTrace, project_event, project_trace
from edi.model_gateway.smoke import redact
from edi.persistence.sqlite.store import PersistenceError

_PAGE_MAX = 100


@dataclass(frozen=True)
class TaskSummary:
    """One row of task history. The request is redacted."""

    task_id: str
    status: str
    request: str


@dataclass(frozen=True)
class TaskPage:
    """A keyset page of tasks. The cursor is the last returned task id."""

    tasks: tuple[TaskSummary, ...]
    next_cursor: str | None


@dataclass(frozen=True)
class EventPage:
    """A keyset page of one task's audit events."""

    events: tuple[EventView, ...]
    next_cursor: str | None


def inspect_task(state: TrustedState, task_id: str) -> TaskTrace:
    """Return the outcome, denial, steps, and model receipts for one task."""
    stored = state.tasks.get(state.connection, task_id)
    if stored.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    events = state.audit.ordered_for_task(state.connection, task_id)
    return project_trace(
        stored.task.edi_instance_id,
        stored.task.id,
        stored.task.request,
        stored.task.status.value,
        events,
        secret=_secret(state),
    )


def list_tasks(
    state: TrustedState, *, limit: int = 50, after: str | None = None
) -> TaskPage:
    """Return one page of tasks for this instance, in insertion order."""
    size = _limit(limit)
    found = state.tasks.page(
        state.connection,
        state.identity.id,
        limit=size + 1,
        after_id=after,
    )
    page = found[:size]
    secret = _secret(state)
    tasks = tuple(
        TaskSummary(
            item.task.id,
            item.task.status.value,
            redact(item.task.request, secret),
        )
        for item in page
    )
    cursor = None
    if len(found) > size and tasks:
        cursor = tasks[-1].task_id
    return TaskPage(tasks, cursor)


def list_events(
    state: TrustedState,
    task_id: str,
    *,
    limit: int = 50,
    after: str | None = None,
) -> EventPage:
    """Return one page of redacted events. Reading does not append a row."""
    stored = state.tasks.get(state.connection, task_id)
    if stored.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    size = _limit(limit)
    found = state.audit.page_for_task(
        state.connection,
        task_id,
        limit=size + 1,
        after_id=after,
    )
    page = found[:size]
    secret = _secret(state)
    events = tuple(project_event(event, secret=secret) for event in page)
    cursor = None
    if len(found) > size and events:
        cursor = events[-1].event_id
    return EventPage(events, cursor)


def _limit(limit: int) -> int:
    if limit < 1 or limit > _PAGE_MAX:
        raise PersistenceError("page limit is out of range")
    return limit


def _secret(state: TrustedState) -> str:
    return stored_secret(state.state_dir) or ""
