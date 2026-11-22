"""Bound sourced lines for one requested scope.

Deleted and expired items stay out. This module does not read files or call a model.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

MAX_ITEMS = 8
MAX_BYTES = 4096


@dataclass(frozen=True)
class ContextItem:
    """One memory row already loaded by the host."""

    item_id: str
    source: str
    content: str
    deleted_at: datetime | None
    expires_at: datetime | None


@dataclass(frozen=True)
class TaskLine:
    """A task that belongs to the requested task scope."""

    task_id: str
    status: str


def select_context(
    items: Sequence[ContextItem],
    task: TaskLine | None,
    *,
    now: datetime,
) -> tuple[str, ...]:
    """Return at most eight sourced lines, within 4096 bytes."""
    chosen: list[str] = []
    used = 0
    if task is not None:
        _add(chosen, f"id={task.task_id} source=task-history {task.status}", used)
        used = _size(chosen)
    for item in items:
        if len(chosen) >= MAX_ITEMS:
            break
        if item.deleted_at is not None:
            continue
        if item.expires_at is not None and item.expires_at <= now:
            continue
        line = f"id={item.item_id} source={item.source} {item.content}"
        if not _add(chosen, line, used):
            break
        used = _size(chosen)
    return tuple(chosen)


def _add(chosen: list[str], line: str, used: int) -> bool:
    if len(chosen) >= MAX_ITEMS:
        return False
    extra = len(line.encode("utf-8")) + (1 if chosen else 0)
    if used + extra > MAX_BYTES:
        return False
    chosen.append(line)
    return True


def _size(chosen: Sequence[str]) -> int:
    if not chosen:
        return 0
    return len("\n".join(chosen).encode("utf-8"))
