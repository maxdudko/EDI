"""Retrieval keeps a bound and drops deleted or expired rows."""

from __future__ import annotations

from datetime import UTC, datetime

from edi.memory.context import (
    MAX_BYTES,
    MAX_ITEMS,
    ContextItem,
    TaskLine,
    select_context,
)

NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)


def test_select_context_stops_at_eight_items() -> None:
    items = tuple(
        ContextItem(f"id-{index}", "operator", "lesson", None, None)
        for index in range(MAX_ITEMS + 1)
    )
    lines = select_context(items, None, now=NOW)
    assert len(lines) == MAX_ITEMS
    assert "id-8" not in "\n".join(lines)


def test_select_context_stops_before_an_oversize_line() -> None:
    huge = ContextItem("big", "operator", "y" * (MAX_BYTES + 1), None, None)
    small = ContextItem("small", "operator", "kept", None, None)
    assert select_context((huge, small), None, now=NOW) == ()


def test_select_context_omits_deleted_and_expired_rows() -> None:
    items = (
        ContextItem("gone", "operator", "deleted-lesson", NOW, None),
        ContextItem("old", "operator", "expired-lesson", None, NOW),
        ContextItem("live", "operator", "kept-lesson", None, None),
    )
    lines = select_context(items, TaskLine("task-1", "succeeded"), now=NOW)
    text = "\n".join(lines)
    assert "deleted-lesson" not in text
    assert "expired-lesson" not in text
    assert "source=operator kept-lesson" in text
    assert "source=task-history succeeded" in text
