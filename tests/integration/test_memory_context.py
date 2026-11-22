"""Restart keeps explicit memory, and another scope stays out of the prompt."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.application.memory import context_for, create_memory, list_memory
from edi.application.runtime import _model_prompt
from edi.application.state import TrustedState, open_state, save_task
from edi.domain.models import PermissionGrant, Task, TaskStatus

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)


def test_restart_keeps_the_lesson_and_the_prompt_stays_scoped(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    create_memory(
        state,
        kind="lesson",
        content="alpha-lesson",
        source="operator-note",
        scope="lessons/a",
        now=NOW,
        actor="operator",
    )
    create_memory(
        state,
        kind="lesson",
        content="beta-lesson",
        source="other-note",
        scope="lessons/b",
        now=NOW,
        actor="operator",
    )
    task = _save(state)
    scope = f"task:{task.id}"
    create_memory(
        state,
        kind="lesson",
        content="task-lesson",
        source="task-note",
        scope=scope,
        now=NOW,
        actor="operator",
    )
    state.close()

    again = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    found = list_memory(again, "lessons/a", now=NOW)
    assert tuple(item.content for item in found) == ("alpha-lesson",)
    scoped = context_for(again, "lessons/a", now=NOW)
    prompt = _model_prompt("Summarize the records", "records.jsonl", scoped)
    assert "source=operator-note alpha-lesson" in prompt
    assert "beta-lesson" not in prompt
    task_prompt = _model_prompt(
        "Summarize the records",
        "records.jsonl",
        context_for(again, scope, now=NOW),
    )
    assert "source=task-note task-lesson" in task_prompt
    assert "interrupted" in task_prompt
    assert task.id in task_prompt
    assert "beta-lesson" not in task_prompt
    assert "alpha-lesson" not in task_prompt
    bare = _model_prompt("Summarize the records", "records.jsonl")
    assert "alpha-lesson" not in bare
    assert "beta-lesson" not in bare
    again.close()


def _save(state: TrustedState) -> Task:
    grant_id = str(uuid4())
    grant = PermissionGrant(
        schema_version=1,
        id=grant_id,
        subject=state.identity.id,
        resource_scope="workspace/logs",
        actions=["read"],
        expires_at=None,
        revoked_at=None,
    )
    task = Task(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        request="repeat the lesson",
        status=TaskStatus.created,
        workspace_grant_id=grant_id,
        created_at=NOW,
    )
    save_task(state, task, grant)
    return task
