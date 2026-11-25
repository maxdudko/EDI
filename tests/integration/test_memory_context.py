"""Restart keeps explicit memory, and another scope stays out of the prompt."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.agent.loop import OperatorCancel
from edi.application.memory import context_for, create_memory, list_memory
from edi.application.runtime import _model_prompt, gateway_proposal
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state, save_task
from edi.domain.models import PermissionGrant, Task, TaskStatus
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import PriceSnapshot, price_from_mapping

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


def test_live_prompt_includes_only_the_task_scope(tmp_path: Path) -> None:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, "local-provider-fixture")
    task = _save(state)
    create_memory(
        state,
        kind="lesson",
        content="task-lesson",
        source="task-note",
        scope=f"task:{task.id}",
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
    script = _Script()
    source = gateway_proposal(
        state,
        task.workspace_grant_id,
        "Summarize the records",
        "records.jsonl",
        task.id,
        started_at=NOW,
        clock=lambda: NOW,
        cancel=OperatorCancel(),
        price=_price(),
        transport=script,
    )
    source.propose(1)
    encoded = json.dumps(script.payloads)
    assert "source=task-note task-lesson" in encoded
    assert "beta-lesson" not in encoded
    assert task.id in encoded
    state.close()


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


class _Script:
    def __init__(self) -> None:
        self.payloads: list[Mapping[str, object]] = []

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        del secret
        self.payloads.append(payload)
        body = json.dumps(
            {
                "path": "",
                "schema_version": 1,
                "status": "succeeded",
                "tool": "workspace.list",
            }
        )
        return ProviderResponse(
            body, model_id="gpt-5.6-luna", input_tokens=8, output_tokens=4
        )


def _price() -> PriceSnapshot:
    raw = json.loads(
        (ROOT / "tests" / "fixtures" / "provider" / "gpt_5_6_luna.json").read_text(
            encoding="utf-8"
        )
    )
    assert isinstance(raw, dict)
    price = price_from_mapping(raw)
    assert price is not None
    return price
