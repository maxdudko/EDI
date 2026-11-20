"""Injected provider, budget, and operator stops. None of them succeed the task."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.agent.loop import OperatorCancel
from edi.application.model_gateway import record_model_step
from edi.application.runtime import (
    begin_task,
    create_task,
    run_structured_task,
    run_task,
)
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.domain.models import PermissionGrant, Task, TaskStatus
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import (
    BudgetScope,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    price_from_mapping,
)
from edi.persistence.sqlite.store import transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURES = ROOT / "tests" / "fixtures" / "provider"
REPORTS = ROOT / "tests" / "fixtures" / "runtime"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MARKER = "local-provider-fixture"
MODEL = "gpt-5.6-luna"


def test_fault_report(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state)
    price = _published()
    ceiling = TokenCeiling(input_tokens=8, output_tokens=4)
    report: dict[str, dict[str, object]] = {
        "rate_limit": _rate_limit(state, grant.id, price, ceiling),
        "schema": _broken(
            state,
            grant.id,
            price,
            ceiling,
            FIXTURES / "response_schema_bool.json",
            "schema_invalid",
        ),
        "partial": _broken(
            state,
            grant.id,
            price,
            ceiling,
            FIXTURES / "response_partial.txt",
            "partial_json",
        ),
        "unknown_usage": _unknown(state, grant.id, price, ceiling),
        "measured": _measured(state, grant.id, price, ceiling),
        "budget_steps": _steps(state, grant.id),
        "cancel": _cancel(state, grant.id),
    }
    assert report == json.loads((REPORTS / "fault_report.json").read_text())
    assert all(row["status"] != TaskStatus.succeeded.value for row in report.values())
    state.close()


def _rate_limit(
    state: TrustedState,
    grant_id: str,
    price: PriceSnapshot,
    ceiling: TokenCeiling,
) -> dict[str, object]:
    script = _Script([ProviderResponse("", status_code=429) for _ in range(9)])
    task = _running(state, grant_id, "Rate limited summary")
    step = record_model_step(
        state,
        Ledger(BudgetScope.task),
        grant_id,
        task.id,
        "Summarize the records",
        (),
        price,
        ceiling,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert script.calls == 8
    assert script.remaining == 1
    return {
        "authorizes_skill": _authorizes(state, task.id),
        "calls": script.calls,
        "outcome": step.outcome,
        "status": step.status.value,
    }


def _broken(
    state: TrustedState,
    grant_id: str,
    price: PriceSnapshot,
    ceiling: TokenCeiling,
    path: Path,
    outcome: str,
) -> dict[str, object]:
    body = path.read_text(encoding="utf-8")
    script = _Script([ProviderResponse(body, model_id=MODEL)])
    task = _running(state, grant_id, outcome)
    step = record_model_step(
        state,
        Ledger(BudgetScope.task),
        grant_id,
        task.id,
        "Summarize the records",
        (),
        price,
        ceiling,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert step.outcome == outcome
    assert step.status is TaskStatus.failed
    return {
        "authorizes_skill": _authorizes(state, task.id),
        "classification": step.classification,
        "outcome": step.outcome,
        "status": step.status.value,
    }


def _unknown(
    state: TrustedState,
    grant_id: str,
    price: PriceSnapshot,
    ceiling: TokenCeiling,
) -> dict[str, object]:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    script = _Script(
        [
            ProviderResponse(body, model_id=MODEL),
            ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4),
        ]
    )
    ledger = Ledger(BudgetScope.task)
    task = _running(state, grant_id, "Missing usage")
    first = record_model_step(
        state,
        ledger,
        grant_id,
        task.id,
        "Summarize the records",
        (),
        price,
        ceiling,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert first.status is TaskStatus.running
    assert first.usage_status == "unknown"
    second = record_model_step(
        state,
        ledger,
        grant_id,
        task.id,
        "Summarize the records",
        (),
        price,
        ceiling,
        script,
        now=NOW,
        started_at=NOW,
        step=1,
    )
    assert script.calls == 1
    assert script.remaining == 1
    return {
        "authorizes_skill": _authorizes(state, task.id),
        "calls": script.calls,
        "outcome": second.outcome,
        "status": second.status.value,
        "usage_status": first.usage_status,
    }


def _measured(
    state: TrustedState,
    grant_id: str,
    price: PriceSnapshot,
    ceiling: TokenCeiling,
) -> dict[str, object]:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    script = _Script(
        [ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4)]
    )
    task = _running(state, grant_id, "Measured summary")
    step = record_model_step(
        state,
        Ledger(BudgetScope.task),
        grant_id,
        task.id,
        "Summarize the records",
        (),
        price,
        ceiling,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    actions = [
        item.action for item in state.audit.ordered_for_task(state.connection, task.id)
    ]
    assert "task.outcome" not in actions
    assert step.status is TaskStatus.running
    return {
        "authorizes_skill": False,
        "status": step.status.value,
        "usage_status": step.usage_status,
    }


def _steps(state: TrustedState, grant_id: str) -> dict[str, object]:
    task = create_task(state, grant_id, "List until the step cap", now=NOW)
    result = run_task(
        state,
        task.id,
        _Lists(),
        _Names(),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )
    return {
        "authorizes_skill": result.authorizes_skill,
        "calls": result.calls,
        "status": result.status.value,
    }


def _cancel(state: TrustedState, grant_id: str) -> dict[str, object]:
    run = run_structured_task(
        state,
        grant_id,
        "Summarize the records",
        "records.jsonl",
        cancel=True,
        now=NOW,
    )
    return {
        "authorizes_skill": run.result.authorizes_skill,
        "calls": run.result.calls,
        "status": run.result.status.value,
    }


class _Script:
    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = responses
        self.calls = 0

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.calls += 1
        if not self._responses:
            raise AssertionError("transport was called again")
        return self._responses.pop(0)

    @property
    def remaining(self) -> int:
        return len(self._responses)


class _Lists:
    def propose(self, step: int) -> str:
        return json.dumps({"tool": "workspace.list", "arguments": {}})


class _Names:
    def list_names(self, relative: str) -> tuple[str, ...]:
        return ("records.jsonl",)

    def read_staged(self, relative: str) -> str:
        raise AssertionError("summarize was not requested")


def _running(state: TrustedState, grant_id: str, request: str) -> Task:
    task = create_task(state, grant_id, request, now=NOW)
    begin_task(state, task.id, now=NOW)
    return task


def _authorizes(state: TrustedState, task_id: str) -> bool:
    for event in reversed(state.audit.ordered_for_task(state.connection, task_id)):
        if event.action == "task.outcome":
            evidence = json.loads(event.evidence)
            assert isinstance(evidence, dict)
            return evidence.get("authorizes_skill") is True
    return False


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, MARKER)
    return state


def _grant(state: TrustedState) -> PermissionGrant:
    grant = PermissionGrant(
        schema_version=1,
        id=str(uuid4()),
        subject=state.identity.id,
        resource_scope="workspace/logs",
        actions=["read"],
        expires_at=None,
        revoked_at=None,
    )
    with transaction(state.connection):
        state.permissions.insert(
            state.connection, grant, edi_instance_id=state.identity.id
        )
    return grant


def _published() -> PriceSnapshot:
    value = json.loads((FIXTURES / "gpt_5_6_luna.json").read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price
