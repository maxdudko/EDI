"""Experiment consent is separate from promotion and does not install a skill."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.agent.loop import LoopResult, OperatorCancel
from edi.application.evolution import (
    decide_experiment,
    open_evolution_run,
    review_experiment,
)
from edi.application.gap import assess_gap
from edi.application.promotion import promote
from edi.application.runtime import create_task, run_task, workspace_host
from edi.application.state import TrustedState, open_state
from edi.application.workspace import create_workspace_grant
from edi.audit.trace import project_event
from edi.cli.main import main
from edi.domain.errors import DomainError
from edi.domain.models import CapabilityContract, EvolutionRunState, ImprovementProposal
from edi.domain.transitions import transition_evolution_run
from edi.persistence.sqlite.repositories import EvolutionRepository, StoredEvolutionRun
from edi.persistence.sqlite.store import PersistenceError

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 26, 12, tzinfo=UTC)
SCOPE = "workspace/logs"
CONTRACT = CapabilityContract(
    schema_version=1,
    purpose="Convert tabular records",
    input_schema_digest="11" * 32,
    output_schema_digest="22" * 32,
)
CONVERT = '{"tool":"structured.convert","arguments":{}}'


class _Script:
    def __init__(self, text: str) -> None:
        self.text = text

    def propose(self, step: int) -> str:
        return self.text


def test_approval_reaches_generating_without_a_model_call_or_install(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    proposal = _proposal(state, tmp_path)
    forged = proposal.model_copy(update={"evidence_digest": "ab" * 32})
    with pytest.raises(PersistenceError, match="does not match"):
        open_evolution_run(state, forged, now=NOW)
    opened = open_evolution_run(state, proposal, now=NOW)
    pins = _pins(opened)
    review = review_experiment(state, opened.id)
    assert review.budget_usd == "5.00"
    assert review.budget_calls == 20
    assert review.network == "none"
    assert review.expected_action == "generate-skill"
    assert review.workspace_scope == SCOPE
    assert review.state == "awaiting_experiment_approval"
    second = _proposal(state, tmp_path)
    with pytest.raises(PersistenceError, match="already open"):
        open_evolution_run(state, second, now=NOW)
    with pytest.raises(DomainError):
        decide_experiment(
            state, opened.id, "approve", actor="model", now=NOW, expires_at=NOW
        )
    with pytest.raises(DomainError):
        decide_experiment(
            state, opened.id, "approve", actor="cli", now=NOW, expires_at=NOW
        )
    with pytest.raises(DomainError):
        transition_evolution_run(
            EvolutionRunState.awaiting_experiment_approval,
            EvolutionRunState.generating,
            "model",
        )
    with pytest.raises(PersistenceError, match="expired"):
        decide_experiment(
            state,
            opened.id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=NOW,
        )
    later = opened.deadline + timedelta(seconds=1)
    with pytest.raises(PersistenceError, match="exceeds"):
        decide_experiment(
            state,
            opened.id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=later,
        )
    assert _state(state, opened.id) == "awaiting_experiment_approval"
    approved = decide_experiment(
        state,
        opened.id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )
    assert approved.state == "generating"
    assert _pins(approved) == pins
    assert _count(state, "skill_versions") == 0
    assert _count(state, "approvals") == 0
    assert _actions(state, "model.call") == 0
    approval_id = _approval_id(state)
    with pytest.raises(PersistenceError, match="approval is missing"):
        promote(
            state,
            tmp_path / "store",
            approval_id=approval_id,
            skill_id="structured-log-parser",
            version_id="00000000-0000-4000-8000-0000000000d1",
            now=NOW,
        )
    opened_view = _view(state, proposal.task_id, "evolution.opened")
    decided_view = _view(state, proposal.task_id, "evolution.decided")
    assert opened_view is not None and "awaiting_experiment_approval" in opened_view
    assert decided_view is not None and "approved generating" in decided_view
    state.close()


def test_deny_cancels_the_run_and_installs_nothing(tmp_path: Path) -> None:
    state = _open(tmp_path)
    proposal = _proposal(state, tmp_path)
    opened = open_evolution_run(state, proposal, now=NOW)
    denied = decide_experiment(state, opened.id, "deny", actor="operator", now=NOW)
    assert denied.state == "cancelled"
    assert _count(state, "skill_versions") == 0
    assert _count(state, "approvals") == 0
    assert _actions(state, "model.call") == 0
    decision = state.connection.execute(
        "SELECT decision, consumed_at FROM experiment_approvals"
    ).fetchone()
    assert decision == ("REJECTED", None)
    state.close()


def test_cli_shows_the_review_and_can_deny(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    proposal = _proposal(state, tmp_path)
    opened = open_evolution_run(state, proposal, now=NOW)
    state.close()
    code = main(
        [
            "evolution",
            "show",
            opened.id,
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    shown = capsys.readouterr().out
    assert code == 0
    assert "expected_action: generate-skill" in shown
    assert "network: none" in shown
    assert "budget_usd: 5.00" in shown
    denied = main(
        [
            "evolution",
            "decide",
            opened.id,
            "--deny",
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert denied == 0
    assert "cancelled" in capsys.readouterr().out


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _proposal(state: TrustedState, tmp_path: Path) -> ImprovementProposal:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True, exist_ok=True)
    grant = create_workspace_grant(
        state, root, SCOPE, ["read"], actor="operator", now=NOW
    )
    task = create_task(state, grant.id, "Convert the table", now=NOW)
    result = run_task(
        state,
        task.id,
        _Script(CONVERT),
        workspace_host(state, grant.id, tmp_path / task.id, NOW),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert isinstance(result, LoopResult)
    assessment = assess_gap(state, task.id, CONTRACT, now=NOW)
    assert assessment.proposal is not None
    return assessment.proposal


def _pins(run: StoredEvolutionRun) -> tuple[object, ...]:
    return (
        run.baseline,
        run.proposal_digest,
        run.evidence_digest,
        run.protocol_digest,
        run.model_ref,
        run.workspace_grant_id,
        run.permission_digest,
        run.proposal,
        run.budget,
        run.deadline,
        run.created_at,
    )


def _state(state: TrustedState, run_id: str) -> str:
    return EvolutionRepository().get_run(state.connection, run_id).state


def _approval_id(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT id FROM experiment_approvals WHERE decision = 'APPROVED'"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])


def _actions(state: TrustedState, action: str) -> int:
    row = state.connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action = ?",
        (action,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _view(state: TrustedState, task_id: str, action: str) -> str | None:
    found: str | None = None
    for event in state.audit.ordered_for_task(state.connection, task_id):
        if event.action == action:
            found = project_event(event, secret="").decision
    return found
