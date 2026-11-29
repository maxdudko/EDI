"""The operator path keeps experiment approval separate from promotion."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.agent.loop import LoopResult, OperatorCancel
from edi.application.runtime import create_task, run_task, workspace_host
from edi.application.state import TrustedState, open_state
from edi.application.workspace import create_workspace_grant
from edi.cli.main import main
from tests.integration.test_candidate_generation import _vault_for
from tests.integration.test_evolution_consent import MIGRATIONS, _Script

ROOT = Path(__file__).resolve().parents[2]
SCOPE = "workspace/logs"
CONVERT = '{"tool":"structured.convert","arguments":{}}'


def test_open_generate_and_submit_do_not_promote(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=_now())
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    grant = create_workspace_grant(
        state, root, SCOPE, ["read"], actor="operator", now=_now()
    )
    task = create_task(state, grant.id, "Convert the table", now=_now())
    result = run_task(
        state,
        task.id,
        _Script(CONVERT),
        workspace_host(state, grant.id, tmp_path / task.id, _now()),
        OperatorCancel(),
        started_at=_now(),
        clock=_now,
    )
    assert isinstance(result, LoopResult)
    assert result.status == "failed"
    state.close()
    opened = main(
        [
            "evolution",
            "open",
            task.id,
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    shown = capsys.readouterr().out
    assert opened == 0
    assert "state: awaiting_experiment_approval" in shown
    run_id = _field(shown, "run_id")
    vault = _vault_for(tmp_path)
    refused = main(
        [
            "evolution",
            "generate",
            run_id,
            "--vault",
            str(vault),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert refused == 1
    assert "not generating" in capsys.readouterr().err
    approved = main(
        [
            "evolution",
            "decide",
            run_id,
            "--approve",
            "--expires-at",
            (_now() + timedelta(minutes=5)).isoformat(),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert approved == 0
    assert "state: generating" in capsys.readouterr().out
    generated = main(
        [
            "evolution",
            "generate",
            run_id,
            "--vault",
            str(vault),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert generated == 1
    assert "reason: missing_transport" in capsys.readouterr().out
    sealed = main(
        [
            "evolution",
            "seal",
            run_id,
            "--vault",
            str(vault),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert sealed == 1
    assert "candidate package is absent" in capsys.readouterr().err
    submitted = main(
        [
            "evolution",
            "submit",
            run_id,
            "--vault",
            str(vault),
            "--repo",
            str(ROOT),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert submitted == 1
    empty = tmp_path / "empty"
    empty.mkdir()
    os.chmod(empty, 0o700)
    blocked = main(
        [
            "evolution",
            "submit",
            run_id,
            "--vault",
            str(empty),
            "--repo",
            str(ROOT),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    assert blocked == 1
    assert "not ready" in capsys.readouterr().err
    check = open_state(state_dir, config_dir, MIGRATIONS, now=_now())
    assert _count(check, "skill_versions") == 0
    assert _count(check, "approvals") == 0
    assert _count(check, "experiment_approvals") == 1
    check.close()


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _field(text: str, name: str) -> str:
    for line in text.splitlines():
        if line.startswith(f"{name}: "):
            return line.removeprefix(f"{name}: ")
    raise AssertionError(name)


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
