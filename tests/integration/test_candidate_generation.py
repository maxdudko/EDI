"""Approved generation stays in the worktree and under the evolution caps."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from edi.application.evolution import decide_experiment, open_evolution_run
from edi.application.generation import generate_candidate
from edi.application.state import TrustedState
from edi.domain.errors import DomainError
from edi.evaluation.contracts import Workflow
from edi.evaluation.protocol import EVOLUTION_WALL_CLOCK_SECONDS
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import (
    EVOLUTION_CAPS,
    EVOLUTION_WALL_CLOCK,
    BudgetScope,
    Ledger,
    PriceSnapshot,
)
from edi.persistence.sqlite.repositories import EvolutionRepository
from edi.persistence.sqlite.store import PersistenceError
from edi.skills.bundle import validate_package
from edi.skills.execute import Runner
from tests.integration.test_evolution_consent import NOW, _open, _proposal
from tests.unit.sandbox_double import script_runner
from tests.unit.skill_samples import offline_image
from tests.unit.test_revision import _fill

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "tests" / "fixtures" / "skills" / "structured-log-parser"
HOLDOUT = "holdout-ready"
DEVELOPER = (
    "import skill\n\n"
    "def check() -> None:\n"
    "    if not isinstance(skill.run({'text': ''}), dict):\n"
    "        raise RuntimeError('shape')\n"
)
MODEL = "gpt-5.6-luna"


class _Transport:
    def __init__(self, bodies: tuple[str, ...]) -> None:
        self.bodies = bodies
        self.calls = 0
        self.prompts: list[str] = []

    def complete(self, payload: object, *, secret: str) -> ProviderResponse:
        del secret
        self.prompts.append(json.dumps(payload))
        index = self.calls
        self.calls += 1
        if index >= len(self.bodies):
            raise AssertionError("transport called again")
        return ProviderResponse(self.bodies[index], 200, False, MODEL, 8, 4)


def test_valid_package_stays_in_the_worktree(tmp_path: Path) -> None:
    state, run_id = _generating(tmp_path)
    transport = _Transport((_body(_valid_files()),))
    result = generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        transport,
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    assert result.reason == "package_valid"
    assert result.state == "generating"
    assert result.attempts == 1
    assert result.package_digest is not None
    worktree = state.state_dir / "experiments" / run_id
    fixtures = sorted((worktree / "fixtures" / "dev").glob("*.json"))
    assert len(fixtures) == 12
    package = validate_package(_tar(worktree / "attempt-1"), offline_image())
    assert package.digest == result.package_digest
    assert _count(state, "skill_versions") == 0
    blob = _tree_text(worktree) + "\n" + _audit_text(state)
    assert HOLDOUT not in blob
    assert HOLDOUT not in "".join(transport.prompts)
    state.close()


def test_three_rejections_stop_before_a_fourth_call(tmp_path: Path) -> None:
    state, run_id = _generating(tmp_path)
    files = _valid_files()
    manifest = json.loads(files["manifest.json"])
    assert isinstance(manifest, dict)
    capabilities = manifest["requested_capabilities"]
    assert isinstance(capabilities, dict)
    capabilities["network"] = "bridge"
    files["manifest.json"] = json.dumps(manifest)
    files["skill.py"] = (
        "def run(payload: object) -> object:\n    return {'path': '/home/example'}\n"
    )
    transport = _Transport((_body(files), _body(files), _body(files)))
    result = generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        transport,
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    assert result.reason == "package_rejected"
    assert result.package_digest is None
    assert result.attempts == 3
    assert result.state == "generating"
    assert transport.calls == 3
    with pytest.raises(PersistenceError, match="attempt limit reached"):
        generate_candidate(
            state,
            run_id,
            Workflow.w1,
            offline_image(),
            _price(),
            "",
            transport,
            _vault_for(tmp_path),
            now=NOW,
            sandbox=_sandbox(tmp_path),
        )
    assert transport.calls == 3
    state.close()


def test_bad_model_output_records_an_attempt_without_package_files(
    tmp_path: Path,
) -> None:
    state, run_id = _generating(tmp_path)
    transport = _Transport(
        ('{"schema_version": 1, "../secret.txt": "no"}', _body(_valid_files()))
    )
    result = generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        transport,
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    assert result.reason == "package_valid"
    assert result.attempts == 2
    assert transport.calls == 2
    assert not (state.state_dir / "secret.txt").exists()
    reasons = state.connection.execute(
        "SELECT reason FROM evolution_attempts ORDER BY attempt"
    ).fetchall()
    assert [str(row[0]) for row in reasons] == [
        "model_output_invalid",
        "package_valid",
    ]
    state.close()


def test_budget_deadline_and_cancel_do_not_call_the_transport(tmp_path: Path) -> None:
    state, run_id = _generating(tmp_path)
    created = EvolutionRepository().get_run(state.connection, run_id).created_at
    exhausted = Ledger(BudgetScope.evolution)
    exhausted.calls = EVOLUTION_CAPS.calls
    _assert_stopped(
        state,
        run_id,
        "over_cap",
        ledger=exhausted,
    )
    _assert_stopped(
        state,
        run_id,
        "over_cap",
        price=_price(Decimal(1000), Decimal(1000)),
    )
    _assert_stopped(
        state,
        run_id,
        "over_cap",
        clock=lambda: created + EVOLUTION_WALL_CLOCK,
    )
    assert EVOLUTION_WALL_CLOCK.total_seconds() == EVOLUTION_WALL_CLOCK_SECONDS
    _assert_stopped(state, run_id, "cancelled", halt=lambda: True)
    assert _count(state, "skill_versions") == 0
    assert _count(state, "evolution_attempts") == 0
    state.close()


def test_development_failures_stop_without_a_package(tmp_path: Path) -> None:
    state, run_id = _generating(tmp_path)
    files = _valid_files()
    files["skill.py"] = (
        "def run(payload: object) -> object:\n"
        "    return {'schema_version': 1, 'events': [], 'errors': []}\n"
    )
    transport = _Transport((_body(files), _body(files), _body(files)))
    result = generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        transport,
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    assert result.reason == "development_failed"
    assert result.package_digest is None
    assert result.attempts == 3
    assert "development_failed" in transport.prompts[1]
    assert "expected" not in "".join(transport.prompts)
    state.close()


def test_an_unqualified_vault_does_not_call_the_model(tmp_path: Path) -> None:
    state, run_id = _generating(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    os.chmod(empty, 0o700)
    transport = _Transport((_body(_valid_files()),))
    with pytest.raises(DomainError, match="qualification"):
        generate_candidate(
            state,
            run_id,
            Workflow.w1,
            offline_image(),
            _price(),
            "",
            transport,
            empty,
            now=NOW,
            sandbox=_sandbox(tmp_path),
        )
    assert transport.calls == 0
    state.close()


def test_a_run_that_is_not_generating_is_refused(tmp_path: Path) -> None:
    state = _open(tmp_path)
    proposal = _proposal(state, tmp_path)
    opened = open_evolution_run(state, proposal, now=NOW)
    with pytest.raises(PersistenceError, match="not generating"):
        generate_candidate(
            state,
            opened.id,
            Workflow.w1,
            offline_image(),
            _price(),
            "",
            _Transport(()),
            _vault_for(tmp_path),
            now=NOW,
            sandbox=_sandbox(tmp_path),
        )
    state.close()


def _assert_stopped(
    state: TrustedState,
    run_id: str,
    reason: str,
    *,
    ledger: Ledger | None = None,
    price: PriceSnapshot | None = None,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
) -> None:
    transport = _Transport(())
    result = generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price() if price is None else price,
        "",
        transport,
        _vault_for(state.state_dir.parent),
        now=NOW,
        ledger=ledger,
        clock=clock,
        halt=halt,
        sandbox=_sandbox(state.state_dir.parent),
    )
    assert transport.calls == 0
    assert result.reason == reason
    assert result.state == ("cancelled" if reason == "cancelled" else "generating")
    assert result.package_digest is None


def _vault_for(root: Path) -> Path:
    vault = root / "evaluator"
    if (vault / "qualification" / "report.json").is_file():
        return vault
    vault.mkdir()
    os.chmod(vault, 0o700)
    _fill(vault)
    return vault


def _sandbox(root: Path) -> Runner:
    return script_runner(root / "sandbox")


def _generating(tmp_path: Path) -> tuple[TrustedState, str]:
    state = _open(tmp_path)
    proposal = _proposal(state, tmp_path)
    opened = open_evolution_run(state, proposal, now=NOW)
    approved = decide_experiment(
        state,
        opened.id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )
    assert approved.state == "generating"
    return state, approved.id


def _valid_files() -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(SKILL.rglob("*")):
        if path.is_file():
            files[path.relative_to(SKILL).as_posix()] = path.read_text(encoding="utf-8")
    files["tests/test_developer.py"] = DEVELOPER
    return files


def _body(files: dict[str, str]) -> str:
    payload: dict[str, object] = {"schema_version": 1}
    payload.update(files)
    return json.dumps(payload)


def _price(
    incoming: Decimal = Decimal("0.20"),
    outgoing: Decimal = Decimal("1.20"),
) -> PriceSnapshot:
    return PriceSnapshot("openai", MODEL, incoming, outgoing, "2026-11-13", "fixture")


def _tar(attempt: Path) -> bytes:
    from edi.evolution.generate import pack_members

    files: dict[str, str] = {}
    for path in sorted(attempt.rglob("*")):
        if path.is_file():
            files[path.relative_to(attempt).as_posix()] = path.read_text(
                encoding="utf-8"
            )
    return pack_members(files)


def _tree_text(root: Path) -> str:
    parts: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


def _audit_text(state: TrustedState) -> str:
    rows = state.connection.execute("SELECT evidence FROM audit_events").fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
