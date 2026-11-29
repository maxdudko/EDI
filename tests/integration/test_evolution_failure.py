"""A run keeps its spend, and a stop or a leak leaves the active pointer unset."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest

from edi.application.activation import install_candidate
from edi.application.catalog import artifact_dir
from edi.application.evolution import cancel_evolution, load_usage
from edi.application.generation import GenerationResult, generate_candidate
from edi.application.official import submit_official
from edi.application.review import decide_promotion
from edi.application.state import TrustedState, open_state
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.evaluation.contracts import Workflow
from edi.evaluation.protocol import (
    EVOLUTION_WALL_CLOCK_SECONDS,
    JOB_MEMORY_MIB,
    JOB_PIDS,
    JOB_WALL_CLOCK_SECONDS,
)
from edi.evaluation.revision import holdout_expected
from edi.model_gateway.budget import EVOLUTION_CAPS, BudgetScope, Ledger
from edi.persistence.sqlite.store import PersistenceError
from tests.integration.test_candidate_generation import (
    _body,
    _price,
    _sandbox,
    _Transport,
    _valid_files,
    _vault_for,
)
from tests.integration.test_evolution_consent import MIGRATIONS, NOW
from tests.integration.test_official_submission import ROOT, _sealed, _vault
from tests.unit.skill_samples import offline_image


def test_job_limits_stay_at_the_frozen_profile() -> None:
    assert JOB_MEMORY_MIB == 512
    assert JOB_PIDS == 64
    assert JOB_WALL_CLOCK_SECONDS == 20
    assert EVOLUTION_WALL_CLOCK_SECONDS == 20 * 60


def test_stored_spend_blocks_a_fresh_ledger(tmp_path: Path) -> None:
    state, run_id = _open_generating(tmp_path)
    exhausted = Ledger(BudgetScope.evolution)
    exhausted.calls = EVOLUTION_CAPS.calls
    stopped = _generate(state, run_id, ledger=exhausted)
    assert stopped.reason == "over_cap"
    assert stopped.state == "generating"
    assert _stopped_reason(state) == "over_cap"
    assert load_usage(state, run_id).calls == EVOLUTION_CAPS.calls
    again = _generate(state, run_id)
    assert again.reason == "over_cap"
    assert again.state == "generating"
    with pytest.raises(PersistenceError, match="ledger"):
        _generate(state, run_id, ledger=Ledger(BudgetScope.task))
    other = tmp_path / "other"
    other.mkdir()
    second, second_id = _open_generating(other)
    assert load_usage(second, second_id).calls == 0
    state.close()
    second.close()


def test_halt_cancel_and_expiry_do_not_install(tmp_path: Path) -> None:
    state, run_id = _open_generating(tmp_path)
    halted = _generate(state, run_id, halt=lambda: True)
    assert halted.reason == "cancelled"
    assert halted.state == "cancelled"
    assert _pointer(state) is None
    state.close()

    (tmp_path / "eval").mkdir()
    sealed_state, sealed_id = _sealed(tmp_path / "eval")
    evaluated = submit_official(
        sealed_state,
        sealed_id,
        _vault(tmp_path / "eval"),
        ROOT,
        now=NOW,
        halt=lambda: True,
    )
    assert evaluated.state == "cancelled"
    assert evaluated.reason == "cancelled"
    assert _reports(sealed_state, sealed_id) == 0
    assert _pointer(sealed_state) is None
    sealed_state.close()

    (tmp_path / "wait").mkdir()
    waiting, waiting_id = _open_generating(tmp_path / "wait")
    waiting.connection.execute(
        """
        UPDATE evolution_runs
        SET state = 'awaiting_promotion_approval'
        WHERE id = ?
        """,
        (waiting_id,),
    )
    cancelled = cancel_evolution(waiting, waiting_id, now=NOW)
    assert cancelled.state == "cancelled"
    with pytest.raises(DomainError):
        decide_promotion(
            waiting,
            waiting_id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=NOW + timedelta(days=1),
        )
    assert _pointer(waiting) is None
    waiting.close()

    (tmp_path / "install").mkdir()
    installed, installed_id = _sealed(tmp_path / "install")
    cancel_evolution(installed, installed_id, now=NOW)
    with pytest.raises((DomainError, PersistenceError)):
        install_candidate(
            installed,
            installed_id,
            _vault(tmp_path / "install"),
            ROOT,
            now=NOW,
        )
    assert _pointer(installed) is None
    installed.close()

    (tmp_path / "expire").mkdir()
    expiring, expiring_id = _open_generating(tmp_path / "expire")
    expiring.connection.execute(
        """
        UPDATE evolution_runs
        SET state = 'awaiting_promotion_approval', deadline = ?
        WHERE id = ?
        """,
        ((NOW - timedelta(seconds=1)).isoformat(), expiring_id),
    )
    config = tmp_path / "expire" / "config"
    state_dir = expiring.state_dir
    expiring.close()
    reopened = open_state(state_dir, config, MIGRATIONS, now=NOW)
    assert _run_state(reopened, expiring_id) == "expired"
    assert _pointer(reopened) is None
    reopened.close()


def test_leak_digest_and_unknown_usage_stay_uninstalled(tmp_path: Path) -> None:
    state, run_id = _open_generating(tmp_path)
    vault = _vault(tmp_path)
    answer = holdout_expected(vault / "corpus")[0]
    files = _valid_files()
    files["skill.py"] = files["skill.py"] + "\n# " + answer + "\n"
    generated = _generate(state, run_id, files=files)
    assert generated.reason == "package_valid"
    from edi.application.seal import seal_candidate

    seal_candidate(state, run_id, offline_image(), now=NOW)
    leaked = submit_official(state, run_id, vault, ROOT, now=NOW)
    assert leaked.verdict == "INCONCLUSIVE"
    assert leaked.reason == "holdout_quarantine"
    assert answer not in _audit_text(state)
    assert _pointer(state) is None
    state.close()

    (tmp_path / "flip").mkdir()
    flipped, flipped_id = _sealed(tmp_path / "flip")
    digest = _candidate_digest(flipped, flipped_id)
    path = artifact_dir(flipped.state_dir) / digest
    original = bytearray(path.read_bytes())
    original[0] ^= 0x01
    path.write_bytes(bytes(original))
    with pytest.raises(DomainError):
        submit_official(flipped, flipped_id, _vault(tmp_path / "flip"), ROOT, now=NOW)
    assert _reports(flipped, flipped_id) == 0
    assert _pointer(flipped) is None
    flipped.close()

    (tmp_path / "unknown").mkdir()
    unknown, unknown_id = _sealed(tmp_path / "unknown")
    blocked = Ledger(BudgetScope.evolution)
    blocked.blocked = True
    unknown.connection.execute(
        "UPDATE evolution_runs SET usage = ? WHERE id = ?",
        (canonical_bytes(blocked.snapshot()).decode("utf-8"), unknown_id),
    )
    metered = submit_official(
        unknown, unknown_id, _vault(tmp_path / "unknown"), ROOT, now=NOW
    )
    assert metered.verdict == "INCONCLUSIVE"
    assert metered.reason == "METERING_UNKNOWN"
    assert _pointer(unknown) is None
    unknown.close()

    (tmp_path / "late").mkdir()
    late, late_id = _sealed(tmp_path / "late")
    late.connection.execute(
        "UPDATE evolution_runs SET deadline = ? WHERE id = ?",
        ((NOW - timedelta(seconds=1)).isoformat(), late_id),
    )
    expired = submit_official(late, late_id, _vault(tmp_path / "late"), ROOT, now=NOW)
    assert expired.verdict == "INCONCLUSIVE"
    assert expired.reason == "BUDGET_EXCEEDED"
    assert _pointer(late) is None
    late.close()


def _open_generating(tmp_path: Path) -> tuple[TrustedState, str]:
    from tests.integration.test_candidate_generation import _generating

    return _generating(tmp_path)


def _generate(
    state: TrustedState,
    run_id: str,
    *,
    ledger: Ledger | None = None,
    halt: Callable[[], bool] | None = None,
    files: dict[str, str] | None = None,
) -> GenerationResult:
    transport = _Transport(() if files is None else (_body(files),))
    return generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        transport,
        _vault_for(state.state_dir.parent),
        now=NOW,
        ledger=ledger,
        halt=halt,
        sandbox=_sandbox(state.state_dir.parent),
    )


def _stopped_reason(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = 'evolution.stopped'"
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    reason = parsed["reason"]
    assert isinstance(reason, str)
    return reason


def _pointer(state: TrustedState) -> str | None:
    row = state.connection.execute("SELECT active_version_id FROM skills").fetchone()
    if row is None or row[0] is None:
        return None
    return str(row[0])


def _reports(state: TrustedState, run_id: str) -> int:
    row = state.connection.execute(
        "SELECT COUNT(*) FROM evaluation_reports WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _candidate_digest(state: TrustedState, run_id: str) -> str:
    row = state.connection.execute(
        "SELECT candidate_digest FROM candidate_seals WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _audit_text(state: TrustedState) -> str:
    rows = state.connection.execute("SELECT evidence FROM audit_events").fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _run_state(state: TrustedState, run_id: str) -> str:
    row = state.connection.execute(
        "SELECT state FROM evolution_runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])
