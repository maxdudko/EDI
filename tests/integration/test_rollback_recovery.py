"""Rollback does not restore user files, and a missing bundle stays referenced."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from edi.application.promotion import (
    capability_digest,
    grant_approval,
    promote,
    reconcile_promotion,
)
from edi.application.registry import seal_package
from edi.application.rollback import USER_FILE_WARNING, rollback
from edi.application.state import TrustedState, open_state
from edi.domain.transitions import transition_skill_version
from edi.evaluation.verdict import judge
from edi.persistence.sqlite.store import active_version_id
from edi.skills.bundle import validate_package
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 23, 16, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
FIRST = "00000000-0000-4000-8000-0000000000a8"
SECOND = "00000000-0000-4000-8000-0000000000a9"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32


def test_rollback_keeps_user_files_and_a_missing_bundle_stays_referenced(
    tmp_path: Path,
) -> None:
    state, store, skill_id, first = _two(tmp_path)
    workspace = tmp_path / "workspace" / "logs"
    workspace.mkdir(parents=True)
    kept = workspace / "kept.txt"
    kept.write_text("original-bytes", encoding="utf-8")
    receipt = rollback(
        state,
        store,
        skill_id=skill_id,
        digest=first,
        image_digest=IMAGE_DIGEST,
        actor="operator",
        now=LATER,
    )
    assert receipt.warning == USER_FILE_WARNING
    assert "does not undo committed user files" in receipt.warning
    assert kept.read_text(encoding="utf-8") == "original-bytes"
    (store / first).unlink()
    corrupt = reconcile_promotion(state, store, now=LATER)
    assert first in corrupt
    assert active_version_id(state.connection, skill_id) == FIRST
    row = state.connection.execute(
        "SELECT id FROM skill_versions WHERE id = ?",
        (FIRST,),
    ).fetchone()
    assert row == (FIRST,)
    state.close()


def _two(tmp_path: Path) -> tuple[TrustedState, Path, str, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    store = tmp_path / "bundles"
    skill_id, first = _install(
        state, store, FIRST, load_members(), "00000000-0000-4000-8000-0000000000aa"
    )
    members = load_members()
    members["skill.py"] = (
        b"def run(payload: object) -> object:\n    return {'events': ['b']}\n"
    )
    _install(state, store, SECOND, members, "00000000-0000-4000-8000-0000000000ab")
    return state, store, skill_id, first


def _install(
    state: TrustedState,
    store: Path,
    version_id: str,
    members: dict[str, bytes],
    run_id: str,
) -> tuple[str, str]:
    package = validate_package(pack(members), offline_image())
    digest = seal_package(state.connection, store, package, version_id, NOW)
    _record(state, version_id, "packaged", "evaluated_pass", "evaluator")
    _record(state, version_id, "evaluated_pass", "awaiting_approval", "application")
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=run_id,
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=LATER,
        actor="operator",
    )
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=package.contract.manifest.skill_id,
        version_id=version_id,
        report=report,
        now=NOW,
    )
    return package.contract.manifest.skill_id, digest


def _record(
    state: TrustedState, version_id: str, current: str, target: str, actor: str
) -> None:
    status = transition_skill_version(current, target, actor)
    cursor = state.connection.execute(
        "UPDATE skill_versions SET status = ? WHERE id = ? AND status = ?",
        (status.value, version_id, current),
    )
    assert cursor.rowcount == 1
