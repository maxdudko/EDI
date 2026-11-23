"""A crash before commit does not install a staged attempt."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from edi.application.promotion import (
    capability_digest,
    grant_approval,
    promote,
    reconcile_promotion,
    stage_promotion,
)
from edi.application.registry import seal_package
from edi.application.state import TrustedState, open_state
from edi.domain.transitions import transition_skill_version
from edi.evaluation.verdict import VerdictReport, judge
from edi.persistence.sqlite.store import active_version_id
from edi.skills.bundle import validate_package
from tests.unit.skill_samples import load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 23, 12, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
VERSION = "00000000-0000-4000-8000-0000000000e1"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32


def test_crash_before_commit_leaves_the_pointer(tmp_path: Path) -> None:
    state, store, skill_id, digest, report, permission = _ready(tmp_path, VERSION)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=permission,
        expires_at=LATER,
        actor="operator",
    )
    stage_promotion(
        state,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        digest=digest,
    )
    assert active_version_id(state.connection, skill_id) is None
    corrupt = reconcile_promotion(state, store, now=NOW)
    assert corrupt == ()
    assert active_version_id(state.connection, skill_id) is None
    row = state.connection.execute(
        "SELECT state FROM promotion_attempts WHERE approval_id = ?",
        (approval.id,),
    ).fetchone()
    assert row == ("failed",)
    logged = state.connection.execute(
        "SELECT action FROM audit_events WHERE action = 'promotion.failed'"
    ).fetchone()
    assert logged == ("promotion.failed",)
    state.close()


def test_crash_after_commit_keeps_the_pointer_and_reports_the_missing_bundle(
    tmp_path: Path,
) -> None:
    state, store, skill_id, digest, report, permission = _ready(tmp_path, VERSION)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=permission,
        expires_at=LATER,
        actor="operator",
    )
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        report=report,
        now=NOW,
    )
    assert active_version_id(state.connection, skill_id) == VERSION
    (store / digest).unlink()
    other = _grant_staged_other(state, skill_id)
    corrupt = reconcile_promotion(state, store, now=LATER)
    assert digest in corrupt
    assert active_version_id(state.connection, skill_id) == VERSION
    staged = state.connection.execute(
        "SELECT state FROM promotion_attempts WHERE id = ?",
        (other,),
    ).fetchone()
    assert staged == ("failed",)
    state.close()


def _ready(
    tmp_path: Path, version_id: str
) -> tuple[TrustedState, Path, str, str, VerdictReport, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    package = validate_package(pack(load_members()), offline_image())
    bundle_store = tmp_path / "bundles"
    digest = seal_package(state.connection, bundle_store, package, version_id, NOW)
    _record(state, version_id, "packaged", "evaluated_pass", "evaluator")
    _record(state, version_id, "evaluated_pass", "awaiting_approval", "application")
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id="00000000-0000-4000-8000-0000000000e3",
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    return (
        state,
        bundle_store,
        package.contract.manifest.skill_id,
        digest,
        report,
        capability_digest(package.contract.manifest),
    )


def _grant_staged_other(state: TrustedState, skill_id: str) -> str:
    approval = grant_approval(
        state,
        kind="promotion",
        run_id="00000000-0000-4000-8000-0000000000e4",
        candidate_digest="ab" * 32,
        report_digest="cd" * 32,
        protocol_digest=PROTOCOL,
        permission_digest="ef" * 32,
        expires_at=LATER,
        actor="operator",
    )
    return stage_promotion(
        state,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        digest="ab" * 32,
    )


def _record(
    state: TrustedState, version_id: str, current: str, target: str, actor: str
) -> None:
    status = transition_skill_version(current, target, actor)
    cursor = state.connection.execute(
        """
        UPDATE skill_versions
        SET status = ?
        WHERE id = ? AND status = ?
        """,
        (status.value, version_id, current),
    )
    assert cursor.rowcount == 1
