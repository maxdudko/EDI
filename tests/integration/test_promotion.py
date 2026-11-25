"""Experiment consent cannot install. A matching promotion approval is single-use."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application.promotion import (
    capability_digest,
    grant_approval,
    promote,
)
from edi.application.registry import seal_package
from edi.application.state import TrustedState, open_state
from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.verdict import VerdictReport, judge
from edi.persistence.sqlite.repositories import StoredApproval
from edi.persistence.sqlite.store import PersistenceError, active_version_id
from edi.skills.bundle import validate_package
from tests.unit.report_samples import awaiting
from tests.unit.skill_samples import load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 23, 12, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
VERSION = "00000000-0000-4000-8000-0000000000d1"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32


def test_experiment_expired_and_escalated_consent_do_not_install(
    tmp_path: Path,
) -> None:
    state, store, skill_id, _digest, report, permission = _ready(tmp_path)
    experiment = _grant(state, report, permission, kind="experiment")
    with pytest.raises(DomainError) as caught:
        promote(
            state,
            store,
            approval_id=experiment.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=NOW,
        )
    assert caught.value.code is DomainErrorCode.ineligible_promotion
    expired = _grant(state, report, permission, expires_at=NOW)
    with pytest.raises(DomainError):
        promote(
            state,
            store,
            approval_id=expired.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=NOW,
        )
    escalated = _grant(state, report, "ff" * 32)
    with pytest.raises(DomainError) as escalated_error:
        promote(
            state,
            store,
            approval_id=escalated.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=NOW,
        )
    assert escalated_error.value.code is DomainErrorCode.ineligible_promotion
    assert active_version_id(state.connection, skill_id) is None
    state.close()


def test_digest_mismatch_missing_report_and_second_consume_keep_the_pointer(
    tmp_path: Path,
) -> None:
    state, store, skill_id, _digest, report, permission = _ready(tmp_path)
    mismatched = _grant(state, report, permission, candidate_digest="ab" * 32)
    with pytest.raises(DomainError):
        promote(
            state,
            store,
            approval_id=mismatched.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=NOW,
        )
    unrecorded = _grant(state, _forged(report), permission)
    with pytest.raises(PersistenceError, match="report is missing"):
        promote(
            state,
            store,
            approval_id=unrecorded.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=NOW,
        )
    assert active_version_id(state.connection, skill_id) is None
    allowed = _grant(state, report, permission)
    promote(
        state,
        store,
        approval_id=allowed.id,
        skill_id=skill_id,
        version_id=VERSION,
        now=NOW,
    )
    assert active_version_id(state.connection, skill_id) == VERSION
    with pytest.raises(DomainError):
        promote(
            state,
            store,
            approval_id=allowed.id,
            skill_id=skill_id,
            version_id=VERSION,
            now=LATER,
        )
    assert active_version_id(state.connection, skill_id) == VERSION
    state.close()


def test_skills_evolution_and_cli_do_not_import_promotion() -> None:
    paths = [ROOT / "src" / "edi" / "cli" / "main.py"]
    for name in ("skills", "evolution"):
        paths.extend(sorted((ROOT / "src" / "edi" / name).glob("*.py")))
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module != "edi.application.promotion"


def _ready(
    tmp_path: Path,
) -> tuple[TrustedState, Path, str, str, VerdictReport, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    package = validate_package(pack(load_members()), offline_image())
    store = tmp_path / "bundles"
    digest = seal_package(state.connection, store, package, VERSION, NOW)
    report = _judged(digest)
    awaiting(state, store, package.contract.manifest.skill_id, VERSION, report, NOW)
    return (
        state,
        store,
        package.contract.manifest.skill_id,
        digest,
        report,
        capability_digest(package.contract.manifest),
    )


def _judged(
    digest: str, run_id: str = "00000000-0000-4000-8000-0000000000d2"
) -> VerdictReport:
    return judge(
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


def _forged(report: VerdictReport) -> VerdictReport:
    return _judged(report.candidate_digest, "00000000-0000-4000-8000-0000000000d9")


def _grant(
    state: TrustedState,
    report: VerdictReport,
    permission: str,
    *,
    kind: str = "promotion",
    expires_at: datetime = LATER,
    candidate_digest: str | None = None,
) -> StoredApproval:
    return grant_approval(
        state,
        kind=kind,
        run_id=report.run_id,
        candidate_digest=report.candidate_digest
        if candidate_digest is None
        else candidate_digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=permission,
        expires_at=expires_at,
        actor="operator",
        now=NOW,
    )
