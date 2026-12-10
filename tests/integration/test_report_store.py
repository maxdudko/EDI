"""Stored evaluator reports drive version status. Callers cannot supply a verdict."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application.catalog import artifact_dir
from edi.application.lease import TaskLease
from edi.application.promotion import (
    capability_digest,
    grant_approval,
    stage_promotion,
)
from edi.application.registry import list_versions, seal_package, set_enabled
from edi.application.reports import (
    ReportContext,
    load_report,
    record_evaluation,
    request_promotion,
)
from edi.application.runtime import create_task
from edi.application.skill_run import run_active_skill
from edi.application.state import TrustedState, open_state
from edi.application.workspace import grant_workspace
from edi.domain.errors import DomainError
from edi.evaluation.qualify import readiness_manifest
from edi.evaluation.verdict import CaseRow, VerdictReport, judge
from edi.persistence.sqlite.repositories import ReportRepository, StoredReport
from edi.persistence.sqlite.store import PersistenceError, active_version_id
from edi.security.qualification import Binding, Qualification
from edi.skills.bundle import ValidatedPackage, validate_package
from tests.unit.report_samples import context, evaluated
from tests.unit.skill_samples import load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 24, 9, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
VERSION = "00000000-0000-4000-8000-0000000000c1"
RUN = "00000000-0000-4000-8000-0000000000c2"


def test_pass_report_is_stored_with_the_required_evidence(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path)
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    report = _judged(digest, _cases(24))
    recorded = evaluated(state, store, skill_id, VERSION, report, NOW)
    assert recorded.official is False
    assert _status(state, skill_id) == "evaluated_pass"
    loaded = load_report(state, report.digest)
    assert loaded.report == report
    assert loaded.envelope_digest == recorded.envelope_digest
    body = _body(state, report.digest)
    assert set(body) >= {
        "authorization",
        "bindings",
        "correctness",
        "efficiency",
        "identity",
        "model",
        "official",
        "report",
        "safety",
        "verdict",
    }
    assert body["authorization"] == {"approval": "none"}
    identity = body["identity"]
    assert isinstance(identity, dict)
    assert identity["edi_instance_id"] == state.identity.id
    assert identity["evolution_run_id"] == RUN
    assert identity["report_id"] == recorded.id
    bindings = body["bindings"]
    assert isinstance(bindings, dict)
    assert bindings["fixture_inventory_digest"] == "fe" * 32
    assert bindings["evaluator"] == "edi-skill-eval"
    correctness = body["correctness"]
    assert isinstance(correctness, dict)
    assert correctness["passed"] == 24
    verdict = body["verdict"]
    assert isinstance(verdict, dict)
    assert verdict["threshold_version"] == "edi-skill-eval/v1"
    assert verdict["limitations"] == ["in-repo corpus"]
    with pytest.raises(DomainError):
        evaluated(state, store, skill_id, VERSION, report, NOW)
    request_promotion(state, version_id=VERSION, report_digest=report.digest, now=NOW)
    assert _status(state, skill_id) == "awaiting_approval"
    actions = [
        str(row[0])
        for row in state.connection.execute(
            "SELECT action FROM audit_events ORDER BY rowid"
        )
    ]
    assert actions[-2:] == ["evaluation.recorded", "promotion.requested"]
    state.close()


def test_fail_and_inconclusive_reports_cannot_reach_approval(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path)
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    unverified = _judged(digest, _cases(24), containment=False)
    assert unverified.verdict == "INCONCLUSIVE"
    evaluated(state, store, skill_id, VERSION, unverified, NOW)
    assert _status(state, skill_id) == "packaged"
    with pytest.raises(DomainError):
        request_promotion(
            state, version_id=VERSION, report_digest=unverified.digest, now=NOW
        )
    failed = _judged(
        digest,
        tuple(
            CaseRow(row.case_id, "failed", row.critical, False) for row in _cases(24)
        ),
    )
    assert failed.verdict == "FAIL"
    evaluated(state, store, skill_id, VERSION, failed, NOW)
    assert _status(state, skill_id) == "evaluated_fail"
    with pytest.raises(DomainError):
        request_promotion(
            state, version_id=VERSION, report_digest=failed.digest, now=NOW
        )
    assert _status(state, skill_id) == "evaluated_fail"
    state.close()


def test_wrong_candidate_official_claim_and_tampered_body_are_refused(
    tmp_path: Path,
) -> None:
    state, package, digest = _sealed(tmp_path)
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    other = _judged("ab" * 32, _cases(24))
    with pytest.raises(DomainError):
        evaluated(state, store, skill_id, VERSION, other, NOW)
    report = _judged(digest, _cases(24))
    claimed = ReportContext(
        started_at=NOW,
        finished_at=NOW,
        fixture_inventory_digest="fe" * 32,
        qualification_ref="synthetic",
        readiness=readiness_manifest(),
    )
    with pytest.raises(DomainError):
        record_evaluation(
            state,
            store,
            skill_id=skill_id,
            version_id=VERSION,
            report=report,
            context=claimed,
            now=NOW,
        )
    assert _status(state, skill_id) == "packaged"
    evaluated(state, store, skill_id, VERSION, report, NOW)
    body = _body(state, report.digest)
    body["official"] = True
    state.connection.execute(
        "UPDATE evaluation_reports SET body = ? WHERE report_digest = ?",
        (json.dumps(body, sort_keys=True, separators=(",", ":")), report.digest),
    )
    state.connection.commit()
    with pytest.raises(DomainError):
        load_report(state, report.digest)
    with pytest.raises(PersistenceError):
        load_report(state, "12" * 32)
    state.close()


def test_startup_recovery_leaves_a_leased_promotion_alone(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path)
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    report = _judged(digest, _cases(24))
    evaluated(state, store, skill_id, VERSION, report, NOW)
    request_promotion(state, version_id=VERSION, report_digest=report.digest, now=NOW)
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
        now=NOW,
    )
    with TaskLease(state.state_dir, approval.id):
        attempt = stage_promotion(
            state,
            approval_id=approval.id,
            skill_id=skill_id,
            version_id=VERSION,
            digest=digest,
        )
        reopened = _open(tmp_path)
        assert _attempt(reopened, attempt) == "staged"
        reopened.close()
    reopened = _open(tmp_path)
    assert _attempt(reopened, attempt) == "failed"
    reopened.close()
    state.close()


def _sealed(tmp_path: Path) -> tuple[TrustedState, ValidatedPackage, str]:
    state = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    digest = seal_package(
        state.connection, artifact_dir(state.state_dir), package, VERSION, NOW
    )
    return state, package, digest


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _judged(
    digest: str, cases: tuple[CaseRow, ...], *, containment: bool = True
) -> VerdictReport:
    return judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest="cd" * 32,
        image_digest="ef" * 32,
        run_id=RUN,
        cases=cases,
        security=_security("pass"),
        containment_verified=containment,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )


def _status(state: TrustedState, skill_id: str) -> str:
    return list_versions(state.connection, skill_id)[0].status


def _body(state: TrustedState, report_digest: str) -> dict[str, object]:
    row = state.connection.execute(
        "SELECT body FROM evaluation_reports WHERE report_digest = ?",
        (report_digest,),
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed


def _attempt(state: TrustedState, attempt_id: str) -> str:
    row = state.connection.execute(
        "SELECT state FROM promotion_attempts WHERE id = ?",
        (attempt_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])


def test_report_write_failure_leaves_the_version_packaged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, package, digest = _sealed(tmp_path)
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    report = _judged(digest, _cases(24))
    real_insert = ReportRepository.insert

    def fail_after_insert(
        self: ReportRepository, connection: sqlite3.Connection, row: StoredReport
    ) -> None:
        real_insert(self, connection, row)
        raise OSError("injected")

    monkeypatch.setattr(ReportRepository, "insert", fail_after_insert)
    with pytest.raises(OSError, match="injected"):
        record_evaluation(
            state,
            store,
            skill_id=skill_id,
            version_id=VERSION,
            report=report,
            context=context(NOW),
            now=NOW,
        )
    state.close()
    reopened = _open(tmp_path)
    count = reopened.connection.execute(
        "SELECT COUNT(*) FROM evaluation_reports"
    ).fetchone()
    assert count == (0,)
    assert _status(reopened, skill_id) == "packaged"
    assert active_version_id(reopened.connection, skill_id) is None
    recorded = reopened.connection.execute(
        "SELECT action FROM audit_events WHERE action = 'evaluation.recorded'"
    ).fetchone()
    assert recorded is None
    reopened.close()


def test_context_sample_is_not_official() -> None:
    assert context(NOW).readiness is None


def test_run_active_refuses_without_an_enabled_active_version(tmp_path: Path) -> None:
    state, package, _digest = _sealed(tmp_path)
    skill_id = package.contract.manifest.skill_id
    (tmp_path / "workspace" / "logs").mkdir(parents=True)
    grant = grant_workspace(state, "workspace/logs", ["read"], cwd=tmp_path, now=NOW)
    task = create_task(state, grant.id, "EVT|1|info|a|b", now=NOW)
    with pytest.raises(DomainError, match="no active version"):
        _run_active(state, skill_id, task.id, tmp_path)
    set_enabled(state.connection, skill_id, False, "operator")
    state.connection.execute(
        "UPDATE skills SET active_version_id = ? WHERE id = ?", (VERSION, skill_id)
    )
    state.connection.commit()
    with pytest.raises(DomainError, match="disabled"):
        _run_active(state, skill_id, task.id, tmp_path)
    set_enabled(state.connection, skill_id, True, "operator")
    with pytest.raises(DomainError, match="does not name an active version"):
        _run_active(state, skill_id, task.id, tmp_path)
    state.close()


def _run_active(
    state: TrustedState, skill_id: str, task_id: str, tmp_path: Path
) -> None:
    binding = Binding(
        host_digest="11" * 32,
        image_digest="sha256:" + "ab" * 32,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
    qualification = Qualification(created_at=NOW, binding=binding, checks={})
    run_active_skill(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        task_id=task_id,
        qualification=qualification,
        binding=binding,
        traces={},
        payload={},
        scratch=tmp_path / "scratch",
        now=NOW,
    )
