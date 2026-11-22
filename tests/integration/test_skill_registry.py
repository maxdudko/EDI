"""Registry discovery, host-only enablement, and missing-bundle restart."""

from __future__ import annotations

import ast
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.application.registry import (
    activate_version,
    discover,
    list_versions,
    seal_package,
    set_enabled,
)
from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import Approval, EvaluationReport
from edi.domain.transitions import transition_skill_version
from edi.persistence.sqlite.store import (
    active_version_id,
    apply_migrations,
    open_connection,
    reconcile,
)
from edi.skills.bundle import ValidatedPackage, validate_package
from tests.unit.skill_samples import load_members, offline_image, pack

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)
EXPIRES = datetime(2026, 11, 23, 12, tzinfo=UTC)
VERSION = "00000000-0000-4000-8000-0000000000a1"
VERSION_TWO = "00000000-0000-4000-8000-0000000000a2"
PURPOSE = "Parse structured application log records"


def test_discovery_returns_only_the_active_digest(tmp_path: Path) -> None:
    connection, store = _open(tmp_path)
    names = {
        str(row[1])
        for row in connection.execute("PRAGMA table_info(skills)").fetchall()
    }
    names.update(
        str(row[1])
        for row in connection.execute("PRAGMA table_info(skill_versions)").fetchall()
    )
    assert "latest" not in names
    package = validate_package(pack(load_members()), offline_image())
    digest = seal_package(connection, store, package, VERSION, NOW)
    assert active_version_id(connection, package.contract.manifest.skill_id) is None
    assert discover(connection, PURPOSE, _input(package), _output(package)) == ()
    _awaiting(connection, VERSION)
    activate_version(
        connection,
        store,
        package.contract.manifest.skill_id,
        VERSION,
        digest,
        _report(digest),
        _approval(_report(digest)),
        NOW,
        "operator",
    )
    found = discover(connection, PURPOSE, _input(package), _output(package))
    assert tuple(item.digest for item in found) == (digest,)
    members = load_members()
    members["skill.py"] = (
        b"def run(payload: object) -> object:\n    return {'events': []}\n"
    )
    later = validate_package(pack(members), offline_image())
    later_digest = seal_package(connection, store, later, VERSION_TWO, NOW)
    assert later_digest != digest
    visible = discover(connection, PURPOSE, _input(package), _output(package))
    assert tuple(item.digest for item in visible) == (digest,)
    history = list_versions(connection, package.contract.manifest.skill_id)
    assert {item.status for item in history} == {"active", "packaged"}
    assert {item.digest for item in history} == {digest, later_digest}
    connection.close()


def test_enable_does_not_activate_and_refused_actors_do_not_write(
    tmp_path: Path,
) -> None:
    connection, store = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    skill_id = package.contract.manifest.skill_id
    digest = seal_package(connection, store, package, VERSION, NOW)
    for actor in ("cli", "skill", "model"):
        with pytest.raises(DomainError) as caught:
            set_enabled(connection, skill_id, False, actor)
        assert caught.value.code is DomainErrorCode.invalid_transition
        with pytest.raises(DomainError) as refused:
            activate_version(
                connection,
                store,
                skill_id,
                VERSION,
                digest,
                _report(digest),
                _approval(_report(digest)),
                NOW,
                actor,
            )
        assert refused.value.code is DomainErrorCode.invalid_transition
    assert active_version_id(connection, skill_id) is None
    assert _disabled(connection, skill_id) == 0
    assert list_versions(connection, skill_id)[0].status == "packaged"
    set_enabled(connection, skill_id, False, "operator")
    set_enabled(connection, skill_id, True, "application")
    assert active_version_id(connection, skill_id) is None
    assert discover(connection, PURPOSE, _input(package), _output(package)) == ()
    connection.close()


def test_restart_reports_a_missing_active_bundle(tmp_path: Path) -> None:
    database = tmp_path / "state.sqlite"
    connection, store = _open(tmp_path, database)
    package = validate_package(pack(load_members()), offline_image())
    skill_id = package.contract.manifest.skill_id
    digest = seal_package(connection, store, package, VERSION, NOW)
    _awaiting(connection, VERSION)
    activate_version(
        connection,
        store,
        skill_id,
        VERSION,
        digest,
        _report(digest),
        _approval(_report(digest)),
        NOW,
        "operator",
    )
    (store / digest).unlink()
    connection.close()
    reopened = open_connection(database)
    report = reconcile(reopened, store, skill_id)
    assert report.active_digest is None
    assert digest in report.corrupt
    assert active_version_id(reopened, skill_id) == VERSION
    reopened.close()


def test_cli_and_skills_do_not_call_activation() -> None:
    trees = [
        ast.parse(
            (ROOT / "src" / "edi" / "cli" / "main.py").read_text(encoding="utf-8")
        )
    ]
    trees.extend(
        ast.parse(path.read_text(encoding="utf-8"))
        for path in sorted((ROOT / "src" / "edi" / "skills").glob("*.py"))
    )
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module != "edi.application.registry"
                assert all(alias.name != "activate" for alias in node.names)


def _open(
    tmp_path: Path, database: Path | None = None
) -> tuple[sqlite3.Connection, Path]:
    path = tmp_path / "state.sqlite" if database is None else database
    connection = open_connection(path)
    apply_migrations(connection, MIGRATIONS)
    return connection, tmp_path / "bundles"


def _awaiting(connection: sqlite3.Connection, version_id: str) -> None:
    _record(connection, version_id, "packaged", "evaluated_pass", "evaluator")
    _record(
        connection, version_id, "evaluated_pass", "awaiting_approval", "application"
    )


def _record(
    connection: sqlite3.Connection,
    version_id: str,
    current: str,
    target: str,
    actor: str,
) -> None:
    status = transition_skill_version(current, target, actor)
    cursor = connection.execute(
        """
        UPDATE skill_versions
        SET status = ?
        WHERE id = ? AND status = ?
        """,
        (status.value, version_id, current),
    )
    assert cursor.rowcount == 1


def _input(package: ValidatedPackage) -> str:
    return package.contract.input_schema_digest


def _output(package: ValidatedPackage) -> str:
    return package.contract.output_schema_digest


def _disabled(connection: sqlite3.Connection, skill_id: str) -> int:
    row = connection.execute(
        "SELECT disabled FROM skills WHERE id = ?",
        (skill_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _report(digest: str) -> EvaluationReport:
    return EvaluationReport.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-0000000000b1",
            "run_id": "00000000-0000-4000-8000-0000000000b2",
            "candidate_digest": digest,
            "baseline": "unsupported",
            "protocol_digest": "cd" * 32,
            "image_digest": "ef" * 32,
            "verdict": "PASS",
        }
    )


def _approval(report: EvaluationReport) -> Approval:
    return Approval.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-0000000000b3",
            "run_id": report.run_id,
            "candidate_digest": report.candidate_digest,
            "report_digest": seal(report.model_dump(mode="json"))[1],
            "permission_digest": "ab" * 32,
            "decision": "APPROVED",
            "expires_at": EXPIRES,
            "consumed_at": None,
        }
    )
