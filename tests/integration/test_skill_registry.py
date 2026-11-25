"""Registry discovery, host-only enablement, and missing-bundle restart."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application import registry
from edi.application.catalog import artifact_dir
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import (
    discover,
    list_versions,
    seal_package,
    set_enabled,
)
from edi.application.state import TrustedState, open_state
from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.verdict import judge
from edi.persistence.sqlite.store import active_version_id, reconcile
from edi.skills.bundle import ValidatedPackage, validate_package
from tests.unit.report_samples import awaiting
from tests.unit.skill_samples import load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
VERSION = "00000000-0000-4000-8000-0000000000a1"
VERSION_TWO = "00000000-0000-4000-8000-0000000000a2"
PURPOSE = "Parse structured application log records"


def test_discovery_returns_only_the_active_digest(tmp_path: Path) -> None:
    state = _open(tmp_path)
    connection = state.connection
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
    digest = _promoted(state, package)
    found = discover(connection, PURPOSE, _input(package), _output(package))
    assert tuple(item.digest for item in found) == (digest,)
    members = load_members()
    members["skill.py"] = (
        b"def run(payload: object) -> object:\n    return {'events': []}\n"
    )
    later = validate_package(pack(members), offline_image())
    later_digest = seal_package(
        connection, artifact_dir(state.state_dir), later, VERSION_TWO, NOW
    )
    assert later_digest != digest
    visible = discover(connection, PURPOSE, _input(package), _output(package))
    assert tuple(item.digest for item in visible) == (digest,)
    history = list_versions(connection, package.contract.manifest.skill_id)
    assert {item.status for item in history} == {"active", "packaged"}
    assert {item.digest for item in history} == {digest, later_digest}
    state.close()


def test_enable_does_not_activate_and_refused_actors_do_not_write(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    connection = state.connection
    package = validate_package(pack(load_members()), offline_image())
    skill_id = package.contract.manifest.skill_id
    seal_package(connection, artifact_dir(state.state_dir), package, VERSION, NOW)
    for actor in ("cli", "skill", "model"):
        with pytest.raises(DomainError) as caught:
            set_enabled(connection, skill_id, False, actor)
        assert caught.value.code is DomainErrorCode.invalid_transition
    assert not hasattr(registry, "activate_version")
    assert active_version_id(connection, skill_id) is None
    assert _disabled(state, skill_id) == 0
    assert list_versions(connection, skill_id)[0].status == "packaged"
    set_enabled(connection, skill_id, False, "operator")
    set_enabled(connection, skill_id, True, "application")
    assert active_version_id(connection, skill_id) is None
    assert discover(connection, PURPOSE, _input(package), _output(package)) == ()
    state.close()


def test_restart_reports_a_missing_active_bundle_once(tmp_path: Path) -> None:
    state = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    skill_id = package.contract.manifest.skill_id
    digest = _promoted(state, package)
    store = artifact_dir(state.state_dir)
    (store / digest).unlink()
    state.close()
    for moment in (LATER, LATER + timedelta(hours=1)):
        reopened = _open(tmp_path, moment)
        assert _count(reopened, "promotion.corrupt") == 1
        assert active_version_id(reopened.connection, skill_id) == VERSION
        report = reconcile(reopened.connection, store, skill_id)
        assert report.active_digest is None
        assert digest in report.corrupt
        reopened.close()


def test_only_promotion_and_rollback_move_the_pointer() -> None:
    source = ROOT / "src" / "edi"
    allowed = {
        source / "persistence" / "sqlite" / "store.py",
    }
    for path in sorted(source.rglob("*.py")):
        if path in allowed:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "edi.persistence.sqlite.store"
            ):
                assert all(alias.name != "activate" for alias in node.names), path
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"activate", "activate_version"}, path
    for path in [source / "cli" / "main.py", *sorted((source / "skills").glob("*.py"))]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module != "edi.application.registry"
    pointer_writers = set()
    for path in sorted(source.rglob("*.py")):
        if "active_version_id = " in path.read_text(encoding="utf-8"):
            pointer_writers.add(path.relative_to(source).as_posix())
    assert pointer_writers == {
        "persistence/sqlite/repositories.py",
        "persistence/sqlite/store.py",
    }


def _open(tmp_path: Path, now: datetime = NOW) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=now)


def _promoted(state: TrustedState, package: ValidatedPackage) -> str:
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    digest = seal_package(state.connection, store, package, VERSION, NOW)
    assert active_version_id(state.connection, skill_id) is None
    assert discover(state.connection, PURPOSE, _input(package), _output(package)) == ()
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest="cd" * 32,
        image_digest="ef" * 32,
        run_id="00000000-0000-4000-8000-0000000000b2",
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    awaiting(state, store, skill_id, VERSION, report, NOW)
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
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        now=NOW,
    )
    return digest


def _input(package: ValidatedPackage) -> str:
    return package.contract.input_schema_digest


def _output(package: ValidatedPackage) -> str:
    return package.contract.output_schema_digest


def _disabled(state: TrustedState, skill_id: str) -> int:
    row = state.connection.execute(
        "SELECT disabled FROM skills WHERE id = ?",
        (skill_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _count(state: TrustedState, action: str) -> int:
    row = state.connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action = ?",
        (action,),
    ).fetchone()
    assert row is not None
    return int(row[0])
