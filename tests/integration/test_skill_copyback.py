"""Sandbox output is committed only through a live workspace grant."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.application.workspace import create_workspace_grant, revoke_workspace_grant
from edi.domain.models import PermissionGrant
from edi.environment.linux_workspace.adapter import BoundWorkspace
from edi.persistence.sqlite.repositories import WorkspaceBindingRepository
from edi.security.bounded import ProcessResult
from edi.security.qualification import (
    CONTROLS,
    Binding,
    Check,
    Qualification,
)
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.execute import RunDestination, execute
from tests.unit.skill_samples import load_members, offline_image, pack

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)
FIXTURE = "local-provider-fixture"
SCOPE = "workspace/logs"


def test_malicious_destination_does_not_overwrite(tmp_path: Path) -> None:
    state, root, grant, package, report, binding, traces = _ready(tmp_path)
    canary = tmp_path / "workspace" / "secret"
    canary.write_text("original-bytes", encoding="utf-8")
    scratch = tmp_path / "scratch"

    def runner(_command: Sequence[str]) -> ProcessResult:
        _write_result(scratch)
        return ProcessResult(0, b"", "completed")

    receipt = execute(
        package,
        binding,
        report,
        traces,
        scratch,
        role="candidate",
        destination=_destination(state, grant.id, "../secret"),
        runner=runner,
    )
    assert receipt.denial is not None
    assert receipt.commit_digest is None
    assert receipt.commit_path is None
    assert canary.read_text(encoding="utf-8") == "original-bytes"
    assert not (root / "published.json").exists()
    state.close()


def test_revocation_before_commit_leaves_the_workspace(tmp_path: Path) -> None:
    state, root, grant, package, report, binding, traces = _ready(tmp_path)
    kept = root / "kept.txt"
    kept.write_text("original-bytes", encoding="utf-8")
    scratch = tmp_path / "scratch"

    def runner(_command: Sequence[str]) -> ProcessResult:
        _write_result(scratch)
        revoke_workspace_grant(state, grant.id, now=NOW)
        return ProcessResult(0, b"", "completed")

    receipt = execute(
        package,
        binding,
        report,
        traces,
        scratch,
        role="promoted",
        destination=_destination(state, grant.id, "published.json"),
        runner=runner,
    )
    assert receipt.denial == "revoked"
    assert receipt.commit_digest is None
    assert kept.read_text(encoding="utf-8") == "original-bytes"
    assert not (root / "published.json").exists()
    state.close()


def test_scratch_without_result_json_is_not_copied(tmp_path: Path) -> None:
    state, root, grant, package, report, binding, traces = _ready(tmp_path)
    kept = root / "kept.txt"
    kept.write_text("original-bytes", encoding="utf-8")
    scratch = tmp_path / "scratch"

    def runner(_command: Sequence[str]) -> ProcessResult:
        scratch.mkdir(parents=True, exist_ok=True)
        (scratch / "notes.txt").write_text("not a result", encoding="utf-8")
        return ProcessResult(0, b"", "completed")

    receipt = execute(
        package,
        binding,
        report,
        traces,
        scratch,
        role="candidate",
        destination=_destination(state, grant.id, "published.json"),
        runner=runner,
    )
    assert receipt.denial == "result is absent"
    assert receipt.commit_digest is None
    assert kept.read_text(encoding="utf-8") == "original-bytes"
    assert not (root / "published.json").exists()
    assert not scratch.exists()
    state.close()


def test_valid_result_commits_an_envelope(tmp_path: Path) -> None:
    state, root, grant, package, report, binding, traces = _ready(tmp_path)
    scratch = tmp_path / "scratch"

    def runner(_command: Sequence[str]) -> ProcessResult:
        _write_result(scratch)
        return ProcessResult(0, b"", "completed")

    receipt = execute(
        package,
        binding,
        report,
        traces,
        scratch,
        role="promoted",
        destination=_destination(state, grant.id, "published.json"),
        runner=runner,
    )
    body = (root / "published.json").read_bytes()
    parsed = json.loads(body)
    assert parsed["schema_version"] == 1
    assert parsed["output"] == {
        "schema_version": 1,
        "events": [
            {
                "timestamp": "2024-11-13T00:00:00.000Z",
                "severity": "info",
                "source": "app",
                "message": "line",
            }
        ],
        "errors": [],
    }
    assert receipt.commit_path == "published.json"
    assert receipt.commit_digest == hashlib.sha256(body).hexdigest()
    assert receipt.denial is None
    assert b"def run" not in body
    state.close()


def _ready(
    tmp_path: Path,
) -> tuple[
    TrustedState,
    Path,
    PermissionGrant,
    ValidatedPackage,
    Qualification,
    Binding,
    dict[str, bytes],
]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, FIXTURE)
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    grant = create_workspace_grant(
        state,
        root,
        SCOPE,
        ["commit_output"],
        actor="operator",
        now=NOW,
    )
    package = validate_package(pack(load_members()), offline_image())
    report, binding, traces = _qualified(package.image_digest)
    return state, root, grant, package, report, binding, traces


def _destination(state: TrustedState, grant_id: str, relative: str) -> RunDestination:
    return RunDestination(
        authority=BoundWorkspace(
            state.connection,
            state.identity.id,
            state.permissions,
            WorkspaceBindingRepository(),
        ),
        grant_id=grant_id,
        relative_path=relative,
        now=NOW,
    )


def _write_result(scratch: Path) -> None:
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "result.json").write_text(
        (
            '{"schema_version":1,"events":[{"timestamp":"2024-11-13T00:00:00.000Z",'
            '"severity":"info","source":"app","message":"line"}],"errors":[]}'
        ),
        encoding="utf-8",
    )


def _qualified(image_hex: str) -> tuple[Qualification, Binding, dict[str, bytes]]:
    binding = Binding(
        host_digest="11" * 32,
        image_digest="sha256:" + image_hex,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
    traces = {name + ".json": b'{"synthetic":true}' for name in CONTROLS}
    checks = {
        name: Check(
            status="PASS",
            reason="synthetic",
            trace=name + ".json",
            trace_digest=hashlib.sha256(traces[name + ".json"]).hexdigest(),
        )
        for name in CONTROLS
    }
    report = Qualification(
        created_at=datetime.now(UTC),
        binding=binding,
        checks=checks,
    )
    return report, binding, traces
