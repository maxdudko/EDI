"""An approved PASS installs the sealed digest and leaves every other byte inactive."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

import pytest

from edi.application.activation import (
    InstalledCandidate,
    finish_committed_runs,
    install_candidate,
)
from edi.application.catalog import artifact_dir
from edi.application.lease import LeaseHeld, TaskLease
from edi.application.promotion import promote, reconcile_promotion, stage_promotion
from edi.application.review import decide_promotion
from edi.application.runtime import create_task
from edi.application.skill_run import run_active_skill
from edi.application.state import TrustedState, open_state
from edi.audit.trace import project_event
from edi.cli.main import main
from edi.domain.errors import DomainError
from edi.domain.models import AuditEvent
from edi.persistence.sqlite.store import active_version_id
from edi.security.bounded import ProcessResult
from edi.security.job import argv, build_spec
from edi.security.qualification import Binding
from tests.integration.test_evolution_consent import MIGRATIONS, NOW
from tests.integration.test_manual_skill import _qualification
from tests.integration.test_official_submission import ROOT
from tests.integration.test_promotion_review import (
    _digest,
    _passed,
    _run_state,
    _status,
    _version,
)
from tests.unit.sandbox_double import scripted

LATER = NOW + timedelta(hours=1)
FAR = NOW + timedelta(days=400)
RESULT = b'{"schema_version":1}'


def test_changed_bytes_image_baseline_and_pointer_stay_inactive(
    tmp_path: Path,
) -> None:
    state, run_id, _approval = _approved(tmp_path)
    skill_id, version_id = _version(state)
    digest = _digest(state)
    path = artifact_dir(state.state_dir) / digest
    original = path.read_bytes()
    flipped = bytearray(original)
    flipped[0] ^= 0x01
    path.write_bytes(bytes(flipped))
    with pytest.raises(DomainError, match="digest"):
        _install(state, run_id, tmp_path)
    path.write_bytes(original)
    assert active_version_id(state.connection, skill_id) is None
    assert _attempts(state) == 0
    binding = tmp_path / "evaluator" / "qualification" / "binding.json"
    saved = binding.read_text(encoding="utf-8")
    payload = json.loads(saved)
    payload["image_digest"] = "sha256:" + "cd" * 32
    binding.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(DomainError, match="image"):
        _install(state, run_id, tmp_path)
    binding.write_text(saved, encoding="utf-8")
    baseline = tmp_path / "evaluator" / "baseline.json"
    saved_baseline = baseline.read_text(encoding="utf-8")
    baseline.write_text(json.dumps({"baseline": "aa" * 32}), encoding="utf-8")
    with pytest.raises(DomainError, match="baseline"):
        _install(state, run_id, tmp_path)
    baseline.write_text(saved_baseline, encoding="utf-8")
    state.connection.execute(
        "UPDATE skills SET active_version_id = ? WHERE id = ?",
        (version_id, skill_id),
    )
    with pytest.raises(DomainError, match="baseline"):
        _install(state, run_id, tmp_path)
    assert active_version_id(state.connection, skill_id) == version_id
    assert _status(state, version_id) == "awaiting_approval"
    assert _attempts(state) == 0
    assert path.read_bytes() == original
    state.close()


def test_lease_blocks_a_second_install(tmp_path: Path) -> None:
    state, run_id, approval_id = _approved(tmp_path)
    skill_id, version_id = _version(state)
    with TaskLease(state.state_dir, approval_id), pytest.raises(LeaseHeld):
        _install(state, run_id, tmp_path)
    assert active_version_id(state.connection, skill_id) is None
    installed = _install(state, run_id, tmp_path)
    assert installed.version_id == version_id
    assert active_version_id(state.connection, skill_id) == version_id
    with pytest.raises(DomainError, match="consumed"):
        _install(state, run_id, tmp_path)
    assert active_version_id(state.connection, skill_id) == version_id
    assert _run_state(state, run_id) == "promoted"
    state.close()


def test_crash_boundaries_keep_the_approved_digest(tmp_path: Path) -> None:
    state, run_id, approval_id = _approved(tmp_path)
    skill_id, version_id = _version(state)
    digest = _digest(state)
    path = artifact_dir(state.state_dir) / digest
    original = path.read_bytes()
    stage_promotion(
        state,
        approval_id=approval_id,
        skill_id=skill_id,
        version_id=version_id,
        digest=digest,
    )
    reconcile_promotion(state, artifact_dir(state.state_dir), now=NOW)
    assert active_version_id(state.connection, skill_id) is None
    assert _run_state(state, run_id) == "awaiting_promotion_approval"
    assert path.read_bytes() == original
    staged = state.connection.execute(
        "SELECT state FROM promotion_attempts WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()
    assert staged == ("failed",)
    installed = _install(state, run_id, tmp_path)
    assert installed.candidate_digest == digest
    assert active_version_id(state.connection, skill_id) == version_id
    assert _run_state(state, run_id) == "promoted"
    assert path.read_bytes() == original
    committed = _evidence(state, "promotion.committed")
    promoted = _evidence(state, "evolution.promoted")
    assert committed["candidate_digest"] == digest
    assert promoted["candidate_digest"] == digest
    assert promoted["approval_id"] == approval_id
    path.unlink()
    state.close()
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=LATER)
    corrupt = reconcile_promotion(state, artifact_dir(state.state_dir), now=LATER)
    assert digest in corrupt
    assert active_version_id(state.connection, skill_id) == version_id
    assert _run_state(state, run_id) == "promoted"
    stored = state.connection.execute(
        "SELECT digest, status FROM skill_versions"
    ).fetchall()
    assert stored == [(digest, "active")]
    state.close()


def test_restart_finishes_a_committed_pointer(tmp_path: Path) -> None:
    root = tmp_path / "split"
    root.mkdir()
    state, run_id, approval_id = _approved(root)
    skill_id, version_id = _version(state)
    digest = _digest(state)
    promote(
        state,
        artifact_dir(state.state_dir),
        approval_id=approval_id,
        skill_id=skill_id,
        version_id=version_id,
        now=NOW,
    )
    assert active_version_id(state.connection, skill_id) == version_id
    assert _run_state(state, run_id) == "awaiting_promotion_approval"
    state.close()
    state = open_state(root / "state", root / "config", MIGRATIONS, now=LATER)
    assert finish_committed_runs(state, now=LATER) == ()
    assert _run_state(state, run_id) == "promoted"
    assert active_version_id(state.connection, skill_id) == version_id
    stored = state.connection.execute(
        "SELECT digest FROM skill_versions WHERE id = ?",
        (version_id,),
    ).fetchone()
    assert stored == (digest,)
    view = project_event(_audit(state, run_id), secret="local")
    assert digest in view.decision
    state.close()


def test_promoted_skill_stays_in_the_sandbox(tmp_path: Path) -> None:
    state, run_id, _approval = _approved(tmp_path)
    skill_id, version_id = _version(state)
    digest = _digest(state)
    installed = _install(state, run_id, tmp_path)
    assert installed.candidate_digest == digest
    image = state.connection.execute(
        "SELECT image_digest FROM candidate_seals"
    ).fetchone()
    assert image is not None
    qualification, binding, traces = _qualification(str(image[0]))
    grant = state.connection.execute(
        "SELECT workspace_grant_id FROM evolution_runs"
    ).fetchone()
    assert grant is not None
    task = create_task(state, str(grant[0]), "Convert another table", now=NOW)
    seen: list[list[str]] = []
    ran = run_active_skill(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        task_id=task.id,
        qualification=qualification,
        binding=binding,
        traces=traces,
        payload={"text": "later"},
        scratch=tmp_path / "scratch",
        now=NOW,
        runner=scripted(RESULT, seen=seen),
    )
    assert ran.digest == digest
    assert ran.version_id == version_id
    assert ran.receipt.image_digest == "sha256:" + str(image[0])
    launch = next(command for command in seen if "run" in command[:4])
    name = launch[launch.index("--name") + 1]
    assert launch == argv(
        build_spec(binding, "promoted"), docker=("docker",), name=name
    )
    assert "--privileged" not in launch
    assert "--volume" not in launch
    assert "docker.sock" not in " ".join(launch)
    logged = _evidence(state, "skill.run")
    assert logged == {"digest": digest, "outcome": "ok", "version_id": version_id}
    commits = state.connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'workspace.commit'"
    ).fetchone()
    assert commits == (0,)

    def refuse(_command: Sequence[str], _stdin: bytes = b"") -> ProcessResult:
        raise AssertionError("runner")

    wrong = Binding(
        host_digest=binding.host_digest,
        image_digest="sha256:" + "cd" * 32,
        policy_digest=binding.policy_digest,
        boundary_digest=binding.boundary_digest,
    )
    with pytest.raises(DomainError):
        run_active_skill(
            state,
            artifact_dir(state.state_dir),
            skill_id=skill_id,
            task_id=task.id,
            qualification=qualification,
            binding=wrong,
            traces=traces,
            payload={"text": "later"},
            scratch=tmp_path / "wrong",
            now=NOW,
            runner=refuse,
        )
    with pytest.raises(DomainError):
        run_active_skill(
            state,
            artifact_dir(state.state_dir),
            skill_id=skill_id,
            task_id=task.id,
            qualification=qualification,
            binding=binding,
            traces={},
            payload={"text": "later"},
            scratch=tmp_path / "unqualified",
            now=NOW,
            runner=refuse,
        )
    state.close()


def test_install_command_prints_the_digest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, run_id = _passed(tmp_path)
    decide_promotion(
        state,
        run_id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=FAR,
    )
    digest = _digest(state)
    state.connection.execute(
        "UPDATE evolution_runs SET deadline = ? WHERE id = ?",
        (FAR.isoformat(), run_id),
    )
    state_dir = state.state_dir
    state.close()
    code = main(
        [
            "evolution",
            "install",
            run_id,
            "--vault",
            str(tmp_path / "evaluator"),
            "--repo",
            str(ROOT),
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(tmp_path / "config"),
        ]
    )
    shown = capsys.readouterr().out
    assert code == 0
    assert f"candidate_digest: {digest}" in shown
    state = open_state(state_dir, tmp_path / "config", MIGRATIONS, now=LATER)
    _skill, version_id = _version(state)
    assert active_version_id(state.connection, _skill) == version_id
    assert _run_state(state, run_id) == "promoted"
    state.close()


def _approved(tmp_path: Path) -> tuple[TrustedState, str, str]:
    state, run_id = _passed(tmp_path)
    approval_id = decide_promotion(
        state,
        run_id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(days=1),
    )
    return state, run_id, approval_id


def _install(state: TrustedState, run_id: str, tmp_path: Path) -> InstalledCandidate:
    return install_candidate(
        state,
        run_id,
        tmp_path / "evaluator",
        ROOT,
        now=NOW,
    )


def _attempts(state: TrustedState) -> int:
    row = state.connection.execute("SELECT COUNT(*) FROM promotion_attempts").fetchone()
    assert row is not None
    return int(row[0])


def _evidence(state: TrustedState, action: str) -> dict[str, object]:
    row = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = ?",
        (action,),
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed


def _audit(state: TrustedState, run_id: str) -> AuditEvent:
    row = state.connection.execute(
        """
        SELECT id, edi_instance_id, actor, action, target, event_time, evidence
        FROM audit_events
        WHERE action = 'evolution.promoted' AND target = ?
        """,
        (run_id,),
    ).fetchone()
    assert row is not None
    assert str(row[2]) == "operator"
    return AuditEvent(
        schema_version=1,
        id=str(row[0]),
        edi_instance_id=str(row[1]),
        actor="operator",
        action="evolution.promoted",
        target=str(row[4]),
        event_time=NOW,
        task_id=None,
        evidence=str(row[6]),
    )
