#!/usr/bin/env python3
"""Re-run an already installed skill on a QUALIFIED sandbox.

This script does not score, approve, or install a version. It stops unless
Evaluation Readiness is READY and the named skill already has an active pointer.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.application.catalog import artifact_dir
from edi.application.runtime import create_task
from edi.application.skill_run import run_active_skill
from edi.application.state import open_state
from edi.application.workspace import grant_workspace
from edi.domain.errors import DomainError
from edi.evaluation.qualify import assess_vault
from edi.evaluation.readiness import ReadinessStatus
from edi.persistence.sqlite.store import PersistenceError
from edi.security.qualification import Binding, Qualification, verify_report

ROOT = Path(__file__).resolve().parents[2]
PAYLOAD = {
    "schema_version": 1,
    "text": "EVT|1732000000000|info|reuse-app|second-task",
}


def assert_ready(vault: Path, repo: Path) -> None:
    """Stop before any skill state is opened when the vault is not READY."""
    if assess_vault(vault, repo).status is not ReadinessStatus.ready:
        raise SystemExit("official evaluation is not ready")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--vault", type=Path, required=True)
    parser.add_argument("--skill", required=True)
    args = parser.parse_args()
    root = args.qualification.resolve()
    report = Qualification.model_validate_json(
        (root / "report.json").read_text(encoding="utf-8")
    )
    binding = Binding.model_validate_json(
        (root / "binding.json").read_text(encoding="utf-8")
    )
    traces = {
        check.trace: (root / check.trace).read_bytes()
        for check in report.checks.values()
    }
    if not verify_report(report, binding, traces):
        raise SystemExit("qualification is not verified")
    assert_ready(args.vault.resolve(), ROOT)
    state_dir = args.state.resolve()
    if not state_dir.exists():
        raise SystemExit("active skill is absent")
    try:
        digest = _reuse(state_dir, args.skill, report, binding, traces)
    except (DomainError, PersistenceError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"digest": digest, "image": binding.image_digest}))
    return 0


def _reuse(
    state_dir: Path,
    skill_id: str,
    report: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
) -> str:
    config = state_dir.parent / (state_dir.name + "-config")
    now = datetime.now(UTC)
    state = open_state(state_dir, config, ROOT / "migrations", now=now)
    try:
        first = _run(state, skill_id, report, binding, traces, now)
    finally:
        state.close()
    if first.receipt.denial is not None:
        raise SystemExit(f"first run denied: {first.receipt.denial}")
    later = datetime.now(UTC)
    state = open_state(state_dir, config, ROOT / "migrations", now=later)
    try:
        second = _run(state, skill_id, report, binding, traces, later)
    finally:
        state.close()
    if second.receipt.denial is not None:
        raise SystemExit(f"reuse denied: {second.receipt.denial}")
    if second.digest != first.digest:
        raise SystemExit("reuse digest mismatch")
    return first.digest


def _run(state, skill_id, report, binding, traces, now):
    workspace = state.state_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    grant = grant_workspace(
        state,
        "workspace",
        ["read", "stage_input"],
        cwd=state.state_dir,
        now=now,
    )
    task = create_task(state, grant.id, "manual-slice", now=now, task_id=str(uuid4()))
    return run_active_skill(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        task_id=task.id,
        qualification=report,
        binding=binding,
        traces=traces,
        payload=PAYLOAD,
        scratch=state.state_dir / "scratch" / task.id,
        now=now,
    )


if __name__ == "__main__":
    raise SystemExit(main())
