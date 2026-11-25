#!/usr/bin/env python3
"""Re-run the P2-12 manual skill on a QUALIFIED sandbox and reuse after restart."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from edi.application.catalog import artifact_dir
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import discover, seal_package
from edi.application.runtime import create_task
from edi.application.skill_run import run_active_skill
from edi.application.state import open_state
from edi.application.workspace import grant_workspace
from edi.evaluation.verdict import CaseRow, SecurityRow, judge, verify
from edi.security.qualification import Binding, Qualification, verify_report
from edi.skills.bundle import validate_package
from edi.skills.contract import ReviewedImage
from tests.unit.report_samples import awaiting
from tests.unit.skill_samples import load_members, pack

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 25, 22, tzinfo=UTC)
LATER = datetime(2027, 1, 1, tzinfo=UTC)
VERSION = "00000000-0000-4000-8000-0000000000d1"
RUN = "00000000-0000-4000-8000-0000000000d2"
PROTOCOL = "cd" * 32
FRESH = {
    "schema_version": 1,
    "text": "EVT|1732000000000|info|reuse-app|second-task",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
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
    image = binding.image_digest.removeprefix("sha256:")
    members = load_members()
    lock = json.loads(members["dependencies.lock"])
    lock["image_digest"] = image
    members["dependencies.lock"] = (json.dumps(lock, indent=2) + "\n").encode()
    package = validate_package(
        pack(members), ReviewedImage(image_digest=image, packages=[])
    )
    state_dir = args.state.resolve()
    config = state_dir.parent / (state_dir.name + "-config")
    workspace = state_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    state = open_state(state_dir, config, ROOT / "migrations", now=NOW)
    store = artifact_dir(state.state_dir)
    seal_package(state.connection, store, package, VERSION, NOW)
    skill_id = package.contract.manifest.skill_id
    cases = tuple(
        CaseRow(f"case-{index:02d}", "passed", index < 6, True) for index in range(24)
    )
    security = tuple(SecurityRow(f"SEC-{index:02d}", "pass") for index in range(1, 11))
    scored = judge(
        candidate_digest=package.digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=image,
        run_id=RUN,
        cases=cases,
        security=security,
        containment_verified=True,
        contract_ok=True,
    )
    verify(scored)
    awaiting(state, store, skill_id, VERSION, scored, NOW)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=RUN,
        candidate_digest=package.digest,
        report_digest=scored.digest,
        protocol_digest=PROTOCOL,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=NOW + timedelta(hours=1),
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
    first = _run(state, store, skill_id, report, binding, traces, workspace, NOW)
    if first.receipt.denial is not None:
        raise SystemExit(f"first run denied: {first.receipt.denial}")
    digest = first.digest
    state.close()

    state = open_state(state_dir, config, ROOT / "migrations", now=LATER)
    found = discover(
        state.connection,
        package.contract.manifest.purpose,
        package.contract.input_schema_digest,
        package.contract.output_schema_digest,
    )
    if not found or found[0].digest != digest:
        raise SystemExit("active digest missing after restart")
    second = _run(state, store, skill_id, report, binding, traces, workspace, LATER)
    state.close()
    if second.receipt.denial is not None:
        raise SystemExit(f"reuse denied: {second.receipt.denial}")
    if second.digest != digest:
        raise SystemExit("reuse digest mismatch")
    print(
        json.dumps(
            {
                "digest": digest,
                "first_usage": first.receipt.usage,
                "reuse_usage": second.receipt.usage,
                "image": binding.image_digest,
            }
        )
    )
    return 0


def _run(state, store, skill_id, report, binding, traces, workspace, now):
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
        store,
        skill_id=skill_id,
        task_id=task.id,
        qualification=report,
        binding=binding,
        traces=traces,
        payload=FRESH,
        scratch=state.state_dir / "scratch" / task.id,
        now=now,
    )


if __name__ == "__main__":
    raise SystemExit(main())
