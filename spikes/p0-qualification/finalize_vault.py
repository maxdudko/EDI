#!/usr/bin/env python3
"""Assemble Evaluation Readiness from a QUALIFIED report plus vault receipts.

Run after ``run-qualify.sh`` prints QUALIFIED. This does not weaken gates.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from edi.application.baseline import record_unsupported_baseline
from edi.application.state import open_state
from edi.domain.canonical import seal
from edi.evaluation.qualify import assess_vault, record_phase_gate
from edi.evaluation.readiness import ReadinessStatus
from edi.evaluation.revision import load_revision, revision_digest
from edi.security.qualification import Binding, Qualification, verify_report
from edi.skills.bundle import validate_package
from tests.unit.skill_samples import load_members, offline_image, pack

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--qualification",
        type=Path,
        required=True,
        help="Directory with report.json, binding.json, and traces",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path.home() / ".local/share/edi-evaluator",
    )
    parser.add_argument("--manual-digest", required=True)
    args = parser.parse_args()
    vault: Path = args.vault.resolve()
    source: Path = args.qualification.resolve()
    report = Qualification.model_validate_json(
        (source / "report.json").read_text(encoding="utf-8")
    )
    binding = Binding.model_validate_json(
        (source / "binding.json").read_text(encoding="utf-8")
    )
    traces = {
        check.trace: (source / check.trace).read_bytes()
        for check in report.checks.values()
    }
    if not verify_report(report, binding, traces):
        raise SystemExit("qualification is not verified")
    dest = vault / "qualification"
    if source == dest:
        raise SystemExit("qualification source must stay outside the vault copy")
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)

    created = json.loads((vault / "revision.json").read_text(encoding="utf-8"))
    created_at = created["created_at"]
    image = binding.image_digest.removeprefix("sha256:")
    record = load_revision(
        vault / "corpus",
        ROOT,
        image_digest=image,
        policy_digest=binding.policy_digest,
        created_at=created_at,
    )
    (vault / "revision.json").write_text(
        json.dumps(
            {
                "created_at": created_at,
                "revision_digest": revision_digest(record),
                "image_digest": image,
                "policy_digest": binding.policy_digest,
            }
        ),
        encoding="utf-8",
    )

    now = datetime.now(UTC)
    state = open_state(
        vault / "baseline-state",
        vault / "baseline-config",
        ROOT / "migrations",
        now=now,
    )
    package = validate_package(pack(load_members()), offline_image())
    record_unsupported_baseline(
        state,
        record=record,
        image_digest=image,
        purpose=package.contract.manifest.purpose,
        input_schema_digest=package.contract.input_schema_digest,
        output_schema_digest=package.contract.output_schema_digest,
        vault=vault,
        now=now,
    )
    state.close()

    readiness = assess_vault(vault, ROOT)
    note = record_phase_gate(vault, ROOT, args.manual_digest)
    print(note, end="")
    print(f"status={readiness.status.value}")
    if readiness.status is not ReadinessStatus.ready:
        print("reasons=" + ",".join(readiness.reasons), file=sys.stderr)
        return 1
    smoke = json.loads((vault / "provider-smoke.json").read_text(encoding="utf-8"))
    print("provider_digest=" + seal(smoke)[1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
