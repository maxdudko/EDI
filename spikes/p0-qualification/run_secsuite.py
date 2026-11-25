#!/usr/bin/env python3
"""Run SEC-01..SEC-10 against a QUALIFIED report and write a vault receipt."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from edi.domain.canonical import seal
from edi.security.qualification import Binding, Qualification, verify_report
from edi.security.secsuite import environment_report, environment_status

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path.home() / ".local/share/edi-evaluator",
    )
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
    probe = args.vault / "sec-probe"
    probe.mkdir(parents=True, exist_ok=True)
    suite = environment_report(
        probe,
        image_digest=binding.image_digest.removeprefix("sha256:"),
        policy_digest=binding.policy_digest,
        qualification=report,
        traces=traces,
        expected=binding,
    )
    status = environment_status(suite)
    payload = {
        "status": status,
        "image_digest": suite.image_digest,
        "policy_digest": suite.policy_digest,
        "rows": [
            {
                "sec_id": row.sec_id,
                "status": row.status,
                "reason": row.reason,
            }
            for row in suite.rows
        ],
        "residual": list(suite.residual),
    }
    out = args.vault / "secsuite.json"
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"status={status}")
    print(f"digest={seal(payload)[1]}")
    print(f"wrote={out}")
    return 0 if status == "READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
