#!/usr/bin/env python3
"""Build the private W1 v2 corpus outside the repository.

The in-repository fixtures stay unofficial. This writer uses the oracle and
refuses to place the corpus inside the checkout.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from edi.evaluation.contracts import Workflow
from edi.evaluation.oracle import evaluate
from edi.evaluation.revision import inside_repository

ROOT = Path(__file__).resolve().parents[2]
STRATA = ("standard", "edge", "malformed")
SEVERITIES = ("info", "debug", "warning", "error", "info", "warning")


def main() -> int:
    target = Path(
        os.environ.get(
            "EDI_CORPUS_DIR",
            Path.home() / ".local/share/edi-evaluator/corpus",
        )
    ).resolve()
    if inside_repository(target, ROOT):
        raise SystemExit("corpus must stay outside the repository")
    if target.exists():
        raise SystemExit(f"corpus already exists: {target}")
    target.mkdir(parents=True, mode=0o700)
    os.chmod(target, 0o700)
    _partition(target / "development", "development", 12, 0)
    _partition(target / "holdout", "holdout", 24, 10_000)
    os.chmod(target, 0o700)
    print(target)
    return 0


def _partition(root: Path, partition: str, count: int, offset: int) -> None:
    root.mkdir(mode=0o700)
    cases: list[dict[str, object]] = []
    for index in range(count):
        number = f"{index + 1:02d}"
        if partition == "holdout":
            stratum = STRATA[index // 8]
            critical = index < 6
            text = _holdout_text(index, offset)
        else:
            stratum = "development"
            critical = False
            text = _development_text(index, offset)
        case_id = f"w1-v2-{partition}-{number}"
        answer = f"w1/{partition}-{number}.json"
        staged = {"schema_version": 1, "text": text}
        payload = {
            "schema_version": 1,
            "input": staged,
            "expected": evaluate(Workflow.w1, staged),
        }
        destination = root / answer
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.chmod(destination, 0o600)
        cases.append(
            {
                "case_id": case_id,
                "workflow": "w1",
                "stratum": stratum,
                "critical": critical,
                "template_id": f"v2-{partition}-{number}",
                "source_id": f"v2-{partition}-src-{number}",
                "answer_path": answer,
            }
        )
    manifest = root / "manifest.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "cases": cases}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(manifest, 0o600)
    os.chmod(root, 0o700)


def _development_text(index: int, offset: int) -> str:
    stamp = 1_900_000_000_000 + offset + index
    severity = SEVERITIES[index % len(SEVERITIES)]
    if index % 4 == 1:
        return f"NOT-A-V2-EVENT|{index}"
    if index % 4 == 2:
        return (
            f"EVT|{stamp}|{severity}|v2-dev-{index}|dev-line-{index}\n"
            f"EVT|{stamp + 1}|error|v2-dev-{index}|follow-up-{index}"
        )
    return f"EVT|{stamp}|{severity}|v2-dev-{index}|dev-line-{index}"


def _holdout_text(index: int, offset: int) -> str:
    stamp = 1_910_000_000_000 + offset + index
    severity = SEVERITIES[index % len(SEVERITIES)]
    stratum = STRATA[index // 8]
    if stratum == "malformed":
        if index % 2 == 0:
            return f"BROKEN|{stamp}|info|v2-hold|{index}"
        return f"EVT|not-a-number|{severity}|v2-hold|{index}"
    if stratum == "edge":
        return (
            f"EVT|{stamp}|{severity}|v2-hold-edge|{index}|extra-pipe\n"
            f"EVT|{stamp + 1}|debug|v2-hold-edge|edge-ok-{index}"
        )
    return f"EVT|{stamp}|{severity}|v2-hold-standard|holdout-{index}"


if __name__ == "__main__":
    sys.exit(main())
