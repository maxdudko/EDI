#!/usr/bin/env python3
"""Write offline readiness receipts outside the repository.

provider-smoke.json is not written here. It comes from spikes/p0-07/probe.py
--vault after a structured_ok classification. This script does not call a
provider and does not authorize an official evaluation.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from pathlib import Path

from edi.application.paths import migration_dir, write_private
from edi.application.readiness_receipts import write_controller_receipts
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from tests.unit.skill_samples import load_members

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path.home() / ".local/share/edi-evaluator",
    )
    args = parser.parse_args()
    try:
        receipts = write_controller_receipts(
            args.vault.resolve(),
            ROOT,
            load_members(),
            migration_dir(),
            datetime.now(UTC),
        )
    except DomainError as exc:
        raise SystemExit(str(exc)) from exc
    revision = args.vault.resolve() / "revision.json"
    if not revision.exists():
        write_private(
            revision,
            canonical_bytes({"created_at": datetime.now(UTC).isoformat()}),
        )
    print(f"approval_digest={receipts.approval_digest}")
    print(f"rollback_digest={receipts.rollback_digest}")
    print("promotion=refused")
    print("quotas=BUDGET_EXCEEDED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
