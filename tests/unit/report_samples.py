"""Record a report through the evaluator service instead of raw status SQL."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from edi.application.reports import (
    RecordedReport,
    ReportContext,
    record_evaluation,
    request_promotion,
)
from edi.application.state import TrustedState
from edi.evaluation.verdict import VerdictReport

FIXTURES = "fe" * 32


def context(now: datetime) -> ReportContext:
    return ReportContext(
        started_at=now,
        finished_at=now,
        fixture_inventory_digest=FIXTURES,
        qualification_ref="synthetic",
        limitations=("in-repo corpus",),
    )


def evaluated(
    state: TrustedState,
    store: Path,
    skill_id: str,
    version_id: str,
    report: VerdictReport,
    now: datetime,
) -> RecordedReport:
    return record_evaluation(
        state,
        store,
        skill_id=skill_id,
        version_id=version_id,
        report=report,
        context=context(now),
        now=now,
    )


def awaiting(
    state: TrustedState,
    store: Path,
    skill_id: str,
    version_id: str,
    report: VerdictReport,
    now: datetime,
) -> RecordedReport:
    recorded = evaluated(state, store, skill_id, version_id, report, now)
    request_promotion(
        state, version_id=version_id, report_digest=report.digest, now=now
    )
    return recorded
