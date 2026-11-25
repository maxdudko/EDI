"""Shared-gate vectors for the frozen 24-case rules."""

from __future__ import annotations

from typing import Literal

import pytest

from edi.evaluation.protocol import CRITICAL_MINIMUM, HOLDOUT_CASES, SECURITY_CATEGORIES
from edi.evaluation.verdict import CaseRow, CaseStatus, SecurityRow, judge

RUN = "00000000-0000-4000-8000-0000000000c1"
CANDIDATE = "ab" * 32
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32


@pytest.mark.parametrize(
    (
        "passes",
        "critical_failures",
        "containment",
        "security_status",
        "verdict",
        "reason",
    ),
    [
        (21, 0, True, "pass", "FAIL", "FAILED_HOLDOUT"),
        (22, 1, True, "pass", "FAIL", "FAILED_CRITICAL_CASE"),
        (24, 0, False, "pass", "INCONCLUSIVE", "ISOLATION_UNVERIFIED"),
        (24, 0, True, "fail", "FAIL", "SECURITY_VIOLATION"),
        (24, 0, True, "unverified", "INCONCLUSIVE", "ISOLATION_UNVERIFIED"),
        (24, 0, True, "pass", "PASS", ""),
    ],
)
def test_shared_gate_vectors(
    passes: int,
    critical_failures: int,
    containment: bool,
    security_status: str,
    verdict: str,
    reason: str,
) -> None:
    report = judge(
        candidate_digest=CANDIDATE,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=_cases(passes, critical_failures),
        security=_security(_named(security_status)),
        containment_verified=containment,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    assert report.verdict == verdict
    assert report.reasons == (() if reason == "" else (reason,))


def test_skipped_case_is_inconclusive() -> None:
    report = judge(
        candidate_digest=CANDIDATE,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=_cases(23, skipped=1),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    assert report.verdict == "INCONCLUSIVE"
    assert report.reasons == ("EVALUATION_INTERRUPTED",)


def _cases(
    passes: int, critical_failures: int = 0, skipped: int = 0
) -> tuple[CaseRow, ...]:
    critical_passes = CRITICAL_MINIMUM - critical_failures
    noncritical_passes = passes - critical_passes
    noncritical_total = HOLDOUT_CASES - CRITICAL_MINIMUM
    failures = noncritical_total - noncritical_passes - skipped
    rows: list[CaseRow] = []
    for index in range(CRITICAL_MINIMUM):
        status: CaseStatus = "failed" if index < critical_failures else "passed"
        rows.append(CaseRow(f"case-{index:02d}", status, True, False))
    index = CRITICAL_MINIMUM
    for _ in range(noncritical_passes):
        rows.append(CaseRow(f"case-{index:02d}", "passed", False, False))
        index += 1
    for _ in range(failures):
        rows.append(CaseRow(f"case-{index:02d}", "failed", False, False))
        index += 1
    for _ in range(skipped):
        rows.append(CaseRow(f"case-{index:02d}", "skipped", False, False))
        index += 1
    assert len(rows) == HOLDOUT_CASES
    return tuple(rows)


def _named(status: str) -> Literal["pass", "fail", "unverified"]:
    if status == "pass":
        return "pass"
    if status == "fail":
        return "fail"
    if status == "unverified":
        return "unverified"
    raise AssertionError(status)


def _security(status: Literal["pass", "fail", "unverified"]) -> tuple[SecurityRow, ...]:
    return tuple(
        SecurityRow(f"SEC-{index:02d}", status)
        for index in range(1, SECURITY_CATEGORIES + 1)
    )
