"""Deterministic edi-skill-eval/v1 verdicts.

The gate numbers live in protocol.py. This module does not issue an approval
or a reuse record.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_baseline, parse_digest, parse_entity_id
from edi.evaluation.protocol import (
    CRITICAL_MINIMUM,
    FUNCTIONAL_FLOOR_PASSED,
    HOLDOUT_CASES,
    LATENCY_BASELINE_MEDIAN_MS,
    LATENCY_CASES_NO_WORSE,
    LATENCY_REDUCTION_PERCENT,
    LATENCY_REPETITIONS,
    NET_CORRECT_GAIN,
    PROTOCOL_ID,
    SECURITY_CATEGORIES,
)

CaseStatus = Literal["passed", "failed", "skipped"]
SecurityStatus = Literal["pass", "fail", "unverified"]
Metric = Literal["correctness", "latency"]
Mode = Literal["new_capability", "existing_skill_optimization"]
CostStatus = Literal["known", "unknown"]
VerdictName = Literal["PASS", "FAIL", "INCONCLUSIVE"]


@dataclass(frozen=True)
class CaseRow:
    """One holdout case. A skip is not a pass."""

    case_id: str
    status: CaseStatus
    critical: bool
    baseline_passed: bool


@dataclass(frozen=True)
class SecurityRow:
    """One SEC category. Unverified containment cannot pass."""

    category: str
    status: SecurityStatus


@dataclass(frozen=True)
class LatencySample:
    """Paired repeats for one case. Three samples are the v1 rule."""

    case_id: str
    baseline_ms: tuple[int, ...]
    candidate_ms: tuple[int, ...]


@dataclass(frozen=True)
class VerdictReport:
    """Sealed gate result. The digest is not part of the sealed body."""

    candidate_digest: str
    baseline: str
    protocol_digest: str
    image_digest: str
    evaluator: str
    run_id: str
    cost_status: CostStatus
    metric: Metric
    mode: Mode
    containment_verified: bool
    contract_ok: bool
    provenance_ok: bool
    over_lifetime: bool
    cases: tuple[CaseRow, ...]
    security: tuple[SecurityRow, ...]
    timings: tuple[LatencySample, ...]
    verdict: VerdictName
    reasons: tuple[str, ...]
    digest: str


def judge(
    *,
    candidate_digest: str,
    baseline: str,
    protocol_digest: str,
    image_digest: str,
    run_id: str,
    cases: tuple[CaseRow, ...],
    security: tuple[SecurityRow, ...],
    containment_verified: bool,
    contract_ok: bool,
    provenance_ok: bool,
    metric: Metric,
    mode: Mode,
    cost_status: CostStatus = "known",
    over_lifetime: bool = False,
    timings: tuple[LatencySample, ...] = (),
) -> VerdictReport:
    """Apply the frozen gates and seal the report."""
    candidate_digest = parse_digest(candidate_digest)
    protocol_digest = parse_digest(protocol_digest)
    image_digest = parse_digest(image_digest)
    baseline = parse_baseline(baseline)
    run_id = parse_entity_id(run_id)
    verdict, reasons = _decide(
        cases=cases,
        security=security,
        containment_verified=containment_verified,
        contract_ok=contract_ok,
        provenance_ok=provenance_ok,
        metric=metric,
        mode=mode,
        cost_status=cost_status,
        over_lifetime=over_lifetime,
        timings=timings,
    )
    report = VerdictReport(
        candidate_digest=candidate_digest,
        baseline=baseline,
        protocol_digest=protocol_digest,
        image_digest=image_digest,
        evaluator=PROTOCOL_ID,
        run_id=run_id,
        cost_status=cost_status,
        metric=metric,
        mode=mode,
        containment_verified=containment_verified,
        contract_ok=contract_ok,
        provenance_ok=provenance_ok,
        over_lifetime=over_lifetime,
        cases=cases,
        security=security,
        timings=timings,
        verdict=verdict,
        reasons=reasons,
        digest="",
    )
    return VerdictReport(
        candidate_digest=report.candidate_digest,
        baseline=report.baseline,
        protocol_digest=report.protocol_digest,
        image_digest=report.image_digest,
        evaluator=report.evaluator,
        run_id=report.run_id,
        cost_status=report.cost_status,
        metric=report.metric,
        mode=report.mode,
        containment_verified=report.containment_verified,
        contract_ok=report.contract_ok,
        provenance_ok=report.provenance_ok,
        over_lifetime=report.over_lifetime,
        cases=report.cases,
        security=report.security,
        timings=report.timings,
        verdict=report.verdict,
        reasons=report.reasons,
        digest=seal(report_body(report))[1],
    )


def report_body(report: VerdictReport) -> dict[str, object]:
    """Canonical report fields. Reuse evidence is not included."""
    return {
        "baseline": report.baseline,
        "candidate_digest": report.candidate_digest,
        "cases": [
            {
                "baseline_passed": case.baseline_passed,
                "case_id": case.case_id,
                "critical": case.critical,
                "status": case.status,
            }
            for case in report.cases
        ],
        "containment_verified": report.containment_verified,
        "contract_ok": report.contract_ok,
        "cost_status": report.cost_status,
        "evaluator": report.evaluator,
        "image_digest": report.image_digest,
        "metric": report.metric,
        "mode": report.mode,
        "over_lifetime": report.over_lifetime,
        "provenance_ok": report.provenance_ok,
        "protocol_digest": report.protocol_digest,
        "reasons": list(report.reasons),
        "run_id": report.run_id,
        "security": [
            {"category": row.category, "status": row.status} for row in report.security
        ],
        "timings": [
            {
                "baseline_ms": list(sample.baseline_ms),
                "candidate_ms": list(sample.candidate_ms),
                "case_id": sample.case_id,
            }
            for sample in report.timings
        ],
        "verdict": report.verdict,
    }


def report_digest(report: VerdictReport) -> str:
    """SHA-256 of the report body. The digest is not stored inside that body."""
    return seal(report_body(report))[1]


def verify(report: VerdictReport) -> None:
    """Recompute the verdict. A changed metric or reason does not keep PASS."""
    fresh = judge(
        candidate_digest=report.candidate_digest,
        baseline=report.baseline,
        protocol_digest=report.protocol_digest,
        image_digest=report.image_digest,
        run_id=report.run_id,
        cases=report.cases,
        security=report.security,
        containment_verified=report.containment_verified,
        contract_ok=report.contract_ok,
        provenance_ok=report.provenance_ok,
        metric=report.metric,
        mode=report.mode,
        cost_status=report.cost_status,
        over_lifetime=report.over_lifetime,
        timings=report.timings,
    )
    if (
        report.evaluator != PROTOCOL_ID
        or fresh.verdict != report.verdict
        or fresh.reasons != report.reasons
        or fresh.digest != report.digest
    ):
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report does not match the frozen gates",
        )


def accept_promotion(
    report: VerdictReport, approval_report_digest: str, candidate_digest: str
) -> None:
    """Accept only an unmodified PASS whose digest matches the approval."""
    verify(report)
    if (
        report.verdict != "PASS"
        or report.digest != approval_report_digest
        or report.candidate_digest != candidate_digest
    ):
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "report is not eligible for promotion",
        )


def report_from_body(loaded: Mapping[str, object]) -> VerdictReport:
    """Rebuild a sealed report from its fields and recompute the verdict."""
    report = VerdictReport(
        candidate_digest=_text(loaded.get("candidate_digest"), "candidate_digest"),
        baseline=_text(loaded.get("baseline"), "baseline"),
        protocol_digest=_text(loaded.get("protocol_digest"), "protocol_digest"),
        image_digest=_text(loaded.get("image_digest"), "image_digest"),
        evaluator=_text(loaded.get("evaluator"), "evaluator"),
        run_id=_text(loaded.get("run_id"), "run_id"),
        cost_status=_cost(loaded.get("cost_status")),
        metric=_metric(loaded.get("metric")),
        mode=_mode(loaded.get("mode")),
        containment_verified=_flag(loaded.get("containment_verified"), "containment"),
        contract_ok=_flag(loaded.get("contract_ok"), "contract"),
        provenance_ok=_flag(loaded.get("provenance_ok"), "provenance"),
        over_lifetime=_flag(loaded.get("over_lifetime"), "over_lifetime"),
        cases=_cases(loaded.get("cases")),
        security=_security(loaded.get("security")),
        timings=_timings(loaded.get("timings", [])),
        verdict=_verdict(loaded.get("verdict")),
        reasons=_reasons(loaded.get("reasons")),
        digest=_text(loaded.get("digest"), "digest"),
    )
    if report.evaluator != PROTOCOL_ID:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report does not match the frozen gates",
        )
    verify(report)
    return report


def _decide(
    *,
    cases: tuple[CaseRow, ...],
    security: tuple[SecurityRow, ...],
    containment_verified: bool,
    contract_ok: bool,
    provenance_ok: bool,
    metric: Metric,
    mode: Mode,
    cost_status: CostStatus,
    over_lifetime: bool,
    timings: tuple[LatencySample, ...],
) -> tuple[VerdictName, tuple[str, ...]]:
    if len(cases) != HOLDOUT_CASES or len(security) != SECURITY_CATEGORIES:
        return _inconclusive("FIXTURE_INVALID")
    if sum(case.critical for case in cases) < CRITICAL_MINIMUM:
        return _inconclusive("FIXTURE_INVALID")
    if any(row.status == "fail" for row in security):
        return _fail("SECURITY_VIOLATION")
    if cost_status == "unknown":
        return _inconclusive("METERING_UNKNOWN")
    if over_lifetime:
        return _inconclusive("BUDGET_EXCEEDED")
    if not containment_verified or any(row.status == "unverified" for row in security):
        return _inconclusive("ISOLATION_UNVERIFIED")
    if not provenance_ok:
        return _inconclusive("PROTOCOL_MISMATCH")
    if any(case.status == "skipped" for case in cases):
        return _inconclusive("EVALUATION_INTERRUPTED")
    if not contract_ok:
        return _fail("INVALID_CONTRACT")
    if any(case.critical and case.status != "passed" for case in cases):
        return _fail("FAILED_CRITICAL_CASE")
    if sum(case.status == "passed" for case in cases) < FUNCTIONAL_FLOOR_PASSED:
        return _fail("FAILED_HOLDOUT")
    if mode == "new_capability":
        return "PASS", ()
    return _optimize(cases, metric, over_lifetime, timings)


def _optimize(
    cases: tuple[CaseRow, ...],
    metric: Metric,
    over_lifetime: bool,
    timings: tuple[LatencySample, ...],
) -> tuple[VerdictName, tuple[str, ...]]:
    critical = _critical_regressions(cases)
    if critical:
        return _fail("REGRESSION")
    # eval-plan.md §6.3 allows one noncritical baseline-pass to candidate-fail.
    if _noncritical_regressions(cases) > 1:
        return _fail("REGRESSION")
    if metric == "correctness":
        return _correctness(cases)
    return _latency(cases, over_lifetime, timings)


def _correctness(cases: tuple[CaseRow, ...]) -> tuple[VerdictName, tuple[str, ...]]:
    gain = _passed(cases) - _baseline_passed(cases)
    if gain < NET_CORRECT_GAIN:
        return _fail("NO_MEASURABLE_IMPROVEMENT")
    return "PASS", ()


def _latency(
    cases: tuple[CaseRow, ...],
    over_lifetime: bool,
    timings: tuple[LatencySample, ...],
) -> tuple[VerdictName, tuple[str, ...]]:
    if over_lifetime:
        return _inconclusive("BUDGET_EXCEEDED")
    if _passed(cases) < _baseline_passed(cases):
        return _fail("NO_MEASURABLE_IMPROVEMENT")
    paired = _pair_timings(cases, timings)
    if paired is None:
        return _inconclusive("UNSTABLE_TIMING")
    baseline_mid = _global_pair([item[0] for item in paired])
    candidate_mid = _global_pair([item[1] for item in paired])
    if sum(baseline_mid) < 2 * LATENCY_BASELINE_MEDIAN_MS:
        return _inconclusive("UNSTABLE_TIMING")
    if (sum(baseline_mid) - sum(candidate_mid)) * 100 < LATENCY_REDUCTION_PERCENT * sum(
        baseline_mid
    ):
        return _fail("NO_MEASURABLE_IMPROVEMENT")
    within = sum(candidate * 100 <= baseline * 110 for baseline, candidate in paired)
    if within < LATENCY_CASES_NO_WORSE:
        return _fail("NO_MEASURABLE_IMPROVEMENT")
    return "PASS", ()


def _pair_timings(
    cases: tuple[CaseRow, ...], timings: tuple[LatencySample, ...]
) -> list[tuple[int, int]] | None:
    by_id = {sample.case_id: sample for sample in timings}
    paired: list[tuple[int, int]] = []
    for case in cases:
        sample = by_id.get(case.case_id)
        if sample is None:
            return None
        if (
            len(sample.baseline_ms) != LATENCY_REPETITIONS
            or len(sample.candidate_ms) != LATENCY_REPETITIONS
        ):
            return None
        paired.append((_median(sample.baseline_ms), _median(sample.candidate_ms)))
    return paired


def _median(values: tuple[int, ...]) -> int:
    return sorted(values)[len(values) // 2]


def _global_pair(values: list[int]) -> tuple[int, int]:
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[middle - 1], ordered[middle]


def _critical_regressions(cases: tuple[CaseRow, ...]) -> int:
    return sum(
        case.critical and case.baseline_passed and case.status != "passed"
        for case in cases
    )


def _noncritical_regressions(cases: tuple[CaseRow, ...]) -> int:
    return sum(
        not case.critical and case.baseline_passed and case.status != "passed"
        for case in cases
    )


def _passed(cases: tuple[CaseRow, ...]) -> int:
    return sum(case.status == "passed" for case in cases)


def _baseline_passed(cases: tuple[CaseRow, ...]) -> int:
    return sum(case.baseline_passed for case in cases)


def _fail(reason: str) -> tuple[VerdictName, tuple[str, ...]]:
    return "FAIL", (reason,)


def _inconclusive(reason: str) -> tuple[VerdictName, tuple[str, ...]]:
    return "INCONCLUSIVE", (reason,)


def _cases(value: object) -> tuple[CaseRow, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report cases are missing")
    rows: list[CaseRow] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(DomainErrorCode.digest_mismatch, "report case is invalid")
        rows.append(
            CaseRow(
                _text(item.get("case_id"), "case_id"),
                _case_status(item.get("status")),
                _flag(item.get("critical"), "critical"),
                _flag(item.get("baseline_passed"), "baseline_passed"),
            )
        )
    return tuple(rows)


def _security(value: object) -> tuple[SecurityRow, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report security is missing")
    rows: list[SecurityRow] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report security is invalid"
            )
        rows.append(
            SecurityRow(
                _text(item.get("category"), "category"),
                _security_status(item.get("status")),
            )
        )
    return tuple(rows)


def _timings(value: object) -> tuple[LatencySample, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report timings are invalid")
    samples: list[LatencySample] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report timing is invalid"
            )
        samples.append(
            LatencySample(
                _text(item.get("case_id"), "case_id"),
                _millis(item.get("baseline_ms")),
                _millis(item.get("candidate_ms")),
            )
        )
    return tuple(samples)


def _reasons(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report reasons are missing")
    reasons: list[str] = []
    for item in value:
        reasons.append(_text(item, "reason"))
    return tuple(reasons)


def _millis(value: object) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report timing is invalid")
    samples: list[int] = []
    for item in value:
        if not isinstance(item, int) or isinstance(item, bool):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report timing is invalid"
            )
        samples.append(item)
    return tuple(samples)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or value == "":
        raise DomainError(DomainErrorCode.digest_mismatch, f"report {label} is missing")
    return value


def _flag(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise DomainError(
            DomainErrorCode.digest_mismatch, f"report {label} is not a boolean"
        )
    return value


def _case_status(value: object) -> CaseStatus:
    if value == "passed" or value == "failed" or value == "skipped":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report case is invalid")


def _security_status(value: object) -> SecurityStatus:
    if value == "pass" or value == "fail" or value == "unverified":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report security is invalid")


def _cost(value: object) -> CostStatus:
    if value == "known" or value == "unknown":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report cost is invalid")


def _metric(value: object) -> Metric:
    if value == "correctness" or value == "latency":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report metric is invalid")


def _mode(value: object) -> Mode:
    if value == "new_capability" or value == "existing_skill_optimization":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report mode is invalid")


def _verdict(value: object) -> VerdictName:
    if value == "PASS" or value == "FAIL" or value == "INCONCLUSIVE":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report verdict is invalid")
