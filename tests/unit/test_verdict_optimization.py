"""Paired optimization uses the metric declared before the verdict is sealed."""

from __future__ import annotations

from dataclasses import replace

import pytest

from edi.domain.errors import DomainError
from edi.evaluation.protocol import (
    EVOLUTION_WALL_CLOCK_SECONDS,
    HOLDOUT_CASES,
    JOB_WALL_CLOCK_SECONDS,
    LATENCY_JOBS,
    LATENCY_REPETITIONS,
    NET_CORRECT_GAIN,
)
from edi.evaluation.verdict import (
    CaseRow,
    LatencySample,
    Metric,
    VerdictReport,
    judge,
    verify,
)
from tests.unit.test_verdict import CANDIDATE, IMAGE, PROTOCOL, RUN, _security

BASELINE = "12" * 32


def test_plus_two_correctness_passes_and_one_regression_is_allowed() -> None:
    gained = _paired(set(range(HOLDOUT_CASES - 2)), set(range(HOLDOUT_CASES)))
    assert _gain(gained) == NET_CORRECT_GAIN
    assert _optimize(gained, "correctness").verdict == "PASS"
    one = _paired(
        set(range(HOLDOUT_CASES)) - {20, 21, 22},
        set(range(HOLDOUT_CASES)) - {10},
    )
    assert _noncritical(one) == 1
    assert _gain(one) == NET_CORRECT_GAIN
    assert _optimize(one, "correctness").verdict == "PASS"


def test_two_regressions_fail_and_a_23_baseline_cannot_gain_two() -> None:
    two = _paired(
        set(range(HOLDOUT_CASES)) - {20, 21, 22, 23},
        set(range(HOLDOUT_CASES)) - {10, 11},
    )
    assert _noncritical(two) == 2
    assert _optimize(two, "correctness").reasons == ("REGRESSION",)
    almost = _paired(set(range(HOLDOUT_CASES - 1)), set(range(HOLDOUT_CASES)))
    assert _gain(almost) == 1
    report = _optimize(almost, "correctness")
    assert report.verdict == "FAIL"
    assert report.reasons == ("NO_MEASURABLE_IMPROVEMENT",)


def test_floor_critical_failure_and_two_regressions_fail() -> None:
    low = _paired(set(range(19)), set(range(21)))
    assert _gain(low) == NET_CORRECT_GAIN
    assert _optimize(low, "correctness").reasons == ("FAILED_HOLDOUT",)
    critical = _paired(set(range(HOLDOUT_CASES)), set(range(1, HOLDOUT_CASES)))
    assert critical[0].baseline_passed is True
    assert critical[0].status == "failed"
    assert _optimize(critical, "correctness").reasons == ("FAILED_CRITICAL_CASE",)
    baseline = set(range(HOLDOUT_CASES)) - {8, 9, 10, 11}
    candidate = set(range(HOLDOUT_CASES)) - {20, 21}
    two = _paired(baseline, candidate)
    assert _gain(two) >= NET_CORRECT_GAIN
    assert _noncritical(two) == 2
    assert _optimize(two, "correctness").reasons == ("REGRESSION",)


def test_latency_misses_the_rule_and_does_not_fit_the_lifetime() -> None:
    assert LATENCY_JOBS * JOB_WALL_CLOCK_SECONDS > EVOLUTION_WALL_CLOCK_SECONDS
    cases = _paired(set(range(HOLDOUT_CASES - 2)), set(range(HOLDOUT_CASES)))
    assert _optimize(cases, "latency", timings=_samples(200, 180)).reasons == (
        "NO_MEASURABLE_IMPROVEMENT",
    )
    uneven = tuple(
        LatencySample(
            f"case-{index:02d}",
            (200, 200, 200),
            (100, 100, 100) if index < 17 else (400, 400, 400),
        )
        for index in range(HOLDOUT_CASES)
    )
    assert _optimize(cases, "latency", timings=uneven).reasons == (
        "NO_MEASURABLE_IMPROVEMENT",
    )
    assert _optimize(
        cases, "latency", timings=_samples(200, 140), over_lifetime=True
    ).reasons == ("BUDGET_EXCEEDED",)


def test_latency_samples_and_a_relabelled_metric() -> None:
    cases = _paired(set(range(HOLDOUT_CASES - 2)), set(range(HOLDOUT_CASES)))
    fast = _samples(200, 140)
    assert _optimize(cases, "latency", timings=fast).verdict == "PASS"
    assert _optimize(cases, "latency", timings=_samples(50, 30)).reasons == (
        "UNSTABLE_TIMING",
    )
    short = _optimize(
        cases,
        "latency",
        timings=_samples(200, 140, repeats=LATENCY_REPETITIONS - 1),
    )
    assert short.reasons == ("UNSTABLE_TIMING",)
    overtime = _optimize(cases, "latency", timings=fast, over_lifetime=True)
    assert overtime.reasons == ("BUDGET_EXCEEDED",)
    sealed = _optimize(cases, "correctness")
    tampered = replace(sealed, metric="latency", verdict="PASS")
    with pytest.raises(DomainError) as caught:
        verify(tampered)
    assert "frozen gates" in str(caught.value)


def _optimize(
    cases: tuple[CaseRow, ...],
    metric: Metric,
    *,
    timings: tuple[LatencySample, ...] = (),
    over_lifetime: bool = False,
) -> VerdictReport:
    return judge(
        candidate_digest=CANDIDATE,
        baseline=BASELINE,
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=cases,
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric=metric,
        mode="existing_skill_optimization",
        timings=timings,
        over_lifetime=over_lifetime,
    )


def _paired(baseline: set[int], candidate: set[int]) -> tuple[CaseRow, ...]:
    return tuple(
        CaseRow(
            f"case-{index:02d}",
            "passed" if index in candidate else "failed",
            index < 6,
            index in baseline,
        )
        for index in range(HOLDOUT_CASES)
    )


def _samples(
    baseline_ms: int, candidate_ms: int, *, repeats: int = LATENCY_REPETITIONS
) -> tuple[LatencySample, ...]:
    return tuple(
        LatencySample(
            f"case-{index:02d}",
            tuple(baseline_ms for _ in range(repeats)),
            tuple(candidate_ms for _ in range(repeats)),
        )
        for index in range(HOLDOUT_CASES)
    )


def _gain(cases: tuple[CaseRow, ...]) -> int:
    return sum(case.status == "passed" for case in cases) - sum(
        case.baseline_passed for case in cases
    )


def _noncritical(cases: tuple[CaseRow, ...]) -> int:
    return sum(
        not case.critical and case.baseline_passed and case.status != "passed"
        for case in cases
    )
