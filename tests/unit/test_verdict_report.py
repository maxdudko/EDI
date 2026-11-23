"""The sealed report digest is what promotion checks. Reuse stays separate."""

from __future__ import annotations

import pytest

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import ReuseEvidence
from edi.evaluation.verdict import (
    VerdictReport,
    accept_promotion,
    judge,
    report_body,
    verify,
)
from tests.unit.test_verdict import CANDIDATE, IMAGE, PROTOCOL, RUN, _cases, _security


def test_mutation_changes_the_digest_and_blocks_promotion() -> None:
    report = _pass_report()
    verify(report)
    accept_promotion(report, report.digest, CANDIDATE)
    body = report_body(report)
    assert "reuse" not in body
    body["reasons"] = ["FAILED_HOLDOUT"]
    assert seal(body)[1] != report.digest
    tampered = VerdictReport(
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
        reasons=("FAILED_HOLDOUT",),
        digest=report.digest,
    )
    with pytest.raises(DomainError) as mismatch:
        verify(tampered)
    assert mismatch.value.code is DomainErrorCode.digest_mismatch
    with pytest.raises(DomainError) as blocked:
        accept_promotion(tampered, report.digest, CANDIDATE)
    assert blocked.value.code is DomainErrorCode.digest_mismatch


def test_inconclusive_is_not_a_candidate_failure() -> None:
    failed = judge(
        candidate_digest=CANDIDATE,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=_cases(21),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    withheld = judge(
        candidate_digest=CANDIDATE,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=False,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    assert failed.verdict == "FAIL"
    assert failed.reasons == ("FAILED_HOLDOUT",)
    assert withheld.verdict == "INCONCLUSIVE"
    assert withheld.reasons == ("ISOLATION_UNVERIFIED",)
    with pytest.raises(DomainError) as blocked:
        accept_promotion(withheld, withheld.digest, CANDIDATE)
    assert blocked.value.code is DomainErrorCode.ineligible_promotion
    assert not issubclass(ReuseEvidence, VerdictReport)


def _pass_report() -> VerdictReport:
    return judge(
        candidate_digest=CANDIDATE,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
