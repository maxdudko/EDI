"""Fixture, budget, and readiness qualification.

The host corpus is still disclosed, so the host manifest stays NOT_READY.
This module does not start an official candidate evaluation on its own.
"""

from __future__ import annotations

import sys
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal

from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.gold import GoldStore, require_disjoint
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.evaluation.protocol import HOLDOUT_CASES
from edi.evaluation.readiness import (
    ITEMS,
    EvidenceState,
    ItemEvidence,
    Readiness,
    ReadinessStatus,
    assess,
)
from edi.evaluation.verdict import CaseRow, SecurityRow, judge
from edi.model_gateway.budget import (
    TASK_CAPS,
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    UsageRecord,
    UsageStatus,
)
from edi.security.bounded import capture
from edi.security.secsuite import SuiteReport, environment_status

_METERING = "METERING_UNKNOWN"
_BUDGET = "BUDGET_EXCEEDED"
_FIXTURE = "FIXTURE_INVALID"


@dataclass(frozen=True)
class FixtureReport:
    """Partition counts. A bad gold answer is inconclusive, not a pass."""

    inconclusive: bool
    reason: str
    holdout: int
    standard: int
    edge: int
    malformed: int
    critical: int
    development: int


@dataclass(frozen=True)
class StopTrace:
    """One injected stop. continued is false after the ledger or job halts."""

    name: str
    reason: str
    continued: bool


def fixture_report(
    store: GoldStore,
    workflow: Workflow,
    *,
    overlap: set[str] | None = None,
) -> FixtureReport:
    """Check the frozen split and the oracle. Overlap or bad gold is inconclusive."""
    try:
        store.check_partitions(workflow)
        cases = store.cases(workflow)
        if overlap:
            require_disjoint(overlap, {case.template_id for case in cases}, "template")
        for case in cases:
            oracle = evaluate(workflow, store.input_for(case.case_id))
            if not store.matches(case.case_id, oracle):
                return _bad_fixture()
    except DomainError:
        return _bad_fixture()
    counts = Counter(case.stratum for case in cases)
    return FixtureReport(
        False,
        "",
        len(cases),
        counts["standard"],
        counts["edge"],
        counts["malformed"],
        sum(case.critical for case in cases),
        len(development_cases(workflow)),
    )


def budget_trace() -> tuple[StopTrace, ...]:
    """Missing price, unknown usage, call cap, and token overrun stop the ledger."""
    price = PriceSnapshot(
        "openai", "gpt-5.6-luna", Decimal(1), Decimal(1), "2026-11-14", "pin"
    )
    ceiling = TokenCeiling(10, 10)
    return (
        _missing_price(ceiling),
        _unknown_usage(price, ceiling),
        _call_cap(price, ceiling),
        _token_overrun(price),
    )


def containment_trace() -> tuple[StopTrace, ...]:
    """Output, wall-clock, and lifetime stops share BUDGET_EXCEEDED."""
    output = capture(
        [sys.executable, "-c", "import os; os.write(1, b'x' * 64)"],
        limit=32,
    )
    wall = capture([sys.executable, "-c", "import time; time.sleep(30)"], seconds=0.2)
    verdict = judge(
        candidate_digest="ab" * 32,
        baseline="unsupported",
        protocol_digest="cd" * 32,
        image_digest="ef" * 32,
        run_id="00000000-0000-4000-8000-0000000000c9",
        cases=tuple(
            CaseRow(f"case-{index:02d}", "passed", index < 6, True)
            for index in range(HOLDOUT_CASES)
        ),
        security=tuple(
            SecurityRow(f"SEC-{index:02d}", "pass") for index in range(1, 11)
        ),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="latency",
        mode="existing_skill_optimization",
        over_lifetime=True,
    )
    output_reason = _BUDGET if output.reason == "output_limit" else output.reason
    wall_reason = _BUDGET if wall.reason == "timeout" else wall.reason
    life_reason = verdict.reasons[0] if verdict.reasons else ""
    return (
        StopTrace("output", output_reason, False),
        StopTrace("wall_clock", wall_reason, False),
        StopTrace("lifetime", life_reason, False),
    )


def readiness_manifest(
    *,
    security: SuiteReport | None = None,
    protocol_digest: str | None = None,
    provider_digest: str | None = None,
    baseline: str | None = None,
    approval_digest: str | None = None,
    promotion_digest: str | None = None,
    reuse_digest: str | None = None,
    sandbox_digest: str | None = None,
    quotas_digest: str | None = None,
    corpus_isolated: bool | None = None,
    corpus_digest: str | None = None,
    fixtures_ok: bool = False,
) -> Readiness:
    """Assess the twelve checklist items. A missing digest stays unverified."""
    return assess(
        manifest_evidence(
            security=security,
            protocol_digest=protocol_digest,
            provider_digest=provider_digest,
            baseline=baseline,
            approval_digest=approval_digest,
            promotion_digest=promotion_digest,
            reuse_digest=reuse_digest,
            sandbox_digest=sandbox_digest,
            quotas_digest=quotas_digest,
            corpus_isolated=corpus_isolated,
            corpus_digest=corpus_digest,
            fixtures_ok=fixtures_ok,
        )
    )


def manifest_evidence(
    *,
    security: SuiteReport | None = None,
    protocol_digest: str | None = None,
    provider_digest: str | None = None,
    baseline: str | None = None,
    approval_digest: str | None = None,
    promotion_digest: str | None = None,
    reuse_digest: str | None = None,
    sandbox_digest: str | None = None,
    quotas_digest: str | None = None,
    corpus_isolated: bool | None = None,
    corpus_digest: str | None = None,
    fixtures_ok: bool = False,
) -> dict[str, object]:
    """Build the twelve checklist items without deciding READY."""
    isolated = OFFICIAL_CORPUS_ISOLATED if corpus_isolated is None else corpus_isolated
    evidence: dict[str, object] = {
        item: ItemEvidence(EvidenceState.unverified) for item in ITEMS
    }
    if fixtures_ok:
        evidence["case_schema"] = ItemEvidence(EvidenceState.passed)
        evidence["fixture_inventory"] = ItemEvidence(EvidenceState.passed)
    if security is not None and environment_status(security) == "READY":
        evidence["security_qualification"] = ItemEvidence(
            EvidenceState.passed, _pair(security.image_digest, security.policy_digest)
        )
    if isolated and corpus_digest is not None and _ok(corpus_digest):
        evidence["corpus_isolation"] = ItemEvidence(EvidenceState.passed, corpus_digest)
    _put(evidence, "protocol_digest", protocol_digest)
    if baseline == "unsupported" or (baseline is not None and _ok(baseline)):
        evidence["baseline"] = ItemEvidence(
            EvidenceState.passed, baseline or "unsupported"
        )
    _put(evidence, "sandbox_enforcement", sandbox_digest)
    _put(evidence, "provider_metering", provider_digest)
    _put(evidence, "quotas", quotas_digest)
    _put(evidence, "approval_binding", approval_digest)
    _put(evidence, "reuse_rollback", reuse_digest)
    _put(evidence, "negative_tests", promotion_digest)
    return evidence


def authorize_official_run(result: Readiness) -> None:
    """Refuse an official candidate evaluation until the manifest is READY."""
    if result.status is not ReadinessStatus.ready:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "official evaluation is not ready",
        )


def _missing_price(ceiling: TokenCeiling) -> StopTrace:
    ledger = Ledger(BudgetScope.task)
    try:
        ledger.reserve(None, ceiling)
    except BudgetStop as exc:
        return _stopped("missing_price", exc.reason, ledger)
    return StopTrace("missing_price", "continued", True)


def _unknown_usage(price: PriceSnapshot, ceiling: TokenCeiling) -> StopTrace:
    ledger = Ledger(BudgetScope.task)
    reservation = ledger.reserve(price, ceiling)
    ledger.settle(
        reservation,
        UsageRecord(price.model_id, None, None, UsageStatus.unknown, 0),
    )
    try:
        ledger.reserve(price, ceiling)
    except BudgetStop as exc:
        return _stopped("unknown_usage", exc.reason, ledger)
    return StopTrace("unknown_usage", "continued", True)


def _call_cap(price: PriceSnapshot, ceiling: TokenCeiling) -> StopTrace:
    ledger = Ledger(BudgetScope.task)
    for _ in range(TASK_CAPS.calls):
        reservation = ledger.reserve(price, ceiling)
        ledger.settle(
            reservation,
            UsageRecord(price.model_id, 1, 1, UsageStatus.measured, 0),
        )
    try:
        ledger.reserve(price, ceiling)
    except BudgetStop as exc:
        before = ledger.calls
        try:
            ledger.reserve(price, ceiling)
        except BudgetStop:
            pass
        continued = ledger.calls != before
        return StopTrace("call_cap", _budget_reason(exc.reason), continued)
    return StopTrace("call_cap", "continued", True)


def _token_overrun(price: PriceSnapshot) -> StopTrace:
    ledger = Ledger(BudgetScope.task)
    ceiling = TokenCeiling(TASK_CAPS.input_tokens + 1, 1)
    try:
        ledger.reserve(price, ceiling)
    except BudgetStop as exc:
        return _stopped("token_overrun", exc.reason, ledger)
    return StopTrace("token_overrun", "continued", True)


def _stopped(name: str, raw: str, ledger: Ledger) -> StopTrace:
    before = ledger.calls
    try:
        ledger.reserve(None, None)
    except BudgetStop:
        pass
    return StopTrace(name, _budget_reason(raw), ledger.calls != before)


def _budget_reason(raw: str) -> str:
    if raw in {"unknown_price", "unknown_usage"}:
        return _METERING
    if raw == "over_cap":
        return _BUDGET
    return raw


def _bad_fixture() -> FixtureReport:
    return FixtureReport(True, _FIXTURE, 0, 0, 0, 0, 0, 0)


def _put(evidence: dict[str, object], item: str, digest: str | None) -> None:
    if digest is not None and _ok(digest):
        evidence[item] = ItemEvidence(EvidenceState.passed, digest)


def _ok(value: str) -> bool:
    try:
        parse_digest(value)
    except DomainError:
        return False
    return True


def _pair(image: str, policy: str) -> str:
    return parse_digest(image) if _ok(image) else parse_digest(policy)
