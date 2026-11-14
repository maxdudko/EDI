"""Host checklist for Evaluation Readiness.

A missing, failed, or unverified item stays NOT_READY. A nonempty string is
not evidence. This module does not grant a verdict or installation permission.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from edi.domain.errors import DomainError
from edi.domain.ids import parse_digest
from edi.security.qualification import Binding, Qualification, digest, verify_report

ITEMS = (
    "case_schema",
    "fixture_inventory",
    "security_qualification",
    "corpus_isolation",
    "protocol_digest",
    "baseline",
    "sandbox_enforcement",
    "provider_metering",
    "quotas",
    "approval_binding",
    "reuse_rollback",
    "negative_tests",
)
_DIGEST_ITEMS = frozenset(
    {"protocol_digest", "security_qualification", "sandbox_enforcement"}
)


class EvidenceState(StrEnum):
    passed = "PASS"
    failed = "FAIL"
    missing = "MISSING"
    unverified = "UNVERIFIED"


class ReadinessStatus(StrEnum):
    ready = "READY"
    not_ready = "NOT_READY"


@dataclass(frozen=True)
class ItemEvidence:
    """One checklist item. PASS is accepted only with the digest that item requires."""

    state: EvidenceState
    digest: str = ""


@dataclass(frozen=True)
class Readiness:
    status: ReadinessStatus
    reasons: tuple[str, ...]


def assess(evidence: Mapping[str, object]) -> Readiness:
    """Return READY only when every checklist item is verified evidence."""
    reasons: list[str] = []
    for item in ITEMS:
        if item not in evidence:
            reasons.append(f"{item} missing")
            continue
        if not _satisfied(item, evidence[item]):
            reasons.append(f"{item} unsatisfied")
    if reasons:
        return Readiness(ReadinessStatus.not_ready, tuple(reasons))
    return Readiness(ReadinessStatus.ready, ())


def host_evidence(
    protocol_digest: str,
    *,
    qualification: Qualification | None = None,
    expected_binding: Binding | None = None,
    traces: dict[str, bytes] | None = None,
) -> dict[str, object]:
    """Phase 0 evidence. Isolation, security, baseline, sandbox, and approval stay open."""
    protocol = ItemEvidence(EvidenceState.unverified)
    if _digest(protocol_digest):
        protocol = ItemEvidence(EvidenceState.passed, protocol_digest)
    present = ItemEvidence(EvidenceState.passed)
    evidence: dict[str, object] = {
        item: ItemEvidence(EvidenceState.unverified) for item in ITEMS
    }
    evidence["case_schema"] = present
    evidence["fixture_inventory"] = present
    evidence["protocol_digest"] = protocol
    evidence["provider_metering"] = present
    evidence["quotas"] = present
    if (
        qualification is not None
        and expected_binding is not None
        and traces is not None
        and verify_report(qualification, expected_binding, traces)
    ):
        evidence["sandbox_enforcement"] = ItemEvidence(
            EvidenceState.passed, digest(qualification.model_dump(mode="json"))
        )
    # A canary record cannot certify SEC-01..10 or the official corpus.
    return evidence


def _satisfied(item: str, value: object) -> bool:
    if not isinstance(value, ItemEvidence) or value.state is not EvidenceState.passed:
        return False
    if item == "baseline":
        return value.digest == "unsupported" or _digest(value.digest)
    if item in _DIGEST_ITEMS:
        return _digest(value.digest)
    return value.digest == "" or _digest(value.digest)


def _digest(value: str) -> bool:
    try:
        parse_digest(value)
    except DomainError:
        return False
    return True
