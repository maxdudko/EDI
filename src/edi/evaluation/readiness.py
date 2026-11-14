"""Host checklist for Evaluation Readiness.

A missing or placeholder item stays NOT_READY. This module does not grant a
verdict or installation permission.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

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
_PLACEHOLDERS = {"", "placeholder", "todo", "tbd"}


class ReadinessStatus(StrEnum):
    ready = "READY"
    not_ready = "NOT_READY"


@dataclass(frozen=True)
class Readiness:
    status: ReadinessStatus
    reasons: tuple[str, ...]


def assess(evidence: Mapping[str, object]) -> Readiness:
    """Return READY only when every checklist item is satisfied."""
    reasons: list[str] = []
    for item in ITEMS:
        if item not in evidence:
            reasons.append(f"{item} missing")
            continue
        if not _satisfied(evidence[item]):
            reasons.append(f"{item} unsatisfied")
    if reasons:
        return Readiness(ReadinessStatus.not_ready, tuple(reasons))
    return Readiness(ReadinessStatus.ready, ())


def host_evidence(protocol_digest: str) -> dict[str, object]:
    """Phase 0 evidence. Security, baseline, sandbox, approval, and recovery are open."""
    evidence: dict[str, object] = dict.fromkeys(ITEMS, False)
    evidence["case_schema"] = True
    evidence["fixture_inventory"] = True
    evidence["protocol_digest"] = protocol_digest
    evidence["provider_metering"] = True
    evidence["quotas"] = True
    return evidence


def _satisfied(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() not in _PLACEHOLDERS
    return False
