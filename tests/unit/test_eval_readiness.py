"""Missing evidence stays NOT_READY, including a placeholder checklist."""

from __future__ import annotations

from pathlib import Path

from edi.evaluation.protocol import build_protocol, protocol_digest
from edi.evaluation.readiness import ITEMS, ReadinessStatus, assess, host_evidence

ROOT = Path(__file__).resolve().parents[2]


def test_complete_evidence_is_ready() -> None:
    result = assess(dict.fromkeys(ITEMS, True))
    assert result.status is ReadinessStatus.ready
    assert result.reasons == ()


def test_each_missing_item_is_not_ready() -> None:
    for item in ITEMS:
        evidence = dict.fromkeys(ITEMS, True)
        del evidence[item]
        result = assess(evidence)
        assert result.status is ReadinessStatus.not_ready
        assert f"{item} missing" in result.reasons


def test_placeholder_and_empty_values_are_not_ready() -> None:
    for value in ("", "placeholder", "TODO", False):
        evidence: dict[str, object] = dict.fromkeys(ITEMS, True)
        evidence["protocol_digest"] = value
        result = assess(evidence)
        assert result.status is ReadinessStatus.not_ready
        assert "protocol_digest unsatisfied" in result.reasons


def test_host_snapshot_is_not_ready() -> None:
    digest = protocol_digest(build_protocol(ROOT))
    result = assess(host_evidence(digest))
    assert result.status is ReadinessStatus.not_ready
    for item in (
        "security_qualification",
        "corpus_isolation",
        "baseline",
        "sandbox_enforcement",
        "approval_binding",
        "reuse_rollback",
        "negative_tests",
    ):
        assert f"{item} unsatisfied" in result.reasons
    assert "protocol_digest" not in " ".join(result.reasons)
