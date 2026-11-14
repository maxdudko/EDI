"""Missing or unverified evidence stays NOT_READY."""

from __future__ import annotations

from pathlib import Path

from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.protocol import build_protocol, protocol_digest
from edi.evaluation.readiness import (
    ITEMS,
    EvidenceState,
    ItemEvidence,
    ReadinessStatus,
    assess,
    host_evidence,
)

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "ab" * 32
_DIGEST_ITEMS = frozenset(
    {"protocol_digest", "security_qualification", "sandbox_enforcement"}
)


def _complete() -> dict[str, object]:
    evidence: dict[str, object] = {}
    for item in ITEMS:
        digest = ""
        if item in _DIGEST_ITEMS:
            digest = DIGEST
        elif item == "baseline":
            digest = "unsupported"
        evidence[item] = ItemEvidence(EvidenceState.passed, digest)
    return evidence


def test_complete_evidence_is_ready() -> None:
    result = assess(_complete())
    assert result.status is ReadinessStatus.ready
    assert result.reasons == ()


def test_each_missing_item_is_not_ready() -> None:
    for item in ITEMS:
        evidence = _complete()
        del evidence[item]
        result = assess(evidence)
        assert result.status is ReadinessStatus.not_ready
        assert f"{item} missing" in result.reasons


def test_placeholder_strings_and_bools_are_not_ready() -> None:
    for value in ("", "placeholder", "TODO", "not-qualified", True, False):
        evidence = _complete()
        evidence["protocol_digest"] = value
        result = assess(evidence)
        assert result.status is ReadinessStatus.not_ready
        assert "protocol_digest unsatisfied" in result.reasons


def test_failed_missing_and_unverified_states_are_not_ready() -> None:
    for state in (
        EvidenceState.failed,
        EvidenceState.missing,
        EvidenceState.unverified,
    ):
        evidence = _complete()
        evidence["quotas"] = ItemEvidence(state)
        result = assess(evidence)
        assert result.status is ReadinessStatus.not_ready
        assert "quotas unsatisfied" in result.reasons


def test_fake_or_absent_digest_is_not_ready() -> None:
    evidence = _complete()
    evidence["security_qualification"] = ItemEvidence(
        EvidenceState.passed, "not-a-digest"
    )
    evidence["sandbox_enforcement"] = ItemEvidence(EvidenceState.passed)
    result = assess(evidence)
    assert result.status is ReadinessStatus.not_ready
    assert "security_qualification unsatisfied" in result.reasons
    assert "sandbox_enforcement unsatisfied" in result.reasons


def test_in_repo_holdout_is_not_official_isolation() -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    listed = _complete()
    listed["corpus_isolation"] = "tests/evaluation_protocol"
    result = assess(listed)
    assert result.status is ReadinessStatus.not_ready
    assert "corpus_isolation unsatisfied" in result.reasons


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
    malformed = assess(host_evidence("not-qualified"))
    assert "protocol_digest unsatisfied" in malformed.reasons
