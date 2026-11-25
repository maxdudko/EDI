"""Removing any checklist item keeps official evaluation closed."""

from __future__ import annotations

from pathlib import Path

import pytest

from edi.domain.errors import DomainError
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.qualify import (
    authorize_official_run,
    manifest_evidence,
    readiness_manifest,
)
from edi.evaluation.readiness import ITEMS, ReadinessStatus, assess
from edi.security.secsuite import ControlResult, SuiteReport, environment_report

DIGEST = "ab" * 32


def test_each_removed_item_is_not_ready() -> None:
    evidence = _complete()
    assert assess(evidence).status is ReadinessStatus.ready
    authorize_official_run(assess(evidence))
    for item in ITEMS:
        removed = dict(evidence)
        del removed[item]
        result = assess(removed)
        assert result.status is ReadinessStatus.not_ready
        with pytest.raises(DomainError):
            authorize_official_run(result)


def test_host_manifest_blocks_an_official_run(tmp_path: Path) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    security = environment_report(
        tmp_path, image_digest=DIGEST, policy_digest="cd" * 32
    )
    result = readiness_manifest(
        security=security, fixtures_ok=True, protocol_digest=DIGEST
    )
    assert result.status is ReadinessStatus.not_ready
    with pytest.raises(DomainError):
        authorize_official_run(result)


def _complete() -> dict[str, object]:
    evidence = _evidence()
    assert assess(evidence).status is ReadinessStatus.ready
    return evidence


def _evidence() -> dict[str, object]:
    rows = tuple(
        ControlResult(f"SEC-{index:02d}", "PASS", "synthetic", DIGEST, DIGEST)
        for index in range(1, 11)
    )
    security = SuiteReport(DIGEST, DIGEST, "synthetic", True, rows, ())
    return manifest_evidence(
        security=security,
        protocol_digest=DIGEST,
        provider_digest=DIGEST,
        baseline="unsupported",
        approval_digest=DIGEST,
        promotion_digest=DIGEST,
        reuse_digest=DIGEST,
        sandbox_digest=DIGEST,
        quotas_digest=DIGEST,
        corpus_isolated=True,
        corpus_digest=DIGEST,
        fixtures_ok=True,
    )
