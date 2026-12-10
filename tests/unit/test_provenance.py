"""Pinned versions, an offline repeat, and a claim that stays inside the benchmark."""

from __future__ import annotations

import json
import re
from pathlib import Path

from edi.evaluation.protocol import (
    CRITICAL_MINIMUM,
    HOLDOUT_CASES,
    LATENCY_REDUCTION_PERCENT,
    SECURITY_CATEGORIES,
)
from edi.evaluation.provenance import (
    build_manifest,
    reproduction_report,
    research_summary,
    stable_manifest,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "evaluation"
MANIFEST = FIXTURES / "p4_reproducibility_manifest.json"
REPORT = FIXTURES / "p4_reproduction_report.json"
SUMMARY = FIXTURES / "p4_research_summary.json"
_BANNED = (
    "agi",
    "artificial general intelligence",
    "model-weight improvement",
    "neural self-improvement",
)


def test_manifest_pins_the_stable_versions() -> None:
    fresh = build_manifest(ROOT)
    sha = fresh["git_sha"]
    assert isinstance(sha, str)
    assert sha == "unavailable" or re.fullmatch(r"[0-9a-f]{40}", sha)
    assert isinstance(fresh["git_dirty"], bool)
    saved = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert stable_manifest(ROOT) == saved
    assert "git_sha" not in saved
    assert saved["official"] is False
    assert saved["release_allowed"] is False
    assert saved["corpus_role"] == "disclosed-v1-inventory"
    text = MANIFEST.read_text(encoding="utf-8")
    assert "answer_path" not in text
    assert "expected" not in text


def test_offline_repeat_matches_and_the_host_holdout_is_not_run() -> None:
    report = reproduction_report(ROOT)
    assert report == json.loads(REPORT.read_text(encoding="utf-8"))
    rows = report["rows"]
    assert isinstance(rows, list)
    offline, host = rows
    assert isinstance(offline, dict)
    assert isinstance(host, dict)
    assert offline["difference"] == 0
    assert offline["first_verdict"] == offline["second_verdict"] == "PASS"
    assert offline["first_passed"] == offline["second_passed"] == HOLDOUT_CASES
    assert offline["protocol_digest"] == build_manifest(ROOT)["protocol_digest"]
    assert host["comparable"] is False
    assert host["score"] == "not_run"
    assert "passed" not in host


def test_research_summary_does_not_claim_a_broader_result() -> None:
    summary = research_summary(ROOT)
    assert summary == json.loads(SUMMARY.read_text(encoding="utf-8"))
    assert summary["family"] == "structured-data"
    assert summary["workflows"] == ["w1", "w2", "w3"]
    assert summary["official_holdout_measured"] is False
    assert summary["holdout_case_count"] == HOLDOUT_CASES
    assert summary["critical_minimum"] == CRITICAL_MINIMUM
    assert summary["security_categories"] == SECURITY_CATEGORIES
    assert summary["model_weight_change"] is False
    assert summary["measured_evolution_spend_usd"] is None
    assert summary["latency_track_measured"] is False
    assert summary["latency_reduction_percent_gate"] == LATENCY_REDUCTION_PERCENT
    hidden = summary["not_shown"]
    assert isinstance(hidden, list)
    assert "official host PASS" in hidden
    assert "model-weight improvement" in hidden
    assert "neural or general intelligence" in hidden
    claim = str(summary["claim"]).casefold()
    for banned in _BANNED:
        assert banned not in claim
