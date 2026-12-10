"""Design-partner notes stay separate from benchmark scores and v0.1 gates."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PARTNER = ROOT / "tests" / "fixtures" / "partner"
BENCHMARK = ROOT / "tests" / "fixtures" / "evaluation" / "p4_reproduction_report.json"
CLUSTERS = frozenset({"v0.2_computer_use", "reliability", "b2b_hypothesis"})


def test_invitation_requires_explicit_permissions() -> None:
    invitation = (PARTNER / "invitation.txt").read_text(encoding="utf-8")
    scope = (PARTNER / "scope.txt").read_text(encoding="utf-8")
    assert "experiment" in invitation.casefold()
    assert "synthetic" in invitation.casefold()
    assert "explicitly allow workspace data use" in invitation
    assert "explicitly allow a provider call" in invitation
    assert "docs/threat-model.md" in scope
    assert "sandbox: unverified" in scope
    assert "does not promise a qualified container" in scope
    assert "host official PASS was not measured" in scope


def test_findings_are_not_benchmark_scores() -> None:
    findings = _read(PARTNER / "findings.json")
    benchmark = _read(BENCHMARK)
    assert findings["category"] == "operator_feedback"
    assert findings["cost"] == "not_measured"
    assert findings["provider_call"] is False
    assert findings["testers"] == "none"
    text = (PARTNER / "findings.json").read_text(encoding="utf-8").casefold()
    assert "verdict" not in text
    assert "holdout" not in text
    assert "vrcg" not in text
    rows = benchmark["rows"]
    assert isinstance(rows, list)
    host = next(row for row in rows if row["name"] == "host_holdout")
    assert host["score"] == "not_run"
    assert findings["category"] != "benchmark"


def test_unrecruited_testers_do_not_change_v0_1_gates() -> None:
    learning = _read(PARTNER / "learning.json")
    assert learning["testers_recruited"] == 0
    assert learning["blocks_technical_v0_1_tag"] is False
    assert learning["gate_changes"] == []
    clusters = learning["clusters"]
    assert isinstance(clusters, list)
    assert {item["name"] for item in clusters} == CLUSTERS
    by_name = {item["name"]: item for item in clusters}
    assert by_name["reliability"]["inside_v0_1"] is True
    assert "unverified" in str(by_name["reliability"]["note"]).casefold()
    assert by_name["v0.2_computer_use"]["inside_v0_1"] is False
    assert by_name["b2b_hypothesis"]["inside_v0_1"] is False


def _read(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload
