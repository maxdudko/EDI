"""Public claims follow the recomputed release gate."""

from __future__ import annotations

import json
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.evaluation.provenance import (
    host_cycle_receipt,
    reproduction_report,
    research_summary,
)
from edi.security.release import gate_report

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "spikes" / "p0-qualification" / "traces" / "release-security.json"
SUMMARY = ROOT / "spikes" / "p0-qualification" / "traces" / "last-summary.txt"
SIGNOFF = ROOT / "tests" / "fixtures" / "release" / "signoff.json"
REVIEW = ROOT / "tests" / "fixtures" / "release" / "review.json"
CYCLE = ROOT / "tests" / "fixtures" / "evaluation" / "host_w1_cycle.json"
WALKTHROUGH = (
    ROOT / "tests" / "fixtures" / "evaluation" / "p4_demonstration_walkthrough.json"
)
FIRECRACKER = (
    ROOT / "tests" / "fixtures" / "evaluation" / "firecracker_qualification.txt"
)
PAGES = (
    ROOT / "README.md",
    ROOT / "RELEASE_NOTES.md",
    ROOT / "docs" / "threat-model.md",
    ROOT / "docs" / "evidence-index.md",
    SIGNOFF,
)
_HOLDOUT_UNSHOWN = (
    "official PASS was measured",
    "One host W1 official PASS",
    "holdout returned `PASS`",
    "Firecracker guest used for that PASS",
)
_GATE_UNSHOWN = (
    "vault readiness is `READY`",
    "Evaluation Readiness for that guest is `READY`",
    "printed QUALIFIED",
    "qualified Firecracker",
)


def test_public_claims_follow_the_recomputed_gate() -> None:
    allowed = gate_report(REPORT)
    cycle = host_cycle_receipt(ROOT)
    assert json.loads(CYCLE.read_text(encoding="utf-8")) == cycle
    assert cycle["verdict"] == "not_run"
    assert cycle["host_holdout"] == "not_run"
    assert cycle["release_allowed"] is allowed
    signoff = _object(SIGNOFF)
    assert signoff["release_allowed"] is allowed
    assert signoff["readiness"] == cycle["readiness"]
    image = cycle["image_digest"]
    assert isinstance(image, str)
    assert signoff["image_digest"] == image.removeprefix("sha256:")
    rows = _rows(signoff, "rows")
    blocked = [
        row for row in rows if row["status"] == "blocked" and row["blocking"] is True
    ]
    assert signoff["tag_allowed"] is (allowed and not blocked)
    summary = research_summary(ROOT)
    host = reproduction_report(ROOT)["rows"]
    assert isinstance(host, list)
    holdout = host[1]
    assert isinstance(holdout, dict)
    measured = holdout.get("score") != "not_run"
    assert summary["official_holdout_measured"] is measured
    prose = "\n".join(path.read_text(encoding="utf-8") for path in PAGES)
    if not measured:
        for phrase in _HOLDOUT_UNSHOWN:
            assert phrase not in prose
    if not allowed:
        assert cycle["readiness"] == "NOT_READY"
        assert cycle["rollback"] == "not_shown"
        assert holdout["score"] == "not_run"
        assert any(row["id"] == "AC-09" and row["status"] == "blocked" for row in rows)
        walkthrough = _object(WALKTHROUGH)
        for item in _rows(walkthrough, "workflows"):
            assert item["host_official_pass"] is False
        review = _object(REVIEW)
        checks = {item["item"]: item["result"] for item in _rows(review, "checks")}
        assert checks["w1_w2_w3"] == "host_official_pass_false"
        assert any(item["item"] == "sandbox" for item in _rows(review, "exceptions"))
        for phrase in _GATE_UNSHOWN:
            assert phrase not in prose
    assert FIRECRACKER.read_text(encoding="utf-8") == SUMMARY.read_text(
        encoding="utf-8"
    )
    assert "qualified: yes" not in FIRECRACKER.read_text(encoding="utf-8")


def test_a_rollback_audit_does_not_invent_a_host_pass() -> None:
    evidence = canonical_bytes(
        {
            "actor": "operator",
            "previous_digest": "cd" * 32,
            "restored_digest": "ab" * 32,
        }
    ).decode("utf-8")
    cycle = host_cycle_receipt(ROOT, (evidence,))
    assert cycle["rollback"] == "shown"
    assert cycle["restored_digest"] == "ab" * 32
    assert cycle["verdict"] == "not_run"
    assert cycle["host_holdout"] == "not_run"
    noise = host_cycle_receipt(
        ROOT,
        (
            "PASS",
            "shown",
            '{"verdict":"PASS"}',
            '{"restored_digest":"PASS"}',
        ),
    )
    assert noise["rollback"] == "not_shown"
    assert noise["verdict"] == "not_run"
    assert noise["restored_digest"] == ""


def _object(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _rows(payload: dict[str, object], key: str) -> list[dict[str, object]]:
    value = payload[key]
    assert isinstance(value, list)
    rows: list[dict[str, object]] = []
    for item in value:
        assert isinstance(item, dict)
        rows.append(item)
    return rows
