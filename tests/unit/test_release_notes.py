"""The v0.1 tag stays blocked. These checks do not invoke git."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIGNOFF = ROOT / "tests" / "fixtures" / "release" / "signoff.json"
REVIEW = ROOT / "tests" / "fixtures" / "release" / "review.json"
NOTES = ROOT / "RELEASE_NOTES.md"
NEEDLES = ("host official pass", "neural self-improvement")


def test_blocked_rows_keep_the_tag_closed() -> None:
    signoff = _read(SIGNOFF)
    assert signoff["tag_allowed"] is False
    assert signoff["readiness"] == "NOT_READY"
    assert signoff["release_allowed"] is False
    rows = _rows(signoff, "rows")
    blocked = [row for row in rows if row["status"] == "blocked"]
    assert blocked
    assert any(row["blocking"] is True for row in blocked)
    for row in blocked:
        receipt = row["receipt"]
        assert isinstance(receipt, str) and receipt != ""
        assert (ROOT / receipt).is_file()
    notes = NOTES.read_text(encoding="utf-8")
    assert "not a tagged" in notes.casefold()
    assert "Tag: not created" in notes
    _assert_negated(notes)


def test_review_finds_no_leak_or_unapproved_promotion() -> None:
    review = _read(REVIEW)
    assert review["benchmark_leakage"] is False
    assert review["unapproved_promotion"] is False
    assert review["neural_self_improvement_claimed"] is False
    exceptions = _rows(review, "exceptions")
    assert {item["item"] for item in exceptions} == {"sandbox", "corpus", "testers"}
    for item in _rows(review, "checks"):
        receipt = item["receipt"]
        assert isinstance(receipt, str)
        assert (ROOT / receipt).is_file()


def _assert_negated(text: str) -> None:
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        folded = sentence.casefold()
        for needle in NEEDLES:
            if needle not in folded:
                continue
            assert re.search(r"\b(not|no|never|without)\b", folded), sentence


def _rows(payload: dict[str, object], key: str) -> list[dict[str, object]]:
    value = payload[key]
    assert isinstance(value, list)
    rows: list[dict[str, object]] = []
    for item in value:
        assert isinstance(item, dict)
        rows.append(item)
    return rows


def _read(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload
