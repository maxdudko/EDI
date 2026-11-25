"""A bad gold answer or an overlapping case is inconclusive."""

from __future__ import annotations

from pathlib import Path

from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore
from edi.evaluation.protocol import HOLDOUT_CASES
from edi.evaluation.qualify import fixture_report

ROOT = Path(__file__).resolve().parents[2]


def test_w1_inventory_matches_the_frozen_split() -> None:
    report = fixture_report(GoldStore(ROOT), Workflow.w1)
    assert report.inconclusive is False
    assert report.reason == ""
    assert report.holdout == HOLDOUT_CASES
    assert (report.standard, report.edge, report.malformed) == (8, 8, 8)
    assert report.critical >= 6
    assert report.development == 12


def test_overlapping_template_is_inconclusive() -> None:
    report = fixture_report(
        GoldStore(ROOT),
        Workflow.w1,
        overlap={"holdout-w1-standard-01"},
    )
    assert report.inconclusive is True
    assert report.reason == "FIXTURE_INVALID"
    assert report.holdout == 0
