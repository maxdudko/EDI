"""The harness scores one disclosed case at a time and keeps every row."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore
from edi.evaluation.harness import run_workflow
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate

ROOT = Path(__file__).resolve().parents[2]


def test_w1_passing_and_failing_runs_keep_every_case() -> None:
    store = GoldStore(ROOT)
    seen: list[Mapping[str, object]] = []

    def passing(payload: Mapping[str, object]) -> dict[str, object]:
        seen.append(dict(payload))
        assert "expected" not in payload
        return evaluate(Workflow.w1, payload)

    passed = run_workflow(store, Workflow.w1, passing)
    failed = run_workflow(store, Workflow.w1, lambda _payload: {"not": "the oracle"})
    skipped = run_workflow(store, Workflow.w1, lambda _payload: None)
    assert OFFICIAL_CORPUS_ISOLATED is False
    assert passed.official is False
    assert failed.official is False
    assert len(passed.results) == 24
    assert len(failed.results) == 24
    assert len(skipped.results) == 24
    assert {item.status for item in passed.results} == {"passed"}
    assert {item.status for item in failed.results} == {"failed"}
    assert {item.status for item in skipped.results} == {"skipped"}
    assert len(seen) == 24
    assert len({id(item) for item in seen}) == 24
