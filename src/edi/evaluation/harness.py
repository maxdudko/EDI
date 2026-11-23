"""Run one disclosed case at a time and score it outside the sandbox.

The runner receives that case input only. A failed or skipped case stays in the report.
The disclosed inventory cannot produce an official result.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.protocol import HOLDOUT_CASES

CaseStatus = Literal["passed", "failed", "skipped"]
Runner = Callable[[Mapping[str, object]], Mapping[str, object] | None]


@dataclass(frozen=True)
class CaseResult:
    """One case outcome. Skipped and failed rows are kept."""

    case_id: str
    status: CaseStatus


@dataclass(frozen=True)
class HarnessReport:
    """A disclosed-corpus run. official stays false until the corpus is isolated."""

    official: bool
    results: tuple[CaseResult, ...]


def run_workflow(store: GoldStore, workflow: Workflow, runner: Runner) -> HarnessReport:
    """Stage each input alone, then score the output with the trusted oracle."""
    store.check_partitions(workflow)
    results: list[CaseResult] = []
    for case in store.cases(workflow):
        staged = store.input_for(case.case_id)
        if "expected" in staged:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "staged input includes the expected answer",
            )
        results.append(_one(store, case.case_id, staged, runner))
    if len(results) != HOLDOUT_CASES:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "harness report omitted a case",
        )
    return HarnessReport(official=OFFICIAL_CORPUS_ISOLATED, results=tuple(results))


def _one(
    store: GoldStore,
    case_id: str,
    staged: Mapping[str, object],
    runner: Runner,
) -> CaseResult:
    output = runner(staged)
    if output is None:
        return CaseResult(case_id, "skipped")
    if not isinstance(output, dict):
        return CaseResult(case_id, "failed")
    if store.matches(case_id, dict(output)):
        return CaseResult(case_id, "passed")
    return CaseResult(case_id, "failed")
