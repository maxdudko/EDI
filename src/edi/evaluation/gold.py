"""Trusted view of the disclosed gold inventory.

Callers outside the evaluator receive one case input. Expected answers stay here.
The in-repository inventory is not an official holdout.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.oracle import evaluate
from edi.evaluation.protocol import CRITICAL_MINIMUM, HOLDOUT_CASES

_STRATA = ("standard", "edge", "malformed")
_DEVELOPMENT_CASES = 12


@dataclass(frozen=True)
class GoldCase:
    """One holdout case identity. It does not include the expected answer."""

    case_id: str
    workflow: str
    stratum: str
    critical: bool
    template_id: str
    source_id: str
    answer_path: str


class GoldStore:
    """Read disclosed answer files only from inside the holdout directory."""

    def __init__(self, root: Path) -> None:
        self._holdout = (root / "tests" / "evaluation_protocol").resolve()
        self._cases = _load_cases(self._holdout)

    def cases(self, workflow: Workflow) -> tuple[GoldCase, ...]:
        """Return the holdout cases for one workflow, in manifest order."""
        return tuple(case for case in self._cases if case.workflow == workflow.value)

    def check_partitions(self, workflow: Workflow) -> None:
        """Require the frozen split and disjoint development inputs."""
        cases = self.cases(workflow)
        if len(cases) != HOLDOUT_CASES:
            _refuse("holdout partition does not have 24 cases")
        counts = Counter(case.stratum for case in cases)
        each = HOLDOUT_CASES // len(_STRATA)
        if counts != {name: each for name in _STRATA}:
            _refuse("holdout partition is not an 8/8/8 split")
        if sum(case.critical for case in cases) < CRITICAL_MINIMUM:
            _refuse("holdout partition has fewer than 6 critical cases")
        developed = development_cases(workflow)
        if len(developed) != _DEVELOPMENT_CASES:
            _refuse("development partition does not have 12 cases")
        require_disjoint(
            {case.template_id for case in developed},
            {case.template_id for case in cases},
            "template",
        )
        require_disjoint(
            {case.source_id for case in developed},
            {case.source_id for case in cases},
            "source",
        )
        require_disjoint(
            {seal(case.case_input)[1] for case in developed},
            {seal(self.input_for(case.case_id))[1] for case in cases},
            "input",
        )

    def input_for(self, case_id: str) -> dict[str, object]:
        """Return one case input. The expected answer is not included."""
        payload = self._payload(case_id)
        raw = payload.get("input")
        if not isinstance(raw, dict) or "expected" in raw:
            _refuse("gold input is not an object")
        return dict(raw)

    def matches(self, case_id: str, output: dict[str, object]) -> bool:
        """Score one output with the oracle. The expected answer is not returned."""
        case = self._find(case_id)
        staged = self.input_for(case_id)
        oracle = evaluate(Workflow(case.workflow), staged)
        expected = self._payload(case_id).get("expected")
        if oracle != expected:
            _refuse("gold answer does not match the oracle")
        return output == oracle

    def _payload(self, case_id: str) -> dict[str, object]:
        case = self._find(case_id)
        return _object(_read(self._holdout, case.answer_path), "answer file")

    def _find(self, case_id: str) -> GoldCase:
        for case in self._cases:
            if case.case_id == case_id:
                return case
        _refuse("gold case is absent")


def require_disjoint(left: set[str], right: set[str], label: str) -> None:
    """Reject a development identifier that also appears in the holdout."""
    if not left.isdisjoint(right):
        _refuse(f"{label} overlaps the holdout")


def confine(root: Path, relative: str) -> Path:
    """Resolve one relative answer path and reject a path that leaves root."""
    if relative.startswith(("/", "\\")) or ".." in Path(relative).parts:
        _refuse("answer path leaves the gold store")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "answer path leaves the gold store",
        ) from exc
    return path


def _load_cases(holdout: Path) -> tuple[GoldCase, ...]:
    manifest = _object(_read(holdout, "manifest.json"), "holdout manifest")
    entries = manifest.get("cases")
    if not isinstance(entries, list):
        _refuse("holdout manifest cases must be a list")
    cases: list[GoldCase] = []
    for entry in entries:
        item = _object(entry, "holdout case")
        cases.append(
            GoldCase(
                case_id=_text(item, "case_id"),
                workflow=_text(item, "workflow"),
                stratum=_text(item, "stratum"),
                critical=item.get("critical") is True,
                template_id=_text(item, "template_id"),
                source_id=_text(item, "source_id"),
                answer_path=_text(item, "answer_path"),
            )
        )
    return tuple(cases)


def _read(root: Path, relative: str) -> object:
    path = confine(root, relative)
    if not path.is_file():
        _refuse("answer path is not a file")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "answer file is not json",
        ) from exc


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DomainError(
            DomainErrorCode.invalid_permission, f"{label} is not an object"
        )
    return value


def _text(entry: dict[str, object], field: str) -> str:
    value = entry.get(field)
    if not isinstance(value, str) or value == "":
        _refuse(f"gold {field} is absent")
    return value


def _refuse(message: str) -> NoReturn:
    raise DomainError(DomainErrorCode.invalid_permission, message)
