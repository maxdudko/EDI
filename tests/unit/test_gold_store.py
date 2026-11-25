"""The gold view returns inputs only, and generator code cannot name the holdout."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore, confine, require_disjoint

ROOT = Path(__file__).resolve().parents[2]
HOLDOUT = ROOT / "tests" / "evaluation_protocol"
VISIBLE = (
    ROOT / "src" / "edi" / "agent",
    ROOT / "src" / "edi" / "evolution",
    ROOT / "src" / "edi" / "skills",
    ROOT / "src" / "edi" / "evaluation" / "development.py",
)


def test_w1_partition_is_the_frozen_split() -> None:
    store = GoldStore(ROOT)
    store.check_partitions(Workflow.w1)
    cases = store.cases(Workflow.w1)
    assert len(cases) == 24
    assert sum(case.critical for case in cases) >= 6


def test_overlapping_development_id_is_rejected() -> None:
    with pytest.raises(DomainError) as caught:
        require_disjoint({"shared"}, {"shared"}, "template")
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "overlaps" in str(caught.value)


def test_input_for_omits_the_expected_answer() -> None:
    store = GoldStore(ROOT)
    case = store.cases(Workflow.w1)[0]
    staged = store.input_for(case.case_id)
    assert "expected" not in staged
    assert "text" in staged


def test_answer_path_cannot_leave_the_holdout() -> None:
    with pytest.raises(DomainError) as caught:
        confine(HOLDOUT.resolve(), "../fixtures/README.md")
    assert caught.value.code is DomainErrorCode.invalid_permission


def test_generator_visible_code_cannot_name_the_gold_store() -> None:
    for path in _python_files():
        text = path.read_text(encoding="utf-8")
        assert "evaluation_protocol" not in text
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module != "edi.evaluation.gold"
                assert node.module != "edi.evaluation.harness"


def _python_files() -> list[Path]:
    files: list[Path] = []
    for path in VISIBLE:
        if path.is_file():
            files.append(path)
        else:
            files.extend(path.rglob("*.py"))
    return files
