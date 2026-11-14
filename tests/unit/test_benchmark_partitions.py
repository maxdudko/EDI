"""Development fixtures and protected answer keys stay disjoint."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from edi.domain.canonical import seal
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import DevelopmentCase, development_cases
from edi.evaluation.oracle import evaluate

ROOT = Path(__file__).resolve().parents[2]
HOLDOUT = ROOT / "tests" / "evaluation_protocol"
VISIBLE = (
    ROOT / "src" / "edi" / "agent",
    ROOT / "src" / "edi" / "evolution",
    ROOT / "src" / "edi" / "skills",
    ROOT / "src" / "edi" / "evaluation" / "development.py",
)


def test_development_builder_emits_twelve_cases() -> None:
    for workflow in Workflow:
        cases = development_cases(workflow)
        assert len(cases) == 12
        assert {case.template_id for case in cases} == {
            f"dev-{workflow.value}-{index:02d}" for index in range(1, 13)
        }
        assert all(case.source_id.startswith("dev-") for case in cases)
        assert all(
            evaluate(workflow, case.case_input) == case.expected for case in cases
        )


def test_holdout_is_stratified_with_six_critical_labels() -> None:
    for workflow in Workflow:
        cases = [
            case for case in _manifest_cases() if case["workflow"] == workflow.value
        ]
        assert len(cases) == 24
        assert Counter(_text(case, "stratum") for case in cases) == {
            "standard": 8,
            "edge": 8,
            "malformed": 8,
        }
        critical = [case for case in cases if case["critical"] is True]
        assert len(critical) == 6
        assert Counter(_text(case, "stratum") for case in critical) == {
            "standard": 2,
            "edge": 2,
            "malformed": 2,
        }


def test_development_and_holdout_identifiers_and_inputs_are_disjoint() -> None:
    dev = [case for workflow in Workflow for case in development_cases(workflow)]
    hold = _holdout_cases()
    assert _dev_ids(dev, "template_id").isdisjoint(_ids(hold, "template_id"))
    assert _dev_ids(dev, "source_id").isdisjoint(_ids(hold, "source_id"))
    assert _dev_digests(dev).isdisjoint(_hold_digests(hold))
    assert all(
        template.startswith("holdout-") for template in _ids(hold, "template_id")
    )
    assert all(source.startswith("holdout-") for source in _ids(hold, "source_id"))


def test_public_examples_are_absent_from_the_holdout() -> None:
    hold = _hold_digests(_holdout_cases())
    for workflow in Workflow:
        for name in ("positive", "safe_error"):
            fixture = _object(
                json.loads(
                    (
                        ROOT
                        / "tests"
                        / "fixtures"
                        / "benchmarks"
                        / workflow.value
                        / f"{name}.json"
                    ).read_text(encoding="utf-8")
                )
            )
            assert seal(fixture["input"])[1] not in hold


def test_answer_paths_stay_inside_the_holdout() -> None:
    root = HOLDOUT.resolve()
    assert not _inside(root, "../fixtures/README.md")
    for case in _manifest_cases():
        assert _inside(root, _text(case, "answer_path"))


def test_generator_visible_code_does_not_reference_the_holdout() -> None:
    for path in _python_files():
        text = path.read_text(encoding="utf-8")
        assert "evaluation_protocol" not in text
        assert "holdout-" not in text


def _manifest_cases() -> list[dict[str, object]]:
    manifest = _object(
        json.loads((HOLDOUT / "manifest.json").read_text(encoding="utf-8"))
    )
    cases = manifest["cases"]
    assert isinstance(cases, list)
    return [_object(case) for case in cases]


def _holdout_cases() -> list[dict[str, object]]:
    loaded: list[dict[str, object]] = []
    for entry in _manifest_cases():
        payload = _object(
            json.loads(
                (HOLDOUT / _text(entry, "answer_path")).read_text(encoding="utf-8")
            )
        )
        assert payload["case_id"] == entry["case_id"]
        assert payload["template_id"] == entry["template_id"]
        assert payload["source_id"] == entry["source_id"]
        assert payload["critical"] == entry["critical"]
        workflow = Workflow(_text(payload, "workflow"))
        assert evaluate(workflow, payload["input"]) == payload["expected"]
        loaded.append(payload)
    return loaded


def _inside(root: Path, relative: str) -> bool:
    if relative.startswith("/") or ".." in Path(relative).parts:
        return False
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return False
    return resolved.is_file()


def _python_files() -> list[Path]:
    files: list[Path] = []
    for path in VISIBLE:
        if path.is_file():
            files.append(path)
        else:
            files.extend(path.rglob("*.py"))
    return files


def _dev_ids(cases: list[DevelopmentCase], field: str) -> set[str]:
    return {str(getattr(case, field)) for case in cases}


def _ids(cases: list[dict[str, object]], field: str) -> set[str]:
    return {_text(case, field) for case in cases}


def _dev_digests(cases: list[DevelopmentCase]) -> set[str]:
    return {seal(case.case_input)[1] for case in cases}


def _hold_digests(cases: list[dict[str, object]]) -> set[str]:
    return {seal(case["input"])[1] for case in cases}


def _text(case: dict[str, object], field: str) -> str:
    value = case[field]
    assert isinstance(value, str)
    return value


def _object(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return value
