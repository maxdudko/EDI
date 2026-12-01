"""The P4 regression matrix names every contract and application area."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

from edi.domain import models as domain_models
from edi.domain.models import DomainModel

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "tests" / "fixtures" / "evaluation" / "p4_regression_matrix.json"
AREAS = frozenset(
    {
        "state",
        "grant",
        "cost",
        "digest",
        "registry",
        "evaluator",
        "promotion",
        "cli",
    }
)


def test_regression_matrix_covers_contracts_and_areas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EDI_STATE_DIR", raising=False)
    monkeypatch.delenv("EDI_CONFIG_DIR", raising=False)
    text = MATRIX.read_text(encoding="utf-8")
    assert "evaluation_protocol" not in text
    assert "EDI_STATE_DIR" not in text
    payload = json.loads(text)
    assert isinstance(payload, dict)
    assert payload.get("schema_version") == 1
    areas = payload["areas"]
    contracts = payload["contracts"]
    assert isinstance(areas, list)
    assert isinstance(contracts, list)
    area_names = [_row_name(row, "name") for row in areas]
    model_names = [_row_name(row, "model") for row in contracts]
    assert set(area_names) == AREAS
    assert len(area_names) == len(AREAS)
    assert set(model_names) == _contract_names()
    assert len(model_names) == len(_contract_names())
    for row in areas:
        _pointer(row, "positive")
        _pointer(row, "negative")
    for row in contracts:
        _pointer(row, "positive")
        _pointer(row, "negative")


def _contract_names() -> set[str]:
    names: set[str] = set()
    for name, value in vars(domain_models).items():
        if (
            isinstance(value, type)
            and issubclass(value, DomainModel)
            and value is not DomainModel
        ):
            names.add(name)
    return names


def _row_name(row: object, key: str) -> str:
    assert isinstance(row, dict)
    name = row[key]
    assert isinstance(name, str) and name != ""
    return name


def _pointer(row: object, key: str) -> None:
    assert isinstance(row, dict)
    value = row[key]
    assert isinstance(value, dict)
    module_name = value["module"]
    test_name = value["test"]
    assert isinstance(module_name, str)
    assert isinstance(test_name, str)
    assert module_name.startswith("tests.")
    assert "evaluation_protocol" not in module_name
    assert test_name.startswith("test_")
    module = importlib.import_module(module_name)
    target: object = getattr(module, test_name)
    assert callable(target)
