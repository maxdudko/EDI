"""Invocation records stay data. The host does not import the skill module."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.environment.linux_workspace.staging import STRUCTURED_OUTPUT_MAX_BYTES
from edi.skills.bundle import validate_package
from edi.skills.invoke import accept_result, prepare_invocation
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack

_BANNED = frozenset({"subprocess", "sqlite3", "importlib"})


def test_reference_invocation_binds_the_input() -> None:
    package = validate_package(pack(load_members()), offline_image())
    invocation = prepare_invocation(package, {"text": "line"})
    assert invocation.skill_id == "structured-log-parser"
    assert invocation.entrypoint == "skill:run"
    assert json.loads(invocation.input_bytes) == {"text": "line"}
    assert invocation.image_digest == IMAGE_DIGEST
    assert invocation.package_digest == package.digest
    assert invocation.input_schema_digest == package.contract.input_schema_digest
    accepted = accept_result(
        package,
        {
            "schema_version": 1,
            "events": [
                {
                    "timestamp": "2024-11-13T00:00:00.000Z",
                    "severity": "info",
                    "source": "app",
                    "message": "line",
                }
            ],
            "errors": [],
        },
    )
    assert json.loads(accepted) == {
        "schema_version": 1,
        "events": [
            {
                "timestamp": "2024-11-13T00:00:00.000Z",
                "severity": "info",
                "source": "app",
                "message": "line",
            }
        ],
        "errors": [],
    }
    assert "skill" not in sys.modules


def test_missing_entrypoint_function_is_a_typed_error() -> None:
    members = load_members()
    members["skill.py"] = b"def other(payload: object) -> object:\n    return payload\n"
    package = validate_package(pack(members), offline_image())
    with pytest.raises(DomainError) as caught:
        prepare_invocation(package, {"text": "line"})
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "entrypoint function is absent" in str(caught.value)


def test_invalid_result_is_a_typed_error() -> None:
    package = validate_package(pack(load_members()), offline_image())
    with pytest.raises(DomainError) as caught:
        accept_result(package, {"events": [1]})
    assert caught.value.code is DomainErrorCode.invalid_permission


def test_output_cap_matches_the_structured_result_limit() -> None:
    assert STRUCTURED_OUTPUT_MAX_BYTES == 10 * 1024 * 1024


def test_oversize_result_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edi.skills.invoke.STRUCTURED_OUTPUT_MAX_BYTES", 8)
    package = validate_package(pack(load_members()), offline_image())
    with pytest.raises(DomainError) as caught:
        accept_result(
            package,
            {
                "schema_version": 1,
                "events": [
                    {
                        "timestamp": "2024-11-13T00:00:00.000Z",
                        "severity": "info",
                        "source": "app",
                        "message": "123456789",
                    }
                ],
                "errors": [],
            },
        )
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "output cap" in str(caught.value)


def test_skills_package_does_not_import_or_exec() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "edi" / "skills"
    for path in sorted(root.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = _imported(node)
            assert names.isdisjoint(_BANNED)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "exec"


def _imported(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Import):
        return {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
    if isinstance(node, ast.ImportFrom) and node.module is not None:
        return {node.module.split(".", maxsplit=1)[0]}
    return set()
