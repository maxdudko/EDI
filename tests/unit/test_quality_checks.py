"""Ruff and mypy fail closed on bad samples and accept a clean module."""

from __future__ import annotations

import subprocess
from pathlib import Path


def _run(args: list[str]) -> int:
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    return result.returncode


def test_bad_formatting_fails_ruff(tmp_path: Path) -> None:
    path = tmp_path / "bad.py"
    path.write_text("x=1\n", encoding="utf-8")
    assert _run(["ruff", "format", "--check", str(path)]) != 0


def test_type_error_fails_mypy(tmp_path: Path) -> None:
    path = tmp_path / "bad_type.py"
    path.write_text("def f(x: int) -> str:\n    return x\n", encoding="utf-8")
    assert _run(["mypy", "--python-version", "3.12", str(path)]) != 0


def test_clean_sample_passes_ruff_and_mypy(tmp_path: Path) -> None:
    path = tmp_path / "clean.py"
    path.write_text("def f(x: int) -> int:\n    return x\n", encoding="utf-8")
    assert _run(["ruff", "format", "--check", str(path)]) == 0
    assert _run(["mypy", "--python-version", "3.12", str(path)]) == 0
