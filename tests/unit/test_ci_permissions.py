"""Workflow files stay read-only and do not print protected evaluation material."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = (
    ROOT / ".github" / "workflows" / "ci.yml",
    ROOT / ".github" / "workflows" / "release.yml",
)
FORBIDDEN = (
    "pull_request_target",
    "secrets.",
    "contents: write",
    "evaluation_protocol",
    "edi-evaluator",
)


def test_workflows_keep_read_only_permissions() -> None:
    for path in WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        for banned in FORBIDDEN:
            assert banned not in text
        assert "contents: read" in text
        assert "detect-secrets scan" in text
        assert "uv run pytest" in text
        assert "uv run ruff format --check ." in text
        assert "uv run ruff check ." in text
        assert "uv run mypy" in text
        assert "uv lock --check" in text
        assert "uv sync --frozen" in text


def test_release_workflow_runs_checks_before_the_gate() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch:" in text
    assert "tags:" in text
    assert "pull_request:" not in text
    assert text.index("uv run pytest") < text.index("python -m edi.security.release")
    assert "spikes/p0-qualification/traces/release-security.json" in text


def test_pytest_does_not_collect_the_disclosed_inventory() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests/unit", "tests/integration"]' in text
