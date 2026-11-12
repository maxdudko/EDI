"""Lock hygiene: the dummy secret is detected, and private runtime paths are ignored."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANARY = Path("tests/fixtures/secret_scan/dummy_secret.txt")
CANARY_EXCLUDE = r"tests/fixtures/secret_scan/dummy_secret\.txt"

IGNORED = (
    "state.sqlite3",
    "local.sqlite",
    "cache.db",
    "state.sqlite3-journal",
    "state.sqlite-wal",
    "state.sqlite-shm",
    "artifacts/bundle.bin",
    "experiments/run-1/out.txt",
    "reports/eval.json",
    "backups/state.sqlite3",
    ".env",
    ".env.local",
    "credentials.json",
    "secrets.toml",
    "keys/dev.pem",
    "keys/dev.key",
)
TRACKED = (
    "src/edi/cli/main.py",
    "config/edi.example.toml",
    "uv.lock",
)


def _scan(args: list[str]) -> dict[str, object]:
    result = subprocess.run(
        ["detect-secrets", "scan", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert isinstance(payload, dict)
    return payload


def test_dummy_secret_fixture_is_detected() -> None:
    report = _scan(["--all-files", str(CANARY)])
    results = report["results"]
    assert isinstance(results, dict)
    assert results


def test_repository_scan_has_no_findings() -> None:
    report = _scan(["--exclude-files", CANARY_EXCLUDE])
    results = report["results"]
    assert results == {}


def test_private_runtime_paths_are_ignored_and_untracked() -> None:
    listed = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    tracked = set(listed.stdout.splitlines())
    for rel in IGNORED:
        ignored = subprocess.run(
            ["git", "check-ignore", "--no-index", "-q", "--", rel],
            cwd=ROOT,
            check=False,
        )
        assert ignored.returncode == 0, rel
        assert rel not in tracked


def test_project_files_are_not_ignored() -> None:
    for rel in TRACKED:
        ignored = subprocess.run(
            ["git", "check-ignore", "--no-index", "-q", "--", rel],
            cwd=ROOT,
            check=False,
        )
        assert ignored.returncode == 1, rel
