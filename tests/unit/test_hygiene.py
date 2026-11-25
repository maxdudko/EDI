"""Lock hygiene: the dummy secret is detected, and private runtime paths are ignored."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANARY = Path("tests/fixtures/secret_scan/dummy_secret.txt")
CANARY_EXCLUDE = r"tests/fixtures/secret_scan/dummy_secret\.txt"
# Recorded content hashes and digests are SHA-256 values, not credentials.
DIGEST_LINE = r'"(?:content_hash|[A-Za-z0-9_]*digest)"\s*:\s*"[0-9a-fA-F]{64}"'
PLAIN_DIGEST_LINE = (
    r"^(?:active_digest|digest|manual digest reused) = \"[0-9a-fA-F]{64}\"$"
)
# Doctor and identity print these statuses. They are not credential values.
# The INI transformer quotes that status before the keyword check.
SECRET_STATUS_LINE = r'^secret(?:: | = ")(?:absent|present|unreadable)"?$'
# A workspace.commit audit decision is the committed digest.
DECISION_DIGEST_LINE = r'"decision":"[0-9a-fA-F]{64}"'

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


def _scan(args: list[str], cwd: Path = ROOT) -> dict[str, object]:
    result = subprocess.run(
        ["detect-secrets", "scan", *args],
        cwd=cwd,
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
    report = _scan(
        [
            "--exclude-files",
            CANARY_EXCLUDE,
            "--exclude-lines",
            DIGEST_LINE,
            "--exclude-lines",
            PLAIN_DIGEST_LINE,
            "--exclude-lines",
            SECRET_STATUS_LINE,
            "--exclude-lines",
            DECISION_DIGEST_LINE,
        ]
    )
    results = report["results"]
    assert results == {}


def test_digest_line_exclude_does_not_hide_other_hex(tmp_path: Path) -> None:
    content_hash = hashlib.sha256(b"edi-content-hash-line").hexdigest()
    trace_digest = hashlib.sha256(b"edi-trace-digest-line").hexdigest()
    token = hashlib.sha256(b"edi-other-hex-line").hexdigest()
    sample = tmp_path / "sample.json"
    sample.write_text(
        "{\n"
        f'  "content_hash": "{content_hash}",\n'
        f'  "trace_digest": "{trace_digest}",\n'
        f'  "token": "{token}"\n'
        "}\n",
        encoding="utf-8",
    )
    report = _scan(
        ["--all-files", "--exclude-lines", DIGEST_LINE, sample.name],
        cwd=tmp_path,
    )
    results = report["results"]
    assert isinstance(results, dict)
    findings = results[sample.name]
    assert isinstance(findings, list)
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, dict)
    assert finding["type"] == "Hex High Entropy String"
    assert finding["line_number"] == 4


def test_plain_digest_exclude_does_not_hide_other_hex(tmp_path: Path) -> None:
    digest = hashlib.sha256(b"edi-plain-digest-line").hexdigest()
    token = hashlib.sha256(b"edi-plain-token-line").hexdigest()
    sample = tmp_path / "sample.txt"
    sample.write_text(f"digest: {digest}\ntoken: {token}\n", encoding="utf-8")
    report = _scan(
        ["--all-files", "--exclude-lines", PLAIN_DIGEST_LINE, sample.name],
        cwd=tmp_path,
    )
    results = report["results"]
    assert isinstance(results, dict)
    findings = results[sample.name]
    assert isinstance(findings, list)
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, dict)
    assert finding["type"] == "Hex High Entropy String"
    assert finding["line_number"] == 2


def test_secret_status_line_exclude_does_not_hide_a_value(tmp_path: Path) -> None:
    sample = tmp_path / "doctor.txt"
    sample.write_text(
        "instance: missing\nsecret: absent\npassword: hunter2hunter2\n",
        encoding="utf-8",
    )
    report = _scan(
        ["--all-files", "--exclude-lines", SECRET_STATUS_LINE, sample.name],
        cwd=tmp_path,
    )
    results = report["results"]
    assert isinstance(results, dict)
    findings = results[sample.name]
    assert isinstance(findings, list)
    assert findings
    lines = set()
    for finding in findings:
        assert isinstance(finding, dict)
        assert finding["type"] == "Secret Keyword"
        lines.add(finding["line_number"])
    assert lines == {3}


def test_decision_digest_exclude_does_not_hide_other_hex(tmp_path: Path) -> None:
    digest = hashlib.sha256(b"edi-decision-digest").hexdigest()
    token = hashlib.sha256(b"edi-decision-token").hexdigest()
    sample = tmp_path / "audit.txt"
    sample.write_text(
        f'{{"decision":"{digest}"}}\n{{"token":"{token}"}}\n',
        encoding="utf-8",
    )
    report = _scan(
        ["--all-files", "--exclude-lines", DECISION_DIGEST_LINE, sample.name],
        cwd=tmp_path,
    )
    results = report["results"]
    assert isinstance(results, dict)
    findings = results[sample.name]
    assert isinstance(findings, list)
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, dict)
    assert finding["type"] == "Hex High Entropy String"
    assert finding["line_number"] == 2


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
