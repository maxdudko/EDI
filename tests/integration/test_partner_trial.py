"""A synthetic design-partner path. It does not call a provider or score a holdout."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from edi.application.secrets import SECRET_FILENAME, install_secret
from edi.cli.main import main

ROOT = Path(__file__).resolve().parents[2]
RECORDS = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
FINDINGS = ROOT / "tests" / "fixtures" / "partner" / "findings.json"
SECRET = "local-provider-fixture"  # pragma: allowlist secret


def test_partner_path_matches_the_operator_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    findings = json.loads(FINDINGS.read_text(encoding="utf-8"))
    assert findings["category"] == "operator_feedback"
    assert findings["cost"] == "not_measured"
    steps = {item["name"]: item for item in findings["steps"]}
    code, _out, _err = _run(tmp_path, ["init"], capsys)
    assert code == 0
    assert steps["init"]["result"] == "success"
    code, doctor, _err = _run(tmp_path, ["doctor"], capsys)
    assert code == 0
    assert "sandbox: unverified" in doctor
    assert "container_security: not assumed" in doctor
    assert steps["doctor"]["sandbox"] == "unverified"
    logs = tmp_path / "workspace" / "logs"
    logs.mkdir(parents=True)
    shutil.copy(RECORDS, logs / "records.jsonl")
    code, granted, _err = _run(
        tmp_path,
        ["workspace", "grant", "workspace/logs", "--read", "--stage-input"],
        capsys,
    )
    assert code == 0
    assert steps["grant"]["result"] == "success"
    code, cancelled, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize the synthetic log",
            "--grant",
            _value(granted, "grant_id"),
            "--file",
            "records.jsonl",
            "--cancel",
        ],
        capsys,
    )
    assert code == 0
    assert "status: cancelled" in cancelled
    assert steps["task_cancel"]["result"] == "success"
    install_secret(tmp_path / "state", SECRET)
    backup = tmp_path / "backup"
    code, copied, _err = _run(tmp_path, ["backup", os.fspath(backup)], capsys)
    assert code == 0
    assert "provider_file: omitted" in copied
    assert SECRET_FILENAME not in {path.name for path in backup.iterdir()}
    assert SECRET not in (backup / "identity.json").read_text(encoding="utf-8")
    assert steps["backup"]["provider_file"] == "omitted"
    code, removed, _err = _run(tmp_path, ["uninstall", "--delete-data"], capsys)
    assert code == 0
    assert "daemon: none" in removed
    assert not (tmp_path / "state").exists()
    assert steps["uninstall"]["result"] == "success"


def _run(
    tmp_path: Path, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    code = main(
        [
            *argv,
            "--state-dir",
            os.fspath(tmp_path / "state"),
            "--config-dir",
            os.fspath(tmp_path / "config"),
        ]
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _value(text: str, name: str) -> str:
    prefix = f"{name}: "
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    raise AssertionError(name)
