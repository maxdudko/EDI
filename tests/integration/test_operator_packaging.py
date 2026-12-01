"""Operator install, consent, and local data lifecycle."""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application.runtime import create_task
from edi.application.secrets import SECRET_FILENAME, install_secret
from edi.application.state import open_state
from edi.cli.main import main
from edi.domain.canonical import seal
from edi.domain.models import Approval, EvaluationReport
from edi.persistence.sqlite.store import (
    activate,
    active_version_id,
    add_skill,
    add_version,
    store_bundle,
)

ROOT = Path(__file__).resolve().parents[2]
OPERATOR = ROOT / "tests" / "fixtures" / "operator"
MIGRATIONS = ROOT / "migrations"
SECRET = "local-provider-fixture"  # pragma: allowlist secret
SKILL = "structured-log-parser"
VERSION = "00000000-0000-4000-8000-000000000010"
_CANCEL = "cancel stops later use and does not delete recorded history"
_REVOKE = "revoke stops later use of this grant and does not delete recorded history"


def test_install_notes_name_the_diagnostic_and_refuse_assumed_security() -> None:
    text = (OPERATOR / "install.txt").read_text(encoding="utf-8")
    assert "uv sync" in text
    assert "edi init" in text
    assert "edi doctor" in text
    assert "no persistent daemon" in text
    assert "does not assume container security" in text


def test_operator_transcript_explains_stop_and_requires_a_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    notes = (OPERATOR / "operator_transcript.txt").read_text(encoding="utf-8")
    assert f"consequence: {_CANCEL}" in notes
    assert f"consequence: {_REVOKE}" in notes
    assert "does not install a skill" in notes
    assert "does not restore user files" in notes
    monkeypatch.chdir(tmp_path)
    (tmp_path / "workspace").mkdir()
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    code, granted, _err = _run(
        tmp_path, ["workspace", "grant", "workspace", "--read"], capsys
    )
    assert code == 0
    grant_id = _value(granted, "grant_id")
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS)
    task = create_task(state, grant_id, "stop this", now=datetime.now(UTC))
    state.close()
    code, cancelled, _err = _run(tmp_path, ["task", "cancel", task.id], capsys)
    assert code == 0
    assert "status: cancelled" in cancelled
    assert f"consequence: {_CANCEL}" in cancelled
    code, revoked, _err = _run(tmp_path, ["workspace", "revoke", grant_id], capsys)
    assert code == 0
    assert "state: revoked" in revoked
    assert f"consequence: {_REVOKE}" in revoked
    code, _out, err = _run(
        tmp_path,
        ["evolution", "decide", "00000000-0000-4000-8000-000000000099"],
        capsys,
    )
    assert code == 1
    assert "choose approve or deny" in err


def test_uninstall_removes_the_secret_and_restore_returns_the_skill(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    guide = (OPERATOR / "lifecycle.txt").read_text(encoding="utf-8")
    assert "EDI_STATE_DIR or ~/.local/share/edi" in guide
    assert "Config is a separate directory." in guide
    assert "provider secret is not copied into a backup" in guide
    assert "no persistent daemon" in guide
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    install_secret(tmp_path / "state", SECRET)
    _activate(tmp_path)
    backup = tmp_path / "backup"
    assert _run(tmp_path, ["backup", os.fspath(backup)], capsys)[0] == 0
    names = sorted(path.name for path in backup.iterdir())
    assert SECRET_FILENAME not in names
    assert SECRET not in (backup / "config.json").read_text(encoding="utf-8")
    assert SECRET not in (backup / "identity.json").read_text(encoding="utf-8")
    code, _out, err = _run(tmp_path, ["uninstall"], capsys)
    assert code == 1
    assert "uninstall requires --delete-data" in err
    assert (tmp_path / "state" / SECRET_FILENAME).is_file()
    code, removed, _err = _run(tmp_path, ["uninstall", "--delete-data"], capsys)
    assert code == 0
    assert "daemon: none" in removed
    assert not (tmp_path / "state").exists()
    assert not (tmp_path / "config").exists()
    code, restored, _err = _run(tmp_path, ["restore", os.fspath(backup)], capsys)
    assert code == 0
    assert "provider_file: absent" in restored
    assert not (tmp_path / "state" / SECRET_FILENAME).exists()
    opened = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS)
    try:
        assert active_version_id(opened.connection, SKILL) == VERSION
    finally:
        opened.close()


def _activate(tmp_path: Path) -> None:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS)
    data = b'{"bundle":"sealed"}'
    digest = hashlib.sha256(data).hexdigest()
    store = tmp_path / "state" / "artifacts"
    now = datetime.now(UTC)
    add_skill(state.connection, SKILL)
    store_bundle(store, data, digest)
    add_version(state.connection, VERSION, SKILL, digest, "awaiting_approval")
    report = EvaluationReport.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000005",
            "run_id": "00000000-0000-4000-8000-000000000004",
            "candidate_digest": digest,
            "baseline": "unsupported",
            "protocol_digest": "cd" * 32,
            "image_digest": "ef" * 32,
            "verdict": "PASS",
        }
    )
    approval = Approval.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000006",
            "run_id": report.run_id,
            "candidate_digest": digest,
            "report_digest": seal(report.model_dump(mode="json"))[1],
            "permission_digest": "ab" * 32,
            "decision": "APPROVED",
            "expires_at": now + timedelta(days=1),
            "consumed_at": None,
        }
    )
    activate(state.connection, store, SKILL, VERSION, digest, report, approval, now)
    state.close()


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
