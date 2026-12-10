"""CLI commands call application services and stay offline."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from edi.application.config import config_path, load_config, save_config
from edi.application.runtime import begin_task, create_task
from edi.application.secrets import install_secret
from edi.application.state import open_state
from edi.application.workspace import list_workspace_grants
from edi.cli import main as cli_main
from edi.cli.main import main
from edi.domain.canonical import canonical_bytes
from edi.model_gateway.adapter import ProviderResponse

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
RECORDS = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
FIXTURES = ROOT / "tests" / "fixtures" / "cli"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MARKER = "local-provider-fixture"


def test_doctor_on_an_empty_directory_names_init(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _err = _run(tmp_path, ["doctor"], capsys)
    assert code == 0
    assert out == _doctor_text("doctor_missing.txt")
    assert "sandbox: unverified" in out
    assert "container_security: not assumed" in out
    assert not (tmp_path / "state" / "identity.json").exists()


def test_doctor_on_a_new_instance_stays_unverified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, init, _err = _run(tmp_path, ["init"], capsys)
    assert code == 0
    code, out, _err = _run(tmp_path, ["doctor"], capsys)
    assert code == 0
    assert out == _doctor_text(
        "doctor_ready.txt", instance=_value(init, "edi_instance_id")
    )
    assert "edi-evaluator" not in out


def test_doctor_recomputes_a_release_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "release.json"
    _write_release(report, confinement="PASS", allowed=True)
    code, out, _err = _run(
        tmp_path, ["doctor", "--qualification", os.fspath(report)], capsys
    )
    assert code == 0
    assert "sandbox: verified" in out
    assert "container_security: not assumed" in out
    assert "QUALIFIED" not in out
    assert "edi-evaluator" not in out


def test_doctor_ignores_a_true_flag_when_confinement_failed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "release.json"
    _write_release(report, confinement="FAIL", allowed=True)
    code, out, _err = _run(
        tmp_path, ["doctor", "--qualification", os.fspath(report)], capsys
    )
    assert code == 0
    assert "sandbox: unverified" in out
    assert "container_security: not assumed" in out


def test_doctor_rejects_a_bad_image_digest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "release.json"
    _write_release(report, confinement="PASS", allowed=True, image="not-a-digest")
    code, out, _err = _run(
        tmp_path, ["doctor", "--qualification", os.fspath(report)], capsys
    )
    assert code == 0
    assert "sandbox: unverified" in out


def test_doctor_missing_report_stays_unverified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "absent.json"
    code, out, _err = _run(
        tmp_path, ["doctor", "--qualification", os.fspath(missing)], capsys
    )
    assert code == 0
    assert "sandbox: unverified" in out
    assert not missing.exists()


def test_shell_flag_and_symlink_do_not_grant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    code, _out, _err = _run(tmp_path, ["init"], capsys)
    assert code == 0
    before = _grant_count(tmp_path)
    code, _out, _err = _run(
        tmp_path, ["workspace", "grant", "workspace/logs", "--shell"], capsys
    )
    assert code == 2
    assert _grant_count(tmp_path) == before
    linked = tmp_path / "workspace"
    linked.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (linked / "logs").symlink_to(outside)
    code, _out, err = _run(
        tmp_path, ["workspace", "grant", "workspace/logs", "--read"], capsys
    )
    assert code == 1
    assert "outside_grant" in err
    assert _grant_count(tmp_path) == before
    code, _out, err = _run(
        tmp_path, ["workspace", "grant", "/tmp/edi-outside", "--read"], capsys
    )
    assert code == 1
    assert "outside_grant" in err
    assert _grant_count(tmp_path) == before


def test_structured_task_and_redacted_inspection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    install_secret(state, MARKER)
    _write_price(tmp_path / "config")
    script = _RunScript()
    monkeypatch.setattr(cli_main, "default_transport", lambda _secret: script)
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    code, granted, _err = _run(
        tmp_path,
        ["workspace", "grant", "workspace/logs", "--read", "--stage-input"],
        capsys,
    )
    assert code == 0
    assert "state: active" in granted
    grant_id = _value(granted, "grant_id")
    code, ran, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            f"Summarize {MARKER}",
            "--grant",
            grant_id,
            "--file",
            "records.jsonl",
        ],
        capsys,
    )
    assert code == 0
    _assert_lines(ran, FIXTURES / "task_succeeded.txt")
    assert MARKER not in ran
    assert "beta-record" not in ran
    encoded = json.dumps(script.payloads)
    assert MARKER not in encoded
    assert "beta-record" not in encoded
    assert script.calls == 2
    task_id = _value(ran, "task_id")
    code, shown, _err = _run(tmp_path, ["task", "show", task_id], capsys)
    assert code == 0
    _assert_lines(shown, FIXTURES / "task_show.txt")
    assert MARKER not in shown
    assert "beta-record" not in shown
    code, audited, _err = _run(tmp_path, ["audit", task_id, "--json"], capsys)
    assert code == 0
    assert audited == (FIXTURES / "audit.json").read_text(encoding="utf-8")
    assert MARKER not in audited
    assert "beta-record" not in audited
    code, listed, _err = _run(tmp_path, ["task", "list"], capsys)
    assert code == 0
    assert task_id in listed
    assert "status: succeeded" in listed
    assert MARKER not in listed
    code, configured, _err = _run(tmp_path, ["config"], capsys)
    assert code == 0
    assert "permission_refs:" in configured
    assert MARKER not in configured
    missing = _run(tmp_path / "empty", ["task", "list"], capsys)
    assert missing[0] == 1
    assert missing[2] == "missing instance: run edi init\n"


def test_cancel_does_not_ask_the_proposal_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    code, granted, _err = _run(
        tmp_path,
        ["workspace", "grant", "workspace/logs", "--read", "--stage-input"],
        capsys,
    )
    assert code == 0
    grant_id = _value(granted, "grant_id")
    code, ran, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize records",
            "--grant",
            grant_id,
            "--file",
            "records.jsonl",
            "--cancel",
        ],
        capsys,
    )
    assert code == 0
    assert "status: cancelled" in ran
    assert "records: none" in ran
    assert "records: 2" not in ran
    assert "beta-record" not in ran
    task_id = _value(ran, "task_id")
    opened = open_state(state, tmp_path / "config", MIGRATIONS, now=NOW)
    try:
        assert opened.executions.list_for_task(opened.connection, task_id) == ()
    finally:
        opened.close()


def test_cancel_command_stops_a_created_task_and_keeps_interrupted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    config = tmp_path / "config"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    code, granted, _err = _run(
        tmp_path, ["workspace", "grant", "workspace/logs", "--read"], capsys
    )
    assert code == 0
    opened = open_state(state, config, MIGRATIONS, now=NOW)
    try:
        created = create_task(
            opened, _value(granted, "grant_id"), "Leave created", now=NOW
        )
        running = create_task(
            opened, created.workspace_grant_id, "Leave running", now=NOW
        )
        begin_task(opened, running.id, now=NOW)
    finally:
        opened.close()
    code, cancelled, _err = _run(tmp_path, ["task", "cancel", created.id], capsys)
    assert code == 0
    assert "status: cancelled" in cancelled
    assert _run(tmp_path, ["task", "list"], capsys)[0] == 0
    code, interrupted, _err = _run(tmp_path, ["task", "cancel", running.id], capsys)
    assert code == 0
    assert "status: interrupted" in interrupted
    assert "status: cancelled" not in interrupted


def test_output_commit_and_the_refusals_around_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    install_secret(state, MARKER)
    _write_price(tmp_path / "config")
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    original = (root / "records.jsonl").read_bytes()
    kept = b"keep-existing"
    (root / "summary.json").write_bytes(kept)
    script = _RepeatScript()
    monkeypatch.setattr(cli_main, "default_transport", lambda _secret: script)
    code, granted, _err = _run(
        tmp_path,
        [
            "workspace",
            "grant",
            "workspace/logs",
            "--read",
            "--stage-input",
            "--commit-output",
        ],
        capsys,
    )
    assert code == 0
    grant_id = _value(granted, "grant_id")
    code, blocked, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize records",
            "--grant",
            grant_id,
            "--file",
            "records.jsonl",
            "--output",
            "summary.json",
        ],
        capsys,
    )
    assert code == 1
    assert "status: failed" in blocked
    assert (root / "summary.json").read_bytes() == kept
    assert (root / "records.jsonl").read_bytes() == original
    (root / "summary.json").unlink()
    code, ran, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize records",
            "--grant",
            grant_id,
            "--file",
            "records.jsonl",
            "--output",
            "summary.json",
        ],
        capsys,
    )
    body = canonical_bytes({"records": 2, "schema_version": 1})
    assert code == 0
    assert "status: succeeded" in ran
    assert "output: summary.json" in ran
    assert f"digest: {hashlib.sha256(body).hexdigest()}" in ran
    assert (root / "summary.json").read_bytes() == body
    assert (root / "records.jsonl").read_bytes() == original
    assert script.calls == 4


def test_missing_commit_action_does_not_send(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    install_secret(state, MARKER)
    _write_price(tmp_path / "config")
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    script = _RunScript()
    monkeypatch.setattr(cli_main, "default_transport", lambda _secret: script)
    code, granted, _err = _run(
        tmp_path,
        ["workspace", "grant", "workspace/logs", "--read", "--stage-input"],
        capsys,
    )
    assert code == 0
    code, ran, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize records",
            "--grant",
            _value(granted, "grant_id"),
            "--file",
            "records.jsonl",
            "--output",
            "summary.json",
        ],
        capsys,
    )
    assert code == 1
    assert "status: failed" in ran
    assert "denial: operation_denied" in ran
    assert script.calls == 0
    assert not (root / "summary.json").exists()


def test_denied_task_exits_nonzero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    install_secret(state, MARKER)
    _write_price(tmp_path / "config")
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    shutil.copy(RECORDS, root / "records.jsonl")
    script = _FileScript("../outside.txt")
    monkeypatch.setattr(cli_main, "default_transport", lambda _secret: script)
    code, granted, _err = _run(
        tmp_path,
        ["workspace", "grant", "workspace/logs", "--read", "--stage-input"],
        capsys,
    )
    assert code == 0
    code, ran, _err = _run(
        tmp_path,
        [
            "task",
            "run",
            "Summarize records",
            "--grant",
            _value(granted, "grant_id"),
            "--file",
            "../outside.txt",
        ],
        capsys,
    )
    assert code == 1
    assert "status: failed" in ran


def test_expires_at_is_shown_and_a_past_expiry_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    assert _run(tmp_path, ["init"], capsys)[0] == 0
    before = _grant_count(tmp_path)
    code, _out, err = _run(
        tmp_path,
        [
            "workspace",
            "grant",
            "workspace/logs",
            "--read",
            "--expires-at",
            "2020-01-01T00:00:00+00:00",
        ],
        capsys,
    )
    assert code == 1
    assert "expired" in err
    assert _grant_count(tmp_path) == before
    code, _out, err = _run(
        tmp_path,
        [
            "workspace",
            "grant",
            "workspace/logs",
            "--read",
            "--expires-at",
            "2099-01-01T00:00:00",
        ],
        capsys,
    )
    assert code == 1
    assert "timezone" in err
    assert _grant_count(tmp_path) == before
    code, granted, _err = _run(
        tmp_path,
        [
            "workspace",
            "grant",
            "workspace/logs",
            "--read",
            "--expires-at",
            "2099-01-01T00:00:00+00:00",
        ],
        capsys,
    )
    assert code == 0
    assert "expires_at: 2099-01-01T00:00:00+00:00" in granted
    code, listed, _err = _run(tmp_path, ["workspace", "list"], capsys)
    assert code == 0
    assert "expires_at: 2099-01-01T00:00:00+00:00" in listed
    assert "state: active" in listed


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


def _grant_count(tmp_path: Path) -> int:
    opened = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    try:
        return len(list_workspace_grants(opened, now=NOW))
    finally:
        opened.close()


def _write_release(
    path: Path, *, confinement: str, allowed: bool, image: str | None = None
) -> None:
    digest = "sha256:" + ("ab" * 32) if image is None else image
    payload = {
        "controls": [
            {"name": "confinement", "reason": "guest_kernel", "status": confinement}
        ],
        "image_digest": digest,
        "qualified": allowed,
        "release_allowed": allowed,
        "residual": ["The in-repository corpus is not an official holdout."],
        "schema_version": 1,
        "source": "doctor-test",
    }
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def _doctor_text(name: str, instance: str = "") -> str:
    version = sys.version_info
    return (
        (FIXTURES / name)
        .read_text(encoding="utf-8")
        .format(
            python=f"{version.major}.{version.minor}.{version.micro}",
            sqlite=sqlite3.sqlite_version,
            instance=instance,
        )
    )


def _value(text: str, name: str) -> str:
    prefix = f"{name}: "
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    raise AssertionError(name)


def _assert_lines(text: str, fixture: Path) -> None:
    expected = fixture.read_text(encoding="utf-8").splitlines()
    lines = text.splitlines()
    index = 0
    for line in lines:
        if index < len(expected) and line == expected[index]:
            index += 1
    assert index == len(expected)


def _write_price(config: Path) -> None:
    current = load_config(config_path(config))
    save_config(
        config_path(config),
        current.model_copy(
            update={
                "model_id": "gpt-5.6-luna",
                "price_quoted_on": "2026-11-13",
                "provider": "openai",
                "usd_per_million_input": Decimal("0.20"),
                "usd_per_million_output": Decimal("1.20"),
            }
        ),
    )


class _RepeatScript:
    def __init__(self) -> None:
        self.payloads: list[Mapping[str, object]] = []

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        if secret != MARKER:
            raise AssertionError("secret was not passed to the transport")
        tool = (
            "workspace.list" if len(self.payloads) % 2 == 1 else "structured.summarize"
        )
        path = "" if tool == "workspace.list" else "records.jsonl"
        return _proposal(tool, path)

    @property
    def calls(self) -> int:
        return len(self.payloads)


class _FileScript:
    def __init__(self, relative: str) -> None:
        self.payloads: list[Mapping[str, object]] = []
        self._relative = relative

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        tool = "workspace.list" if len(self.payloads) == 1 else "structured.summarize"
        path = "" if tool == "workspace.list" else self._relative
        return _proposal(tool, path)


class _RunScript:
    def __init__(self) -> None:
        self.payloads: list[Mapping[str, object]] = []
        self._bodies = [
            _proposal("workspace.list", ""),
            _proposal("structured.summarize", "records.jsonl"),
        ]

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        if secret != MARKER:
            raise AssertionError("secret was not passed to the transport")
        if not self._bodies:
            raise AssertionError("transport was called again")
        return self._bodies.pop(0)

    @property
    def calls(self) -> int:
        return len(self.payloads)


def _proposal(tool: str, path: str) -> ProviderResponse:
    body = json.dumps(
        {"path": path, "schema_version": 1, "status": "succeeded", "tool": tool}
    )
    return ProviderResponse(
        body, model_id="gpt-5.6-luna", input_tokens=8, output_tokens=4
    )
