"""Memory CLI calls the service and keeps content out of the audit."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from edi.application.state import open_state
from edi.cli.main import main

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
_CONTENT = "private-lesson-body"
_SOURCE = "operator-note"


def test_memory_commands_round_trip_without_auditing_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _out, err = _run(
        tmp_path,
        ["memory", "list", "--scope", "lessons/a"],
        capsys,
    )
    assert code == 1
    assert err == "missing instance: run edi init\n"
    code, _out, _err = _run(tmp_path, ["init"], capsys)
    assert code == 0
    code, created, _err = _run(
        tmp_path,
        [
            "memory",
            "create",
            "--kind",
            "lesson",
            "--content",
            _CONTENT,
            "--source",
            _SOURCE,
            "--scope",
            "lessons/a",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(created)
    assert isinstance(payload, dict)
    assert payload["kind"] == "lesson"
    assert payload["scope"] == "lessons/a"
    assert payload["source"] == _SOURCE
    assert "content" not in payload
    assert _CONTENT not in created
    memory_id = payload["id"]
    assert isinstance(memory_id, str)
    assert _CONTENT not in _audit(tmp_path)
    code, listed, _err = _run(
        tmp_path, ["memory", "list", "--scope", "lessons/a"], capsys
    )
    assert code == 0
    assert memory_id in listed
    assert _CONTENT not in listed
    code, other, _err = _run(
        tmp_path, ["memory", "list", "--scope", "lessons/b"], capsys
    )
    assert code == 0
    assert other == "memory: none\n"
    code, shown, _err = _run(tmp_path, ["memory", "show", memory_id], capsys)
    assert code == 0
    assert f"content: {_CONTENT}" in shown
    assert "predecessor: none" in shown
    code, deleted, _err = _run(tmp_path, ["memory", "delete", memory_id], capsys)
    assert code == 0
    assert _CONTENT not in deleted
    assert "deleted_at: none" not in deleted
    code, after, _err = _run(
        tmp_path, ["memory", "list", "--scope", "lessons/a"], capsys
    )
    assert code == 0
    assert after == "memory: none\n"
    code, inspected, _err = _run(tmp_path, ["memory", "show", memory_id], capsys)
    assert code == 0
    assert f"content: {_CONTENT}" in inspected
    assert "deleted_at: none" not in inspected


def test_memory_refuses_a_scope_that_leaves_the_relative_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _out, _err = _run(tmp_path, ["init"], capsys)
    assert code == 0
    code, _out, err = _run(
        tmp_path,
        [
            "memory",
            "create",
            "--kind",
            "fact",
            "--content",
            "kept",
            "--source",
            _SOURCE,
            "--scope",
            "../outside",
        ],
        capsys,
    )
    assert code == 1
    assert err != ""
    code, _out, _err = _run(tmp_path, ["memory", "show", "missing-id"], capsys)
    assert code == 1


def _audit(tmp_path: Path) -> str:
    opened = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS)
    try:
        rows = opened.connection.execute("SELECT evidence FROM audit_events").fetchall()
    finally:
        opened.close()
    return "\n".join(str(row[0]) for row in rows)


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
