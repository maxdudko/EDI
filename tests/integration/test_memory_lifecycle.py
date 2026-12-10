"""Explicit memory stays in its scope and keeps a correction trail."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application.memory import (
    correct_memory,
    create_memory,
    delete_memory,
    inspect_memory,
    list_memory,
    predecessor_state,
)
from edi.application.state import TrustedState, open_state
from edi.domain.errors import DomainError, DomainErrorCode

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 22, 12, tzinfo=UTC)
LATER = NOW + timedelta(minutes=5)


def test_memory_stays_in_the_requested_scope_with_provenance(tmp_path: Path) -> None:
    state = _open(tmp_path)
    first = create_memory(
        state,
        kind="lesson",
        content="alpha-lesson",
        source="operator-note",
        scope="lessons/a",
        now=NOW,
        actor="operator",
    )
    create_memory(
        state,
        kind="fact",
        content="beta-fact",
        source="other-note",
        scope="lessons/b",
        now=NOW,
        actor="operator",
    )
    found = list_memory(state, "lessons/a", now=NOW)
    assert tuple(item.id for item in found) == (first.id,)
    assert found[0].source == "operator-note"
    assert found[0].edi_instance_id == state.identity.id
    assert found[0].created_at == NOW
    evidence = _evidence(state, "memory.create")
    assert "alpha-lesson" not in evidence
    assert "beta-fact" not in evidence
    assert first.id in evidence
    assert "operator-note" in evidence
    state.close()


def test_correction_and_deletion_keep_the_old_row_out_of_the_live_list(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    original = create_memory(
        state,
        kind="lesson",
        content="original-lesson",
        source="operator-note",
        scope="lessons/a",
        now=NOW,
        actor="operator",
    )
    corrected = correct_memory(
        state,
        original.id,
        content="corrected-lesson",
        source="operator-note",
        now=LATER,
        actor="operator",
    )
    assert corrected.supersedes_id == original.id
    prior = inspect_memory(state, original.id)
    assert prior.item.content == "original-lesson"
    assert prior.item.deleted_at == LATER
    current = inspect_memory(state, corrected.id)
    assert current.predecessor == "present"
    assert tuple(
        item.content for item in list_memory(state, "lessons/a", now=LATER)
    ) == ("corrected-lesson",)
    delete_memory(state, corrected.id, now=LATER, actor="operator")
    assert list_memory(state, "lessons/a", now=LATER) == ()
    assert inspect_memory(state, corrected.id).item.deleted_at == LATER
    state.close()


def test_expired_memory_is_omitted_and_other_actors_do_not_write(
    tmp_path: Path,
) -> None:
    state = _open(tmp_path)
    create_memory(
        state,
        kind="preference",
        content="stale-preference",
        source="operator-note",
        scope="lessons/a",
        now=NOW,
        actor="operator",
        expires_at=NOW,
    )
    assert list_memory(state, "lessons/a", now=NOW) == ()
    with pytest.raises(DomainError) as caught:
        create_memory(
            state,
            kind="fact",
            content="nope",
            source="operator-note",
            scope="lessons/a",
            now=NOW,
            actor="cli",
        )
    assert caught.value.code is DomainErrorCode.invalid_transition
    assert list_memory(state, "lessons/a", now=LATER) == ()
    with pytest.raises(DomainError):
        create_memory(
            state,
            kind="fact",
            content="outside",
            source="operator-note",
            scope="lessons/../secret",
            now=NOW,
            actor="operator",
        )
    state.close()


def test_missing_predecessor_does_not_hide_the_status() -> None:
    assert predecessor_state(None, False) == "none"
    assert predecessor_state("missing", False) == "absent"
    assert predecessor_state("missing", True) == "present"


def test_memory_modules_do_not_import_the_workspace() -> None:
    paths = [
        ROOT / "src" / "edi" / "application" / "memory.py",
        ROOT / "src" / "edi" / "cli" / "memory.py",
    ]
    paths.extend(sorted((ROOT / "src" / "edi" / "memory").glob("*.py")))
    cli = (ROOT / "src" / "edi" / "cli" / "main.py").read_text(encoding="utf-8")
    assert "application.memory" not in cli
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert "linux_workspace" not in node.module


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _evidence(state: TrustedState, action: str) -> str:
    rows = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = ?",
        (action,),
    ).fetchall()
    assert rows
    return "\n".join(str(row[0]) for row in rows)
