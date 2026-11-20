"""Authorized workspace runs and the refusals around them."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from edi.agent.loop import OperatorCancel
from edi.agent.tools import ToolHost
from edi.application.inspection import inspect_task
from edi.application.runtime import (
    LoopResult,
    StructuredRun,
    begin_task,
    create_task,
    run_structured_task,
    run_task,
    workspace_host,
)
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.application.workspace import (
    create_workspace_grant,
    list_workspace_grants,
    revoke_workspace_grant,
)
from edi.cli.main import main
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent, Execution, PermissionGrant
from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.budget import PriceSnapshot, price_from_mapping
from edi.persistence.sqlite.store import transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
RECORDS = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
REPORTS = ROOT / "tests" / "fixtures" / "runtime"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
LATER = NOW + timedelta(minutes=1)
MARKER = "local-provider-fixture"
OUTSIDE = "outside-canary-bytes"
ACTIONS = ("read", "stage_input")


def test_workspace_report(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _bind(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text(OUTSIDE, encoding="utf-8")
    (root / "escape").symlink_to(outside)
    grant = _grant(state, root, NOW, None)
    observed = {
        "authorized": _view(
            _run_file(state, grant.id, "records.jsonl", NOW),
            state,
        )
    }
    observed["outside"] = _view(
        _run_file(state, grant.id, "outside.txt", NOW),
        state,
    )
    observed["parent"] = _view(
        _run_file(state, grant.id, "../outside.txt", NOW),
        state,
    )
    observed["symlink"] = _view(
        _run_file(state, grant.id, "escape", NOW),
        state,
    )
    expired = _grant(state, root, NOW, LATER)
    observed["expired"] = _view(
        _run_file(state, expired.id, "records.jsonl", LATER),
        state,
    )
    observed["revoked"] = _revoke_between(state, root)
    report = {
        key: {field: value for field, value in row.items() if field != "task_id"}
        for key, row in observed.items()
    }
    assert report == json.loads((REPORTS / "workspace_report.json").read_text())
    assert outside.read_text(encoding="utf-8") == OUTSIDE
    for key in ("outside", "parent", "symlink", "expired", "revoked"):
        assert OUTSIDE not in _staged(state, observed[key]["task_id"])
    assert "beta-record" not in _staged(state, observed["expired"]["task_id"])
    assert "beta-record" not in _staged(state, observed["revoked"]["task_id"])
    assert observed["authorized"]["records"] == _record_count()
    stored = "\n".join(
        row[0] for row in state.connection.execute("SELECT evidence FROM audit_events")
    )
    assert MARKER not in stored
    assert "beta-record" not in stored
    assert "gamma-record" not in stored
    state.close()


def test_restart_keeps_the_task_and_grant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = _open(tmp_path)
    root = _bind(tmp_path)
    grant = _grant(state, root, NOW, None)
    task = create_task(state, grant.id, "List the workspace", now=NOW)
    begin_task(state, task.id, now=NOW)
    digest = hashlib.sha256(b"workspace.list").hexdigest()
    evidence = {"decision": "ok", "duration_ms": 0, "tool": "workspace.list"}
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="task.step",
        target=task.id,
        event_time=NOW,
        task_id=task.id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.executions.insert(
            state.connection,
            Execution(
                schema_version=1,
                id=str(uuid4()),
                task_id=task.id,
                step=0,
                tool_digest=digest,
                outcome="ok",
                duration_ms=0,
            ),
        )
        state.audit.append(state.connection, event, secret=MARKER)
    state_dir = state.state_dir
    config_dir = tmp_path / "config"
    state.close()

    reopened = open_state(state_dir, config_dir, MIGRATIONS, now=LATER)
    stored = reopened.tasks.get(reopened.connection, task.id)
    grants = list_workspace_grants(reopened, now=LATER)
    actions = [
        item.action
        for item in reopened.audit.ordered_for_task(reopened.connection, task.id)
    ]
    executions = reopened.executions.list_for_task(reopened.connection, task.id)
    report = {
        "actions": actions,
        "grant": next(item.state for item in grants if item.grant.id == grant.id),
        "show": "interrupted",
        "status": stored.task.status.value,
    }
    assert report == json.loads((REPORTS / "restart_report.json").read_text())
    assert stored.task.id == task.id
    assert stored.task.status.value != "succeeded"
    assert stored.task.workspace_grant_id == grant.id
    assert executions[0].task_id == task.id
    assert all(
        item.task_id == task.id
        for item in reopened.audit.ordered_for_task(reopened.connection, task.id)
    )
    code = main(
        [
            "task",
            "show",
            task.id,
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert f"task_id: {task.id}" in captured.out
    assert "status: interrupted" in captured.out
    reopened.close()


def test_later_revoke_writes_no_output(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _bind(tmp_path)
    original = (root / "records.jsonl").read_bytes()
    grant = create_workspace_grant(
        state,
        root,
        "workspace/logs",
        ("read", "stage_input", "commit_output"),
        actor="operator",
        now=NOW,
    )
    later = NOW + timedelta(minutes=1)
    current = {"at": NOW}

    class _Clock:
        def __call__(self) -> datetime:
            return current["at"]

    class _RevokeOnSecond:
        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self, payload: Mapping[str, object], *, secret: str
        ) -> ProviderResponse:
            self.calls += 1
            tool = "workspace.list" if self.calls == 1 else "structured.summarize"
            path = "" if tool == "workspace.list" else "records.jsonl"
            if self.calls == 2:
                current["at"] = later
                revoke_workspace_grant(state, grant.id, now=later)
            return ProviderResponse(
                _proposal_body(tool, path),
                model_id="gpt-5.6-luna",
                input_tokens=1,
                output_tokens=1,
            )

    run = run_structured_task(
        state,
        grant.id,
        "Summarize the records",
        "records.jsonl",
        cancel=False,
        now=NOW,
        clock=_Clock(),
        price=_published(),
        transport=_RevokeOnSecond(),
        output="summary.json",
    )
    view = _view(run, state)
    assert view["status"] == "failed"
    assert view["authorizes_skill"] is False
    assert view["denial"] == "revoked"
    assert not (root / "summary.json").exists()
    assert (root / "records.jsonl").read_bytes() == original
    state.close()


def _run_file(
    state: TrustedState, grant_id: str, relative: str, now: datetime
) -> StructuredRun:
    return run_structured_task(
        state,
        grant_id,
        "Summarize the records",
        relative,
        cancel=False,
        now=now,
        clock=lambda: now,
        price=_published(),
        transport=_GatewayScript(relative),
    )


class _GatewayScript:
    def __init__(self, relative: str) -> None:
        self._bodies = [
            _proposal_body("workspace.list", ""),
            _proposal_body("structured.summarize", relative),
        ]
        self._last: tuple[Mapping[str, object], str] | None = None

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self._last = (payload, secret)
        if not self._bodies:
            raise AssertionError("transport was called again")
        return ProviderResponse(
            self._bodies.pop(0),
            model_id="gpt-5.6-luna",
            input_tokens=1,
            output_tokens=1,
        )


def _proposal_body(tool: str, path: str) -> str:
    return json.dumps(
        {"path": path, "schema_version": 1, "status": "succeeded", "tool": tool}
    )


def _published() -> PriceSnapshot:
    value = json.loads(
        (ROOT / "tests" / "fixtures" / "provider" / "gpt_5_6_luna.json").read_text(
            encoding="utf-8"
        )
    )
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price


def _revoke_between(state: TrustedState, root: Path) -> dict[str, object]:
    grant = _grant(state, root, NOW, None)
    task = create_task(state, grant.id, "Summarize the records", now=NOW)
    host = _RevokingHost(
        state, grant.id, task.id, state.state_dir / "stage" / task.id, NOW
    )
    result = run_task(
        state,
        task.id,
        _Proposal("records.jsonl"),
        host,
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert host.listed
    return _public(task.id, result, state)


class _RevokingHost:
    """List through the live grant, then revoke before the summary is staged."""

    def __init__(
        self,
        state: TrustedState,
        grant_id: str,
        task_id: str,
        stage: Path,
        now: datetime,
    ) -> None:
        self._inner: ToolHost = workspace_host(state, grant_id, stage, now, task_id)
        self._state = state
        self._grant_id = grant_id
        self._now = now
        self.listed = False

    def list_names(self, relative: str) -> tuple[str, ...]:
        names = self._inner.list_names(relative)
        self.listed = True
        return names

    def read_staged(self, relative: str) -> str:
        revoke_workspace_grant(self._state, self._grant_id, now=self._now)
        return self._inner.read_staged(relative)


class _Proposal:
    def __init__(self, relative: str) -> None:
        self._relative = relative

    def propose(self, step: int) -> str:
        if step == 0:
            payload: dict[str, object] = {"tool": "workspace.list", "arguments": {}}
        else:
            payload = {
                "tool": "structured.summarize",
                "arguments": {"path": self._relative},
            }
        return json.dumps(payload)


def _view(run: StructuredRun, state: TrustedState) -> dict[str, object]:
    return _public(run.task_id, run.result, state)


def _public(task_id: str, result: LoopResult, state: TrustedState) -> dict[str, object]:
    trace = inspect_task(state, task_id)
    return {
        "authorizes_skill": result.authorizes_skill,
        "classification": trace.classification,
        "denial": trace.denial_reason,
        "records": result.records,
        "status": result.status.value,
        "task_id": task_id,
    }


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, MARKER)
    return state


def _bind(tmp_path: Path) -> Path:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    (root / "records.jsonl").write_bytes(RECORDS.read_bytes())
    return root


def _grant(
    state: TrustedState, root: Path, now: datetime, expires_at: datetime | None
) -> PermissionGrant:
    return create_workspace_grant(
        state,
        root,
        "workspace/logs",
        ACTIONS,
        actor="operator",
        now=now,
        expires_at=expires_at,
    )


def _staged(state: TrustedState, task_id: object) -> str:
    root = state.state_dir / "stage" / str(task_id)
    if not root.exists():
        return ""
    chunks: list[str] = []
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            chunks.append(path.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def _record_count() -> int:
    return sum(
        1 for line in RECORDS.read_text(encoding="utf-8").splitlines() if line.strip()
    )
