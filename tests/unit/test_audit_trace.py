"""Redacted projection of a task trace."""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path

from edi.audit.trace import project_trace, render_trace
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "audit" / "sanitized_trace.json"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
MARKER = "local-provider-fixture"
INSTANCE = "00000000-0000-4000-8000-000000000001"
TASK = "00000000-0000-4000-8000-000000000002"


def test_projector_matches_the_sanitized_trace() -> None:
    trace = project_trace(
        INSTANCE,
        TASK,
        f"Summarize {MARKER}",
        "failed",
        _events(),
        secret=MARKER,
    )
    rendered = render_trace(trace)
    assert rendered == FIXTURE.read_text(encoding="utf-8").strip()
    assert MARKER not in rendered
    assert "beta-record" not in rendered
    assert trace.model_calls[0].usage_status == "unknown"
    assert trace.model_calls[0].estimated_usd != "0"


def test_refused_step_is_the_denial_when_no_workspace_event_exists() -> None:
    event = _event(
        "task.step",
        {"decision": "denied", "duration_ms": 1, "tool": "bash"},
        "00000000-0000-4000-8000-000000000009",
    )
    trace = project_trace(INSTANCE, TASK, "List", "failed", (event,), secret="")
    assert trace.denial_reason == "denied"
    assert trace.steps[0].tool == "bash"


def test_audit_package_does_not_import_subprocess_or_sqlite() -> None:
    directory = ROOT / "src" / "edi" / "audit"
    for path in directory.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = {node.module.split(".", maxsplit=1)[0]}
            else:
                continue
            assert "sqlite3" not in names
            assert "subprocess" not in names


def _events() -> tuple[AuditEvent, ...]:
    return (
        _event(
            "task.step",
            {
                "content": "beta-record",
                "decision": "ok",
                "duration_ms": 0,
                "tool": "workspace.list",
            },
            "00000000-0000-4000-8000-000000000003",
        ),
        _event(
            "task.step",
            {
                "decision": "denied",
                "duration_ms": 4,
                "tool": "structured.summarize",
            },
            "00000000-0000-4000-8000-000000000004",
        ),
        _event(
            "workspace.denied",
            {"reason": "operation_denied", "text": "beta-record"},
            "00000000-0000-4000-8000-000000000005",
        ),
        _event(
            "task.outcome",
            {
                "authorizes_skill": False,
                "classification": "permission_denied",
                "status": "failed",
            },
            "00000000-0000-4000-8000-000000000006",
        ),
        _event(
            "model.call",
            {
                "body": "beta-record",
                "estimated_usd": "0.001",
                "input_tokens": 8,
                "model_id": "gpt-5.6-luna",
                "outcome": "ok",
                "output_tokens": 4,
                "provider": f"openai-{MARKER}",
                "usage_status": "unknown",
            },
            "00000000-0000-4000-8000-000000000007",
        ),
    )


def _event(action: str, evidence: dict[str, object], event_id: str) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=event_id,
        edi_instance_id=INSTANCE,
        actor="application",
        action=action,
        target=TASK,
        event_time=NOW,
        task_id=TASK,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
