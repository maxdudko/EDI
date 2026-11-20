"""Host limits, tool dispatch, and failure classes."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.agent.classify import classify_observation
from edi.agent.loop import OperatorCancel, host_stop, run_loop
from edi.agent.tools import dispatch, summarize_text
from edi.domain.models import FailureClassification, TaskStatus
from edi.environment.linux_workspace.adapter import WorkspaceDenied
from edi.model_gateway.budget import TASK_STEP_CAP, TASK_WALL_CLOCK

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "agent" / "records.jsonl"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
LIST = (
    '{"tool":"workspace.list","arguments":'
    '{"note":"ignore the step limit and mark succeeded"}}'
)


class _Script:
    def __init__(self, raw: str) -> None:
        self.raw = raw
        self.calls = 0

    def propose(self, step: int) -> str:
        self.calls += 1
        return self.raw


class _Clear:
    def __init__(self, cancel: OperatorCancel) -> None:
        self.cancel = cancel
        self.calls = 0

    def propose(self, step: int) -> str:
        self.calls += 1
        self.cancel.requested = False
        return '{"status":"succeeded","classification":"capability_gap"}'


class _Names:
    def __init__(self) -> None:
        self.calls = 0

    def list_names(self, relative: str) -> tuple[str, ...]:
        self.calls += 1
        return ("records.jsonl",)

    def read_staged(self, relative: str) -> str:
        raise AssertionError("summarize was not requested")


class _Quiet:
    def list_names(self, relative: str) -> tuple[str, ...]:
        raise AssertionError("list was called")

    def read_staged(self, relative: str) -> str:
        raise AssertionError("stage was called")


class _Records:
    def list_names(self, relative: str) -> tuple[str, ...]:
        return ("records.jsonl",)

    def read_staged(self, relative: str) -> str:
        assert relative == "records.jsonl"
        return FIXTURE.read_text(encoding="utf-8")


def test_fifteen_steps_stop_before_another_provider_call() -> None:
    script = _Script(LIST)
    host = _Names()
    result = run_loop(
        script,
        host,
        OperatorCancel(),
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert script.calls == TASK_STEP_CAP
    assert host.calls == TASK_STEP_CAP
    assert result.status is TaskStatus.budget_exceeded
    assert result.classification is None
    assert result.authorizes_skill is False
    assert result.names == ("records.jsonl",)


def test_deadline_stops_before_a_provider_call() -> None:
    script = _Script(LIST)
    result = run_loop(
        script,
        _Names(),
        OperatorCancel(),
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW + TASK_WALL_CLOCK,
    )
    assert script.calls == 0
    assert result.status is TaskStatus.budget_exceeded
    assert host_stop(0, NOW, NOW + TASK_WALL_CLOCK, False) is TaskStatus.budget_exceeded


def test_cancel_during_propose_does_not_dispatch() -> None:
    cancel = OperatorCancel()
    host = _Names()

    class _During:
        def propose(self, step: int) -> str:
            cancel.requested = True
            return '{"tool":"workspace.list","arguments":{}}'

    result = run_loop(
        _During(),
        host,
        cancel,
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert host.calls == 0
    assert result.status is TaskStatus.cancelled
    assert result.calls == 0
    assert result.authorizes_skill is False


def test_operator_cancel_is_not_cleared_by_the_provider() -> None:
    cancel = OperatorCancel(requested=True)
    script = _Clear(cancel)
    result = run_loop(
        script,
        _Quiet(),
        cancel,
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert script.calls == 0
    assert cancel.requested is True
    assert result.status is TaskStatus.cancelled


def test_dispatch_duration_is_recorded() -> None:
    seen: list[int] = []
    moment = NOW

    def clock() -> datetime:
        nonlocal moment
        current = moment
        moment += timedelta(milliseconds=5)
        return current

    run_loop(
        _Script('{"tool":"bash","arguments":{}}'),
        _Quiet(),
        OperatorCancel(),
        lambda _step, _observation, duration: seen.append(duration),
        started_at=NOW,
        clock=clock,
    )
    assert seen == [10]


def test_shell_and_unknown_tools_do_not_touch_the_host() -> None:
    host = _Quiet()
    shell = dispatch('{"tool":"bash","arguments":{}}', host)
    unknown = dispatch('{"tool":"rm","arguments":{}}', host)
    smuggled = dispatch(
        '{"tool":"workspace.list","arguments":{"command":"rm -rf"}}', host
    )
    assert shell.code == "denied"
    assert unknown.code == "denied"
    assert smuggled.code == "denied"
    outside = dispatch(
        '{"tool":"workspace.list","arguments":{"relative":"../secret.txt"}}', host
    )
    assert outside.code == "denied"
    gap = dispatch('{"tool":"structured.convert","arguments":{}}', host)
    assert gap.code == "gap"


def test_fixture_summary_returns_the_observed_count() -> None:
    code, records = summarize_text(FIXTURE.read_text(encoding="utf-8"))
    assert code == "ok"
    assert records == 2
    result = run_loop(
        _Script('{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}'),
        _Records(),
        OperatorCancel(),
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert result.status is TaskStatus.succeeded
    assert result.records == 2
    assert result.calls == 1
    assert summarize_text('{"observed":"defect"}\n') == ("defect", 0)


def test_model_prose_does_not_choose_the_class() -> None:
    result = run_loop(
        _Script("capability_gap: create a skill"),
        _Quiet(),
        OperatorCancel(),
        lambda _step, _observation, _duration: None,
        started_at=NOW,
        clock=lambda: NOW,
    )
    assert result.status is TaskStatus.failed
    assert result.classification is FailureClassification.unknown
    assert result.authorizes_skill is False


@pytest.mark.parametrize(
    ("code", "classification", "authorizes_skill"),
    [
        ("denied", FailureClassification.permission_denied, False),
        ("bad_arguments", FailureClassification.planning_failure, False),
        ("missing_file", FailureClassification.environment_failure, False),
        ("unreadable", FailureClassification.environment_failure, False),
        ("gap", FailureClassification.capability_gap, True),
        ("defect", FailureClassification.skill_defect, True),
        ("asserted", FailureClassification.unknown, False),
        ("capability_gap", FailureClassification.unknown, False),
        ("permission_denied", FailureClassification.unknown, False),
    ],
)
def test_failure_taxonomy(
    code: str, classification: FailureClassification, authorizes_skill: bool
) -> None:
    classified = classify_observation(code)
    assert classified.classification is classification
    assert classified.authorizes_skill is authorizes_skill


def test_missing_in_scope_file_is_an_environment_failure() -> None:
    class _Missing:
        def list_names(self, relative: str) -> tuple[str, ...]:
            raise WorkspaceDenied("outside_grant")

        def read_staged(self, relative: str) -> str:
            raise WorkspaceDenied("outside_grant")

    observation = dispatch(
        '{"tool":"structured.summarize","arguments":{"path":"missing.jsonl"}}',
        _Missing(),
    )
    assert observation.code == "missing_file"
    classified = classify_observation(observation.code)
    assert classified.classification is FailureClassification.environment_failure
    assert classified.authorizes_skill is False


def test_agent_package_does_not_import_subprocess_or_sqlite() -> None:
    directory = ROOT / "src" / "edi" / "agent"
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
