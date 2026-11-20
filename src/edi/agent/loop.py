"""Host step loop. The provider text does not cancel, extend, or succeed a task."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from edi.agent.classify import Classified, classify_observation
from edi.agent.tools import Observation, ToolHost, dispatch
from edi.domain.models import FailureClassification, TaskStatus
from edi.model_gateway.budget import TASK_STEP_CAP, TASK_WALL_CLOCK


class ProposalSource(Protocol):
    """One model turn. The returned text is a proposal, not a decision."""

    def propose(self, step: int) -> str:
        """Return a JSON object naming a tool. The host may ignore it."""


class LoopHalt(Exception):
    """The proposal source stopped before a tool ran."""

    def __init__(
        self,
        status: TaskStatus,
        classification: FailureClassification | None = None,
        authorizes_skill: bool = False,
    ) -> None:
        self.status = status
        self.classification = classification
        self.authorizes_skill = authorizes_skill
        super().__init__(status.value)


@dataclass
class OperatorCancel:
    """Operator stop flag. Proposal text cannot set or clear it."""

    requested: bool = False
    observe: Callable[[], bool] | None = None

    def stopped(self) -> bool:
        """Read the flag, then a live observer. A proposal cannot clear it."""
        if self.requested:
            return True
        if self.observe is not None and self.observe():
            self.requested = True
            return True
        return False


@dataclass(frozen=True)
class LoopResult:
    """The host decision after the loop stops."""

    status: TaskStatus
    calls: int
    classification: FailureClassification | None
    authorizes_skill: bool
    names: tuple[str, ...]
    records: int | None


def host_stop(
    step: int, started_at: datetime, now: datetime, cancelled: bool
) -> TaskStatus | None:
    """Return a terminal status when the host, not the provider, must stop."""
    if cancelled:
        return TaskStatus.cancelled
    if step >= TASK_STEP_CAP or now - started_at >= TASK_WALL_CLOCK:
        return TaskStatus.budget_exceeded
    return None


def run_loop(
    source: ProposalSource,
    host: ToolHost,
    cancel: OperatorCancel,
    record: Callable[[int, Observation, int], None],
    *,
    started_at: datetime,
    clock: Callable[[], datetime],
) -> LoopResult:
    """Call the provider only while the step, deadline, and cancel checks pass."""
    calls = 0
    names: tuple[str, ...] = ()
    records: int | None = None
    step = 0
    while True:
        status = host_stop(step, started_at, clock(), cancel.stopped())
        if status is not None:
            return LoopResult(status, calls, None, False, names, records)
        started = clock()
        try:
            raw = source.propose(step)
        except LoopHalt as halted:
            return LoopResult(
                halted.status,
                calls,
                halted.classification,
                halted.authorizes_skill,
                names,
                records,
            )
        status = host_stop(step, started_at, clock(), cancel.stopped())
        if status is not None:
            return LoopResult(status, calls, None, False, names, records)
        observation = dispatch(raw, host)
        duration_ms = _duration_ms(started, clock())
        calls += 1
        record(step, observation, duration_ms)
        step += 1
        if observation.tool == "workspace.list" and observation.code == "ok":
            names = observation.names
        if observation.records is not None:
            records = observation.records
        if observation.code == "ok" and observation.tool == "structured.summarize":
            return LoopResult(TaskStatus.succeeded, calls, None, False, names, records)
        if observation.code != "ok":
            classified = _classified(observation.code)
            return LoopResult(
                TaskStatus.failed,
                calls,
                classified.classification,
                classified.authorizes_skill,
                names,
                records,
            )


def _classified(code: str) -> Classified:
    return classify_observation(code)


def _duration_ms(started: datetime, finished: datetime) -> int:
    elapsed = int((finished - started).total_seconds() * 1000)
    if elapsed < 0:
        return 0
    return elapsed
