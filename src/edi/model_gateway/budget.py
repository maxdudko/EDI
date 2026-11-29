"""Host-side reservations for the frozen eval-plan §7 ceilings.

The dollar, call, and token numbers are those ceilings. They are not a new gate.
A missing price or a missing token ceiling does not become a zero-cost call.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from enum import StrEnum


class BudgetScope(StrEnum):
    task = "task"
    evolution = "evolution"


class UsageStatus(StrEnum):
    measured = "measured"
    estimated = "estimated"
    unknown = "unknown"


class BudgetStop(Exception):
    """A call must not be sent, or a later call is blocked."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class BudgetCaps:
    usd: Decimal
    calls: int
    input_tokens: int
    output_tokens: int


# eval-plan.md §7.1. These ceilings are not a new gate.
TASK_CAPS = BudgetCaps(Decimal("1.00"), 8, 40_000, 12_000)
EVOLUTION_CAPS = BudgetCaps(Decimal("5.00"), 20, 120_000, 40_000)
TASK_STEP_CAP = 15
EVOLUTION_STEP_CAP = 30
TASK_WALL_CLOCK = timedelta(minutes=5)
EVOLUTION_WALL_CLOCK = timedelta(minutes=20)


@dataclass(frozen=True)
class PriceSnapshot:
    provider: str
    model_id: str
    usd_per_million_input: Decimal
    usd_per_million_output: Decimal
    quoted_on: str
    source: str


@dataclass(frozen=True)
class TokenCeiling:
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class UsageRecord:
    model_id: str
    input_tokens: int | None
    output_tokens: int | None
    status: UsageStatus
    retry_count: int


@dataclass(frozen=True)
class Reservation:
    input_tokens: int
    output_tokens: int
    estimated_usd: Decimal
    price: PriceSnapshot


@dataclass
class _Hold:
    input_tokens: int
    output_tokens: int
    estimated_usd: Decimal


class Ledger:
    """One ordinary task or one EvolutionRun."""

    def __init__(self, scope: BudgetScope) -> None:
        self.scope = scope
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.spent_usd = Decimal(0)
        self.blocked = False
        self.steps = 0
        self._hold: _Hold | None = None

    @property
    def caps(self) -> BudgetCaps:
        if self.scope is BudgetScope.task:
            return TASK_CAPS
        return EVOLUTION_CAPS

    def reserve(
        self,
        price: PriceSnapshot | None,
        ceiling: TokenCeiling | None,
    ) -> Reservation:
        """Hold a pessimistic charge. Refusal leaves the ledger unchanged."""
        if self.blocked:
            raise BudgetStop("unknown_usage")
        if self._hold is not None:
            raise BudgetStop("reservation_open")
        if price is None:
            raise BudgetStop("unknown_price")
        if ceiling is None or ceiling.input_tokens < 0 or ceiling.output_tokens < 0:
            raise BudgetStop("unknown_usage")
        estimated = estimate_usd(price, ceiling.input_tokens, ceiling.output_tokens)
        if not self._fits(ceiling.input_tokens, ceiling.output_tokens, estimated, 1):
            raise BudgetStop("over_cap")
        self.calls += 1
        self.steps += 1
        self._hold = _Hold(ceiling.input_tokens, ceiling.output_tokens, estimated)
        return Reservation(
            ceiling.input_tokens,
            ceiling.output_tokens,
            estimated,
            price,
        )

    def settle(self, reservation: Reservation, record: UsageRecord) -> None:
        """Replace a hold with measured usage, or keep it for a failure."""
        hold = self._require_hold(reservation)
        input_tokens = record.input_tokens
        output_tokens = record.output_tokens
        if (
            record.status is UsageStatus.measured
            and input_tokens is not None
            and output_tokens is not None
            and input_tokens >= 0
            and output_tokens >= 0
        ):
            self._hold = None
            self.input_tokens += input_tokens
            self.output_tokens += output_tokens
            self.spent_usd += estimate_usd(
                reservation.price,
                input_tokens,
                output_tokens,
            )
            return
        self._consume(hold)
        if record.status is not UsageStatus.estimated:
            self.blocked = True

    def _require_hold(self, reservation: Reservation) -> _Hold:
        hold = self._hold
        if hold is None:
            raise BudgetStop("reservation_open")
        if (
            hold.input_tokens != reservation.input_tokens
            or hold.output_tokens != reservation.output_tokens
            or hold.estimated_usd != reservation.estimated_usd
        ):
            raise BudgetStop("reservation_open")
        return hold

    def _consume(self, hold: _Hold) -> None:
        self.input_tokens += hold.input_tokens
        self.output_tokens += hold.output_tokens
        self.spent_usd += hold.estimated_usd
        self._hold = None

    def _fits(
        self,
        extra_input: int,
        extra_output: int,
        extra_usd: Decimal,
        extra_calls: int,
    ) -> bool:
        hold = self._hold
        held_input = 0 if hold is None else hold.input_tokens
        held_output = 0 if hold is None else hold.output_tokens
        held_usd = Decimal(0) if hold is None else hold.estimated_usd
        caps = self.caps
        step_cap = (
            EVOLUTION_STEP_CAP if self.scope is BudgetScope.evolution else TASK_STEP_CAP
        )
        return (
            self.calls + extra_calls <= caps.calls
            and self.steps + 1 <= step_cap
            and self.input_tokens + held_input + extra_input <= caps.input_tokens
            and self.output_tokens + held_output + extra_output <= caps.output_tokens
            and self.spent_usd + held_usd + extra_usd <= caps.usd
        )

    def snapshot(self) -> dict[str, object]:
        """Counters for one run. An open reservation is not included."""
        return {
            "blocked": self.blocked,
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "spent_usd": format(self.spent_usd, "f"),
            "steps": self.steps,
        }

    @classmethod
    def restore(cls, scope: BudgetScope, payload: Mapping[str, object]) -> Ledger:
        """Rebuild counters. A missing field is unreadable usage."""
        ledger = cls(scope)
        try:
            ledger.calls = _counter(payload.get("calls"))
            ledger.input_tokens = _counter(payload.get("input_tokens"))
            ledger.output_tokens = _counter(payload.get("output_tokens"))
            ledger.steps = _counter(payload.get("steps"))
            spent = payload.get("spent_usd")
            if not isinstance(spent, str):
                raise TypeError("spent amount is missing")
            ledger.spent_usd = Decimal(spent)
        except (ArithmeticError, TypeError, ValueError) as exc:
            raise ValueError("usage is unreadable") from exc
        ledger.blocked = payload.get("blocked") is True
        return ledger

    def absorb(self, other: Ledger) -> None:
        """Keep the higher counter from each ledger. A lower value cannot reset spend."""
        if other.scope is not self.scope:
            raise BudgetStop("over_cap")
        self.calls = max(self.calls, other.calls)
        self.input_tokens = max(self.input_tokens, other.input_tokens)
        self.output_tokens = max(self.output_tokens, other.output_tokens)
        self.steps = max(self.steps, other.steps)
        self.spent_usd = max(self.spent_usd, other.spent_usd)
        self.blocked = self.blocked or other.blocked


def _counter(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("usage counter is unreadable")
    return value


def estimate_usd(
    price: PriceSnapshot, input_tokens: int, output_tokens: int
) -> Decimal:
    million = Decimal(1_000_000)
    return (
        Decimal(input_tokens) * price.usd_per_million_input
        + Decimal(output_tokens) * price.usd_per_million_output
    ) / million


def fits_frozen_caps(price: PriceSnapshot) -> bool:
    """Whether one full token ceiling at this price still fits each dollar cap."""
    for scope in (BudgetScope.task, BudgetScope.evolution):
        ledger = Ledger(scope)
        caps = ledger.caps
        try:
            ledger.reserve(price, TokenCeiling(caps.input_tokens, caps.output_tokens))
        except BudgetStop:
            return False
    return True


def price_from_mapping(value: Mapping[str, object]) -> PriceSnapshot | None:
    raw_input = value.get("usd_per_million_input")
    raw_output = value.get("usd_per_million_output")
    if raw_input is None or raw_output is None:
        return None
    return PriceSnapshot(
        provider=str(value["provider"]),
        model_id=str(value["model_id"]),
        usd_per_million_input=Decimal(str(raw_input)),
        usd_per_million_output=Decimal(str(raw_output)),
        quoted_on=str(value["quoted_on"]),
        source=str(value.get("source", "")),
    )


def usage_from_mapping(value: Mapping[str, object]) -> UsageRecord:
    raw_input = value.get("input_tokens")
    raw_output = value.get("output_tokens")
    return UsageRecord(
        model_id=str(value["model_id"]),
        input_tokens=None if raw_input is None else int(str(raw_input)),
        output_tokens=None if raw_output is None else int(str(raw_output)),
        status=UsageStatus(str(value["status"])),
        retry_count=int(str(value.get("retry_count", 0))),
    )
