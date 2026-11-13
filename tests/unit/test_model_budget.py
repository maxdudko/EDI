"""Reservations against the frozen eval-plan §7 ceilings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from edi.model_gateway.budget import (
    EVOLUTION_CAPS,
    TASK_CAPS,
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    estimate_usd,
    fits_frozen_caps,
    price_from_mapping,
    usage_from_mapping,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "provider"


def test_missing_price_or_ceiling_does_not_reserve_zero() -> None:
    ledger = Ledger(BudgetScope.task)
    unknown = price_from_mapping(_load("price_unknown.json"))
    assert unknown is None

    with pytest.raises(BudgetStop) as missing_price:
        ledger.reserve(unknown, TokenCeiling(1, 1))
    assert missing_price.value.reason == "unknown_price"

    with pytest.raises(BudgetStop) as missing_ceiling:
        ledger.reserve(_published(), None)
    assert missing_ceiling.value.reason == "unknown_usage"
    assert ledger.calls == 0
    assert ledger.spent_usd == 0


def test_simulation_price_stops_at_the_dollar_caps() -> None:
    price = _simulation()
    task = Ledger(BudgetScope.task)
    with pytest.raises(BudgetStop) as task_stop:
        task.reserve(price, TokenCeiling(2, 0))
    assert task_stop.value.reason == "over_cap"
    assert task.calls == 0
    assert task.spent_usd == 0

    evolution = Ledger(BudgetScope.evolution)
    with pytest.raises(BudgetStop) as evolution_stop:
        evolution.reserve(price, TokenCeiling(6, 0))
    assert evolution_stop.value.reason == "over_cap"
    assert evolution.spent_usd == 0


def test_failed_call_keeps_the_reservation_and_counts() -> None:
    ledger = Ledger(BudgetScope.task)
    reservation = ledger.reserve(_simulation(), TokenCeiling(1, 0))
    ledger.settle(reservation, usage_from_mapping(_load("usage_failed.json")))
    assert ledger.calls == 1
    assert ledger.spent_usd == reservation.estimated_usd
    assert ledger.spent_usd > 0
    assert ledger.blocked is False


def test_unknown_usage_blocks_a_later_call_that_would_fit() -> None:
    price = _published()
    ledger = Ledger(BudgetScope.task)
    reservation = ledger.reserve(price, TokenCeiling(10, 4))
    ledger.settle(reservation, usage_from_mapping(_load("usage_unknown.json")))
    assert ledger.spent_usd == estimate_usd(price, 10, 4)
    assert ledger.spent_usd > 0
    with pytest.raises(BudgetStop) as caught:
        ledger.reserve(price, TokenCeiling(1, 1))
    assert caught.value.reason == "unknown_usage"


def test_measured_usage_replaces_the_reservation() -> None:
    price = _published()
    ledger = Ledger(BudgetScope.task)
    reservation = ledger.reserve(price, TokenCeiling(100, 50))
    record = usage_from_mapping(_load("usage_measured.json"))
    ledger.settle(reservation, record)
    assert record.input_tokens is not None
    assert record.output_tokens is not None
    assert ledger.input_tokens == record.input_tokens
    assert ledger.output_tokens == record.output_tokens
    assert ledger.spent_usd == estimate_usd(
        price,
        record.input_tokens,
        record.output_tokens,
    )
    assert ledger.spent_usd < reservation.estimated_usd


def test_ninth_task_call_stops() -> None:
    price = _published()
    ledger = Ledger(BudgetScope.task)
    ceiling = TokenCeiling(1, 1)
    for _ in range(TASK_CAPS.calls):
        reservation = ledger.reserve(price, ceiling)
        ledger.settle(reservation, usage_from_mapping(_load("usage_measured.json")))
    with pytest.raises(BudgetStop) as caught:
        ledger.reserve(price, ceiling)
    assert caught.value.reason == "over_cap"
    assert ledger.calls == TASK_CAPS.calls


def test_retry_counts_as_another_call() -> None:
    ledger = Ledger(BudgetScope.task)
    price = _published()
    first = ledger.reserve(price, TokenCeiling(1, 1))
    ledger.settle(first, usage_from_mapping(_load("usage_failed.json")))
    ledger.reserve(price, TokenCeiling(1, 1))
    assert ledger.calls == 2


def test_published_snapshot_fits_the_frozen_token_ceilings() -> None:
    price = _published()
    assert price.model_id == "gpt-5.6-luna"
    assert fits_frozen_caps(price)
    task = estimate_usd(price, TASK_CAPS.input_tokens, TASK_CAPS.output_tokens)
    evolution = estimate_usd(
        price,
        EVOLUTION_CAPS.input_tokens,
        EVOLUTION_CAPS.output_tokens,
    )
    assert task < TASK_CAPS.usd
    assert evolution < EVOLUTION_CAPS.usd


def _load(name: str) -> dict[str, object]:
    value = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _published() -> PriceSnapshot:
    price = price_from_mapping(_load("gpt_5_6_luna.json"))
    assert price is not None
    return price


def _simulation() -> PriceSnapshot:
    price = price_from_mapping(_load("price_simulation.json"))
    assert price is not None
    return price
