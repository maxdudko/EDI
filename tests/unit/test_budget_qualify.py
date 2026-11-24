"""Budget and containment stops use stable reasons and do not continue."""

from __future__ import annotations

from edi.evaluation.qualify import budget_trace, containment_trace


def test_budget_stops_are_stable_and_do_not_continue() -> None:
    traces = {item.name: item for item in budget_trace()}
    assert traces["missing_price"].reason == "METERING_UNKNOWN"
    assert traces["unknown_usage"].reason == "METERING_UNKNOWN"
    assert traces["call_cap"].reason == "BUDGET_EXCEEDED"
    assert traces["token_overrun"].reason == "BUDGET_EXCEEDED"
    assert all(item.continued is False for item in traces.values())


def test_containment_stops_share_one_reason() -> None:
    traces = containment_trace()
    assert [item.name for item in traces] == ["output", "wall_clock", "lifetime"]
    assert {item.reason for item in traces} == {"BUDGET_EXCEEDED"}
    assert all(item.continued is False for item in traces)
