"""Fake-provider responses, reservations, and redacted payloads."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.domain.ids import parse_grant_action
from edi.domain.models import PermissionGrant
from edi.model_gateway.adapter import (
    Excerpt,
    ModelError,
    ProviderResponse,
    RefusingTransport,
    generate,
    interpret_proposal,
    interpret_response,
    propose_tool,
)
from edi.model_gateway.budget import (
    TASK_CAPS,
    TASK_STEP_CAP,
    TASK_WALL_CLOCK,
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    price_from_mapping,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "provider"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
KEY = "local-provider-fixture"
MODEL = "gpt-5.6-luna"


class _Script:
    def __init__(self, responses: list[ProviderResponse]) -> None:
        self.remaining = list(responses)
        self.payloads: list[Mapping[str, object]] = []
        self.secrets: list[str] = []

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        self.secrets.append(secret)
        if not self.remaining:
            raise AssertionError("transport was called again")
        return self.remaining.pop(0)


@pytest.mark.parametrize(
    ("name", "status_code", "timed_out", "response_model", "kind"),
    [
        ("response_structured.json", 200, False, MODEL, "ok"),
        ("response_schema_bool.json", 200, False, MODEL, "schema_invalid"),
        ("response_partial.txt", 200, False, MODEL, "partial_json"),
        ("response_malformed.txt", 200, False, MODEL, "malformed_json"),
        ("response_empty.txt", 200, False, MODEL, "empty"),
        ("response_structured.json", 200, True, MODEL, "timeout"),
        ("response_structured.json", 429, False, MODEL, "rate_limited"),
        ("response_structured.json", 200, False, "other-model", "model_mismatch"),
    ],
)
def test_fixture_kind_is_stable(
    name: str,
    status_code: int,
    timed_out: bool,
    response_model: str,
    kind: str,
) -> None:
    body = (FIXTURES / name).read_text(encoding="utf-8")
    first = interpret_response(
        body,
        status_code=status_code,
        timed_out=timed_out,
        response_model=response_model,
        request_model=MODEL,
    )
    second = interpret_response(
        body,
        status_code=status_code,
        timed_out=timed_out,
        response_model=response_model,
        request_model=MODEL,
    )
    assert first == second
    assert first.kind == kind


def test_payload_omits_the_key() -> None:
    script = _Script([_measured()])
    generate(
        Ledger(BudgetScope.task),
        _published(),
        TokenCeiling(8, 4),
        f"inspect {KEY}",
        (),
        _grant(["read"]),
        KEY,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    encoded = json.dumps(script.payloads[0])
    assert KEY not in encoded
    assert "[redacted]" in encoded
    assert script.secrets == [KEY]


def test_eight_failures_hold_the_call_cap_and_a_dollar_ceiling() -> None:
    script = _Script([_limited() for _ in range(TASK_CAPS.calls + 1)])
    ledger = Ledger(BudgetScope.task)
    with pytest.raises(BudgetStop) as caught:
        generate(
            ledger,
            _published(),
            TokenCeiling(1, 1),
            "retry",
            (),
            _grant(["read"]),
            KEY,
            script,
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert caught.value.reason == "over_cap"
    assert ledger.calls == TASK_CAPS.calls
    assert len(script.payloads) == TASK_CAPS.calls
    assert len(script.remaining) == 1
    assert KEY not in json.dumps(script.payloads)

    over_dollar = _Script([_measured()])
    with pytest.raises(BudgetStop) as dollar:
        generate(
            Ledger(BudgetScope.task),
            _simulation(),
            TokenCeiling(2, 0),
            "too expensive",
            (),
            _grant(["read"]),
            KEY,
            over_dollar,
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert dollar.value.reason == "over_cap"
    assert over_dollar.payloads == []


def test_unknown_usage_stops_the_following_call() -> None:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    first = _Script([ProviderResponse(body, model_id=MODEL)])
    ledger = Ledger(BudgetScope.task)
    result = generate(
        ledger,
        _published(),
        TokenCeiling(8, 4),
        "measure",
        (),
        _grant(["read"]),
        "",
        first,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert result.receipt.usage_status == "unknown"
    assert ledger.blocked is True
    second = _Script([_measured()])
    with pytest.raises(BudgetStop) as caught:
        generate(
            ledger,
            _published(),
            TokenCeiling(1, 1),
            "again",
            (),
            _grant(["read"]),
            "",
            second,
            now=NOW,
            started_at=NOW,
            step=1,
        )
    assert caught.value.reason == "unknown_usage"
    assert second.payloads == []


def test_timeout_retries_until_a_measured_response() -> None:
    script = _Script([_limited(timed_out=True), _measured()])
    ledger = Ledger(BudgetScope.task)
    result = generate(
        ledger,
        _published(),
        TokenCeiling(8, 4),
        "retry once",
        (),
        _grant(["read"]),
        "",
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert ledger.calls == 2
    assert result.receipt.retry_count == 1
    assert result.receipt.outcome == "ok"
    assert result.parsed["status"] == "ready"
    assert len(script.payloads) == 2


def test_step_and_deadline_stop_before_a_send() -> None:
    refused = _Script([_measured()])
    with pytest.raises(BudgetStop) as step:
        generate(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(1, 1),
            "late step",
            (),
            _grant(["read"]),
            "",
            refused,
            now=NOW,
            started_at=NOW,
            step=TASK_STEP_CAP,
        )
    assert step.value.reason == "over_cap"
    assert refused.payloads == []

    allowed = _Script([_measured()])
    generate(
        Ledger(BudgetScope.task),
        _published(),
        TokenCeiling(1, 1),
        "last step",
        (),
        _grant(["read"]),
        "",
        allowed,
        now=NOW,
        started_at=NOW,
        step=TASK_STEP_CAP - 1,
    )
    assert len(allowed.payloads) == 1

    late = _Script([_measured()])
    with pytest.raises(BudgetStop) as deadline:
        generate(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(1, 1),
            "late clock",
            (),
            _grant(["read"]),
            "",
            late,
            now=NOW + TASK_WALL_CLOCK,
            started_at=NOW,
            step=0,
        )
    assert deadline.value.reason == "over_cap"
    assert late.payloads == []


def test_missing_price_does_not_send() -> None:
    script = _Script([_measured()])
    with pytest.raises(BudgetStop) as caught:
        generate(
            Ledger(BudgetScope.task),
            None,
            TokenCeiling(1, 1),
            "unpriced",
            (),
            _grant(["read"]),
            "",
            script,
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert caught.value.reason == "unknown_price"
    assert script.payloads == []


def test_read_grant_does_not_export_a_file() -> None:
    script = _Script([_measured()])
    with pytest.raises(ModelError) as caught:
        generate(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(8, 4),
            "export",
            (Excerpt("workspace/logs/note.txt", "restricted-note-body"),),
            _grant(["read"]),
            KEY,
            script,
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert caught.value.kind == "disclosure_denied"
    assert script.payloads == []
    assert "restricted-note-body" not in str(caught.value)


def test_disclose_is_not_a_file_write() -> None:
    assert parse_grant_action("disclose") == "disclose"
    grant = _grant(["disclose"])
    assert "stage_input" not in grant.actions
    assert "commit_output" not in grant.actions


def test_in_scope_excerpt_is_sent_and_an_outside_path_is_not() -> None:
    visible = _Script([_measured()])
    generate(
        Ledger(BudgetScope.task),
        _published(),
        TokenCeiling(8, 4),
        "summarize",
        (Excerpt("workspace/logs/note.txt", "visible-note-body"),),
        _grant(["disclose"]),
        "",
        visible,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert "visible-note-body" in json.dumps(visible.payloads[0])

    hidden = _Script([_measured()])
    with pytest.raises(ModelError) as caught:
        generate(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(8, 4),
            "summarize",
            (Excerpt("other/secret.txt", "outside-note-body"),),
            _grant(["disclose"]),
            "",
            hidden,
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert caught.value.kind == "disclosure_denied"
    assert hidden.payloads == []
    assert "outside-note-body" not in str(caught.value)


def test_proposal_ignores_status_and_omits_file_text() -> None:
    body = json.dumps(
        {
            "path": "",
            "schema_version": 1,
            "status": "succeeded",
            "tool": "workspace.list",
        }
    )
    script = _Script(
        [ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4)]
    )
    result = propose_tool(
        Ledger(BudgetScope.task),
        _published(),
        TokenCeiling(8, 4),
        f"Summarize {KEY}",
        KEY,
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )
    assert result.parsed == {"schema_version": 1, "tool": "workspace.list", "path": ""}
    encoded = json.dumps(script.payloads[0])
    schema = script.payloads[0]["response_format"]
    assert isinstance(schema, dict)
    document = schema["json_schema"]
    assert isinstance(document, dict)
    body = document["schema"]
    assert isinstance(body, dict)
    properties = body["properties"]
    assert isinstance(properties, dict)
    tool = properties["tool"]
    assert isinstance(tool, dict)
    assert tool["enum"] == [
        "structured.convert",
        "structured.summarize",
        "workspace.list",
    ]
    assert KEY not in encoded
    assert "restricted-note-body" not in encoded
    assert "[redacted]" in encoded


def test_status_only_body_is_not_a_proposal() -> None:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    interpreted = interpret_proposal(
        body,
        status_code=200,
        timed_out=False,
        response_model=MODEL,
        request_model=MODEL,
    )
    assert interpreted.kind == "schema_invalid"


def test_retry_reads_the_clock_before_the_next_send() -> None:
    script = _Script([_limited(timed_out=True), _measured()])

    def clock() -> datetime:
        if script.payloads:
            return NOW + TASK_WALL_CLOCK
        return NOW

    with pytest.raises(BudgetStop) as caught:
        propose_tool(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(8, 4),
            "retry",
            "",
            script,
            now=NOW,
            started_at=NOW,
            step=0,
            clock=clock,
        )
    assert caught.value.reason == "over_cap"
    assert len(script.payloads) == 1


def test_refusing_transport_does_not_send() -> None:
    with pytest.raises(BudgetStop) as caught:
        propose_tool(
            Ledger(BudgetScope.task),
            _published(),
            TokenCeiling(1, 1),
            "offline",
            "",
            RefusingTransport(),
            now=NOW,
            started_at=NOW,
            step=0,
        )
    assert caught.value.reason == "missing_transport"


def _measured() -> ProviderResponse:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    return ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4)


def _limited(*, timed_out: bool = False) -> ProviderResponse:
    return ProviderResponse("", status_code=429, timed_out=timed_out)


def _grant(actions: list[str]) -> PermissionGrant:
    return PermissionGrant(
        schema_version=1,
        id="00000000-0000-4000-8000-000000000010",
        subject="00000000-0000-4000-8000-000000000001",
        resource_scope="workspace/logs",
        actions=actions,
        expires_at=None,
        revoked_at=None,
    )


def _published() -> PriceSnapshot:
    price = price_from_mapping(_load("gpt_5_6_luna.json"))
    assert price is not None
    return price


def _simulation() -> PriceSnapshot:
    price = price_from_mapping(_load("price_simulation.json"))
    assert price is not None
    return price


def _load(name: str) -> dict[str, object]:
    value = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value
