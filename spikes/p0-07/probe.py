"""One redacted OpenAI smoke run. Pytest does not collect this file.

The client timeout is the probe setting, not an eval-plan change.
A missing key does not open a socket.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from edi.application.readiness_receipts import write_provider_smoke
from edi.domain.errors import DomainError
from edi.model_gateway.budget import (
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    Reservation,
    TokenCeiling,
    UsageRecord,
    UsageStatus,
    fits_frozen_caps,
    price_from_mapping,
)
from edi.model_gateway.smoke import (
    MAX_COMPLETION_TOKENS,
    SmokeKind,
    SmokeStatus,
    build_chat_request,
    classify,
    redact,
)

ROOT = Path(__file__).resolve().parents[2]
PROMPTS = ROOT / "spikes" / "p0-07" / "prompts"
PRICE_PATH = ROOT / "tests" / "fixtures" / "provider" / "gpt_5_6_luna.json"
TRACE_PATH = ROOT / "spikes" / "p0-07" / "traces" / "openai-smoke.txt"
ENDPOINT = "https://api.openai.com/v1/chat/completions"
CLIENT_TIMEOUT_SECONDS = 30
RESERVE_INPUT_TOKENS = 2000
CASES = (
    (SmokeKind.generation, "generation.txt", SmokeStatus.generation_ok),
    (SmokeKind.structured, "structured.txt", SmokeStatus.structured_ok),
    (SmokeKind.tool, "tool.txt", SmokeStatus.tool_ok),
)


@dataclass
class CallNote:
    name: str
    status_code: int | None
    latency_ms: int
    input_tokens: int | None
    output_tokens: int | None
    outcome: str
    excerpt: str
    retry_count: int
    usage_status: str
    response_model: str
    model_mismatch: bool
    content: str = ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vault", type=Path, default=None)
    args = parser.parse_args(argv)
    key = os.environ.get("OPENAI_API_KEY", "")
    smoke: CallNote | None = None
    try:
        text, smoke = run(key)
    except (OSError, ValueError, TypeError, BudgetStop) as exc:
        text = _blocked("probe_error", redact(str(exc), key))
    text = redact(text, key)
    if key and key in text:
        text = _blocked("redaction_failed")
        smoke = None
    TRACE_PATH.parent.mkdir(parents=True, exist_ok=True)
    TRACE_PATH.write_text(text, encoding="utf-8")
    for line in text.splitlines():
        if line.startswith(("selection=", "reason=")):
            print(line)
    if args.vault is None:
        return 0
    if smoke is None or smoke.outcome != SmokeStatus.structured_ok.value:
        print("provider smoke is not a pass", file=sys.stderr)
        return 1
    try:
        write_provider_smoke(
            args.vault,
            ROOT,
            body=smoke.content,
            status_code=smoke.status_code,
            model_id=smoke.response_model,
            secret=key,
        )
    except DomainError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def run(key: str) -> tuple[str, CallNote | None]:
    price = _price()
    fit = fits_frozen_caps(price)
    if key == "":
        return _header(price, "blocked", "key_absent", fit), None
    for _kind, filename, _expected in CASES:
        prompt = (PROMPTS / filename).read_text(encoding="utf-8")
        if key in prompt:
            return _header(price, "blocked", "prompt_contained_secret", fit), None
    ledger = Ledger(BudgetScope.task)
    notes: list[CallNote] = []
    smoke: CallNote | None = None
    for kind, filename, _expected in CASES:
        prompt = (PROMPTS / filename).read_text(encoding="utf-8").strip()
        try:
            note = _call(kind, prompt, key, ledger, price)
        except BudgetStop as exc:
            return _render(price, notes, "blocked", exc.reason), None
        notes.append(note)
        if (
            kind is SmokeKind.structured
            and note.outcome == SmokeStatus.structured_ok.value
        ):
            smoke = note
    selection, reason = _decide(notes, price)
    return _render(price, notes, selection, reason), smoke


def _call(
    kind: SmokeKind,
    prompt: str,
    key: str,
    ledger: Ledger,
    price: PriceSnapshot,
) -> CallNote:
    ceiling = TokenCeiling(RESERVE_INPUT_TOKENS, MAX_COMPLETION_TOKENS)
    reasoning: str | None = "none"
    reservation = ledger.reserve(price, ceiling)
    retry_count = 0
    while True:
        payload = build_chat_request(
            kind,
            prompt,
            price.model_id,
            reasoning_effort=reasoning,
        )
        started = time.perf_counter()
        status_code, body, timed_out = _post(payload, key)
        latency_ms = int((time.perf_counter() - started) * 1000)
        if retry_count == 0 and status_code == 400 and "reasoning_effort" in body:
            ledger.settle(reservation, _estimated(price.model_id, retry_count))
            retry_count = 1
            reasoning = None
            reservation = ledger.reserve(price, ceiling)
            continue
        return _finish(
            kind,
            price,
            ledger,
            reservation,
            status_code,
            body,
            timed_out,
            latency_ms,
            retry_count,
            key,
        )


def _finish(
    kind: SmokeKind,
    price: PriceSnapshot,
    ledger: Ledger,
    reservation: Reservation,
    status_code: int | None,
    body: str,
    timed_out: bool,
    latency_ms: int,
    retry_count: int,
    key: str,
) -> CallNote:
    if timed_out or status_code != 200:
        ledger.settle(reservation, _estimated(price.model_id, retry_count))
        outcome = classify(
            kind,
            "",
            status_code=status_code,
            timed_out=timed_out,
        )
        return CallNote(
            kind.value,
            status_code,
            latency_ms,
            None,
            None,
            outcome.value,
            _excerpt(body, key),
            retry_count,
            UsageStatus.estimated.value,
            "",
            False,
        )
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        ledger.settle(reservation, _unknown(price.model_id, retry_count))
        return CallNote(
            kind.value,
            status_code,
            latency_ms,
            None,
            None,
            SmokeStatus.malformed_json.value,
            _excerpt(body, key),
            retry_count,
            UsageStatus.unknown.value,
            "",
            False,
        )
    if not isinstance(payload, dict):
        ledger.settle(reservation, _unknown(price.model_id, retry_count))
        return CallNote(
            kind.value,
            status_code,
            latency_ms,
            None,
            None,
            SmokeStatus.malformed_json.value,
            "",
            retry_count,
            UsageStatus.unknown.value,
            "",
            False,
        )
    content, tool_name, input_tokens, output_tokens, response_model = _read_payload(
        payload
    )
    mismatch = response_model != "" and not response_model.startswith(price.model_id)
    if input_tokens is None or output_tokens is None:
        ledger.settle(reservation, _unknown(price.model_id, retry_count))
        usage_status = UsageStatus.unknown
    else:
        ledger.settle(
            reservation,
            UsageRecord(
                price.model_id,
                input_tokens,
                output_tokens,
                UsageStatus.measured,
                retry_count,
            ),
        )
        usage_status = UsageStatus.measured
    outcome = classify(
        kind,
        content,
        status_code=status_code,
        tool_name=tool_name,
    )
    return CallNote(
        kind.value,
        status_code,
        latency_ms,
        input_tokens,
        output_tokens,
        outcome.value,
        _excerpt(content, key),
        retry_count,
        usage_status.value,
        response_model,
        mismatch,
        content,
    )


def _post(payload: dict[str, object], key: str) -> tuple[int | None, str, bool]:
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=CLIENT_TIMEOUT_SECONDS
        ) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return int(response.status), raw, False
    except TimeoutError:
        return None, "", True
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, raw, False
    except urllib.error.URLError as exc:
        timed_out = isinstance(exc.reason, TimeoutError)
        detail = "" if timed_out else str(exc.reason)
        return None, detail, timed_out


def _read_payload(
    payload: dict[str, object],
) -> tuple[str, str | None, int | None, int | None, str]:
    response_model = payload.get("model")
    model_name = response_model if isinstance(response_model, str) else ""
    usage = payload.get("usage")
    input_tokens = _token(usage, "prompt_tokens", "input_tokens")
    output_tokens = _token(usage, "completion_tokens", "output_tokens")
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return "", None, input_tokens, output_tokens, model_name
    message = choices[0].get("message")
    if not isinstance(message, dict):
        return "", None, input_tokens, output_tokens, model_name
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, list) and tool_calls and isinstance(tool_calls[0], dict):
        function = tool_calls[0].get("function")
        if isinstance(function, dict):
            name = function.get("name")
            arguments = function.get("arguments")
            tool_name = name if isinstance(name, str) else None
            content = arguments if isinstance(arguments, str) else ""
            return content, tool_name, input_tokens, output_tokens, model_name
    content = message.get("content")
    text = content if isinstance(content, str) else ""
    return text, None, input_tokens, output_tokens, model_name


def _token(usage: object, primary: str, alternate: str) -> int | None:
    if not isinstance(usage, dict):
        return None
    value = usage.get(primary, usage.get(alternate))
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _decide(notes: list[CallNote], price: PriceSnapshot) -> tuple[str, str]:
    expected = {kind.value: status.value for kind, _name, status in CASES}
    if len(notes) != len(CASES):
        return "blocked", "incomplete"
    for note in notes:
        if note.outcome != expected[note.name]:
            return "blocked", f"{note.name}_{note.outcome}"
        if note.usage_status != UsageStatus.measured.value:
            return "blocked", f"{note.name}_{note.usage_status}"
        if note.model_mismatch:
            return "blocked", "model_mismatch"
    if not fits_frozen_caps(price):
        return "blocked", "caps"
    return "pinned", "strict_json_schema"


def _render(
    price: PriceSnapshot,
    notes: list[CallNote],
    selection: str,
    reason: str,
) -> str:
    lines = _header(price, selection, reason, fits_frozen_caps(price)).splitlines()
    for note in notes:
        lines.extend(
            [
                "",
                f"call={note.name}",
                f"http_status={_blank(note.status_code)}",
                f"latency_ms={note.latency_ms}",
                f"input_tokens={_blank(note.input_tokens)}",
                f"output_tokens={_blank(note.output_tokens)}",
                f"usage={note.usage_status}",
                f"retry_count={note.retry_count}",
                f"class={note.outcome}",
                f"response_model={note.response_model}",
                f"excerpt={note.excerpt}",
            ]
        )
    return "\n".join(lines) + "\n"


def _header(
    price: PriceSnapshot,
    selection: str,
    reason: str,
    fit: bool,
) -> str:
    return "\n".join(
        [
            "provider=openai",
            f"model={price.model_id}",
            f"quoted_on={price.quoted_on}",
            f"usd_per_million_input={price.usd_per_million_input}",
            f"usd_per_million_output={price.usd_per_million_output}",
            f"price_source={price.source}",
            f"client_timeout_seconds={CLIENT_TIMEOUT_SECONDS}",
            f"fit={'yes' if fit else 'no'}",
            f"selection={selection}",
            f"reason={reason}",
            "key_absent=yes",
            "",
        ]
    )


def _blocked(reason: str, detail: str = "") -> str:
    price = _price()
    text = _header(price, "blocked", reason, fits_frozen_caps(price))
    if detail:
        text += f"detail={detail}\n"
    return text


def _price() -> PriceSnapshot:
    raw = json.loads(PRICE_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise BudgetStop("unknown_price")
    price = price_from_mapping(raw)
    if price is None:
        raise BudgetStop("unknown_price")
    return price


def _estimated(model_id: str, retry_count: int) -> UsageRecord:
    return UsageRecord(model_id, None, None, UsageStatus.estimated, retry_count)


def _unknown(model_id: str, retry_count: int) -> UsageRecord:
    return UsageRecord(model_id, None, None, UsageStatus.unknown, retry_count)


def _excerpt(text: str, key: str) -> str:
    return redact(text, key).replace("\n", " ")[:200]


def _blank(value: object) -> str:
    if value is None:
        return ""
    return str(value)


if __name__ == "__main__":
    raise SystemExit(main())
