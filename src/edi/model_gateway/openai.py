"""Host call to the pinned OpenAI chat endpoint. The key stays in the header."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping

from edi.model_gateway.adapter import ProviderResponse
from edi.model_gateway.smoke import redact

ENDPOINT = "https://api.openai.com/v1/chat/completions"
CLIENT_TIMEOUT_SECONDS = 30


class OpenAIChatTransport:
    """One Chat Completions POST. This transport does not log the key."""

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        encoded = json.dumps(payload)
        if secret != "" and secret in encoded:
            return ProviderResponse(body="", status_code=None, timed_out=False)
        request = urllib.request.Request(
            ENDPOINT,
            data=encoded.encode("utf-8"),
            headers={
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=CLIENT_TIMEOUT_SECONDS
            ) as response:
                raw = response.read().decode("utf-8", errors="replace")
                status = int(response.status)
        except TimeoutError:
            return ProviderResponse("", status_code=None, timed_out=True)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return _http_error(exc.code, redact(raw, secret))
        except urllib.error.URLError as exc:
            timed_out = isinstance(exc.reason, TimeoutError)
            detail = "" if timed_out else redact(str(exc.reason), secret)
            return ProviderResponse(detail, status_code=None, timed_out=timed_out)
        return _success(raw, status, secret)


def _http_error(status: int, body: str) -> ProviderResponse:
    return ProviderResponse(body, status_code=status, timed_out=False)


def _success(raw: str, status: int, secret: str) -> ProviderResponse:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return ProviderResponse(redact(raw, secret), status_code=status)
    if not isinstance(payload, dict):
        return ProviderResponse("", status_code=status)
    content, model_id, incoming, outgoing = _read_message(payload)
    return ProviderResponse(
        redact(content, secret),
        status_code=status,
        timed_out=False,
        model_id=model_id,
        input_tokens=incoming,
        output_tokens=outgoing,
    )


def _read_message(
    payload: Mapping[str, object],
) -> tuple[str, str | None, int | None, int | None]:
    model = payload.get("model")
    model_id = model if isinstance(model, str) and model != "" else None
    usage = payload.get("usage")
    incoming = _token(usage, "prompt_tokens", "input_tokens")
    outgoing = _token(usage, "completion_tokens", "output_tokens")
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return "", model_id, incoming, outgoing
    message = choices[0].get("message")
    if not isinstance(message, dict):
        return "", model_id, incoming, outgoing
    content = message.get("content")
    text = content if isinstance(content, str) else ""
    return text, model_id, incoming, outgoing


def _token(usage: object, primary: str, alternate: str) -> int | None:
    if not isinstance(usage, dict):
        return None
    value = usage.get(primary, usage.get(alternate))
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value
