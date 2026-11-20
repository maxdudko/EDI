"""The pinned transport is exercised with a fake socket."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from email.message import Message
from typing import Self

import pytest

from edi.model_gateway.openai import OpenAIChatTransport

KEY = "local-provider-fixture"
PROPOSAL = '{"schema_version":1,"tool":"workspace.list","path":""}'


class _Body:
    def __init__(self, raw: bytes, status: int = 200) -> None:
        self._raw = raw
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def test_header_carries_the_key_and_the_body_does_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def urlopen(request: urllib.request.Request, timeout: float) -> _Body:
        seen["header"] = request.get_header("Authorization")
        data = request.data
        assert isinstance(data, bytes)
        seen["body"] = data.decode("utf-8")
        seen["timeout"] = timeout
        payload = {
            "choices": [{"message": {"content": PROPOSAL}}],
            "model": "gpt-5.6-luna",
            "usage": {"completion_tokens": 4, "prompt_tokens": 8},
        }
        return _Body(json.dumps(payload).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    result = OpenAIChatTransport().complete({"model": "gpt-5.6-luna"}, secret=KEY)
    assert seen["header"] == f"Bearer {KEY}"
    assert isinstance(seen["body"], str)
    assert KEY not in seen["body"]
    assert result.status_code == 200
    assert result.model_id == "gpt-5.6-luna"
    assert result.input_tokens == 8
    assert result.output_tokens == 4
    assert result.body == PROPOSAL
    assert result.timed_out is False


def test_rate_limit_and_timeout_do_not_open_a_real_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def limited(_request: urllib.request.Request, timeout: float) -> _Body:
        if timeout < 0:
            raise AssertionError("timeout")
        raise urllib.error.HTTPError(
            "https://api.openai.com/v1/chat/completions",
            429,
            "rate",
            Message(),
            io.BytesIO(f"slow {KEY}".encode()),
        )

    monkeypatch.setattr(urllib.request, "urlopen", limited)
    result = OpenAIChatTransport().complete({"model": "gpt-5.6-luna"}, secret=KEY)
    assert result.status_code == 429
    assert result.timed_out is False
    assert KEY not in result.body

    def timed_out(_request: urllib.request.Request, timeout: float) -> _Body:
        if timeout < 0:
            raise AssertionError("timeout")
        raise TimeoutError

    monkeypatch.setattr(urllib.request, "urlopen", timed_out)
    stopped = OpenAIChatTransport().complete({"model": "gpt-5.6-luna"}, secret=KEY)
    assert stopped.timed_out is True
    assert stopped.status_code is None
