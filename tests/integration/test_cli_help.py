"""The installed CLI help command stays offline."""

from __future__ import annotations

import os
import subprocess

PROVIDER_VARIABLES = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "EDI_CONFIG",
)


def test_edi_help_exits_zero_without_provider_env() -> None:
    env = os.environ.copy()
    for name in PROVIDER_VARIABLES:
        env.pop(name, None)
    result = subprocess.run(
        ["edi", "--help"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0
    assert "usage: edi" in result.stdout
