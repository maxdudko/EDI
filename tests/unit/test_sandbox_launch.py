"""The spike launch stays on the hardened flag list and off the host shell."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "spikes" / "p0-04" / "probe-container.sh"


def _launch_flags() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("# edi-launch-flags\n")
    end = text.index("# edi-launch-flags-end\n")
    return text[start:end]


def test_launch_flags_exclude_unsafe_engine_options() -> None:
    flags = _launch_flags()
    assert "--privileged" not in flags
    assert "--network host" not in flags
    assert "--network=host" not in flags
    assert "docker.sock" not in flags


def test_probe_payload_is_not_started_on_the_host() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "eval " not in text
    payload_lines = [line for line in text.splitlines() if "sh -c" in line]
    assert payload_lines
    assert all("docker run" in line for line in payload_lines)
