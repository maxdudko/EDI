#!/usr/bin/env python3
"""Ask before a shell command that bypasses EDI host isolation.

Advisory only. ADR-0003 remains the sandbox requirement. Unmatched commands
are allowed. Invalid input is allowed so a parse failure does not block work.
"""

from __future__ import annotations

import json
import re
import sys

ALLOW = {"permission": "allow"}
ASK = {
    "permission": "ask",
    "user_message": "This command may bypass EDI host isolation. Confirm before running it.",
    "agent_message": (
        "gate-risky-shell asked for confirmation because the command matches "
        "a host-isolation bypass."
    ),
}

BYPASS = re.compile(
    r"--privileged"
    r"|docker\.sock"
    r"|--network(?:\s+|=)['\"]?host\b"
    r"|--cap-add\b"
    r"|chmod(?:\s+-R)?\s+0?777\b",
    re.IGNORECASE,
)
INLINE = re.compile(r"(?:^|\s)python3?\s+-c\b|\bexec\s*\(", re.IGNORECASE)
SKILL_OR_EXPERIMENT = re.compile(
    r"experiment|/skills?/|\.local/share/edi|artifacts/",
    re.IGNORECASE,
)


def risky(command: str) -> bool:
    if BYPASS.search(command):
        return True
    return bool(INLINE.search(command) and SKILL_OR_EXPERIMENT.search(command))


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        json.dump(ALLOW, sys.stdout)
        sys.stdout.write("\n")
        return 0
    command = payload.get("command") or payload.get("cmd") or ""
    if not isinstance(command, str):
        command = ""
    json.dump(ASK if risky(command) else ALLOW, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
