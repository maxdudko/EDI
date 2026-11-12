#!/usr/bin/env python3
"""Format an edited Python file with the project's Ruff config.

Fail open. Invalid input, excluded paths, and Ruff failures exit 0.
This is not a merge gate. CI still runs `ruff format --check`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKIP_PARTS = {".venv", "dist", "build", "migrations", "fixtures", "docs"}
ROOTS = {"src", "tests"}


def should_format(path: Path) -> bool:
    if path.suffix != ".py":
        return False
    try:
        relative = path.resolve().relative_to(ROOT)
    except ValueError:
        return False
    parts = relative.parts
    if not parts or parts[0] not in ROOTS:
        return False
    return not SKIP_PARTS.intersection(parts)


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0
    file_path = payload.get("file_path") or payload.get("path") or ""
    if not isinstance(file_path, str) or not file_path:
        return 0
    path = Path(file_path)
    if not path.is_absolute():
        path = ROOT / path
    if not should_format(path):
        return 0
    try:
        subprocess.run(
            ["uv", "run", "ruff", "format", "--", str(path)],
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
    except OSError:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
