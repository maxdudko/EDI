#!/usr/bin/env python3
"""Write a redacted control summary of one qualification directory.

Statuses and reason tokens only. Trace bodies and canary payloads stay in the vault.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from edi.security.qualification import Qualification


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    args = parser.parse_args()
    report = Qualification.model_validate_json(
        (args.qualification / "report.json").read_text(encoding="utf-8")
    )
    lines = [
        f"qualified: {'yes' if report.qualified else 'no'}",
        f"binding: {'set' if report.binding is not None else 'absent'}",
    ]
    if report.binding is not None:
        lines.append(f"image: {report.binding.image_digest}")
    for name in sorted(report.checks):
        check = report.checks[name]
        lines.append(f"{name}: {check.status} {check.reason}")
    text = "\n".join(lines) + "\n"
    args.dest.parent.mkdir(parents=True, exist_ok=True)
    args.dest.write_text(text, encoding="utf-8")
    os.chmod(args.dest, 0o644)
    print(text, end="")
    return 0 if report.qualified else 1


if __name__ == "__main__":
    raise SystemExit(main())
