"""Phase 0 command-line entry point.

Prints help and exits. Does not read configuration, environment secrets, or the network.
"""

from __future__ import annotations

import argparse
import sys


def build_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="edi",
        description=(
            "EDI v0.1 command-line interface. "
            "Phase 0 entry point: no task commands, no configuration, and no provider calls."
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        parser.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 0
    parser.print_help()
    return 0
