"""Command-line entry point.

`edi` and `edi --help` do not read config or the network. `edi identity` reads
the local instance files, prints a masked secret status, and does not call a provider.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from edi.application.config import ConfigError
from edi.application.identity import IdentityError, open_instance, render_diagnostic
from edi.application.paths import LayoutError, config_dir, state_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edi",
        description=(
            "EDI v0.1 command-line interface. "
            "`edi identity` reports the local instance and does not call a provider."
        ),
    )
    commands = parser.add_subparsers(dest="command")
    identity = commands.add_parser(
        "identity",
        help="Show the local instance id and whether a provider secret is stored.",
    )
    identity.add_argument("--state-dir", type=Path, default=None)
    identity.add_argument("--config-dir", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 0
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "identity":
        return _show_identity(args.state_dir, args.config_dir)
    parser.print_help()
    return 0


def _show_identity(state: Path | None, config: Path | None) -> int:
    state_path = state_dir() if state is None else state
    config_path = config_dir() if config is None else config
    try:
        opened = open_instance(state_path, config_path)
    except (IdentityError, ConfigError, LayoutError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    sys.stdout.write(render_diagnostic(opened))
    return 0
