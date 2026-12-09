"""Print the guest manifest digest. This does not qualify the host."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from edi.security.job import guest_manifest_digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--init", type=Path, required=True)
    args = parser.parse_args(argv)
    paths = (args.kernel, args.rootfs, args.init)
    if any(path.is_symlink() or not path.is_file() for path in paths):
        print("BLOCKED: manifest input is not a regular file", file=sys.stderr)
        return 1
    print(
        guest_manifest_digest(
            kernel=args.kernel.read_bytes(),
            rootfs=args.rootfs.read_bytes(),
            init=args.init.read_bytes(),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
