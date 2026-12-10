#!/usr/bin/env python3
"""Build the pinned guest rootfs and print its manifest digest.

The kernel, rootfs, and init stay outside the git tree. This does not qualify
the host.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from edi.security.job import GUEST_INIT, guest_manifest_digest

INIT = Path(__file__).resolve().parent / "guest" / "init.py"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--root-tree", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    args = parser.parse_args(argv)
    kernel = args.kernel.resolve()
    tree = args.root_tree.resolve()
    dest = args.dest.resolve()
    if kernel.is_symlink() or not kernel.is_file():
        print("BLOCKED: kernel is absent", file=sys.stderr)
        return 1
    if tree.is_symlink() or not tree.is_dir():
        print("BLOCKED: root tree is absent", file=sys.stderr)
        return 1
    if dest.exists():
        print("BLOCKED: destination exists", file=sys.stderr)
        return 1
    dest.mkdir(mode=0o755)
    _install_tree(tree, dest)
    rootfs = dest / "rootfs.img"
    subprocess.run(
        ["mkfs.ext4", "-q", "-F", "-d", str(dest / "tree"), str(rootfs), "768M"],
        check=True,
    )
    shutil.rmtree(dest / "tree")
    shutil.copy2(kernel, dest / "vmlinux")
    init = (dest / "init").read_bytes()
    digest = guest_manifest_digest(
        kernel=(dest / "vmlinux").read_bytes(),
        rootfs=rootfs.read_bytes(),
        init=init,
    )
    print(digest)
    return 0


def _install_tree(source: Path, dest: Path) -> None:
    tree = dest / "tree"
    shutil.copytree(source, tree, symlinks=True)
    for path in (tree / "init", tree / "guest_init.py"):
        if path.exists() or path.is_symlink():
            path.unlink()
    shutil.copy2(INIT, tree / "init")
    os.chmod(tree / "init", 0o755)
    (tree / "guest_init.py").write_text(GUEST_INIT, encoding="utf-8")
    for name in ("scratch", "input", "tmp", "proc", "sys"):
        (tree / name).mkdir(exist_ok=True)
    python = tree / "usr" / "bin" / "python3"
    if not python.exists():
        python.parent.mkdir(parents=True, exist_ok=True)
        python.symlink_to("/usr/local/bin/python3")
    shutil.copy2(INIT, dest / "init")
    os.chmod(dest / "init", 0o644)


if __name__ == "__main__":
    raise SystemExit(main())
