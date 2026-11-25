"""Load the reference skill files. These helpers do not import skill source."""

from __future__ import annotations

import io
import tarfile
from collections.abc import Mapping
from pathlib import Path

from edi.skills.contract import ReviewedImage

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "skills"
    / "structured-log-parser"
)
IMAGE_DIGEST = "ab" * 32


def load_members() -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    for path in sorted(FIXTURE.rglob("*")):
        if path.is_file():
            members[path.relative_to(FIXTURE).as_posix()] = path.read_bytes()
    return members


def pack(members: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for name in sorted(members):
            payload = members[name]
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def offline_image() -> ReviewedImage:
    """The standard-offline image reviews no third-party packages."""
    return ReviewedImage(image_digest=IMAGE_DIGEST, packages=[])
