"""README, threat note, and evidence index stay linked and bounded."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGES = (
    ROOT / "README.md",
    ROOT / "docs" / "threat-model.md",
    ROOT / "docs" / "evidence-index.md",
)
LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
NEEDLES = (
    "absolute security",
    "official host pass",
    "host official pass",
    "model-weight improvement",
    "agi",
)
COMMANDS = (
    "uv sync",
    "edi init",
    "edi doctor",
    "edi workspace grant",
    "edi task run",
    "edi backup",
    "edi uninstall --delete-data",
)


def test_relative_links_resolve() -> None:
    for page in PAGES:
        for target in LINK.findall(page.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path, _separator, _fragment = target.partition("#")
            if path == "":
                continue
            assert (page.parent / path).resolve().exists()


def test_quickstart_names_the_offline_commands() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for command in COMMANDS:
        assert command in text
    assert "sandbox: unverified" in text
    assert "container_security: not assumed" in text


def test_docs_do_not_claim_unshown_results() -> None:
    for page in PAGES:
        for sentence in re.split(r"(?<=[.!?])\s+", page.read_text(encoding="utf-8")):
            folded = sentence.casefold()
            for needle in NEEDLES:
                if needle == "agi":
                    if re.search(r"\bagi\b", folded) is None:
                        continue
                elif needle not in folded:
                    continue
                assert re.search(r"\b(not|no|never|without)\b", folded), sentence
