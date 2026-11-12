"""Protected paths stay empty of gold answers and the example config stays nonsecret."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTECTED_DIRS = (
    ROOT / "fixtures",
    ROOT / "tests" / "evaluation_protocol",
)
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api_key|token|password|secret)\b\s*=",
)


class LayoutHygieneTests(unittest.TestCase):
    def test_protected_dirs_contain_only_readme(self) -> None:
        for directory in PROTECTED_DIRS:
            with self.subTest(directory=directory.name):
                names = sorted(path.name for path in directory.iterdir())
                self.assertEqual(names, ["README.md"])

    def test_example_config_has_no_secret_assignment(self) -> None:
        text = (ROOT / "config" / "edi.example.toml").read_text(encoding="utf-8")
        self.assertIsNone(SECRET_ASSIGNMENT.search(text))
