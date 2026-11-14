"""Root fixtures stay free of answer keys, and the example config stays nonsecret."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api_key|token|password|secret)\b\s*=",
)


class LayoutHygieneTests(unittest.TestCase):
    def test_root_fixtures_contain_only_readme(self) -> None:
        names = sorted(path.name for path in (ROOT / "fixtures").iterdir())
        self.assertEqual(names, ["README.md"])

    def test_holdout_directory_contains_the_inventory(self) -> None:
        directory = ROOT / "tests" / "evaluation_protocol"
        names = sorted(path.name for path in directory.iterdir())
        self.assertEqual(names, ["README.md", "manifest.json", "w1", "w2", "w3"])
        for workflow in ("w1", "w2", "w3"):
            with self.subTest(workflow=workflow):
                files = sorted(
                    path.name
                    for path in (directory / workflow).iterdir()
                    if path.is_file()
                )
                self.assertEqual(len(files), 24)
                self.assertTrue(all(name.endswith(".json") for name in files))

    def test_example_config_has_no_secret_assignment(self) -> None:
        text = (ROOT / "config" / "edi.example.toml").read_text(encoding="utf-8")
        self.assertIsNone(SECRET_ASSIGNMENT.search(text))
