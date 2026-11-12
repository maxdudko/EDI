"""Import every architecture §3.1 package and check the console script."""

from __future__ import annotations

import importlib
import unittest
from importlib.metadata import entry_points

MODULES = (
    "edi",
    "edi.cli",
    "edi.application",
    "edi.domain",
    "edi.agent",
    "edi.model_gateway",
    "edi.environment",
    "edi.environment.linux_workspace",
    "edi.memory",
    "edi.skills",
    "edi.evolution",
    "edi.evaluation",
    "edi.security",
    "edi.promotion",
    "edi.persistence",
    "edi.persistence.sqlite",
    "edi.audit",
)


class PackageImportTests(unittest.TestCase):
    def test_modules_import(self) -> None:
        for name in MODULES:
            with self.subTest(module=name):
                importlib.import_module(name)

    def test_console_script_is_registered(self) -> None:
        names = {item.name for item in entry_points(group="console_scripts")}
        self.assertIn("edi", names)

    def test_help_exits_zero_without_config(self) -> None:
        from edi.cli.main import main

        self.assertEqual(main([]), 0)
        self.assertEqual(main(["--help"]), 0)
