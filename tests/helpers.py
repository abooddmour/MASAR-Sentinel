# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Shared fixtures: a disposable laboratory per test case, built with the purple-run Lab."""

import tempfile
import unittest
from pathlib import Path

from sentinel.purple import Lab


class LabCase(unittest.TestCase):
    edition = "hardened"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))
        self.lab = Lab(self.edition, self.root)

    def events(self, name):
        return self.lab.query("SELECT * FROM audit WHERE event = ? ORDER BY seq", name)

    def incidents(self, rule=None):
        rows = self.lab.query("SELECT * FROM incidents ORDER BY id")
        return [row for row in rows if rule is None or row["rule"] == rule]
