# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
import json
import tempfile
import unittest
from pathlib import Path

from sentinel import load_evidence
from sentinel.purple import run


class PurpleRunTests(unittest.TestCase):
    def test_full_run_passes_and_seals_a_verifiable_bundle(self):
        output = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True))) / "bundle"
        report = run(output)
        summary = report["summary"]
        self.assertTrue(summary["passed"], json.dumps(summary))
        self.assertEqual(summary["range_exploited"], summary["total"])
        self.assertEqual(summary["hardened_blocked"], summary["total"])
        self.assertEqual(summary["hardened_detected"], summary["total"])
        evidence = load_evidence(output)
        self.assertTrue(evidence["available"])
        self.assertEqual(evidence["report"]["summary"], summary)
        # One changed byte in any sealed file withdraws the whole report.
        target = output / "purple-report.md"
        target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
        self.assertFalse(load_evidence(output)["available"])

    def test_a_directory_with_other_files_is_never_deleted(self):
        output = Path(self.enterContext(tempfile.TemporaryDirectory())) / "notes"
        output.mkdir()
        keep = output / "thesis.txt"
        keep.write_text("keep me", encoding="utf-8")
        with self.assertRaises(ValueError):
            run(output)
        self.assertEqual(keep.read_text(encoding="utf-8"), "keep me")


if __name__ == "__main__":
    unittest.main()
