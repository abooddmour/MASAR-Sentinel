# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""The evidence vault: nothing is shown unless every sealed file matches its manifest."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sentinel import load_evidence, utc

SCENARIO = {"code": "V-01", "title": "Fixture", "verdict": "pass", "wstg": "WSTG-INPV-05", "cwe": "CWE-89",
            "control": "Bound parameters", "detected_rules": ["DET-06"], "expected_rules": ["DET-06"],
            "range": {"exploited": True, "incidents": []}, "hardened": {"exploited": False, "incidents": []}}
REPORT = {
    "version": 2, "finished": "2026-12-18T00:00:00+00:00", "commit": "fixture",
    "summary": {"total": 1, "range_exploited": 1, "hardened_blocked": 1, "hardened_detected": 1,
                "defences_total": 1, "defences_held": 1, "passed": True},
    "scenarios": [SCENARIO],
    "defences": [{"code": "D-01", "title": "Fixture", "verdict": "pass", "expected_rules": ["DET-07"]}],
    "ledgers": {"hardened": {"events": 3, "intact": True, "head_hash": "0" * 64, "first_broken_seq": None}},
}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))
        self.ledger = self.root / "ledger.jsonl"
        self.ledger.write_bytes(b"{}\n")
        self.inventory = self.root / "manifest.json"
        self.report = copy.deepcopy(REPORT)
        self.write_bundle()

    def write_bundle(self, **changes):
        (self.root / "purple-report.json").write_text(json.dumps(self.report), encoding="utf-8")
        entries = [
            {"id": identifier, "file": name, "timestamp": utc(),
             "sha256": hashlib.sha256((self.root / name).read_bytes()).hexdigest()}
            for identifier, name in (("EV-50", "ledger.jsonl"), ("EV-07", "purple-report.json"))
        ]
        entries[0].update(changes)
        manifest = {"version": 2, "algorithm": "SHA-256", "files": entries}
        self.inventory.write_text(json.dumps(manifest), encoding="utf-8")

    def test_valid_bundle_is_shown(self):
        result = load_evidence(self.root)
        self.assertTrue(result["available"])
        self.assertRegex(result["seal"], r"^[0-9a-f]{64}$")

    def test_missing_or_changed_file_withdraws_the_report(self):
        self.ledger.write_bytes(b"[]\n")
        self.assertFalse(load_evidence(self.root)["available"])
        self.ledger.unlink()
        result = load_evidence(self.root)
        self.assertFalse(result["available"])
        self.assertFalse(result["files"][0]["valid"])
        self.assertTrue(result["files"][1]["valid"])

    def test_duplicate_names_ids_and_unsafe_paths_reject_inventory(self):
        for change in (
            {"id": "EV-07"}, {"file": "PURPLE-REPORT.json"}, {"file": "manifest.json"},
            {"file": "../ledger.jsonl"}, {"file": r"..\\ledger.jsonl"}, {"file": "C:ledger.jsonl"},
            {"file": "NUL.txt"}, {"file": "ledger.jsonl."}, {"sha256": "invalid"},
            {"timestamp": "missing"}, {"timestamp": "2026-12-16T00:00:00"}, {"id": "EV-00"},
        ):
            with self.subTest(change=change):
                self.write_bundle(**change)
                self.assertEqual(load_evidence(self.root)["files"], [])

    def test_wrong_algorithm_and_duplicate_json_keys_reject_inventory(self):
        original = self.inventory.read_text(encoding="utf-8")
        for replacement in ('"algorithm": "SHA-1"', '"algorithm": "MD5", "algorithm": "SHA-256"'):
            self.inventory.write_text(original.replace('"algorithm": "SHA-256"', replacement), encoding="utf-8")
            self.assertEqual(load_evidence(self.root)["files"], [])

    def test_hard_link_is_not_served(self):
        (self.root / "other.jsonl").hardlink_to(self.ledger)
        result = load_evidence(self.root)
        self.assertFalse(result["available"])
        self.assertFalse(result["files"][0]["valid"])

    def test_sealed_but_malformed_report_is_refused(self):
        breakages = (
            lambda r: r.update(version=1),
            lambda r: r.update(scenarios=[]),
            lambda r: r["summary"].update(passed="yes"),
            lambda r: r["summary"].update(total=True),
            lambda r: r["scenarios"][0].pop("wstg"),
            lambda r: r["scenarios"][0]["range"].update(exploited="true"),
            lambda r: r["defences"][0].update(expected_rules="DET-07"),
            lambda r: r["ledgers"]["hardened"].update(head_hash=None),
        )
        for index, breakage in enumerate(breakages):
            with self.subTest(case=index):
                self.report = copy.deepcopy(REPORT)
                breakage(self.report)
                self.write_bundle()
                result = load_evidence(self.root)
                self.assertFalse(result["available"])
                self.assertIsNone(result["report"])

    def test_empty_directory_is_not_an_error(self):
        empty = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))
        self.assertEqual(load_evidence(empty), {"files": [], "report": None, "available": False, "seal": None})


if __name__ == "__main__":
    unittest.main()
