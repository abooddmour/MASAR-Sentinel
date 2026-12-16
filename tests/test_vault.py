import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sentinel import load_evidence, utc


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = self.root / "run.json"
        self.run.write_bytes(b"{}")
        self.inventory = self.root / "manifest.json"
        self.proof = {
            "required_evidence": ["EV-50"], "commit": "fixture",
            "cases": [], "comparison": [],
            "graph": [
                {"id": "start", "stage": "Test", "detail": "Fixture", "evidence": "EV-50"},
                {"id": "end", "stage": "Verdict", "detail": "Fixture", "evidence": "EV-50"},
            ],
            "edges": [{"from": "start", "to": "end"}],
        }
        self.write_bundle()

    def write_bundle(self, **changes):
        (self.root / "proof.json").write_text(json.dumps(self.proof), encoding="utf-8")
        entries = [
            {"id": identifier, "file": name, "timestamp": utc(),
             "sha256": hashlib.sha256((self.root / name).read_bytes()).hexdigest()}
            for identifier, name in (("EV-50", "run.json"), ("EV-07", "proof.json"))
        ]
        entries[0].update(changes)
        manifest = {"version": 1, "algorithm": "SHA-256", "files": entries}
        self.inventory.write_text(json.dumps(manifest), encoding="utf-8")

    def test_missing_or_changed_required_file_disables_proof(self):
        self.assertTrue(load_evidence(self.root)["available"])
        self.run.write_bytes(b"[]")
        self.assertFalse(load_evidence(self.root)["available"])
        self.run.unlink()
        result = load_evidence(self.root)
        self.assertFalse(result["available"])
        self.assertFalse(result["files"][0]["valid"])
        self.assertTrue(result["files"][1]["valid"])

    def test_duplicate_names_ids_and_unsafe_paths_reject_inventory(self):
        for change in (
            {"id": "EV-07"}, {"file": "PROOF.json"}, {"file": "manifest.json"},
            {"file": "../run.json"}, {"file": r"..\run.json"}, {"file": "C:run.json"},
            {"file": "NUL.txt"}, {"file": "run.json."}, {"sha256": "invalid"},
            {"timestamp": "missing"}, {"timestamp": "2026-12-16T00:00:00"},
        ):
            with self.subTest(change=change):
                self.write_bundle(**change)
                self.assertEqual(load_evidence(self.root)["files"], [])

    def test_wrong_algorithm_and_duplicate_json_keys_reject_inventory(self):
        original = self.inventory.read_text(encoding="utf-8")
        for replacement in ('"algorithm": "SHA-1"', '"algorithm": "MD5", "algorithm": "SHA-256"'):
            altered = original.replace('"algorithm": "SHA-256"', replacement)
            self.inventory.write_text(altered, encoding="utf-8")
            self.assertEqual(load_evidence(self.root)["files"], [])

    def test_hard_link_is_not_served_as_an_artifact(self):
        alias = self.root / "other.json"
        alias.hardlink_to(self.run)
        result = load_evidence(self.root)
        self.assertFalse(result["available"])
        self.assertFalse(result["files"][0]["valid"])

    def test_unverified_graph_references_and_bad_edges_disable_proof(self):
        self.proof["graph"][1]["evidence"] = "EV-51"
        self.write_bundle()
        self.assertFalse(load_evidence(self.root)["available"])
        self.proof["graph"][1]["evidence"] = "EV-50"
        self.proof["edges"][0]["to"] = "missing"
        self.write_bundle()
        self.assertFalse(load_evidence(self.root)["available"])
        self.proof["edges"][0]["to"] = "end"
        self.proof["comparison"] = [{"control": "Incomplete"}]
        self.write_bundle()
        self.assertFalse(load_evidence(self.root)["available"])
