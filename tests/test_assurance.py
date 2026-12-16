"""Small parser fixtures. These rows are never used as assessment evidence."""

import json
import tempfile
import unittest
from pathlib import Path

from assurance import phase
from scripts.control_run import seed, sign_in
from sentinel import create_app


class AssuranceTests(unittest.TestCase):
    def test_comparison_access_and_absent_evidence(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = create_app({"TESTING": True, "DATA_DIR": folder, "EVIDENCE_DIR": folder})
        client = app.test_client()
        self.assertEqual(client.get("/comparison").status_code, 302)
        sign_in(client, "demo-analyst", seed(app)["demo-analyst"])
        self.assertIn("Comparison unavailable", client.get("/comparison").text)
        self.assertEqual(client.get("/proof?finding=unknown").status_code, 404)

    def test_join_rejects_inconsistent_relationships(self):
        event = dict(id="row", request_id="req", event="fixture")
        row = dict(audit_id="row", request_id="req", event="fixture")
        raw = {"log": json.dumps(event), "run": json.dumps(dict(commit="test", phase="unit", checks=[]))}
        sample = {"audit_incidents": [row]}
        review = {"phases": {"unit": dict(commit="test", events=1, check_count=0,
                                          independent_sqlite_sample=sample)}}
        def parse():
            return phase(raw, review, "unit", "test", "run", "log")

        self.assertEqual(parse()[2]["req"], row)
        for changes in [dict(request_id="other"), dict(event="other"), dict(audit_id="missing")]:
            with self.subTest(changes=changes), self.assertRaises((KeyError, ValueError)):
                sample["audit_incidents"] = [dict(row, **changes)]
                parse()
        sample["audit_incidents"] = [row, row]
        with self.assertRaises(ValueError):
            parse()
