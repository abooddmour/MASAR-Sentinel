# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Replay each detection fixture into an empty ledger and check the incident it should, or should not, open."""

import json
import tempfile
import unittest
from pathlib import Path

from flask import g

from sentinel import audit, create_app
from sentinel.db import close, db
from sentinel.detection import RULES

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "detections.json").read_text(encoding="utf-8"))["cases"]


class DetectionFixtureTests(unittest.TestCase):
    def test_every_rule_has_a_match_a_benign_lookalike_and_an_incomplete_case(self):
        for rule in RULES:
            kinds = {case["case"] for case in FIXTURES if case["rule"] == rule.id}
            self.assertTrue({"match", "benign", "incomplete"} <= kinds, rule.id)

    def test_fixtures(self):
        for case in FIXTURES:
            with self.subTest(rule=case["rule"], case=case["case"]):
                self.assertEqual(self.replay(case), case["expect"], case["description"])

    def replay(self, case):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
            app = create_app({"DATA_DIR": Path(scratch), "SECRET_KEY": "f" * 40, "TESTING": True,
                              "EVIDENCE_DIR": Path(scratch) / "none"})
            with app.app_context():
                connection = db()
                with connection:
                    for user_id in range(1, 5):
                        connection.execute(
                            "INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, 'x', 'analyst')",
                            (user_id, f"fixture-{user_id}"))
                for item in case["events"]:
                    with app.test_request_context(environ_base={"REMOTE_ADDR": item["client"]}):
                        g.user = None
                        g.actor_override = item["actor"]
                        with db():
                            audit.record(item["event"], item["outcome"], "fixture", item["detail"])
                        close()
                opened = db().execute("SELECT COUNT(*) FROM incidents WHERE rule = ?", (case["rule"],)).fetchone()[0]
                close()
            return opened > 0


if __name__ == "__main__":
    unittest.main()
