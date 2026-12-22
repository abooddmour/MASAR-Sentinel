# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
import json
import unittest
from pathlib import Path

from sentinel import audit
from sentinel.detection import BY_ID, RULES, WATCHED

from helpers import LabCase


class LedgerTests(LabCase):
    def test_every_event_chains_to_the_one_before(self):
        self.lab.sign_in("demo-analyst", "test")
        with self.lab.connection() as connection:
            intact, checked, broken = audit.verify_chain(connection)
        self.assertTrue(intact)
        self.assertGreater(checked, 0)
        self.assertIsNone(broken)
        rows = self.lab.query("SELECT prev_hash, hash FROM audit ORDER BY seq")
        self.assertEqual(rows[0]["prev_hash"], audit.GENESIS)
        for before, after in zip(rows, rows[1:]):
            self.assertEqual(after["prev_hash"], before["hash"])

    def test_editing_or_deleting_an_event_breaks_the_chain(self):
        for statement in ("UPDATE audit SET outcome = 'allowed' WHERE seq = 2",
                          "UPDATE audit SET detail = '{}' WHERE seq = 2",
                          "DELETE FROM audit WHERE seq = 2"):
            with self.subTest(statement=statement):
                lab = type(self.lab)("hardened", self.root / statement[:20].replace(" ", "-"))
                client = lab.client("test")
                for _ in range(2):
                    client.post("/login", data={"_csrf": lab.token(client), "username": "demo-analyst",
                                                "password": "wrong password here"})
                lab.sign_in("demo-analyst", "test")
                with lab.connection() as connection:
                    connection.execute(statement)
                with lab.connection() as connection:
                    intact, _, broken = audit.verify_chain(connection)
                self.assertFalse(intact)
                self.assertEqual(broken, 2 if statement.startswith("UPDATE") else 3)

    def test_truncating_the_newest_events_is_a_documented_limit(self):
        # A hash chain cannot see removal of its newest rows. The sealed purple-run bundle and
        # an exported head hash are the external anchor (docs/THREAT-MODEL.md, residual risk R-03).
        self.lab.sign_in("demo-analyst", "test")
        with self.lab.connection() as connection:
            connection.execute("DELETE FROM audit WHERE seq = (SELECT MAX(seq) FROM audit)")
            self.assertTrue(audit.verify_chain(connection)[0])

    def test_ecs_export_keeps_the_hash(self):
        self.lab.sign_in("demo-analyst", "test")
        row = self.lab.query("SELECT * FROM audit ORDER BY seq DESC LIMIT 1")[0]
        document = audit.ecs(row)
        self.assertEqual(json.loads(json.dumps(document))["event"]["action"], row["event"])
        self.assertIn(row["hash"], json.dumps(document))


class CatalogueTests(unittest.TestCase):
    def test_rules_are_complete_and_consistent(self):
        self.assertEqual([rule.id for rule in RULES], [f"DET-{n:02d}" for n in range(1, 12)])
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertRegex(rule.technique, r"^T\d{4}(\.\d{3})?$")
                self.assertIn(rule.severity, ("Low", "Medium", "High", "Critical"))
                self.assertIn(rule.kind, ("single", "threshold", "distinct"))
                self.assertTrue(rule.rationale and rule.sigma.endswith(".yml"))
                if rule.kind != "single":
                    self.assertGreater(rule.window, 0)
        self.assertEqual(set(BY_ID), {rule.id for rule in RULES})
        self.assertIn("audit.chain_broken", WATCHED)

    def test_shipped_sigma_and_wazuh_rules_match_the_engine(self):
        root = Path(__file__).resolve().parent.parent / "detections"
        wazuh = (root / "wazuh" / "masar_sentinel_rules.xml").read_text(encoding="utf-8")
        for rule in RULES:
            with self.subTest(rule=rule.id):
                text = (root / "sigma" / rule.sigma).read_text(encoding="utf-8")
                self.assertIn(rule.id, text)
                self.assertIn(rule.technique.lower(), text)
                for event in rule.events:
                    self.assertIn(event, text)
                    self.assertIn(event.replace(".", "\\."), wazuh)
                if rule.kind == "distinct" or rule.threshold > 1:
                    self.assertIn(f"gte: {rule.threshold}", text)
                    self.assertIn(f'frequency="{rule.threshold}" timeframe="{rule.window}"', wazuh)
                self.assertIn(f"{rule.id} {rule.title}", wazuh)

    def test_detection_content_is_exactly_what_the_engine_generates(self):
        from sentinel import rulegen
        root = Path(__file__).resolve().parent.parent / "detections"
        generated = rulegen.render()
        shipped = sorted(str(path.relative_to(root)).replace("\\", "/")
                         for path in root.rglob("*") if path.is_file())
        self.assertEqual(shipped, sorted(generated))
        for relative, text in generated.items():
            with self.subTest(file=relative):
                self.assertEqual((root / relative).read_text(encoding="utf-8"), text,
                                 "Run: flask --app sentinel export-detections")

    def test_navigator_layer_covers_every_rule(self):
        import json
        from sentinel import rulegen
        layer = json.loads(rulegen.navigator_layer())
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(sum(item["score"] for item in layer["techniques"]), len(RULES))
        covered = {(item["techniqueID"], item["tactic"]) for item in layer["techniques"]}
        for rule in RULES:
            self.assertIn((rule.technique, rulegen.slug(rule.tactic)), covered)


if __name__ == "__main__":
    unittest.main()
