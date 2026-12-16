import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.control_run import csrf, seed, sign_in
from sentinel import create_app, load_evidence


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.app = create_app({"TESTING": True, "DATA_DIR": self.root, "EVIDENCE_DIR": self.root})
        self.credentials = seed(self.app)
        self.admin = self.app.test_client()
        self.analyst = self.app.test_client()

    def test_account_create_disable_reenable_and_session_revoke(self):
        self.assertEqual(sign_in(self.admin, "demo-admin", self.credentials["demo-admin"]).status_code, 303)
        password = self.credentials["demo-analyst"]
        result = self.admin.post("/users", data={
            "_csrf": csrf(self.admin, "/users"), "username": "second-analyst", "password": password,
            "role": "analyst",
        })
        self.assertEqual(result.status_code, 303)
        self.assertEqual(sign_in(self.analyst, "second-analyst", password).status_code, 303)
        token = csrf(self.admin, "/users")
        self.assertEqual(self.admin.post("/users/3/toggle", data={"_csrf": token}).status_code, 303)
        self.assertEqual(self.analyst.get("/records").status_code, 302)
        self.assertEqual(sign_in(self.analyst, "second-analyst", password).status_code, 401)
        self.assertEqual(self.admin.post("/users/3/toggle", data={"_csrf": token}).status_code, 303)
        self.assertEqual(sign_in(self.analyst, "second-analyst", password).status_code, 303)
        self.assertEqual(self.admin.post("/users/1/toggle", data={"_csrf": token}).status_code, 403)

    def test_owner_can_edit_and_scope_is_enforced_on_writes(self):
        sign_in(self.analyst, "demo-analyst", self.credentials["demo-analyst"])
        form = {"_csrf": csrf(self.analyst, "/records/1"), "title": "R&D < North",
                "summary": "Synthetic record for the QA run.", "state": "Resolved"}
        self.assertEqual(self.analyst.post("/records/2", data=form).status_code, 403)
        self.assertEqual(self.analyst.post("/records/1", data=form).status_code, 303)
        response = self.analyst.get("/records/1")
        self.assertIn("R&amp;D &lt; North", response.text)
        self.assertEqual(self.analyst.get("/records/99999999999999999999999").status_code, 404)
        self.assertEqual(self.analyst.post("/records/1", data=dict(form, title="")).status_code, 400)

    def test_host_and_request_envelope(self):
        self.assertEqual(self.analyst.get("/health", headers={"Host": "invalid.example"}).status_code, 400)
        self.assertEqual(self.analyst.get(
            "/health", headers={"X-Forwarded-For": "127.0.0.1"},
            environ_overrides={"REMOTE_ADDR": "192.0.2.1"},
        ).status_code, 403)
        self.assertEqual(self.analyst.post("/login", data={"password": "a" * 17_000}).status_code, 413)

    def test_incident_review_is_idempotent(self):
        sign_in(self.analyst, "demo-analyst", self.credentials["demo-analyst"])
        self.assertEqual(self.analyst.get("/users").status_code, 403)
        sign_in(self.admin, "demo-admin", self.credentials["demo-admin"])
        token = csrf(self.admin, "/activity")
        for _ in range(2):
            self.assertEqual(self.admin.post("/incidents/1/review", data={"_csrf": token}).status_code, 303)
        audit = self.app.test_cli_runner().invoke(args=["export-audit"])
        self.assertEqual(audit.exit_code, 0)
        reviewed = [entry for line in audit.output.splitlines()
                    if (entry := json.loads(line))["event"] == "incident.reviewed"]
        self.assertEqual(len(reviewed), 1)

    def test_evidence_integrity_and_attachment_authorization(self):
        (self.root / "run.json").write_text('{"test": true}', encoding="utf-8")
        proof = {"required_evidence": ["EV-01"], "cases": [], "comparison": [], "graph": [], "commit": "test"}
        (self.root / "proof.json").write_text(json.dumps(proof), encoding="utf-8")
        entries = [
            {"id": f"EV-0{i}", "file": name, "timestamp": "fixture",
             "sha256": hashlib.sha256((self.root / name).read_bytes()).hexdigest()}
            for i, name in enumerate(("run.json", "proof.json"), 1)
        ]
        (self.root / "manifest.json").write_text(json.dumps({"files": entries}), encoding="utf-8")
        self.assertTrue(load_evidence(self.root)["available"])
        self.assertEqual(self.analyst.get("/proof/files/EV-01").status_code, 302)
        sign_in(self.analyst, "demo-analyst", self.credentials["demo-analyst"])
        response = self.analyst.get("/proof/files/EV-01")
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers["Content-Disposition"])
        (self.root / "run.json").write_text("changed", encoding="utf-8")
        self.assertFalse(load_evidence(self.root)["available"])
        self.assertEqual(self.analyst.get("/proof/files/EV-01").status_code, 404)


if __name__ == "__main__":
    unittest.main()
