# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Each deliberate weakness works on the range and fails, with an incident, on the hardened edition."""

import re
import unittest

from sentinel import create_app, totp
from sentinel.config import WEAKNESS_CODES
from sentinel.purple import ATTACKS, EXPECTED, d_ledger, d_mfa, d_replay

from helpers import LabCase


class RangeTests(LabCase):
    edition = "range"

    def test_playbook_covers_every_weakness(self):
        self.assertEqual(set(ATTACKS), set(WEAKNESS_CODES))

    def test_every_weakness_is_exploitable_and_scored(self):
        for code in ATTACKS:  # V-09 runs last because it promotes the analyst
            with self.subTest(code=code):
                seq = self.lab.mark()
                observed, exploited = ATTACKS[code](self.lab)
                self.assertTrue(exploited, observed)
                self.assertIn(code, self.lab.objectives_since(seq))

    def test_range_is_labelled_and_marked_in_headers(self):
        client, _ = self.lab.sign_in("demo-analyst", "test")
        page = client.get("/range/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("intentionally vulnerable", page.text)
        self.assertEqual(page.headers["X-Masar-Edition"], "range")


class HardenedAttackTests(LabCase):
    def test_every_attack_is_blocked_and_detected(self):
        for code in ATTACKS:  # V-09 runs last because it promotes the analyst
            with self.subTest(code=code):
                seq = self.lab.mark()
                observed, exploited = ATTACKS[code](self.lab)
                self.assertFalse(exploited, observed)
                self.assertFalse(self.lab.objectives_since(seq))
                opened = {row["rule"] for row in self.incidents()}
                self.assertLessEqual(EXPECTED[code], opened)

    def test_controls_that_are_never_weakened(self):
        for check in (d_mfa, d_replay, d_ledger):
            with self.subTest(check=check.__name__):
                observed, held, expected = check(self.lab)
                self.assertTrue(held, observed)
                self.assertLessEqual(expected, {row["rule"] for row in self.incidents()})

    def test_range_blueprint_does_not_exist(self):
        client, _ = self.lab.sign_in("demo-analyst", "test")
        self.assertEqual(client.get("/range/").status_code, 404)


class PlatformTests(LabCase):
    def test_security_headers(self):
        response = self.lab.client("test").get("/login")
        csp = response.headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        for header, value in (("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"),
                              ("X-Masar-Edition", "hardened")):
            self.assertEqual(response.headers[header], value)
        self.assertRegex(response.headers["X-Request-ID"], r"^[0-9a-f]{32}$")

    def test_untrusted_host_and_remote_client_are_refused(self):
        client = self.lab.client("test")
        self.assertEqual(client.get("/login", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(client.get("/login", environ_base={"REMOTE_ADDR": "10.0.0.8"}).status_code, 403)

    def test_post_without_token_is_denied_and_recorded(self):
        client, _ = self.lab.sign_in("demo-analyst", "test")
        self.assertEqual(client.post("/records/new", data={"title": "x", "summary": "y"}).status_code, 403)
        self.assertTrue(self.events("csrf.denied"))

    def test_administrator_must_enrol_a_second_factor(self):
        with self.lab.connection() as connection:
            connection.execute("UPDATE users SET mfa_secret = NULL WHERE username = 'demo-admin'")
        client, response = self.lab.sign_in("demo-admin", "test")
        self.assertTrue(response.headers["Location"].endswith("/"))
        self.assertTrue(client.get("/soc/incidents").headers["Location"].endswith("/account/security"))
        page = client.get("/account/security")
        secret = re.search(r"<code>([A-Z2-7 ]+)</code>", page.text).group(1).replace(" ", "")
        token = re.search(r'name="_csrf" value="([0-9a-f]{64})"', page.text).group(1)
        enrolled = client.post("/account/security", data={"_csrf": token,
                                                          "code": totp.code_at(secret, totp.current_step())})
        self.assertEqual(enrolled.status_code, 200)
        self.assertEqual(len(re.findall(r"[0-9a-f]{6}-[0-9a-f]{6}", enrolled.text)), 8)
        self.assertEqual(client.get("/soc/incidents").status_code, 200)

    def test_analyst_cannot_reach_operations(self):
        client, _ = self.lab.sign_in("demo-analyst", "test")
        for path in ("/soc/incidents", "/soc/ledger", "/admin/users", "/soc/ledger/export"):
            self.assertEqual(client.get(path).status_code, 403, path)

    def test_incident_triage_follows_the_state_machine(self):
        ATTACKS["V-09"](self.lab)
        incident = self.incidents("DET-08")[0]["id"]
        admin, _ = self.lab.sign_in("demo-admin", "test")
        path = f"/soc/incidents/{incident}"
        token = self.lab.token(admin, path)
        admin.post(path, data={"_csrf": token, "state": "Resolved", "note": ""})
        self.assertEqual(self.incidents("DET-08")[0]["state"], "New", "resolving needs a note")
        admin.post(path, data={"_csrf": token, "state": "Resolved", "note": "Role change refused; user briefed."})
        self.assertEqual(self.incidents("DET-08")[0]["state"], "Resolved")
        self.assertTrue(self.events("incident.transitioned"))

    def test_pages_render_for_an_administrator(self):
        ATTACKS["V-06"](self.lab)
        admin, _ = self.lab.sign_in("demo-admin", "test")
        for path in ("/", "/records", "/records/new", "/account", "/documents", "/soc/incidents",
                     "/soc/activity", "/soc/ledger", "/soc/detections", "/admin/users", "/assurance"):
            with self.subTest(path=path):
                response = admin.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn("Traceback", response.text)
        self.assertEqual(admin.get("/soc/ledger/export?format=ecs").mimetype, "application/x-ndjson")

    def test_second_factor_budget_follows_the_account(self):
        for round_ in range(2):
            client = self.lab.client(f"mfa-{round_}")
            client.post("/login", data={"_csrf": self.lab.token(client), "username": "demo-admin",
                                        "password": self.lab.passwords["demo-admin"]})
            for _ in range(5):
                client.post("/login/verify", data={"_csrf": self.lab.token(client, "/login/verify"),
                                                   "code": "000000"})
        client = self.lab.client("mfa-final")
        client.post("/login", data={"_csrf": self.lab.token(client), "username": "demo-admin",
                                    "password": self.lab.passwords["demo-admin"]})
        code = totp.code_at(self.lab.seed["mfa_secret"], totp.current_step())
        response = client.post("/login/verify", data={"_csrf": self.lab.token(client, "/login/verify"),
                                                      "code": code})
        self.assertTrue(response.headers["Location"].endswith("/login"), "a fresh session buys no new guesses")
        self.assertEqual(len(self.events("mfa.failed")), 10)
        throttled = [row for row in self.events("auth.throttled") if "second-factor" in row["detail"]]
        self.assertEqual(len(throttled), 1)

    def test_rotating_user_agents_share_one_client_budget(self):
        statuses = []
        for attempt in range(24):
            client = self.lab.client(f"spray-{attempt}")
            statuses.append(client.post("/login", data={"_csrf": self.lab.token(client),
                                                        "username": f"nobody-{attempt % 8}",
                                                        "password": "wrong"}).status_code)
        self.assertIn(429, statuses)
        self.assertTrue(self.incidents("DET-04"))

    def test_editions_cannot_share_a_data_directory(self):
        with self.assertRaises(RuntimeError):
            create_app({"DATA_DIR": self.lab.app.config["DATA_DIR"], "SECRET_KEY": "k" * 40}, edition="range")

    def test_shared_secret_is_split_per_edition(self):
        from unittest import mock
        from sentinel.config import defaults
        with mock.patch.dict("os.environ", {"MASAR_SECRET": "s" * 40}):
            self.assertNotEqual(defaults("range")["SECRET_KEY"], defaults("hardened")["SECRET_KEY"])
        with mock.patch.dict("os.environ", {"MASAR_SECRET": "short"}), self.assertRaises(RuntimeError):
            defaults("hardened")

    def test_unknown_edition_is_refused(self):
        with self.assertRaises(RuntimeError):
            create_app({"DATA_DIR": self.root / "x", "SECRET_KEY": "k" * 40}, edition="staging")


if __name__ == "__main__":
    unittest.main()
