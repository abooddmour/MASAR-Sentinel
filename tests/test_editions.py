# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Each deliberate weakness works on the range and fails, with an incident, on the hardened edition."""

import re
import time
import unittest

from sentinel import create_app, security, totp
from sentinel.config import WEAKNESS_CODES
from sentinel.purple import ATTACKS, EXPECTED, d_ledger, d_mfa, d_reauth, d_replay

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
        for check in (d_mfa, d_replay, d_ledger, d_reauth):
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

    def test_hostile_input_cannot_stall_the_tripwire_signatures(self):
        started = time.monotonic()
        for payload in ("<" + " " * 60000, "<" + " " * 60000 + "x", "'" + " " * 60000 + "x"):
            for _, pattern in security.SIGNATURES[:2]:
                pattern.search(payload)
        self.assertLess(time.monotonic() - started, 5)

    def test_a_malformed_next_address_is_blocked_not_a_server_error(self):
        _, response = self.lab.sign_in("demo-analyst", "test", "//[")
        self.assertEqual(response.status_code, 303)
        self.assertTrue(self.events("redirect.blocked"))

    def test_a_refused_host_leaves_no_trace_in_the_ledger(self):
        before = self.lab.query("SELECT COUNT(*) AS n FROM audit")[0]["n"]
        self.lab.client("test").get("/login?x=<script>", headers={"Host": "evil.example"})
        self.assertEqual(self.lab.query("SELECT COUNT(*) AS n FROM audit")[0]["n"], before)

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
        # Step 1: no setup key exists or is shown until the password is confirmed.
        self.assertIsNone(re.search(r"<code>[A-Z2-7 ]{20,}</code>", page.text))
        self.assertIsNone(self.lab.query("SELECT pending_mfa FROM sessions WHERE stage = 'active'")[0]["pending_mfa"])
        token = re.search(r'name="_csrf" value="([0-9a-f]{64})"', page.text).group(1)
        wrong = client.post("/account/security", data={"_csrf": token, "step": "password",
                                                       "current_password": "not-the-password"})
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(len(self.events("auth.reauth_failed")), 1)
        shown = client.post("/account/security", data={"_csrf": token, "step": "password",
                                                       "current_password": self.lab.passwords["demo-admin"]})
        secret = re.search(r"<code>([A-Z2-7 ]+)</code>", shown.text).group(1).replace(" ", "")
        self.assertNotIn(secret, str(client.get_cookie("masar_hardened").value))
        # The key is shown once: a reload (or a thief holding the cookie) does not see it again.
        self.assertNotIn(totp.grouped(secret), client.get("/account/security").text)
        old_cookie = client.get_cookie("masar_hardened").value
        code = totp.code_at(secret, totp.current_step())
        enrolled = client.post("/account/security", data={"_csrf": token, "step": "code", "code": code})
        self.assertEqual(enrolled.status_code, 200)
        self.assertEqual(len(re.findall(r"[0-9a-f]{6}-[0-9a-f]{6}", enrolled.text)), 8)
        self.assertEqual(client.get("/soc/incidents").status_code, 200)
        # Enrolment rotates this browser's token, so a copied cookie stops working.
        thief = self.lab.client("thief")
        thief.set_cookie("masar_hardened", old_cookie)
        self.assertEqual(thief.get("/soc/incidents").status_code, 302)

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

    def test_navigator_layer_download_is_for_administrators(self):
        import json
        admin, _ = self.lab.sign_in("demo-admin", "layer")
        response = admin.get("/soc/detections/navigator.json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.text)["domain"], "enterprise-attack")
        analyst, _ = self.lab.sign_in("demo-analyst", "layer")
        self.assertEqual(analyst.get("/soc/detections/navigator.json").status_code, 403)

    def test_head_is_a_read_and_never_a_sign_in_attempt(self):
        client = self.lab.client("head")
        for _ in range(8):
            self.assertEqual(client.head("/login").status_code, 200)
        self.assertFalse(self.events("auth.failed"))
        self.assertFalse(self.events("auth.throttled"))

    def test_debug_mode_is_refused(self):
        from unittest import mock
        with mock.patch.dict("os.environ", {"FLASK_DEBUG": "1"}), self.assertRaises(RuntimeError):
            create_app({"DATA_DIR": self.root / "dbg", "SECRET_KEY": "k" * 40})
        # The command line itself still loads the application normally.
        with mock.patch.dict("os.environ", {"FLASK_RUN_FROM_CLI": "true", "FLASK_DEBUG": "0"}):
            create_app({"DATA_DIR": self.root / "cli", "SECRET_KEY": "k" * 40})

    def test_privilege_tamper_is_recorded_even_when_the_form_is_invalid(self):
        client, _ = self.lab.sign_in("demo-analyst", "tamper")
        token = self.lab.token(client, "/account")
        response = client.post("/account", data={"_csrf": token, "display_name": "", "role": "administrator"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.events("privilege.tamper")), 1)
        self.assertTrue(self.incidents("DET-08"))
        role = self.lab.query("SELECT role FROM users WHERE username = 'demo-analyst'")[0]["role"]
        self.assertEqual(role, "analyst")

    def test_password_change_needs_the_current_password_and_ends_other_sessions(self):
        other, _ = self.lab.sign_in("demo-analyst", "laptop")
        client, _ = self.lab.sign_in("demo-analyst", "desktop")
        token = self.lab.token(client, "/account")
        new = "juniper basalt sandstone 2026"
        wrong = client.post("/account/password", data={"_csrf": token, "current_password": "guess",
                                                       "new_password": new, "new_password_confirm": new})
        self.assertEqual(wrong.status_code, 303)
        self.assertEqual(len(self.events("auth.reauth_failed")), 1)
        self.assertEqual(len(self.events("auth.password_changed")), 0)
        weak_try = client.post("/account/password", data={
            "_csrf": token, "current_password": self.lab.passwords["demo-analyst"],
            "new_password": "password123", "new_password_confirm": "password123"})
        self.assertEqual(weak_try.status_code, 303)
        self.assertEqual(len(self.events("auth.password_changed")), 0)
        changed = client.post("/account/password", data={
            "_csrf": token, "current_password": self.lab.passwords["demo-analyst"],
            "new_password": new, "new_password_confirm": new})
        self.assertEqual(changed.status_code, 303)
        event = self.events("auth.password_changed")
        self.assertEqual(len(event), 1)
        self.assertIn('"other_sessions_ended": 1', event[0]["detail"].replace('":1', '": 1'))
        self.assertEqual(client.get("/account").status_code, 200)
        # The other browser was signed out, and replaying its token is now evidence (DET-09).
        self.assertEqual(other.get("/account").status_code, 302)
        self.assertTrue(self.events("session.replayed"))

    def test_repeated_wrong_current_passwords_end_the_session(self):
        client, _ = self.lab.sign_in("demo-analyst", "stolen")
        token = self.lab.token(client, "/account")
        for _ in range(5):
            client.post("/account/password", data={"_csrf": token, "current_password": "guess",
                                                   "new_password": "x" * 12, "new_password_confirm": "x" * 12})
        self.assertEqual(client.get("/account").status_code, 302)
        self.assertTrue(self.events("session.revoked"))
        self.assertTrue(self.incidents("DET-12"))

    def test_parallel_guesses_cannot_exceed_the_reauthentication_budget(self):
        import threading
        client, _ = self.lab.sign_in("demo-analyst", "parallel")
        token = self.lab.token(client, "/account")
        cookie = client.get_cookie("masar_hardened").value
        password = self.lab.passwords["demo-analyst"]
        guesses = [f"guess-{n}" for n in range(24)]

        def attempt(guess):
            thief = self.lab.client("parallel")
            thief.set_cookie("masar_hardened", cookie)
            return thief.post("/account/password", data={"_csrf": token, "current_password": guess,
                                                         "new_password": "attacker passphrase 2026",
                                                         "new_password_confirm": "attacker passphrase 2026"})

        threads = [threading.Thread(target=attempt, args=(guess,)) for guess in guesses]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertLessEqual(len(self.events("auth.reauth_failed")), 5)
        # The budget is spent, so even the right password no longer works with this session.
        attempt(password)
        self.assertFalse(self.events("auth.password_changed"))

    def test_a_thief_spending_the_budget_does_not_sign_the_owner_out(self):
        thief, _ = self.lab.sign_in("demo-analyst", "thief")
        token = self.lab.token(thief, "/account")
        for _ in range(5):
            thief.post("/account/password", data={"_csrf": token, "current_password": "guess",
                                                  "new_password": "x" * 12, "new_password_confirm": "x" * 12})
        self.assertEqual(thief.get("/account").status_code, 302)
        self.assertTrue(self.incidents("DET-12"))
        owner, _ = self.lab.sign_in("demo-analyst", "owner")
        token = self.lab.token(owner, "/account")
        new = "owner chosen passphrase 2026"
        changed = owner.post("/account/password", data={"_csrf": token, "current_password": self.lab.passwords["demo-analyst"],
                                                         "new_password": new, "new_password_confirm": new})
        self.assertEqual(changed.status_code, 303)
        self.assertEqual(len(self.events("auth.password_changed")), 1)

    def test_a_second_enrolment_post_keeps_the_first_recovery_codes(self):
        with self.lab.connection() as connection:
            connection.execute("UPDATE users SET mfa_secret = NULL WHERE username = 'demo-admin'")
        client, _ = self.lab.sign_in("demo-admin", "race")
        token = self.lab.token(client, "/account/security")
        shown = client.post("/account/security", data={"_csrf": token, "step": "password",
                                                       "current_password": self.lab.passwords["demo-admin"]})
        secret = re.search(r"<code>([A-Z2-7 ]+)</code>", shown.text).group(1).replace(" ", "")
        code = totp.code_at(secret, totp.current_step())
        first = client.post("/account/security", data={"_csrf": token, "step": "code", "code": code})
        second = client.post("/account/security", data={"_csrf": token, "step": "code", "code": code})
        codes = re.findall(r"[0-9a-f]{6}-[0-9a-f]{6}", first.text)
        self.assertEqual(len(codes), 8)
        self.assertNotIn(second.status_code, (500,))
        self.assertEqual(self.lab.query("SELECT COUNT(*) AS n FROM recovery_codes r JOIN users u ON u.id = r.user_id "
                                        "WHERE u.username = 'demo-admin'")[0]["n"], 8)

    def test_reserved_field_names_are_truncated_in_the_ledger(self):
        client, _ = self.lab.sign_in("demo-analyst", "long-field")
        token = self.lab.token(client, "/account")
        client.post("/account", data={"_csrf": token, "display_name": "Omar", "r" * 300: "administrator"})
        detail = self.events("privilege.tamper")[0]["detail"]
        self.assertIn("r" * 40, detail)
        self.assertNotIn("r" * 41, detail)

    def test_new_passphrases_are_not_inspected_for_payloads(self):
        client, _ = self.lab.sign_in("demo-analyst", "payload")
        token = self.lab.token(client, "/account")
        odd = "{{curly}} passphrase 2026 <svg>"
        client.post("/account/password", data={"_csrf": token, "current_password": self.lab.passwords["demo-analyst"],
                                               "new_password": odd, "new_password_confirm": odd})
        self.assertFalse(self.events("input.suspicious"))

    def test_open_form_after_idle_timeout_signs_in_again_without_a_csrf_incident(self):
        client, _ = self.lab.sign_in("demo-analyst", "idle-form")
        token = self.lab.token(client, "/account")
        with self.lab.connection() as connection:
            connection.execute("UPDATE sessions SET last_seen = last_seen - 3600 WHERE stage = 'active'")
        response = client.post("/account", data={"_csrf": token, "display_name": "Later"})
        self.assertEqual(response.status_code, 303)
        self.assertTrue(response.headers["Location"].endswith("/login"))
        self.assertFalse(self.events("csrf.denied"))

    def test_flask_run_is_refused(self):
        import os
        import subprocess
        import sys
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, MASAR_DATA_DIR=str(self.root / "run"), PYTHONPATH=str(root))
        result = subprocess.run([sys.executable, "-m", "flask", "--app", "sentinel", "run", "--port", "8899"],
                                cwd=root, env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("flask run", result.stderr + result.stdout)

    def test_idle_session_ends(self):
        client, _ = self.lab.sign_in("demo-analyst", "idle")
        self.assertEqual(client.get("/account").status_code, 200)
        with self.lab.connection() as connection:
            connection.execute("UPDATE sessions SET last_seen = last_seen - 3600 WHERE stage = 'active'")
        self.assertEqual(client.get("/account").status_code, 302)
        self.assertEqual(len(self.events("session.idle_expired")), 1)
        self.assertFalse(self.events("session.replayed"))

    def test_data_directory_from_2_0_is_upgraded(self):
        import sqlite3
        from sentinel import db as database
        path = self.root / "old.sqlite3"
        with sqlite3.connect(path) as old:
            old.executescript(database.SCHEMA.replace(",\n    last_seen INTEGER NOT NULL DEFAULT 0,\n    pending_mfa TEXT", ""))
        database.initialise(path)
        with sqlite3.connect(path) as upgraded:
            columns = {row[1] for row in upgraded.execute("PRAGMA table_info(sessions)")}
        self.assertTrue({"last_seen", "pending_mfa"} <= columns)


if __name__ == "__main__":
    unittest.main()
