# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
import base64
import hashlib
import unittest

from sentinel import totp

# RFC 6238 appendix B uses the ASCII secret "12345678901234567890" for SHA-1.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


class TotpTests(unittest.TestCase):
    def test_rfc6238_reference_vectors(self):
        for moment, expected in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                                 (2000000000, "69279037"), (20000000000, "65353130")):
            with self.subTest(moment=moment):
                self.assertEqual(totp.code_at(RFC_SECRET, totp.current_step(moment), 8, hashlib.sha1), expected)
        self.assertEqual(totp.code_at(RFC_SECRET, totp.current_step(59)), "287082")

    def test_window_and_replay_protection(self):
        secret = totp.new_secret()
        now = 1_800_000_000
        step = totp.current_step(now)
        for drift in (-1, 0, 1):
            self.assertEqual(totp.verify(secret, totp.code_at(secret, step + drift), 0, now), step + drift)
        self.assertIsNone(totp.verify(secret, totp.code_at(secret, step + 2), 0, now))
        self.assertIsNone(totp.verify(secret, totp.code_at(secret, step), step, now), "a used step is refused")
        for junk in ("", "12345", "abcdef", "1234567", None, "\u0661\u0662\u0663\u0664\u0665\u0666", "\u00b2" * 6):
            self.assertIsNone(totp.verify(secret, junk, 0, now))

    def test_recovery_codes_are_unique_and_digested(self):
        codes = totp.recovery_codes()
        self.assertEqual(len(codes), len(set(codes)))
        self.assertRegex(codes[0], r"^[0-9a-f]{6}-[0-9a-f]{6}$")
        self.assertNotEqual(totp.code_digest(codes[0]), codes[0])
        self.assertIn("otpauth://totp/", totp.provisioning_uri(totp.new_secret(), "demo-admin"))


if __name__ == "__main__":
    unittest.main()
