# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Time-based one-time passwords (RFC 6238) and recovery codes, standard library only."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def code_at(secret, step, digits=DIGITS, algorithm=hashlib.sha1):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), algorithm).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def current_step(now=None):
    return int((time.time() if now is None else now) // STEP)


def verify(secret, code, last_step, now=None):
    """Return the matched step, or None. Steps at or before last_step are refused (no replay)."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isascii() and code.isdigit() and len(code) == DIGITS):
        return None
    step = current_step(now)
    for candidate in (step - 1, step, step + 1):
        if candidate > last_step and hmac.compare_digest(code_at(secret, candidate), code):
            return candidate
    return None


def provisioning_uri(secret, account, issuer="MASAR Sentinel"):
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={DIGITS}&period={STEP}"


def grouped(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def recovery_codes(count=8):
    return [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(count)]


def code_digest(code):
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()
