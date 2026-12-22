# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Runtime settings, editions and the training-range vulnerability catalogue."""

import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARDENED = "hardened"
RANGE = "range"
EDITIONS = (HARDENED, RANGE)
ROLES = ("analyst", "administrator")
RECORD_STATES = ("Open", "In review", "Resolved")
INCIDENT_STATES = ("New", "Investigating", "Resolved")
SEVERITIES = ("Low", "Medium", "High", "Critical")
SESSION_SECONDS = 1800
IDLE_SECONDS = 900          # a session unused for fifteen minutes ends (ASVS 5.0 V7.3)
MFA_PENDING_SECONDS = 300


@dataclass(frozen=True)
class Weakness:
    """One deliberately weakened control in the training range."""

    code: str
    title: str
    wstg: str
    cwe: str
    owasp: str
    hardened_control: str
    detection: str
    surface: str
    proof: str


# Every weakness exists only when the application is created as the training range.
WEAKNESSES = (
    Weakness("V-01", "SQL injection in record search", "WSTG-INPV-05", "CWE-89", "A05:2025",
             "Bound parameters and literal matching", "DET-06",
             "/records?q=", "Read records owned by another account"),
    Weakness("V-02", "Insecure direct object reference", "WSTG-ATHZ-04", "CWE-639", "A01:2025",
             "Server-side ownership check", "DET-01 / DET-05",
             "/records/<id>", "Open a record owned by another account"),
    Weakness("V-03", "Stored cross-site scripting", "WSTG-INPV-02", "CWE-79", "A05:2025",
             "Context-aware escaping and a script-free CSP", "DET-06",
             "/records/new", "Store markup that runs in the reader's browser"),
    Weakness("V-04", "Cross-site request forgery", "WSTG-SESS-05", "CWE-352", "A01:2025",
             "Per-session token with constant-time comparison", "DET-02",
             "/account", "Change a profile without the anti-forgery token"),
    Weakness("V-05", "Unlimited password guessing", "WSTG-ATHN-03", "CWE-307", "A07:2025",
             "Per-account and per-client sign-in budget", "DET-03",
             "/login", "Guess the intern's password from the range wordlist"),
    Weakness("V-06", "Username enumeration", "WSTG-IDNT-04", "CWE-204", "A07:2025",
             "Uniform failure response and dummy hash", "DET-04",
             "/login", "Tell existing usernames from unknown ones"),
    Weakness("V-07", "Open redirect after sign-in", "WSTG-CLNT-04", "CWE-601", "A01:2025",
             "Same-origin relative path allow-list", "DET-11",
             "/login?next=", "Send a signed-in browser to another origin"),
    Weakness("V-08", "Path traversal in the document library", "WSTG-ATHZ-01", "CWE-22", "A01:2025",
             "Exact-name allow-list instead of file paths", "DET-06",
             "/documents/open?name=", "Read a file outside the public library"),
    Weakness("V-09", "Mass assignment of the role field", "WSTG-ATHZ-03", "CWE-915", "A01:2025",
             "Explicit field allow-list on profile updates", "DET-08",
             "/account", "Promote your own account to administrator"),
    Weakness("V-10", "Verbose database errors", "WSTG-ERRH-01", "CWE-209", "A10:2025",
             "Generic error envelope with a request ID", "DET-06",
             "/records?sort=", "Make the server reveal a database error"),
)
WEAKNESS_CODES = tuple(item.code for item in WEAKNESSES)


def _edition_secret(edition):
    """Derive a separate signing key per edition, so a range cookie never verifies on the hardened app."""
    secret = os.environ.get("MASAR_SECRET")
    if not secret:
        return None
    if len(secret) < 32:
        raise RuntimeError("MASAR_SECRET must contain at least 32 characters")
    return hmac.new(secret.encode(), f"masar-sentinel/{edition}".encode(), hashlib.sha256).hexdigest()


def defaults(edition):
    data = Path(os.environ.get("MASAR_DATA_DIR", ROOT / "instance" / edition))
    return {
        "EDITION": edition,
        "DATA_DIR": data,
        "EVIDENCE_DIR": Path(os.environ.get("MASAR_EVIDENCE_DIR", ROOT / "evidence" / "purple-run")),
        "SECRET_KEY": _edition_secret(edition),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "SESSION_COOKIE_NAME": f"masar_{edition}",
        "TRUSTED_HOSTS": ["127.0.0.1", "localhost"],
        "MAX_CONTENT_LENGTH": 16_384,
        "MAX_FORM_MEMORY_SIZE": 16_384,
        "LOGIN_WINDOW": 60,
        "LOGIN_ACCOUNT_BUDGET": 5,
        "LOGIN_CLIENT_BUDGET": 20,
    }
