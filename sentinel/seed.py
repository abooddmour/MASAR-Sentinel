# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Synthetic laboratory data. Nothing here describes a real person, system or organisation."""

import hashlib
import secrets

from werkzeug.security import generate_password_hash

from . import totp
from .audit import utc
from .config import RANGE

# Training wordlist for the range's guessing exercise (V-05). Short on purpose.
RANGE_WORDLIST = (
    "spring2026", "amman123", "petra2025", "qwerty", "letmein", "welcome1", "jordan2026", "falcon",
    "irbid2024", "sunrise", "olive-tree", "dragon", "monkey", "shadow", "aqaba2026", "zarqa77",
    "football", "baseball", "trustno1", "wadi-rum", "sentinel", "intern2026", "password1", "summer",
    "masar2026", "keyboard", "starwars", "batman", "superman", "hello123",
)
DOCUMENTS = {
    "acceptable-use.txt": "Synthetic acceptable use notice.\nWork only with fictional laboratory data.\n",
    "incident-handling.txt": "Synthetic incident handling outline.\n1. Detect  2. Contain  3. Review  4. Learn\n",
    "retention-policy.txt": "Synthetic retention policy.\nAudit events are kept for the lifetime of the lab.\n",
}


def flag(code):
    return f"MASAR{{{code}:{secrets.token_hex(6)}}}"


def ensure_library(data_dir, flags=None):
    library = data_dir / "library"
    public = library / "public"
    restricted = library / "restricted"
    public.mkdir(parents=True, exist_ok=True)
    restricted.mkdir(parents=True, exist_ok=True)
    for name, text in DOCUMENTS.items():
        (public / name).write_text(text, encoding="utf-8")
    secret = flags.get("V-08") if flags else "No flag in this edition."
    (restricted / "escrow-keys.txt").write_text(
        f"Restricted: synthetic key escrow register.\n{secret}\n", encoding="utf-8")
    return library


def _user(connection, username, password, role, display, mfa_secret=None):
    cursor = connection.execute(
        """INSERT INTO users (username, display_name, password_hash, role, mfa_secret, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (username, display, generate_password_hash(password), role, mfa_secret, utc()),
    )
    return cursor.lastrowid


def seed_lab(connection, data_dir, edition, intern=None, flags=None):
    """Create the laboratory. Returns credentials so the caller can print them once.

    ``intern`` and ``flags`` default to on for the training range. The purple run turns
    them on for both editions so that every attack meets identical ground truth.
    """
    intern = edition == RANGE if intern is None else intern
    flags = edition == RANGE if flags is None else flags
    if connection.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        raise RuntimeError("Choose a new data directory for the synthetic laboratory.")
    values = {code: flag(code) for code in ("V-01", "V-02", "V-03", "V-05", "V-08")} if flags else {}
    for code, value in values.items():
        connection.execute("INSERT INTO range_flags VALUES (?, ?)", (code, value))
    credentials = {
        "demo-admin": secrets.token_urlsafe(18),
        "demo-analyst": secrets.token_urlsafe(18),
    }
    mfa = totp.new_secret()
    admin = _user(connection, "demo-admin", credentials["demo-admin"], "administrator", "Rania (synthetic)", mfa)
    analyst = _user(connection, "demo-analyst", credentials["demo-analyst"], "analyst", "Omar (synthetic)")
    recovery = totp.recovery_codes()
    connection.executemany("INSERT INTO recovery_codes (user_id, digest) VALUES (?, ?)",
                           [(admin, totp.code_digest(code)) for code in recovery])
    records = [
        (analyst, "Inventory reconciliation", "Verify the synthetic inventory ledger.", "Open"),
        (analyst, "Retention verification", "Check expiry for demo work orders.", "Resolved"),
        (admin, "Service access review", "Review the fictional vendor roster.", "In review"),
        (admin, "Key ceremony schedule",
         f"Quarterly key ceremony. {values.get('V-01', 'Restricted to administrators.')}", "Open"),
        (admin, "Vendor escrow access",
         f"Escrow contact sheet. {values.get('V-02', 'Restricted to administrators.')}", "In review"),
    ]
    if intern:
        # A legacy account with a guessable password, inserted directly because the
        # password policy would refuse it. It exists so throttling can be demonstrated.
        credentials["intern"] = RANGE_WORDLIST[secrets.randbelow(10) + 12]
        intern_id = _user(connection, "intern", credentials["intern"], "analyst", "Intern (synthetic)")
        records.append((intern_id, "Onboarding notes",
                        f"First week checklist. {values.get('V-05', 'Nothing restricted here.')}", "Open"))
    for owner, title, summary, state in records:
        connection.execute(
            "INSERT INTO records (owner, title, summary, state, updated_at) VALUES (?, ?, ?, ?, ?)",
            (owner, title, summary, state, utc()),
        )
    ensure_library(data_dir, values)
    return {"passwords": credentials, "mfa_secret": mfa, "recovery_codes": recovery, "flags": values}


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
