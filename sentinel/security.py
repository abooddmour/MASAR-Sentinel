# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Request guards shared by both editions.

Everything here is a control. The training range may switch individual controls off
through ``weak()``; the loopback guard, the Host allow-list and the session store are
never weakened, so the range cannot be reached from another machine.
"""

import hashlib
import hmac
import re
import secrets
import time
from functools import wraps
from urllib.parse import urlsplit

from flask import abort, current_app, g, redirect, request, session, url_for

from . import audit
from .config import (IDLE_SECONDS, MFA_PENDING_SECONDS, RANGE, SESSION_SECONDS, WEAKNESS_CODES)
from .db import db

LOOPBACK = {"127.0.0.1", "::1"}
SKIP_INSPECTION = {"password", "password_confirm", "current_password", "new_password", "new_password_confirm",
                   "_csrf", "code"}

# A small, dependency-free signature set. It is a tripwire, not a filter: the hardened
# edition is safe because of parameterised SQL, escaping and allow-lists, and these
# signatures exist so that the attempt itself becomes evidence.
SIGNATURES = (
    ("sql-injection", re.compile(
        r"('|\")\s*(?:\)+\s*)?(or|and)\s+[\w'\"]+\s*(=|like)|\bunion\s+(all\s+)?select\b|"
        r";\s*(drop|delete|update|insert|attach)\b|'\s*(?:\)+\s*)?--|\bor\s+1\s*=\s*1\b|/\*.*\*/", re.I)),
    ("script-injection", re.compile(
        r"<\s*(?:/\s*)?(script|iframe|object|embed|svg|img|body|style)\b|javascript\s*:|\bon[a-z]+\s*=", re.I)),
    ("path-traversal", re.compile(r"\.\.[/\\]|[/\\]\.\.|%2e%2e|%252e|\x00", re.I)),
    ("template-injection", re.compile(r"\{\{.*\}\}|\{%.*%\}|\$\{.*\}", re.S)),
)
COMMON_PASSWORDS = frozenset("""
password password1 password123 123456789012 qwertyuiop12 letmein12345 iloveyou1234 welcome12345
administrator changeme1234 sentinel1234 masar1234567 p@ssw0rd1234 summer202612 winter202612
""".split())


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def now():
    return int(time.time())


def weak(code):
    """True only in the training range, and only for a weakness that is switched on."""
    if current_app.config["EDITION"] != RANGE:
        return False
    return code in current_app.config.get("RANGE_WEAKNESSES", WEAKNESS_CODES)


def objective(code, **detail):
    """Training range only: note that a learner reached the outcome a weakness allows."""
    if current_app.config["EDITION"] == RANGE:
        audit.record("range.objective", "allowed", code, dict(detail, weakness=code))


# ---------------------------------------------------------------- passwords

def password_problem(password, username=""):
    """Return a reason the password is refused, or None (ASVS 5.0 V6.2)."""
    if not 12 <= len(password) <= 128:
        return "Use a passphrase of 12 to 128 characters."
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or len(set(password)) < 5:
        return "That passphrase is too common. Choose a longer, less predictable one."
    if username and username.lower() in lowered:
        return "The passphrase must not contain the username."
    return None


# ---------------------------------------------------------------- sessions

def open_session(connection, user_id, stage="active"):
    token = secrets.token_hex(32)
    lifetime = MFA_PENDING_SECONDS if stage == "mfa" else SESSION_SECONDS
    connection.execute("DELETE FROM sessions WHERE expires <= ?", (now() - 86_400,))
    connection.execute(
        "INSERT INTO sessions (digest, user_id, created, expires, stage, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
        (digest(token), user_id, now(), now() + lifetime, stage, now()),
    )
    session.clear()
    session["sid"] = token
    session["csrf"] = secrets.token_hex(32)
    return token


def promote_session(connection):
    """Move a session that passed the second factor to the active stage, with a fresh token."""
    old = session.get("sid", "")
    user_id = g.session_row["user_id"]
    connection.execute("UPDATE sessions SET stage = 'revoked' WHERE digest = ?", (digest(old),))
    return open_session(connection, user_id, "active")


def revoke_others(connection, user_id):
    """End every other session of this account, for example after a credential change."""
    keep = digest(session.get("sid", ""))
    ended = connection.execute(
        "UPDATE sessions SET stage = 'revoked' WHERE user_id = ? AND digest != ? AND stage != 'revoked' AND expires > ?",
        (user_id, keep, now()),
    )
    return ended.rowcount


def revoke_current(connection):
    token = session.get("sid")
    if token:
        connection.execute("UPDATE sessions SET stage = 'revoked' WHERE digest = ?", (digest(token),))
    session.clear()


def load_session():
    """Resolve the signed cookie to a user. A revoked token is a replay and is recorded."""
    g.user = None
    g.session_row = None
    token = session.get("sid")
    if not token:
        return
    row = db().execute(
        """SELECT s.*, u.username, u.role, u.active, u.display_name, u.mfa_secret
           FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.digest = ?""",
        (digest(token),),
    ).fetchone()
    if row is None or row["expires"] <= now() or not row["active"]:
        # A session that simply ran out is not an attack: remember it, so an open form posted
        # now leads back to sign-in instead of being recorded as a forged request.
        g.session_expired = row is not None and row["stage"] == "active" and row["expires"] <= now()
        session.clear()
        return
    if row["stage"] == "revoked":
        session.clear()
        g.actor_override = row["user_id"]
        with db():
            audit.record("session.replayed", "denied", request.path, {"session": digest(token)[:12]})
        g.actor_override = None
        return
    if row["stage"] == "active" and row["last_seen"] and now() - row["last_seen"] > IDLE_SECONDS:
        # Idle timeout: the session ends quietly and the browser signs in again.
        g.actor_override = row["user_id"]
        with db():
            db().execute("UPDATE sessions SET expires = ? WHERE digest = ?", (now(), row["digest"]))
            audit.record("session.idle_expired", "observed", request.path,
                         {"idle_seconds": now() - row["last_seen"]})
        g.actor_override = None
        session.clear()
        g.session_expired = True
        return
    if now() - (row["last_seen"] or 0) >= 60:
        # Touch at most once a minute so that reading pages does not turn into constant writes.
        with db():
            db().execute("UPDATE sessions SET last_seen = ? WHERE digest = ?", (now(), row["digest"]))
    g.session_row = row
    if row["stage"] == "active":
        g.user = {"id": row["user_id"], "username": row["username"], "role": row["role"],
                  "display_name": row["display_name"], "mfa": bool(row["mfa_secret"])}


# ---------------------------------------------------------------- request integrity

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


def csrf_valid():
    supplied = request.form.get("_csrf", "").encode("utf-8")
    expected = session.get("csrf", "").encode("ascii")
    return bool(expected) and hmac.compare_digest(expected, supplied)


def deny(event, resource, status=403, **detail):
    with db():
        audit.record(event, "denied", resource, detail or None)
    abort(status)


def inspect_request():
    """Tripwire for injection payloads in query and form fields (DET-06)."""
    hits = []
    for source in (request.args, request.form):
        for field, values in source.lists():
            if field in SKIP_INSPECTION:
                continue
            for value in values:
                for name, pattern in SIGNATURES:
                    if pattern.search(value):
                        hits.append({"field": field[:40], "signature": name})
                        break
    if hits:
        with db():
            audit.record("input.suspicious", "observed", request.path,
                         {"hits": hits[:8], "signature": hits[0]["signature"]})
    return hits


# ---------------------------------------------------------------- redirects

def safe_next(value, fallback="workspace.dashboard"):
    """Same-origin relative paths only. Anything else is recorded and replaced (DET-11)."""
    if not value:
        return url_for(fallback)
    if weak("V-07"):
        if urlsplit(value).netloc:
            with db():
                objective("V-07", target=urlsplit(value).netloc[:80])
        return value
    try:
        parts = urlsplit(value)
    except ValueError:
        parts, value = urlsplit(""), "invalid"
    if (value.startswith("/") and not value.startswith("//") and "\\" not in value
            and not parts.scheme and not parts.netloc and not any(ord(c) < 32 for c in value)):
        return value
    with db():
        audit.record("redirect.blocked", "denied", "login", {"target": (parts.netloc or value)[:80]})
    return url_for(fallback)


# ---------------------------------------------------------------- headers

def security_headers(response):
    response.headers["X-Request-ID"] = g.get("request_id", "-")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    script = "script-src 'unsafe-inline'; " if weak("V-03") else ""
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; {script}style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    response.headers["X-Masar-Edition"] = current_app.config["EDITION"]
    return response


def loopback_only():
    """Refuse any client that is not this machine. Never weakened."""
    if request.remote_addr not in LOOPBACK:
        abort(403)


# ---------------------------------------------------------------- access

def require(role=None):
    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            if g.user is None:
                if g.session_row is not None and g.session_row["stage"] == "mfa":
                    return redirect(url_for("auth.second_factor"))
                return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
            if (g.user["role"] == "administrator" and not g.user["mfa"]
                    and request.endpoint not in ("auth.enroll", "auth.logout")):
                # ASVS V6.3: privileged accounts must hold a second factor before working.
                return redirect(url_for("auth.enroll"))
            if role and g.user["role"] != role:
                deny("access.denied", request.endpoint or request.path)
            return view(*args, **kwargs)
        return guarded
    return decorator
