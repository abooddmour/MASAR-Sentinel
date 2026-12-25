# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Sign-in, second factor, enrolment and sign-out."""

import re
import secrets

from flask import (Blueprint, current_app, flash, g, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .. import audit, totp
from ..db import db
from ..security import (digest, objective, open_session, password_problem, promote_session, require,
                        revoke_current, revoke_others, safe_next, weak)

bp = Blueprint("auth", __name__)
_DUMMY = generate_password_hash(secrets.token_hex(32))
MFA_ATTEMPTS = 5          # wrong codes before one pending session is revoked
MFA_ACCOUNT_BUDGET = 10   # wrong codes per account across all sessions in the window
MFA_WINDOW = 900
REAUTH_BUDGET = 5         # wrong current passwords before the session that sent them is ended


def _failures(connection, column_sql, value, cutoff):
    return connection.execute(
        f"SELECT COUNT(*) FROM audit WHERE event = 'auth.failed' AND occurred >= ? AND {column_sql} = ?",
        (cutoff, value),
    ).fetchone()[0]


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("workspace.dashboard"))
    next_value = request.values.get("next", "")[:300]
    if request.method != "POST":
        return render_template("login.html", next=next_value)
    username = request.form.get("username", "").strip().lower()[:64]
    password = request.form.get("password", "")
    config = current_app.config
    connection = db()
    with connection:
        # Serialise attempts so that concurrent requests obey one budget.
        connection.execute("BEGIN IMMEDIATE")
        cutoff = audit.utc(-config["LOGIN_WINDOW"])
        if not weak("V-05"):
            by_account = _failures(connection, "json_extract(detail, '$.username')", username, cutoff)
            by_client = _failures(connection, "client", audit.client_key(), cutoff)
            if by_account >= config["LOGIN_ACCOUNT_BUDGET"] or by_client >= config["LOGIN_CLIENT_BUDGET"]:
                scope = "account" if by_account >= config["LOGIN_ACCOUNT_BUDGET"] else "client"
                audit.record("auth.throttled", "denied", "login", {"username": username, "scope": scope})
                return render_template("login.html", next=next_value,
                                       error="Too many attempts. Wait one minute and try again."), 429
        user = connection.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        valid = len(password) <= 128 and check_password_hash(user["password_hash"] if user else _DUMMY, password)
        if not valid or not user or not user["active"]:
            audit.record("auth.failed", "denied", "login", {"username": username})
            message = "Sign-in failed."
            if weak("V-06"):
                # Training range: the response tells an attacker which usernames exist.
                if user is None:
                    message = f"No account is registered as “{username}”."
                else:
                    message = "Incorrect password for this account."
                    objective("V-06", username=username)
            return render_template("login.html", next=next_value, error=message), 401
        if weak("V-05"):
            guesses = _failures(connection, "json_extract(detail, '$.username')", username, cutoff)
            if guesses >= 3:
                g.actor_override = user["id"]
                objective("V-05", username=username, failed_guesses=guesses)
        stage = "mfa" if user["mfa_secret"] else "active"
        open_session(connection, user["id"], stage)
        g.actor_override = user["id"]
        audit.record("auth.password_verified" if stage == "mfa" else "auth.succeeded", "allowed", "login",
                     {"factor": "password"})
    if stage == "mfa":
        session["next"] = next_value
        return redirect(url_for("auth.second_factor"), code=303)
    return redirect(safe_next(next_value), code=303)


@bp.route("/login/verify", methods=["GET", "POST"])
def second_factor():
    row = g.session_row
    if row is None or row["stage"] != "mfa":
        return redirect(url_for("auth.login"))
    if request.method != "POST":
        return render_template("verify.html")
    code = request.form.get("code", "").strip().lower()[:32]
    connection = db()
    next_value = session.get("next", "")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        # Re-read under the write lock so that parallel requests cannot reuse a stale count or stage.
        row = connection.execute("SELECT * FROM sessions WHERE digest = ?", (row["digest"],)).fetchone()
        if row is None or row["stage"] != "mfa":
            return redirect(url_for("auth.login"), code=303)
        user = connection.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        g.actor_override = user["id"]
        # The budget follows the account, not the session: a fresh password sign-in must not
        # buy a fresh set of guesses at the second factor.
        recent = connection.execute(
            "SELECT COUNT(*) FROM audit WHERE event = 'mfa.failed' AND actor = ? AND occurred >= ?",
            (user["id"], audit.utc(-MFA_WINDOW)),
        ).fetchone()[0]
        if recent >= MFA_ACCOUNT_BUDGET:
            revoke_current(connection)
            audit.record("auth.throttled", "denied", "login/verify", {"scope": "second-factor"})
            flash("Too many wrong codes for this account. Wait fifteen minutes and sign in again.")
            return redirect(url_for("auth.login"), code=303)
        factor = None
        step = totp.verify(user["mfa_secret"], code, user["mfa_last_step"])
        if step is not None:
            connection.execute("UPDATE users SET mfa_last_step = ? WHERE id = ?", (step, user["id"]))
            factor = "totp"
        elif re.fullmatch(r"[0-9a-f]{6}-[0-9a-f]{6}", code):
            used = connection.execute(
                """UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND digest = ? AND used_at IS NULL""",
                (audit.utc(), user["id"], totp.code_digest(code)),
            )
            factor = "recovery" if used.rowcount else None
        if factor is None:
            connection.execute("UPDATE sessions SET mfa_failures = mfa_failures + 1 WHERE digest = ?",
                               (row["digest"],))
            failures = row["mfa_failures"] + 1
            audit.record("mfa.failed", "denied", "login/verify", {"attempt": failures})
            if failures >= MFA_ATTEMPTS:
                revoke_current(connection)
                audit.record("session.revoked", "denied", "login/verify", {"reason": "second-factor attempts"})
                flash("Too many wrong codes. Sign in again.")
                return redirect(url_for("auth.login"), code=303)
            return render_template("verify.html", error="That code did not match."), 401
        promote_session(connection)
        audit.record("auth.succeeded", "allowed", "login", {"factor": factor})
    if factor == "recovery":
        flash("You signed in with a recovery code. That code is now spent.")
    return redirect(safe_next(next_value), code=303)


def _reauthenticate(connection, resource):
    """Confirm the current password before a credential change (ASVS 5.0 V6.4 and V7.5).

    Returns None when the password matches, "wrong" when it does not, or a redirect when this
    session's budget is spent and the session has been ended. The budget belongs to the session
    that sends the guesses: a stolen cookie cannot buy more than five, even with parallel
    requests, because counting, checking and recording happen under one write lock. The real
    owner, signed in elsewhere, keeps a budget of their own. DET-12 still counts failures per
    account, so guessing spread over several stolen sessions is raised as one incident.
    """
    password = request.form.get("current_password", "")
    marker = digest(session.get("sid", ""))[:16]
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        recent = connection.execute(
            """SELECT COUNT(*) FROM audit WHERE event = 'auth.reauth_failed' AND actor = ? AND occurred >= ?
               AND json_extract(detail, '$.session') = ?""",
            (g.user["id"], audit.utc(-MFA_WINDOW), marker),
        ).fetchone()[0]
        exhausted = recent >= REAUTH_BUDGET
        if not exhausted:
            user = connection.execute("SELECT password_hash FROM users WHERE id = ?", (g.user["id"],)).fetchone()
            if len(password) <= 128 and check_password_hash(user["password_hash"], password):
                return None
            audit.record("auth.reauth_failed", "denied", resource, {"attempt": recent + 1, "session": marker})
            exhausted = recent + 1 >= REAUTH_BUDGET
        if exhausted:
            revoke_current(connection)
            audit.record("session.revoked", "denied", resource, {"reason": "re-authentication attempts"})
    if exhausted:
        flash("Too many wrong passwords in this session. Sign in again.")
        return redirect(url_for("auth.login"), code=303)
    return "wrong"


def _set_pending_secret(connection, secret):
    """The setup key waits on the server-side session row, never in the browser's cookie."""
    with connection:
        connection.execute("UPDATE sessions SET pending_mfa = ? WHERE digest = ?",
                           (secret, digest(session.get("sid", ""))))


def _pending_secret(connection):
    row = connection.execute("SELECT pending_mfa FROM sessions WHERE digest = ?",
                             (digest(session.get("sid", "")),)).fetchone()
    return row["pending_mfa"] if row else None


@bp.route("/account/security", methods=["GET", "POST"])
@require()
def enroll():
    """Turn on two-factor sign-in in two steps.

    1. Confirm the current password. Only then is a setup key created and shown, once.
    2. Confirm a code from the authenticator. The factor is stored, every other session ends
       and this browser gets a fresh token, so nobody who saw the old cookie keeps a session.
    """
    connection = db()
    if g.user["mfa"]:
        remaining = connection.execute(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (g.user["id"],)
        ).fetchone()[0]
        return render_template("security.html", enrolled=True, remaining=remaining)
    required = g.user["role"] == "administrator"
    pending = _pending_secret(connection)
    step = request.form.get("step", "")
    if request.method != "POST" or step not in ("password", "code"):
        return render_template("security.html", stage="confirm", required=required, waiting=bool(pending))
    if step == "password":
        refused = _reauthenticate(connection, "account/security")
        if refused == "wrong":
            return render_template("security.html", stage="confirm", required=required, waiting=bool(pending),
                                   error="Your current password did not match."), 401
        if refused is not None:
            return refused
        secret = totp.new_secret()
        _set_pending_secret(connection, secret)
        return render_template("security.html", stage="setup", required=required, secret=totp.grouped(secret),
                               uri=totp.provisioning_uri(secret, g.user["username"]))
    if not pending:
        return render_template("security.html", stage="confirm", required=required, waiting=False,
                               error="Confirm your password first to get a setup key."), 400
    totp_step = totp.verify(pending, request.form.get("code", ""), 0)
    if totp_step is None:
        return render_template("security.html", stage="code", required=required,
                               error="That code did not match. Check the clock on your device, "
                                     "or confirm your password again for a new key."), 400
    codes = totp.recovery_codes()
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("SELECT mfa_secret FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        if current["mfa_secret"]:
            # A parallel request finished first; its recovery codes are the ones that count.
            return redirect(url_for("auth.enroll"), code=303)
        connection.execute("UPDATE users SET mfa_secret = ?, mfa_last_step = ? WHERE id = ?",
                           (pending, totp_step, g.user["id"]))
        connection.execute("DELETE FROM recovery_codes WHERE user_id = ?", (g.user["id"],))
        connection.executemany("INSERT INTO recovery_codes (user_id, digest) VALUES (?, ?)",
                               [(g.user["id"], totp.code_digest(code)) for code in codes])
        connection.execute("UPDATE sessions SET pending_mfa = NULL WHERE user_id = ?", (g.user["id"],))
        ended = revoke_others(connection, g.user["id"])
        audit.record("mfa.enrolled", "allowed", "account/security", {"other_sessions_ended": ended})
        promote_session(connection)
    return render_template("security.html", enrolled=True, fresh_codes=codes, remaining=len(codes))


@bp.post("/account/password")
@require()
def change_password():
    """Change the passphrase: current password first, then the policy, then every other session ends."""
    connection = db()
    refused = _reauthenticate(connection, "account/password")
    if refused == "wrong":
        flash("Your current password did not match. The passphrase was not changed.", "danger")
        return redirect(url_for("workspace.account"), code=303)
    if refused is not None:
        return refused
    new = request.form.get("new_password", "")
    if new != request.form.get("new_password_confirm", ""):
        problem = "The two new passphrases differ."
    else:
        problem = password_problem(new, g.user["username"])
    if problem:
        flash(problem + " The passphrase was not changed.", "danger")
        return redirect(url_for("workspace.account"), code=303)
    with connection:
        connection.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                           (generate_password_hash(new), g.user["id"]))
        ended = revoke_others(connection, g.user["id"])
        audit.record("auth.password_changed", "allowed", "account/password", {"other_sessions_ended": ended})
        # A fresh token for this browser too, so a copy of the old cookie is worthless.
        promote_session(connection)
    flash("Passphrase changed. Every other session was signed out.")
    return redirect(url_for("workspace.account"), code=303)


@bp.post("/logout")
@require()
def logout():
    connection = db()
    with connection:
        audit.record("auth.signed_out", "allowed", "logout")
        revoke_current(connection)
    return redirect(url_for("auth.login"), code=303)
