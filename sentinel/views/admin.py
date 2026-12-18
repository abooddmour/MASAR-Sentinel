# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Account administration."""

import re
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from .. import audit
from ..config import ROLES
from ..db import db
from ..security import deny, password_problem, require

bp = Blueprint("admin", __name__, url_prefix="/admin")
USERNAME = re.compile(r"[a-z][a-z0-9_.-]{2,31}")


def create_user(connection, username, password, role, display=""):
    username = username.strip().lower()
    if not USERNAME.fullmatch(username):
        raise ValueError("Use 3 to 32 letters, digits, dots, underscores or hyphens. Start with a letter.")
    if role not in ROLES:
        raise ValueError("Choose a supported role.")
    problem = password_problem(password, username)
    if problem:
        raise ValueError(problem)
    connection.execute(
        "INSERT INTO users (username, display_name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
        (username, display.strip()[:60] or username, generate_password_hash(password), role, audit.utc()),
    )


@bp.route("/users", methods=["GET", "POST"])
@require("administrator")
def users():
    connection = db()
    status, message = 200, ""
    if request.method == "POST":
        try:
            with connection:
                create_user(connection, request.form.get("username", ""), request.form.get("password", ""),
                            request.form.get("role", ""), request.form.get("display_name", ""))
                audit.record("user.created", "allowed", "admin/users",
                             {"username": request.form.get("username", "").strip().lower()[:32]})
            flash("Account created. The new user should enrol a second factor at first sign-in.")
            return redirect(url_for("admin.users"), code=303)
        except (ValueError, sqlite3.IntegrityError) as error:
            message = str(error) if isinstance(error, ValueError) else "That username already exists."
            status = 400
    rows = connection.execute(
        """SELECT u.id, u.username, u.display_name, u.role, u.active, u.mfa_secret IS NOT NULL AS mfa,
                  (SELECT MAX(occurred) FROM audit a WHERE a.actor = u.id AND a.event = 'auth.succeeded') AS seen
           FROM users u ORDER BY u.username"""
    ).fetchall()
    return render_template("users.html", rows=rows, roles=ROLES, error=message), status


def _target(user_id):
    if user_id > 2**63 - 1:
        abort(404)
    if user_id == g.user["id"]:
        deny("access.denied", "own-account")


@bp.post("/users/<int:user_id>/toggle")
@require("administrator")
def toggle_user(user_id):
    _target(user_id)
    connection = db()
    with connection:
        cursor = connection.execute("UPDATE users SET active = 1 - active WHERE id = ?", (user_id,))
        if not cursor.rowcount:
            abort(404)
        connection.execute("UPDATE sessions SET stage = 'revoked' WHERE user_id = ?", (user_id,))
        audit.record("user.status_changed", "allowed", f"user:{user_id}")
    flash("Account status changed. Every session of that account was revoked.")
    return redirect(url_for("admin.users"), code=303)


@bp.post("/users/<int:user_id>/reset-mfa")
@require("administrator")
def reset_mfa(user_id):
    _target(user_id)
    connection = db()
    with connection:
        cursor = connection.execute(
            "UPDATE users SET mfa_secret = NULL, mfa_last_step = 0 WHERE id = ?", (user_id,))
        if not cursor.rowcount:
            abort(404)
        connection.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
        connection.execute("UPDATE sessions SET stage = 'revoked' WHERE user_id = ?", (user_id,))
        audit.record("mfa.reset", "allowed", f"user:{user_id}")
    flash("Second factor removed. The user must enrol again.")
    return redirect(url_for("admin.users"), code=303)
