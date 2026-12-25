# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Analyst workspace: overview, records, account and the document library."""

import re
from pathlib import Path

from flask import (Blueprint, abort, current_app, flash, g, make_response, redirect, render_template,
                   request, url_for)

from .. import audit
from ..config import RECORD_STATES, ROLES
from ..db import db
from ..detection import RULES
from ..evidence import load_evidence
from ..security import SIGNATURES, csrf_valid, deny, objective, require, weak

bp = Blueprint("workspace", __name__)
SORTS = {"updated": "r.updated_at DESC", "title": "r.title COLLATE NOCASE", "state": "r.state, r.id DESC"}
SCRIPT = dict(SIGNATURES)["script-injection"]
MAX_ID = 2**63 - 1


def _is_admin():
    return g.user["role"] == "administrator"


def _flag(code):
    row = db().execute("SELECT flag FROM range_flags WHERE weakness = ?", (code,)).fetchone()
    return row[0] if row else None


@bp.get("/health")
def health():
    db().execute("SELECT 1").fetchone()
    return {"service": "masar-sentinel", "status": "ok", "scope": "loopback",
            "edition": current_app.config["EDITION"]}


@bp.get("/")
@require()
def dashboard():
    connection = db()
    scope = (g.user["id"], g.user["role"])
    records = connection.execute(
        "SELECT state, COUNT(*) FROM records WHERE owner = ? OR ? = 'administrator' GROUP BY state", scope
    ).fetchall()
    context = {"records": {row[0]: row[1] for row in records}, "evidence": load_evidence(
        current_app.config["EVIDENCE_DIR"])}
    if _is_admin():
        context["severity"] = dict(connection.execute(
            "SELECT severity, COUNT(*) FROM incidents WHERE state != 'Resolved' GROUP BY severity").fetchall())
        context["tactics"] = dict(connection.execute(
            "SELECT rule, SUM(hits) FROM incidents GROUP BY rule").fetchall())
        context["recent"] = connection.execute(
            """SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id = a.actor
               ORDER BY a.seq DESC LIMIT 7""").fetchall()
        context["queue"] = connection.execute(
            "SELECT * FROM incidents WHERE state != 'Resolved' ORDER BY id DESC LIMIT 5").fetchall()
        context["rules"] = RULES
        context["events"] = connection.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        intact, checked, _broken = audit.verify_chain(connection)
        context["ledger"] = {"intact": intact, "checked": checked, "head": audit.head(connection)}
    return render_template("dashboard.html", **context)


def _search(query, sort):
    """Hardened search: bound parameters and an allow-listed sort order."""
    if sort not in SORTS and re.search(r"[^a-z_]", sort):
        with db():
            audit.record("input.suspicious", "observed", request.path,
                         {"hits": [{"field": "sort", "signature": "sql-metacharacter"}],
                          "signature": "sql-metacharacter"})
    return db().execute(
        f"""SELECT r.*, u.username FROM records r JOIN users u ON u.id = r.owner
            WHERE (r.owner = ? OR ? = 'administrator')
              AND (? = '' OR instr(lower(r.title), lower(?)) > 0 OR instr(lower(r.summary), lower(?)) > 0)
            ORDER BY {SORTS.get(sort, SORTS['updated'])} LIMIT 100""",
        (g.user["id"], g.user["role"], query, query, query),
    ).fetchall()


def _range_search(query, sort):
    """Training range: the search text (V-01) and sort order (V-10) are pasted into SQL."""
    where = (f"(lower(r.title) LIKE lower('%{query}%') OR lower(r.summary) LIKE lower('%{query}%'))"
             if weak("V-01") else "(instr(lower(r.title), lower(?)) > 0 OR ? = '')")
    order = (SORTS.get(sort) or sort) if weak("V-10") else SORTS.get(sort, SORTS["updated"])
    parameters = [g.user["id"], g.user["role"]] + ([] if weak("V-01") else [query, query])
    sql = ("SELECT r.*, u.username FROM records r JOIN users u ON u.id = r.owner "
           f"WHERE (r.owner = ? OR ? = 'administrator') AND {where} ORDER BY {order} LIMIT 100")
    rows = db().execute(sql, parameters).fetchall()
    if not _is_admin() and any(row["owner"] != g.user["id"] for row in rows):
        with db():
            objective("V-01", rows=len(rows))
    return rows


@bp.get("/records")
@require()
def records():
    query = request.args.get("q", "").strip()[:100]
    sort = request.args.get("sort", "updated")[:40]
    rows = _range_search(query, sort) if (weak("V-01") or weak("V-10")) else _search(query, sort)
    return render_template("records.html", rows=rows, query=query, sort=sort, sorts=SORTS)


@bp.route("/records/new", methods=["GET", "POST"])
@bp.route("/records/<int:record_id>", methods=["GET", "POST"])
@require()
def record(record_id=None):
    item = None
    connection = db()
    if record_id is not None:
        if record_id > MAX_ID:
            abort(404)
        item = connection.execute(
            "SELECT r.*, u.username FROM records r JOIN users u ON u.id = r.owner WHERE r.id = ?", (record_id,)
        ).fetchone()
        if item is None:
            abort(404)
        if item["owner"] != g.user["id"] and not _is_admin():
            if request.method != "POST" and weak("V-02"):
                with connection:
                    objective("V-02", record=record_id)
            else:
                deny("access.denied", f"record:{record_id}")
    if request.method != "POST":
        response = make_response(render_template("record.html", item=item, states=RECORD_STATES,
                                                 raw=weak("V-03")))
        if item is not None and weak("V-03"):
            # Training range: a script-readable cookie that stored XSS can steal.
            beacon = _flag("V-03")
            if beacon:
                response.set_cookie("range_beacon", beacon, httponly=False, samesite="Lax", path="/records")
            if SCRIPT.search(item["summary"]):
                with connection:
                    objective("V-03", record=record_id)
        return response
    title = request.form.get("title", "").strip()
    summary = request.form.get("summary", "").strip()
    state = request.form.get("state", "Open")
    if not (1 <= len(title) <= 120 and 1 <= len(summary) <= 1000 and state in RECORD_STATES):
        return render_template("record.html", item=dict(title=title, summary=summary, state=state),
                               states=RECORD_STATES, invalid=True, new=record_id is None, raw=False), 400
    with connection:
        if item is None:
            cursor = connection.execute(
                "INSERT INTO records (owner, title, summary, state, updated_at) VALUES (?, ?, ?, ?, ?)",
                (g.user["id"], title, summary, state, audit.utc()),
            )
            record_id = cursor.lastrowid
            audit.record("record.created", "allowed", f"record:{record_id}")
        else:
            connection.execute(
                "UPDATE records SET title = ?, summary = ?, state = ?, updated_at = ? WHERE id = ?",
                (title, summary, state, audit.utc(), record_id),
            )
            audit.record("record.updated", "allowed", f"record:{record_id}")
    flash("Record saved.")
    return redirect(url_for("workspace.record", record_id=record_id), code=303)


@bp.route("/account", methods=["GET", "POST"])
@require()
def account():
    connection = db()
    if request.method != "POST":
        return render_template("account.html")
    fields = {key: value for key, value in request.form.items() if key != "_csrf"}
    reserved = sorted(set(fields) - {"display_name"})
    display = fields.get("display_name", "").strip()
    if not 1 <= len(display) <= 60:
        if reserved and not weak("V-09"):
            # The attempt is evidence even when the rest of the form is invalid.
            with connection:
                audit.record("privilege.tamper", "denied", "account", {"fields": [name[:40] for name in reserved[:6]]})
        return render_template("account.html", error="Use a display name of 1 to 60 characters."), 400
    with connection:
        if weak("V-04") and not csrf_valid():
            objective("V-04", changed="display_name")
        connection.execute("UPDATE users SET display_name = ? WHERE id = ?", (display, g.user["id"]))
        if reserved and weak("V-09"):
            # Training range: every submitted column is written, including the role.
            role = fields.get("role")
            if role in ROLES and role != g.user["role"]:
                connection.execute("UPDATE users SET role = ? WHERE id = ?", (role, g.user["id"]))
                objective("V-09", role=role)
        elif reserved:
            audit.record("privilege.tamper", "denied", "account", {"fields": [name[:40] for name in reserved[:6]]})
        audit.record("account.updated", "allowed", "account")
    flash("Profile saved." if not reserved or weak("V-09") else "Profile saved. Reserved fields were ignored.")
    return redirect(url_for("workspace.account"), code=303)


def _library():
    root = Path(current_app.config["DATA_DIR"]) / "library"
    return root, root / "public"


@bp.get("/documents")
@require()
def documents():
    _, public = _library()
    files = sorted(path for path in public.glob("*.txt") if path.is_file()) if public.exists() else []
    return render_template("documents.html", files=[(path.name, path.stat().st_size) for path in files])


@bp.get("/documents/open")
@require()
def open_document():
    root, public = _library()
    name = request.args.get("name", "")[:200]
    if weak("V-08"):
        # Training range: the name is joined to the folder. The jail stops at the range's own
        # library so the exercise can never reach the rest of the machine.
        target = (public / name).resolve()
        if not target.is_relative_to(root.resolve()) or not target.is_file():
            abort(404)
        if target.parent != public.resolve():
            with db():
                objective("V-08", file=target.name)
    else:
        allowed = {path.name for path in public.glob("*.txt")} if public.exists() else set()
        if name not in allowed:
            abort(404)
        target = public / name
    text = target.read_text(encoding="utf-8", errors="replace")[:20_000]
    with db():
        audit.record("document.opened", "allowed", f"document:{target.name}")
    return render_template("document.html", name=target.name, text=text)
