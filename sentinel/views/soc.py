# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Security operations: incident queue, audit ledger, detection catalogue and assurance."""

import json
from datetime import datetime, timedelta

from flask import (Blueprint, Response, abort, current_app, flash, g, redirect, render_template, request,
                   url_for)

from .. import audit
from ..config import INCIDENT_STATES, SEVERITIES
from ..db import db
from ..detection import BY_ID, RULES
from ..evidence import load_evidence, verified_artifact
from ..security import require

bp = Blueprint("soc", __name__)
TRANSITIONS = {"New": ("Investigating", "Resolved"), "Investigating": ("Resolved",), "Resolved": ("Investigating",)}


@bp.get("/soc/incidents")
@require("administrator")
def incidents():
    state = request.args.get("state", "open")
    severity = request.args.get("severity", "")
    clauses, values = [], []
    if state == "open":
        clauses.append("i.state != 'Resolved'")
    elif state in INCIDENT_STATES:
        clauses.append("i.state = ?")
        values.append(state)
    if severity in SEVERITIES:
        clauses.append("i.severity = ?")
        values.append(severity)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = db().execute(
        f"""SELECT i.*, a.request_id, a.resource, a.client FROM incidents i JOIN audit a ON a.id = i.audit_id
            {where} ORDER BY CASE i.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2
            ELSE 3 END, i.id DESC LIMIT 200""", values).fetchall()
    return render_template("incidents.html", rows=rows, state=state, severity=severity,
                           states=INCIDENT_STATES, severities=SEVERITIES, rules=BY_ID)


@bp.route("/soc/incidents/<int:incident_id>", methods=["GET", "POST"])
@require("administrator")
def incident(incident_id):
    if incident_id > 2**63 - 1:
        abort(404)
    connection = db()
    item = connection.execute(
        """SELECT i.*, a.request_id, a.resource, a.client, a.actor, a.event, a.detail, a.seq, a.hash
           FROM incidents i JOIN audit a ON a.id = i.audit_id WHERE i.id = ?""", (incident_id,)).fetchone()
    if item is None:
        abort(404)
    if request.method == "POST":
        target = request.form.get("state", "")
        note = request.form.get("note", "").strip()[:500]
        if target not in TRANSITIONS[item["state"]] or (target == "Resolved" and not note):
            flash("Choose an allowed next state. Resolving needs a short note.")
            return redirect(url_for("soc.incident", incident_id=incident_id), code=303)
        with connection:
            connection.execute("UPDATE incidents SET state = ?, note = ?, updated = ? WHERE id = ?",
                               (target, note or item["note"], audit.utc(), incident_id))
            audit.record("incident.transitioned", "allowed", f"incident:{incident_id}",
                         {"from": item["state"], "to": target})
        flash(f"Incident moved to {target}.")
        return redirect(url_for("soc.incident", incident_id=incident_id), code=303)
    rule = BY_ID.get(item["rule"])
    opened = datetime.fromisoformat(item["opened"])
    window = timedelta(seconds=max(rule.window if rule else 0, 300))
    related = connection.execute(
        """SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id = a.actor
           WHERE (a.client = ? OR (a.actor IS NOT NULL AND a.actor IS ?)) AND a.occurred BETWEEN ? AND ?
           ORDER BY a.seq LIMIT 500""",
        (item["client"], item["actor"], (opened - window).isoformat(timespec="milliseconds"),
         (opened + window).isoformat(timespec="milliseconds"))).fetchall()
    # Keep the table readable: the events just before and after the one that fired.
    focus = next((n for n, row in enumerate(related) if row["seq"] == item["seq"]), 0)
    shown = related[max(focus - 8, 0):focus + 9]
    history = [dict(row, change=json.loads(row["detail"] or "{}")) for row in connection.execute(
        "SELECT * FROM audit WHERE event = 'incident.transitioned' AND resource = ? ORDER BY seq",
        (f"incident:{incident_id}",))]
    return render_template("incident.html", item=item, rule=rule, related=shown, related_total=len(related), history=history,
                           detail=json.loads(item["detail"] or "{}"), next_states=TRANSITIONS[item["state"]])


@bp.get("/soc/activity")
@require("administrator")
def activity():
    event = request.args.get("event", "")[:40]
    values = [event] if event else []
    rows = db().execute(
        f"""SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id = a.actor
            {'WHERE a.event = ?' if event else ''} ORDER BY a.seq DESC LIMIT 150""", values).fetchall()
    events = [row[0] for row in db().execute("SELECT DISTINCT event FROM audit ORDER BY event")]
    return render_template("activity.html", rows=rows, events=events, selected=event)


@bp.route("/soc/ledger", methods=["GET", "POST"])
@require("administrator")
def ledger():
    connection = db()
    intact, checked, broken = audit.verify_chain(connection)
    if request.method == "POST":
        with connection:
            if intact:
                audit.record("audit.verified", "allowed", "soc/ledger", {"rows": checked})
            else:
                audit.record("audit.chain_broken", "denied", "soc/ledger", {"first_broken_seq": broken})
        flash("Ledger verified: every event chains to the one before it." if intact
              else f"Ledger broken at event {broken}. An incident was opened.")
        return redirect(url_for("soc.ledger"), code=303)
    seq, head = audit.head(connection)
    tail = connection.execute("SELECT seq, event, prev_hash, hash FROM audit ORDER BY seq DESC LIMIT 8").fetchall()
    return render_template("ledger.html", intact=intact, checked=checked, broken=broken, seq=seq, head=head,
                           tail=tail)


@bp.get("/soc/ledger/export")
@require("administrator")
def export():
    ecs = request.args.get("format") == "ecs"
    rows = db().execute("SELECT * FROM audit ORDER BY seq").fetchall()
    body = "".join(json.dumps(audit.ecs(row) if ecs else dict(row), separators=(",", ":")) + "\n" for row in rows)
    with db():
        audit.record("audit.exported", "allowed", "soc/ledger/export", {"format": "ecs" if ecs else "native"})
    response = Response(body, mimetype="application/x-ndjson")
    response.headers["Content-Disposition"] = (
        f'attachment; filename="masar-audit-{"ecs" if ecs else "native"}.jsonl"')
    return response


@bp.get("/soc/detections")
@require("administrator")
def detections():
    counts = dict(db().execute("SELECT rule, COUNT(*) FROM incidents GROUP BY rule").fetchall())
    tactics = {}
    for rule in RULES:
        tactics.setdefault(rule.tactic, []).append(rule)
    return render_template("detections.html", rules=RULES, counts=counts, tactics=tactics)


@bp.get("/soc/detections/navigator.json")
@require("administrator")
def navigator_layer():
    """The coverage as an ATT&CK Navigator layer, ready to open at the MITRE Navigator."""
    from ..rulegen import navigator_layer as layer
    response = Response(layer(), mimetype="application/json")
    response.headers["Content-Disposition"] = 'attachment; filename="masar-sentinel-attack-layer.json"'
    return response


@bp.get("/assurance")
@require()
def assurance():
    evidence = load_evidence(current_app.config["EVIDENCE_DIR"])
    return render_template("assurance.html", evidence=evidence, report=evidence["report"])


@bp.get("/assurance/files/<evidence_id>")
@require()
def assurance_file(evidence_id):
    directory = current_app.config["EVIDENCE_DIR"]
    evidence = load_evidence(directory)
    item = next((item for item in evidence["files"] if item["id"] == evidence_id and item["valid"]), None)
    content = verified_artifact(directory, item) if item else None
    if content is None:
        abort(404)
    response = Response(content, mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = f'attachment; filename="{item["file"]}"'
    return response
