# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Tamper-evident audit ledger.

Every audit row stores the SHA-256 of the previous row's hash together with its own
canonical content. Editing, deleting or reordering any stored event breaks the chain
from that point onward, which ``verify_chain`` reports and DET-10 escalates.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone

from flask import g, has_request_context, request

from .db import db
from .detection import evaluate

GENESIS = "0" * 64
FIELDS = ("seq", "id", "occurred", "request_id", "event", "actor", "resource", "outcome", "client", "detail")


def utc(offset_seconds=0):
    moment = datetime.now(timezone.utc).timestamp() + offset_seconds
    return datetime.fromtimestamp(moment, timezone.utc).isoformat(timespec="milliseconds")


def row_hash(previous, row):
    canonical = json.dumps([row[key] for key in FIELDS], separators=(",", ":"), ensure_ascii=True, default=repr)
    return hashlib.sha256(f"{previous}|{canonical}".encode()).hexdigest()


def client_key():
    # The address alone: a User-Agent is chosen by the client, so mixing it in would let one
    # client split itself into many and escape the sign-in budget and the spraying rule.
    if not has_request_context():
        return "local-cli"
    return request.remote_addr or "-"


def record(event, outcome, resource="-", detail=None, connection=None):
    """Append one event, chain it and run the detection engine in the same transaction."""
    connection = connection or db()
    audit_id = uuid.uuid4().hex
    user = g.get("user")
    actor = user["id"] if user else g.get("actor_override")
    detail_text = json.dumps(detail or {}, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    cursor = connection.execute(
        """INSERT INTO audit (id, occurred, request_id, event, actor, resource, outcome, client, detail)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (audit_id, utc(), g.get("request_id") or uuid.uuid4().hex, event, actor, resource, outcome,
         client_key(), detail_text),
    )
    # The INSERT holds SQLite's write lock, so the predecessor cannot change underneath us.
    seq = cursor.lastrowid
    previous = connection.execute(
        "SELECT hash FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT 1", (seq,)
    ).fetchone()
    previous_hash = previous[0] if previous else GENESIS
    row = connection.execute("SELECT * FROM audit WHERE seq = ?", (seq,)).fetchone()
    connection.execute(
        "UPDATE audit SET prev_hash = ?, hash = ? WHERE seq = ?",
        (previous_hash, row_hash(previous_hash, row), seq),
    )
    evaluate(connection, row)
    return audit_id


def verify_chain(connection):
    """Recompute the ledger. Returns (intact, checked_rows, first_broken_seq)."""
    previous = GENESIS
    checked = 0
    for row in connection.execute("SELECT * FROM audit ORDER BY seq"):
        checked += 1
        if row["prev_hash"] != previous or row["hash"] != row_hash(previous, row):
            return False, checked, row["seq"]
        previous = row["hash"]
    return True, checked, None


def head(connection):
    row = connection.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    return (row["seq"], row["hash"]) if row else (0, GENESIS)


def ecs(row):
    """Map a ledger row to Elastic Common Schema field names for SIEM ingestion."""
    detail = json.loads(row["detail"] or "{}")
    address = row["client"].split("|", 1)[0] if row["client"] else "-"
    return {
        "@timestamp": row["occurred"],
        "event": {"id": row["id"], "action": row["event"], "outcome": "success" if row["outcome"] == "allowed"
                  else "failure", "dataset": "masar.audit", "sequence": row["seq"]},
        "user": {"id": str(row["actor"]) if row["actor"] is not None else None},
        "source": {"ip": address if address not in ("-", "local-cli") else None},
        "http": {"request": {"id": row["request_id"]}},
        "url": {"path": row["resource"]},
        "masar": {"detail": detail, "chain": {"prev": row["prev_hash"], "hash": row["hash"]}},
    }
