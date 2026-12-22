# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Detection engine: single-event, threshold and distinct-value rules.

Rules run inside the transaction that writes the triggering audit event, so an
incident can never exist without its event, and an event never escapes the engine.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    technique: str
    tactic: str
    events: tuple
    kind: str = "single"          # single | threshold | distinct (threshold 1 = aggregate per group)
    threshold: int = 1
    window: int = 0               # seconds
    group_by: str = "actor"       # actor | client
    distinct: str = ""            # detail field counted by distinct rules
    rationale: str = ""
    sigma: str = field(default="")


RULES = (
    Rule("DET-01", "Access boundary enforced", "Medium", "T1190", "Initial Access", ("access.denied",),
         kind="threshold", threshold=1, window=300, group_by="actor",
         rationale="A signed-in user requested an object or page outside their role or ownership.",
         sigma="det-01-access-denied.yml"),
    Rule("DET-02", "Request integrity enforced", "Medium", "T1190", "Initial Access", ("csrf.denied",),
         kind="threshold", threshold=1, window=300, group_by="client",
         rationale="A state-changing request arrived without the session's anti-forgery token.",
         sigma="det-02-csrf-denied.yml"),
    Rule("DET-03", "Sign-in throttle activated", "Medium", "T1110.001", "Credential Access",
         ("auth.throttled",), kind="threshold", threshold=1, window=300, group_by="client",
         rationale="An account or client exhausted its failed sign-in budget.",
         sigma="det-03-auth-throttled.yml"),
    Rule("DET-04", "Password spraying pattern", "High", "T1110.003", "Credential Access", ("auth.failed",),
         kind="distinct", threshold=4, window=300, group_by="client", distinct="username",
         rationale="One client failed sign-in against four or more different usernames within five minutes.",
         sigma="det-04-password-spray.yml"),
    Rule("DET-05", "Object enumeration burst", "High", "T1190", "Discovery", ("access.denied",),
         kind="threshold", threshold=3, window=120, group_by="actor",
         rationale="One account hit three access denials within two minutes, which suggests ID probing.",
         sigma="det-05-object-enumeration.yml"),
    Rule("DET-06", "Injection payload observed", "High", "T1190", "Initial Access", ("input.suspicious",),
         kind="threshold", threshold=1, window=300, group_by="client",
         rationale="Request input matched an SQL injection, script, traversal or template signature.",
         sigma="det-06-injection-payload.yml"),
    Rule("DET-07", "Second factor failures", "High", "T1110", "Credential Access", ("mfa.failed",),
         kind="threshold", threshold=3, window=300, group_by="actor",
         rationale="Three wrong one-time codes for the same account within five minutes.",
         sigma="det-07-mfa-failures.yml"),
    Rule("DET-08", "Privilege tampering attempt", "Critical", "T1098", "Privilege Escalation",
         ("privilege.tamper",), rationale="A profile request tried to set a field reserved for administrators.",
         sigma="det-08-privilege-tamper.yml"),
    Rule("DET-09", "Revoked session replayed", "High", "T1550.004", "Defense Evasion", ("session.replayed",),
         kind="threshold", threshold=1, window=300, group_by="client",
         rationale="A browser presented a session token that was already signed out or revoked.",
         sigma="det-09-session-replay.yml"),
    Rule("DET-10", "Audit ledger integrity failure", "Critical", "T1070", "Defense Evasion",
         ("audit.chain_broken",), rationale="Recomputing the hash chain found an edited or removed event.",
         sigma="det-10-ledger-tamper.yml"),
    Rule("DET-11", "Off-site redirect blocked", "Low", "T1566.002", "Initial Access", ("redirect.blocked",),
         kind="threshold", threshold=1, window=300, group_by="client",
         rationale="A sign-in link tried to send the browser to another origin after authentication.",
         sigma="det-11-open-redirect.yml"),
    Rule("DET-12", "Re-authentication guessing", "High", "T1110", "Credential Access", ("auth.reauth_failed",),
         kind="threshold", threshold=3, window=900, group_by="actor",
         rationale="Three wrong current passwords for one account within fifteen minutes, the pattern of a "
                   "stolen session trying to change the credentials.",
         sigma="det-12-reauth-guessing.yml"),
)
BY_ID = {rule.id: rule for rule in RULES}
WATCHED = sorted({event for rule in RULES for event in rule.events})


def _group(rule, row, detail):
    if rule.group_by == "client" or row["actor"] is None:
        return row["client"]
    return f"user:{row['actor']}"


def _cutoff(row, seconds):
    return (datetime.fromisoformat(row["occurred"]) - timedelta(seconds=seconds)).isoformat(
        timespec="milliseconds")


def _open(connection, rule, row, group, hits=1):
    connection.execute(
        """INSERT OR IGNORE INTO incidents
           (audit_id, rule, title, severity, technique, group_key, hits, opened, updated)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (row["id"], rule.id, rule.title, rule.severity, rule.technique, group, hits,
         row["occurred"], row["occurred"]),
    )


def evaluate(connection, row):
    detail = json.loads(row["detail"] or "{}")
    for rule in RULES:
        if row["event"] not in rule.events:
            continue
        group = _group(rule, row, detail)
        if rule.kind == "single":
            _open(connection, rule, row, group)
            continue
        cutoff = _cutoff(row, rule.window)
        # Anonymous events have no actor, so they are grouped by the client fingerprint instead.
        column = "client" if rule.group_by == "client" or row["actor"] is None else "actor"
        value = row[column]
        placeholders = ",".join("?" for _ in rule.events)
        events = connection.execute(
            f"""SELECT detail FROM audit WHERE event IN ({placeholders}) AND occurred >= ?
                AND {column} IS ? ORDER BY seq""",
            (*rule.events, cutoff, value),
        ).fetchall()
        if rule.kind == "distinct":
            count = len({json.loads(item[0]).get(rule.distinct) for item in events} - {None})
        else:
            count = len(events)
        if count < rule.threshold:
            continue
        existing = connection.execute(
            "SELECT id FROM incidents WHERE rule = ? AND group_key = ? AND opened >= ? AND state != 'Resolved'",
            (rule.id, group, cutoff),
        ).fetchone()
        if existing:
            connection.execute(
                "UPDATE incidents SET hits = ?, updated = ? WHERE id = ?", (count, row["occurred"], existing[0])
            )
        else:
            _open(connection, rule, row, group, count)
