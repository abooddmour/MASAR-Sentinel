# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""SQLite schema and per-request connections."""

import sqlite3

from flask import current_app, g

SCHEMA_VERSION = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('analyst','administrator')),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    mfa_secret TEXT,
    mfa_last_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    stage TEXT NOT NULL DEFAULT 'active' CHECK(stage IN ('active','mfa','revoked')),
    mfa_failures INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    pending_mfa TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    occurred TEXT NOT NULL,
    request_id TEXT NOT NULL,
    event TEXT NOT NULL,
    actor INTEGER REFERENCES users(id),
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    client TEXT NOT NULL DEFAULT '-',
    detail TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT,
    hash TEXT
);
CREATE INDEX IF NOT EXISTS audit_event_time ON audit(event, occurred);
CREATE INDEX IF NOT EXISTS audit_request ON audit(request_id);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audit(id),
    rule TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Medium',
    technique TEXT NOT NULL DEFAULT '',
    group_key TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'New' CHECK(state IN ('New','Investigating','Resolved')),
    opened TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    UNIQUE(audit_id, rule)
);
CREATE INDEX IF NOT EXISTS incidents_rule_group ON incidents(rule, group_key, opened);
CREATE TABLE IF NOT EXISTS range_flags (
    weakness TEXT PRIMARY KEY,
    flag TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def connect(path):
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def db():
    """Return the request's connection, opening it on first use."""
    if "db" not in g:
        g.db = connect(current_app.config["DATA_DIR"] / "sentinel.sqlite3")
    return g.db


def initialise(path, edition=None):
    connection = connect(path)
    try:
        with connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "audit" in tables:
                columns = {row[1] for row in connection.execute("PRAGMA table_info(audit)")}
                if "seq" not in columns:
                    raise RuntimeError(
                        "This data directory was created by Sentinel 1.x. Choose a new MASAR_DATA_DIR for 2.x."
                    )
            connection.executescript(SCHEMA)
            _upgrade(connection)
            connection.execute(
                "INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
            )
            if edition:
                # One data directory belongs to one edition, so the range can never open hardened data.
                connection.execute("INSERT OR IGNORE INTO meta VALUES ('edition', ?)", (edition,))
                owner = connection.execute("SELECT value FROM meta WHERE key = 'edition'").fetchone()[0]
                if owner != edition:
                    raise RuntimeError(
                        f"This data directory belongs to the {owner} edition. "
                        f"Give the {edition} edition its own MASAR_DATA_DIR."
                    )
    finally:
        connection.close()


def _upgrade(connection):
    """Add the columns that schema 3 introduced to a data directory created by 2.0.

    Runs under a write lock, so two processes starting on the same directory cannot both
    try to add the same column.
    """
    connection.execute("BEGIN IMMEDIATE")
    columns = {row[1] for row in connection.execute("PRAGMA table_info(sessions)")}
    if "last_seen" not in columns:
        connection.execute("ALTER TABLE sessions ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0")
    if "pending_mfa" not in columns:
        connection.execute("ALTER TABLE sessions ADD COLUMN pending_mfa TEXT")
    connection.execute("UPDATE meta SET value = ? WHERE key = 'schema_version' AND CAST(value AS INTEGER) < ?",
                       (str(SCHEMA_VERSION), SCHEMA_VERSION))
    connection.commit()


def close(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()
