# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Command line: accounts, synthetic data, the loopback server, ledger tools and the purple run."""

import json
import sqlite3
from getpass import getpass
from pathlib import Path

import click
from flask import current_app
from werkzeug.serving import run_simple

from . import audit
from .config import RANGE, ROLES
from .db import db


def register(app):
    @app.cli.command("add-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(ROLES), default="administrator")
    def add_user(username, role):
        """Create an account. The passphrase is read without echo."""
        from .views.admin import create_user
        password = getpass("Passphrase: ")
        if password != getpass("Repeat passphrase: "):
            raise click.ClickException("The passphrases differ.")
        try:
            with db():
                create_user(db(), username, password, role)
                audit.record("user.bootstrapped", "allowed", "local-cli", {"username": username.lower()})
        except (ValueError, sqlite3.IntegrityError) as error:
            raise click.ClickException(str(error)) from error
        click.echo("Account created. Enrol a second factor at first sign-in.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Create synthetic accounts and records in an empty data directory."""
        from .seed import seed_lab
        connection = db()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                result = seed_lab(connection, Path(current_app.config["DATA_DIR"]),
                                  current_app.config["EDITION"])
                audit.record("demo.seeded", "allowed", "local-cli", {"edition": current_app.config["EDITION"]})
        except RuntimeError as error:
            raise click.ClickException(str(error)) from error
        click.echo(f"Synthetic {current_app.config['EDITION']} laboratory created. Shown once:\n")
        for name, password in result["passwords"].items():
            if name != "intern":
                click.echo(f"  {name:<13} {password}")
        click.echo(f"\n  demo-admin second factor (add to an authenticator app):\n  {result['mfa_secret']}")
        click.echo("  Recovery codes: " + "  ".join(result["recovery_codes"]))
        if current_app.config["EDITION"] == RANGE:
            click.echo("\n  Range objectives are listed at /range after sign-in. The intern's password is not shown.")

    @app.cli.command("serve")
    @click.option("--port", type=click.IntRange(1024, 65535), default=None)
    def serve(port):
        """Serve on IPv4 loopback only. There is no option to listen elsewhere."""
        edition = current_app.config["EDITION"]
        port = port or (8788 if edition == RANGE else 8787)
        if edition == RANGE:
            click.secho("TRAINING RANGE: intentionally vulnerable, loopback only, synthetic data only.",
                        fg="red", bold=True)
        run_simple("127.0.0.1", port, current_app._get_current_object(), threaded=True,
                   use_reloader=False, use_debugger=False)

    @app.cli.command("export-audit")
    @click.option("--ecs", is_flag=True, help="Map fields to Elastic Common Schema.")
    def export_audit(ecs):
        """Write the audit ledger as JSON Lines to standard output."""
        for row in db().execute("SELECT * FROM audit ORDER BY seq"):
            click.echo(json.dumps(audit.ecs(row) if ecs else dict(row), separators=(",", ":")))

    @app.cli.command("verify-ledger")
    def verify_ledger():
        """Recompute the hash chain. Exit status 1 when any event was changed or removed."""
        intact, checked, broken = audit.verify_chain(db())
        seq, head = audit.head(db())
        if not intact:
            with db():
                audit.record("audit.chain_broken", "denied", "local-cli", {"first_broken_seq": broken})
            raise click.ClickException(f"Ledger broken at event {broken} after checking {checked} events.")
        click.echo(f"Ledger intact: {checked} events, head {seq} {head}")

    @app.cli.command("export-detections")
    @click.argument("directory", type=click.Path(file_okay=False, path_type=Path), default="detections")
    def export_detections(directory):
        """Write the rule catalogue as Sigma, Wazuh and an ATT&CK Navigator layer."""
        from .rulegen import write
        for relative in write(directory):
            click.echo(f"  {directory / relative}")

    @app.cli.command("purple-run")
    @click.argument("output", type=click.Path(file_okay=False, path_type=Path))
    def purple_run(output):
        """Attack both editions in disposable sandboxes and seal the results."""
        from .purple import run
        try:
            report = run(output)
        except ValueError as error:
            raise click.ClickException(str(error)) from None
        summary = report["summary"]
        click.echo(f"Range exploited {summary['range_exploited']}/{summary['total']}. "
                   f"Hardened blocked {summary['hardened_blocked']}/{summary['total']} and detected "
                   f"{summary['hardened_detected']}/{summary['total']}. Defences held "
                   f"{summary['defences_held']}/{summary['defences_total']}.")
        click.echo(f"Sealed evidence written to {output}")
        if not summary["passed"]:
            raise click.ClickException("The purple run found a regression.")

    @app.cli.command("verify-evidence")
    @click.argument("directory", type=click.Path(file_okay=False, exists=True, path_type=Path))
    def verify_evidence(directory):
        """Check every sealed file against the manifest. Exit status 1 when anything differs."""
        from .evidence import load_evidence
        result = load_evidence(directory)
        for item in result["files"]:
            click.echo(f"  {'ok ' if item['valid'] else 'BAD'}  {item['file']}")
        if not result["available"]:
            raise click.ClickException("The evidence bundle does not verify.")
        summary = result["report"]["summary"]
        click.echo(f"Evidence verified: {len(result['files'])} files, passed={summary['passed']}, "
                   f"seal {result['seal']}")
