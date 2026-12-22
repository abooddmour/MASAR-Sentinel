# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""MASAR Sentinel: one application, two editions.

``create_app()`` builds the hardened edition. ``create_range_app()`` builds the training
range, which switches selected controls off so they can be attacked on this machine only.
"""

import os
import secrets
import time
import uuid
from pathlib import Path

from flask import Flask, Response, g, render_template, request
from werkzeug.exceptions import HTTPException, SecurityError

from . import db as database
from . import security
from .audit import utc
from .config import EDITIONS, HARDENED, RANGE, WEAKNESSES, defaults
from .evidence import load_evidence

__version__ = "2.1.0"
__all__ = ["create_app", "create_range_app", "load_evidence", "utc", "__version__"]


def _secret(app):
    if app.config["SECRET_KEY"]:
        return
    # The key lives with local user data and is never part of the package.
    key = Path(app.config["DATA_DIR"]) / "session.key"
    try:
        fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(secrets.token_hex(32))
    for _attempt in range(50):
        # Another process may have created the file a moment ago and still be writing it.
        value = key.read_text(encoding="ascii").strip()
        if value:
            break
        time.sleep(0.02)
    else:
        raise RuntimeError(f"{key} is empty. Delete it and start again to create a new session key.")
    app.config["SECRET_KEY"] = value


def create_app(config=None, edition=None):
    edition = edition or (config or {}).get("EDITION") or os.environ.get("MASAR_EDITION", HARDENED)
    if edition not in EDITIONS:
        raise RuntimeError(f"Unknown edition {edition!r}. Choose one of: {', '.join(EDITIONS)}")
    if os.environ.get("FLASK_RUN_FROM_CLI") == "true":
        # `flask run` can listen on any interface and load the interactive debugger, which sits
        # outside every request guard. Sentinel serves through `flask serve`, on loopback only.
        raise RuntimeError("Start Sentinel with `flask --app sentinel serve`. `flask run` is disabled.")
    app = Flask(__name__)
    app.config.from_mapping(defaults(edition))
    if config:
        app.config.update(config)
    app.config["EDITION"] = edition
    if app.debug:
        raise RuntimeError("Debug mode is refused: the Werkzeug debugger would run outside the loopback guard.")
    data = Path(app.config["DATA_DIR"])
    data.mkdir(exist_ok=True, parents=True)
    _secret(app)
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("MASAR_SECRET must contain at least 32 characters")
    database.initialise(data / "sentinel.sqlite3", edition)

    app.teardown_appcontext(database.close)
    app.jinja_env.globals.update(
        csrf_token=security.csrf_token, edition=edition, is_range=edition == RANGE,
        version=__version__, weaknesses=WEAKNESSES,
    )

    @app.before_request
    def prepare_request():
        g.request_id = uuid.uuid4().hex
        g.user = None
        g.session_row = None
        security.loopback_only()
        security.load_session()
        if request.method == "POST" and request.endpoint and request.endpoint != "static":
            exempt = request.endpoint == "workspace.account" and security.weak("V-04")
            if not exempt and not security.csrf_valid():
                security.deny("csrf.denied", request.endpoint)
        if edition == HARDENED:
            g.inspection = security.inspect_request()

    app.after_request(security.security_headers)

    @app.context_processor
    def chain_rail():
        # The header shows the newest ledger links to administrators who finished signing in.
        user, session_row = g.get("user"), g.get("session_row")
        if not (user and session_row and session_row["stage"] == "active" and user["role"] == "administrator"):
            return {"rail": []}
        rows = database.db().execute("SELECT seq, event, hash FROM audit ORDER BY seq DESC LIMIT 4").fetchall()
        return {"rail": rows[::-1]}

    @app.errorhandler(HTTPException)
    def error_page(error):
        return render_template("error.html", code=error.code, name=error.name), error.code

    @app.errorhandler(SecurityError)
    def host_rejected(_error):
        # Host validation fails before Flask has a URL adapter, so no template rendering here.
        return Response("Bad Request\n", status=400, mimetype="text/plain")

    @app.errorhandler(Exception)
    def unexpected(error):
        if isinstance(error, HTTPException):
            return error_page(error)
        app.logger.exception("Unhandled error in request %s", g.get("request_id"))
        if security.weak("V-10"):
            # Training range: leak the driver error the way careless applications do.
            security.objective("V-10", error=type(error).__name__)
            database.db().commit()
            return render_template("error.html", code=500, name="Internal Server Error",
                                   leak=f"{type(error).__module__}.{type(error).__name__}: {error}"), 500
        return render_template("error.html", code=500, name="Internal Server Error"), 500

    from .views import register
    register(app)
    from .cli import register as register_cli
    register_cli(app)
    return app


def create_range_app(config=None):
    """The intentionally vulnerable training range. Loopback only, synthetic data only."""
    return create_app(config, edition=RANGE)
