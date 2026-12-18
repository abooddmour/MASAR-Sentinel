# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Blueprints. Each module owns one area of the console."""

from . import admin, auth, rangeview, soc, workspace


def register(app):
    for module in (auth, workspace, admin, soc):
        app.register_blueprint(module.bp)
    if app.config["EDITION"] == "range":
        app.register_blueprint(rangeview.bp)
