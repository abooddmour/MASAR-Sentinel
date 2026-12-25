# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Training range briefing and live scoreboard. Registered only in the range edition."""

import json

from flask import Blueprint, render_template

from ..config import WEAKNESSES
from ..db import db
from ..security import require

bp = Blueprint("range", __name__, url_prefix="/range")


def _readable(detail):
    """The objective's details as "name: value" text; the weakness code already has its own column."""
    return ", ".join(f"{key.replace('_', ' ')}: {value}"
                     for key, value in json.loads(detail).items() if key != "weakness")


@bp.get("/")
@require()
def briefing():
    reached = {}
    for row in db().execute(
            "SELECT resource, MIN(occurred) AS first, COUNT(*) AS times FROM audit "
            "WHERE event = 'range.objective' GROUP BY resource"):
        reached[row["resource"]] = {"first": row["first"], "times": row["times"]}
    timeline = [dict(row, detail=_readable(row["detail"])) for row in db().execute(
        "SELECT seq, occurred, resource, detail FROM audit WHERE event = 'range.objective' ORDER BY seq DESC LIMIT 20")]
    return render_template("range.html", weaknesses=WEAKNESSES, reached=reached, timeline=timeline)
