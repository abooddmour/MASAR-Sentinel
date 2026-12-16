"""Run an unmodified historical control runner and record the end-state before cleanup."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path.cwd()))
from scripts import control_run

phase, path = sys.argv[1:]
artifacts = Path(path)


class ObservedFixture(tempfile.TemporaryDirectory):
    def __exit__(self, error_type, error, traceback):
        try:
            if error_type is None:
                file = Path(self.name) / "sentinel.sqlite3"
                with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
                    db.row_factory = sqlite3.Row
                    rows = db.execute(
                        """SELECT a.event, a.request_id, a.id AS audit_id, i.id AS incident_id,
                                  i.rule, i.state
                             FROM audit a LEFT JOIN incidents i ON i.audit_id=a.id
                            WHERE a.event IN ('csrf.denied','auth.throttled','access.denied')
                         ORDER BY a.rowid"""
                    )
                    observed = {"audit_incidents": [dict(row) for row in rows]}
                    observed["records_at_completion"] = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
                    (artifacts / (phase + "-db.json")).write_text(json.dumps(observed), encoding="utf-8")
        finally:
            super().__exit__(error_type, error, traceback)


assert __debug__
tempfile.TemporaryDirectory = ObservedFixture
control_run.run(artifacts, phase)
