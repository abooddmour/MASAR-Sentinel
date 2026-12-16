"""Run paired defensive control checks in disposable, in-process Flask fixtures."""

import argparse
import json
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from scripts.control_run import csrf, seed, sign_in
from sentinel import create_app, utc


def run(directory):
    started = utc()
    cases = []

    def log(case, title, expected, observed, passed, **responses):
        cases.append({
            "id": case, "type": "defensive control check", "title": title,
            "expected": expected, "observed": observed,
            "status": "Verified" if passed else "Failed",
            "responses": {
                label: {"http": response.status_code, "request_id": response.headers["X-Request-ID"]}
                for label, response in responses.items()
            },
        })

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        app = create_app({"DATA_DIR": root, "EVIDENCE_DIR": root / "empty", "TESTING": True})
        accounts = seed(app)
        admin, analyst, visitor = (app.test_client() for _ in range(3))
        analyst_login = sign_in(analyst, "demo-analyst", accounts["demo-analyst"])
        admin_login = sign_in(admin, "demo-admin", accounts["demo-admin"])
        assert analyst_login.status_code == admin_login.status_code == 303

        wrong = sign_in(visitor, "demo-analyst", "fixture incorrect passphrase")
        unknown = sign_in(visitor, "absent-fixture", "fixture incorrect passphrase")
        log("APV-01", "Uniform failed sign-in",
            "Both negative controls return 401 and the same visible failure; a valid login returns 303.",
            f"Known-account negative {wrong.status_code}, absent-account negative {unknown.status_code}, "
            f"positive {analyst_login.status_code}.",
            wrong.status_code == unknown.status_code == 401
            and all("Sign-in failed." in response.text for response in (wrong, unknown))
            and all(name not in response.text for name in ("demo-analyst", "absent-fixture")
                    for response in (wrong, unknown)),
            known_account=wrong, absent_account=unknown, authenticated=analyst_login)

        form = {"summary": "Synthetic record for final review.", "state": "Open"}
        private_title = "Academy pair admin reference"
        owned_title = "Academy pair analyst reference"
        admin_token = csrf(admin, "/records/new")
        analyst_token = csrf(analyst, "/records/new")
        admin_create = admin.post("/records/new", data=dict(form, title=private_title, _csrf=admin_token))
        analyst_create = analyst.post("/records/new", data=dict(form, title=owned_title, _csrf=analyst_token))
        assert admin_create.status_code == analyst_create.status_code == 303
        admin_list = admin.get("/records", query_string={"q": "Academy pair"})
        analyst_list = analyst.get("/records", query_string={"q": "Academy pair"})
        log("APV-02", "Ownership-scoped search",
            "The same query returns both records for the administrator and the owned record for the analyst.",
            "Compared identical query text against two sessions and distinct synthetic record labels.",
            admin_list.status_code == analyst_list.status_code == 200
            and all(name in admin_list.text for name in (private_title, owned_title))
            and owned_title in analyst_list.text and private_title not in analyst_list.text,
            administrator=admin_list, analyst=analyst_list)

        with closing(sqlite3.connect(root / "sentinel.sqlite3")) as db:
            changed_form = dict(form, title="Updated review record", state="In review", _csrf=analyst_token)
            forbidden = analyst.post(admin_create.location, data=changed_form)
            allowed = analyst.post(analyst_create.location, data=changed_form)
            rows = dict(db.execute("SELECT title,state FROM records WHERE title IN (?,?)",
                                   (private_title, changed_form["title"])))
            log("APV-03", "Record update authorization",
                "Out-of-scope edit returns 403 and preserves the administrator record; the owned edit persists.",
                f"Out-of-scope HTTP {forbidden.status_code}; owned HTTP {allowed.status_code}; "
                f"stored states {rows.get(private_title)!r} and {rows.get(changed_form['title'])!r}.",
                forbidden.status_code == 403 and allowed.status_code == 303
                and rows == {private_title: "Open", changed_form["title"]: "In review"},
                out_of_scope=forbidden, own_record=allowed)

            rejected_state = analyst.post(analyst_create.location,
                                          data=dict(changed_form, state="Pending disposition"))
            stored_state = db.execute(
                "SELECT state FROM records WHERE title=?", (changed_form["title"],)
            ).fetchone()
            log("APV-04", "Record lifecycle validation",
                "An unsupported state returns 400. The last valid state remains stored.",
                f"HTTP {rejected_state.status_code}; database state {stored_state!r}.",
                rejected_state.status_code == 400 and stored_state == ("In review",),
                unsupported_state=rejected_state)

            before_count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            denied = analyst.post("/records/new", data=dict(form, title="Token binding fixture", _csrf=admin_token))
            after_count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            detection = db.execute(
                """SELECT i.id, i.rule FROM incidents i JOIN audit a ON a.id=i.audit_id
                   WHERE a.request_id=? AND a.event='csrf.denied'""", (denied.headers["X-Request-ID"],)
            ).fetchone()
            log("APV-05", "Session-bound form token and alert",
                "A token from another fixture session returns 403, creates no record and yields a correlated DET-02.",
                f"HTTP {denied.status_code}; records before/after {before_count}/{after_count}; "
                f"matched rule {detection[1] if detection else 'none'}.",
                admin_token != analyst_token and denied.status_code == 403 and before_count == after_count
                and bool(detection and detection[1] == "DET-02"),
                different_session=denied, owning_session=analyst_create)
            assert detection
            review_url = f"/incidents/{detection[0]}/review"
            analyst_review = analyst.post(review_url, data={"_csrf": analyst_token})
            state_before = db.execute("SELECT state FROM incidents WHERE id=?", (detection[0],)).fetchone()[0]
            admin_review = admin.post(review_url, data={"_csrf": admin_token})
            state_after = db.execute("SELECT state FROM incidents WHERE id=?", (detection[0],)).fetchone()[0]
            log("APV-06", "Incident review role enforcement",
                "Analyst review returns 403 and preserves New. Administrator review returns 303 and sets Reviewed.",
                f"Analyst HTTP {analyst_review.status_code}, state {state_before}; "
                f"administrator HTTP {admin_review.status_code}, state {state_after}.",
                analyst_review.status_code == 403 and state_before == "New"
                and admin_review.status_code == 303 and state_after == "Reviewed",
                analyst=analyst_review, administrator=admin_review)

            with db:
                expired = db.execute("""UPDATE sessions SET expires=0 WHERE user_id=(
                    SELECT id FROM users WHERE username='demo-analyst')""").rowcount
            expired_request = analyst.get("/records")
            valid_request = admin.get("/records")
            log("APV-07", "Expired session and valid session",
                "The deliberately expired analyst fixture is redirected; an unrelated active session works.",
                f"Expired {expired} fixture session; former analyst HTTP {expired_request.status_code}; "
                f"administrator HTTP {valid_request.status_code}.",
                expired == 1 and expired_request.status_code == 302 and expired_request.location == "/login"
                and valid_request.status_code == 200,
                expired=expired_request, active=valid_request)

        audit = app.test_cli_runner().invoke(args=["export-audit"])
        assert audit.exit_code == 0
        events = {entry["request_id"]: entry for line in audit.output.splitlines()
                  if (entry := json.loads(line))}
        expected_events = {
            forbidden.headers["X-Request-ID"]: ("access.denied", "denied"),
            allowed.headers["X-Request-ID"]: ("record.updated", "allowed"),
            denied.headers["X-Request-ID"]: ("csrf.denied", "denied"),
            admin_review.headers["X-Request-ID"]: ("incident.reviewed", "allowed"),
        }
        matched = sum(
            request_id in events and (events[request_id]["event"], events[request_id]["outcome"]) == expectation
            for request_id, expectation in expected_events.items()
        )
        secrets_absent = all(value not in audit.output for value in (*accounts.values(), admin_token, analyst_token))
        log("APV-08", "Evidence correlation and credential exclusion",
            "All four audited responses correlate. The generated passwords and sampled session form tokens stay out of the export.",
            f"{matched} of {len(expected_events)} response IDs correlated; sampled values excluded: {secrets_absent}.",
            matched == len(expected_events) and secrets_absent,
            scoped_denial=forbidden, scoped_write=allowed, integrity_denial=denied, review=admin_review)

    directory.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = {
        "commit": commit, "scope": "project-owned in-process fixture, synthetic data, no listening service",
        "started_utc": started, "completed_utc": utc(), "cases": cases,
    }
    (directory / "academy-validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (directory / "academy-audit.jsonl").write_text(audit.output, encoding="utf-8")
    passed = sum(case["status"] == "Verified" for case in cases)
    print(f"Supplemental defensive validation: {passed}/{len(cases)} verified.")
    if passed != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    run(parser.parse_args().directory)
