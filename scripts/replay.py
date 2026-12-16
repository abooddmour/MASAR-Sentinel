"""Re-run historical in-process controls from detached Git bundle clones."""
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys


def utc():
    return datetime.now(timezone.utc).isoformat()


def command(cwd, *args):
    result = subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True)
    return (result.stdout + result.stderr).strip()


def digest(file):
    return sha256(file.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def cases(run):
    return [{k: v for k, v in row.items() if k != "request_id"} for row in run["checks"]]


def events(log):
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def sequence(rows):
    return [[r[k] for k in ("event", "actor", "resource", "outcome")] for r in rows]


if not __debug__:
    raise RuntimeError("Assertions are required")
package = Path(__file__).resolve().parents[1]
ev = package / "evidence"
bundle = package / "history.bundle"
if not bundle.is_file() or len(sys.argv) != 2:
    raise SystemExit("From the trusted source ZIP run python -m scripts.replay NEW_DIRECTORY")
root = Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=False)
manifest = {item["file"]: item["sha256"] for item in load(ev / "review-manifest.json")["files"]}
summary = {
    "started_utc": utc(),
    "method": [
        "Cloned each historical revision from the packaged history bundle into a separate detached checkout.",
        "Invoked scripts.control_run.run in process using its synthetic data. No network listener was started.",
        "A read-only SQLite observer sampled audit-to-incident joins when the fixture reached final cleanup.",
        "Compared all historical check results excluding request IDs. Compared ordered audit event, actor, resource and outcome tuples.",
        "Verified all request IDs and audit IDs differ across old and fresh runs. Confirmed original files against the saved review manifest.",
    ],
    "limitations": [
        "This is a second execution of the project's control runner, with independent end-state checks.",
        "Original raw SQLite databases expired with their fixtures. Only the rerun has independently sampled database joins.",
        "Expected baseline findings counted as matched expectations in the runner. The baseline remains the historical defensive version.",
    ],
    "bundle_sha256": digest(bundle),
    "python": platform.python_version(),
    "dependencies": {name: version(name) for name in ("Flask", "Werkzeug")},
    "phases": {},
}
for phase, revision in (("baseline", "55a983584e65245c27d4b05ae4879ba01514dd8f"),
                        ("retest", "284d82d17c98ec61383db3f9c51e9301adf6b1d9")):
    folder = root / phase
    if not folder.exists():
        command(root, "git", "clone", "--no-checkout", str(bundle), str(folder))
        command(folder, "git", "checkout", "--detach", revision)
    assert command(folder, "git", "rev-parse", "HEAD") == revision
    assert not command(folder, "git", "status", "--short")
    output = command(folder, sys.executable, str(package / "scripts" / "observe.py"), phase, str(root))
    run = load(root / (phase + ".json"))
    past = load(ev / (phase + ".json"))
    audit = events(root / (phase + "-audit.jsonl"))
    old_audit = events(ev / (phase + "-audit.jsonl"))
    assert run["commit"] == past["commit"] == revision
    assert cases(run) == cases(past)
    assert sequence(audit) == sequence(old_audit)
    assert all(r["status"] == "Verified" for r in run["checks"])
    assert len(run["checks"]) == (14 if phase == "baseline" else 15)
    assert all(run["started_utc"] <= row["occurred"] <= run["completed_utc"] for row in audit)
    previous_ids = {row["request_id"] for row in old_audit} | {row["id"] for row in old_audit}
    previous_ids.update(c["request_id"] for c in past["checks"] if "request_id" in c)
    new_ids = {row["request_id"] for row in audit} | {row["id"] for row in audit}
    new_ids.update(c["request_id"] for c in run["checks"] if "request_id" in c)
    assert previous_ids.isdisjoint(new_ids)
    checks = {c["id"]: c for c in run["checks"]}
    database = load(root / (phase + "-db.json"))
    assert database["records_at_completion"] == 4
    joined = database["audit_incidents"]
    assert len(joined) == 4
    for row in joined:
        event, req = row["event"], row["request_id"]
        assert any(a["request_id"] == req and a["id"] == row["audit_id"] and a["event"] == event for a in audit)
        if event == "access.denied":
            assert row["rule"] == "DET-01"
        else:
            case, status, expected_rule = {
                "csrf.denied": ("CTL-06", 403, "DET-02"),
                "auth.throttled": ("CTL-13", 429, "DET-03"),
            }[event]
            assert checks[case]["request_id"] == req and checks[case]["http_status"] == status
            if phase == "baseline":
                assert row["rule"] is None and row["incident_id"] is None
            else:
                assert row["rule"] == expected_rule and row["incident_id"] is not None
                if event == "csrf.denied":
                    assert row["state"] == "Reviewed" and row["incident_id"] == run["csrf_detection"]["incident_id"]
                    assert any(a["event"] == "incident.reviewed" and a["resource"] == f"incident:{row['incident_id']}"
                               and a["request_id"] == checks["CTL-10"]["request_id"] for a in audit)
    assert {row["event"] for row in joined} == {"access.denied", "csrf.denied", "auth.throttled"}
    assert checks["CTL-15"]["http_status"] == (500 if phase == "baseline" else 400)
    data = {
        "commit": revision, "runner_output": output, "runner_sha256": digest(folder / "scripts/control_run.py"),
        "check_count": len(checks), "events": len(audit), "host_http_status": checks["CTL-15"]["http_status"],
        "reproduced_utc": run["completed_utc"], "matched_all_normalized_observations": True,
        "matched_ordered_audit_semantics": True, "fresh_identifiers": True, "independent_sqlite_sample": database,
        "original_file_hashes_validated": {},
    }
    for name in (phase + ".json", phase + "-audit.jsonl"):
        assert digest(ev / name) == manifest[name]
        data["original_file_hashes_validated"][name] = manifest[name]
    if phase == "retest":
        tests = command(folder, sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v")
        assert "Ran 5 tests" in tests and tests.endswith("OK")
        data["historical_unit_suite"] = tests.splitlines()
    assert not command(folder, "git", "status", "--short")
    summary["phases"][phase] = data
    print(phase, output, data["events"], "audit events", data["host_http_status"], "host status")
assert summary["phases"]["baseline"]["runner_sha256"] == summary["phases"]["retest"]["runner_sha256"]
summary["findings"] = {
    "FND-01": "Reproduced. Both runs rejected the write with 403. Only the retest linked a DET-02 incident to the denial, then recorded its review.",
    "FND-02": "Reproduced. Both runs throttled at 429. Only the retest linked a DET-03 incident to that request. Its state remained New.",
    "FND-03": "Reproduced. The routing control returned 500 in the historical baseline and 400 in the retest.",
}
summary["differences_from_prior_evidence"] = "New timestamps, request IDs and audit IDs. All comparable check and event outcomes matched."
summary["completed_utc"] = utc()
for phase in ("baseline", "retest"):
    for suffix in (".json", "-audit.jsonl"):
        shutil.copyfile(root / (phase + suffix), root / ("reproduced-" + phase + suffix))
(root / "independent-review.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
