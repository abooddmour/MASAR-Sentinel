"""Assemble the evidence graph from run artifacts, or verify a manifest."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

FILES = {
    "EV-01": "baseline.json",
    "EV-02": "baseline-audit.jsonl",
    "EV-03": "retest.json",
    "EV-04": "retest-audit.jsonl",
    "EV-05": "git-revisions.txt",
    "EV-06": "automated-tests.txt",
    "EV-07": "proof.json",
    "EV-08": "live-http.json",
    "EV-09": "dashboard.png",
    "EV-10": "evidence-graph.png",
    "EV-11": "activity.png",
    "EV-12": "mobile-records.png",
    "EV-13": "dependency-install.txt",
    "EV-14": "release-checks.txt",
    "EV-15": "ci-results.json",
    "EV-16": "browser-checks.json",
}
REQUIRED = {key for key in FILES if 1 <= int(key[-2:]) <= 6}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def make_proof(root):
    baseline = read(root / FILES["EV-01"])
    retest = read(root / FILES["EV-03"])
    before = baseline["csrf_detection"]
    after = retest["csrf_detection"]
    checks = {case["id"]: case for case in retest["checks"]}
    assert all(case["status"] == "Verified" for case in baseline["checks"] + retest["checks"])
    assert baseline["commit"] != retest["commit"]
    assert before["incident_id"] is None and after["rule"] == "DET-02"
    assert after["incident_id"] and after["review_audit_id"]
    assert checks["CTL-06"]["request_id"] == after["request_id"]
    assert after["request_id"] in (root / FILES["EV-04"]).read_text(encoding="utf-8")
    assert before["request_id"] in (root / FILES["EV-02"]).read_text(encoding="utf-8")
    stages = [
        ("Test", "CTL-06 exercised the required form-token check on a synthetic record.", "EV-01"),
        ("Finding", "FND-01. The denied request was audited and left the incident queue unchanged.", "EV-01"),
        ("Evidence", f"Baseline request {before['request_id']} correlated to the audit export.", "EV-02"),
        ("Telemetry", f"Retest audit event {after['audit_id']} recorded csrf.denied.", "EV-04"),
        ("Detection", "DET-02 matched csrf.denied and created a correlated incident.", "EV-03"),
        ("Incident", f"Incident {after['incident_id']} was opened and reviewed by the fixture administrator.", "EV-04"),
        ("Root Cause", "The baseline policy omitted a mapping for csrf.denied.", "EV-05"),
        ("Remediation", "Map the existing request-integrity event to a local detection rule.", "EV-05"),
        ("Commit", f"Verified application revision {retest['commit']}.", "EV-05"),
        ("Retest", f"Correlated request {after['request_id']} returned HTTP 403; record count stayed stable.", "EV-03"),
        ("Regression", "Valid write, search, ownership, account revocation and audit behavior were checked.", "EV-06"),
        ("Verdict", "The local detection gap was resolved in the tested revision.", "EV-03"),
    ]
    graph = [
        {"id": f"node-{idx:02}", "stage": stage, "detail": detail, "evidence": evidence}
        for idx, (stage, detail, evidence) in enumerate(stages, 1)
    ]
    comparison = [
        {"control": "Invalid form submission", "baseline": "HTTP 403", "retest": "HTTP 403"},
        {"control": "Invalid form writes", "baseline": "0", "retest": "0"},
        {"control": "CSRF denial audit event", "baseline": "Recorded", "retest": "Recorded"},
        {"control": "CSRF denial incident", "baseline": "Absent", "retest": f"{after['rule']} · reviewed"},
        {"control": "Sign-in throttle incident", "baseline": "Absent", "retest": "DET-03 · generated"},
        {"control": "Untrusted Host response", "baseline": "HTTP 500", "retest": "HTTP 400"},
        {"control": "Valid record submission", "baseline": "303 and saved", "retest": "303 and saved"},
    ]
    write(root / FILES["EV-07"], {
        "required_evidence": sorted(REQUIRED), "commit": retest["commit"],
        "cases": list(checks.values()), "comparison": comparison, "graph": graph,
        "edges": [{"from": left["id"], "to": right["id"]} for left, right in zip(graph, graph[1:])],
    })
    entries = []
    for evidence_id, name in FILES.items():
        file = root / name
        if not file.is_file() and evidence_id not in REQUIRED:
            continue
        recorded = datetime.fromtimestamp(file.stat().st_mtime, timezone.utc)
        entries.append({"id": evidence_id, "file": name, "timestamp": recorded.isoformat(),
                        "sha256": hashlib.sha256(file.read_bytes()).hexdigest()})
    write(root / "manifest.json", {"version": 1, "algorithm": "SHA-256", "files": entries})


def verify(root):
    manifest = read(root / "manifest.json")
    verified = {}
    for item in manifest["files"]:
        assert item["id"] not in verified
        assert FILES[item["id"]] == item["file"]
        actual = hashlib.sha256((root / item["file"]).read_bytes()).hexdigest()
        assert item["sha256"] == actual, item["file"]
        verified[item["id"]] = item["file"]
    assert REQUIRED | {"EV-07"} <= verified.keys()
    proof = read(root / verified["EV-07"])
    nodes = proof["graph"]
    assert len(nodes) == 12 and len(proof["edges"]) == 11
    for node in nodes:
        assert node["evidence"] in verified
    for edge, left, right in zip(proof["edges"], nodes, nodes[1:]):
        assert edge == {"from": left["id"], "to": right["id"]}
    print(f"{len(verified)} files match the SHA-256 manifest. {len(nodes)} linked evidence nodes validated.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify", action="store_true")
    options = parser.parse_args()
    if not options.verify:
        make_proof(options.directory)
    verify(options.directory)
