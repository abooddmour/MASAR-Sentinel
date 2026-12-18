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
    "EV-17": "academy-validation.json",
    "EV-18": "academy-audit.jsonl",
    "EV-19": "prior-delivery-audit.txt",
    "EV-20": "previous-manifest.json",
    "EV-21": "final-ci-results.json",
    "EV-22": "final-regression.txt",
    "EV-23": "review-quality.txt",
    "EV-24": "final-control-retest.json",
    "EV-25": "final-retest-audit.jsonl",
    "EV-26": "review-manifest.json",
    "EV-27": "independent-review.json",
    "EV-28": "reproduced-baseline.json",
    "EV-29": "reproduced-baseline-audit.jsonl",
    "EV-30": "reproduced-retest.json",
    "EV-31": "reproduced-retest-audit.jsonl",
    "EV-32": "dependency-audit.json",
    "EV-33": "v5-login.png",
    "EV-34": "v5-dashboard.png",
    "EV-35": "v5-evidence-graph.png",
    "EV-36": "v5-activity.png",
    "EV-37": "v5-mobile-records.png",
    "EV-38": "v5-comparison.png",
    "EV-39": "v5-coverage.png",
    "EV-40": "v5-browser-checks.json",
    "EV-41": "v5-live-http.json",
    "EV-42": "v5-retest.json",
    "EV-43": "v5-retest-audit.jsonl",
    "EV-44": "v5-academy-validation.json",
    "EV-45": "v5-academy-audit.jsonl",
    "EV-46": "v5-regression.txt",
    "EV-47": "v5-ci.json",
    "EV-48": "v5-quality.txt",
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
    proof_file = root / FILES["EV-07"]
    verified_proof = {
        "required_evidence": sorted(REQUIRED), "commit": retest["commit"],
        "cases": list(checks.values()), "comparison": comparison, "graph": graph,
        "edges": [{"from": left["id"], "to": right["id"]} for left, right in zip(graph, graph[1:])],
    }
    if not proof_file.is_file() or read(proof_file) != verified_proof:
        write(proof_file, verified_proof)
    refresh(root)


def refresh(root):
    entries = []
    preserved = root / FILES["EV-26"]
    previous = {i["id"]: i for i in read(preserved)["files"]} if preserved.exists() else {}
    for evidence_id, name in FILES.items():
        file = root / name
        if not file.is_file() and evidence_id not in REQUIRED:
            continue
        if evidence_id in previous:
            old = previous[evidence_id]
            if old["file"] != name or old["sha256"] != hashlib.sha256(file.read_bytes()).hexdigest():
                raise ValueError(f"Historical evidence changed: {name}")
            entries.append(old)
            continue
        recorded = datetime.fromtimestamp(file.stat().st_mtime, timezone.utc)
        entries.append({"id": evidence_id, "file": name, "timestamp": recorded.isoformat(),
                        "sha256": hashlib.sha256(file.read_bytes()).hexdigest()})
    if previous.keys() - {i["id"] for i in entries}:
        raise ValueError("Historical evidence missing")
    write(root / "manifest.json", {"version": 1, "algorithm": "SHA-256", "files": entries})


def verify(root, complete=True):
    if not __debug__:
        raise RuntimeError("Do not disable verifier assertions")
    from sentinel import RULES, load_evidence, _verified_artifact
    from assurance import comparison
    vault = load_evidence(root)
    assert vault["available"] and all(i["valid"] for i in vault["files"]), "Vault rejected evidence"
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
    if {"EV-17", "EV-18"} & verified.keys():
        assert {"EV-17", "EV-18"} <= verified.keys()
        checks = {case["id"]: case for case in read(root / verified["EV-17"])["cases"]}
        audit = {event["request_id"] for line in (root / verified["EV-18"]).read_text(
            encoding="utf-8").splitlines() if (event := json.loads(line))}
        assert set(checks) == {f"APV-{index:02}" for index in range(1, 9)}
        assert all(case["status"] == "Verified" for case in checks.values())
        assert all(result["request_id"] in audit for result in checks["APV-08"]["responses"].values())
    if "EV-20" in verified:
        original = read(root / verified["EV-20"])
        current_by_id = {item["id"]: item for item in manifest["files"]}
        for previous in original["files"]:
            current = current_by_id[previous["id"]]
            assert (current["file"], current["sha256"]) == (previous["file"], previous["sha256"])
    if {"EV-24", "EV-25"} & verified.keys():
        assert {"EV-24", "EV-25"} <= verified.keys()
        retest = read(root / verified["EV-24"])
        assert len(retest["checks"]) == 15
        assert all(check["status"] == "Verified" for check in retest["checks"])
        request_id = retest["csrf_detection"]["request_id"]
        assert request_id in (root / verified["EV-25"]).read_text(encoding="utf-8")
        if "EV-17" in verified:
            assert read(root / verified["EV-17"])["commit"] == retest["commit"]
        if "EV-21" in verified:
            ci = read(root / verified["EV-21"])
            assert ci["headSha"] == retest["commit"] and ci["conclusion"] == "success"
    if any(int(key[-2:]) > 25 for key in verified) and complete:
        assert verified == FILES, "Incomplete release 5 inventory"
        assert {entry.name for entry in root.iterdir()} - {"README.md"} == set(FILES.values()) | {"manifest.json"}
    if "EV-26" in verified:
        assert read(root / verified["EV-26"])["files"] == manifest["files"][:25]
        report = comparison(root, vault, _verified_artifact, RULES)
        assert report and not report["missing"] and not report["missing_positive"]
        assert all(tests and count for _, _, tests, count in report["coverage"])
        assert all(len(case["graph"]) == 14 for case in report["cases"].values())
        assert all(node["evidence"] in verified or node["evidence"] is None
                   for case in report["cases"].values() for node in case["graph"])
        print("Three 14-stage replay paths verified. Host telemetry is unlinked.")
    if "EV-47" in verified:
        head = read(root / verified["EV-47"])
        assert head["conclusion"] == "success" and len(head["jobs"]) == 2
        assert all(job["conclusion"] == "success" for job in head["jobs"])
        for result, events, key, size in [("EV-42", "EV-43", "checks", 15), ("EV-44", "EV-45", "cases", 8)]:
            run = read(root / verified[result])
            assert run["commit"] == head["headSha"] and len(run[key]) == size
            assert all(item["status"] == "Verified" for item in run[key])
            requests = {json.loads(line)["request_id"] for line in (root / verified[events]).read_text().splitlines()}
            if size == 15:
                assert run["csrf_detection"]["request_id"] in requests
            else:
                assert all(row["request_id"] in requests for row in run[key][-1]["responses"].values())
    print(f"{len(verified)} files match the SHA-256 manifest. {len(nodes)} linked evidence nodes validated.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--refresh", action="store_true", help="Build inventory from trusted inputs only")
    options = parser.parse_args()
    if options.refresh and not options.verify:
        refresh(options.directory)
    elif not options.verify:
        make_proof(options.directory)
    verify(options.directory, complete=options.verify)
