"""Read-only reconstruction of the two historical fixture runs. No execution mode."""

import json

BASE = "55a983584e65245c27d4b05ae4879ba01514dd8f"
FIX = "73a736dcb85cf4f0df8b2a1095f2ca81dd17bbe8"
AFTER = "284d82d17c98ec61383db3f9c51e9301adf6b1d9"
INPUTS = {
    "EV-05": "git-revisions.txt", "EV-27": "independent-review.json",
    "EV-28": "reproduced-baseline.json", "EV-29": "reproduced-baseline-audit.jsonl",
    "EV-30": "reproduced-retest.json", "EV-31": "reproduced-retest-audit.jsonl",
}
SCENARIOS = [
    ("FND-01", "Request integrity", "CTL-06", "csrf.denied", "DET-02", 403, 403,
     "Reject an invalid write and alert the reviewer.", "No mapping for the logged form denial.",
     "Route csrf.denied to DET-02.", "Write blocked in both runs."),
    ("FND-02", "Sign-in throttle", "CTL-13", "auth.throttled", "DET-03", 429, 429,
     "Throttle repeated failures and flag the threshold event.", "The throttle event had no alert mapping.",
     "Route auth.throttled to DET-03.", "Throttle enforced in both runs."),
    ("FND-03", "Host handling", "CTL-15", None, None, 500, 400,
     "Return a client error for an untrusted Host.", "The generic error page needed unavailable URL routing.",
     "Handle SecurityError directly with a plain HTTP 400.", "Routing rejected the request. Error handling changed."),
]


def ensure(condition):
    if not condition:
        raise ValueError("Inconsistent replay evidence")


def phase(raw, review, name, revision, results, log):
    run = json.loads(raw[results])
    observed = review["phases"][name]
    ensure(observed["commit"] == run["commit"] == revision and run["phase"] == name)
    checks = {item["id"]: item for item in run["checks"]}
    ensure(len(checks) == len(run["checks"]) == observed["check_count"])
    events = [json.loads(line) for line in raw[log].splitlines()]
    by_id = {e["id"]: e for e in events}
    ensure(len(by_id) == len(events) == observed["events"])
    joins = {}
    for row in observed["independent_sqlite_sample"]["audit_incidents"]:
        event = by_id[row["audit_id"]]
        key = row["request_id"]
        ensure(key == event["request_id"] and event["event"] == row["event"] and key not in joins)
        joins[key] = row
    return checks, events, joins


def analyze(raw, rules):
    review = json.loads(raw["EV-27"])
    diff = raw["EV-05"].decode()
    ensure(FIX in diff and "SecurityError" in diff)
    old, old_log, prior = phase(raw, review, "baseline", BASE, "EV-28", "EV-29")
    new, log, current = phase(raw, review, "retest", AFTER, "EV-30", "EV-31")
    positive = {"CTL-02", "CTL-05", "CTL-08"}
    verified = {key for key, value in new.items() if value["status"] == "Verified"}
    missing = sorted({f"CTL-{i:02}" for i in range(1, 16)} - verified)
    regression = "Verified sign-in, administrator access and valid write/search."
    if positive - verified:
        regression = "Incomplete positive controls. See coverage."
    cases = {}
    for fid, title, test, event, rule, initial, final, requirement, cause, fix, prevention in SCENARIOS:
        a, b = old[test], new[test]
        ensure(a["http_status"] == initial and b["http_status"] == final)
        ensure(a["status"] == b["status"] == "Verified")
        first, last = a["request_id"], b["request_id"]
        ensure(first != last and fid in review["findings"])
        if event:
            before, after = prior[first], current[last]
            ensure(before["event"] == after["event"] == event and before["incident_id"] is None)
            ensure(before["rule"] is None and after["rule"] == rule and rule in diff and after["incident_id"])
            ensure(after["state"] == ("Reviewed" if rule == "DET-02" else "New"))
            if rule == "DET-02":
                csrf = json.loads(raw["EV-30"])["csrf_detection"]
                ensure(csrf["incident_id"] == after["incident_id"] and csrf["audit_id"] == after["audit_id"])
                ensure(csrf["request_id"] == last and csrf["rule"] == rule)
                ensure(any(e["id"] == csrf["review_audit_id"] and e["event"] == "incident.reviewed"
                           and e["resource"] == f"incident:{after['incident_id']}"
                           and e["request_id"] == new["CTL-10"]["request_id"] for e in log))
            baseline = f"HTTP {initial} · logged, no incident"
            audit = f"{event} · {after['audit_id']}"
            response = f"Incident {after['incident_id']} · {after['state']}"
            detection = f"{rule} matched {event}"
        else:
            ensure(all(e["request_id"] != first for e in old_log) and all(e["request_id"] != last for e in log))
            baseline = "HTTP 500 · server error"
            audit, detection, response = "No matching audit event", "No measured rule", "No incident evidenced"
        verdict = "Fix reproduced in this fixture." if not missing else "Incomplete control set."
        nodes = [
            ("Requirement", requirement, "EV-27"), ("Test", f"{test} · {b['title']}", "EV-30"),
            ("Observation", a["observed"], "EV-28"), ("Finding", f"{fid} · {baseline}", "EV-27"),
            ("Evidence", f"Baseline request {first}", "EV-29" if event else "EV-28"),
            ("Audit event", audit, "EV-31" if event else None),
            ("Detection rule", detection, "EV-27" if event else None),
            ("Incident", response, "EV-27" if event else None),
            ("Root cause", cause, "EV-05"), ("Remediation", fix, "EV-05"),
            ("Commit", FIX, "EV-05"), ("Retest", f"HTTP {final} · request {last}", "EV-30"),
            ("Regression", regression, "EV-30"), ("Verdict", verdict, "EV-27"),
        ]
        cases[fid] = dict(title=title, test=test, baseline=baseline, result=f"HTTP {final}",
                          detection=detection, response=response, prevention=prevention, fix=fix,
                          graph=[dict(stage=s, detail=d, evidence=e) for s, d, e in nodes])
    coverage = []
    for event, (rule, _) in rules.items():
        matches = [key for key, row in current.items() if row["event"] == event and
                   row["rule"] == rule and row["incident_id"]]
        tests = sorted(k for k in verified if new[k].get("request_id") in matches)
        coverage.append((event, rule, tests, len(matches)))
    return dict(cases=cases, coverage=coverage, missing=missing, regression=regression,
                missing_positive=sorted(positive - verified),
                unmapped=sorted({e["event"] for e in log} - rules.keys()),
                baseline=BASE[:10], retest=AFTER[:10])


def comparison(directory, evidence, reader, rules):
    if not evidence["available"]:
        return None
    try:
        index = {item["id"]: item for item in evidence["files"] if item["valid"]}
        raw = {}
        for key, name in INPUTS.items():
            ensure(index[key]["file"] == name)
            raw[key] = reader(directory, index[key])
            ensure(raw[key] is not None)
        return analyze(raw, rules)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, IndexError):
        return None
