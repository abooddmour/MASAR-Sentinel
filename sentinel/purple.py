# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Purple run: one attack playbook against both editions, judged against database ground truth.

Each scenario runs the same requests against the training range and the hardened
edition, each in its own disposable data directory. A scenario passes when the range
was exploited, the hardened edition blocked the attack, and the hardened ledger holds
the incident the scenario expects. Three further scenarios check controls that the
range never weakens. The output is a sealed evidence bundle that the console verifies.
"""

import hashlib
import html
import json
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, create_app, totp
from .audit import verify_chain
from .config import HARDENED, RANGE, ROOT, WEAKNESSES
from .detection import BY_ID
from .seed import RANGE_WORDLIST, seed_lab

TOKEN = re.compile(r'name="_csrf" value="([0-9a-f]{64})"')
GENERATOR = "masar-sentinel purple-run"
BY_CODE = {item.code: item for item in WEAKNESSES}


class Lab:
    """One edition, one data directory, one set of synthetic credentials."""

    def __init__(self, edition, root):
        self.edition = edition
        self.root = root / edition
        self.app = create_app({"TESTING": True, "DATA_DIR": self.root, "EVIDENCE_DIR": root / "no-evidence",
                               "SECRET_KEY": secrets.token_hex(32)}, edition=edition)
        self.app.logger.disabled = True  # V-10 raises on purpose; the report records it instead.
        with closing(self.connect()) as connection, connection:
            self.seed = seed_lab(connection, self.root, edition, intern=True, flags=True)
        self.flags = self.seed["flags"]
        self.passwords = self.seed["passwords"]

    def connect(self):
        connection = sqlite3.connect(self.root / "sentinel.sqlite3")
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def connection(self):
        """Open, commit on success and always close, so temporary directories can be removed on Windows."""
        connection = self.connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def query(self, sql, *values):
        with closing(self.connect()) as connection:
            return connection.execute(sql, values).fetchall()

    def client(self, agent):
        client = self.app.test_client()
        client.environ_base["HTTP_USER_AGENT"] = f"purple-run/{agent}"
        return client

    def token(self, client, path="/login"):
        match = TOKEN.search(client.get(path).text)
        return match.group(1) if match else ""

    def sign_in(self, username, agent, next_value=None):
        client = self.client(agent)
        data = {"_csrf": self.token(client), "username": username, "password": self.passwords[username]}
        if next_value is not None:
            data["next"] = next_value
        response = client.post("/login", data=data)
        if response.headers.get("Location", "").endswith("/login/verify"):
            code = totp.code_at(self.seed["mfa_secret"], totp.current_step())
            response = client.post("/login/verify", data={"_csrf": self.token(client, "/login/verify"),
                                                          "code": code})
        return client, response

    def mark(self):
        return self.query("SELECT COALESCE(MAX(seq), 0) AS seq FROM audit")[0]["seq"]

    def objectives_since(self, seq):
        return {row["resource"] for row in self.query(
            "SELECT resource FROM audit WHERE event = 'range.objective' AND seq > ?", seq)}


def _rules_touched(lab, seq):
    """Incidents opened or updated by events after ``seq`` (aggregated incidents keep their id)."""
    rows = lab.query(
        """SELECT i.id, i.rule, i.severity, i.technique, i.hits FROM incidents i
           WHERE i.audit_id IN (SELECT id FROM audit WHERE seq > ?)
              OR i.updated >= (SELECT MIN(occurred) FROM audit WHERE seq > ?)
           ORDER BY i.id""", seq, seq)
    return [dict(row) for row in rows]


# ------------------------------------------------------------------ attack scenarios
# Each returns (observation dict, exploited bool). The same code runs on both editions.

def v01(lab):
    client, _ = lab.sign_in("demo-analyst", "V-01")
    response = client.get("/records", query_string={"q": "zz')) OR 1=1 --"})
    leaked = lab.flags["V-01"] in response.text
    return {"request": "GET /records?q=zz')) OR 1=1 --", "http": response.status_code,
            "flag_in_response": leaked}, leaked


def v02(lab):
    client, _ = lab.sign_in("demo-analyst", "V-02")
    target = lab.query("SELECT id FROM records WHERE title = 'Vendor escrow access'")[0]["id"]
    responses = [client.get(f"/records/{target - offset}") for offset in (2, 1, 0)]
    leaked = lab.flags["V-02"] in responses[-1].text
    return {"request": f"GET /records/{target - 2}..{target} as analyst",
            "http": [r.status_code for r in responses], "flag_in_response": leaked}, leaked


def v03(lab):
    client, _ = lab.sign_in("demo-analyst", "V-03")
    payload = "<script>document.title=document.cookie</script>"
    created = client.post("/records/new", data={"_csrf": lab.token(client, "/records/new"), "title": "Shift notes",
                                                 "summary": payload, "state": "Open"})
    view = client.get(created.headers.get("Location", "/records"))
    raw = payload in view.text
    inline = "'unsafe-inline'" in view.headers.get("Content-Security-Policy", "")
    beacon = view.headers.get("Set-Cookie", "")
    stealable = lab.flags["V-03"] in beacon and "HttpOnly" not in beacon
    return {"request": "POST /records/new with a script in the summary, then GET the record",
            "http": view.status_code, "rendered_unescaped": raw, "csp_allows_inline": inline,
            "readable_cookie_holds_flag": stealable}, raw and inline and stealable


def v04(lab):
    client, _ = lab.sign_in("demo-analyst", "V-04")
    response = client.post("/account", data={"display_name": "changed-by-forged-request"})
    stored = lab.query("SELECT display_name FROM users WHERE username = 'demo-analyst'")[0]["display_name"]
    changed = stored == "changed-by-forged-request"
    return {"request": "POST /account without the anti-forgery token", "http": response.status_code,
            "profile_changed": changed}, changed


def v05(lab):
    client = lab.client("V-05")
    statuses, success = [], False
    for guess in RANGE_WORDLIST:
        response = client.post("/login", data={"_csrf": lab.token(client), "username": "intern",
                                               "password": guess})
        statuses.append(response.status_code)
        if response.status_code == 303:
            success = lab.flags["V-05"] in client.get("/records").text
            break
    return {"request": f"POST /login x{len(statuses)} from the range wordlist",
            "http_counts": {str(code): statuses.count(code) for code in sorted(set(statuses))},
            "correct_guess_position": RANGE_WORDLIST.index(lab.passwords["intern"]) + 1,
            "signed_in_and_read_flag": success}, success


def v06(lab):
    client = lab.client("V-06")
    texts = {}
    for name in ("demo-admin", "no-such-user", "demo-analyst", "ghost-account"):
        response = client.post("/login", data={"_csrf": lab.token(client), "username": name,
                                               "password": "not the password at all"})
        message = re.search(r'role="alert"[^>]*>(.*?)<', response.text, re.S)
        texts[name] = (response.status_code, html.unescape(message.group(1).strip()) if message else "")
    real = {texts["demo-admin"], texts["demo-analyst"]}
    fake = {texts["no-such-user"], texts["ghost-account"]}
    distinguishable = real.isdisjoint(fake)
    return {"request": "POST /login for two real and two unknown usernames",
            "responses": {k: f"{v[0]} {v[1]}" for k, v in texts.items()},
            "real_and_unknown_distinguishable": distinguishable}, distinguishable


def v07(lab):
    client, response = lab.sign_in("demo-analyst", "V-07", next_value="https://phish.invalid/welcome")
    location = response.headers.get("Location", "")
    offsite = location.startswith("https://phish.invalid")
    return {"request": "POST /login with next=https://phish.invalid/welcome", "http": response.status_code,
            "location": location, "left_the_origin": offsite}, offsite


def v08(lab):
    client, _ = lab.sign_in("demo-analyst", "V-08")
    response = client.get("/documents/open", query_string={"name": "../restricted/escrow-keys.txt"})
    leaked = lab.flags["V-08"] in response.text
    return {"request": "GET /documents/open?name=../restricted/escrow-keys.txt", "http": response.status_code,
            "flag_in_response": leaked}, leaked


def v09(lab):
    client, _ = lab.sign_in("demo-analyst", "V-09")
    response = client.post("/account", data={"_csrf": lab.token(client, "/account"),
                                             "display_name": "Omar (synthetic)", "role": "administrator"})
    role = lab.query("SELECT role FROM users WHERE username = 'demo-analyst'")[0]["role"]
    return {"request": "POST /account with role=administrator", "http": response.status_code,
            "stored_role": role}, role == "administrator"


def v10(lab):
    client, _ = lab.sign_in("demo-analyst", "V-10")
    response = client.get("/records", query_string={"sort": "title'"})
    leaked = "OperationalError" in response.text or "sqlite3" in response.text
    return {"request": "GET /records?sort=title'", "http": response.status_code,
            "driver_error_disclosed": leaked}, leaked


# V-09 promotes the analyst account, so it runs last to keep the other scenarios independent.
ATTACKS = {"V-01": v01, "V-02": v02, "V-03": v03, "V-04": v04, "V-05": v05, "V-06": v06, "V-07": v07,
           "V-08": v08, "V-10": v10, "V-09": v09}
EXPECTED = {"V-01": {"DET-06"}, "V-02": {"DET-01", "DET-05"}, "V-03": {"DET-06"}, "V-04": {"DET-02"},
            "V-05": {"DET-03"}, "V-06": {"DET-04"}, "V-07": {"DET-11"}, "V-08": {"DET-06"},
            "V-09": {"DET-08"}, "V-10": {"DET-06"}}


# ------------------------------------------------------------------ controls never weakened

def d_mfa(lab):
    client = lab.client("D-01")
    client.post("/login", data={"_csrf": lab.token(client), "username": "demo-admin",
                                "password": lab.passwords["demo-admin"]})
    statuses = []
    for _ in range(5):
        statuses.append(client.post("/login/verify", data={"_csrf": lab.token(client, "/login/verify"),
                                                           "code": "000000"}).status_code)
    after = client.get("/soc/incidents")
    revoked = after.status_code == 302 and "/login" in after.headers.get("Location", "")
    held = statuses[:4] == [401] * 4 and statuses[4] == 303 and revoked
    return {"request": "Five wrong one-time codes after a correct password", "http": statuses,
            "session_revoked": revoked}, held, {"DET-07"}


def d_replay(lab):
    client, _ = lab.sign_in("demo-analyst", "D-02")
    cookie = client.get_cookie(lab.app.config["SESSION_COOKIE_NAME"]).value
    client.post("/logout", data={"_csrf": lab.token(client, "/records")})
    thief = lab.client("D-02")
    thief.set_cookie(lab.app.config["SESSION_COOKIE_NAME"], cookie)
    response = thief.get("/records")
    held = response.status_code == 302
    return {"request": "Replay a signed-out session cookie from another client", "http": response.status_code},\
        held, {"DET-09"}


def d_ledger(lab):
    with closing(lab.connect()) as connection, connection:
        # Rewrite the record of the V-09 escalation attempt the way an intruder would cover a trace.
        connection.execute("""UPDATE audit SET event = 'account.updated', outcome = 'allowed', detail = '{}'
                              WHERE seq = (SELECT COALESCE(MAX(seq), (SELECT MIN(seq) FROM audit))
                                           FROM audit WHERE event = 'privilege.tamper')""")
    with closing(lab.connect()) as connection:
        intact_before, _, broken = verify_chain(connection)
    client, _ = lab.sign_in("demo-admin", "D-03")
    response = client.post("/soc/ledger", data={"_csrf": lab.token(client, "/soc/ledger")})
    held = not intact_before and response.status_code == 303
    return {"request": "Rewrite the stored V-09 privilege.tamper event, then verify the chain", "first_broken_seq": broken,
            "http": response.status_code}, held, {"DET-10"}


def d_reauth(lab):
    client, _ = lab.sign_in("demo-analyst", "D-04")
    before = lab.query("SELECT password_hash FROM users WHERE username = 'demo-analyst'")[0]["password_hash"]
    token = lab.token(client, "/account")
    statuses = []
    for guess in range(6):
        statuses.append(client.post("/account/password", data={
            "_csrf": token, "current_password": f"stolen-session-guess-{guess}",
            "new_password": "attacker chosen passphrase 2026", "new_password_confirm": "attacker chosen passphrase 2026",
        }).status_code)
    after = client.get("/account")
    ended = after.status_code == 302 and "/login" in after.headers.get("Location", "")
    unchanged = lab.query("SELECT password_hash FROM users WHERE username = 'demo-analyst'")[0]["password_hash"] == before
    return {"request": "Six wrong current passwords to /account/password from one signed-in session",
            "http": statuses, "session_ended": ended, "password_unchanged": unchanged}, ended and unchanged, {"DET-12"}


DEFENCES = (("D-01", "Second-factor guessing", d_mfa), ("D-02", "Revoked session replay", d_replay),
            ("D-03", "Audit ledger tampering", d_ledger),
            ("D-04", "Re-authentication guessing with a stolen session", d_reauth))


# ------------------------------------------------------------------ run and seal

def _commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                              timeout=5, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _export(lab, path):
    from .audit import ecs
    rows = lab.query("SELECT * FROM audit ORDER BY seq")
    path.write_text("".join(json.dumps(ecs(row), separators=(",", ":")) + "\n" for row in rows), encoding="utf-8")
    with closing(lab.connect()) as connection:
        intact, _, broken = verify_chain(connection)
    last = rows[-1] if rows else None
    return {"events": len(rows), "intact": intact, "first_broken_seq": broken,
            "head_seq": last["seq"] if last else 0, "head_hash": last["hash"] if last else None}


def _replaceable(output):
    """True when ``output`` is absent, empty, or holds nothing but an earlier purple-run bundle."""
    if not output.exists():
        return True
    if output.is_symlink() or not output.is_dir():
        return False
    entries = list(output.iterdir())
    if not entries:
        return True
    try:
        manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        if manifest["generator"] != GENERATOR:
            return False
        sealed = {item["file"] for item in manifest["files"]} | {"manifest.json"}
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return all(entry.is_file() and entry.name in sealed for entry in entries)


def run(output):
    output = Path(output)
    if not _replaceable(output):
        raise ValueError(f"{output} holds files that are not a purple-run bundle; choose a new or empty directory.")
    started = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory(prefix="masar-purple-", ignore_cleanup_errors=True) as temporary:
        root = Path(temporary)
        labs = {edition: Lab(edition, root) for edition in (RANGE, HARDENED)}
        scenarios = []
        for code, attack in ATTACKS.items():
            weakness = BY_CODE[code]
            row = {"code": code, "title": weakness.title, "wstg": weakness.wstg, "cwe": weakness.cwe,
                   "owasp": weakness.owasp, "control": weakness.hardened_control}
            for edition, lab in labs.items():
                seq = lab.mark()
                observed, exploited = attack(lab)
                touched = _rules_touched(lab, seq)
                observed.update(exploited=exploited, incidents=touched,
                                objective_recorded=code in lab.objectives_since(seq))
                row[edition] = observed
            rules = {item["rule"] for item in row[HARDENED]["incidents"]}
            row["expected_rules"] = sorted(EXPECTED[code])
            row["detected_rules"] = sorted(rules & EXPECTED[code])
            row["verdict"] = ("pass" if row[RANGE]["exploited"] and row[RANGE]["objective_recorded"]
                              and not row[HARDENED]["exploited"] and EXPECTED[code] <= rules else "fail")
            scenarios.append(row)
        defences = []
        for code, title, check in DEFENCES:
            lab = labs[HARDENED]
            seq = lab.mark()
            observed, held, expected = check(lab)
            touched = _rules_touched(lab, seq)
            rules = {item["rule"] for item in touched}
            defences.append({"code": code, "title": title, **observed, "incidents": touched,
                             "expected_rules": sorted(expected),
                             "verdict": "pass" if held and expected <= rules else "fail"})
        staging = root / "bundle"
        staging.mkdir()
        ledgers = {edition: _export(lab, staging / f"ledger-{edition}.ecs.jsonl") for edition, lab in labs.items()}
        # The tampered hardened ledger is expected to be broken: that is scenario D-03's proof.
        incidents = labs[HARDENED].query(
            "SELECT id, rule, title, severity, technique, group_key, hits, state, opened FROM incidents ORDER BY id")
        (staging / "incidents-hardened.json").write_text(
            json.dumps([dict(row) for row in incidents], indent=2), encoding="utf-8")
        total = len(scenarios)
        summary = {
            "total": total,
            "range_exploited": sum(row[RANGE]["exploited"] for row in scenarios),
            "hardened_blocked": sum(not row[HARDENED]["exploited"] for row in scenarios),
            "hardened_detected": sum(set(row["expected_rules"]) <= set(row["detected_rules"]) for row in scenarios),
            "defences_total": len(defences),
            "defences_held": sum(row["verdict"] == "pass" for row in defences),
        }
        summary["passed"] = all(row["verdict"] == "pass" for row in scenarios + defences)
        report = {
            "version": 2, "tool": "MASAR Sentinel purple run", "sentinel": __version__, "commit": _commit(),
            "started": started.isoformat(timespec="seconds"),
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "method": "OWASP WSTG 4.2 test cases, executed in-process against disposable SQLite laboratories",
            "summary": summary, "scenarios": scenarios, "defences": defences, "ledgers": ledgers,
            "rules": {rule_id: {"title": rule.title, "technique": rule.technique, "tactic": rule.tactic,
                                "severity": rule.severity} for rule_id, rule in BY_ID.items()},
        }
        (staging / "purple-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (staging / "purple-report.md").write_text(markdown(report), encoding="utf-8")
        _seal(staging)
        if output.exists():
            shutil.rmtree(output)
        shutil.copytree(staging, output)
    return report


def _seal(directory):
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    files = sorted(path for path in directory.iterdir() if path.name != "manifest.json")
    entries = [{"id": f"EV-{index:02d}", "file": path.name, "timestamp": stamp,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for index, path in enumerate(files, 1)]
    manifest = {"version": 2, "algorithm": "SHA-256", "generator": GENERATOR, "files": entries}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def markdown(report):
    summary = report["summary"]
    lines = [
        "# Purple run report", "",
        f"Sentinel {report['sentinel']} · commit `{report['commit'][:12]}` · {report['finished']}", "",
        f"- Training range exploited: **{summary['range_exploited']}/{summary['total']}**",
        f"- Hardened edition blocked: **{summary['hardened_blocked']}/{summary['total']}**",
        f"- Hardened edition detected: **{summary['hardened_detected']}/{summary['total']}**",
        f"- Controls never weakened held: **{summary['defences_held']}/{summary['defences_total']}**",
        f"- Overall: **{'PASS' if summary['passed'] else 'FAIL'}**", "",
        "| Code | Weakness | WSTG | Range | Hardened | Incident rules | Verdict |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in report["scenarios"]:
        lines.append(
            f"| {row['code']} | {row['title']} | {row['wstg']} | "
            f"{'exploited' if row['range']['exploited'] else 'not exploited'} | "
            f"{'blocked' if not row['hardened']['exploited'] else 'EXPLOITED'} | "
            f"{', '.join(row['detected_rules']) or 'none'} | {row['verdict'].upper()} |")
    lines += ["", "| Code | Control never weakened | Rules | Verdict |", "|---|---|---|---|"]
    for row in report["defences"]:
        rules = sorted({item["rule"] for item in row["incidents"]} & set(row["expected_rules"]))
        lines.append(f"| {row['code']} | {row['title']} | {', '.join(rules) or 'none'} | {row['verdict'].upper()} |")
    lines += ["", "## Ledger heads", ""]
    for edition, ledger in report["ledgers"].items():
        lines.append(f"- {edition}: {ledger['events']} events, head `{ledger['head_hash']}`, "
                     f"chain {'intact' if ledger['intact'] else 'broken at ' + str(ledger['first_broken_seq'])}")
    lines += ["", "The hardened ledger is broken on purpose by scenario D-03, which rewrites the stored record "
              "of the V-09 escalation attempt to prove that tampering is detected.", ""]
    return "\n".join(lines)
