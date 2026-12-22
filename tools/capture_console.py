# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Capture console screenshots and an accessibility report for both editions.

Used by the continuous integration workflow. It seeds a disposable laboratory per edition,
replays the purple-run attacks so the console has real incidents to show, serves the edition
on loopback, signs in as the synthetic administrator and photographs each page.

    python tools/capture_console.py OUTPUT_DIR --axe node_modules/axe-core/axe.min.js
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sentinel import totp  # noqa: E402
from sentinel.config import HARDENED, RANGE  # noqa: E402
from sentinel.purple import ATTACKS, Lab, d_mfa, d_replay  # noqa: E402

PAGES = {
    HARDENED: ["/", "/records", "/records/new", "/documents", "/soc/incidents", "/soc/activity", "/soc/ledger",
               "/soc/detections", "/assurance", "/account", "/account/security", "/admin/users", "/no-such-page"],
    RANGE: ["/", "/records", "/range/", "/soc/incidents", "/soc/ledger", "/assurance"],
}
PORTS = {HARDENED: 8797, RANGE: 8798}


def prepare(edition, root):
    """Seed the laboratory and replay every attack, so the console shows real incidents and objectives.

    The hardened edition also receives the second-factor and session-replay probes. The ledger
    tampering probe is left out on purpose: it would show a broken chain on every page.
    """
    lab = Lab(edition, root)
    for attack in ATTACKS.values():
        attack(lab)
    if edition == HARDENED:
        d_mfa(lab)
        d_replay(lab)
    return lab


def wait_for(port, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"The server on port {port} did not start.")


def fresh_code(lab):
    """Wait until the authenticator moves past the last step the laboratory already used."""
    with closing(lab.connect()) as connection:
        row = connection.execute("SELECT mfa_last_step FROM users WHERE username='demo-admin'").fetchone()
    last = row[0] if row and row[0] is not None else -1
    while totp.current_step() <= last:
        time.sleep(1)
    return totp.code_at(lab.seed["mfa_secret"], totp.current_step())


def axe_scan(page, axe_source):
    page.add_script_tag(content=axe_source)
    return page.evaluate(
        "async () => { const r = await axe.run(document, {resultTypes: ['violations']});"
        " return r.violations.map(v => ({id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.length, targets: v.nodes.map(n => n.target.join(' ') + ' :: ' + n.failureSummary)})); }")


def slug(path):
    return path.strip("/").replace("/", "-") or "dashboard"


def capture(edition, root, output, axe_source, playwright):
    lab = prepare(edition, root)
    if edition == HARDENED:
        time.sleep(lab.app.config["LOGIN_WINDOW"] + 1)  # let the sign-in budgets the attacks spent recover
    env = dict(os.environ, MASAR_EDITION=edition, MASAR_DATA_DIR=str(lab.root),
               MASAR_EVIDENCE_DIR=str(ROOT / "evidence" / "purple-run"), FLASK_APP="sentinel")
    port = PORTS[edition]
    server = subprocess.Popen([sys.executable, "-m", "flask", "--app", "sentinel", "serve", "--port", str(port)],
                              env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    findings = {}
    try:
        wait_for(port)
        base = f"http://127.0.0.1:{port}"
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True,
                                      color_scheme="dark", reduced_motion="reduce")
        page = context.new_page()
        page.goto(f"{base}/login")
        page.screenshot(path=output / f"{edition}-login.png", full_page=True)
        if axe_source:
            findings["/login"] = axe_scan(page, axe_source)
        page.fill("input[name=username]", "demo-admin")
        page.fill("input[name=password]", lab.passwords["demo-admin"])
        page.click("button[type=submit]")
        if page.url.endswith("/login/verify"):
            page.screenshot(path=output / f"{edition}-login-verify.png", full_page=True)
            page.fill("input[name=code]", fresh_code(lab))
            page.click("button[type=submit]")
        for path in PAGES[edition]:
            page.goto(base + path)
            page.screenshot(path=output / f"{edition}-{slug(path)}.png", full_page=True)
            if axe_source:
                findings[path] = axe_scan(page, axe_source)
        page.goto(f"{base}/soc/incidents")
        link = page.locator("a[href^='/soc/incidents/']").first
        if link.count():
            link.click()
            page.screenshot(path=output / f"{edition}-incident.png", full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(base + "/")
        page.screenshot(path=output / f"{edition}-mobile.png", full_page=True)
        browser.close()
    finally:
        server.terminate()
        server.wait(timeout=10)
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("--axe", type=Path, help="Path to axe.min.js for the accessibility scan.")
    parser.add_argument("--fail-on", default="critical", help="Comma-separated impacts that fail the run.")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    axe_source = args.axe.read_text(encoding="utf-8") if args.axe else None

    from playwright.sync_api import sync_playwright

    report = {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch, sync_playwright() as playwright:
        for edition in (HARDENED, RANGE):
            report[edition] = capture(edition, Path(scratch), args.output, axe_source, playwright)

    blocking = set(args.fail_on.split(","))
    failures = []
    for edition, pages in report.items():
        for path, violations in pages.items():
            for item in violations:
                line = f"{edition} {path}: {item['impact']} {item['id']} ({item['nodes']}) {item['help']}"
                print(line)
                if item["impact"] in blocking:
                    failures.append(line)
    (args.output / "accessibility.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Screenshots and accessibility report written to {args.output}")
    if failures:
        sys.exit(f"{len(failures)} blocking accessibility findings.")


if __name__ == "__main__":
    main()
