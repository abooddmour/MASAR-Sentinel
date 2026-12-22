# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Run sqlmap against the record search of both editions and keep the logs as evidence.

Each edition is seeded in a disposable directory, served with ``flask serve`` on loopback, and
signed in as the synthetic analyst over real HTTP. sqlmap then tests ``GET /records?q=`` with the
same options against both. sqlmap is used to confirm the injection point; reading data is
proven by the purple run, because the search box keeps only 100 characters, which is shorter than
sqlmap's blind extraction payloads. Every log starts with the exact command; the session cookie is
replaced by a placeholder because it is worthless once the throwaway laboratory is deleted.

    python tools/sqlmap_evidence.py evidence/tool-runs --sqlmap sqlmap
"""

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from capture_console import wait_for  # noqa: E402
from http_walkthrough import Session  # noqa: E402
from sentinel.config import HARDENED, RANGE  # noqa: E402
from sentinel.purple import Lab  # noqa: E402

PORTS = {HARDENED: 8817, RANGE: 8818}
OPTIONS = ["-p", "q", "--batch", "--flush-session", "--disable-coloring", "--dbms=SQLite", "--level=2", "--risk=1",
           "--technique=BT"]


def run(edition, scratch, output, sqlmap):
    lab = Lab(edition, scratch)
    env = dict(os.environ, MASAR_EDITION=edition, MASAR_DATA_DIR=str(lab.root), FLASK_APP="sentinel",
               MASAR_EVIDENCE_DIR=str(ROOT / "evidence" / "purple-run"))
    port = PORTS[edition]
    server = subprocess.Popen([sys.executable, "-m", "flask", "--app", "sentinel", "serve", "--port", str(port)],
                              env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(port)
        browser = Session(port, [], "sqlmap-evidence")
        browser.sign_in(lab, "demo-analyst")
        cookie = "; ".join(f"{name}={value}" for name, value in browser.cookies.items())
        url = f"http://127.0.0.1:{port}/records?q=test"
        workdir = Path(scratch) / f"sqlmap-{edition}"
        command = [*shlex.split(sqlmap), "-u", url, f"--cookie={cookie}", f"--output-dir={workdir}", *OPTIONS]
        shown = [part.replace(cookie, "masar_" + edition + "=<session cookie>").replace(str(workdir), "<output>")
                 for part in command]
        shown[0] = "sqlmap"
        started = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
        result = subprocess.run(command, capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL)
        incidents = lab.query("SELECT rule, COUNT(*) AS n, SUM(hits) AS hits FROM incidents GROUP BY rule")
    finally:
        server.terminate()
        server.wait(timeout=10)
    log = result.stdout.replace(str(workdir), "<output>").replace(cookie, "<session cookie>")
    header = [f"# sqlmap against the {edition} edition, {started}",
              f"# Target: MASAR Sentinel {edition}, served by `flask --app sentinel serve --port {port}`,"
              " signed in as demo-analyst",
              f"# Command: {shlex.join(shown)}",
              "# Incidents the edition opened during the run: "
              + (", ".join(f"{row['rule']} ({row['hits']} hits)" for row in incidents) or "none"),
              ""]
    (output / f"sqlmap-{edition}.txt").write_text("\n".join(header) + log, encoding="utf-8")
    return "identified the following injection point" in log


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("--sqlmap", default="sqlmap", help="Command that starts sqlmap.")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    found = {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        for edition in (RANGE, HARDENED):
            found[edition] = run(edition, Path(scratch) / edition, args.output, args.sqlmap)
            time.sleep(1)
    print(f"Injection found: range={found[RANGE]}, hardened={found[HARDENED]}")
    if not found[RANGE] or found[HARDENED]:
        sys.exit("Unexpected result: the range must be injectable and the hardened edition must not be.")


if __name__ == "__main__":
    main()
