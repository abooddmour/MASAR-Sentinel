<p align="center"><img src="docs/media/twin-range.svg" alt="MASAR Sentinel: a training range exploited 10 of 10 times and a hardened edition that blocked and detected all 10" width="100%"></p>

[![CI](https://github.com/abooddmour/MASAR-Sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abooddmour/MASAR-Sentinel/actions/workflows/ci.yml)
[![Release 2.3.1](https://img.shields.io/badge/release-2.3.1-d4a24c)](CHANGELOG.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/abooddmour/MASAR-Sentinel/badge)](https://scorecard.dev/viewer/?uri=github.com/abooddmour/MASAR-Sentinel)
![Python 3.12 and 3.13](https://img.shields.io/badge/Python-3.12%20%7C%203.13-24445B)
![Flask 3.1](https://img.shields.io/badge/Flask-3.1-24445B)
[![All rights reserved](https://img.shields.io/badge/licence-all%20rights%20reserved-24445B)](LICENSE)

MASAR Sentinel is a small records and incident console that I built as my final project for the MASAR cybersecurity programme. It answers one question with evidence instead of claims: **when an attack is attempted against a web application, does the defence stop it, and does someone find out?**

To answer it, the same Flask application is built as two editions from one codebase:

- **The training range** switches ten controls off on purpose, one per OWASP weakness, and only listens on loopback. It is the target for practice and for the penetration test report.
- **The hardened edition** keeps every control on. Each refused request is written to a hash-chained audit ledger, twelve detection rules mapped to MITRE ATT&CK read that ledger, and an incident opens for an administrator to work.

An automated **purple run** fires the same ten attacks at both editions, probes four controls that are never weakened, and seals the result in a SHA-256 manifest that the console verifies before it shows anything.

<p align="center"><img src="docs/media/walkthrough.gif" alt="Walkthrough in five real screenshots: the range objectives reached, the same attacks blocked in the hardened edition, the hash-chained ledger, the incident queue and one incident with its benign causes and blind spot" width="100%"></p>

[Architecture](docs/ARCHITECTURE.md) &nbsp;|&nbsp; [Threat model](docs/THREAT-MODEL.md) &nbsp;|&nbsp; [Detections](docs/DETECTIONS.md) &nbsp;|&nbsp; [Runbook](docs/RUNBOOK.md) &nbsp;|&nbsp; [Penetration test report](reports/PENTEST-REPORT.md) &nbsp;|&nbsp; [Methodology](docs/METHODOLOGY.md) &nbsp;|&nbsp; [ASVS 5.0 coverage](docs/ASVS-COVERAGE.md) &nbsp;|&nbsp; [Deployment](docs/DEPLOYMENT.md) &nbsp;|&nbsp; [الدليل بالعربي](docs/ar/README.md)

## Where to look first

| If you are | Start here | What it proves |
|---|---|---|
| Hiring for security | [The latest purple run](#latest-purple-run) and the [walkthrough](docs/media/walkthrough.gif) | The same attacks succeed on one twin and are refused and detected on the other |
| A penetration tester | [Penetration test report](reports/PENTEST-REPORT.md) and [`evidence/http-walkthrough`](evidence/http-walkthrough) | Ten findings with root cause, raw HTTP proof and a retest, plus the 2.2.0 review |
| A SOC or detection engineer | [`detections/README.md`](detections/README.md), [Runbook](docs/RUNBOOK.md) and the [fixtures](tests/fixtures/detections.json) | Twelve rules as Sigma and Wazuh, each with benign look-alikes, false positives and a stated blind spot |
| A developer or reviewer | [Threat model](docs/THREAT-MODEL.md), [ASVS 5.0 coverage](docs/ASVS-COVERAGE.md) and [`tests/`](tests) | Every control is a `weak("V-xx")` gate you can read line for line, and a test covers it |

## Why two editions

Most practice targets stop at the attack, and most detection labs watch an application someone else wrote. Sentinel closes the loop on one codebase, so every claim below is checked by a test or by the sealed evidence rather than by a screenshot.

| | Vulnerable practice apps | Detection labs | MASAR Sentinel |
|---|---|---|---|
| The weakness can be exploited | Yes | Sometimes | Yes, ten of them, in the range |
| The fix is in the same code, line for line | Some show a secure level | No | Yes, behind `weak("V-xx")` gates |
| The blocked attempt becomes an incident | No | Yes | Yes, twelve rules mapped to ATT&CK |
| The detection content ships as Sigma and Wazuh | No | Sometimes | Yes, generated from the engine and tested byte for byte |
| The result is sealed and re-checked on every push | No | No | Yes, SHA-256 manifest verified in CI |

## Latest purple run

The committed bundle is in [`evidence/purple-run`](evidence/purple-run). The `purple-run` CI job attacks both editions again on every push to `main` and every pull request, uploads the fresh bundle as an artifact, and checks the committed one file by file with `flask --app sentinel verify-evidence`.

| | Result |
|---|---|
| Training range exploited | **10 / 10** |
| Hardened edition blocked | **10 / 10** |
| Hardened edition detected | **10 / 10** |
| Controls never weakened that held | **4 / 4** |

| Code | Weakness in the range | OWASP 2025 | Control in the hardened edition | Detection |
|---|---|---|---|---|
| V-01 | SQL injection in record search | A05 Injection | Bound parameters, literal substring match | DET-06 |
| V-02 | Insecure direct object reference | A01 Broken Access Control | Server-side ownership check | DET-01, DET-05 |
| V-03 | Stored cross-site scripting | A05 Injection | Context-aware escaping, script-free CSP | DET-06 |
| V-04 | Cross-site request forgery | A01 Broken Access Control | Per-session token, constant-time compare | DET-02 |
| V-05 | Unlimited password guessing | A07 Authentication Failures | Per-account and per-address budget | DET-03 |
| V-06 | Username enumeration | A07 Authentication Failures | Uniform failure and dummy hash | DET-04 |
| V-07 | Open redirect after sign-in | A01 Broken Access Control | Same-origin relative path allow-list | DET-11 |
| V-08 | Path traversal in the document library | A01 Broken Access Control | Exact-name allow-list | DET-06 |
| V-09 | Mass assignment of the role field | A01 Broken Access Control | Explicit field allow-list | DET-08 |
| V-10 | Verbose database errors | A10 Mishandling of Exceptional Conditions | Generic error with a request ID | DET-06 |

| Code | Control that is never weakened | Detection |
|---|---|---|
| D-01 | Guessing the second factor revokes the pending sign-in | DET-07 |
| D-02 | A signed-out session token is refused when replayed | DET-09 |
| D-03 | Editing a stored audit event breaks the hash chain | DET-10 |
| D-04 | A stolen session cannot guess the password to change it | DET-12 |

## The console

<table>
<tr>
<td width="50%"><img src="docs/media/screens/hardened-dashboard.png" alt="Hardened edition overview with open incidents by severity, the triage queue and ATT&CK coverage tiles"></td>
<td width="50%"><img src="docs/media/screens/range-range.png" alt="Training range briefing with the ten objectives and the time each was reached"></td>
</tr>
<tr>
<td><b>Overview.</b> Incidents by severity, the triage queue, ATT&amp;CK coverage and the live ledger rail in the sidebar.</td>
<td><b>Training range.</b> The striped banner marks the vulnerable twin; each objective records when it was reached.</td>
</tr>
<tr>
<td><img src="docs/media/screens/hardened-incident.png" alt="Incident page for a privilege tampering attempt with ATT&CK mapping, triage form and surrounding events"></td>
<td><img src="docs/media/screens/hardened-assurance.png" alt="Purple run evidence page comparing both editions attack by attack"></td>
</tr>
<tr>
<td><b>Incident.</b> What happened, the ATT&amp;CK technique, the likely benign causes and the rule's blind spot, triage state and the events around it.</td>
<td><b>Assurance.</b> The sealed purple run, attack by attack, checked against its SHA-256 manifest before it is shown.</td>
</tr>
</table>

Real screenshots from headless Chromium, captured by `tools/capture_console.py`. CI captures the main console pages of both editions on each push to `main` and each pull request, and fails on any critical axe accessibility finding; the [Refresh screenshots](.github/workflows/screenshots.yml) workflow updates these images and the walkthrough from a fresh run.

## Testing evidence

| Evidence | What it shows |
|---|---|
| [`evidence/purple-run`](evidence/purple-run) | The sealed purple run: ten attacks and four defence probes against both editions, recorded against 2.3.1 |
| [`evidence/http-walkthrough`](evidence/http-walkthrough) | Every finding sent over real HTTP to both editions, with the raw requests and responses |
| [`evidence/tool-runs`](evidence/tool-runs) | sqlmap confirming V-01 in the range and finding nothing in the hardened edition (reproduce with `tools/sqlmap_evidence.py`); Bandit static analysis with a full triage |

## How it fits together

```mermaid
flowchart LR
    subgraph app["One codebase: create_app(edition)"]
        direction TB
        W["weak(code)<br/>gate per control"]
    end
    app -->|MASAR_EDITION=range| R["Training range<br/>127.0.0.1:8788<br/>10 controls switched off"]
    app -->|default| H["Hardened edition<br/>127.0.0.1:8787<br/>every control on"]
    P["Purple run<br/>same 10 attacks + 4 defence probes"] --> R
    P --> H
    R --> RE["range.objective events<br/>flags captured"]
    H --> HE["denied events<br/>DET rules open incidents"]
    RE --> S["Sealed bundle<br/>SHA-256 manifest"]
    HE --> S
```

Every weakened line of code sits behind `weak("V-xx")`, so the difference between the editions is a reviewable list rather than two forks. The range blueprint is not registered at all in the hardened edition, and the server refuses any Host header other than loopback.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant G as Request guards
    participant V as View
    participant L as Audit ledger
    participant D as Detection engine
    participant I as Incidents
    B->>G: POST /account with role=administrator
    G->>V: Host, CSRF and session checks pass
    V-->>B: 303, reserved field ignored
    V->>L: privilege.tamper (prev_hash + SHA-256)
    L->>D: evaluate the new event
    D->>I: DET-08 Critical, T1098
    I-->>B: the administrator works it in the console
```

## What is inside

- **Hash-chained audit ledger.** Each event stores the previous hash and a SHA-256 over its canonical fields. `verify-ledger` recomputes the chain and raises DET-10 on the first edited or removed event. Exports follow the Elastic Common Schema.
- **Detection engine.** Twelve rules of three kinds (single event, threshold, distinct values) run inside the same transaction as the event. Each rule carries its ATT&CK technique, its known false positives and what it cannot see, and 40 replayed fixtures (attacks, benign look-alikes and incomplete patterns) check every rule fires only when it should.
- **Detection as code.** `export-detections` renders the catalogue as [Sigma](detections/sigma) rules with correlations, [Wazuh](detections/wazuh) rules and an [ATT&CK Navigator layer](detections/attack-navigator-layer.json) that marks validated techniques and known gaps, with a [reference page](detections/README.md); a test fails if a shipped file differs from what the engine generates.
- **Second factor.** RFC 6238 one-time passwords written with the standard library, a replay guard, one-time recovery codes, and forced enrolment for administrators.
- **Sessions and requests.** scrypt password hashes, server-side revocable sessions with a 15-minute idle timeout, re-authentication with a per-session guessing budget before you change your own password or second factor, per-session CSRF tokens, a strict Content Security Policy with no inline script or style, and request size limits.
- **Incident console.** Severity bars, an ATT&CK tile matrix, incident states (New, Investigating, Resolved) with notes, the activity feed, the ledger with its live head, and an assurance page that shows the sealed evidence next to its verdict.
- **Evidence bundle.** The purple run writes a JSON and Markdown report, both ledgers in ECS, the hardened incidents and a manifest of SHA-256 digests. A bundle with one changed byte is withdrawn from the console.

## Run it

Python 3.12 or 3.13. Everything listens on 127.0.0.1 only and every account is synthetic.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock

flask --app sentinel seed-demo   # prints the synthetic passwords and the admin second factor once
flask --app sentinel serve       # hardened edition on http://127.0.0.1:8787
```

The training range keeps its own data directory and port:

```bash
MASAR_EDITION=range flask --app sentinel seed-demo
MASAR_EDITION=range flask --app sentinel serve   # http://127.0.0.1:8788, objectives at /range
```

On Windows PowerShell, set the edition with `$env:MASAR_EDITION = "range"` first.

| Command | What it does |
|---|---|
| `flask --app sentinel purple-run DIR` | Attacks both editions in throwaway sandboxes and seals the results in `DIR` |
| `flask --app sentinel verify-evidence DIR` | Checks every sealed file against its digest |
| `flask --app sentinel verify-ledger` | Recomputes the audit hash chain |
| `flask --app sentinel export-audit --ecs` | Writes the ledger as ECS JSON Lines |
| `flask --app sentinel export-detections` | Regenerates the Sigma, Wazuh and ATT&CK Navigator files in `detections/` |
| `flask --app sentinel add-user NAME` | Creates an account, asking for the passphrase without echo |

## Tests and CI

```bash
PYTHONPATH=. python -m unittest discover -s tests -t tests -v
```

The 58 tests cover the RFC 6238 test vectors, the ledger chain and its limits, every weakness in the range, every block and detection in the hardened edition, the platform guards, the purple run end to end and its output directory, and tampering with the evidence bundle. The [CI workflow](.github/workflows/ci.yml) runs it on Ubuntu and Windows with Python 3.12 and 3.13, runs the purple run, audits the locked dependencies, and captures screenshots of both editions with an axe accessibility scan. Every action is pinned to a commit SHA. Further jobs scan the whole history for secrets with gitleaks, run an OWASP ZAP baseline scan against a seeded hardened edition, and score the repository with OpenSSF Scorecard. Publishing a release attaches the source archive, a CycloneDX SBOM and SHA-256 sums, with signed build provenance.

## Repository map

```text
sentinel/            the application package (views, ledger, detection, TOTP, purple run)
  templates/         console pages
  static/            stylesheet, Atkinson Hyperlegible fonts (OFL)
detections/          Sigma, Wazuh and ATT&CK Navigator content generated from the engine's catalogue
evidence/purple-run/ the latest sealed purple-run bundle
reports/             penetration test report
docs/                architecture, threat model, detections, analyst runbook, deployment, Arabic guide
tests/               unittest suite and the replayed detection fixtures
tools/               console capture, the walkthrough GIF, the live HTTP walkthrough, sqlmap and ZAP helpers
```

## Known limitations

Sentinel is a single-node teaching system, and it says so. It listens on loopback only and has no TLS. Its ledger lives in one SQLite file, so anyone who can write that file can still change data: the chain proves an edit happened but cannot prevent it, and cutting the newest events leaves a valid shorter chain. The evidence seal is a SHA-256 digest, not a signature. The [threat model](docs/THREAT-MODEL.md#residual-risks) lists each residual risk with what would close it, and every rule names its blind spot in [`detections/README.md`](detections/README.md).

## Scope and safety

The training range is intentionally vulnerable. Run it only on your own machine, keep it on loopback, and never put real data in it. The project is for learning and assessment; see [SECURITY.md](SECURITY.md) for how to report a problem in the hardened edition.

## Copyright and ownership

Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved.

MASAR Sentinel is proprietary. I am its sole author and owner, and every commit in its history is under my name. Viewing the repository on GitHub grants no licence: using, copying, modifying, redistributing or building on any part of it needs my written permission, see [LICENSE](LICENSE). Authorship and the few third-party components, the two Atkinson Hyperlegible fonts under the SIL Open Font License, are listed in [NOTICE](NOTICE).
