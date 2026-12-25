# Architecture

MASAR Sentinel is one Flask package, `sentinel`, backed by a single SQLite file per edition. There is no JavaScript in the hardened edition and no outbound network call anywhere in the application.

## Package layout

| Module | Responsibility |
|---|---|
| `sentinel/__init__.py` | `create_app(config, edition)`: settings, secret key, database, request guards, error handlers, blueprints; refuses debug mode and Flask's built-in `run` command |
| `sentinel/config.py` | Defaults per edition and the catalogue of the ten range weaknesses (`WEAKNESSES`) |
| `sentinel/db.py` | Schema (version 3) and the per-request SQLite connection (`db()`, also a transaction context); upgrades a 2.0 data directory in place, under a write lock |
| `sentinel/security.py` | Sessions (absolute and idle expiry, revocation of other sessions), CSRF, loopback guard, input inspection, safe redirects, headers, `weak()` and `objective()` |
| `sentinel/audit.py` | Append-only ledger with hash chaining, `verify_chain`, ECS export |
| `sentinel/detection.py` | Rule catalogue (DET-01 to DET-12, each with known false positives and a blind spot) and the engine that turns events into incidents |
| `sentinel/rulegen.py` | Detection as code: renders the catalogue as Sigma, Wazuh, an ATT&CK Navigator layer (validated techniques and known gaps) and the rule reference `detections/README.md` |
| `sentinel/totp.py` | RFC 6238 codes, replay window, recovery codes |
| `sentinel/views/` | `auth` (sign-in, second factor, two-step enrolment, passphrase change), `workspace` (records, documents, account), `soc` (incidents, activity, ledger, detections, assurance), `admin` (accounts), `rangeview` (objectives, range only) |
| `sentinel/purple.py` | The attack playbook, the four defence probes (D-01 to D-04) and the sealed report |
| `sentinel/evidence.py` | Manifest reading, digest checks and strict report validation for the console |
| `sentinel/seed.py` | Synthetic accounts, records, documents and range flags |
| `sentinel/cli.py` | `seed-demo`, `serve`, `add-user`, `export-audit`, `verify-ledger`, `export-detections`, `purple-run`, `verify-evidence` |

## One codebase, two editions

```mermaid
flowchart TB
    C["create_app(edition)"] --> G{"edition"}
    G -->|hardened| H["all guards on<br/>inspect_request() on every request<br/>range blueprint not registered"]
    G -->|range| R["weak(V-xx) returns True for the ten codes<br/>objective() records range.objective<br/>/range blueprint registered"]
    H --> S[("instance/hardened/sentinel.sqlite3")]
    R --> T[("instance/range/sentinel.sqlite3")]
```

`weak(code)` returns `True` only when the application was built as the range and the code is one of the ten in `WEAKNESSES`. Every weakened branch is therefore searchable with one grep, and a reviewer can read the full difference between the editions without comparing two trees. Controls that are never weakened (the loopback guard, the second factor, session revocation, re-authentication before a credential change and the ledger) have no `weak()` branch at all.

`objective(code)` writes a `range.objective` event in the range so the purple run can prove an exploit happened from database ground truth rather than from response text alone.

## Request path

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as before_request
    participant V as View
    participant A as audit.record
    participant E as Detection engine
    B->>F: request
    F->>F: request ID, loopback check, Host allow-list
    F->>F: load session (digest lookup, expiry, idle timeout, stage)
    F->>F: POST after an idle timeout: redirect to sign-in
    F->>F: CSRF check on every POST
    F->>F: inspect_request() in the hardened edition
    F->>V: route
    V->>A: event, outcome, actor, client, detail
    A->>A: link prev_hash to the head, hash = SHA-256 over canonical fields
    A->>E: evaluate rules for this event
    E->>E: open or update an incident in the same transaction
    V-->>B: response with CSP and security headers
```

Recording the event and opening the incident happen in one SQLite transaction, so a crash cannot leave an event without its incident or the other way round.

## Data model

```mermaid
erDiagram
    users ||--o{ sessions : "signs in with"
    users ||--o{ recovery_codes : "holds"
    users ||--o{ records : "owns"
    users ||--o{ audit : "acts in"
    audit ||--o{ incidents : "opens"
    users {
        int id
        text username
        text password_hash "scrypt"
        text role "analyst or administrator"
        text mfa_secret
        int mfa_last_step "replay guard"
    }
    sessions {
        text digest "SHA-256 of the cookie token"
        text stage "mfa, active or revoked"
        int expires "absolute, 30 minutes"
        int last_seen "idle timeout, 15 minutes"
        text pending_mfa "setup key during enrolment"
    }
    audit {
        int seq
        text event
        text outcome
        text prev_hash
        text hash
    }
    incidents {
        text rule
        text severity
        text technique
        text state "New, Investigating, Resolved"
        int hits
    }
```

Session cookies carry a random token; only its SHA-256 digest is stored, so a copy of the database does not hand out live sessions. Recovery codes are stored the same way. Schema 3 added `last_seen` and `pending_mfa` to `sessions`; a data directory created by 2.0 gains both columns at the next start, under `BEGIN IMMEDIATE` so that two processes starting together cannot both add them, and the stored schema version is only ever raised. A data directory created by 1.x is refused.

## Credential changes

Both credential changes go through `_reauthenticate` in `sentinel/views/auth.py`. It opens `BEGIN IMMEDIATE`, counts the session's `auth.reauth_failed` events of the last 15 minutes, refuses at once when five are already recorded, and only then checks the password and records a failure. Parallel requests from one stolen cookie therefore queue on the lock and cannot buy more than five guesses. The fifth failure, or any attempt while the budget is spent, ends the session that sent it. DET-12 opens at the third failure.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant E as /account/security
    participant D as Database
    B->>E: GET
    E-->>B: step 1, current password only (no key exists yet)
    B->>E: POST step=password
    E->>D: re-authenticate under BEGIN IMMEDIATE
    E->>D: create setup key on this session row (pending_mfa)
    E-->>B: key and otpauth link, shown once
    B->>E: POST step=code
    E->>D: BEGIN IMMEDIATE, stop if a parallel request already enrolled
    E->>D: store factor, new recovery codes, clear pending keys
    E->>D: end every other session, fresh token for this browser
    E-->>B: recovery codes, shown once
```

A reload after step 1 does not show the key again, so anyone who copies the cookie later never sees it, and the token rotation at the end means a copied cookie stops working. The passphrase change at `POST /account/password` uses the same re-authentication, applies the account-creation policy to the new passphrase, ends every other session and rotates the token.

## Ledger

Each event's hash covers `prev_hash` and the canonical JSON of its own fields. `verify_chain` walks the table in sequence order and reports the first event whose stored hash or link does not match. Editing, deleting or reordering any event breaks the chain from that point. Removing the newest events leaves a shorter chain that is still internally valid; the threat model lists this as residual risk R-03 and the purple run records the head hash outside the database so it can be compared later. The ledger is tamper-evident, not tamper-proof: it shows that history changed, not who changed it, and there is no external checkpoint yet.

## Detection engine

Rules come in three kinds:

| Kind | Fires when | Example |
|---|---|---|
| single | one matching event | DET-08 privilege tampering |
| threshold | `threshold` matching events for the same group inside `window` seconds | DET-05 three access denials in two minutes |
| distinct | `threshold` different values of a field for the same group inside `window` | DET-04 four usernames from one client in five minutes |

A rule groups by actor or by client. Anonymous events fall back to the client key. When a rule fires again for the same group while its incident is still open, the engine raises the hit count instead of opening a duplicate. `sentinel/rulegen.py` renders the same catalogue as the Sigma, Wazuh and ATT&CK Navigator files in `detections/`, and a test fails if the committed files differ from its output. See [DETECTIONS.md](DETECTIONS.md) for the full catalogue and the exports.

## Purple run

`purple.run(output)` builds two disposable laboratories in a temporary directory, seeds each with the same synthetic data plus random `MASAR{V-xx:...}` flags, and drives them through Flask test clients. Each scenario uses its own test client, and its events are found in the ledger by the sequence numbers it added. A weakness counts as exploited only when its flag or its `range.objective` event is present; a hardened block counts as detected only when the expected rule has an incident. V-09 runs last because it promotes the analyst account, which would change the outcome of the other scenarios.

The output directory holds `purple-report.json`, `purple-report.md`, `ledger-range.ecs.jsonl`, `ledger-hardened.ecs.jsonl`, `incidents-hardened.json` and `manifest.json` with the SHA-256 of each file and a seal over the manifest. The assurance page and `verify-evidence` refuse the bundle if any digest differs or the report does not match the expected schema.

## Build and release

CI (`.github/workflows/ci.yml`) runs on pushes to `main` and on pull requests. Every action is pinned to a full commit SHA, with the version in a comment.

| Job | What it checks |
|---|---|
| `test` | The suite on Ubuntu and Windows with Python 3.12 and 3.13, installed from the hashed lock |
| `purple-run` | A fresh purple run, then `verify-evidence` on the fresh bundle and on the committed one |
| `supply-chain` | `pip-audit` of the locked dependencies |
| `console` | Screenshots of both editions and an axe-core accessibility scan |
| `secrets` | gitleaks over every commit; `.gitleaks.toml` allow-lists `evidence/`, which holds synthetic laboratory output only |
| `zap-baseline` | A passive ZAP baseline scan of a seeded hardened edition served on loopback; `tools/zap_summary.py` writes the alert table to the job summary. The training range is never scanned |

`scorecard.yml` runs the OpenSSF Scorecard weekly and on pushes to `main`. `release.yml` runs when a release is published: it builds a source archive with `git archive`, a CycloneDX SBOM of `requirements.lock` and a `SHA256SUMS` file, signs a build provenance attestation over them and attaches all of them to the release. A downloaded file can be checked with:

```bash
gh attestation verify masar-sentinel-<tag>.tar.gz --repo abooddmour/MASAR-Sentinel
```
