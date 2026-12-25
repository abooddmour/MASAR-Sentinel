# Threat model

This model covers the **hardened edition**. The training range is vulnerable by design; its threats are the ten weaknesses in [the penetration test report](../reports/PENTEST-REPORT.md) and it is kept safe by scope (loopback only, synthetic data only), not by its controls.

## System and trust boundaries

```mermaid
flowchart LR
    subgraph host["Analyst's own machine"]
        B["Browser"]
        subgraph app["Flask process on 127.0.0.1"]
            G["Request guards"]
            V["Views"]
            L["Ledger and detection"]
        end
        DB[("SQLite file<br/>instance/edition/")]
        K["session.key<br/>mode 0600"]
        EV["evidence/purple-run"]
    end
    B -- "TB1: HTTP over loopback" --> G
    G --> V --> L --> DB
    app -. "TB2: file system" .- DB
    app -. reads .- K
    app -. "TB3: verifies before showing" .- EV
```

| Boundary | What crosses it | Main control |
|---|---|---|
| TB1 browser to application | Every request, cookies, form fields | Loopback guard, Host allow-list, sessions, CSRF, CSP, input inspection |
| TB2 application to its files | Database and session key | File permissions of the local account; the ledger detects edits it cannot prevent |
| TB3 evidence bundle to console | Files written by the purple run or copied in | SHA-256 manifest and strict schema validation before anything is rendered |

## Assets

| Asset | Why it matters |
|---|---|
| Records and documents | Analysts may only see their own; administrators see all |
| Accounts, password hashes, second-factor secrets | Taking an administrator account gives full control |
| Sessions | A stolen live session is an account takeover |
| Audit ledger | It is the only record of what happened; detection and incidents depend on it |
| Incidents and notes | The analyst's work product |
| Evidence bundle | The claim that the controls work |

## Threats by STRIDE

| ID | STRIDE | Threat | Control in the hardened edition | Verified by |
|---|---|---|---|---|
| T-01 | Spoofing | Password guessing or spraying | scrypt hashes, per-account and per-address budget in a 60 second window, uniform failure response with a dummy hash | V-05, V-06, DET-03, DET-04 |
| T-01b | Spoofing | Guessing the second factor after a stolen password | Five wrong codes revoke the pending session; ten wrong codes per account in 15 minutes lock the second factor across all sessions; ASCII-only code check | D-01, DET-07, DET-03 |
| T-02 | Spoofing | Guessing the second factor | Pending session revoked after repeated wrong codes, replay guard on the TOTP step | D-01, DET-07 |
| T-03 | Spoofing | Replaying a session token after sign-out | Server-side session table, revocation on sign-out, digest-only storage | D-02, DET-09 |
| T-03b | Spoofing | Abusing a stolen live session to take the account over for good | Passphrase change and second-factor enrolment need the current password. Each session's failures are counted, checked and recorded under one write lock (`BEGIN IMMEDIATE`), so parallel requests cannot buy more than five guesses per session in 15 minutes; the fifth ends the session. Enrolment has two steps: the setup key is created and shown once, only after the current password is confirmed, and is kept on the server-side session row, never in the cookie. A successful change or enrolment ends every other session of the account and gives this browser a fresh token, so a copied cookie stops working. Sessions end after 15 minutes unused and 30 minutes at most | D-04, DET-12; edition tests (`test_repeated_wrong_current_passwords_end_the_session`, `test_parallel_guesses_cannot_exceed_the_reauthentication_budget`, `test_password_change_needs_the_current_password_and_ends_other_sessions`, `test_administrator_must_enrol_a_second_factor`, `test_idle_session_ends`); a replay of a revoked session opens DET-09 |
| T-04 | Tampering | Cross-site request forgery | Per-session token on every POST, constant-time comparison, SameSite=Strict | V-04, DET-02 |
| T-05 | Tampering | Mass assignment to raise one's own role | Explicit field allow-list on profile updates; the attempt is recorded as `privilege.tamper` even when the rest of the form is invalid | V-09, DET-08 |
| T-06 | Tampering | Editing or deleting audit events | Hash chain with `verify-ledger`, DET-10; tamper-evident, not tamper-proof (R-01, R-03) | D-03 |
| T-07 | Tampering | SQL injection | Bound parameters only, literal substring matching with `instr`, sort keys from an allow-list | V-01, V-10, DET-06 |
| T-08 | Tampering | Stored script injection | Jinja autoescape, CSP without inline script or style | V-03, DET-06 |
| T-09 | Repudiation | A user denies an action | Every decision is a ledger event with request ID, actor and client | Ledger tests |
| T-10 | Information disclosure | Reading another user's record | Ownership check on the server for every object | V-02, DET-01, DET-05 |
| T-11 | Information disclosure | Path traversal in documents | Documents opened by exact name from an allow-list, never by path | V-08, DET-06 |
| T-12 | Information disclosure | Verbose errors | Generic error page with only a request ID | V-10 |
| T-13 | Information disclosure | Open redirect used for phishing | `next` accepts same-origin relative paths only | V-07, DET-11 |
| T-14 | Denial of service | Large bodies or many forms | `MAX_CONTENT_LENGTH` and `MAX_FORM_MEMORY_SIZE` at 16 KiB | Platform tests |
| T-15 | Elevation of privilege | An analyst opening administrator pages | Role check on every operations route | Platform tests |
| T-16 | Elevation of privilege | Reaching the range from the hardened build | Range blueprint not registered, `weak()` always false | Edition tests |
| T-17 | Spoofing | A remote host reaching the server | Bound to 127.0.0.1, remote address and Host header both checked | Platform tests |
| T-17b | Elevation of privilege | Running code through the interactive Werkzeug debugger, which sits outside every request guard | `create_app` refuses debug mode and refuses to load under Flask's built-in `run` command, which can bind any interface and load the debugger with `--debugger` even when debug mode is off. `flask --app sentinel serve` is the one way to serve: 127.0.0.1 only, without the debugger or the reloader | `test_debug_mode_is_refused`, `test_flask_run_is_refused` |
| T-17c | Information disclosure | A new passphrase's shape leaking into the ledger through the injection tripwire | All five password fields, the anti-forgery token and the one-time code are excluded from `inspect_request()` | `test_new_passphrases_are_not_inspected_for_payloads` |
| T-18 | Tampering | A forged evidence bundle shown as genuine | Digest check of every file and schema validation | Evidence tests |
| T-19 | Tampering | A compromised dependency, build step or leaked secret in the repository | Hashed dependency lock; every GitHub Action pinned to a commit SHA; pip-audit, gitleaks over the full history and a ZAP baseline of the hardened edition in CI; OpenSSF Scorecard weekly; release files carry a CycloneDX SBOM, SHA-256 checksums and a build provenance attestation | CI jobs `supply-chain`, `secrets`, `zap-baseline`; workflows `scorecard.yml` and `release.yml` |

## Residual risks

These are known and accepted for a single-user loopback tool. Each one says what would close it.

| ID | Risk | Why it remains | What would close it |
|---|---|---|---|
| R-01 | Anyone who can write the SQLite file can change data directly | The ledger detects edits but cannot stop a local administrator of the machine | Ship events to an append-only store outside the host, for example a SIEM |
| R-02 | Second-factor secrets are stored in plain text in the database | The server needs the secret to compute codes; there is no key store on a local tool | Encrypt the column with a key held outside the database, or move to WebAuthn |
| R-03 | Removing the newest ledger events (tail truncation) leaves a valid shorter chain | A chain proves order and integrity of what remains, not completeness | Anchor the head hash outside the database at intervals; the purple run already records it in the report |
| R-04 | The evidence seal is a plain SHA-256, not a signature | It proves integrity against a seal value you already trust, not who produced the bundle | Sign the manifest (for example with Sigstore or minisign) and publish the public key |
| R-05 | Sign-in budgets live in the database of one process | Enough for loopback use | A shared rate limiter if the application ever served more than one host |
| R-06 | No TLS | Traffic never leaves the machine | Put TLS in front before any non-loopback deployment, which the project does not support |
| R-07 | One SQLite file on one node | Sessions, budgets, the ledger and incidents share one local database; there is no replication | Move to a server database with its own access control if the application ever had more than one node |

## Accepted limitations from the 2.1.0 review

The differential security review of 2.1.0 (22/12/2026) raised twelve findings, F-01 to F-12. Ten are fixed in 2.2.0 (see section 9 of the [penetration test report](../reports/PENTEST-REPORT.md)). Two are accepted:

| ID | Limitation | Why it is accepted | What would change it |
|---|---|---|---|
| F-08 | In 2.1.0 the re-authentication budget counted per account, so a second session could spend it and sign the real user out on their next typo. In 2.2.0 the budget counts per session | A thief holding several stolen sessions gets five guesses in each. Every one of those sessions had to be stolen first, and DET-12 counts failures per account and opens at three | A step-up that does not depend on a guessable secret, such as WebAuthn |
| F-11 | The idle timeout stops only an idle thief. A stolen session that keeps sending requests stays alive until the 30-minute absolute limit. `last_seen` is written at most once a minute, so a session can end up to 59 seconds early, and requests for static files also count as use. A token ended by the idle timeout is ended through its expiry time, so presenting it again is ignored and never reaches DET-09 | The absolute limit bounds the exposure; writing `last_seen` on every request would turn reading pages into constant writes | Record a replay of an idle-expired token as `session.replayed`, and give the user a session list with an end-session action (see the ASVS V7 gap) |

## Out of scope

Running either edition on a network interface other than loopback, real personal data, multi-tenant use and hostile local users with administrator rights on the same machine.
