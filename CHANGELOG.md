# Changelog

Dates are day/month/year.

## 2.1.0, 22/12/2026

A second security review of the hardened edition, detection content generated from the engine, and fresh evidence.

### Security

- The setup key of a new second factor waits on the server-side session row instead of the signed session cookie, which anyone holding the browser could read.
- Turning on two-factor sign-in now asks for the current password. A stolen session can no longer bind its own authenticator to an account that has none.
- New passphrase change (`POST /account/password`): current password first, the same passphrase policy as account creation, a fresh session token for this browser, and every other session of the account ended.
- Five wrong current passwords within 15 minutes end the session that sent them.
- Sessions end after 15 minutes without use, on top of the 30-minute lifetime (`session.idle_expired`).
- `privilege.tamper` is written, and DET-08 opens, even when the rest of the profile form is invalid. Before, an empty display name hid the attempt.
- Debug mode is refused at start-up, so the Werkzeug debugger can never run outside the loopback guard.
- The range's beacon cookie is limited to `/records`.

### Added

- Detection as code: `sentinel/rulegen.py` renders the Sigma rules, the Wazuh rules and a new MITRE ATT&CK Navigator layer from the engine's catalogue, `flask --app sentinel export-detections` writes them, and a test fails when the shipped files differ by a single byte. Sigma IDs are derived from the rule IDs.
- The Detections page offers the Navigator layer as a download.
- The overview shows whether the audit chain recomputes and whether the sealed purple run verifies.
- `tools/sqlmap_evidence.py` reproduces the sqlmap evidence, and every log starts with the exact command.
- Dependabot for GitHub Actions and the Python lock.

### Changed

- Schema 3 adds `last_seen` and `pending_mfa` to sessions and upgrades a 2.0 data directory in place.
- The console uses the full width of large screens.
- The screenshot tool replays all ten attacks and the second-factor and replay probes, so the range briefing reaches 10 of 10 and the hardened console shows every incident type.
- Purple run, HTTP walkthrough, sqlmap and Bandit evidence recorded again against 2.1.0.
- ASVS V6 and V7 re-evaluated, with the remaining gaps listed; the threat model, deployment guide, methodology and penetration test report follow the code.
- CI runs on pushes to `main` and on pull requests, with `upload-artifact` v7.
- V-05 maps to DET-03 everywhere.
- `.gitignore` no longer names private files.

### Earlier changes after 2.0.0, 19/12/2026

#### Added

- Assessment methodology (`docs/METHODOLOGY.md`) with standards, phases, tools and the evidence standard that separates proven from inferred results.
- OWASP ASVS 5.0 coverage table for the hardened edition, chapter by chapter, with the remaining gaps.
- Live HTTP walkthrough (`tools/http_walkthrough.py`): every finding replayed over real TCP against `flask serve`, with raw request and response transcripts in `evidence/http-walkthrough`.
- Tool runs in `evidence/tool-runs`: sqlmap against both editions and Bandit static analysis with a full triage.
- Full rules of engagement in the penetration test report, and for every finding its root cause, expected and observed behaviour, and proof level.
- Console screenshots in the README.

#### Changed

- The High severity colour is slightly lighter so that it keeps a 4.5:1 contrast on highlighted table rows, as flagged by the axe scan.
- The accessibility report written by `tools/capture_console.py` now lists the failing elements.
- The owner's full legal name, Abdel Rahman Wasfi Fawwaz Aldhmour, is used in every copyright line and document.
- Licence: the project is now proprietary, all rights reserved by Abdel Rahman Wasfi Fawwaz Aldhmour. LICENSE replaces the earlier MIT licence, a NOTICE file records authorship and the third-party fonts, and every source file carries a copyright line.

## 2.0.0, 18/12/2026

A rebuild around one question: does each defence stop the attack, and does someone find out?

### Added

- Two editions from one codebase. The training range switches ten controls off behind `weak("V-xx")` gates and listens on loopback only; the hardened edition keeps every control on and does not register the range routes.
- Purple run (`flask --app sentinel purple-run`): ten attacks against both editions plus three probes of controls that are never weakened, judged from database flags and ledger events, sealed in a SHA-256 manifest.
- `verify-evidence` command and strict validation of every report field before the console shows it.
- Hash-chained audit ledger with `verify-ledger`, a live chain rail in the console header and Elastic Common Schema export.
- Detection engine with eleven rules (single, threshold and distinct-value) mapped to MITRE ATT&CK, opened in the same transaction as the event.
- Sigma v2 rules with correlations and Wazuh 4.x rules, both kept in step with the engine by tests.
- Second factor: RFC 6238 codes from the standard library, replay guard, one-time recovery codes, forced enrolment for administrators, revocation after repeated wrong codes.
- Server-side sessions stored as digests, revoked on sign-out, with replay detection.
- New console design with its own palette, Atkinson Hyperlegible fonts, severity bars, an ATT&CK tile matrix and a twin comparison on the assurance page. No inline script or style anywhere, so the Content Security Policy stays strict.
- Penetration test report following WSTG 4.2 with CVSS v3.1, OWASP Top 10:2025 and ASVS 5.0 mappings.
- Threat model, detection guide, architecture and deployment guides, and an Arabic guide.
- CI on Ubuntu and Windows with Python 3.12 and 3.13, the purple run, a dependency audit, and console screenshots with an axe accessibility scan.
- Universal hashed lock file generated from `requirements.in`.

### Security review fixes

- The second-factor guess budget now follows the account across sessions (ten wrong codes in 15 minutes), and the per-session count is incremented atomically under the write lock.
- The sign-in budget and the spraying rule key on the client address only; a rotated User-Agent no longer buys a fresh budget.
- Each data directory is stamped with its edition and refused by the other one, and `MASAR_SECRET` is split into one key per edition.
- One-time codes written with non-ASCII digits are refused instead of raising a server error.

### Changed

- The single `sentinel.py` module became the `sentinel` package with views split by area.
- OWASP mappings moved from the 2021 to the 2025 Top 10.

### Removed

- The v1 replay and capture scripts, the historical evidence graph and the old screenshots. The v1 assessment is kept in `docs/history/v1-assessment.md` and the v1 code stays available at commit `15ff919`.

## 1.0.1, 16/12/2026

- Added eight paired defensive checks and request correlation evidence for the academy review.

## 1.0.0, 16/12/2026

- Local records workspace, account administration, scope checks, audit logging and incident review.
- Request integrity and sign-in throttling detections.
- Fixed the response for an untrusted Host header (plain HTTP 400).
