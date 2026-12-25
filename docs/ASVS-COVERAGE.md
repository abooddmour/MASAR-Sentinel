# OWASP ASVS 5.0 coverage

This table maps the **hardened edition** to the seventeen chapters of the OWASP Application Security Verification Standard 5.0. It states, for each chapter, what the application does, how that is verified, and how far the chapter is met. It reflects version 2.3.1 (25/12/2026). It is a self-assessment against the chapter intent, not a certification. For authentication and session management, a [requirement-level table](#authentication-and-session-requirements) below lists only the requirements that a named test exercises.

Status: **Met** (the chapter's applicable controls are in place and tested), **Partly met** (in place with a documented gap), **Not applicable** (the application has no such feature).

| Chapter | Status | What the hardened edition does | Verified by |
|---|---|---|---|
| V1 Encoding and Sanitization | Met | Bound SQL parameters everywhere, literal matching with `instr`, Jinja autoescaping, no user value ever marked safe | V-01, V-03, V-10 replayed; sqlmap finds no injection; Bandit triage |
| V2 Validation and Business Logic | Met | Allow-lists for sort keys, document names, record states and editable profile fields; length limits on every field | V-08, V-09, V-10; edition tests |
| V3 Web Frontend Security | Met | CSP `default-src 'none'` with no inline script or style, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, COOP and CORP, same-origin redirects only, cookies `SameSite=Strict` | V-03, V-04, V-07; header tests; HTTP walkthrough |
| V4 API and Web Service | Not applicable | Server-rendered forms only; no API surface | |
| V5 File Handling | Met | Documents opened by exact name from an allow-list, never by path; no uploads | V-08 |
| V6 Authentication | Partly met | scrypt hashes; passphrases of 12 to 128 characters checked against a common-password list and the username; uniform failure message with a dummy hash; per-account and per-client budgets; RFC 6238 second factor forced for administrators; passphrase change at `/account/password` and second-factor enrolment both need the current password, counted per session under one write lock, with the fifth wrong current password in 15 minutes ending the session and opening DET-12; enrolment shows the setup key once, only after the password is confirmed; both end every other session of the account | V-05, V-06, D-01, D-04; TOTP test vectors; requirement table below |
| V7 Session Management | Partly met | Random tokens stored only as SHA-256 digests; 30-minute absolute lifetime (`SESSION_SECONDS = 1800`) and 15-minute idle timeout (`IDLE_SECONDS = 900`); fresh token after the second factor, after a passphrase change and after second-factor enrolment; server-side revocation on sign-out; every other session ended after a credential change; separate pending stage for the second factor; a form posted after the idle timeout sends the user to sign in again instead of recording a forgery; `HttpOnly`, `SameSite=Strict` cookies | D-02; requirement table below |
| V8 Authorization | Met | Ownership check on every method and object, role check on every operations route, reserved fields ignored on profile updates | V-02, V-09; platform tests |
| V9 Self-contained Tokens | Not applicable | No JWT or other self-contained tokens; sessions are server-side | |
| V10 OAuth and OIDC | Not applicable | No federated sign-in | |
| V11 Cryptography | Met | Standard library and Werkzeug primitives only: `secrets` for randomness, SHA-256 for digests and the ledger, HMAC-SHA1 per RFC 6238 for one-time codes, constant-time comparisons | TOTP vectors; ledger tests |
| V12 Secure Communication | Partly met | Loopback only by design, so no TLS; the server refuses non-loopback clients and Host headers | Platform tests; threat model R-06 |
| V13 Configuration | Met | Secret key per edition with minimum length, data directory stamped with its edition, hashed dependency lock, debug mode and Flask's built-in `run` command both refused at start-up by `create_app` (`sentinel/__init__.py`), served only by `flask --app sentinel serve` on 127.0.0.1, no outbound calls | Edition tests, including `test_debug_mode_is_refused` and `test_flask_run_is_refused`; pip-audit in CI |
| V14 Data Protection | Partly met | Synthetic data only, `Cache-Control: no-store`, recovery codes stored as digests; second-factor secrets are stored in plain text | Threat model R-02 |
| V15 Secure Coding and Architecture | Met | One codebase with every weakened line behind `weak()`, small dependency set, static analysis triaged, two security reviews with their fixes retested; GitHub Actions pinned to commit SHAs, secret scan of the full history, ZAP baseline of the hardened edition, OpenSSF Scorecard, and release files with a CycloneDX SBOM, checksums and a build provenance attestation | Bandit triage; CI jobs; report sections 8 and 9 |
| V16 Security Logging and Error Handling | Met | Every decision is a hash-chained audit event with request ID, actor and client; generic error pages with a request ID; ECS export; twelve detection rules, each with fixtures, known false positives and a blind spot | D-03, D-04; ledger and fixture tests; purple run |
| V17 WebRTC | Not applicable | No real-time media | |

## Authentication and session requirements

Requirement numbers are from ASVS 5.0.0. A row appears only when a test in `tests/` exercises it. **Verified**: the test checks the requirement directly. **Partly**: the control exists but the test covers only part of the requirement, as the note says.

| ASVS 5.0 | Requirement area | Control and file | Test | Status |
|---|---|---|---|---|
| 6.2.1 | Minimum password length | 12 to 128 characters, `password_problem` in `sentinel/security.py` | `test_password_change_needs_the_current_password_and_ends_other_sessions` (an 11-character passphrase is refused) | Partly: only the lower bound is tested |
| 6.2.2, 6.2.3 | Users can change their password, with the current and new password | `POST /account/password`, `change_password` in `sentinel/views/auth.py` | `test_password_change_needs_the_current_password_and_ends_other_sessions` | Verified |
| 6.3.1 | Brute force on sign-in | Per-account and per-client budgets, `login` in `sentinel/views/auth.py` | `test_rotating_user_agents_share_one_client_budget`; `test_every_attack_is_blocked_and_detected` (V-05) | Verified |
| 6.3.1 | Brute force on the second factor | Five wrong codes per pending session, ten per account in 15 minutes, `second_factor` in `sentinel/views/auth.py` | `test_second_factor_budget_follows_the_account`; `test_controls_that_are_never_weakened` (D-01) | Verified |
| 6.3.1 | Brute force on re-authentication from a stolen session | Five wrong current passwords per session in 15 minutes, counted and recorded under `BEGIN IMMEDIATE`, `_reauthenticate` in `sentinel/views/auth.py` | `test_repeated_wrong_current_passwords_end_the_session`; `test_parallel_guesses_cannot_exceed_the_reauthentication_budget`; `test_controls_that_are_never_weakened` (D-04) | Verified |
| 6.3.3 | Multi-factor authentication | Required for administrators; optional for analysts | `test_administrator_must_enrol_a_second_factor` | Partly: analysts may sign in with a password only |
| 6.3.8 | No user enumeration from failed sign-in | One failure message and status for real and unknown usernames, with a dummy hash | `test_every_attack_is_blocked_and_detected` (V-06) | Partly: messages and status codes are compared; response time is not measured |
| 6.5.1 | A one-time code is usable once | Replay guard on the last accepted step (`mfa_last_step`), `sentinel/totp.py` | `test_window_and_replay_protection` | Verified for TOTP; single use of recovery codes is not tested |
| 6.5.2 | Lookup secrets stored hashed | Recovery codes stored as SHA-256 digests, `sentinel/totp.py` | `test_recovery_codes_are_unique_and_digested` | Partly: the digest is unsalted SHA-256, not a password-storage hash with a salt |
| 7.2.4 | New session token on authentication and re-authentication | `promote_session` in `sentinel/security.py`, called after the second factor, a passphrase change and enrolment | `test_administrator_must_enrol_a_second_factor` (a copied cookie stops working after enrolment) | Partly: rotation is asserted for enrolment only |
| 7.3.1 | Inactivity timeout | 15 minutes (`IDLE_SECONDS`), `load_session` in `sentinel/security.py` | `test_idle_session_ends`; `test_open_form_after_idle_timeout_signs_in_again_without_a_csrf_incident` | Verified |
| 7.4.1 | A terminated session cannot be used again | Server-side revocation; a replay is refused and opens DET-09 | `test_controls_that_are_never_weakened` (D-02); `test_password_change_needs_the_current_password_and_ends_other_sessions` | Verified |
| 7.4.3 | Other sessions ended after a factor change | `revoke_others` in `sentinel/security.py`, applied automatically rather than offered as an option | `test_password_change_needs_the_current_password_and_ends_other_sessions` | Verified for the passphrase change |
| 7.5.1 | Re-authentication before changing authentication attributes | Current password before a passphrase change and before a setup key is created; the key is shown once | `test_password_change_needs_the_current_password_and_ends_other_sessions`; `test_administrator_must_enrol_a_second_factor` | Verified |

Implemented but not exercised by a named test, so left out of the table: the 30-minute absolute lifetime (7.3.2), the check against a list of common passphrases (6.2.4, which uses a short built-in list rather than the top 3000), and the session revocation when an administrator disables an account (7.4.2).

## Gaps and how they would close

| Chapter | Gap | Change that closes it |
|---|---|---|
| V6 | No self-service recovery of a forgotten passphrase; an administrator can reset only the second factor | Add a recovery flow that proves control of a registered factor before a new passphrase is set |
| V6 | No notification to the user when the passphrase or second factor changes, as the application has no mail or message channel | Send a notice to a registered address on every credential change |
| V6 | Users cannot replace their own recovery codes or remove their own second factor; TOTP is the only second factor | Add self-service factor management behind re-authentication, and WebAuthn as a phishing-resistant option |
| V6 | A thief holding several stolen sessions of one account gets five re-authentication guesses in each session (threat model F-08); DET-12 raises the pattern per account at three | A step-up factor that cannot be guessed, such as WebAuthn |
| V7 | Users cannot list their active sessions or end one of them individually; a credential change ends all others at once | Add a session list on the account page with an end-session action |
| V12 | No TLS | Terminate TLS in front of the application before any non-loopback use (threat model R-06) |
| V14 | Second-factor secrets stored in plain text | Encrypt the column with a key held outside the database, or move to WebAuthn (threat model R-02) |
| V16 | The ledger cannot prove that the newest events were not removed | Anchor the head hash outside the database at intervals (threat model R-03) |
