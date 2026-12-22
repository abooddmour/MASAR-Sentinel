# OWASP ASVS 5.0 coverage

This table maps the **hardened edition** to the seventeen chapters of the OWASP Application Security Verification Standard 5.0. It states, for each chapter, what the application does, how that is verified, and how far the chapter is met. It reflects version 2.1.0 (22/12/2026). It is a self-assessment against the chapter intent, not a requirement-by-requirement certification.

Status: **Met** (the chapter's applicable controls are in place and tested), **Partly met** (in place with a documented gap), **Not applicable** (the application has no such feature).

| Chapter | Status | What the hardened edition does | Verified by |
|---|---|---|---|
| V1 Encoding and Sanitization | Met | Bound SQL parameters everywhere, literal matching with `instr`, Jinja autoescaping, no user value ever marked safe | V-01, V-03, V-10 replayed; sqlmap finds no injection; Bandit triage |
| V2 Validation and Business Logic | Met | Allow-lists for sort keys, document names, record states and editable profile fields; length limits on every field | V-08, V-09, V-10; edition tests |
| V3 Web Frontend Security | Met | CSP `default-src 'none'` with no inline script or style, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, COOP and CORP, same-origin redirects only, cookies `SameSite=Strict` | V-03, V-04, V-07; header tests; HTTP walkthrough |
| V4 API and Web Service | Not applicable | Server-rendered forms only; no API surface | |
| V5 File Handling | Met | Documents opened by exact name from an allow-list, never by path; no uploads | V-08 |
| V6 Authentication | Partly met | scrypt hashes; passphrases of 12 to 128 characters checked against a common-password list and the username; uniform failure message with a dummy hash; per-account and per-client budgets; RFC 6238 second factor forced for administrators; passphrase change at `/account/password` and second-factor enrolment both need the current password, with five wrong current passwords in 15 minutes ending the session; both end every other session of the account | V-05, V-06, D-01; TOTP test vectors; `test_password_change_needs_the_current_password_and_ends_other_sessions`, `test_repeated_wrong_current_passwords_end_the_session`, `test_administrator_must_enrol_a_second_factor` |
| V7 Session Management | Partly met | Random tokens stored only as SHA-256 digests; 30-minute absolute lifetime (`SESSION_SECONDS = 1800`) and 15-minute idle timeout (`IDLE_SECONDS = 900`); fresh token after the second factor and after a passphrase change; server-side revocation on sign-out; every other session ended after a credential change; separate pending stage for the second factor, with its setup key kept on the server-side session row; `HttpOnly`, `SameSite=Strict` cookies | D-02; `test_idle_session_ends`; session tests |
| V8 Authorization | Met | Ownership check on every method and object, role check on every operations route, reserved fields ignored on profile updates | V-02, V-09; platform tests |
| V9 Self-contained Tokens | Not applicable | No JWT or other self-contained tokens; sessions are server-side | |
| V10 OAuth and OIDC | Not applicable | No federated sign-in | |
| V11 Cryptography | Met | Standard library and Werkzeug primitives only: `secrets` for randomness, SHA-256 for digests and the ledger, HMAC-SHA1 per RFC 6238 for one-time codes, constant-time comparisons | TOTP vectors; ledger tests |
| V12 Secure Communication | Partly met | Loopback only by design, so no TLS; the server refuses non-loopback clients and Host headers | Platform tests; threat model R-06 |
| V13 Configuration | Met | Secret key per edition with minimum length, data directory stamped with its edition, hashed dependency lock, debug mode and `flask run` refused at start-up by `create_app` (`sentinel/__init__.py`), served only by `flask serve` on 127.0.0.1, no outbound calls | Edition tests, including `test_debug_mode_and_flask_run_are_refused`; pip-audit in CI |
| V14 Data Protection | Partly met | Synthetic data only, `Cache-Control: no-store`, recovery codes stored as digests; second-factor secrets are stored in plain text | Threat model R-02 |
| V15 Secure Coding and Architecture | Met | One codebase with every weakened line behind `weak()`, small dependency set, static analysis triaged, security review with four fixes | Bandit triage; review fixes in CHANGELOG |
| V16 Security Logging and Error Handling | Met | Every decision is a hash-chained audit event with request ID, actor and client; generic error pages with a request ID; ECS export; eleven detection rules | D-03; ledger tests; purple run |
| V17 WebRTC | Not applicable | No real-time media | |

## Gaps and how they would close

| Chapter | Gap | Change that closes it |
|---|---|---|
| V6 | No self-service recovery of a forgotten passphrase; an administrator can reset only the second factor | Add a recovery flow that proves control of a registered factor before a new passphrase is set |
| V6 | No notification to the user when the passphrase or second factor changes, as the application has no mail or message channel | Send a notice to a registered address on every credential change |
| V6 | Users cannot replace their own recovery codes or remove their own second factor; TOTP is the only second factor | Add self-service factor management behind re-authentication, and WebAuthn as a phishing-resistant option |
| V7 | Users cannot list their active sessions or end one of them individually; a credential change ends all others at once | Add a session list on the account page with an end-session action |
| V12 | No TLS | Terminate TLS in front of the application before any non-loopback use (threat model R-06) |
| V14 | Second-factor secrets stored in plain text | Encrypt the column with a key held outside the database, or move to WebAuthn (threat model R-02) |
| V16 | The ledger cannot prove that the newest events were not removed | Anchor the head hash outside the database at intervals (threat model R-03) |
