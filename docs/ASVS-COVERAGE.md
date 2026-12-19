# OWASP ASVS 5.0 coverage

This table maps the **hardened edition** to the seventeen chapters of the OWASP Application Security Verification Standard 5.0. It states, for each chapter, what the application does, how that is verified, and how far the chapter is met. It is a self-assessment against the chapter intent, not a requirement-by-requirement certification.

Status: **Met** (the chapter's applicable controls are in place and tested), **Partly met** (in place with a documented gap), **Not applicable** (the application has no such feature).

| Chapter | Status | What the hardened edition does | Verified by |
|---|---|---|---|
| V1 Encoding and Sanitization | Met | Bound SQL parameters everywhere, literal matching with `instr`, Jinja autoescaping, no user value ever marked safe | V-01, V-03, V-10 replayed; sqlmap finds no injection; Bandit triage |
| V2 Validation and Business Logic | Met | Allow-lists for sort keys, document names, record states and editable profile fields; length limits on every field | V-08, V-09, V-10; edition tests |
| V3 Web Frontend Security | Met | CSP `default-src 'none'` with no inline script or style, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, COOP and CORP, same-origin redirects only, cookies `SameSite=Strict` | V-03, V-04, V-07; header tests; HTTP walkthrough |
| V4 API and Web Service | Not applicable | Server-rendered forms only; no API surface | |
| V5 File Handling | Met | Documents opened by exact name from an allow-list, never by path; no uploads | V-08 |
| V6 Authentication | Met | scrypt hashes; passphrases of 12 to 128 characters checked against a common-password list and the username; uniform failure message with a dummy hash; per-account and per-client budgets; RFC 6238 second factor forced for administrators | V-05, V-06, D-01; TOTP test vectors |
| V7 Session Management | Met | Random tokens stored only as SHA-256 digests, 30-minute lifetime, server-side revocation on sign-out, separate pending stage for the second factor, `HttpOnly` cookies | D-02; session tests |
| V8 Authorization | Met | Ownership check on every method and object, role check on every operations route, reserved fields ignored on profile updates | V-02, V-09; platform tests |
| V9 Self-contained Tokens | Not applicable | No JWT or other self-contained tokens; sessions are server-side | |
| V10 OAuth and OIDC | Not applicable | No federated sign-in | |
| V11 Cryptography | Met | Standard library and Werkzeug primitives only: `secrets` for randomness, SHA-256 for digests and the ledger, HMAC-SHA1 per RFC 6238 for one-time codes, constant-time comparisons | TOTP vectors; ledger tests |
| V12 Secure Communication | Partly met | Loopback only by design, so no TLS; the server refuses non-loopback clients and Host headers | Platform tests; threat model R-06 |
| V13 Configuration | Met | Secret key per edition with minimum length, data directory stamped with its edition, hashed dependency lock, no debug mode, no outbound calls | Edition tests; pip-audit in CI |
| V14 Data Protection | Partly met | Synthetic data only, `Cache-Control: no-store`, recovery codes stored as digests; second-factor secrets are stored in plain text | Threat model R-02 |
| V15 Secure Coding and Architecture | Met | One codebase with every weakened line behind `weak()`, small dependency set, static analysis triaged, security review with four fixes | Bandit triage; review fixes in CHANGELOG |
| V16 Security Logging and Error Handling | Met | Every decision is a hash-chained audit event with request ID, actor and client; generic error pages with a request ID; ECS export; eleven detection rules | D-03; ledger tests; purple run |
| V17 WebRTC | Not applicable | No real-time media | |

## Gaps and how they would close

| Chapter | Gap | Change that closes it |
|---|---|---|
| V12 | No TLS | Terminate TLS in front of the application before any non-loopback use (threat model R-06) |
| V14 | Second-factor secrets stored in plain text | Encrypt the column with a key held outside the database, or move to WebAuthn (threat model R-02) |
| V16 | The ledger cannot prove that the newest events were not removed | Anchor the head hash outside the database at intervals (threat model R-03) |
