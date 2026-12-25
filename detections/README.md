# Detection rules

Generated from `sentinel/detection.py` by `flask --app sentinel export-detections`. Do not edit by hand:
a test fails when this file differs from the engine.

Each rule is tested with a matching sequence, a benign lookalike that must stay quiet and an incomplete
event (`tests/fixtures/detections.json`), and exercised end to end by the purple run.

| Rule | Title | Severity | ATT&CK | Logic |
|---|---|---|---|---|
| DET-01 | Access boundary enforced | Medium | T1190 (Initial Access) | grouped per actor for 5 min |
| DET-02 | Request integrity enforced | Medium | T1190 (Initial Access) | grouped per client for 5 min |
| DET-03 | Sign-in throttle activated | Medium | T1110.001 (Credential Access) | grouped per client for 5 min |
| DET-04 | Password spraying pattern | High | T1110.003 (Credential Access) | 4 distinct `username` per client in 5 min |
| DET-05 | Object enumeration burst | High | T1190 (Initial Access) | 3 per actor in 2 min |
| DET-06 | Injection payload observed | High | T1190 (Initial Access) | grouped per client for 5 min |
| DET-07 | Second factor failures | High | T1110 (Credential Access) | 3 per actor in 5 min |
| DET-08 | Privilege tampering attempt | Critical | T1098 (Privilege Escalation) | every event |
| DET-09 | Revoked session replayed | High | T1550.004 (Defense Evasion) | grouped per client for 5 min |
| DET-10 | Audit ledger integrity failure | Critical | T1070 (Defense Evasion) | every event |
| DET-11 | Off-site redirect blocked | Low | T1566.002 (Initial Access) | grouped per client for 5 min |
| DET-12 | Re-authentication guessing | High | T1110 (Credential Access) | 3 per actor in 15 min |

## DET-01 Access boundary enforced

A signed-in user requested an object or page outside their role or ownership.

- Watches: `access.denied`
- Logic: grouped per actor for 5 min
- Known false positives: A user following a stale bookmark to a record that was reassigned; Authorised testing with the purple run or a scoped penetration test
- Blind spot: One denial per window is grouped into one incident, so slow probing spread over hours raises a single low-signal incident.
- Content: [Sigma](sigma/det-01-access-denied.yml), Wazuh rule 100750

## DET-02 Request integrity enforced

A state-changing request arrived without the session's anti-forgery token.

- Watches: `csrf.denied`
- Logic: grouped per client for 5 min
- Known false positives: A form left open across a session change, such as a second sign-in in another tab; Authorised testing with the purple run or a scoped penetration test
- Blind spot: A forged request that carries a stolen valid token is indistinguishable from the user and is not detected.
- Content: [Sigma](sigma/det-02-csrf-denied.yml), Wazuh rule 100751

## DET-03 Sign-in throttle activated

An account or client exhausted its failed sign-in budget.

- Watches: `auth.throttled`
- Logic: grouped per client for 5 min
- Known false positives: A user who forgot a password and keeps trying; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Guessing slower than five attempts a minute never reaches the throttle.
- Content: [Sigma](sigma/det-03-auth-throttled.yml), Wazuh rule 100752

## DET-04 Password spraying pattern

One client failed sign-in against four or more different usernames within five minutes.

- Watches: `auth.failed`
- Logic: 4 distinct `username` per client in 5 min
- Known false positives: Several people behind one shared address, such as an office network, mistyping their own usernames; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Spraying from many addresses, one or two usernames each, stays under the per-address count.
- Content: [Sigma](sigma/det-04-password-spray.yml), Wazuh rule 100753

## DET-05 Object enumeration burst

One account hit three access denials within two minutes, which suggests ID probing.

- Watches: `access.denied`
- Logic: 3 per actor in 2 min
- Known false positives: An analyst opening several links to other owners' records from an old report; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Enumeration paced at fewer than three denials every two minutes is not raised.
- Content: [Sigma](sigma/det-05-object-enumeration.yml), Wazuh rule 100754

## DET-06 Injection payload observed

Request input matched an SQL injection, script, traversal or template signature.

- Watches: `input.suspicious`
- Logic: grouped per client for 5 min
- Known false positives: A record legitimately describing an attack, for example a summary that quotes a payload; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Payloads that avoid the signatures, such as encoded or split injection, are not observed; the controls still block them.
- Content: [Sigma](sigma/det-06-injection-payload.yml), Wazuh rule 100755

## DET-07 Second factor failures

Three wrong one-time codes for the same account within five minutes.

- Watches: `mfa.failed`
- Logic: 3 per actor in 5 min
- Known false positives: A user whose device clock has drifted; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Fewer than three wrong codes per account in five minutes stays quiet; the per-account budget still applies.
- Content: [Sigma](sigma/det-07-mfa-failures.yml), Wazuh rule 100756

## DET-08 Privilege tampering attempt

A profile request tried to set a field reserved for administrators.

- Watches: `privilege.tamper`
- Logic: every event
- Known false positives: A tester replaying a captured profile form that includes extra fields; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Tampering through fields the server never reads is invisible, and is also harmless.
- Content: [Sigma](sigma/det-08-privilege-tamper.yml), Wazuh rule 100757

## DET-09 Revoked session replayed

A browser presented a session token that was already signed out or revoked.

- Watches: `session.replayed`
- Logic: grouped per client for 5 min
- Known false positives: A browser restoring an old tab after sign-out; Authorised testing with the purple run or a scoped penetration test
- Blind spot: A stolen session that is still valid is not replayed and is not detected.
- Content: [Sigma](sigma/det-09-session-replay.yml), Wazuh rule 100758

## DET-10 Audit ledger integrity failure

Recomputing the hash chain found an edited or removed event.

- Watches: `audit.chain_broken`
- Logic: every event
- Known false positives: Restoring the database from a backup taken before later events; Authorised testing with the purple run or a scoped penetration test
- Blind spot: The chain detects edits only when verify-ledger or the ledger page's verify action runs; an attacker who rewrites every hash and the stored head is not caught without an external checkpoint.
- Content: [Sigma](sigma/det-10-ledger-tamper.yml), Wazuh rule 100759

## DET-11 Off-site redirect blocked

A sign-in link tried to send the browser to another origin after authentication.

- Watches: `redirect.blocked`
- Logic: grouped per client for 5 min
- Known false positives: A user pasting a full URL into the next parameter by mistake; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Redirect targets on the same origin that later forward elsewhere are not inspected.
- Content: [Sigma](sigma/det-11-open-redirect.yml), Wazuh rule 100760

## DET-12 Re-authentication guessing

Three wrong current passwords for one account within fifteen minutes, the pattern of a stolen session trying to change the credentials.

- Watches: `auth.reauth_failed`
- Logic: 3 per actor in 15 min
- Known false positives: A user who mistypes the current password while changing it; Authorised testing with the purple run or a scoped penetration test
- Blind spot: Guessing kept under three attempts every fifteen minutes stays quiet; the per-session budget of five still ends the session that guesses.
- Content: [Sigma](sigma/det-12-reauth-guessing.yml), Wazuh rule 100761

## Known gaps

- T1078 (initial-access): Valid Accounts: a correct password and second factor raise nothing by design.
- T1539 (credential-access): Steal Web Session Cookie: a stolen, still-valid session looks like its owner until it guesses a password or is replayed after sign-out.
- T1595.002 (reconnaissance): Vulnerability Scanning: there is no rule on bursts of 404 or 400 responses.
