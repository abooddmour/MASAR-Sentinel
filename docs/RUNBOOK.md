# SOC triage runbook

One short section per detection rule, for the administrator working the incident queue in the hardened edition. The rule logic, false positives and blind spots come from the catalogue in `sentinel/detection.py`; the generated [rule reference](../detections/README.md) holds the full text and [DETECTIONS.md](DETECTIONS.md) explains the content.

## How every incident is worked

**Where to look.** The console pages used below are all administrator only:

| Page | What it gives you |
|---|---|
| **Incidents** (`/soc/incidents`, then one incident) | The rule's rationale, ATT&CK technique, resource, client address, request ID, the ledger event number and hash, the event's detail fields, the hit count and **Events around it**: every event from the same client or account inside the rule's window (at least five minutes either side) |
| **Activity** (`/soc/activity`) | The latest 150 ledger events, filtered by event name |
| **Ledger** (`/soc/ledger`) | Whether the hash chain recomputes, the newest events with their hashes, **Verify** (records the check) and the native or ECS export |
| **People** (`/admin/users`) | Disable or enable an account (either way, every session of that account is revoked) and remove a user's second factor |

**States.** An incident opens as `New`. It can move to `Investigating` or straight to `Resolved`; `Investigating` moves to `Resolved`; a `Resolved` incident can be reopened to `Investigating`. Resolving needs a note of up to 500 characters. Every move is itself a ledger event (`incident.transitioned`) and shows in the incident's history.

**Closing note.** Write what you checked, what you found and what you did, for example: "False positive: user typo, two attempts then a successful change at 10:42. No action." or "Confirmed misuse: account disabled at 10:50, user told to sign in and change the passphrase."

**Escalate** when the activity is not explained by a known false positive, when it involves an administrator account, or when two or more rules fire for the same account or address. In this application, escalation means: move the incident to `Investigating`, contain the account on the **People** page (disable it, which ends every session), tell the system owner, and keep the ledger export (`flask --app sentinel export-audit --ecs`) with the incident.

**Testing.** Every rule lists authorised testing with the purple run or a scoped penetration test as a known false positive. Confirm the test window and the source address with whoever ran it before you close on that basis.

---

## DET-01 Access boundary enforced (Medium)

**What it means.** A signed-in user asked for a record or page outside their role or ownership. One incident per account for five minutes; later denials raise the hit count.

**First checks.**
1. Incidents: read the resource and the account in **Events around it**. Is it one record or several different IDs?
2. Activity: filter on `access.denied` and look for the same account earlier in the day.
3. Incidents: check whether DET-05 also opened for the same account.

**False positive when** the user followed a stale bookmark to a record that was reassigned: one or two denials on the same ID, then normal use.

**Escalate when** the IDs walk in sequence, the denials keep coming after the first, or DET-05 also fired.

**Close** as `Resolved` with the record ID and the explanation, for example "Bookmark to record reassigned to another analyst".

## DET-02 Request integrity enforced (Medium)

**What it means.** A form or other POST arrived without the session's anti-forgery token. Grouped per client address for five minutes.

**First checks.**
1. Incidents: the resource and the client address. Which form was it?
2. **Events around it**: did the same client sign in again, in another tab, just before (`auth.succeeded` or `auth.password_verified`)?
3. Activity: filter on `csrf.denied` to see whether other addresses sent the same request.

**False positive when** a form was left open across a session change, such as a second sign-in in another tab. A form posted after the 15-minute idle timeout or the 30-minute session lifetime does not open this rule; it sends the user to sign in again.

**Escalate when** the request came from an address that has no sign-in of its own, or the same POST repeats from several addresses. A forged request that carries a stolen valid token is not detected at all (blind spot).

**Close** with the form and the cause, for example "Second sign-in in another tab, profile form re-sent".

## DET-03 Sign-in throttle activated (Medium)

**What it means.** An account or a client address used up its failed sign-in budget, or an account used up its second-factor budget. The detail field `scope` says which: `account`, `client` or `second-factor`.

**First checks.**
1. Incidents: read `scope` and `username` in the detail.
2. **Events around it**: count the `auth.failed` or `mfa.failed` events and the usernames tried.
3. Incidents: check DET-04 (spraying) and DET-07 (second factor) for the same address or account.

**False positive when** one user who forgot the passphrase keeps trying their own username from their usual address.

**Escalate when** the scope is `second-factor` (the password was already right), the usernames vary, or the attempts continue after the wait.

**Close** with the scope and the outcome, for example "User forgot passphrase, signed in after the wait".

## DET-04 Password spraying pattern (High)

**What it means.** One client address failed sign-in against four or more different usernames within five minutes.

**First checks.**
1. **Events around it**: list the usernames in the `auth.failed` events. Do they exist? Are they administrators?
2. Activity: filter on `auth.succeeded` and check for any success from the same address afterwards.
3. Incidents: look for DET-03 on the same address.

**False positive when** several people behind one shared address, such as an office network, mistyped their own usernames.

**Escalate when** any sign-in from that address succeeded after the failures, or the usernames look guessed. Spraying from many addresses, one or two usernames each, stays under this rule (blind spot), so look at `auth.failed` across addresses too.

**Close** with the usernames tried and whether any succeeded.

## DET-05 Object enumeration burst (High)

**What it means.** One account hit three access denials within two minutes, which suggests it is walking record IDs.

**First checks.**
1. **Events around it**: the record IDs denied and how fast they came.
2. Activity: filter on `access.denied` for the same account over a longer period; slower probing stays under this rule.
3. Incidents: the DET-01 incident for the same account and its hit count.

**False positive when** an analyst opened several links to other owners' records from an old report.

**Escalate when** the IDs are sequential or random rather than from a known report, or the account keeps going after the incident opened.

**Close** with the account, the IDs and the explanation.

## DET-06 Injection payload observed (High)

**What it means.** Request input matched an SQL injection, script, traversal or template signature. The control refused or neutralised it; this rule records the attempt. Grouped per client for five minutes.

**First checks.**
1. Incidents: read `signature` and the `hits` list (field and signature, up to eight per request).
2. **Events around it**: the resource and whether the same client tried other fields or other signatures.
3. Activity: filter on `input.suspicious` to see whether the attempts spread to other addresses.

**False positive when** a record legitimately describes an attack, for example a summary that quotes a payload. Passwords and one-time codes are never inspected, so they cannot cause this rule.

**Escalate when** several signatures or fields are tried in a burst (scanner behaviour), or anything other than a refusal or a normal page follows.

**Close** with the field, the signature and the cause.

## DET-07 Second factor failures (High)

**What it means.** Three wrong one-time codes for the same account within five minutes. The password for that account was correct.

**First checks.**
1. **Events around it**: the `auth.password_verified` event that started the pending sign-in, its client address and the `mfa.failed` attempts.
2. Activity: filter on `session.revoked` and `auth.throttled` for the same account.
3. People: check when the account last signed in and whether it has a second factor.

**False positive when** the user's device clock has drifted, followed by a successful sign-in from the same address.

**Escalate when** the user did not try to sign in at that time: the password must be treated as known to someone else. Disable the account on **People**, tell the system owner, and have the user change the passphrase once it is enabled again.

**Close** with what the user confirmed and the action taken.

## DET-08 Privilege tampering attempt (Critical)

**What it means.** A profile request tried to set a field reserved for administrators, such as `role`. The field was ignored. Every attempt opens its own incident.

**First checks.**
1. Incidents: the `fields` in the detail (names cut to 40 characters) and the account.
2. People: confirm that the account's role has not changed.
3. **Events around it**: other refusals from the same account (DET-01, DET-02, DET-06).

**False positive when** a tester replayed a captured profile form that included extra fields, inside an agreed test.

**Escalate** every unexplained case: this is a deliberate attempt to gain administrator rights.

**Close** with the fields, the confirmed role and the action taken.

## DET-09 Revoked session replayed (High)

**What it means.** A browser presented a session token that was already signed out or revoked. The detail `session` holds the first 12 characters of the token's digest, never the token.

**First checks.**
1. **Events around it**: the sign-out, passphrase change or revocation that ended the token, and its client address compared with the replaying one.
2. Activity: filter on `session.revoked` and `auth.password_changed` for the same account.
3. Incidents: check DET-12 for the same account; a stolen session often guesses a password before it is ended.

**False positive when** a browser restored an old tab after sign-out, from the user's own address.

**Escalate when** the replay comes from a different address or client than the original session: the cookie was copied. A stolen session that is still valid is not detected by this rule (blind spot). A token ended by the idle timeout is ignored on replay and does not reach this rule.

**Close** with both addresses and the explanation.

## DET-10 Audit ledger integrity failure (Critical)

**What it means.** Recomputing the hash chain found an edited, removed or reordered event. `first_broken_seq` is the first event that does not match.

**First checks.**
1. Ledger: note the broken event number and export the ledger (native and ECS) before anything else changes.
2. Ledger: compare the stored head with any head hash recorded outside the database, such as the purple-run report or a SIEM.
3. Activity: the events just before and after the broken number.

**False positive when** the database was restored from a backup taken before later events, and the restore is documented.

**Escalate** every other case immediately: someone with write access to the database file changed history. The chain shows that it changed, not who changed it. An attacker who rewrites every hash and the stored head is not caught without an external checkpoint (blind spot).

**Close** only after the cause is found, with the broken event number and the cause.

## DET-11 Off-site redirect blocked (Low)

**What it means.** A sign-in link tried to send the browser to another origin after authentication. The browser was sent to the overview instead. The detail `target` holds the host or value that was refused (up to 80 characters).

**First checks.**
1. Incidents: the `target`. Is it a known site or a lookalike?
2. **Events around it**: whether a sign-in followed from the same address.
3. Activity: filter on `redirect.blocked` to see whether other users received the same link.

**False positive when** a user pasted a full URL into the `next` parameter by mistake.

**Escalate when** the same target appears for several users: a phishing link that uses the sign-in page is circulating.

**Close** with the target and how the link reached the user.

## DET-12 Re-authentication guessing (High)

**What it means.** Three wrong current passwords for one account within fifteen minutes, on the passphrase change or the first step of second-factor enrolment. This is the pattern of a stolen session trying to change the credentials. The fifth wrong password ends the session that sent it, and for the rest of the 15 minutes any further attempt on that account, even with the right password, ends the session that makes it (`session.revoked`, reason `re-authentication attempts`).

**First checks.**
1. **Events around it**: the `auth.reauth_failed` events (`attempt` in the detail), their client addresses and the resource (`account/password` or `account/security`).
2. Activity: filter on `session.revoked` and `session.replayed` for the same account; a replay of the ended session also opens DET-09.
3. People and Activity: compare the client address with the account's recent `auth.succeeded` events. Is it the user's usual address?

**False positive when** the user mistyped the current password while changing it, followed by a successful `auth.password_changed` or `mfa.enrolled` from the same address.

**Escalate when** the user was not changing credentials at that time, the attempts come from an address the user does not use, or more than one session took part. Treat the session as stolen: disable the account on **People**, which ends every session, then have the user sign in again and change the passphrase once it is enabled. Guessing kept under three attempts every fifteen minutes stays under this rule (blind spot); the budget of five still ends the session.

**Close** with the addresses, the user's confirmation and the action taken.
