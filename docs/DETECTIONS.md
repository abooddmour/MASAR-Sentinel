# Detections

The detection engine in `sentinel/detection.py` holds twelve rules, DET-01 to DET-12. They run in the same transaction that writes the audit event, so an incident exists the moment the refused request is recorded.

**Per-rule reference:** [`detections/README.md`](../detections/README.md) lists every rule with its severity, ATT&CK technique and tactic, the events it watches, its logic, its known false positives, its blind spot and the Sigma file and Wazuh rule that carry it. That file is generated from the catalogue and a test fails when it drifts, so this page does not repeat the table. For what an analyst does when a rule fires, see the [triage runbook](RUNBOOK.md).

## Content generated from the catalogue

`sentinel/rulegen.py` renders the catalogue into `detections/`. Nothing there is edited by hand:

- [`detections/README.md`](../detections/README.md): the rule reference described above, including the known gaps.
- [`detections/sigma`](../detections/sigma): one file per rule, Sigma v2. The four counted rules, DET-04, DET-05, DET-07 and DET-12, use a correlation rule (`value_count` or `event_count`) over a named base rule.
- [`detections/wazuh/masar_sentinel_rules.xml`](../detections/wazuh/masar_sentinel_rules.xml): Wazuh 4.x rules with IDs 100700 to 100799. Per-event rules sit at 100710 and up; the DET rules sit at 100750 to 100761 and use `frequency`, `timeframe` and `same_field` or `different_field` where the engine counts.
- [`detections/attack-navigator-layer.json`](../detections/attack-navigator-layer.json): a MITRE ATT&CK Navigator layer (layer format 4.5, Enterprise domain), described below.

```bash
flask --app sentinel export-detections            # writes to detections/
flask --app sentinel export-detections out/       # or to another directory
```

`tests/test_ledger.py` fails if the committed files differ by a single byte from what `rulegen` produces, and separately checks each rule's ID, title, technique, events, threshold and window against the catalogue, and that the Navigator layer covers every rule. Sigma rule IDs are UUID version 5 values derived from the rule ID, so they stay the same each time the files are generated.

## False positives and blind spots

Every rule in the catalogue carries two fields that the generated content repeats:

- **Known false positives:** ordinary activity that can open the rule, for example a user who mistypes the current password while changing it (DET-12). Authorised testing with the purple run or a scoped penetration test is listed for every rule. The same text appears in each Sigma file's `falsepositives`.
- **Blind spot:** the activity the rule cannot see, for example guessing kept under three attempts every fifteen minutes (DET-12) or a stolen session that is still valid (DET-09). The Navigator layer carries it in each technique's metadata.

## Fixtures

`tests/fixtures/detections.json` holds 40 cases. `tests/test_detection_fixtures.py` replays each case into an empty ledger and checks that the rule opens an incident, or stays quiet, as the case expects. Every rule has at least:

| Case | Purpose | Expected |
|---|---|---|
| `match` | The sequence the rule exists for, for example three `auth.reauth_failed` events for one account | Incident |
| `benign` | A lookalike that must stay quiet, for example two failures, under the threshold, or an ordinary profile update | No incident |
| `incomplete` | An event with fields missing, usually no actor and no detail | Stated per case. Most rules still group by client and open an incident; DET-04 does not count failures that carry no username |

The four counted rules also have a `benign-spread` case: the same number of events spread over several accounts or addresses, which must not add up to one incident. A test fails if any rule lacks a `match`, a `benign` or an `incomplete` case.

## ATT&CK Navigator layer: two states, not a coverage figure

The layer marks techniques in one of two states and gives no percentage:

| State | Colour | Meaning |
|---|---|---|
| Validated in the lab | Sandstone | A rule here maps to the technique, its fixtures pass, and the purple run exercises it end to end. The comment names the rules; the metadata gives each rule's rationale and blind spot |
| Known gap | Rose | A technique an attacker against this application would plausibly use that no rule covers. Score 0 |

The known gaps are:

- **T1078 Valid Accounts:** a correct password and second factor raise nothing, by design.
- **T1539 Steal Web Session Cookie:** a stolen session that is still valid looks like its owner until it guesses a password (DET-12) or is replayed after sign-out (DET-09).
- **T1595.002 Vulnerability Scanning:** there is no rule on bursts of 404 or 400 responses.

A technique in the validated state means "tested here against this application", not "covered in general". Each rule sees only the events this application writes.

### Loading the layer

1. Download it from the Detections page (**Download ATT&CK Navigator layer**, administrators only, served at `/soc/detections/navigator.json`), or take `detections/attack-navigator-layer.json` from the repository.
2. Open the MITRE ATT&CK Navigator, choose **Open Existing Layer**, then **Upload from local**, and pick the file.

## What feeds each rule

| Event | Written by | Rule |
|---|---|---|
| `access.denied` | Ownership and role checks in the views (`security.deny`) | DET-01, DET-05 |
| `csrf.denied` | The POST guard in `before_request` | DET-02 |
| `auth.throttled` | The sign-in view and its budgets | DET-03 |
| `auth.failed` | The sign-in view | DET-04 |
| `input.suspicious` | `security.inspect_request()`, which looks for SQL, script, traversal and template signatures in query and form fields, and the search view for unknown sort keys | DET-06 |
| `mfa.failed` | The second-factor view | DET-07 |
| `privilege.tamper` | The profile view when a reserved field such as `role` is submitted, even when the rest of the form is invalid; each field name is cut to 40 characters | DET-08 |
| `session.replayed` | `security.load_session()` when a revoked token is presented | DET-09 |
| `audit.chain_broken` | `flask --app sentinel verify-ledger` and the ledger page | DET-10 |
| `redirect.blocked` | `security.safe_next()` | DET-11 |
| `auth.reauth_failed` | A wrong current password on the passphrase change (`POST /account/password`) or on the first step of second-factor enrolment (`POST /account/security`); the detail holds the attempt number | DET-12 |

Password fields (`password`, `password_confirm`, `current_password`, `new_password` and `new_password_confirm`), the anti-forgery token and the one-time code are never inspected, so nothing about a passphrase's shape reaches the ledger.

## Recorded without a rule of their own

These ledger events are written for investigation and export but do not open an incident by themselves:

| Event | Written by |
|---|---|
| `session.revoked` | The session that sends the account's fifth wrong current password within 15 minutes is ended (detail `reason: re-authentication attempts`), and so is any session of the account that tries to re-authenticate while that budget is spent; the same event, with `reason: second-factor attempts`, follows five wrong codes in one pending sign-in |
| `auth.password_changed` | A successful passphrase change, with `other_sessions_ended` in its detail |
| `mfa.enrolled` | A successful second-factor enrolment, with `other_sessions_ended` in its detail |
| `session.idle_expired` | `security.load_session()` when a session has been unused for more than 15 minutes |

The guessing that leads to a re-authentication revocation is already an incident under DET-12. When a revoked or signed-out token is presented again, `load_session()` writes `session.replayed` and DET-09 opens. A token that ended through the idle timeout is ended by its expiry time instead, so presenting it again is ignored and does not reach DET-09 (see the threat model, accepted limitation F-11).

`inspect_request()` is a tripwire, not the defence. The defence for each payload is the control itself (bound parameters, escaping, the name allow-list). The tripwire exists so that an attempt is seen even when it fails.

## Using the content in a SIEM

1. Export the ledger as Elastic Common Schema JSON Lines:

   ```bash
   flask --app sentinel export-audit --ecs > masar-audit.jsonl
   ```

2. Fields used by the rules: `event.dataset` is always `masar.audit`, `event.action` is the event name, `event.outcome` is `success` or `failure`, `user.id` is the actor, `source.ip` is the client address and `masar.detail.*` holds the event detail (for example `masar.detail.username` on `auth.failed`).
3. For Wazuh, add the export as a `<localfile>` with `<log_format>json</log_format>` and copy the XML to `/var/ossec/etc/rules/`.
4. For Sigma, convert with the backend for your SIEM, for example `sigma convert -t lucene detections/sigma/`.

The engine groups anonymous clients by network address alone, the same value the export writes to `source.ip`. The User-Agent is never part of the key, because a client chooses it and could otherwise split itself into many clients to stay under the sign-in budget and the spraying rule.

## Validation done

- All sixteen Sigma documents (twelve rules and four correlations) load with pySigma 2.5.0 (`SigmaCollection`) without errors, checked on 22/12/2026.
- The Wazuh XML parses, and the tests check every DET rule's title, events, threshold and window against the engine.
- The 40 fixtures pass, and the purple run shows each hardened scenario and each defence probe opening the rule listed for it; see the [latest report](../evidence/purple-run/purple-report.md). The committed report names the version it was recorded against in its first line.
- The rules have not yet been run on a live Wazuh manager or a SIEM backend. They are checked statically and against the engine only.
