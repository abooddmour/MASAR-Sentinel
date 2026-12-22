# Detections

The detection engine in `sentinel/detection.py` holds eleven rules. They run in the same transaction that writes the audit event, so an incident exists the moment the refused request is recorded. The same rules ship as SIEM content:

- [`detections/sigma`](../detections/sigma): one file per rule, Sigma v2. DET-04, DET-05 and DET-07 use correlation rules (`value_count` and `event_count`) over a named base rule.
- [`detections/wazuh/masar_sentinel_rules.xml`](../detections/wazuh/masar_sentinel_rules.xml): Wazuh 4.x rules with IDs 100700 to 100799. Per-event rules sit at 100710 and up; the DET rules at 100750 and up use `frequency`, `timeframe` and `same_field` or `different_field` where the engine uses thresholds.

- [`detections/attack-navigator-layer.json`](../detections/attack-navigator-layer.json): a MITRE ATT&CK Navigator layer (layer format 4.5, Enterprise domain) that marks every technique the engine watches, scored by the number of rules that cover it.

All three are generated from the engine's catalogue by `sentinel/rulegen.py`, never edited by hand:

```bash
flask --app sentinel export-detections            # writes to detections/
flask --app sentinel export-detections out/       # or to another directory
```

`tests/test_ledger.py` fails if the committed files differ by a single byte from what `rulegen` produces, and separately checks that each rule's ID, title, technique, event, threshold and window match the catalogue and that the Navigator layer covers every rule. Sigma rule IDs are UUID version 5 values derived from the rule ID, so they stay the same each time the files are generated.

### Loading the Navigator layer

1. Download the layer from the Detections page (**Download ATT&CK Navigator layer**, administrators only, served at `/soc/detections/navigator.json`), or take `detections/attack-navigator-layer.json` from the repository.
2. Open the MITRE ATT&CK Navigator, choose **Open Existing Layer**, then **Upload from local**, and pick the file.

## Catalogue

| Rule | Title | Severity | Event | Logic | ATT&CK |
|---|---|---|---|---|---|
| DET-01 | Access boundary enforced | Medium | `access.denied` | every event, grouped by actor | T1190 Initial Access |
| DET-02 | Request integrity enforced | Medium | `csrf.denied` | every event, grouped by client | T1190 Initial Access |
| DET-03 | Sign-in throttle activated | Medium | `auth.throttled` | every event, grouped by client | T1110.001 Password Guessing |
| DET-04 | Password spraying pattern | High | `auth.failed` | 4 different usernames from one client in 5 minutes | T1110.003 Password Spraying |
| DET-05 | Object enumeration burst | High | `access.denied` | 3 denials for one actor in 2 minutes | T1190, discovery behaviour |
| DET-06 | Injection payload observed | High | `input.suspicious` | every event, grouped by client | T1190 Initial Access |
| DET-07 | Second factor failures | High | `mfa.failed` | 3 for one account in 5 minutes | T1110 Brute Force |
| DET-08 | Privilege tampering attempt | Critical | `privilege.tamper` | single event | T1098 Account Manipulation |
| DET-09 | Revoked session replayed | High | `session.replayed` | every event, grouped by client | T1550.004 Web Session Cookie |
| DET-10 | Audit ledger integrity failure | Critical | `audit.chain_broken` | single event | T1070 Indicator Removal |
| DET-11 | Off-site redirect blocked | Low | `redirect.blocked` | every event, grouped by client | T1566.002 Spearphishing Link |

"Every event, grouped by" means a threshold of one: the first event opens an incident and later events for the same group raise its hit count while it is still open.

## What feeds each rule

| Event | Written by |
|---|---|
| `access.denied` | Ownership and role checks in the views (`security.deny`) |
| `csrf.denied` | The POST guard in `before_request` |
| `auth.failed`, `auth.throttled` | The sign-in view and its budgets |
| `input.suspicious` | `security.inspect_request()`, which looks for SQL, script, traversal and template signatures in query and form fields, and the search view for unknown sort keys |
| `mfa.failed` | The second-factor view |
| `privilege.tamper` | The profile view when a reserved field such as `role` is submitted, even when the rest of the form is invalid |
| `session.replayed` | `security.load_session()` when a revoked token is presented |
| `audit.chain_broken` | `flask --app sentinel verify-ledger` and the ledger page |
| `redirect.blocked` | `security.safe_next()` |

## Recorded without a rule of their own

These ledger events are written for investigation and export but do not open an incident by themselves:

| Event | Written by |
|---|---|
| `auth.reauth_failed` | A wrong current password on the passphrase change or second-factor enrolment |
| `session.revoked` | The session that sends the account's fifth wrong current password within 15 minutes is ended (detail `reason: re-authentication attempts`); the same event, with `reason: second-factor attempts`, follows five wrong codes in one pending sign-in |
| `auth.password_changed` | A successful passphrase change, with `other_sessions_ended` in its detail |
| `mfa.enrolled` | A successful second-factor enrolment, now with `other_sessions_ended` in its detail |
| `session.idle_expired` | `security.load_session()` when a session has been unused for more than 15 minutes |

No rule watches `session.revoked` either. What does raise an incident is the next step: when a revoked or signed-out token is presented again, `load_session()` writes `session.replayed` and DET-09 opens.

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

- All fourteen Sigma documents (eleven rules and three correlations) load with pySigma's `SigmaCollection` without errors.
- The Wazuh XML parses, and the tests check every DET rule's title, events, threshold and window against the engine.
- The purple run shows each hardened scenario opening the rule listed for it; see the [latest report](../evidence/purple-run/purple-report.md).
- The rules have not yet been run on a live Wazuh manager or a SIEM backend in this release. They are checked statically and against the engine only.
