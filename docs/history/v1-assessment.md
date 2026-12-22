# Defensive web application assessment

This page records the assessment of version 1; its screenshots are kept at the [last version 1 commit, `15ff919`](https://github.com/abooddmour/MASAR-Sentinel/tree/15ff919c59a9a1b6dde0b583c86c66d207632dbb/docs/media) and linked below.

## Authorization and method

The project owner authorized testing in the synthetic laboratory. The execution covered an in-process Flask fixture and the separately launched IPv4 loopback process. It included expectation-based control verification, source inspection of observed defects, corrective changes, retests, positive controls and artifact integrity validation. The checks use selected authentication, authorization, session, CSRF, error-handling and logging topics from WSTG and ASVS. Full ASVS conformance and exploit-based assessment are outside the verified scope. [WSTG](https://wstg.owasp.org/) · [ASVS](https://asvs.owasp.org/)

## Findings and disposition

| ID | Observed baseline | Risk | Root cause and change | Retest |
|---|---|---|---|---|
| FND-01 | A CSRF-denied request produced HTTP 403, with no write. The audit event had no corresponding incident. | Medium for this lab's monitoring objective. A reviewer waiting on the queue could miss repeated denials. CWE-778 is related visibility context. | Baseline detection policy omitted the logged event. Added DET-02 for csrf.denied. | CTL-06, CTL-07 and CTL-10. The request stayed blocked. The correlated incident was opened, reviewed and audited. |
| FND-02 | Five failed sign-ins led to a 429 on the next attempt. The throttle event existed in the audit log without an incident. | Low. A local analyst could overlook throttling without reviewing raw logs. CWE-778 is related visibility context. | Baseline policy omitted auth.throttled. Added DET-03. | CTL-13 and CTL-14. The sixth attempt remained blocked and the correlated rule opened an incident. |
| FND-03 | Untrusted Host rejection reached a custom error handler and surfaced as HTTP 500. | Low. Expected boundary rejection was recorded as a server fault. CWE-755. | Flask had no URL adapter after Host validation failed. The general HTML error template tried to build a URL. Handle the routing SecurityError with a plain 400. | CTL-15 and the unit suite. The same check returned 400 and the normal workspace continued to render. |

Risk is qualitative and specific to this single workstation with synthetic data. The scope provides no evidence of unauthorized record disclosure or a CSRF bypass. [CWE-778](https://cwe.mitre.org/data/definitions/778.html) · [CWE-755](https://cwe.mitre.org/data/definitions/755.html)

## Evidence index

| IDs | Evidence |
|---|---|
| EV-01–02 | Baseline expectations, HTTP outcomes and audit export |
| EV-03–04 | Retest expectations, request and incident identifiers, and audit export |
| EV-05–07 | Git changes, automated results, and derived graph |
| EV-08–12 | Live listener and HTTP health, desktop views and mobile viewport |
| EV-13–14 | Dependency installation and release checks |
| EV-15 | Hosted CI results when included |
| EV-16 | Browser checks and renderer version |

The retest also checks legitimate authorization and usability. The administrator reads the same record the analyst cannot read. The analyst uses a valid form token, saves and searches their own record. Unittest covers state changes, session revocation, error envelopes, idempotent review and evidence tampering.

## Limitations

SQLite, application telemetry and the manifest are within a single local trust domain. There is no external signature, immutable log storage or validated Wazuh ingestion. The Flask lab runs over loopback HTTP. It has no distributed identity provider, MFA, production TLS or penetration-test harness. The before/after data concern a defensive baseline and selected remediations.


## Paired access observation

Two signed-in Chrome contexts opened synthetic record 2. The analyst received HTTP 403. The administrator received HTTP 200 and saw the seeded title. The denied request matched access.denied and DET-01, creating a New incident. The linked images are crops of the original browser captures.

| Analyst denial | Administrator access |
|---|---|
| [Analyst response, HTTP 403 Forbidden](https://github.com/abooddmour/MASAR-Sentinel/blob/15ff919c59a9a1b6dde0b583c86c66d207632dbb/docs/media/deny.png) | [Administrator record form with the seeded title](https://github.com/abooddmour/MASAR-Sentinel/blob/15ff919c59a9a1b6dde0b583c86c66d207632dbb/docs/media/allow.png) |

[Analyst identity detail from the original denial screenshot](https://github.com/abooddmour/MASAR-Sentinel/blob/15ff919c59a9a1b6dde0b583c86c66d207632dbb/docs/media/identity.png)

The historical retest correlated two DET-01 incidents, one DET-02 incident and one DET-03 incident in its own database. Counts and incident numbers apply only to the fixture that produced them.

[Rule-to-test and incident counts in the historical replay](https://github.com/abooddmour/MASAR-Sentinel/blob/15ff919c59a9a1b6dde0b583c86c66d207632dbb/docs/media/coverage.png)
