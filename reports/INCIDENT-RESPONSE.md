# Local incident response exercise

**Exercise** · Request-integrity alert · FND-01 / DET-02

**Scope** · Fresh synthetic retest fixture and application administrator role

The operator conducted a controlled exercise through the retest runner. The runner checks that the form action returns HTTP 403 and verifies that the record count stays stable. It associates the response's X-Request-ID with the denial event in SQLite, verifies the incident, opens the administrator activity view and marks the incident Reviewed. It verifies the corresponding audit action in SQLite and exports the timeline.

| Step | Observed result | Evidence |
|---|---|---|
| Detect | DET-02 matched csrf.denied and created an incident tied to the same audit ID. | EV-03 csrf_detection and EV-04 |
| Assess and contain | The request was rejected with HTTP 403. The observed record count stayed stable. | EV-03 CTL-06 |
| Review | The synthetic administrator reviewed the incident. A separate event recorded that action. | EV-03 CTL-10 and EV-04 incident.reviewed |
| Restore and validate | Token-bearing record creation and search continued to work. | EV-03 CTL-08 |
| Learn | The baseline produced an audit event without an incident. The rule mapping was added and retested. | EV-01–05 |

The timestamps and incident, event and request identifiers are in the evidence artifacts. This was an executed local drill. It demonstrated application response and review, with no confirmed compromise, forensic preservation requirement or external escalation. [NIST incident response recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
