# Purple run report

Sentinel 2.2.0 · commit `56fc237b06b6` · 2026-12-22T08:24:29+00:00

- Training range exploited: **10/10**
- Hardened edition blocked: **10/10**
- Hardened edition detected: **10/10**
- Controls never weakened held: **4/4**
- Overall: **PASS**

| Code | Weakness | WSTG | Range | Hardened | Incident rules | Verdict |
|---|---|---|---|---|---|---|
| V-01 | SQL injection in record search | WSTG-INPV-05 | exploited | blocked | DET-06 | PASS |
| V-02 | Insecure direct object reference | WSTG-ATHZ-04 | exploited | blocked | DET-01, DET-05 | PASS |
| V-03 | Stored cross-site scripting | WSTG-INPV-02 | exploited | blocked | DET-06 | PASS |
| V-04 | Cross-site request forgery | WSTG-SESS-05 | exploited | blocked | DET-02 | PASS |
| V-05 | Unlimited password guessing | WSTG-ATHN-03 | exploited | blocked | DET-03 | PASS |
| V-06 | Username enumeration | WSTG-IDNT-04 | exploited | blocked | DET-04 | PASS |
| V-07 | Open redirect after sign-in | WSTG-CLNT-04 | exploited | blocked | DET-11 | PASS |
| V-08 | Path traversal in the document library | WSTG-ATHZ-01 | exploited | blocked | DET-06 | PASS |
| V-10 | Verbose database errors | WSTG-ERRH-01 | exploited | blocked | DET-06 | PASS |
| V-09 | Mass assignment of the role field | WSTG-ATHZ-03 | exploited | blocked | DET-08 | PASS |

| Code | Control never weakened | Rules | Verdict |
|---|---|---|---|
| D-01 | Second-factor guessing | DET-07 | PASS |
| D-02 | Revoked session replay | DET-09 | PASS |
| D-03 | Audit ledger tampering | DET-10 | PASS |
| D-04 | Re-authentication guessing with a stolen session | DET-12 | PASS |

## Ledger heads

- range: 56 events, head `a310274b2676b1a5d2046280b586afa65ba98f572ecc04c31bcbd66dda226881`, chain intact
- hardened: 75 events, head `b2df2a76c8cd44b8feb857a98d5a0a403ded32ef141bbb23a1b651030af2eadd`, chain broken at 53

The hardened ledger is broken on purpose by scenario D-03, which rewrites the stored record of the V-09 escalation attempt to prove that tampering is detected.
