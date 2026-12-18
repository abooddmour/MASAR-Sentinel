# Purple run report

Sentinel 2.0.0 · commit `4d7a24403e73` · 2026-12-18T07:29:00+00:00

- Training range exploited: **10/10**
- Hardened edition blocked: **10/10**
- Hardened edition detected: **10/10**
- Controls never weakened held: **3/3**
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

## Ledger heads

- range: 60 events, head `4cc43e6da14918c19f96fd2b0fbb091aa00aa1d199b464437c6cb354d653d699`, chain intact
- hardened: 67 events, head `c78d03f38bc0bec87b9df56f6a1b13c15972f21ec5331c8bb3293c57995279d4`, chain broken at 53

The hardened ledger is broken on purpose by scenario D-03, which rewrites the stored record of the V-09 escalation attempt to prove that tampering is detected.
