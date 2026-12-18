# Purple run report

Sentinel 2.0.0 · commit `060cab807749` · 2026-12-18T07:01:49+00:00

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

- range: 56 events, head `6ed94d5f29cb8f9028b8c5a2e1816a51975588b76e692e77b38f1036928eac8c`, chain intact
- hardened: 12 events, head `eae8020a434bd6ce50faa4861019f9c70a1c0a7da2687fbf8ea19e73324e218c`, chain broken at 12

The hardened ledger is broken on purpose by scenario D-03, which edits one stored event to prove that tampering is detected.
