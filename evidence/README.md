# Evidence

`purple-run/` holds the latest sealed purple-run bundle:

| File | Content |
|---|---|
| `purple-report.json` | Every scenario with its request, response, flags, incidents and verdict |
| `purple-report.md` | The same results as a readable table |
| `ledger-range.ecs.jsonl` | The training range's audit ledger in Elastic Common Schema |
| `ledger-hardened.ecs.jsonl` | The hardened edition's audit ledger in Elastic Common Schema |
| `incidents-hardened.json` | Incidents the hardened edition opened |
| `manifest.json` | SHA-256 of each file; the console's seal is the SHA-256 of this manifest |

Check the bundle:

```bash
flask --app sentinel verify-evidence evidence/purple-run
```

Make a fresh one:

```bash
flask --app sentinel purple-run evidence/purple-run
```

The hardened ledger in the bundle is broken on purpose: scenario D-03 rewrites the stored record of the V-09 escalation attempt to prove that `verify-ledger` and DET-10 catch it. All data is synthetic. The seal proves integrity against a value you already trust; it is not a signature (see residual risk R-04 in the threat model).

## Other evidence

| Folder | Content | How to recreate |
|---|---|---|
| `http-walkthrough/` | Every finding sent over real HTTP to both editions served with `flask serve`: raw requests and responses (session tokens shortened), the incidents the hardened edition opened, and `summary.json` | `python tools/http_walkthrough.py evidence/http-walkthrough` |
| `tool-runs/` | sqlmap 1.10.12 against `GET /records?q=` in both editions, Bandit 1.9.4 over the `sentinel` package, and the triage of every Bandit result | `python tools/sqlmap_evidence.py evidence/tool-runs` (each log starts with the exact sqlmap command); `bandit -r sentinel > evidence/tool-runs/bandit.txt`; triage in `BANDIT-TRIAGE.md` |

sqlmap confirms the injection point and the database engine. Reading another account's records is proven by the purple run and the HTTP walkthrough (the flag is read), because the search box keeps only 100 characters, which is shorter than sqlmap's blind extraction payloads.

The purple-run bundle was recorded on 25/12/2026 against Sentinel 2.3.1; the other evidence on 22/12/2026 against 2.2.0.
