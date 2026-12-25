# Assessment methodology

This document explains how MASAR Sentinel was tested: the standards, the order of work, the tools, and what counts as proof. The results are in the [penetration test report](../reports/PENTEST-REPORT.md); the rules of engagement are in its section 2.

## Standards

| Purpose | Standard |
|---|---|
| Test cases and their identifiers | OWASP Web Security Testing Guide (WSTG) 4.2 |
| Requirements the hardened edition is held to | OWASP Application Security Verification Standard (ASVS) 5.0, see [ASVS-COVERAGE.md](ASVS-COVERAGE.md) |
| Classification | OWASP Top 10:2025 and CWE |
| Severity | CVSS v3.1 base score |
| Attacker behaviour and detection mapping | MITRE ATT&CK |
| Process | NIST SP 800-115 phases: planning, discovery, attack, reporting |

## Phases

1. **Planning.** Scope, targets, accounts, time window and stop conditions agreed and written down before any request was sent (report section 2).
2. **Discovery and mapping.** Every route of both editions listed from the application map and the console navigation. Each form, parameter and cookie recorded with the role that can reach it.
3. **Testing.** Each WSTG category that applies to the application was worked through by hand over HTTP: identity and authentication (ATHN, IDNT), authorisation (ATHZ), session management (SESS), input validation (INPV), error handling (ERRH) and client-side behaviour (CLNT).
4. **Exploitation to proof.** A weakness was only reported as a finding once it reached its objective: a planted flag read, or a `range.objective` event written by the application itself. A suspicious response on its own was never enough.
5. **Detection check.** Every attack was replayed unchanged against the hardened edition to confirm two separate things: the control refused it, and the expected detection rule opened an incident.
6. **Tool-assisted confirmation.** Manual results were cross-checked with established tools (below), and the source of the hardened edition was scanned statically.
7. **Reporting and retest.** Findings were written up with root cause, expected and observed behaviour, proof level and remediation. After the security review fixes, the whole set was run again, and CI now repeats it on every push. The fixes from the 2.1.0 review are retested by the edition tests listed in section 8 of the report, and the fixes from the differential security review of 2.1.0 (findings F-01 to F-12) by the tests listed in section 9.
8. **Differential review.** Before 2.2.0, the changes that made up 2.1.0 were reviewed as a diff against five attacker models: a stolen session, a stolen half session (password passed, code not yet given), a second device of the same account, an operator starting the server the wrong way, and many requests at once. Each claim was confirmed by reading the code and, where possible, by a throwaway probe against a disposable laboratory. Every fix then got a test that exercises the attack.

## Tools

| Tool | Version | Used for | Output |
|---|---|---|---|
| Manual HTTP walkthrough (`tools/http_walkthrough.py`) | in repository | Every finding sent over real TCP to `flask serve` on 127.0.0.1:8807 (hardened) and 8808 (range), raw exchanges recorded | [`evidence/http-walkthrough`](../evidence/http-walkthrough) |
| sqlmap | 1.10.12 | Independent confirmation of V-01, and of its absence in the hardened edition | [`evidence/tool-runs`](../evidence/tool-runs) |
| Bandit | 1.9.4 | Static analysis of the `sentinel` package, every result triaged | [`evidence/tool-runs/BANDIT-TRIAGE.md`](../evidence/tool-runs/BANDIT-TRIAGE.md) |
| pip-audit | 2.10.1 | Known vulnerabilities in the locked dependencies | CI job `supply-chain` |
| Headless Chromium with axe-core (`tools/capture_console.py`) | Chromium bundled with Playwright 1.66.0, axe-core 4.14.1 | Console screenshots and an accessibility scan of the main console pages | CI job `console`, [`docs/media/screens`](media/screens) |
| Purple run (`flask --app sentinel purple-run`) | in repository | The ten attacks and four defence probes (D-01 to D-04) against both editions, sealed with SHA-256 | [`evidence/purple-run`](../evidence/purple-run) |
| Detection fixtures (`tests/test_detection_fixtures.py`) | in repository | 40 cases replayed into an empty ledger: for every rule a match, a benign lookalike and an incomplete event, plus a spread case for each counted rule | Test output in CI |
| gitleaks | 8.30.1 | Secret scan of every commit in the history | CI job `secrets` |
| OWASP ZAP baseline | 2.17.1 | Passive scan of a seeded hardened edition on loopback; the training range is never scanned | CI job `zap-baseline`, alert table in the job summary |
| OpenSSF Scorecard | scorecard-action 2.6.0 | Repository and supply-chain practices, weekly | Workflow `scorecard.yml` |

## Evidence standard

| Level | Meaning | Example |
|---|---|---|
| **Proven** | The objective was reached and the application recorded it: the flag appeared in a response, or a `range.objective` or audit event exists in the database | V-09: the stored role reads `administrator` after one request |
| **Inferred** | The behaviour is shown, but its full impact is reasoned rather than demonstrated end to end | V-03: the script runs and the cookie is readable; sending it to another host was not attempted, because the range has no outbound route |

Every finding in the report states which level it reached.

## Severity

CVSS v3.1 base scores were calculated for the training range as deployed: loopback only, synthetic data. The vectors are written as if the application were reachable by its normal users (`AV:N`), because that is the realistic exposure of the same code in production. Environmental scores were not applied.

## Limits

- One tester, one machine. No social engineering, no denial of service beyond the sign-in budget, no testing of the operating system, Python runtime or third-party packages beyond the dependency audit.
- The detection content was checked against the engine and statically; it has not yet been run inside a live Wazuh manager or SIEM.
- Automated scanners were used to confirm, not to discover. Their absence of findings is not treated as proof of absence. The ZAP baseline in CI is passive: it reads responses and does not attack.
