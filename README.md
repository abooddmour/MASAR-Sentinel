# MASAR Sentinel

**Unified Purple Team & Application Security Platform**

MASAR / RSEC Academy graduation project · Web Application Penetration Testing

MASAR Sentinel is a loopback-only Flask and SQLite lab for checking application security controls and following their evidence through a detection and remediation workflow. A synthetic records application provides sign-in, role-based access, scoped search, record creation and editing, account administration, audit events and an incident queue.

The packaged verification run traces a rejected form submission from its HTTP response and audit record through a detection-rule change, incident review and regression verdict. A side-by-side comparison includes the verified untrusted Host error-handling fix.


## Latest completed report


## Run locally

Install CPython 3.12 x64. On Windows PowerShell, run the following from the extracted project directory.

~~~powershell
py -3.12 -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
& $python -m unittest discover -s tests -v
& $python -m flask --app sentinel:create_app seed-demo
& $python -m flask --app sentinel:create_app serve
~~~

Open [the local workspace](http://127.0.0.1:8787/). The seeder prints generated passwords for the administrator and analyst. Use **Comparison** for three historical findings, rule coverage and missing links. Select **Evidence graph** to open the packaged proof and **Security activity** to inspect events in the current database. If using a Git checkout without release evidence, extract Evidence.zip to the project's evidence directory. [Installation on Linux and verifier commands](docs/DEPLOYMENT.md)

## Review

| Resource | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Trust boundaries, data flow and design limits |
| [Technical assessment](reports/ASSESSMENT.md) | Findings, controls, evidence IDs and retest matrix |
| [Final review addendum](reports/FINAL-REVIEW.md) | Supplemental defensive cases, classifications and limits |
| [Incident drill](reports/INCIDENT-RESPONSE.md) | Executed local triage and review |
| [Research](docs/RESEARCH.md) | Prior work, licensing and primary references |
| [Arabic study guide](Arabic-Study-Guide.md) | Preparation for a technical discussion |
| [Portfolio and demo](Portfolio.md) | Case study, CV, LinkedIn copy and demo script |


Original application code is MIT licensed. See [LICENSE](LICENSE).
