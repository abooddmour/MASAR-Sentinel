# Architecture and scope

The owned assessment perimeter comprises this project's source, ephemeral Flask fixtures and the local process listening on IPv4 127.0.0.1. Data and credentials are synthetic. Third-party systems, networks outside the host, and personal records are out of scope. Assessment and deployment were confined to the local workstation.

~~~mermaid
flowchart LR
  Browser[Local browser] -->|HTTP loopback| Web[Flask and Jinja]
  Web --> Guard[Session, role, CSRF and ownership checks]
  Guard --> SQLite[(SQLite records and audit journal)]
  SQLite --> Rules[Application detection rules]
  Rules --> Queue[Administrator incident review]
  Runner[Isolated verification fixtures] --> Raw[HTTP results, audit JSONL and Git]
  Raw --> Manifest[SHA-256 manifest]
  Manifest --> Proof[Verification summary and evidence graph]
  Proof --> Web
~~~

| Boundary | Enforcement | Limitation |
|---|---|---|
| Network | Local serve command binds to 127.0.0.1. The app checks peer and Host values. | Other local processes can reach it. HTTP is restricted to local use. |
| Identity | Scrypt hashes, expiring random session IDs stored as SHA-256 digests, revocation on sign-out and account-state change. | No MFA, self-service password rotation or recovery. |
| Authorization | Server checks role and ownership. Analyst can create and edit owned records. Administrator can see all records and manage users. | Two roles and one ownership boundary. |
| Requests | Per-session CSRF tokens, constant-time comparison, Jinja escaping, bound SQL values, size limits, and defensive headers. | Verification applies to documented routes and fixtures. |
| Sign-in | Five failures in 60 seconds trigger a 429 on the next attempt. SQLite serializes attempts. | Shared single-host budget can delay a legitimate sign-in. |
| Telemetry | UTC, request ID, actor ID, operation, resource and outcome. Incidents and triggering audit events share a transaction. | Coverage depends on specific rules and locally stored events. |
| Evidence | Summaries require matching artifact hashes. Verified files are available to signed-in users. | A local operator controls the manifest. No external signature or write-once archive. |

Packaged proof documents the assessment. Live record counts and the activity page reflect the current database. Browser captures use disposable synthetic fixtures.
