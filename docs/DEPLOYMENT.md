# Running MASAR Sentinel locally

Both editions run on your own machine, on 127.0.0.1 only. There is no supported way to expose either edition on a network, and the training range must never be exposed.

## Requirements

- CPython 3.12 or 3.13, 64-bit, on Windows, Linux or macOS.
- Under 30 MB of disk for the virtual environment.

The dependencies are pinned with hashes in `requirements.lock` (generated from `requirements.in` with `uv pip compile --universal --generate-hashes`), so the same files install on every platform.

## Install

Linux and macOS:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
python -m pip check
```

Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
python -m pip check
```

## Start the hardened edition

```bash
flask --app sentinel seed-demo
flask --app sentinel serve
```

`seed-demo` fills an empty data directory with synthetic accounts and records and prints, once, the passwords, the administrator's second-factor secret and its recovery codes. Add the secret to any authenticator app. Open <http://127.0.0.1:8787> and sign in as `demo-admin` or `demo-analyst`.

For a blank workspace without synthetic data, create your own account instead:

```bash
flask --app sentinel add-user yourname --role administrator
```

Administrators enrol a second factor at their first sign-in.

Serve either edition with `flask --app sentinel serve`. It always binds 127.0.0.1, without the reloader or the interactive debugger, and it is the only supported way to serve. `create_app` refuses to start in debug mode (`FLASK_DEBUG=1`) and refuses to load under Flask's built-in `run` command at all, because `flask run` can bind any interface and can load the Werkzeug debugger with `--debugger` even when debug mode is off. The debugger wraps the application from outside and would run beyond the loopback guard. If the application is ever loaded by another server anyway, every request from a non-loopback client still gets 403 and every untrusted Host header 400.

## Start the training range

```bash
MASAR_EDITION=range flask --app sentinel seed-demo
MASAR_EDITION=range flask --app sentinel serve
```

PowerShell: run `$env:MASAR_EDITION = "range"` first, then the two commands without the prefix.

The range listens on <http://127.0.0.1:8788>, shows a striped banner on every page and lists its ten objectives at `/range` after sign-in. It keeps its own database and signing key, and refuses to start on a data directory that belongs to the hardened edition.

### Running both editions at once

Browsers keep cookies per host, not per port, so the hardened edition on port 8787 and the range on port 8788 share one cookie jar for 127.0.0.1, and `SameSite=Strict` does not separate them because they count as the same site. The separation rests on other controls:

- The session cookies have different names (`masar_hardened` and `masar_range`) and each edition signs its cookie with its own key, so a range cookie never verifies on the hardened edition.
- Anti-forgery tokens are held in each edition's own signed session, so a form posted from the range to the hardened edition is refused.
- The script-readable `range_beacon` cookie that the range sets for objective V-03 is limited to the `/records` path. The hardened edition receives it on its own `/records` pages and ignores it.
- Port numbers are part of the origin, so a script stored in the range cannot read hardened pages. It can still set or delete cookies for 127.0.0.1, which at worst replaces the hardened session cookie with one that fails its signature and signs you out.

For the cleanest separation, use a separate browser profile, or a private window, for the range.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `MASAR_EDITION` | `hardened` | `hardened` or `range` |
| `MASAR_DATA_DIR` | `instance/<edition>` | Database and session key. A data directory is stamped with the edition that created it, and the other edition refuses to open it. A data directory created by 2.0 is upgraded in place to schema 3 at the next start; one created by 1.x is refused |
| `MASAR_EVIDENCE_DIR` | `evidence/purple-run` | Bundle shown on the assurance page |
| `MASAR_SECRET` | generated | Session signing key, at least 32 characters. Each edition derives its own key from it, so a range cookie never verifies on the hardened edition. When unset, a key is generated once and stored as `session.key` with mode 0600 |

## Day-to-day commands

```bash
flask --app sentinel verify-ledger              # recompute the audit hash chain
flask --app sentinel export-audit --ecs > a.jsonl
flask --app sentinel purple-run out/            # attack both editions in throwaway sandboxes
flask --app sentinel verify-evidence out/       # check a sealed bundle
flask --app sentinel export-detections          # rewrite Sigma, Wazuh, the ATT&CK Navigator layer and the rule reference in detections/
PYTHONPATH=. python -m unittest discover -s tests -t tests
```

The purple run never touches your own data directories; it builds two temporary laboratories and deletes them afterwards.

## Sessions and credential changes

- A session ends after 15 minutes without use and after 30 minutes at most. A form submitted after the idle timeout sends you to sign in again; nothing in it is saved.
- To turn on two-factor sign-in, open **Account**, confirm your current password, then add the key that is shown once and confirm a six-digit code. Reloading the page does not show the key again; confirm your password again for a new one.
- Changing the passphrase or enrolling a second factor signs out every other session of the account.
- Five wrong current passwords for one account within 15 minutes end the session that sent them. Until that window passes, any further attempt on that account, from any session, ends that session too; signing in again still works.

## Verifying a release

Each published release carries the source archive, a CycloneDX SBOM of the locked dependencies, `SHA256SUMS` and a build provenance attestation. With the GitHub CLI:

```bash
sha256sum -c SHA256SUMS
gh attestation verify masar-sentinel-<tag>.tar.gz --repo abooddmour/MASAR-Sentinel
```

## Reset

Stop the server with Ctrl+C and delete `instance/hardened` or `instance/range`. The next `seed-demo` starts fresh.
