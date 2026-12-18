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

## Start the training range

```bash
MASAR_EDITION=range flask --app sentinel seed-demo
MASAR_EDITION=range flask --app sentinel serve
```

PowerShell: run `$env:MASAR_EDITION = "range"` first, then the two commands without the prefix.

The range listens on <http://127.0.0.1:8788>, shows a striped banner on every page and lists its ten objectives at `/range` after sign-in. It keeps its own database and signing key, and refuses to start on a data directory that belongs to the hardened edition, so nothing you do there touches the hardened edition.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `MASAR_EDITION` | `hardened` | `hardened` or `range` |
| `MASAR_DATA_DIR` | `instance/<edition>` | Database and session key. A data directory is stamped with the edition that created it, and the other edition refuses to open it |
| `MASAR_EVIDENCE_DIR` | `evidence/purple-run` | Bundle shown on the assurance page |
| `MASAR_SECRET` | generated | Session signing key, at least 32 characters. Each edition derives its own key from it, so a range cookie never verifies on the hardened edition. When unset, a key is generated once and stored as `session.key` with mode 0600 |

## Day-to-day commands

```bash
flask --app sentinel verify-ledger              # recompute the audit hash chain
flask --app sentinel export-audit --ecs > a.jsonl
flask --app sentinel purple-run out/            # attack both editions in throwaway sandboxes
flask --app sentinel verify-evidence out/       # check a sealed bundle
PYTHONPATH=. python -m unittest discover -s tests -t tests
```

The purple run never touches your own data directories; it builds two temporary laboratories and deletes them afterwards.

## Reset

Stop the server with Ctrl+C and delete `instance/hardened` or `instance/range`. The next `seed-demo` starts fresh.
