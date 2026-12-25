# Security policy

## Supported version

Only the latest release of the **hardened edition** is supported, currently 2.3.0. The training range is vulnerable on purpose; its ten weaknesses are documented in the [penetration test report](reports/PENTEST-REPORT.md) and are not bugs.

## What to report, and what not to

| Not reportable: intentional range behaviour | Reportable: flaws in the hardened edition |
|---|---|
| Any of the ten weaknesses V-01 to V-10 in the training range (`MASAR_EDITION=range`): SQL injection in search, insecure direct object reference, stored script injection, cross-site request forgery on the account form, unlimited password guessing, username enumeration, open redirect, path traversal in documents, mass assignment of the role, verbose database errors | A way past any control in the hardened edition, including the same ten attacks succeeding there |
| The range's striped banner, `X-Masar-Edition: range` header, planted `MASAR{...}` flags, `range.objective` events and the script-readable `range_beacon` cookie | A detection rule that stays silent for the attack it is documented to catch, outside the blind spot written for that rule |
| Findings that need write access to the local database or session key file, which the [threat model](docs/THREAT-MODEL.md#residual-risks) already accepts | A way to reach either edition from anything other than loopback, or to make the hardened edition open a range data directory |
| The accepted limitations below | A way to change, remove or reorder audit events that `verify-ledger` does not report, other than removing the newest events (R-03) |
| | A secret, real credential or personal data anywhere in the repository or its history |

## Reporting a problem

Please report privately through GitHub's **Report a vulnerability** button on the repository's Security tab. If that button is not shown, open an issue that only asks for a private contact, without details. Include:

- the commit or release you tested,
- the edition and the exact request or steps,
- what you expected and what happened.

Leave real credentials and personal data out of reports. Use the synthetic accounts from `seed-demo`.

## Known limitations

These are known and accepted in 2.3.0. Each is explained, with what would change it, in the [threat model](docs/THREAT-MODEL.md).

- **Re-authentication budget per session (F-08).** Each session gets five wrong current passwords within 15 minutes; the fifth ends that session. The budget belongs to the session, so a thief who spends it cannot sign the real owner out or stop them changing their credentials. Someone holding several stolen sessions gets five guesses in each, but DET-12 counts failures per account and opens at three.
- **Idle timeout scope (F-11).** The 15-minute idle timeout stops only an idle thief; a stolen session that keeps sending requests lasts until the 30-minute absolute limit. A token ended by the idle timeout is ignored when presented again and does not open DET-09.
- **No external ledger checkpoint.** The audit ledger is tamper-evident, not tamper-proof. It shows that recorded history changed, but someone who can write the database file can rewrite every hash and the stored head, or remove the newest events, and only a head hash kept outside the database would show it.
- **Loopback only by design.** There is no TLS and no supported way to serve either edition on a network interface. `flask --app sentinel serve` is the only way to serve; `flask run` and debug mode are refused.
- **Single node, single SQLite file.** Sessions, sign-in budgets, the ledger and incidents live in one local database per edition, with no replication.

## Safe use

- Run both editions on your own machine only.
- Never put real data into either edition.
- Keep `instance/` (databases and session keys) out of version control; `.gitignore` already does this.
- To check a downloaded release, see [Verifying a release](docs/DEPLOYMENT.md#verifying-a-release).
