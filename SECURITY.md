# Security policy

## Supported version

Only the latest release of the **hardened edition** is supported, currently 2.1.0. The training range is vulnerable on purpose; its ten weaknesses are documented in the [penetration test report](reports/PENTEST-REPORT.md) and are not bugs.

## Reporting a problem

If you find a way past a control in the hardened edition, or a way to reach the training range from anything other than loopback, please report it privately through GitHub's **Report a vulnerability** button on the repository's Security tab. If that button is not shown, open an issue that only asks for a private contact, without details. Include:

- the commit you tested,
- the edition and the exact request or steps,
- what you expected and what happened.

Leave real credentials and personal data out of reports. Use the synthetic accounts from `seed-demo`.

## Safe use

- Run both editions on your own machine only. Neither edition is designed to be exposed on a network.
- Never put real data into either edition.
- Keep `instance/` (databases and session keys) out of version control; `.gitignore` already does this.
- The accepted residual risks are listed in the [threat model](docs/THREAT-MODEL.md#residual-risks).
