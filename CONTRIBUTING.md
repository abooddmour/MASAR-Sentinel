# Contributing

MASAR Sentinel is proprietary software owned by Abdel Rahman Wasfi Fawwaz Aldhmour, see [LICENSE](LICENSE). Outside contributions are accepted only with his prior written agreement, and any contribution he accepts becomes part of the project under his ownership.

These notes are the rules the project follows. It is small on purpose, so a few rules keep it that way.

1. Use Python 3.12 or 3.13 and install from the lock: `python -m pip install --require-hashes --only-binary=:all: -r requirements.lock`.
2. Run the suite before opening a pull request: `PYTHONPATH=. python -m unittest discover -s tests -t tests`.
3. Run the purple run when you touch a control, a detection or the range: `flask --app sentinel purple-run out/`. It must still report 10/10 exploited in the range, 10/10 blocked and detected in the hardened edition, and 4/4 defences held.
4. Every weakened line in the range sits behind `weak("V-xx")`. Never add a weakness without a code in `config.WEAKNESSES`, an attack in `purple.ATTACKS`, an expected rule in `purple.EXPECTED` and a test.
5. A new detection needs its rule in `detection.RULES` with its known false positives and its blind spot, a `match`, a `benign` and an `incomplete` case in `tests/fixtures/detections.json` (plus a `benign-spread` case for a counted rule), a purple-run scenario or defence probe that opens it, and a triage section in `docs/RUNBOOK.md`. Then run `flask --app sentinel export-detections` to regenerate the Sigma files, the Wazuh rules, the ATT&CK Navigator layer and `detections/README.md`; never edit them by hand. `tests/test_ledger.py` fails if they differ from the catalogue, and `tests/test_detection_fixtures.py` fails if a rule lacks a fixture case.
6. Keep templates free of inline `style` and `script` so the Content Security Policy stays strict.
7. To change dependencies, edit `requirements.in` and regenerate the lock with `uv pip compile requirements.in --universal --generate-hashes -o requirements.lock`.
8. Use synthetic data only, in code, tests, screenshots and evidence.
9. Pin every GitHub Action to a full commit SHA with the version in a comment, and keep secrets out of the history: CI runs gitleaks over every commit.
