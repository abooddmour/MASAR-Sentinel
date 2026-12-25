# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- Primary: security reviewers who open the repository and run the console on their own machine to judge the work: hiring managers for application security and SOC roles, penetration testers, detection engineers and the MASAR programme assessors.
- In the product itself: an administrator working incidents (triage, ledger, detections, evidence) and an analyst keeping case records.
- Situation: a laptop on a desk, a dark room or an office, reading for minutes rather than seconds, often comparing the two editions side by side.

## Product Purpose

Answer one question with evidence: when an attack is attempted against a web application, does the defence stop it, and does someone find out. Success is a reviewer who can see, within a minute, that the same attack succeeds on one twin and is refused, sealed and turned into an incident on the other.

## Positioning

One codebase built as two editions, a training range with ten controls switched off behind `weak("V-xx")` gates and a hardened edition, attacked by the same purple run and sealed in a SHA-256 manifest. The audit ledger is hash-chained and the detection rules ship as Sigma and Wazuh generated from the engine.

## Operating Context

Runs on loopback only, from a terminal (`flask --app sentinel serve`). Read next to the README, the penetration test report, the threat model and the sealed evidence bundle. Screenshots of the console appear in the README and in a LinkedIn carousel.

## Capabilities and Constraints

- Server-rendered Flask and Jinja. No JavaScript at all, and a strict Content Security Policy: no inline style, no inline script, one stylesheet, self-hosted fonts.
- Pages: sign-in and second factor, overview, records, documents, account and two-factor setup, incidents and incident detail, activity, ledger, detections, people, purple-run assurance, range briefing.
- Every account and all data are synthetic.
- Accessibility: WCAG 2.2 AA, checked by axe in CI on every page of both editions.

## Brand Commitments

- Name: MASAR Sentinel. Author and owner: Abdel Rahman Wasfi Fawwaz Aldhmour, public name Abood Dmour. Every page carries the copyright line.
- Identity rooted in the Jordanian landscape (inferred from the existing stylesheet and kept): basalt of the Harrat, sandstone of Wadi Rum, rose stone of Petra, juniper of Ajloun; a contour map on sign-in; Atkinson Hyperlegible fonts.
- The training range must always look unmistakably different from the hardened edition, in words as well as colour.

## Evidence on Hand

The sealed purple-run bundle, the HTTP walkthrough transcripts, sqlmap and Bandit logs in `evidence/`; the penetration test report in `reports/`. No customers, deployments or testimonials exist, and none may be invented.

## Product Principles

- Evidence over claims: every figure on screen comes from the ledger or the sealed bundle.
- The twin is the story: range and hardened are always shown against each other.
- Calm under load: an analyst reading an incident should never hunt for the next action.
