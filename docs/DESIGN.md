# Console design: "strata"

Design 3 of the MASAR Sentinel console. It is server-rendered HTML with one stylesheet, no JavaScript and a strict Content Security Policy (no inline style or script), so every visual decision below lives in `sentinel/static/sentinel.css` and the Jinja templates.

## The idea

The audit ledger is a chain of events, each sealed with the hash of the one before it. The console draws that chain as strata: the newest layer on top, resting on and sealed to the layers beneath. The colours stay out of the way: neutral graphite surfaces, one violet accent for what you can act on, and state colours that mean one thing each.

| Token | Value | Used for |
|---|---|---|
| `--bg`, `--side`, `--panel` | `#101012`, `#0b0b0d`, `#18181b` | surfaces |
| `--accent` | `#a794ff` | primary actions, links, current page, the ledger head |
| `--danger` | `#ff6f91` | the training range, exploited, critical |
| `--ok` | `#52d399` | the hardened edition, blocked, held, intact |
| `--high` | `#ffa24c` | high severity, denied and observed outcomes |
| `--ink`, `--muted` | `#f2f2f4`, `#ababb4` | text |

## Principles

1. **The twin is always visible.** A band above every page names the edition in words; the sidebar repeats it as a chip; the range band is striped red. On the overview and the assurance page a twin band shows both editions' results side by side, joined by the evidence seal.
2. **Evidence over decoration.** Every number on screen comes from the ledger or the sealed purple-run bundle. Ratio bars only ever sit next to the number they show.
3. **One family of type and icons.** Atkinson Hyperlegible Next and Mono, on a fixed 1.2 scale. Icons are one authored set on a 24 px grid with a 1.6 stroke, referenced from an inline sprite.
4. **One authored motion.** On the sign-in and second-factor pages the four ledger layers settle into place once, and the newest link in the sidebar pulses once. Nothing moves when the system asks for reduced motion. Hover and focus changes take 150 ms.

## Layout

- A 16.5 rem sidebar holds the brand, the edition chip, navigation in three groups (Workspace, Operations, Assurance), the newest four ledger links and the signed-in account. Under 960 px it becomes a top bar with scrolling navigation.
- Pages open with a title, one line on what the page is for, and their main action on the right.
- Panels carry a header with a hairline beneath it. Tables use header cells and tabular numbers, and on a phone they scroll sideways instead of crushing their columns.

## Accessibility

- Every text colour is checked at 4.5:1 or more against every surface it sits on, and control borders at 3:1 (WCAG 2.2 AA, 1.4.3 and 1.4.11).
- Focus is a 2 px accent outline on every interactive element; there is a skip link; the current page is marked with `aria-current`.
- State is never carried by colour alone: verdicts carry an icon and a word, severities a word, the edition a sentence.
- CI captures the main console pages of both editions with headless Chromium and fails on any critical axe finding. The latest run found no violations on any captured page.

## Before and after

Screenshots of design 2 are in [`docs/media/before`](media/before) and of design 3 in [`docs/media/screens`](media/screens), both captured by the same workflow from the same seeded data.
