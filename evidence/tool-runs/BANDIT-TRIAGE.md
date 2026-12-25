# Bandit static analysis: triage

Bandit 1.9.4 was run over the `sentinel` package (`bandit -r sentinel`) on 22/12/2026 against version 2.2.0. It reported 12 results: 6 Medium and 6 Low, no High. Line numbers are as of that version. The raw output is in [bandit.txt](bandit.txt). Each result was read in context and classified below.

| # | Rule | Location | Classification | Reason |
|---|---|---|---|---|
| 1 | B608 SQL built from strings | `sentinel/detection.py:145` | False positive | Only `?` placeholders and a column name chosen in code from two fixed values (`client` or `actor`) are formatted in; every value is bound |
| 2 | B608 | `sentinel/views/auth.py:26` | False positive | The formatted fragment is one of two constants passed by the caller; the compared value is bound |
| 3 | B608 | `sentinel/views/soc.py:37` | False positive | The `WHERE` clause is assembled from fixed fragments after allow-listing state and severity; values are bound |
| 4 | B608 | `sentinel/views/soc.py:90` | False positive | The only formatted fragment is the constant `WHERE a.event = ?`; the event name is bound |
| 5 | B608 | `sentinel/views/workspace.py:74` | False positive | `ORDER BY` comes from the `SORTS` allow-list with a fixed default; the search text is bound and matched with `instr` |
| 6 | B608 | `sentinel/views/workspace.py:88` | Intended weakness | `_range_search` is the training range's search. It runs only when `weak("V-01")` or `weak("V-10")` is true, which never happens in the hardened edition. This is findings V-01 and V-10 |
| 7 | B404 subprocess import | `sentinel/purple.py:18` | Accepted | Used only to read the current commit with `git rev-parse` for the evidence report |
| 8 | B603 subprocess without shell | `sentinel/purple.py:293` | Accepted | Fixed argument list, no user input, `shell=False`, five-second timeout |
| 9 | B607 partial executable path | `sentinel/purple.py:293` | Accepted | `git` is resolved from `PATH` on the tester's machine; the call is informational and its failure is handled |
| 10 | B105 hard-coded password | `sentinel/purple.py:171` | False positive | The string `not the password at all` is the deliberately wrong password used by the username-enumeration test |
| 11 | B105 | `sentinel/purple.py:275` (column 12) | False positive | `attacker chosen passphrase 2026` is the new passphrase a thief tries to set in defence D-04. The test proves it is never accepted |
| 12 | B105 | `sentinel/purple.py:275` (column 63) | False positive | The same string, repeated in the confirmation field of that request |

**Result.** No exploitable issue in the hardened edition. The one real string-built query belongs to the training range by design, and the purple run, the HTTP walkthrough and sqlmap all confirm that it is unreachable in the hardened build.
