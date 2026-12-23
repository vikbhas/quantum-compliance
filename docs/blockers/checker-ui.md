# Blocker: checker-ui, gate G-15

Status: **closed** on 2026-12-23 by `.reviews/checker-ui/g-15/verdict-pass7.md` (SHIP). Nothing is blocked by this file any more.

## What it was

Pass 4, the last of the 4 rounds in CLAUDE.md, ended with NOT SHIP. The user then allowed three more passes on 2026-12-23. Each was for one point
in the README runbooks; no CRITICAL, HIGH or MEDIUM finding was open.

| Pass | Point | Result |
| --- | --- | --- |
| 5 | SEC-checker-ui-p9-1: false text about an error of the key command | closed; p10-1 was new |
| 6 | SEC-checker-ui-p10-1: a corrected address could delete the row of another person | closed; p11-2 was new |
| 7 | SEC-checker-ui-p11-2: a false sentence about what the database server's log can hold | closed |

No waiver was given.

## What stays open

Items with owner and deadline: `docs/decisions/checker-ui.md`, "Open items after G-15". The other gates in ADR 0003 §6 to §9 still apply. Closing G-15 does
not approve a public or production deployment, share links or mail.
