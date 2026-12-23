# Security audit: checker-ui, gate G-15, pass 4 (security-auditor, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. PostgreSQL 17.11 (CI image digest, own container, data in memory), own Redis 7.2.7 on other ports, macOS, Node 22.23.5, `psql` from Postgres.app.

**Counts:** CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 2. In my view nothing blocks this commit, and nothing blocks the first production run of the app or the worker.

| ID | Kind | Blocks this commit | Blocks production |
| --- | --- | --- | --- |
| SEC-checker-ui-p9-1: the key command in step 2 has the directory without quotes | Defect (rare, fails safely) | No; the judge should rule on one sentence, see the finding | No |
| SEC-checker-ui-p9-2: a `mktemp` that reports success but prints nothing makes step 1 name the current directory | Possible improvement | No | No |

## Findings

### [INFO] The key command in step 2 has the directory without quotes
- ID: SEC-checker-ui-p9-1
- Severity: INFO
- Location: README.md, "Before a runbook", step 2 (`... <directory>/request.txt > <directory>/key.txt`); step 5 has quotes since pass 4
- Evidence: bash 3.2 and zsh, directory `.../my files/tmp.a`. The shell redirects to `.../my`, and Node gets `.../my` as the file to read.
  - `.../my` does not exist: an empty file `my` is created, exit code 1, "not one valid address", no `key.txt`.
  - `.../my` is a directory (the usual case next to `my files`, if any): "Is a directory", exit code 1.
  - `.../my` is a file of the operator: **it is emptied** ("OWN FILE CONTENT" became an empty file), exit code 1.
  - Complete runbook with such a directory: `ok` = `f`, `DELETE 0`, row still there. The host runbook and step 5 work.
- Impact: no erasure is recorded wrongly, because three signs show the failure. The email runbook cannot be done in such a directory, and in a very rare case one file of the operator is emptied.
  On macOS it did not occur: `mktemp -d` ignored `TMPDIR` and used `/var/folders/...`. It needs Linux (stand-in for `mktemp` that uses `TMPDIR`) and a `TMPDIR` with a space.
- For the judge: README says after an error "the file is missing or does not hold exactly one valid address, or `EMAIL_HMAC_KEY` is shorter than 32 characters. `key.txt` is then empty." In this case none of these causes applies, and `key.txt` does not exist.
  By the recorded rule about false statements this could count; I would not block, because the instruction ("If it prints an error, stop") is right.
- Reproduce: `TMPDIR` with a space on Linux, then steps 1 and 2.
- Fix: `"<directory>/request.txt" > "<directory>/key.txt"`; adapt the expression in `runbook-key.test.ts` and add a directory with a space there.
- Confidence: high for the effect; not run on Linux

### [INFO] A `mktemp` that reports success but prints nothing makes step 1 name the current directory
- ID: SEC-checker-ui-p9-2
- Severity: INFO
- Location: README.md, "Before a runbook", step 1 (`dir="$(mktemp -d)" && cd "$dir" && pwd`)
- Evidence: stand-in `mktemp` that only does `exit 0`. bash 3.2 and zsh treat `cd ""` as success: the repository, where the shell was, is printed, exit code 0. Step 5 would then name it for `rm -r`.
- Impact: the same as p8-2, but I know no real `mktemp` that behaves like this. The realistic cases (exit code 1, with or without a message, or a directory that does not exist) stop with exit code 1 and name nothing.
- Reproduce: put that stand-in first in `PATH` and run the line.
- Fix: optional: `dir="$(mktemp -d)" && [ -n "$dir" ] && cd "$dir" && pwd`
- Confidence: high for the effect

## Status of p8-1 to p8-8

| Item | Status | Own evidence |
| --- | --- | --- |
| p8-1 | **Closed** | Tables below; README, ADR 0002 §7 and ADR 0003 §1 agree with every result |
| p8-2 | **Closed**; remainder p9-2 | `mktemp` fails with a message, without one, or names a missing directory: exit code 1, no directory named. `rm -r "<directory>"` removed only the directory of step 1, also with a space in the name |
| p8-3 | **Closed** | Runbook table below: the text now names every cause that I could produce |
| p8-4 | **Closed** | `AUTOCOMMIT off` in the `.psqlrc` of a scratch HOME: with `-X` the row is gone, without it `DELETE 1` and the row stays |
| p8-5 | **Closed** | Login `3s`, database `4s`: `30s` in a transaction, a wait of 6 s succeeds, afterwards `3s` on the same connection |
| p8-6 | **Closed** (text) | By reading |
| p8-7 | **Closed** | The expression finds the three new forms, `@/server/worker-run` and `require("....mjs")`. No product file imports a helper |
| p8-8 | **Closed** | `ALTER ROLE qr_web SET ... = '7s'`: a member shows `0`. `create()` with a `send` of 20 s: stored. Of 31 s: sent, rejected, no row, as G-8 says |

### Workers: `npm run <worker> -w @quantumready/web` from the repository root, in a pty

Each cell: Ctrl-C / SIGTERM to the group / SIGTERM to npm only.

| Case | Maintenance worker | `worker:tls` |
| --- | --- | --- |
| Redis works, signal after 0.03 to 0.35 s (7 times) | 130 / 143 / 143 | 130 / 143 / 143 |
| Redis works, signal after 0.4 to 1.2 s (6 times) | 0 / 0 / 0 | 0 / 0 / 0 |
| Redis silent since the start, after 0.2 s | 130 / 143 / 143 | 130 / 143 / 143 |
| Redis silent since the start, after 3 and 12 s | 130 / 143 / 143 | still running after 8 s; second signal: 130 / 143 / 143 at once |
| Redis stopped since the start, after 0.2, 3 and 12 s | as for silent | as for silent |
| After the first contact: Redis works or stopped | 0 at once | 0 at once |
| After the first contact: Redis silent for 0.5 s | 0 after 4.0 s | 0 after 4.0 s |
| Redis appears 5 s after the start, then Ctrl-C | 0 | 0 |
| During a sweep that waits for a lock: Ctrl-C once, 3 times in 1 s, SIGTERM to the group | 0 after 4.9 s, `failed` logged, no active job | not run |
| The same, Ctrl-C again after 2.3 s | 130 at once, job stays active | not run |

`echo $?` in interactive bash and zsh, signal during the start: 130 and 143 for both workers.

### Runbooks, commands taken from the README and typed into interactive `/bin/bash` 3.2 and zsh; same results in both

| Case | `ok` | Shown | Row |
| --- | --- | --- | --- |
| Email, right key (also with spaces around it, which `read` removes); right host; takedown | t | `DELETE 1` | only the right one gone |
| Control: `psql` without `-X` | t | `DELETE 1` | still there |
| Key in double or single quotes; key of another environment; wrong host | t | `DELETE 0` | still there; the text says to check the key |
| Key of 31 characters; two addresses in the file | f | error, `DELETE 0` | still there |
| Changed key: new, then old | t, t | `DELETE 1` twice | both gone; new key only: the old row stays, as the text says |
| Host with a quote or capitals | f | `DELETE 0` | still there |
| Directory with a space: host / email | t / f | `DELETE 1` / error, `DELETE 0` | gone / still there (p9-1) |

- **Can an erasure still fail unnoticed?** I found no way that the text does not name, if the operator follows it. Nothing on the screen shows that a second key was in use; the operator must know that the key was changed.
- The address was not in the history of the shell or of `psql`. The key was not shown when it was typed after the prompt.
- `psql -X` with `PGOPTIONS='-c role=none'` and `ALTER ROLE ALL RESET role`: works. The README starts no `psql` for which `-X` is wrong.

## The builder's six differences

1. **`worker:tls` without an answer since the start:** right, see the table. The verdict's sentence would have been false.
2. **"an error or no directory":** right.
3. **Quotes in step 5:** right. The command in step 2: p9-1.
4. **Key under 32 characters; old key after a change:** both right.
5. **Lost sweeps:** right. Worker killed with SIGKILL during the scheduled sweep three times: each next worker got the same job after 60.5 to 61.1 s (stall counter 1, 2), the fourth logged `ok` and deleted the expired row; no failed job. A job added by hand: lost twice, then `failed`.
   BullMQ 6.7.14, `moveStalledJobsToWait-9.js`: the limit applies only if `not isRepeatableJob`. This is better for retention than the old sentence said.
6. **8 days:** right. Row confirmed after 23.99 h: 7 days 23:59:24 between creation and expiry; the sweep at 191.99 h kept it, the one at 192 h deleted it. A second download did not extend it.

**Promises to users** (`/privacy`, notice EN/DE, email EN/DE, landing page, README table), against `retention-policy.ts`, the ledger script and the measurement:

- "up to 8 days", "48 hours ... 7 days after confirmation", "7 days after each email", "30 days": all agree with the expiry times. None says 7 days for the code any more.
- Deletion follows the expiry by up to 15 minutes, the interval of the sweep, longer if the worker is down. README gives the interval, `/privacy` does not. I do not count this as a finding.
- **Known, not new:** `rcptRef`, 16 characters of the same pseudonymous code, is in the server logs, and these are kept for 14 days; the 8 days do not cover it. Gate G-4 already requires `/privacy` to name it before such a line is written in production. Mail is disabled there until then.

## Product code in pass 4

- Files newer than `verdict-pass3.md`, apart from documents and generated files: `retention/main.ts` and six test files or test helpers. No other product file.
- `retention/main.ts`: read in full. The comment before `worker.on("failed", ...)` is true (difference 5). **Not proven by comparison:** there is no copy of the pass 3 file for me to compare with, so "comment only" rests on the build log and on the unchanged behaviour in my tests.
- Gate rows changed since `4dde31b`: only G-8 and G-15.

## Sentences checked

- **By running:** README: the worker paragraph (except 35 s and 15 s), `-X`, "Before a runbook", both runbooks. ADR 0002 §7. ADR 0003 §1: end of the maintenance worker (except 35 s and a stalled npm), stricter limit, 30 s; §4: 8 days; G-8. Comments in `retention/main.ts` (job by hand), `report-request.ts` (30 s), `runtime.ts` (2 s).
- **By the integration tests, which passed on 17.11:** 7 s, 60 s, look-alike tables, READ COMMITTED, lost connection, `db:migrate` logs `failed`, silent Redis replaced. "About 3 minutes": 158 s.
- **By reading, against the code:** the other changed sentences in README, CHANGELOG, `.env.example`, ADR 0003, plan items 24 to 27, `docs/decisions/checker-ui.md` and code comments. None is false. 35 s: calculated, at most (2 + 7) s for each of three queries plus 5 s = 32 s.
- **Not checked again:** "two hours on Linux", `could not receive data from client`, poolers, `worker:tls` "within about 15 s" (measured in pass 3, code unchanged).

## New tests and closing edits (scratch copy)

- 19 mutations of the changed sentences and of the import expression: all found. Control: 75 of 75 tests passed.
- **Closing edits from `verdict-pass3.md`:** applied; each text exists exactly as often as expected (1, 1, 1 and 4), and the 75 tests pass with the new test. They would be true for this tree **if** `verdict-pass4.md` exists and says SHIP; today it does not exist.
  They do not include an entry for pass 4 in `docs/decisions/checker-ui.md`, which each earlier pass has.

## Gates

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11, fresh container, before anything was planted, `caffeinate -i` | exit 0, 14 files / 231 tests (99.32 / 98.18 / 100 / 100), 158 s |
| `npm run lint`; `npm run typecheck` | exit 0 each |
| `npm test` | exit 0; web 98.32 / 96.04 / 96.12 / 98.69; shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run semgrep` | exit 0, 332 rules, 486 files, 0 findings |
| `npm audit --audit-level=moderate`; `govulncheck ./...`; `gitleaks detect --no-banner` | exit 0 each; 0 vulnerabilities; none found; no leaks |
| `npm run dod:committable` | exit 0, 547 files, before this file was written; the result after that is in the hand-off report |

No command was refused.

**Mistakes in my own runs:** one command waited for input and left an empty file `apps/web/.sec-p9-none`; I stopped it and deleted the file, and the tree hashes were the same as at the start. My first runbook script typed the key without reading the terminal, so the key (random, for the test) was on the screen; the
key cases were repeated with a corrected script. The first test of the 8 days stopped at my own invalid test data and was repeated.

## Not verified

Linux, systemd, Docker as supervisor; bash 5; Supabase, poolers, TLS to PostgreSQL; CI; a real network failure; a really full disk; an editor with its own window; e2e and the Go tests (not requested); a signal to `worker:tls` during a check (only by the integration tests).
