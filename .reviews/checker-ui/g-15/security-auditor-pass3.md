# Security audit: checker-ui, gate G-15, pass 3 (security-auditor, 2026-12-22)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. PostgreSQL 17.11 (CI image digest, own container, data in memory), own Redis 7.2.7 on another port, macOS, Node 22.23.5.

**Counts:** CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 7. Nothing blocks this commit. Nothing blocks the first production run of the app or the worker.

| ID | Kind | Blocks this commit | Blocks production |
| --- | --- | --- | --- |
| SEC-checker-ui-p8-1: README promises exit code 0 also where the signal comes before the first contact with Redis | Defect (wording) | No; see the finding | No |
| SEC-checker-ui-p8-2: if `mktemp` fails, the runbook goes on in the current directory and later deletes it | Defect (rare) | No | No |
| SEC-checker-ui-p8-3: a wrong `EMAIL_HMAC_KEY` gives `ok` = `t` and `DELETE 0`, and the text does not name the key as a cause | Defect (text) | No | No |
| SEC-checker-ui-p8-4: with `AUTOCOMMIT off` in `~/.psqlrc`, the runbook shows `DELETE 1` and deletes nothing | Improvement | No | No |
| SEC-checker-ui-p8-5: `SET LOCAL` replaces a stricter limit of the login, and no document says so | Improvement (text) | No | No |
| SEC-checker-ui-p8-6: an editor can keep a copy of the address outside the directory that is deleted | Improvement (text) | No | No |
| SEC-checker-ui-p8-7: the import check misses `.js` paths and template strings | Improvement (test) | No | No |

## Findings

### [INFO] README promises exit code 0 also where the signal comes before the first contact with Redis
- ID: SEC-checker-ui-p8-1
- Severity: INFO
- Location: README.md, "Known limits" ("After SIGTERM or SIGINT, the maintenance worker ... ends with exit code 0, also if PostgreSQL or Redis does not answer"); docs/adr/0002-tls-checker.md §7 (no exception for the start either)
- Evidence: documented command, real terminal. Redis silent since the start, Ctrl-C after 3 s: exit code 130. Redis working, Ctrl-C 0.05, 0.2 and 0.4 s after the start: 130; from 0.6 s on: 0.
  ADR 0003 has the exception ("A signal before the first contact with Redis ends the worker at once, with the signal's default effect"); README does not.
- Impact: a supervisor or operator sees a failure for a normal stop. No sweep can be running then, so nothing is lost.
- Reproduce: stop Redis from answering, `npm run worker:maintenance -w @quantumready/web`, Ctrl-C.
- Fix: add to README: "Before its first contact with Redis, a signal ends it at once, with exit code 130 or 143."
- Blocking view: no. The behaviour is safe and the ADR is right. The judge has blocked on false sentences before, so the judge should rule on it; it is one sentence.
- Confidence: high

### [INFO] If `mktemp` fails, the runbook goes on in the current directory and later deletes it
- ID: SEC-checker-ui-p8-2
- Severity: INFO
- Location: README.md, "Before a runbook", step 1 (`cd "$(mktemp -d)" && pwd`) and step 5 (`rm -r <directory>`)
- Evidence: with a `mktemp` that fails as on a full disk (a stand-in in `PATH`), bash 3.2.57 (macOS) and zsh print the error, treat `cd ""` as success, and `pwd` prints the directory in which the operator already was. bash 5.3.9 stops with `cd: null directory`.
- Impact: the address is saved in, for example, the home directory or the repository, and step 5 then names that directory for `rm -r`. The operator must overlook the error line and a familiar path, so it is unlikely.
- Reproduce: put a script `mktemp` that exits 1 first in `PATH`; run the line in `/bin/bash` on macOS or in zsh.
- Fix: `d="$(mktemp -d)" && cd "$d" && pwd`
- Confidence: high for the effect; a real full disk was not tried

### [INFO] A wrong `EMAIL_HMAC_KEY` gives `ok` = `t` and `DELETE 0`, and the text does not name the key as a cause
- ID: SEC-checker-ui-p8-3
- Severity: INFO
- Location: README.md, "Before a runbook" step 2, and "Runbook: Art. 17 erasure requests" (`DELETE 0` ... "Check the value, the database and the login")
- Evidence: the same key pasted with the quotes around it, as an env file can show it: exit code 0, 64 characters, but another recipient key. The command checks only the length. The key of another environment has the same effect.
- Impact: an operator can record an erasure although the row is still there. The row is deleted later by its normal retention.
- Reproduce: run the README command with `EMAIL_HMAC_KEY` with and without surrounding quotes and compare `key.txt`.
- Fix: "paste the server's `EMAIL_HMAC_KEY`, without quotes", and "Check the value, `EMAIL_HMAC_KEY`, the database and the login".
- Confidence: high

### [INFO] With `AUTOCOMMIT off` in `~/.psqlrc`, the runbook shows `DELETE 1` and deletes nothing
- ID: SEC-checker-ui-p8-4
- Severity: INFO
- Location: README.md, "Before a runbook" step 3 ("Start `psql`")
- Evidence: `\set AUTOCOMMIT off` in `~/.psqlrc`, then the steps word for word and `\q`: `ok` = `t`, `DELETE 1`, and the row is still in the table. Without that file: `DELETE 1`, row gone.
- Impact: only for an operator who has set this. The prompt shows `*`, and somebody who uses the setting normally knows it.
- Reproduce: as above.
- Fix: "Start `psql -X`".
- Confidence: high

### [INFO] `SET LOCAL` replaces a stricter limit of the login, and no document says so
- ID: SEC-checker-ui-p8-5
- Severity: INFO
- Location: apps/web/src/server/db/pool.ts (`BEGIN ...; SET LOCAL idle_in_transaction_session_timeout = '30s'`); docs/adr/0003-checker-ui.md, "Lost connections"
- Evidence: `ALTER ROLE ... SET idle_in_transaction_session_timeout = '3s'`: a transaction of the app that waits 6 s succeeds, and `current_setting` shows `30s` in it. After the transaction, the same connection shows `3s` again.
- Impact: an operator's stricter limit has no effect on the app's transactions. The maximum is still 30 s, so no lock stays for long.
- Reproduce: as above.
- Fix: one sentence in ADR 0003. No code change needed: keeping the smaller value would cost an extra query for each transaction.
- Confidence: high

### [INFO] An editor can keep a copy of the address outside the directory that is deleted
- ID: SEC-checker-ui-p8-6
- Severity: INFO
- Location: README.md, "Before a runbook" steps 1 and 5
- Evidence: README asks for an editor with its own window, and step 5 deletes only the directory. By its documentation, Visual Studio Code keeps a copy of each saved file in its local history (`User/History`, on by default); that directory exists on this Mac. By documentation only: no file was opened in an editor, and the content of the directory was not read.
- Impact: the address of a person who asked for erasure can stay on the operator's computer. README does not claim otherwise.
- Reproduce: save `request.txt` in Visual Studio Code, delete the directory, open "Local History".
- Fix: add to step 5: "Also delete copies that the editor keeps, for example its local history."
- Confidence: medium

### [INFO] The import check misses `.js` paths and template strings
- ID: SEC-checker-ui-p8-7
- Severity: INFO
- Location: apps/web/src/server/db/int-roles.test.ts, "no product file imports ..."
- Evidence: the expression finds `"./worker-run"`, `"@/server/worker-run"`, `await import("../worker-run")` and `export * from`. It does not find `"./worker-run.js"`, `"./worker-run.ts"` or a template string in `import()`.
- Impact: none now: a search finds only `*.int.test.ts` files and the two Vitest configurations. The three helpers contain only test code, so the exclusion is right.
- Reproduce: run the expression on these strings.
- Fix: allow `(\.[cm]?[jt]s)?` before the quote, and a backtick as a quote.
- Confidence: high

## Status of p7-1 to p7-8 and p6-9

| Item | Status | Own evidence |
| --- | --- | --- |
| p7-1 | **Closed** | Table below |
| p7-2 | **Closed**; p8-2 to p8-4 and p8-6 are improvements | Runbook tests below |
| p7-3 | **Closed** | README ends no session for a lost connection; p7-6 frees the lock |
| p7-4 | **Closed** | `migrate()` with a limit of 1 s: file of 1.5 s: failed, no line in the server log; 2.6 s: failed, `unexpected EOF on client connection with an open transaction` |
| p7-5 | **Closed** (text) | By reading. After the complete run, `anon` and `authenticated` were gone |
| p7-6 | **Closed**; see p8-5 | Limit tests below |
| p7-7 | **Closed** | Passed in the 17.11 run; the mutation was not repeated |
| p7-8 | **Closed** | Table below |
| p6-9 | **Closed** | Follows from p7-1; the exception at the start is p8-1 |

### Workers: `npm run <worker> -w @quantumready/web`, from the repository root, real terminal and Ctrl-C unless noted

| Case | Maintenance worker | `worker:tls` |
| --- | --- | --- |
| Idle, one signal | 0 at once (Ctrl-C and SIGTERM to the group) | 0 at once |
| During work, once, and 5 times within 1.8 s | 0, sweep logged `ok`, no active job | 0, result stored, no active job |
| SIGTERM to the group (maintenance: twice; SIGINT then SIGTERM) | 0, `ok` | 0, stored |
| Again after 2.3 s (`worker:tls`: 2.4 s) | 130 at once, job stays active; the next worker cleared it after 60 s | 130 at once, job stays active, no result |
| 10 checks waiting | not applicable | 8 stored, 2 stay in the queue |
| Go worker does not answer | not applicable | 0 after 11.9 s, failure stored |
| Redis silent, idle | 0 after 4.0 s | 0 after 4.0 s; silent for 12 s before: still running after 12 s |
| Redis silent, during work | 0 after 9.1 s, `ok` | still running after 20 s; second Ctrl-C: 130 at once |
| Redis back after 6 s | not run | 0, stored |
| PostgreSQL silent, idle / during a sweep | 0 at once / 0 after 6.5 s, `failed` logged | not applicable |
| Ctrl-C 0.05 to 1.6 s after the start (8 times) | 130 or 0, never stuck | not run |

**A stalled npm (builder's point 1):** confirmed for SIGINT and SIGTERM: stalled for 1.0 and 1.8 s: 0 after the sweep; for 3.0 s: the sweep is cut off and the job stays active. Acceptable: nothing is lost, the job runs again, ADR 0003
says it, and a longer window would only delay the way for a person to stop a hanging worker.

**`node --import tsx` instead of `tsx`:** no security-relevant difference found. The loader and its cache (directory with mode 700) are the same. Without the `tsx` command there is no parent that can send SIGKILL; its source shows two waits of 30 ms before that. A missing setting
still ends the worker with one log line and exit code 1.

### Runbooks

- **Host, word for word in a terminal:** 23 file contents and a missing file. Only `a.example`, and `a.example` followed by a NUL byte (`psql` shows and uses the cut value), deleted a row, and only the right one. Quote, backslash command, line break with a DELETE, backticks,
  `:'value'`, control characters, terminal escape, RTF, BOM, CRLF, other alphabets: `ok` = `f` and `DELETE 0`. Invalid UTF-8: error. 100,000 letters: `ok` = `t`, `DELETE 0`. No command ran, no value got into the `psql` history.
- **Planted `=` and `~` with a `search_path` of the database that puts `public` first:** without the first line, all 3 rows were deleted and the planted function ran 4 times (control). With it: only the right row, planted function never called.
- **Login:** member and superuser `DELETE 1`; NOINHERIT member: permission error; DELETE by hand: `DELETE 0`. The `pg_has_role` check gave `t`, `f`, `f`.
- **Email key, in bash 3.2 and zsh:** 23 file contents each. Every key that was printed is equal to an HMAC that I computed on my own from the lowercase address without the `+` part, for capitals, tags, spaces, CRLF, an apostrophe and an uppercase A-label too. All others: exit code 1 and
  an empty `key.txt`. The key and the address were not in the shell history; the error text does not contain the address. The key was not shown when
  pasted after the prompt (3 tries for each shell). In one run it was on the screen in bash: my script had typed the lines before the shell was ready.
- **Email runbook with a key:** one of two rows deleted. With `request.txt` instead of `key.txt`: `ok` = `f`, `DELETE 0`.
- **Process list:** the command line has only the path. No address was found in the `tsx` cache.
- **Usable for a new reader:** yes. The step most easily missed is to change `request.txt` to `key.txt` in step 4; the check catches it.

### 30 s limit

- Client process stopped while its transaction held a row lock: lock free after 30.0 s. After it went on: call rejected, next query worked on a new connection, exit code 0.
- Wait of 28 s: stored, same connection. 31 and 33 s: rejected, next query on another connection, no uncaught exception.
- After COMMIT, ROLLBACK and an SQL error, the same connection shows its old value (`0`, or the login's `3s`) and its old isolation level.

## Sentences checked

- **By running:** README worker paragraph (except p8-1; the 35 s are calculated), "Before a runbook", both runbooks, "Known limits" (login), "`db:migrate` fails" (60 s, 120 s with a smaller limit, `unexpected EOF`, `idle-in-transaction timeout`, 30 s); ADR 0003 "Lost connections"
  (30 s, `SET LOCAL`, client closed) and "End of the maintenance worker" (2 s, npm stalled, start, job runs again); ADR 0002 §7; CHANGELOG: end of the workers, 30 s, runbooks; duration of `test:int` (158 s).
- **By reading, against the code:** the other changed sentences of CHANGELOG, README and ADR 0003, plan item 26, `.env.example`, comments in `runtime.ts`, `pool.ts`, both `main.ts`, `report-request.ts` and the Vitest configurations. None is false.
- **Not checked:** "two hours on Linux", `could not receive data from client`, the statements about poolers.

## The whole G-15 change

Read as one: stores, sweep, pool, workers, helpers, documents. No unqualified table or operator found in the changed queries, no input that reaches SQL text, no secret or personal data in new log lines. The rule that a mail transport must give up
well before 30 s is in ADR 0003, in the code comment and in the decision record, but not in a gate row; the judge may want to add it to the gate for mail.

## Gates

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11, fresh container, before anything was planted, `caffeinate -i` | exit 0, 14 files / 226 tests (statements 99.32, branches 98.18, functions 100, lines 100), 158 s |
| `npm run lint`, `npm run typecheck` | exit 0 each |
| `npm test` | exit 0; web 48 / 702 (98.32 / 96.04 / 96.12 / 98.69), shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run semgrep` | exit 0, 332 rules, 484 files, 0 findings |
| `npm audit --audit-level=moderate`, `govulncheck ./...`, `gitleaks detect --no-banner` | 0 vulnerabilities; none found; no leaks |
| `npm run dod:committable` | run after this file was written; result in the hand-off report |

**Invalid run of my own:** my first test of `worker:tls` ran without `caffeinate`, and the Mac slept for hours. Its results were thrown away and the whole set was run again; the table shows the second run.

## Not verified

Linux, systemd, Docker as supervisor; Supabase, poolers, TLS to PostgreSQL; CI; a real network failure; an editor with its own window; e2e and the Go tests (not requested); mutations (not repeated); the calculated 35 s.
