# Build log: checker-ui gate G-15 (builder, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Status: implemented, pending review.

## Changes and proof

| Item | Change | Proving test | Seen failing first |
| --- | --- | --- | --- |
| g14-5 | `sweep.ts`, `share.ts`, `report-request.ts`, `snapshot-store.ts`: tables with `public`, operators and `count` with `pg_catalog` | `table-names.int.test.ts` (7 ways into a planted schema, for sweep and stores, real logins); `table-names.test.ts` (source check for later queries) | Integration: yes, 14 of 14 with the old SQL. Source check: only by mutation |
| p3-6 | `pool.ts`: an `error` listener for every client; a client whose ROLLBACK failed is closed; a COMMIT answered with ROLLBACK is an error | `pool.int.test.ts` (7 cases), `migrate.int.test.ts` (real `db:migrate`: lock wait, lost COMMIT), `stores.int.test.ts` (handlers) | Yes, except "single query and idle" |
| p3-6, worker | None needed | `retention/main.int.test.ts` (real worker) | **No: it passed with the old pool too.** `sweep()` uses no transaction. The test fails if the pool's idle listener is removed |
| p5-1, p5-2, p5-3, p5-5 | Wording and test of the verdict; ADR gate row | `dod-docs.test.ts` | Yes. The test stops at its first missing text (p5-1); the others were checked by mutation |
| p5-4 | `testing.ts`: test pools wait 20 s; `localhost` is looked up once. The app keeps 2 s | `pool.int.test.ts` (3 cases) | 8 transactions with a delay of 2.5 s: yes. The other two: by mutation |

## g14-5: table names alone are not enough

With only `public` added, 8 of 14 cases still failed. If a `search_path` names the planted schema before `pg_catalog`, a planted `<` made the sweep report 0 rows.

Real programs on 17.11, schemas planted by a login with CREATE on the database:

| Program | Old code | New code |
| --- | --- | --- |
| `next start`, `POST /api/v1/shares` | 201; the row was in the planted table, 0 in `public` | 201; 1 in `public`, 0 planted |
| Worker, login `qr_maintenance`, default path, and `ALTER ROLE ALL SET search_path` | `ok`, 0 rows, expired row still there (both) | `ok`, 1 row, expired row gone (both) |

## p3-6: behaviour

| Program | Old code | New code |
| --- | --- | --- |
| `db:migrate`, ended while waiting for the lock, or during COMMIT | unhandled `error` event, no log line | `failed`, exit 1. After a lost COMMIT 0001 is applied; the next run logs `ok`, `none` |
| `next start`, ended inside a transaction | 503 and an uncaught exception in the log; Next.js kept the process alive | 503, no exception, next request 201 |
| Worker, ended while idle or during a DELETE | `ok` / `failed`, continues | the same |

## p5-4: cause

- The 2 s limit protects visitors: without a database the API answers 503 instead of waiting. It includes the name lookup.
- Phases of a new connection to `localhost`, local server, 272 connections: TCP at most 3 ms, server at most 60 ms, **name lookup 4 times 5.0 s**. With `127.0.0.1` and `::1` (3,808 connections): no lookup over 6 ms.
- A Python loop without Node.js and PostgreSQL also had one lookup of 5.01 s.
- Old pool settings with a lookup delayed by 5 s: 7 of 8 transactions fail with `timeout exceeded when trying to connect` after 2002 ms, the recorded error. With `127.0.0.1`: none.
- **Unknown:** whether this caused the judge's failed run (nothing recorded it), and why macOS sometimes needs 5 s.

## Mutations

- Code: 43. First run 41 found; missed: the operator of the row lock in `share.ts`, and of `was_pending`. Tests extended, both are found now.
- Documents: 30. First run 29 found; missed: `SEC-checker-ui-p5-1` in the gate row, because the verdict's test accepts any `p5-1` in it. Made stricter, found now.

## Legitimate setups

Normal logins; a default role on the login (on 17.1 set by hand, because 17.1 ignores it); direct login as `qr_maintenance`; `search_path` on login, login in database, database, all logins (17.11); leftover session settings and temporary tables; `db:migrate` by a non-superuser owner with CREATEROLE.
Verdict wording on 17.11: a login without rights holds the lock, the query lists it (also for a non-superuser); wrong case ends nothing, exact name ends the session, second run 0 rows; `friend` still deletes after an owner change.

## Runs

| Command | Result |
| --- | --- |
| `test:int` local, before any change | 137 passed |
| `test:int` local, before any change, while a probe opened connections | **1 failed**, 136 passed: "SEC-checker-ui-p2b-2: parallel runs work with default isolation serializable". Only the name was recorded; cause unknown; not seen again |
| The same, 4 more runs before any change | 137 passed each |
| `npm test`, during the work | **1 failed**, 681 passed: a test title of mine used a word that `process-grep.test.ts` bans; renamed |
| `test:int`, during the work | **1 failed**, 165 passed: a role-guard assertion of mine ran while `app-roles.int.test.ts` gave `qr_web` CREATEROLE for a moment; assertion removed |
| `test:int` local, later | 14 runs, 6 with the probe, 10 on the final code: 166 passed each |
| `test:int`, 17.11 (CI image by digest) | 1 run before the last test additions, 3 on the final code: 166 passed each (99.29 / 98.11 / 100 / 100) |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0**, run once |

DoD run: web 46 files / 685 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 12 / 166 (99.29 / 98.11 / 100 / 100); e2e 28 passed; Go 98.2%; 0 vulnerabilities; semgrep 332 rules,
472 files, 0 findings; no leaks; `dod:committable` OK for 533 files. Coverage: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report.

## Differences from gate and verdict

1. Operators and `count` are qualified too (above).
2. Two more fixes in `transaction()`: failed ROLLBACK, COMMIT answered with ROLLBACK. No present caller ignores a query error.
3. p5-4: the verdict suspected the server; measured was the name lookup. Its proposed test pool is used as well.
4. README: one more sentence for a terminated connection; `public.` in the erasure and takedown runbooks.

## For the judge

1. The sweep logs `ok` with 0 rows if its login has DELETE by hand but is not a member of `qr_maintenance` (RLS; reproduced on 17.11). The ruling does not ask for a check, so it is only documented.
2. `worker:maintenance` does not exit on SIGTERM: its Redis connections stay open. Older than this change, not fixed.
3. After a lost COMMIT the share link counts towards the limit of 3, but the visitor never saw it.
4. A connection that dies without any message from the network is not covered: a call can wait until the operating system gives up.

## Not tested

Supabase and poolers; TLS connections to PostgreSQL; a lost COMMIT in the web app and worker as real programs (tested in the pool); CI.

# Pass 2

Scope: section 3 of `verdict.md`, items 1 to 8. State: implemented, pending review. Nothing committed, staged or pushed.

## Changes and proof

| Item | Change | Proving tests | Seen failing on pass-1 code (17.11) |
| --- | --- | --- | --- |
| p6-1, pool | `query_timeout` 7 s, `keepAlive` after 10 s | `pool.int.test.ts`, silent proxy: idle, query, BEGIN, COMMIT, ROLLBACK, late answer, slow working query | yes, 11 |
| p6-1, `db:migrate` | 60 s limit | `migrate-main.int.test.ts`, 7 cases with the real `npm run db:migrate` | yes, 5; 2 passed before |
| p6-1, worker | Redis connection replaced after 30 s of silence; `failed` logged by the job itself | `main.int.test.ts`, real worker | yes (with p6-9: 12 failed, 3 passed) |
| p6-2 | `BEGIN ISOLATION LEVEL READ COMMITTED` | `stores.int.test.ts`, 3 default levels | yes, repeatable read gave 10 links |
| p6-9 | the worker closes its connections; at most 5 s for Redis after the last sweep | `main.int.test.ts`: SIGTERM/SIGINT idle and during a sweep, PostgreSQL or Redis stopped, silent, never reachable | yes (see above) |
| p6-6 | `int-global-setup.ts` creates `anon` and `authenticated` for the whole run | `int-roles.test.ts` | yes, on the old `roles.int.test.ts` |
| p6-3, p6-5, p6-7, p6-8, gate row | README, ADR 0003, CHANGELOG, `.env.example` | 2 new tests in `dod-docs.test.ts` | yes, both |
| Plan | item 25 | none | - |

## Differences from the verdict's patch

With the patch applied literally, 3 cases of the new tests failed for product reasons (two for difference 1, one for difference 2). Differences 3 and 4 were found with further probes.

1. `end()` calls `unref()` on connections that the server has not closed. Without it `db:migrate` logged `ok` and then hung if the network went silent after COMMIT, and the worker hung after SIGTERM with a silent idle PostgreSQL connection (still there after 28 s).
2. The shutdown waits at most 5 s for Redis after the last sweep. Without it the worker hung if Redis stopped during a sweep.
3. Redis `socketTimeout` of 30 s, for this worker only. Without it, after 20 s of silence, no sweep and no log line for more than 40 s after the network was back.
4. `failed` is logged in the job. BullMQ's event comes only after Redis recorded the failure, so nothing was logged if both were silent.
5. ADR: only transactions run at READ COMMITTED; a single query uses the default level, and at a higher one concurrent requests for a row can get an error (never more than 3 links). A client whose late answer arrives while ROLLBACK waits is kept. `db:migrate` needs up to 60 s, or 120 s in a transaction.
6. Runbooks: `psql` answers `there is no parameter $1`, so the text says to put the value in single quotes there.
7. README, "`db:migrate` fails": the server log text for a lost connection, and how to end your own left-over session, because it can keep the migration lock.
8. The global setup keeps the message for a missing `DATABASE_URL`.

## Measured

Worker after a signal: idle about 20 ms; PostgreSQL silent 28 ms; PostgreSQL silent during a sweep about 7 s; Redis silent about 4 s; Redis stopped during a sweep about 6 s; both silent about 14 s. "At the latest after about 35 s" is **calculated** (3 deletes of 2 + 7 s, and 5 s for Redis), not measured.
A worker killed during a sweep: the next worker runs the job again after about 60 s; killed twice: BullMQ gives the job up and `failed` is logged.

## Mutations

- Code: 21, on 17.11. First run 18 found, 3 missed:
  - `workerRedis.disconnect()` removed: missed because `worker.disconnect()` did the same. That call was redundant and is removed; now found (9 tests fail).
  - `worker.disconnect()` removed: the same redundancy; the call no longer exists.
  - `await running` in the shutdown limit removed: **still not found**. The loop still waits for the sweep, but Redis then gets 0 to 5 s instead of 5 s. The effect is a repeated, harmless job.
- Documents: 36, all found.

## Sentences checked

- By running on 17.11: both runbooks word for word, on a database with a planted operator, as member, superuser, NOINHERIT member, member with `INHERIT FALSE`, login with DELETE by hand, login without rights; the `pg_has_role` check for each; both session lists, with a `CREATE ROLE qr_web` held open in another database; `pg_terminate_backend` on the own left-over session as a non-superuser owner, then `db:migrate` `ok`; `unexpected EOF on client connection`; job repeated and given up; signal before the first contact with Redis; answer 503 of the share, report and confirm handlers.
- By reading the code: limits and defaults in `pool.ts`, `migrate-main.ts`, `main.ts`; comments; test:int row.
- **Not reproduced:** `could not receive data from client`. A reset connection gave `unexpected EOF` here. The text exists in the PostgreSQL 17.11 program.

## Runs

| Command | Result |
| --- | --- |
| `test:int`, 17.11, before any change | 166 passed |
| New tests on pass-1 code, and with the literal patch | failures as above; one more was an error in a test of mine (a second COMMIT was delayed too), corrected |
| `npm test`, during the work | **1 failed**, 688 passed: two test titles of mine used the word that `process-grep.test.ts` bans; renamed |
| `test:int`, 17.11, during the work | **6 failed**, 196 passed (with a temporary test file): `main.int.test.ts` expected that a worker start always adds a sweep, but BullMQ skips it near the quarter-hour slot. Tests now remove the schedule and request the sweep; `main.int.test.ts` then 2 runs, 17 passed each |
| The four files with p2b-2 and role tests, 17.11 | 4 runs, 109 passed each |
| `test:int`, 17.11, final code, used container | 201 passed |
| `test:int`, 17.11, final code, fresh container (CI digest) | 201 passed (99.32 / 98.18 / 100 / 100), 122 s |
| `test:int`, local server, final code | 201 passed, same coverage, 123 s |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0**, run once |

DoD run: web 47 files / 689 tests (95.64 / 95.32 / 93.12 / 96.18); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 13 / 201 (99.32 / 98.18 / 100 / 100); e2e 28 passed; Go 98.2%; 0 vulnerabilities; semgrep 332 rules, 479 files, 0 findings; no leaks; `dod:committable` OK for 540 files.
Unit coverage was 98.32 / 96.04 / 96.12 / 98.69 in pass 1. It is lower because the two new test helpers `int-global-setup.ts` and `migrate-run.ts` count with 0%. The exclusion list in `vitest.config.ts` was not changed, because it belongs to a gate.
`test:int` prints a `pg` deprecation warning. It comes from `app-roles.int.test.ts` line 30, which is older than G-15.
After the DoD run only this file was changed; `dod:committable` was run again, result in the hand-off report.

## For the judge

1. After a silent loss the server keeps the transaction and its locks until it notices (Linux default: two hours). Requests for the same result get 503 until then, and `db:migrate` fails until the session is ended. `idle_in_transaction_session_timeout` would limit it, but a pooler may refuse a new startup parameter.
2. The web app's Redis connections and `worker:tls` have no limit for a silent Redis connection. Older, not changed.
3. During a Redis outage the worker prints raw ioredis errors (host and port, no password). Older, not changed.
4. `migrate.ts` still sets the isolation level itself; with item p6-2 this is redundant. Kept.
5. Exclude the two test helpers from unit coverage, or not?
6. `test:int` now takes about 2 minutes instead of 9 s, because of the real 60 s limits.

## Not tested

Supabase and poolers; TLS connections to PostgreSQL; CI; a real network failure (only a proxy that drops traffic).

# Pass 3

Scope: section 3 of `verdict-pass2.md`, items 1 to 7. State: implemented, pending review. Nothing committed, staged or pushed.

## Changes and proof

"Seen failing" means: the new tests on the pass 2 code, in a scratch copy, on 17.11 (20 of 25 `p7` integration tests and 13 unit tests failed).

| Item | Change | Proving tests | Seen failing first |
| --- | --- | --- | --- |
| p7-1 | `runtime.ts`: `process.on`, one stop for 2 s, then the signal's default effect. Both workers start with `node --import tsx` | `retention/main.int.test.ts`, 11 cases with the real npm command | 8 yes. 3 passed before: idle (2), before the first contact with Redis |
| p7-8 | `tls-check/main.ts` closes its two Redis connections | `tls-check/main.int.test.ts`, 6 cases | yes, all |
| p7-2 | README: value from a file; key of an address by a checked command | `runbook-key.test.ts` (runs the README command), `dod-docs.test.ts` | yes, but on the old README only because the command did not exist; the verdict's command: see difference 1 |
| p7-6 | `SET LOCAL idle_in_transaction_session_timeout = '30s'` with `BEGIN` | `pool.int.test.ts` (6), `migrate-main.int.test.ts` (2) | 6 yes. 2 passed before, by design: a wait of 25 s, a migration file of 36 s |
| p7-3, p7-4, p7-5 | README | `dod-docs.test.ts` | yes |
| p7-7 | 22 s of silence | mutation: `socketTimeoutMs` removed, found in 2 of 2 runs | by mutation |
| Coverage | three helpers excluded, threshold 90% unchanged | `int-roles.test.ts` | by mutation |
| Plan | item 26 | none | - |

## Differences from the verdict's patch

1. **Key of an email address.** The verdict's command exits 0 with a key of 64 characters, so `ok` is `t`, for: an empty file, two addresses, a display name, invalid UTF-8, no `EMAIL_HMAC_KEY` (5 of 5 tried).
   The result is `DELETE 0` for a reason that nobody sees. Now `EmailSchema` checks the address, and a key under 32 characters is refused; `key.txt` stays empty and `ok` is `f`.
2. **Personal data and the secret.** New in the text: a directory from `mktemp -d` (mode 700), `read -rs` for `EMAIL_HMAC_KEY`, `rm -r` at the end, and an editor with its own window (in `vim`, a pasted text with an escape character ran a command).
3. **`worker:tls` without Redis.** "It does not end by itself" was false when idle: 4 s with a Redis that had just gone silent, at once with a stopped one. During a check, or after 10 s of silence, it does stay. Now "may not", also in ADR 0002 and CHANGELOG.
4. **p7-4.** A file that needs more than twice the limit does leave a line in the server log (`unexpected EOF on client connection with an open transaction`; tried with a limit of 1 s), and the patch then said "run it again". One sentence added.
5. **ADR 0003:** no pooler was tested; a stalled npm (below). CHANGELOG: the server ends the session, not only the transaction.
6. **Test helper:** `kill` through `sh` in the POSIX form (tried with `bash` as `sh` and with `dash`), and no signal to a group that has already ended.
7. More tests: idle, before the first contact with Redis, paused after the first signal, a second signal during a check, 25 s, 31 s, 36 s. `report-request.ts` says that `send` must end well before 30 s.

## Tried by hand

- **Terminal (pty), documented command from the repository root, real Ctrl-C, own Redis and 17.11.** Maintenance worker: idle; 5 presses; during a sweep once, twice after 0.3 s and 1.8 s (the sweep finishes, 0), again after 2.3 s (130 at once);
  worker paused 0.2, 1 and 3 s; during startup at 0.05 to 1.0 s (130 or 0, never stuck); Redis silent when idle (4 s), at startup (130), during a sweep (7 s after its lock was free); PostgreSQL silent when idle (at once) and during a sweep (6.4 s, `failed` logged). `worker:tls`:
  the same kinds; a check that never gets an answer ends after 12 s; Redis back after 8 s: result stored, 0.
- **npm itself stalled for 3 s:** its late signal counts as the second one and ends the sweep (SIGINT and SIGTERM); with 0.2 and 1.5 s it does not. In ADR 0003.
- **`tsx` command and `node --import tsx`:** same output and exit code for a missing setting (both workers), a thrown error, a rejected promise, `exitCode`, path aliases, the workspace package, arguments; neither loads `.env`. Node 22.23.5; start also on 22.11.
- **Other places that start a worker:** `playwright.config.ts` (`npm run worker:tls`), README, ADR 0002. No script and no CI file names the command; `ci.yml` needs no change.
- **Runbooks, word for word from the README, in a terminal, with a planted `=` and `~`:** 28 values for each host runbook, 18 for the email key in `bash` and again in `zsh`. Only values that name the right row deleted it. All others: `ok` = `f`, or an error, and 0 rows, except these with `ok` = `t` and `DELETE 0`:
  100,000 letters, and a valid address that is not stored. A NUL byte cuts the value; `psql` shows the cut value and uses the same. No planted code ran (control without the first line: it ran). The value, the address and `EMAIL_HMAC_KEY` were not in the shell or `psql` history; no address in the server log. Login with DELETE by hand: `DELETE 0`.
- **30 s:** `PgReportRequestStore.create` with a `send` of 20 s: stored, same client. With 31 s: rejected, no row, new client, the program went on. Server log: `terminating connection due to idle-in-transaction timeout`.

## Mutations

- Code: 17 runs (16 mutations, one of them twice), 16 found. Missed by the `p7-6` tests: `client.release()` without the error. The older p3-6 test finds it.
- Documents, commands and the import check: 37, all found.

## Sentences checked

- By running: README worker paragraph, "`db:migrate` fails" (60 s, 120 s, 30 s, log texts), "Before a runbook", both runbooks, test:int row (roles, databases 13 and 14, time); ADR 0003 "Lost connections" (30 s) and "End of the maintenance worker"; ADR 0002 §7; CHANGELOG, G-15 section, new and changed lines.
- By reading: the 60 ms in the source of `tsx`; "at least 40 s" (from the calculated 35 s); `.env.example` (no change needed); comments in `runtime.ts`, `pool.ts`, `main.ts` (both), `report-request.ts`, both Vitest configurations; plan items 24 to 26.
- Not reproduced: "two hours on Linux" (the system's default), `could not receive data from client`.

## Runs

| Command | Result |
| --- | --- |
| New tests on the pass 2 code | failures as above |
| `test:int`, 17.11, used container | 226 passed, 158 s |
| `test:int`, 17.11, final code, fresh container (CI digest) | 226 passed (99.32 / 98.18 / 100 / 100), 158 s |
| `test:int`, local server, final code | 226 passed, same coverage, 159 s |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0**, run once |

DoD run: web 48 files / 702 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 226 (99.32 / 98.18 / 100 / 100); e2e 28 passed; Go 98.2%; 0 vulnerabilities; semgrep 332 rules, 484 files, 0 findings; no leaks; `dod:committable` OK for 545 files.
All long runs used `caffeinate -i`. After the DoD run only this file was changed; `dod:committable` was run again, result in the hand-off report. One check by hand hung for some minutes, because my own script asked a Redis that it had paused; it went on when Redis did.

## For the judge

1. A stalled npm (above): accept as documented? The effect is a sweep that runs again.
2. `SET LOCAL` replaces a stricter `idle_in_transaction_session_timeout` that an operator may have set for the login.
3. `test:int` now takes about 160 s.

## Not tested

Linux (signals, `ps`, `kill`), systemd, Docker as supervisor; Supabase, poolers, TLS to PostgreSQL; CI; a real network failure; pasting into an editor with its own window.

# Pass 4

Scope: section 3 of `verdict-pass3.md`. State: implemented, pending review; the closing edits are not applied. Nothing committed, staged or pushed. No product code changed: one comment in
`retention/main.ts`, minified output identical before and after.

## Changes and proof

| Item | Change | Proving tests | Seen failing first |
| --- | --- | --- | --- |
| p8-1 | README, ADR 0002 §7 | `dod-docs.test.ts`; `retention/main.int.test.ts` (TERM and INT before the first contact with Redis); `tls-check/main.int.test.ts` (4 new: while loading, Redis never answered); helper `hasStarted()` in `worker-run.ts` | text: yes. Integration tests: they pass on the unchanged program, so proven by 3 mutations |
| p8-2 | README, steps 1 and 5 | `runbook-key.test.ts` (4 new, run the README commands in `bash` and `sh`) | yes, all 4 |
| p8-3, p8-4, p8-6 | README | `dod-docs.test.ts` | yes |
| p8-5, p8-8 | ADR 0003, "Lost connections", rows G-8 and G-15 | `dod-docs.test.ts` | yes, as one test; each part by mutation |
| p8-7 | expression in `int-roles.test.ts` | the three strings | by mutation (old expression) |
| Two other false sentences | ADR 0003 §1 and §4 (differences 5 and 6) | `dod-docs.test.ts` | by mutation |
| Plan | item 27 | none | - |

## Differences from the verdict's patch

1. **p8-1, `worker:tls`.** "A signal while it is still starting ends it at once" is false if Redis has not answered since the start. Redis silent or stopped, Ctrl-C or SIGTERM after 3 s and after 12 s: still running 12 s later (8 of 8);
   a second signal after 2.4 s ended it (4 of 4). Its signal handler does not wait for Redis. Now: "is still loading", and "does not answer, or has never answered".
2. **p8-2, step 1.** A `mktemp` that fails without a message prints nothing. "If it prints an error" is now "an error or no directory".
3. **p8-2, step 5.** Without quotes, `rm -r` on a name with a space (a `TMPDIR` with a space) names another directory. Now `rm -r "<directory>"`, "that step 1 printed". A test runs the command next to such a directory. The command in step 2 is still without quotes.
4. **p8-3.** "A wrong key gives no error" is false under 32 characters. And after a change of the key, the new key gave `DELETE 1` while the row stored under the old key stayed; the patch's text did not say that. Now it says to repeat the runbook with the old key even then.
5. **ADR 0003 §1, not in the verdict.** "After a second loss it gives the job up, and the worker logs `failed`" is false for the scheduled sweep. Worker killed twice during it: the third one ran the same job, `ok`. In BullMQ 6.7.14 the limit does not apply to jobs of a schedule.
   Pass 2 reported the opposite in this file; that is true only for a job added by hand (repeated today: `failed`). ADR and the comment in `retention/main.ts` corrected.
6. **ADR 0003 §4, not in the verdict.** Rows orphaned by a new `EMAIL_HMAC_KEY` are up to 8 days old, not 7 (row confirmed after 23.9 h: 7 days 23:54 between creation and expiry).

## Tried by hand (own 17.11 container, own Redis on port 6479)

- **Exit codes, documented npm commands from the repository root, terminal (pty), Ctrl-C / SIGTERM to the group / SIGTERM to npm only:** 84 starts at 0.03 to 1.2 s, and 96 at 0.30 to 0.53 s without the npm-only case. Maintenance worker: 130 / 143 up to about 0.4 s, then 0.
  `worker:tls`: the same, up to 0.41 s. No other code. Redis silent or stopped since the start: maintenance worker 130 / 143 at once after 0.2, 3 and 12 s; `worker:tls`: difference 1.
- **Slowest end that I could build:** two DELETEs answered after 6.6 s, the third never, Redis silent since the signal: exit code 0 after 25.2 s, `failed` logged ("at the latest after about 35 s").
- **Runbooks, word for word from the README, `/bin/bash` 3.2 and zsh, `AUTOCOMMIT off` in the `.psqlrc` of a scratch HOME:** same results in both shells.

| Case | `ok` | Shown | Row |
| --- | --- | --- | --- |
| Right key; right host | t | `DELETE 1` | gone |
| Control: `psql` without `-X` | t | `DELETE 1` | still there |
| Key in double or single quotes; key of another environment; wrong host | t | `DELETE 0` | still there |
| Key under 32 characters | f | error, empty `key.txt`, `DELETE 0` | still there |
| Changed key: new one, then the old one | t, t | `DELETE 1`, `DELETE 1` | both gone; with the new one only, the old row stays |
| `mktemp` fails, with and without a message | - | no directory, exit code 1 (old line: the current directory, 0) | - |
| Operator goes on all the same | f | `cat: request.txt: No such file or directory` | - |

- `psql -X` with `PGOPTIONS='-c role=none'` and `ALTER ROLE ALL RESET role`: works. `ALTER ROLE ... NOLOGIN` with that `.psqlrc`: without `-X` the login stays, with `-X` it ends.
- **G-8 and p8-5 on 17.11:** `ALTER ROLE qr_web SET ... = '7s'`: a member still shows `0`, and `30s` in a transaction. Login with `3s`, database with `4s`: `30s` in a transaction; a wait of 6 s succeeds with the login's `3s`. `create()` with a `send` of 20 s: stored; of 31 s: sent, rejected, no row.

## Mutations

32, all found: 28 in documents, in the import expression and in an import; 3 in the start and stop of the workers; 1 for difference 5. In a first run, one of the worker mutations was missed: my mutation was wrong (it handled only the first of two signals). Corrected, it was found.

## Sentences checked

- **By running:** README worker paragraph, `-X`, "Before a runbook", both `DELETE` texts; ADR 0002 §7; ADR 0003 "Lost connections" (stricter limit), "End of the maintenance worker" (start, 35 s, killed worker), §4 (8 days), G-8. By the integration tests: 7 s, 60 s, 30 s, 2 s, second signal, sweep finishes, silent Redis replaced.
- **By reading, against the code:** all other sentences with exit codes, "always", "never", "only", "every", deletion or time limits in README (checker-ui), ADR 0003, CHANGELOG (G-14, G-15), plan items 24 to 27, comments in `runtime.ts`, `pool.ts`, `migrate.ts`, `sweep.ts`, `role-guard.ts`,
  `share.ts`, `report-request.ts`, `retention-policy.ts`, both `main.ts`. CHANGELOG names no exit code for the workers and stays true.
- **Left as history:** plan §2 to §6 (replaced by later plan change requests) and earlier entries of this file.

## Runs

| Command | Result |
| --- | --- |
| New unit tests with the old documents | 7 failed, 68 passed |
| `npm run test:int`, 17.11 (CI digest, fresh container, data in memory), own Redis | exit 0, 14 files / 231 tests (99.32 / 98.18 / 100 / 100), 158 s |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run test:int` | exit 0, 14 / 231, same coverage, 159 s |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0**, run once |

DoD run: web 48 files / 707 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed; Go 98.2%; 0 vulnerabilities; semgrep 332 rules, 486 files, 0 findings; no leaks;
`dod:committable` OK for 547 files. After the DoD run only this file was changed; `dod:committable` was run again, result in the hand-off report.

All with `caffeinate -i`. Failed runs of my own scripts, not of the product: the runbook script stopped four times (pager, prompt patterns); in two early runs it typed the key before the terminal had stopped the echo, so the key (random, for the test) was on the screen.
It now waits for that, and the key was not shown again.

## Not tested

Linux, systemd, Docker as supervisor; Supabase, poolers, TLS to PostgreSQL; CI; a really full disk; an editor with its own window and its local history (p8-6 is text only); a real network failure.

# Pass 5

Scope: p9-1 only, section 3 of `verdict-pass4.md`. The user allowed this pass on 2026-12-23. State: implemented, pending review; no closing edits. Nothing committed, staged or pushed. No product code changed.
Files: `README.md`, `dod-docs.test.ts`, `runbook-key.test.ts`, plan item 28, status line of `docs/blockers/checker-ui.md`, this file.

## Changes and proof

| Change | Proving tests | Seen failing first |
| --- | --- | --- |
| Step 2: quotes around both paths | `runbook-key.test.ts`, with a new test for a name with a space | yes: 13 failed, 60 passed with the old README (12 here, 1 in `dod-docs.test.ts`) |
| Step 2: what an error means | `dod-docs.test.ts` | yes, in the same run |
| Differences 1 and 2 | `dod-docs.test.ts` | yes, as one assertion: 1 failed, 72 passed; each part by mutation |

Mutations of the README: 8 of 8 found.

## Differences from the verdict's patch

1. **Step 2, "the file is missing".** In the patch this follows "do not use `key.txt`", and with a mistyped directory the shell's error names `key.txt`. "The file" could be read as that one. Now: "the directory is mistyped, `request.txt` is missing or does not hold ...".
2. **Step 5, not in the verdict.** "Then close the terminal, which still has `EMAIL_HMAC_KEY`" was false for a host: step 2 is left out, and the variable was not set in any of the three shells. Now "which after step 2 still has".

## Tried by hand

Own PostgreSQL 17.1 cluster in the scratch directory, login that is a member of `qr_maintenance`. Commands taken from the README and typed into interactive `/bin/bash` 3.2, `/bin/zsh` and `/bin/sh` (on macOS bash 3.2) in a pty, steps 1 to 5. **Same result in all three.**
"Going on" means that the operator ignores "stop".

| Case | Error | Exit code | `key.txt` | Going on: `ok`, shown |
| --- | --- | --- | --- | --- |
| Normal | none | 0 | right key | t, `DELETE 1`, only the right row |
| Name with a space, also next to an own file with the first part of the name | none | 0 | right key; own file unchanged | t, `DELETE 1` |
| Name mistyped | `.../key.txt`: No such file or directory | 1 | does not exist | f, `DELETE 0` |
| Name mistyped, `key.txt` of another request still there | the same | 1 | the old one | **t, `DELETE 1`: the row of the other person** |
| In the directory of step 1 | Cannot find package 'tsx' | 1 | empty | f, `DELETE 0` |
| In the repository root | Cannot find module './src/server/...' | 1 | empty | f, `DELETE 0` |
| `request.txt` missing | ENOENT, names `request.txt` | 1 | empty | f, `DELETE 0` |
| Two addresses | not one valid address | 1 | empty | f, `DELETE 0` |
| Key of 31 characters; no key; `read` left out | missing or too short | 1 | empty | f, `DELETE 0` |
| Wrong key of 64 characters | none, as the text says | 0 | another key | t, `DELETE 0` |
| Host: right / with capitals / with a quote | - | - | - | t, `DELETE 1` / f / f |

- The fourth case is why "do not use `key.txt`" is needed.
- No other file changed: repository compared before and after each command (size and time of every file, without `node_modules`, `.git`, `.next`); the scratch directory by its list of files and the content of the own file.
- `rm -r` of step 5 removed only that directory. Key and address were not on the screen and not in the shell history. Server log: no address; host and computed key are there, as the text says.

## Sentences checked

- **By running:** steps 1 to 5; both `DELETE` texts for a host and an address; share links and report requests go with the snapshot. Directory of the terminal: step 1 moves it, step 2 says `apps/web` twice, step 3 says "in the directory from step 1", `cat` in step 4 then finds the file.
- **By reading, against the code:** names and 24 h of the Redis keys, ledger names, 404, image cache of 100 entries, contact on `/privacy`.
- **Not repeated, from earlier passes:** planted operator, control characters in an editor, DELETE granted by hand, changed key.
- **Not false, not changed, for the judge:** in step 4, "the value is the right one" cannot be seen from a computed key, and "correct the file and repeat this step" does not say that for an address `request.txt` must be corrected and step 2 repeated.

## Runs

| Command | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, `caffeinate -i` | **exit 0**, run once. The local server is 17.1 |

Web 48 files / 708 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed; Go 98.2%; 0 vulnerabilities; semgrep 332 rules, 489 files, 0 findings; no leaks;
`dod:committable` OK for 550 files. After that only this file was changed; `dod:committable` was run again, result in the hand-off report.

**Failed runs of my own script, not of the README:** in the first run it did not read the terminal's output while it waited, so bash could not switch the echo off, and the key (random, for the test) was in the script's memory as shown; it was not printed. The same run stopped at the zsh prompt.
In the second run "mistyped" changed only `x` to `X` in zsh, which macOS treats as the same name. Both corrected and all cases repeated; the table is the third run.

## Not tested

Linux, `dash`, bash 5; PostgreSQL 17.11 in this pass; CI; an editor with its own window.

# Pass 6

Scope: p10-1 with p10-3, section 3 of `verdict-pass5.md`. The user allowed this pass on 2026-12-23. State: implemented, pending review; no closing edits. Nothing committed, staged or pushed. No product code changed.
Files: `README.md`, `dod-docs.test.ts`, plan item 29, status line of `docs/blockers/checker-ui.md`, this file. Before the work, by change time, only the blocker file was newer than the verdict.

## Changes and proof

| Change in README | Seen failing first (`dod-docs.test.ts`) |
| --- | --- |
| Rule before step 1: one value at a time; after a mistake, an interruption and for the next value, delete the directory and start at step 1 | yes |
| Step 4: check the address in `request.txt`; otherwise start again at step 1 | yes |
| Steps 1, 2, 3: no dot at the end; "from step 1" with an old key; which database | yes |
| Both runbooks: only this exact host, query for the others; after `DELETE 0`, what to do if something was wrong | yes |

With the old README: 3 failed, 71 passed. Now 74 of 74. In a scratch copy, 21 of 21 changes of the README are found, among them the four of p10-3.

## Differences from the verdict's patch

The patch's recovery ("correct `request.txt` and repeat steps 2 to 4") was replaced. Measured with the commands of the pass 5 README, which the patch does not change, same in bash 3.2 and zsh:

| Mistake | What the patched text accepts | Result |
| --- | --- | --- |
| Address corrected between steps 2 and 4 | `t`, `request.txt` is right | `DELETE 1`: **the row of the other person** |
| Correction not saved in the editor, steps 2 to 4 repeated | `t` | the same |
| Second request, old directory left in one of the two paths of step 2 | no error, `t`, `request.txt` is right | `DELETE 1`: the row of the first person; the right one stays |
| Wrong key; then the right one read, key not computed again | `t`, `DELETE 0`, all four points right | the row stays, erasure recorded |
| Second request in the same directory, key not computed | the same | the same |
| Key changed; old key read, key not computed | the same | the old row stays |
| Request about a domain | `t`, `DELETE 1` | `www.` stays |
| Host with a dot at the end | `t`, `DELETE 0` | the row stays |
| Another database with the same host | `t`, `DELETE 1` | the row in the right database stays |
| Host, but the command for an address | `t`, `DELETE 0` | the row stays |

## Walk-through of the new text

Own PostgreSQL 17.1 cluster, login that is a member of `qr_maintenance`, commands taken from the README and typed into interactive bash 3.2 and zsh 5.9. 32 cases per shell: 19 for an address, 13 for a host; one of each without a mistake. **Same result in both.** After the recovery that the text gives, the right row was gone in every case. A row of another person was gone only where the operator had confirmed the wrong value himself and noticed it after the `DELETE`.
The random test keys were not on the screen. The address was in the server's log only in the case "`request.txt` in step 4".

**The removal in step 5 was not run by hand.** The first version of the script contained the README's `rm -r`; the permission system refused the command, and nothing of it ran. The script renamed the directory instead. So these are not shown: step 1 typed in a directory that has been deleted, and an old `psql` in a deleted directory (with the renamed one it still read the old key: `t`). `runbook-key.test.ts` runs the README's `rm -r`.

## Found, not changed

- `docs/blockers/checker-ui.md`: only the status line was to be changed. "A further pass needs the user's decision", "The proposed fix" and "Options for the user" are out of date.
- Step 5, "The address itself does not get to `psql` or the database server": not so if the operator uses `request.txt` in step 4 for an address.
- The text does not say that a `DELETE` cannot be undone, or that a wrong one should be recorded.
- Which database it is can be seen only in the prompt of `psql`; no step checks it.
- If `rm -r` fails, for example because the name is mistyped, the text does not say that the personal data is still there.
- By reading only: after a lost connection `psql` connects again without the `search_path` of step 3.
- By reading only: after a takedown a new share link can be made (gate G-9).

## Runs

| Command | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, `caffeinate -i` | **exit 0**, run once, with all changes of this pass except this section. The local server is 17.1 |

Web 48 files / 709 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed; Go and OpenSSL cross-check pass; 0 vulnerabilities; semgrep 332 rules, 491 files, 0 findings; no leaks;
`dod:committable` OK for 552 files. After that only this file was changed; `dod:committable` was run again, result in the hand-off report.

## Not tested

The removal by hand (above); an editor with its own window (the script wrote `request.txt`); the Redis part of the runbooks; Linux, `dash`, bash 5; PostgreSQL 17.11 in this pass; Supabase; CI.

# Pass 7

Scope: p11-2 with p11-8, section 3 of `verdict-pass6.md`. The user allowed this pass on 2026-12-23. State: implemented, pending review; no closing edits. Nothing committed, staged or pushed. No product code changed.
Files: `README.md` (step 5), `dod-docs.test.ts`, plan item 30, status paragraph of `docs/blockers/checker-ui.md`, this file.

## Change and proof

| | README, "Before a runbook", step 5 |
| --- | --- |
| Old | "The address itself does not get to `psql` or the database server. A host or a computed key does, and the server's log can hold it." |
| New | "The database server's log can hold everything that step 4 read from a file, also by mistake: for example a host, a computed key or, from `request.txt`, an address." |

- Red: test changed first, old README: 1 failed, 57 passed; the new sentence was not found. Green: 58 of 58, with `runbook-key.test.ts` 74 of 74.
- The assertions for p11-8 pass on the unchanged text, so they were not seen red on it. Shown by mutation in a scratch copy: 8 of 8 changes of the README are found (5 of the new sentence, 3 of p11-8). The old test file finds none of the 8.

## Difference from the verdict's patch

"for example" was added, in README and test. The patch's list (a host, a computed key or an address) reads as complete. With the whole message saved in `request.txt`, the log also held the name and the postal address in it.

## The sentence, tried

Own PostgreSQL 17.1 cluster in the scratch directory. `SET`, step 4, the key command and the `DELETE` lines taken from the README, given to `psql -X` on standard input. Example data only.

| Step 4 reads | Shown | In the server's log with `log_statement = all` |
| --- | --- | --- |
| Host, `request.txt` (both runbooks) | t | host |
| Address, `key.txt` | t | key; not the address |
| Address, `request.txt` by mistake | f | **address** |
| Sender's address instead of the host (takedown) | f | address |
| Whole message in `request.txt` | f | all of it, also name and postal address |
| Host, `key.txt` by mistake: no such file; or an empty `key.txt` | f | nothing of the value |
| Address followed by a zero byte | f | address |
| Address with an invalid byte | error | not the address |

With `log_statement = none`, none of these values was in the log. So "can hold" is right, not "holds".

## Other places with the same claim

Searched: README, `docs/`, CHANGELOG, `.env.example`, code comments, migrations, scripts. No other sentence says that a value of a runbook stays away from `psql`, the server or its log. The old sentence is still quoted in the verdict, the decisions and the blocker file, as history.

Not changed, for the judge. These describe what the app does with the address of a PDF request, not the runbooks; the app does not log or store it. Read broadly, the mistake in step 4 is an exception to them:

- README retention table: "Email address | Not stored"; README, share links and PDF report: "the address is never stored".
- ADR 0003 §1: "Not stored anywhere (used only for the one send)".
- `/privacy` (`page.tsx`): "Server logs (no IP address, no email address, no tokens)", 14 days. This is product code and was out of scope.

In the blocker file only the status paragraph was changed. It says that the sections below it describe the state after pass 6.

## Runs

| Command | Result |
| --- | --- |
| Web unit tests with coverage | pass, 48 files / 709 tests (98.32 / 96.04 / 96.12 / 98.69) |
| `npm run lint`, `npm run typecheck` | pass |
| `npm run dod:committable` | OK for 554 files, before this section was written; run again after it, result in the hand-off report |

## Not tested

The full `npm run dod` (left to the judge): shared tests, `test:int`, e2e, Go, audit, Semgrep. The steps typed into an interactive shell in this pass; PostgreSQL 17.11; other log settings such as `log_min_duration_statement`; Supabase; CI.

## Closing edits

The judge ruled SHIP in `verdict-pass7.md`. The patch in its section 5 was applied word for word (ten files, no product code). Then the changed sentences were read against the code, the verdicts and the documents; no false sentence was found.
The result of the last `npm run dod` is not in this file, because no file may change after that run. It is in the hand-off report.
