# Security audit: checker-ui, gate G-15, pass 2 (security-auditor, 2026-12-22)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. PostgreSQL 17.11 (CI image digest, own container, data in memory), own Redis 7.2.7 on another port.

**Counts:** CRITICAL 0, HIGH 0, MEDIUM 0, LOW 2, INFO 3.

| ID | Severity | Blocks this commit | Blocks production |
| --- | --- | --- | --- |
| SEC-checker-ui-p7-1: a repeated signal cuts off a running sweep | LOW | **Yes** (README and ADR are false, DoD 6) | **Worker: yes** (part of p6-9). App: no |
| SEC-checker-ui-p7-2: a value copied from a request into single quotes can delete every row or run a shell command | LOW | No, but fix it in the same edit | Yes, app: before the first real request is handled |
| SEC-checker-ui-p7-3: the session list does not show which session was left behind | INFO | No | No |
| SEC-checker-ui-p7-4: a migration file that needs more than 60 s fails without any line in the server log | INFO | No | No (0001 is far below the limit) |
| SEC-checker-ui-p7-5: a killed test run leaves `anon` and `authenticated` on the server for good | INFO | No | No |

## Findings

### [LOW] A repeated signal cuts off a running sweep, also with Ctrl-C on the documented command
- ID: SEC-checker-ui-p7-1
- Severity: LOW
- Location: apps/web/src/lib/runtime.ts:15-16 (`process.once`); README.md:232-234; docs/adr/0003-checker-ui.md:43; CHANGELOG.md:45
- Evidence: `process.once` removes the listener after the first signal, so a second signal of the same kind has its default effect and ends the process. A signal to the process group
  reaches npm, tsx and the worker, and npm and tsx also pass it on, so the worker gets it more than once. Real `npm run worker:maintenance`, sweep waiting for a lock, 3 of 3 runs for each signal:

  | Signal during a sweep | Result |
  | --- | --- |
  | SIGTERM once, to npm, tsx or node | exit 0 after the sweep, job done |
  | SIGTERM to the process group | **exit 143 after about 60 ms**, no `retention_sweep` line, job still `active` |
  | SIGINT to the process group (what Ctrl-C does) | **exit 130 after about 60 ms**, the same |
  | SIGTERM to node twice, 200 ms apart | **ended by SIGTERM**, the same |
  | SIGTERM, then SIGINT, to node | exit 0 after the sweep |

  While idle, every case ended with 0. README and ADR say without a condition that the worker "finishes a running sweep and ends with exit code 0".
- Impact: the shutdown that p6-9 asks for does not happen with Ctrl-C, or with a supervisor that signals the whole group (the default of systemd, by its documentation; not run here). The
  sweep has no log line and the supervisor sees a failure. No data is lost: each DELETE is atomic, and by the build log BullMQ runs the job again after about 60 s, but gives it up after a second kill.
- Reproduce: start `npm run worker:maintenance` in its own process group, hold `LOCK TABLE public.check_snapshots IN ACCESS EXCLUSIVE MODE`, add a job, `kill -TERM -<pgid>`. The present tests start `node` directly and send one signal, so they cannot see this.
- Fix: `process.on` instead of `process.once`; the `fired` flag already ignores repeats. Tried in a scratch copy: exit 0 after the sweep in all cases above (2 of 2 runs for the group, 1 for "twice"). The shutdown has its own limits, and SIGKILL still
  works. `worker:tls` uses the same function: its shutdown was not tested, and if it hangs (verdict, section 5), a second Ctrl-C would no longer end it. So either test that worker too, or make the change only for this worker. First add a test with the real npm command and a group signal during a sweep.
- Confidence: high

### [LOW] The runbooks do not say to check the value, and a quote in it ends the string
- ID: SEC-checker-ui-p7-2
- Severity: LOW
- Location: README.md, "Runbook: Art. 17 erasure requests" and "Runbook: domain-owner takedown" ("with the value in single quotes in place of `$1`", new in this pass)
- Evidence: typed as the text says, as a member of `qr_maintenance`, three rows in the table:
  - value `a.example' OR host LIKE '%`: `DELETE 3`
  - value `a.example' \! <command>`: psql ran the command on the operator's machine, with the operator's account
  - inside the quotes, a backslash and a psql variable (`:x`) stay plain text, so only a single quote is dangerous
- Impact: somebody who sends an erasure request chooses the text. An operator who pastes it unchanged deletes all grades, share links and report requests, or runs a command. Limits: the comment
  in the SQL asks for the lowercase A-label host, which has no quote; a human sees the value; the takedown runbook checks the domain first. The email value is a computed hex key and is safe.
- Reproduce: as above, in `psql -X`.
- Fix: one sentence before both statements: "Use the value only if it consists of `a-z`, `0-9`, `.` and `-` (a host) or of 64 characters `0-9a-f` (a recipient key). Otherwise stop: a quote in it can delete other rows or run a command." Add it to `dod-docs.test.ts`.
- Confidence: high for the effect, medium that an operator would paste such a value

### [INFO] The session list does not show which session was left behind
- ID: SEC-checker-ui-p7-3
- Severity: INFO
- Location: README.md, "`db:migrate` fails" (`SELECT pid, usename, application_name, backend_start ...`, then `pg_terminate_backend`)
- Evidence: one session with an open transaction, one idle session and the operator's own `psql`, all of the migration login: three rows, two of them identical except for `pid` and a start time 0.1 ms apart. The web app, the worker and `db:migrate` all use `application_name` `quantumready-web`.
  In four runs of the real `db:migrate` with a lost link, the session left behind always showed `state` = `idle in transaction`.
- Impact: if the migration login is also used for other work, for example `postgres`, the operator can end the wrong session; its transaction is rolled back. A login can only end sessions it has rights for.
- Reproduce: as above.
- Fix: add `state` and `xact_start` to the query, and say "end it only if its state is `idle in transaction`".
- Confidence: high

### [INFO] A migration that needs more than 60 s fails without a line in the server log
- ID: SEC-checker-ui-p7-4
- Severity: INFO
- Location: apps/web/src/server/db/migrate-main.ts:26; README.md, "`db:migrate` fails"
- Evidence: `migrate()` with the 60 s limit. File with 10 statements of 4.7 s: applied after 47 s. File with 14 such statements: `Query read timeout`, rejected after 66 s, 0 tables. The log of PostgreSQL had no line for that run.
  README says: "If that log shows nothing, `db:migrate` probably did not reach the server: check `DATABASE_URL` and the network."
- Impact: safe, because everything is rolled back, but the README sends the operator in the wrong direction. Not reachable with the present migration.
- Reproduce: as above.
- Fix: add to that sentence: "or one migration file needed more than 60 s in total; then split it".
- Confidence: high

### [INFO] A killed integration run leaves two roles on the server
- ID: SEC-checker-ui-p7-5
- Severity: INFO
- Location: apps/web/src/server/db/int-global-setup.ts:12-21; README.md, `npm run test:int`
- Evidence: SIGKILL during a run: `anon` and `authenticated` stay. The next complete run finds them, treats them as not its own, and leaves them too. After normal runs, and after two overlapping runs (two tries), they were gone and all runs passed.
- Impact: two NOLOGIN roles without rights on a developer's server. The setup acts on the server in `DATABASE_URL`, whatever it is, and needs a superuser there; it only reads and creates these roles, and the README names both facts. The old tests had the same scope.
- Reproduce: as above.
- Fix: one sentence in the README: after a killed run, drop the two roles by hand if nothing else uses them.
- Confidence: high

## Status of p6-1 to p6-9

| Item | Status | Own evidence |
| --- | --- | --- |
| p6-1 | **Closed** | Pool, answers 8, 13.5 and 15.5 s late for a query, BEGIN, a query in a transaction, COMMIT and ROLLBACK (15 cases): every call rejected after 7 to 14 s, three queued callers each got their own answer. Where the late answer came during ROLLBACK, the client was kept and clean; otherwise a new one was used. A stored COMMIT was always reported as a failure, as documented. `end()` with work in progress waited for that work. Real `db:migrate`, silent at BEGIN, at the lock, at the INSERT of the version and at the ROLLBACK after a refusal: exit 1, one correct log line, nothing applied |
| p6-2 | **Closed** | 30 concurrent creates at each of the three levels: 3 `created`, 27 `limit`, 3 stored, no error |
| p6-3 | **Closed**, except p7-2 | Runbook on a database with a planted `=`: member and superuser `DELETE 1`; NOINHERIT member and DELETE by hand `DELETE 0`, and `pg_has_role` returned `f` for both. No planted code ran |
| p6-4 | Not in scope (G-13) | |
| p6-5 | **Closed** for its sentences | A new false sentence: p7-1 |
| p6-6 | **Closed**, see p7-5 | Overlapping runs passed |
| p6-7 | **Closed**, see p7-3 | List run as a non-superuser owner |
| p6-8 | **Closed** (text) | The operator's check stays a condition for the first start of the worker |
| p6-9 | **Not closed** | One signal works; repeated or group signals: p7-1 |

**Other single-use tokens and limits (point 3):** report confirm, 30 concurrent calls with one token: exactly 5 downloads (the maximum) at every level; at the two higher levels 10 to 12 calls got error 40001, as ADR 0003 says. The mail limits are one Lua script in Redis (by reading).

**Redis:** `socketTimeout` is passed only in `retention/main.ts` (by search). Idle for 49 s: the same three connections, no reconnect. Wrong password at the start, and a password changed while running: the raw ioredis error is printed with `[REDACTED]`; the password did not appear. With a wrong password, or with Redis refused at the start, the worker keeps trying, and SIGTERM ends it.

**`unref()`:** no run ended before its log line. It runs only after `pool.end()`, which waits for every client in use.

## Builder's points for the judge

1. Lost session keeps its locks: confirmed, `db:migrate` fails until it is ended. `SET LOCAL idle_in_transaction_session_timeout` inside `transaction()` needs no startup parameter, so the objection about poolers would not apply. Proposal, not tried; not a blocker.
2. Silent Redis connections of the web app and `worker:tls`: not checked; belongs to the next change there.
3. Raw ioredis errors: host, port and command name only, password redacted. Acceptable.
4. The double isolation level in `migrate.ts` is harmless; keep it.
5. Exclude `int-global-setup.ts` and `migrate-run.ts` from unit coverage, like `db/testing.ts`. They run only in `test:int`.
6. Two minutes for `test:int` are acceptable. The tests depend on real time: see the invalid run below.

**`await running` (mutation not found):** acceptable. `while (running)` still protects the sweep; only the time for Redis shrinks, and then a harmless job is repeated.

**Unit coverage:** only the two test helpers are new at 0%. The other files below 100% are not changed by this gate. No product logic lost its tests.

## Gates

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11, fresh container, first run | **exit 1, invalid:** the Mac slept several times during the run (power log); 9 timing tests failed |
| `npm run test:int`, 17.11, new fresh container, with `caffeinate -i` | exit 0, 13 files / 201 tests (99.32 / 98.18 / 100 / 100) |
| `npm run lint`, `npm run typecheck` | exit 0 each |
| `npm test` | exit 0; web 47 / 689 (95.64 / 95.32 / 93.12 / 96.18), shared 9 / 309 |
| `npm run semgrep` | exit 0, 332 rules, 479 files, 0 findings |
| `npm audit --audit-level=moderate`, `govulncheck ./...`, `gitleaks detect` | 0 vulnerabilities; none found; no leaks |
| `npm run dod:committable` | run after this file was written; result in the hand-off report |

Mutations in a scratch copy: results in the hand-off report.

## Not verified

Supabase, poolers, TLS to PostgreSQL, CI, a real network failure, e2e and Go gates (not requested); systemd itself; the calculated 35 s; the repeated job after 60 s; signals in the short time between the first contact with Redis and the registration of the handler.
