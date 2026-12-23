# Security audit: checker-ui gate G-15 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. PostgreSQL 17.11 (CI image by digest), own container, data in memory, real logins.

**Result: 0 CRITICAL, 0 HIGH, 0 MEDIUM, 3 LOW, 5 INFO.** Nothing blocks this commit. p6-1 should be fixed before the web app or the worker first runs in production.

## Status of the gate items

| Item | Status | Evidence |
| --- | --- | --- |
| g14-5 | **CLOSED** | See "g14-5" below |
| p3-6 | **CLOSED** for connections that the server ends | See "p3-6" below. A connection that dies silently is p6-1 |
| p5-1 | **CLOSED** | Text is true: after the owner change, `friend` still got `DELETE 1`, and `db:migrate` logged `ok` |
| p5-2 | **CLOSED** | `'X_MIG_OLD'`: no rows. Exact name: 2 sessions ended; second run: no rows; login then refused |
| p5-3 | **CLOSED** | Unknown login held the lock: `failed`; the README query listed it, also for the non-superuser migration owner. Limit: p6-7 |
| p5-4 | **CLOSED** | The app keeps 2 s. No assertion was removed. The CHANGELOG sentence is too broad: p6-5 |
| p5-5 | **CLOSED** by reading | `dod-docs.test.ts` was read, not run: see "Not verified" |

### g14-5

- Planted by another login: views named like the tables and like `pg_roles`, `pg_class`, `pg_namespace`; 198 operators on 10 types that raise an error; functions, `count(*)`, and domains named `int4`, `text`, `uuid`, `bytea`, `jsonb`.
- Reached through `search_path` on the login, the login in the database, the database, all logins, and the session; through schemas named like the logins; and with temporary tables and a temporary type.
- In all 7 setups the role guard, all stores and the sweep gave the right result, and no planted object ran. The unqualified control query did reach the planted view in the four setups without temporary tables.
- `::int` is safe: the grammar maps it to `pg_catalog.int4`. No unqualified table, operator, function or type was found in `sweep.ts`, `share.ts`, `report-request.ts` and `snapshot-store.ts`. `role-guard.ts` and `migrate.ts` pin their path instead.
- Other settings (`DateStyle`, `row_security=off`, read-only) give an error, not a false success. Exception: p6-2.

**Qualified queries or one pinned `search_path`?** Qualified queries are robust for the present code and do not depend on session state, which a pooler can lose. Their weakness is the next query: nothing forces it to be qualified (p6-4). A pin in each transaction would be a useful second layer, not a replacement.

### p3-6

Session ended during a query, between queries, with the error swallowed by the caller, and before ROLLBACK; 5 callers waiting each time on a pool of 1:

- The call always rejected, nothing was stored, and every waiting caller got a clean new connection. No uncaught exception or unhandled rejection.
- 200 rounds of success, failure and query error: 2 `error` listeners before and after. No double release.
- Failed COMMIT (deferred constraint), statement timeout, and an un-awaited failing query: the call rejects, and the next caller gets no open transaction.
- Loss in COMMIT, in ROLLBACK and at login, and the real `db:migrate` and worker: covered by the project's tests, which passed on 17.11.
- Nothing sensitive is logged: handlers, `db:migrate` and worker log only constants.

## Findings

### [LOW] A connection that dies silently blocks its caller without limit; the retention sweep then stops without a log line
- ID: SEC-checker-ui-p6-1
- Severity: LOW
- Location: `apps/web/src/server/db/pool.ts`, `createDb()` (no `query_timeout`, no `keepAlive`)
- Evidence: a proxy stopped forwarding but kept the socket open. In a query, BEGIN, COMMIT and ROLLBACK the call was still pending after 25 s, and with a pool of 1 the next request failed with `timeout exceeded when trying to connect`, although the network worked again.
  Real worker: silent loss during a DELETE, network back after 3 s. After another 45 s: 1 job active, 1 waiting, no `retention_sweep` line, the expired row still there. It went on only when the socket was closed.
- Impact: `statement_timeout` is enforced by the server, so it does not help. Up to 10 such calls block every database request of the web app until a restart. One blocks all later sweeps (concurrency 1), so expired rows stay and nothing reports it.
  It needs a loss during a running statement, after the server's host has acknowledged the data (failover, dropped NAT state), so it is unlikely. The build log says a call waits "until the operating system gives up"; without keepalive there is no such limit once the data is acknowledged.
- Reproduce: `dbProxy` with hooks that drop all data after the first `DELETE`, without closing the sockets.
- Fix: `query_timeout` above the 5 s of the server (for example 7 s) and `keepAlive: true`. Tried on a pool with `pgDb()`: all four cases rejected after 7 to 14 s and the next query worked. Test first. Also alert if no `retention_sweep` line appears.
- Confidence: high for the behaviour, medium for the likelihood
- Blocks this commit: no. Blocks the first production run: **yes, web app and worker** (small fix, retention duty)

### [LOW] With default isolation `repeatable read`, the limit of 3 share links does not hold
- ID: SEC-checker-ui-p6-2
- Severity: LOW
- Location: `apps/web/src/server/checker-ui/share.ts`, `create()`; `apps/web/src/server/db/pool.ts`, `BEGIN`
- Evidence: `ALTER DATABASE ... SET default_transaction_isolation`, 10 concurrent creates for one snapshot, 5 rounds each. `read committed`: 3 of 10 created. **`repeatable read`: 10 of 10 created, 10 rows.** `serializable`: 1 created, the others got an error.
- Impact: the count uses a snapshot taken before the row lock was granted. More share links than allowed; the client rate limit still applies. It needs a setting by the database owner, a superuser or the login itself. Older than this change. `migrate()` already pins the level for the same reason (p2b-2).
- Reproduce: as above, with the real `PgShareStore` and a member of `qr_web`.
- Fix: `BEGIN ISOLATION LEVEL READ COMMITTED` in `transaction()`, with this test.
- Confidence: high
- Blocks this commit: no. Blocks the first production run: no; fix before `SHARE_LINKS=enabled`

### [LOW] The erasure and takedown runbooks can delete nothing and run planted code
- ID: SEC-checker-ui-p6-3
- Severity: LOW
- Location: `README.md`, both "Runbook" sections
- Evidence: database with `search_path = h, pg_catalog, public` and a planted `h.=` on `text`. The README statement gave `DELETE 0` as a member of `qr_maintenance` and as superuser, and the planted function ran as both logins. With `SET search_path = pg_catalog, pg_temp;` first: `DELETE 1`.
  Second case, default path: a login with DELETE granted by hand but no membership also got `DELETE 0`, although the row exists.
- Impact: an operator can record an erasure or takedown that did not happen; in the first case another login's code runs as the operator. The first case needs a `search_path` that a superuser, the database owner or the login set. This change qualified the tables here, but not the operator.
- Reproduce: as above, in `psql` with `\bind`.
- Fix: make `SET search_path = pg_catalog, pg_temp;` the first line of both runbooks. Say that the login must be a member of `qr_maintenance`, and that `DELETE 0` means: check host and login before recording success.
- Confidence: high
- Blocks this commit: no. Blocks the first production run: no, but fix the text before the first real request, so best together with p6-1

### [INFO] The source check misses most ways to forget a schema
- ID: SEC-checker-ui-p6-4
- Severity: INFO
- Location: `apps/web/src/server/db/table-names.test.ts`
- Evidence: its two regular expressions, run on 13 unsafe queries, found 2. Missed: `s.id = l.snapshot_id` (the old join of `share.ts`), `status = 'pending'`, `expires_at < now()`, `count(*)`, `host=$1`, `$1 > expires_at`, `= ANY($1)`, `IN ($1)`, `downloads + $1`, a table of a later migration, and an interpolated table name.
- Impact: none today. The name "names tables and operators with their schema" promises more than it checks. `table-names.int.test.ts` covers only the methods it calls.
- Reproduce: apply the two expressions to these strings.
- Fix: read the table names from `db/migrations`; in the integration test, plant an error-raising operator for every common type, and make new stores part of it. Or also pin the path in each transaction.
- Confidence: high
- Blocks this commit: no. Blocks the first production run: no; do it before migration 0002 adds queries

### [INFO] CHANGELOG: "Integration tests no longer fail when a new connection needs more than 2 s" is not true
- ID: SEC-checker-ui-p6-5
- Severity: INFO
- Location: `CHANGELOG.md`, G-15 section, last point
- Evidence: full `test:int` through a proxy that delays each connection by 2.5 s: **13 failed, 153 passed**, in `pool.int.test.ts` (8), `migrate.int.test.ts` (3), `stores.int.test.ts` (1) and `main.int.test.ts` (1). These use the app's own pool or start real programs, which keep the 2 s.
- Impact: the next failure of this kind could be taken for a new defect. The failures are correct behaviour of the product limit; only the sentence is wrong.
- Reproduce: TCP proxy with a delay of 2.5 s in front of the server; `DATABASE_URL` to the proxy.
- Fix: "The integration tests' own pools wait 20 s; tests of the app's pool and of the real programs still need a connection within 2 s."
- Confidence: high
- Blocks this commit: no, but correct the sentence in it. Blocks the first production run: no

### [INFO] Integration tests can fail when `roles.int.test.ts` creates or drops `anon` and `authenticated`
- ID: SEC-checker-ui-p6-6
- Severity: INFO
- Location: `apps/web/src/server/db/roles.int.test.ts` (`beforeAll`, `afterAll`); `db/default-privileges.sql`, `db/roles.sql`
- Evidence: 40 rounds of the p2b-2 scenario while another session created and dropped both roles: 6 errors, `role "anon" does not exist` (5) and `role "authenticated" does not exist` (1). Without that: none in 40 rounds, and none in 10 rounds on 4 databases at once.
- Impact: a rare failure on a server without these roles, such as CI. In production such a run would roll back and log `failed`; the roles are not dropped there.
- Reproduce: as above. In the suite the window is one creation and one drop, so it is much rarer.
- Fix: create the two roles once for the whole run (global setup), or do not drop them.
- Confidence: high for the race, low that it caused the recorded failure
- Blocks this commit: no. Blocks the first production run: no

### [INFO] The session list for a lock that does not end can be empty
- ID: SEC-checker-ui-p6-7
- Severity: INFO
- Location: `README.md`, "`db:migrate` fails", "If a lock does not end"
- Evidence: a session in **another** database held an open `CREATE ROLE qr_web`. `db:migrate` logged `failed`; the documented query showed no other session. After that session ended: `ok`.
- Impact: the operator finds nothing and has no next step. Only while the two roles do not exist yet.
- Reproduce: as above, on a cluster without `qr_web`.
- Fix: "If the list shows nobody else, run it again without the `WHERE` part: roles belong to the whole server."
- Confidence: high
- Blocks this commit: no. Blocks the first production run: no

### [INFO] The sweep logs `ok` with 0 rows also for a NOINHERIT member of `qr_maintenance`
- ID: SEC-checker-ui-p6-8
- Severity: INFO
- Location: `README.md`, "Known limits"; `apps/web/src/server/retention/main.ts`
- Evidence: login with NOINHERIT, member of `qr_maintenance`, DELETE granted by hand: 0 rows, no error, expired row still there. The same without membership. Without the direct grant both fail visibly with `permission denied`.
- Impact: README, ADR and CHANGELOG name only the login that is not a member. Expired rows stay behind an `ok`. It needs a wrong setup by the operator.
- Reproduce: as above.
- Fix: check once at start that the login has the rights of the role (`pg_has_role(current_user, 'qr_maintenance', 'USAGE')`, with a pinned path), and otherwise log a refusal and exit 1. At least add NOINHERIT to the text.
- Confidence: high
- Blocks this commit: no. Blocks the first production run: no, if the operator checks the first sweep against an expired row

## The builder's points for the judge

| Point | View |
| --- | --- |
| Sweep logs `ok` with 0 rows | Real, only after a wrong setup: p6-8. A start check is better than text |
| No exit on SIGTERM | Reproduced: still alive after 12 s, no database session, a new job stayed waiting. No data risk, because each DELETE is atomic. A supervisor that ends it with SIGKILL is enough; after a plain `kill` it looks alive but sweeps nothing. Not blocking |
| Lost COMMIT counts towards the share limit | Acceptable. It fails on the safe side and costs one of 3 links. Not blocking |
| Silently dead connections | More serious than described: p6-1 |

## The unexplained failure of p2b-2

No sign of a defect in `migrate.ts`: 40 quiet rounds and 10 rounds on 4 databases at once had no error. Two causes outside it give a failure in this scenario:

1. **More likely:** the old test pool's 2 s limit. With connections delayed by 2.5 s, all 8 calls failed with that limit and none with the new test pool. It fits the probe that ran at the time and the 5 s name lookups that the builder measured. Fixed by p5-4.
2. The race of p6-6, which is still there.

Which one it was cannot be proven, because the message was not recorded.

## Documents

README, ADR 0003, CHANGELOG and comments are true where tested, except p6-5 and the gaps in p6-3, p6-7 and p6-8. One imprecise sentence: "the queries of the app ... name ... every operator and function with `pg_catalog`" does not hold for the role guard, which pins its path instead, as the README says elsewhere.

The owner-change steps were followed with planted `=` operators and planted `pg_stat_activity` and `pg_roles` views, and with the `search_path` set on the database: 0 planted calls with the pinned first line. Without the pin, the planted operator ran.

## Gates run

| Command | Result |
| --- | --- |
| `test:int`, 17.11, fresh container, before planting | 12 files, 166 passed (99.29 / 98.11 / 100 / 100) |
| `test:int` with connections delayed by 2.5 s (attack, not a gate) | **13 failed**, 153 passed: p6-5 |
| `npm run semgrep` | 332 rules, 473 files, 0 findings |
| `npm run secrets`; gitleaks on each changed or new file | no leaks |
| `npm audit --audit-level=moderate`; `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

- Unit tests (with `dod-docs.test.ts` and `table-names.test.ts`), lint, typecheck and `dod:committable`: one combined command for them was refused by the permission system of this session, so they were **not run**. The build log's results for them are not confirmed.
- e2e, `next start` and the complete `npm run dod`: not run. The web handlers were tested only through `test:int`.
- Supabase, poolers, TLS to PostgreSQL, CI. The silent loss was simulated with a proxy, not with a real network failure.
- After p5-2: a login that was just connecting when `NOLOGIN` ran.
