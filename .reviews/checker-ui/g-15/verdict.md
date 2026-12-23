# Verdict: checker-ui, gate G-15, pass 1 of at most 4 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `build-log.md`, `security-auditor.md`, the diff, the G-15 row in ADR 0003, `docs/decisions/checker-ui.md`, `../g-14-docs/verdict.md`, plan §8.

## Decision: FIX-AND-REREVIEW

- No CRITICAL, HIGH or MEDIUM finding was raised or is open, and all DoD commands pass.
- **DoD 6 (documents) is not met.** Three statements in files of this commit are false (p6-5), and the runbooks accept a login with which an erasure deletes nothing (p6-3). Earlier passes
  blocked the commit for the same reason (follow-up pass 2, B-1; G-14 passes 1 to 3).
- **G-15 cannot be marked closed.** Its original items are closed, but p6-1 and p6-9 have the same deadline and become part of it.
- The code of this change is correct as far as it goes. No part of it has to be undone.

## 1. Items of G-15

"Mutation" means: one change in a scratch copy, on PostgreSQL 17.11, and the named test must fail. 22 of 22 were found.

| Item | Status | Evidence |
| --- | --- | --- |
| g14-5 | **CLOSED** | With the old `sweep.ts`, `share.ts`, `report-request.ts` or `snapshot-store.ts`, 7 of 14 cases fail each time. With `public` but the plain operator `<` in the sweep, 4 fail |
| p3-6 | **CLOSED** for a connection that the server ends | Found: no listener (6 unhandled errors; `db:migrate` 2 failures), release without the error, COMMIT answer ignored, no idle listener (worker) |
| p5-1, p5-2, p5-3 | **CLOSED** | Five mutations of the README text, all found. p5-3 has a gap: p6-7 |
| p5-4 | **CLOSED** | Test pool with 2 s and app pool with 20 s are both found. The sentence about it is false: p6-5 |
| p5-5 | **CLOSED** | Five mutations found: "If nothing else uses it", "Never do this to `postgres`", the reason for the Tab key, the CHANGELOG heading, the ADR status line |

**Builder's deviations: all ACCEPTED.**

| Deviation | Reason |
| --- | --- |
| Operators and `count` are qualified too | Needed: see g14-5, 4 cases fail without it |
| Failed ROLLBACK closes the client; COMMIT answered with ROLLBACK is an error | Both are real defects in the same function, and each has a test that fails without the fix |
| p5-4: `localhost` is looked up once | Harmless, and the cause was measured. The builder does not claim that it explains the old failure |
| README sentence for a terminated connection; `public.` in the runbooks | True and useful. The runbooks need more: p6-3 |
| The worker test passes with the old pool too | Accepted: the sweep uses no transaction, the build log says so, and the test fails without the idle listener |

## 2. Rulings

One ruling per root cause. "Production" means the first production run of the web app or the worker.

| ID | Severity | Ruling | Blocks this commit? | Blocks production? | Deadline |
| --- | --- | --- | --- | --- | --- |
| SEC-checker-ui-p6-1: a silent connection blocks its caller without limit | LOW | **ACCEPTED** | No | **Yes, both** | G-15, next pass |
| SEC-checker-ui-p6-2: limit of 3 share links fails at `repeatable read` | LOW | **ACCEPTED** | No | No; blocks `SHARE_LINKS=enabled` | Next pass (one line) |
| SEC-checker-ui-p6-3: runbooks can delete nothing and run planted code | LOW | **ACCEPTED** | **Yes** | Yes | Next pass |
| SEC-checker-ui-p6-4: the source check misses most forms | INFO | **DEFERRED** | No | No | G-13, before migration 0002 merges |
| SEC-checker-ui-p6-5: false statements | INFO | **ACCEPTED** | **Yes** | No | Next pass |
| SEC-checker-ui-p6-6: tests create and drop shared roles | **LOW** (auditor: INFO) | **ACCEPTED** | No | No | Next pass |
| SEC-checker-ui-p6-7: the session list can be empty | INFO | **ACCEPTED** | No | No | Next pass |
| SEC-checker-ui-p6-8, and builder's point 1: `ok` with 0 rows | INFO | **ACCEPTED** (text and operator check) | No | Worker: yes, the operator check | Text: next pass |
| JUDGE-checker-ui-p6-9, builder's point 2: no exit after SIGTERM | LOW | **ACCEPTED** | No | **Worker: yes** | G-15, next pass |
| Builder's point 3: a lost COMMIT counts towards the share limit | none | **REJECTED** (not a defect) | No | No | none |
| Builder's point 4: silent connections | | merged into p6-1 | | | |
| Unexplained failure of the p2b-2 test | | merged into p6-6 | | | |

### p6-1

- **Reproduced** with a proxy that goes silent from a query, BEGIN, COMMIT or ROLLBACK on: still pending after 18 s in all four cases.
- **Is it part of G-15?** Not of the original condition, which names only the `error` event. p3-6 is therefore closed. But the effect is the one G-15 exists for (expired rows stay and nothing reports it), and the deadline is the same.
  So it is a **new condition of G-15**.
- **LOW, not MEDIUM:** it needs a connection that dies during a running statement without any message.
- **The auditor's fix is accepted with one change.** `query_timeout` of 7 s for every pool would break `db:migrate`: a migration file is one query, and the server counts its 5 s per statement. Reproduced: two statements of 4 s each were
  rejected by a pool with 7 s and passed with 60 s. So `db:migrate` gets 60 s.
- An alert for a missing `retention_sweep` line is useful, but it is not a condition of G-15 (section 5).

### p6-2

Reproduced: 10 of 10 links created at `repeatable read`; at `serializable` 1, and 9 errors. With the fix: 3 at every level, no error. It does not block production, because share links are off there by default.

### p6-3

- **Reproduced** in `psql`: with a planted operator and a `search_path` set on the database, `DELETE 0`, and the planted function ran as the maintenance login and as superuser `postgres`. With the pin: `DELETE 1`.
- **Planted code: LOW.** With the default `search_path` it did not run. It needs a setting by a superuser, the database owner or the login. This is less than p2b-1 (MEDIUM), where a planted object alone was enough.
- **Why it blocks the commit:** not for the planted code, but for the instruction "Run as an operator role with DELETE". With DELETE granted by hand, the statement gave `DELETE 0` **on a default database**, although the row existed. The
  README of this commit says the same about the sweep. An operator who follows the runbook can record an erasure that did not happen.

### p6-5

- **Reproduced:** `test:int` with connections delayed by 2.5 s: **13 failed**, 153 passed. The CHANGELOG says that integration tests no longer fail then.
- **Same root cause, found by the judge:** README, ADR and CHANGELOG say that the queries of **the app** name every operator and function with `pg_catalog`. The role guard is a query of the app and does not; it pins its path. The
  auditor calls this imprecise. It is false as written.
- Severity stays INFO, because nobody is harmed. The commit is blocked by DoD 6, not by the severity.

### p6-6, with the unexplained test failure

- **Reproduced:** 12 runs of the p2b-2 tests without disturbance: 0 failures. 12 runs while another session created and dropped the two roles: **7 failed**, with `role "anon" does not exist` or `role "authenticated" does not exist`.
- **Raised to LOW**, like p5-4: it can make a DoD run fail. The test that the build log names ("parallel runs work with default isolation serializable") was among the failures, and the two roles do not exist on this local server,
  so the suite creates and drops them in each run.
- **The recorded failure stays unproven.** The auditor thinks the old 2 s limit is more likely. Both causes fit; the message was not recorded. No sign of a defect in `migrate.ts` was found. If a test fails again, record its message.

### p6-8

Reproduced: without membership and as a NOINHERIT member, 0 rows and no error; as a normal member, 1 row. The auditor prefers a check at start. **Not required:** `pg_has_role` is also false for a migration owner that is not a superuser, whose
sweep works, so such a check would refuse a setup that works. Instead the README gets the query, and running it is a condition for the first production start of the worker.

### p6-9 (SIGTERM)

Reproduced: 12 s after SIGTERM the worker was still alive. `main.ts` promises to stop and to set exit code 0, but its two Redis connections stay open. After a plain `kill` the program looks alive and sweeps nothing. With the fix it ended with 0 within 0.1 s.
By reading, `worker:tls` has the same pattern; that is not part of this feature and was not tested (section 5).

### Lost COMMIT and the share limit

Rejected as a defect: the server stored the link, so counting it is correct. The limit fails on the safe side, the visitor loses one of three links, and ADR 0003 describes it.

### Where the views differ

| Topic | Auditor or builder | Judge | Ruling |
| --- | --- | --- | --- |
| p6-3 and this commit | Not blocking; before the first real request | The instruction is wrong on a default database, and this commit edits these lines | Blocks |
| p6-5 and this commit | Not blocking, but correct the sentence in it | A decision to ship describes the tree as it stands, so the sentence must be corrected first | Blocks |
| p6-6 | INFO | A DoD gate can fail | LOW |
| p6-8 | Check at start | Would refuse a setup that works | Text and operator check |

## 3. What the next builder pass must do

**Tried in a scratch copy:** 686 unit tests, 166 integration tests (17.11), typecheck and lint pass with everything below. The judge's 13 probe tests: 8 failed before, all passed after. The new documentation test fails with the old README,
CHANGELOG or ADR; 20 mutations of the new text were all found. Not tried: the real `db:migrate` and the real worker with a silent connection, e2e. Rewrap long lines.

| # | Item | Do | Proving test (must fail first) |
| --- | --- | --- | --- |
| 1 | p6-1 | `pool.ts`, `migrate-main.ts` as in the patch | `pool.int.test.ts`: `dbProxy` goes silent, with open sockets, from a query, BEGIN, COMMIT and ROLLBACK on. The call rejects within 18 s, and the next query on a pool of 1 works. `setKeepAlive(true, 10000)` is called. A query of two statements of 4 s each passes with 60 s |
| 2 | p6-1, worker | Nothing more | `main.int.test.ts` or a separate test: silence during a DELETE gives `failed`, and the next sweep deletes the row |
| 3 | p6-2 | `BEGIN ISOLATION LEVEL READ COMMITTED` | `stores.int.test.ts`: at each of the three default levels, 10 concurrent creates give exactly 3 `created` and no error |
| 4 | p6-9 | `retention/main.ts` as in the patch | Real worker: after the first sweep, SIGTERM; it exits with code 0 within 12 s. Correct the comment "SIGTERM does not end it" in `main.int.test.ts` |
| 5 | p6-6 | New `int-global-setup.ts`; `roles.int.test.ts` no longer creates or drops the two roles | A unit test: no `*.int.test.ts` contains `CREATE ROLE` or `DROP ROLE` for `anon` or `authenticated`, also not through a variable |
| 6 | p6-3, p6-5, p6-7, p6-8 | README, CHANGELOG, ADR as in the patch | The new test in `dod-docs.test.ts` |
| 7 | Gate row | ADR 0003 §8, G-15: the sentence below, before "**Implemented, pending review.**" | The same test |
| 8 | Plan | New item 25 in `docs/plans/checker-ui.md`: what this pass changed, and every difference from this verdict | none |

Text for item 7:

> Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`.

Patch, relative to the present tree:

~~~~diff
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -31 +31 @@
-- The queries of the app and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`. Before,
+- The queries of the stores and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`; the startup role guard pins its `search_path` instead. Before,
@@ -38,2 +38,6 @@
-- Limit: with a login that is not a member of `qr_maintenance`, but was given DELETE by hand, the sweep logs `ok` with 0 rows.
-- Integration tests no longer fail when a new connection needs more than 2 s; the app keeps this limit.
+- Limit: with a login that is not a member of `qr_maintenance`, or does not inherit its rights, but was given DELETE by hand, the sweep logs `ok` with 0 rows.
+- A query without an answer is given up after 7 s (`db:migrate`: 60 s), so a connection that dies silently no longer blocks the web app or the sweep.
+- The limit of 3 share links also holds if the database has a higher default isolation level.
+- `worker:maintenance` ends after SIGTERM or SIGINT.
+- The erasure and takedown runbooks pin `search_path` and say which login they need and what `DELETE 0` means.
+- The integration tests' own pools wait 20 s for a new connection. Tests of the app's pool and of the real programs still need one within 2 s.
--- a/README.md
+++ b/README.md
@@ -185 +185 @@
-  applied, unless the connection ends during the final COMMIT: then everything may be applied, although the log says `failed`. Run `db:migrate` again: it
+  applied, unless the connection ends during the final COMMIT: then everything may be applied, although the log says `failed`. The same holds if no answer to the final COMMIT arrives within 60 s. Run `db:migrate` again: it
@@ -225,2 +225,3 @@
-- The retention sweep needs a login that is a member of `qr_maintenance`. With a login that is not a member of `qr_maintenance`, but was given
-  DELETE by hand, RLS hides every row: the sweep logs `ok` with 0 rows, and expired rows stay.
+- The retention sweep needs a login that is a member of `qr_maintenance`. With a login that is not a member of `qr_maintenance`, or does not
+  inherit its rights, but was given DELETE by hand, RLS hides every row: the sweep logs `ok` with 0 rows, and expired rows stay. Before the first
+  start, run this as the maintenance login; it must return `t`: `SELECT pg_catalog.pg_has_role(current_user, 'qr_maintenance', 'USAGE');`.
@@ -228 +229 @@
-The queries of the app and of the sweep name every table with `public` and every operator and function with `pg_catalog`. So a schema of another
+The queries of the stores and of the sweep name every table with `public` and every operator and function with `pg_catalog`; the role guard pins its `search_path` instead. So a schema of another
@@ -280 +281,2 @@
-not know, stop and find out who uses it.
+not know, stop and find out who uses it. If the list shows no other session, a session in another database can hold the lock, because roles belong to the whole
+server: `SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`.
@@ -361 +363,2 @@
-Run as an operator role with DELETE (for example `qr_maintenance`), in one transaction:
+Start `psql` as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted by hand is not enough.
+Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run. Then, in one transaction:
@@ -370,0 +374,2 @@
+`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, the database and the login before you record success.
+
@@ -379,2 +384,3 @@
-the request comes from the domain (an email from an address at the domain, or a DNS TXT record), then as an operator
-role with DELETE:
+the request comes from the domain (an email from an address at the domain, or a DNS TXT record).
+Start `psql` as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted by hand is not enough.
+Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run. Then:
@@ -385,0 +392,2 @@
+`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, the database and the login before you record success.
+
--- a/docs/adr/0003-checker-ui.md
+++ b/docs/adr/0003-checker-ui.md
@@ -23 +23,2 @@
-- Driver `pg` (node-postgres), pooled (`apps/web/src/server/db/pool.ts`), 2 s connect timeout, 5 s statement timeout.
+- Driver `pg` (node-postgres), pooled (`apps/web/src/server/db/pool.ts`), 2 s connect timeout, 5 s statement timeout, 7 s limit for an answer (`db:migrate`: 60 s, because one
+  migration file is one query and the server counts its 5 s per statement). Every transaction runs at READ COMMITTED, whatever the default is: the limit of 3 share links needs it.
@@ -26 +27 @@
-- **Names in queries (G-15):** the queries of the app and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`.
+- **Names in queries (G-15):** the queries of the stores and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`; the role guard pins its `search_path` instead.
@@ -35,0 +37 @@
+  If a connection dies silently, the server's timeout cannot reach the app: the call rejects after 7 s without an answer (a transaction after at most 14 s, because ROLLBACK waits too), and the client is closed. The server may still have stored the change.
@@ -82 +84 @@
-  - The retention sweep does not notice a wrong login: with a login that is not a member of `qr_maintenance`, but was given DELETE by hand, RLS hides every row, and the sweep logs `ok` with 0 rows.
+  - The retention sweep does not notice a wrong login: with a login that is not a member of `qr_maintenance`, or does not inherit its rights, but was given DELETE by hand, RLS hides every row, and the sweep logs `ok` with 0 rows.
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -438,0 +439,20 @@
+  });
+
+  it("SEC-checker-ui-p6-1 to p6-8: timeouts, isolation, runbooks, the login of the sweep, and the integration tests' limits", () => {
+    for (const [name, doc] of [["readme", readme], ["adr", adr], ["changelog", changelog]] as const) {
+      expect(doc, name).toMatch(/queries of the stores and of the (retention )?sweep name every table with `public`[^.]*role guard pins its `search_path` instead/);
+      expect(doc, name).toMatch(/not a member of `qr_maintenance`, or does not inherit its rights, but was given DELETE by hand/);
+    }
+    expect(readme).toContain("it must return `t`: `SELECT pg_catalog.pg_has_role(current_user, 'qr_maintenance', 'USAGE');`");
+    expect(readme).toContain("The same holds if no answer to the final COMMIT arrives within 60 s.");
+    expect(adr).toMatch(/7 s limit for an answer \(`db:migrate`: 60 s[^)]*\)\. Every transaction runs at READ COMMITTED/);
+    expect(adr).toMatch(/the call rejects after 7 s without an answer[^.]*14 s[^.]*\. The server may still have stored the change/);
+    for (const [from, to] of [["### Runbook: Art. 17", "Then delete the 24 h Redis"], ["### Runbook: domain-owner takedown", "then answers 404 at once"]] as const) {
+      inOrder(part(from, to), ["a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "DELETE FROM public.check_snapshots", "`DELETE 0` means that no row matched, or that this login cannot see the rows", "before you record success"]);
+    }
+    const failed = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
+    inOrder(failed, ["stop and find out who uses it", "a session in another database can hold the lock", "`SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`"]);
+    expect(changelog).not.toMatch(/no longer fail when a new connection/);
+    expect(changelog).toContain("Tests of the app's pool and of the real programs still need one within 2 s.");
+    for (const text of ["given up after 7 s (`db:migrate`: 60 s)", "higher default isolation level", "ends after SIGTERM or SIGINT", "what `DELETE 0` means"]) expect(changelog).toContain(text);
+    for (const id of ["SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW)", "p6-5, p6-7, p6-8 (INFO)", "JUDGE-checker-ui-p6-9 (LOW)"]) expect(gate("Preconditions for the first public deployment", "G-15"), id).toContain(id);
--- a/apps/web/src/server/db/pool.ts
+++ b/apps/web/src/server/db/pool.ts
@@ -50 +50 @@
-        await client.query("BEGIN");
+        await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
@@ -70 +70 @@
-export function createDb(connectionString: string, opts: { max?: number; connectionTimeoutMillis?: number } = {}): Db {
+export function createDb(connectionString: string, opts: { max?: number; connectionTimeoutMillis?: number; queryTimeoutMillis?: number } = {}): Db {
@@ -76,0 +77,3 @@
+    query_timeout: opts.queryTimeoutMillis ?? 7_000,
+    keepAlive: true,
+    keepAliveInitialDelayMillis: 10_000,
--- a/apps/web/src/server/db/migrate-main.ts
+++ b/apps/web/src/server/db/migrate-main.ts
@@ -24 +24 @@
-  const db = createDb(env.DATABASE_URL, { max: 1 });
+  const db = createDb(env.DATABASE_URL, { max: 1, queryTimeoutMillis: 60_000 });
--- a/apps/web/src/server/retention/main.ts
+++ b/apps/web/src/server/retention/main.ts
@@ -29 +29,3 @@
-  const queue = new Queue(QUEUE, { connection: redisClient(env.REDIS_URL) });
+  const queueRedis = redisClient(env.REDIS_URL);
+  const workerRedis = redisClient(env.REDIS_URL, { forWorker: true });
+  const queue = new Queue(QUEUE, { connection: queueRedis });
@@ -37 +39 @@
-    { connection: redisClient(env.REDIS_URL, { forWorker: true }), concurrency: 1 },
+    { connection: workerRedis, concurrency: 1 },
@@ -43,0 +46,3 @@
+    // BullMQ does not close connections that it was given; open ones keep the process alive.
+    queueRedis.disconnect();
+    workerRedis.disconnect();
--- a/apps/web/vitest.int.config.ts
+++ b/apps/web/vitest.int.config.ts
@@ -15,0 +16 @@
+    globalSetup: ["src/server/db/int-global-setup.ts"],
--- a/apps/web/src/server/db/roles.int.test.ts
+++ b/apps/web/src/server/db/roles.int.test.ts
@@ -18 +17,0 @@
-const created: string[] = [];
@@ -32,7 +30,0 @@
-  for (const role of ["anon", "authenticated"]) {
-    const exists = await admin.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [role]);
-    if (exists.rows.length === 0) {
-      await admin.query(`CREATE ROLE ${role} NOLOGIN`);
-      created.push(role);
-    }
-  }
@@ -50 +41,0 @@
-  for (const role of created) await admin.query(`DROP ROLE IF EXISTS ${role}`);
~~~~

New file `apps/web/src/server/db/int-global-setup.ts`:

~~~~ts
import { loadEnv } from "@/lib/env";
import { testPool, withoutLookup } from "./testing";

/**
 * SEC-checker-ui-p6-6: roles belong to the whole server. If one test file creates or drops `anon` and `authenticated` while
 * another one runs migrate(), its SQL can fail with `role "anon" does not exist`. So they exist for the whole run.
 */
export default async function setup() {
  const admin = testPool(await withoutLookup(loadEnv().DATABASE_URL!), { max: 1 });
  const created: string[] = [];
  for (const role of ["anon", "authenticated"]) {
    if ((await admin.query("SELECT 1 FROM pg_roles WHERE rolname OPERATOR(pg_catalog.=) $1", [role])).rows.length > 0) continue;
    await admin.query(`CREATE ROLE ${role} NOLOGIN`);
    created.push(role);
  }
  return async () => {
    for (const role of created) await admin.query(`DROP ROLE ${role}`);
    await admin.end();
  };
}
~~~~

**The independent reviewer must check** (the judge wrote this patch, so the judge's own check is not enough):

1. The real worker and the real `db:migrate` with a silent connection; that no client goes back to the pool after a timeout while its old query still runs.
2. That 7 s breaks no legitimate request, and 60 s no legitimate migration.
3. That a timeout after the server stored the change is described correctly.
4. SIGTERM during a running sweep, and with Redis stopped.
5. Both runbooks, followed literally, as a member, as a NOINHERIT member, with DELETE by hand, and with a planted operator.
6. Every new sentence in README, ADR and CHANGELOG, and that the new tests fail without their fix.

## 4. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, one complete run | **exit 0** |
| 1 | Lint, typecheck, `npm test` | pass; web 46 files / 685 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `test:int`, local server | 12 files / 166 tests (99.29 / 98.11 / 100 / 100) |
| 1 | `test:int`, 17.11 (CI image by digest, fresh container, data in memory) | **exit 0**, 12 / 166, same coverage |
| 1 | `test:int` with a delay of 2.5 s (attack, not a gate) | **13 failed**, 153 passed: p6-5 |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go vet, tests, coverage, OpenSSL cross-check; `npm audit`; `govulncheck` | pass, 98.2%; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules, 474 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 535 files |
| 5 | Open HIGH or CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: p6-3, p6-5 |

Coverage order: statements / branches / functions / lines. The unit tests, lint, typecheck and `dod:committable` that the auditor could not run are confirmed by this run. No command of the judge was refused. `dod:committable` was run again
after this file was written; the result is in the hand-off report.

**Acceptance criteria (plan §8):** the documentation criterion is not met. The suites that cover the others pass.

**Not tested:** Supabase, poolers, TLS to PostgreSQL, CI (out of scope by the user's choice).

## 5. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| Section 3 | builder, then an independent reviewer, then the judge | Before the commit; G-15 stays open until then |
| p6-4: read the table names from `db/migrations`, and cover every operator, function and new store | builder | With G-13, before migration 0002 merges |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before the worker first runs in production; not a gate |
| `worker:tls` and SIGTERM: test it, and fix it if confirmed | builder | With the next change to that worker |
| JUDGE-g14-1 (CI e2e and Semgrep jobs); Supabase staging check | builder, when the user decides; operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- When to fix CI, and whether to merge while it is red.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
