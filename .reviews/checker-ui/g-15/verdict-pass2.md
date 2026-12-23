# Verdict: checker-ui, gate G-15, pass 2 of at most 4 (judge, 2026-12-22)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict.md` (pass 1), `build-log.md` ("Pass 2"), `security-auditor-pass2.md`, the diff, ADR 0003, plan §8.

## Decision: FIX-AND-REREVIEW

- No CRITICAL, HIGH or MEDIUM finding was raised or is open, and all DoD commands pass on the tree as it stands.
- **DoD 6 (documents) is not met.** README, ADR and CHANGELOG promise that the worker finishes a running sweep after SIGTERM or SIGINT. That is false for Ctrl-C (p7-1). The README of this change also tells
  the operator to put a value from a request between quotes, which can delete every row or run a command (p7-2).
- **G-15 cannot be marked closed.** p6-9 is not closed, and p7-6 belongs to the same purpose.
- Nothing in the code has to be undone. Section 3 has a complete patch that passed the whole DoD in a scratch copy.

## 1. Status of p6-1 to p6-9

"Mutation" means: one change in a scratch copy, on PostgreSQL 17.11; the named tests must fail.

| Item | Status | Judge's evidence |
| --- | --- | --- |
| p6-1 | **CLOSED** | Mutations found: no `query_timeout` (13 tests fail), no `unref()` (1). One test is weak: p7-7. The locks that a lost session keeps are a new item: p7-6 |
| p6-2 | **CLOSED** | Mutation: `BEGIN` without the level (1 fails) |
| p6-3 | **CLOSED** for login, `search_path` and `DELETE 0` | How the value is given: p7-2 |
| p6-4 | Deferred to G-13 | Unchanged |
| p6-5 | **CLOSED** for its sentences | New false sentence: p7-1 |
| p6-6 | **CLOSED** | Two complete runs passed; by reading, no test file creates the two roles |
| p6-7, p6-8 | **CLOSED** (text) | The operator's check stays a condition for the first start of the worker |
| p6-9 | **NOT CLOSED** | One signal works, also with mutations "no 5 s limit" (2 fail) and "Redis stays open" (1 fails). Repeated and group signals do not: p7-1 |

**Builder's eight differences from the pass 1 patch: all ACCEPTED.** 1 to 3 (`unref()`, 5 s for Redis, `socketTimeout`) are needed: without each, a test fails. 4 (`failed` logged in the job) is accepted by reading and
by the builder's mutation; the judge did not repeat it. 5 to 8 are true and useful, except that p7-2 and p7-6 replace the text of 6 and the last part of 7.

## 2. Rulings

"Production" means the first production run of the web app or the worker.

| ID | Severity | Ruling | Blocks this commit? | Blocks production? | Deadline, gate |
| --- | --- | --- | --- | --- | --- |
| SEC-checker-ui-p7-1: a repeated or group signal cuts off a running sweep | LOW | **ACCEPTED** | **Yes** | **Worker: yes** | Next pass, G-15 |
| SEC-checker-ui-p7-2: a value from a request can run as SQL or as a command | LOW | **ACCEPTED** | **Yes** (auditor: no) | **App: yes** | Next pass, G-15 |
| SEC-checker-ui-p7-3: the session list does not show the session left behind | INFO | **ACCEPTED**, solved by p7-6 | No | No | Next pass |
| SEC-checker-ui-p7-4: a migration of more than 60 s leaves no line in the server log | INFO | **ACCEPTED** (text) | No | No | Next pass |
| SEC-checker-ui-p7-5: a killed test run leaves two roles | INFO | **ACCEPTED** (text) | No | No | Next pass |
| JUDGE-checker-ui-p7-6, builder's point 1: a silently lost session keeps its locks | LOW | **ACCEPTED** | No | **Yes, both** | Next pass, G-15 |
| JUDGE-checker-ui-p7-7: the test for a silent Redis passes without the worker's limit in 3 of 4 runs | INFO | **ACCEPTED** (test) | No | No | Next pass |
| JUDGE-checker-ui-p7-8: `worker:tls` never ends after SIGTERM | LOW | **ACCEPTED** | No | No, but it is due with p7-1 | Next pass, G-15 |
| Builder's point 2: a silent Redis connection of the web app and `worker:tls` | INFO | **DEFERRED** | No | No | Before the first public deployment |
| Builder's point 3: raw ioredis errors in the log | none | **REJECTED** (not a defect) | No | No | none |
| Builder's point 4: the isolation level is set twice | none | **REJECTED** (not a defect) | No | No | none |
| Builder's point 5: unit coverage of the test helpers | none | **Exclusion allowed**, see below | No | No | Next pass |
| Builder's point 6: `test:int` takes 2 minutes | none | **REJECTED** (not a defect) | No | No | none |

### p7-1: there are two causes, and the auditor's fix removes only one

- **Reproduced** with the real `npm run worker:maintenance` and a sweep that waits for a lock: a group signal ends it after about 50 ms with 143 (SIGTERM) or 130 (SIGINT), no log line, job still `active`.
- **Cause 1:** `process.once`, as the auditor says.
- **Cause 2, found by the judge:** the `tsx` command. It passes a signal on and waits twice 30 ms for a confirmation; then it kills its program with SIGKILL. With `process.on` alone, 1 of the first 2 group signals to this worker
  still cut off the sweep (130 after 92 ms) while the DoD ran beside it, and 0 of 16 on an idle machine. With the worker paused for 200 ms, it happened in 3 of 3 runs. In the present tree the same pause makes even **one** signal to npm fail
  (2 of 2 runs), so the promise is not reliable for a single signal either.
- **Fix:** both workers start with `node --import tsx` (as the integration tests already do), and signals are handled with `process.on`. 24 of 24 group runs then ended with 0 after the sweep, and 3 of 3 with the pause.
- **What a person can do if a shutdown hangs:** signals within 2 s count as one stop. After 2 s the listeners are removed, and the next signal, for example a second Ctrl-C, ends the process at once. Tested for both workers. So the plain
  `process.on` is rejected: with it, `worker:tls` ignored every later Ctrl-C and SIGTERM and ended only with SIGKILL (reproduced).
- **Scope:** the shared function, for both workers. A special case for one worker would leave the same trap in the other.
- **To be tested for `worker:tls`:** a group signal while idle and during a check (the result is stored, exit code 0), the same with a busy worker, and a second signal after 2 s while Redis is silent.

### p7-8: `worker:tls`

Reproduced: once repeated signals no longer kill it, it stored the running check and then stayed alive for good, because its two Redis connections stay open. Pass 1 set the deadline "with the next change to that worker"; p7-1 is that change.

### p7-2: read the value from a file

Tried in `psql` in a real terminal, as a member of `qr_maintenance`, three rows in the table:

| Value | In quotes (README now) | `\prompt` and `:'value'` | File, `\set` and `:'value'` |
| --- | --- | --- | --- |
| `a.example' OR host LIKE '%` | **`DELETE 3`** | `DELETE 0` | `DELETE 0` |
| with a quote and `\!` | **command ran** | `DELETE 0` | `DELETE 0` |
| with a line break, then `\!` | `DELETE 0` | **command ran** | `DELETE 0` |
| with a line break, then a DELETE | `DELETE 0` | **`DELETE 3`** | `DELETE 0` |
| backticks, `$( )`, `:value`, a backslash | `DELETE 0` | `DELETE 0` | `DELETE 0` |
| with the control characters 4 and 3, then `\!` | **command ran** | **command ran** | `DELETE 0` |
| invalid UTF-8 | nothing deleted | error | error, nothing deleted |
| `a.example` | `DELETE 1` | `DELETE 1` | `DELETE 1` |

- **Accepted form:** save the value with a text editor, then ``\set value `cat request.txt` `` and `WHERE host = :'value'`. `psql` never reads the value as input. A missing file gives an empty value, not the one from the last request.
- `\prompt` is **rejected**: it reads one line, and `psql` runs the rest of a pasted text.
- The auditor's sentence "use the value only if it consists of ..." is replaced: `SELECT :'value' ~ '^[a-z0-9.-]+$'` lets the server check it. That also makes the value safe for the Redis step that follows in the runbook.
- **Same kind, found by the judge:** the README does not say how to compute the key of an email address, so an operator would type a stranger's address into a command line. The patch has a command that reads it from the file; it was tried with
  an address that contains `'` and `$( )`.
- **Blocks the commit**, unlike the auditor's proposal: this commit adds the unsafe instruction. Before it, the statement with `$1` only gave an error.

### p7-6: `SET LOCAL idle_in_transaction_session_timeout` is needed, and it works

- **Reproduced without it:** after a silent loss the row lock was still held 40 s after the call had failed (4 of 4 cases: query lost or delivered, COMMIT, ROLLBACK). A second `db:migrate` failed 3 s and also 32 s after the loss.
- **With `30s`:** the locks were free 16 to 23 s after the call had failed, and the second `db:migrate` logged `ok`.
- **Why it matters for G-15:** the lock can last up to two hours (Linux default). A sweep that needs a locked row fails after 5 s each time (reproduced), so expired rows stay. That is the effect for which p6-1 was made a condition.
- **30 s** is longer than the app waits for an answer (at most 14 s), so the server never ends a transaction that the app still waits for. `SET LOCAL` ends with the transaction and is not a startup parameter; the objection about poolers does not apply. No pooler was tested.
- It travels in the same message as `BEGIN`, so there is no extra round trip.
- **Consequence:** the README no longer tells anyone to end a session with `pg_terminate_backend`; the server does it. That removes the risk of p7-3. The new line in the server log must be named as harmless, otherwise the README sends the
  operator to a needless replacement of the database.
- **Condition for later:** `report-request.ts` sends the email inside a transaction. A real mail transport must give up well before 30 s (section 5).

### Unit coverage

The helpers may be excluded, and the patch does it: `int-global-setup.ts` and `migrate-run.ts`, and the new `worker-run.ts`. Justification: they contain no product code, only `npm run test:int` runs them, `db/testing.ts` is excluded for the same
reason, and no threshold changes. A new unit test fails if a product file imports one of them. Not required by any gate: 95.64 / 95.32 / 93.12 / 96.18 is above 90.

### Builder's points 2, 3, 4 and 6

- 2: `worker:tls` can stop taking checks after a silent loss of Redis; visitors then see a timeout, and no data is at risk. INFO, by reading and not reproduced, so it may be deferred. `socketTimeoutMs` already exists for it.
- 3: host, port and command name are not secrets; the auditor saw that the password is redacted.
- 4: harmless, and `migrate()` stays correct with another `Db`.
- 6: the time comes from the real limits of 60 s. Making them adjustable from outside would add a switch to the product only for tests.

### Where the views differ

| Topic | Auditor or builder | Judge | Ruling |
| --- | --- | --- | --- |
| p7-1, fix | `process.on` is enough | The `tsx` command still kills a busy worker; `worker:tls` could not be stopped with Ctrl-C | Both causes, and a second signal after 2 s |
| p7-2 and this commit | Not blocking; tell the operator to check the value | This commit adds the instruction; a file is safe without attention | Blocks; file |
| p7-3 | Show `state` in the list | With p7-6 the README ends no session | No longer needed |
| Locks of a lost session | Builder: a pooler may refuse a startup parameter. Auditor: not a blocker | `SET LOCAL` is not one; expired rows can stay | Part of G-15 |

## 3. What the next builder pass must do

| # | Item | Do | Proving test (must fail first) |
| --- | --- | --- | --- |
| 1 | p7-1 | `runtime.ts`, `package.json` | `main.int.test.ts`: real npm command; SIGTERM and SIGINT to the group, with and without a busy worker, and to npm; another signal after 2 s |
| 2 | p7-8 | `tls-check/main.ts` | New `tls-check/main.int.test.ts`, 6 cases |
| 3 | p7-6 | `pool.ts` | `pool.int.test.ts`: 3 cases with the network still silent, and the limit does not stay on the connection. `migrate-main.int.test.ts`: the second run works |
| 4 | p7-7 | 22 s of silence instead of 12 s | Remove the worker's `socketTimeoutMs`: found in 2 of 2 runs with 22 s |
| 5 | p7-1 to p7-6 | README, CHANGELOG, ADR 0002 and 0003 with the gate row | `dod-docs.test.ts` |
| 6 | Coverage | `vitest.config.ts` | `int-roles.test.ts`: no product file imports a helper |
| 7 | Plan | New item 26 in `docs/plans/checker-ui.md`: what changed, and every difference from this verdict | none |

**Tried in a scratch copy with everything below:** `npm run dod` ended with **exit 0**: 691 unit tests in web (98.32 / 96.04 / 96.12 / 98.69) and 309 in shared, `test:int` on 17.11 with
14 files / 219 tests (99.32 / 98.18 / 100 / 100), e2e 28 passed, semgrep 0 findings, `dod:committable` OK.
14 code mutations of old and new code: 13 found, 1 not reliably (p7-7, fixed in the patch). 19 mutations of the new text: all found. The lines of the runbooks were taken from the changed README and run in a terminal: 10 cases, as in the table above.

Rewrap long lines where needed. The patch is relative to the present tree and applies to it with `git apply --unidiff-zero`.

~~~~diff
--- a/apps/web/package.json
+++ b/apps/web/package.json
@@ -11,6 +11,6 @@
     "e2e": "playwright test",
-    "worker:tls": "tsx --tsconfig tsconfig.json src/server/tls-check/main.ts",
+    "worker:tls": "node --import tsx src/server/tls-check/main.ts",
     "test:int": "vitest run --config vitest.int.config.ts --coverage",
     "db:migrate": "tsx --tsconfig tsconfig.json src/server/db/migrate-main.ts",
-    "worker:maintenance": "tsx --tsconfig tsconfig.json src/server/retention/main.ts"
+    "worker:maintenance": "node --import tsx src/server/retention/main.ts"
   },
--- a/apps/web/src/lib/runtime.ts
+++ b/apps/web/src/lib/runtime.ts
@@ -6,3 +6,6 @@
 
-/** Runs `cb` once on SIGINT or SIGTERM. */
+/** Ctrl-C and some supervisors signal the whole process group, and npm passes the signal on too: one stop arrives several times. */
+const REPEATED_SIGNAL_MS = 2_000;
+
+/** Runs `cb` once on SIGINT or SIGTERM. For 2 s, further signals are ignored; after that, the next one ends the process at once. */
 export function onShutdownSignal(cb: (signal: string) => void): void {
@@ -12,6 +15,10 @@
     fired = true;
+    setTimeout(() => {
+      process.off("SIGINT", handler);
+      process.off("SIGTERM", handler);
+    }, REPEATED_SIGNAL_MS).unref();
     cb(signal);
   };
-  process.once("SIGINT", handler);
-  process.once("SIGTERM", handler);
+  process.on("SIGINT", handler);
+  process.on("SIGTERM", handler);
 }
--- a/apps/web/src/server/db/pool.ts
+++ b/apps/web/src/server/db/pool.ts
@@ -55,3 +55,5 @@
         // p6-2: at a higher default level, a count after a row lock would not see what the previous holder of the lock stored.
-        await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
+        // p7-6: if the connection is lost silently, the server would keep the transaction and its locks for up to two hours. 30 s is longer than
+        // every wait of the app for one answer. SET LOCAL needs no session setting, so it also works behind a pooler.
+        await client.query("BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL idle_in_transaction_session_timeout = '30s'");
         const out = await fn(wrap(client));
--- a/apps/web/src/server/tls-check/main.ts
+++ b/apps/web/src/server/tls-check/main.ts
@@ -21,3 +21,5 @@
   }
-  const store = new TlsCheckStore(redisKv(redisClient(env.REDIS_URL)));
+  const storeRedis = redisClient(env.REDIS_URL);
+  const workerRedis = redisClient(env.REDIS_URL, { forWorker: true });
+  const store = new TlsCheckStore(redisKv(storeRedis));
   const callWorker = workerClient({ url: env.TLS_WORKER_URL, token: env.TLS_WORKER_TOKEN });
@@ -26,3 +28,3 @@
     (job) => processTlsCheck(job.data, { store, callWorker, now: () => new Date(), log: jsonLog }),
-    { connection: redisClient(env.REDIS_URL, { forWorker: true }), concurrency: CONSUMER_CONCURRENCY },
+    { connection: workerRedis, concurrency: CONSUMER_CONCURRENCY },
   );
@@ -31,3 +33,8 @@
   onShutdownSignal(async () => {
+    // Takes no new check and waits for running ones (at most 12 s each, WORKER_TIMEOUT_MS). If Redis does not answer, close() can
+    // wait without a limit; then the next signal ends the program (lib/runtime.ts).
     await worker.close();
+    // BullMQ does not close connections that it was given; open ones keep the program alive.
+    storeRedis.disconnect();
+    workerRedis.disconnect();
     setExitCode(0);
--- a/apps/web/vitest.config.ts
+++ b/apps/web/vitest.config.ts
@@ -31,2 +31,6 @@
         "src/server/db/testing.ts",
+        // Test helpers that only `npm run test:int` runs; int-roles.test.ts checks that no product file imports them.
+        "src/server/db/int-global-setup.ts",
+        "src/server/db/migrate-run.ts",
+        "src/server/worker-run.ts",
         "src/server/retention/main.ts",
--- a/apps/web/vitest.int.config.ts
+++ b/apps/web/vitest.int.config.ts
@@ -7,3 +7,3 @@
  * Redis at REDIS_URL (default loopback) for the P-RCPT ledger script (keys prefixed qr_int:)
- * and the maintenance worker (database 13). Takes about 2 minutes: a lost answer takes db:migrate that long.
+ * and the real workers (databases 13 and 14). Takes about 2 minutes: a lost answer takes db:migrate that long.
  * Covers the SQL stores, the migration runner and the retention sweep, held to 90% like the
--- a/README.md
+++ b/README.md
@@ -233,3 +233,6 @@
 worker takes no new job, finishes a running sweep and ends with exit code 0, also if PostgreSQL or Redis does not answer: normally at once if it is
-idle, and at the latest after about 35 s. If it is killed earlier, the next sweep deletes what is left.
+idle, and at the latest after about 35 s. So let a supervisor wait at least 40 s before it kills the worker. Several signals within 2 s count as one,
+because Ctrl-C reaches both npm and the worker. After that, another signal, for example a second Ctrl-C, ends the worker at once, without finishing
+the sweep; the next sweep deletes what is left. `npm run worker:tls` ends in the same way after its running checks, normally within about 15 s. But if
+Redis does not answer, it does not end by itself: send the second signal.
 
@@ -276,14 +279,15 @@
 **`db:migrate` fails** (`outcome: "failed"`): this is a database error; the log of the PostgreSQL server shows it. If that log shows nothing,
-`db:migrate` probably did not reach the server: check `DATABASE_URL` and the network. If you set a default role for the migration login yourself, undo it first,
-as in the table below. A timeout usually means that another session, such as a backup, holds a lock: run `db:migrate` again when it has ended.
-If the server log says that the connection was terminated, for example because the server was restarted, run `db:migrate` again. Do the same if it says
-`unexpected EOF on client connection` or `could not receive data from client`: then the connection was lost on the way.
-A missing right you can grant: open `psql` and paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it even the Tab key
-can run planted code. But if the server log says that an object already exists, or shows an error that you cannot explain, someone else may have
-planted an object: treat it like a refusal that you did not cause, and replace the database as described below. If a lock does not end, open `psql` in this
-database, paste `SET search_path = pg_catalog, pg_temp;` as the first line, and list the sessions:
-`SELECT pid, usename, application_name, backend_start FROM pg_stat_activity WHERE datname = current_database();`. If there is a login that you do
-not know, stop and find out who uses it. If it is a session of your own migration login that a lost connection left behind, and no `db:migrate` is
-running, end it: `SELECT pg_terminate_backend(<pid>);`. If the list shows no other session, a session in another database can hold the lock, because
-roles belong to the whole server: `SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`.
+`db:migrate` probably did not reach the server: check `DATABASE_URL` and the network. Or one migration file needed more than 60 s in total: then split
+it. If you set a default role for the migration login yourself, undo it first, as in the table below. A timeout usually means that another session,
+such as a backup, holds a lock: run `db:migrate` again when it has ended. If the server log says that the connection was terminated, for example
+because the server was restarted, run `db:migrate` again. Do the same if it says `unexpected EOF on client connection`, `could not receive data from
+client` or `terminating connection due to idle-in-transaction timeout`: then the connection was lost on the way. Wait a minute first: the lost session
+can keep its locks until 30 s after its last statement, then the server ends it. A missing right you can grant: open `psql` and paste `SET search_path
+= pg_catalog, pg_temp;` as the first line, because without it even the Tab key can run planted code. But if the server log says that an object already
+exists, or shows an error that you cannot explain, someone else may have planted an object: treat it like a refusal that you did not cause, and
+replace the database as described below. If a lock does not end, open `psql` in this database, paste `SET search_path = pg_catalog, pg_temp;` as the
+first line, and list the sessions: `SELECT pid, usename, application_name, backend_start FROM pg_stat_activity WHERE datname = current_database();`.
+If there is a login that you do not know, stop and find out who uses it. If the list shows no other session, a session in another database can hold
+the lock, because roles belong to the whole server: `SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname
+IS NOT NULL;`.
 
@@ -366,16 +370,41 @@
 
+### Before a runbook: a value from a request
+
+The two runbooks below need a value that somebody else wrote. Never type or paste it into `psql` or a shell: a quote or a line break in it can
+delete other rows or run a command.
+
+1. Save the value with a text editor as `request.txt` in an empty directory: one line, without quotes. A host must be in lowercase A-label form, as
+   the checker shows it.
+2. Only for an email address: compute its key. Run this in `apps/web`, with the server's `EMAIL_HMAC_KEY` in the environment, and use `key.txt`
+   instead of `request.txt` in step 4:
+
+   ```bash
+   node --import tsx -e 'const { recipientKey } = require("./src/server/checker-ui/rate-limit.ts"); process.stdout.write(recipientKey(require("node:fs").readFileSync(process.argv[1], "utf8").trim(), process.env.EMAIL_HMAC_KEY));' <directory>/request.txt > <directory>/key.txt
+   ```
+
+3. Start `psql` in that directory as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted
+   by hand is not enough. Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run.
+4. Paste these two lines. `psql` takes the content of the file as data, whatever it contains:
+
+   ```sql
+   \set value `cat request.txt`
+   SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;
+   ```
+
+   Continue only if `ok` is `t` and the value is the right one. Then it is also safe in the names of Redis keys. Delete the directory when you have finished.
+
 ### Runbook: Art. 17 erasure requests
 
-Start `psql` as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted by hand is not
-enough. Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run. Then, in one
-transaction, with the value in single quotes in place of `$1`:
+Do the steps in "Before a runbook" first. Then, for everything about a domain (share links and report requests are deleted with the snapshots):
 
 ```sql
--- Everything about a domain (snapshots; share links and report requests cascade):
-DELETE FROM public.check_snapshots WHERE host = $1;   -- $1 = the lowercase A-label host
--- Everything about an email address ($1 = HMAC-SHA-256(EMAIL_HMAC_KEY, canonical address) as 64 hex,
--- computed with recipientKey() in apps/web/src/server/checker-ui/rate-limit.ts):
-DELETE FROM public.report_requests WHERE recipient_key = $1;
+DELETE FROM public.check_snapshots WHERE host = :'value';
 ```
 
+For everything about an email address, with its key from step 2:
+
+```sql
+DELETE FROM public.report_requests WHERE recipient_key = :'value';
+```
+
 `DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, the database and the login before you record success.
@@ -391,8 +420,6 @@
 the request comes from the domain (an email from an address at the domain, or a DNS TXT record).
-Start `psql` as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted by hand is not
-enough. Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run. Then, with the value
-in single quotes in place of `$1`:
+Do the steps in "Before a runbook" first. Then (share links are deleted with the snapshots):
 
 ```sql
-DELETE FROM public.check_snapshots WHERE host = $1;   -- $1 = the lowercase A-label host; share links cascade
+DELETE FROM public.check_snapshots WHERE host = :'value';
 ```
@@ -411,3 +438,3 @@
 | `npm test` | Vitest with coverage thresholds |
-| `npm run test:int` | Postgres + Redis integration tests (`*.int.test.ts`): migrations from empty and with objects planted by another login, SQL stores (also as `qr_web` with RLS on, and with look-alike tables of another login), connections that the server ends or that go silent (pool, `db:migrate`, maintenance worker; ended ones also in the web handlers), the end of the maintenance worker after a signal, roles/RLS (`anon` denied, also on objects of later migrations), the catalog check of the migrated schema, the startup role guard, retention sweep, the P-RCPT Lua ledger, 90% coverage on that code. Needs `DATABASE_URL` of a superuser on a PostgreSQL 17.11 server (as in CI) and Redis at `REDIS_URL` (default 127.0.0.1:6379; keys `qr_int:*`, and `bull:maintenance:*` in database 13). Creates throwaway databases and roles, and `anon` and `authenticated` for the run if they do not exist. Takes about 2 minutes, because a lost answer takes `db:migrate` that long |
+| `npm run test:int` | Postgres + Redis integration tests (`*.int.test.ts`): migrations from empty and with objects planted by another login, SQL stores (also as `qr_web` with RLS on, and with look-alike tables of another login), connections that the server ends or that go silent (pool, `db:migrate`, maintenance worker; ended ones also in the web handlers), the end of both workers after a signal, roles/RLS (`anon` denied, also on objects of later migrations), the catalog check of the migrated schema, the startup role guard, retention sweep, the P-RCPT Lua ledger, 90% coverage on that code. Needs `DATABASE_URL` of a superuser on a PostgreSQL 17.11 server (as in CI) and Redis at `REDIS_URL` (default 127.0.0.1:6379; keys `qr_int:*`, `bull:maintenance:*` in database 13, and `bull:tls-check:*` and `tlscheck:*` in database 14). Creates throwaway databases and roles, and `anon` and `authenticated` for the run if they do not exist (if a run is killed, they stay: drop them if nothing else uses them). Takes about 2 minutes, because a lost answer takes `db:migrate` that long |
 | `npm run e2e` | Playwright against a production build (two servers: outbox mail and `SHARE_LINKS=enabled` on :3100; the production defaults, mail disabled and `SHARE_LINKS` unset, on :3101), the consumer and the `qr_e2e` Go worker. Needs Redis on 127.0.0.1:6379 (uses DB 15) and Postgres on 127.0.0.1:5432 with a trust-auth role and database `qr_e2e` (CI service; locally `CREATE ROLE qr_e2e LOGIN CREATEROLE; CREATE DATABASE qr_e2e OWNER qr_e2e;`). The app under test logs in as `qr_e2e_web`, a member of `qr_web` (global-setup creates it; locally, as a superuser, `CREATE ROLE qr_e2e_web LOGIN; GRANT qr_web TO qr_e2e_web;` once) |
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -44,4 +44,7 @@
 - The limit of 3 share links also holds if the database has a higher default isolation level.
-- `worker:maintenance` ends after SIGTERM or SIGINT, after a running sweep, also if PostgreSQL or Redis does not answer.
-- The erasure and takedown runbooks pin `search_path` and say which login they need, how to give the value and what `DELETE 0` means.
+- `worker:maintenance` ends after SIGTERM or SIGINT, after a running sweep, also if PostgreSQL or Redis does not answer. `worker:tls` ends too, after its
+  running checks. Several signals within 2 s count as one; after that, another signal ends the worker at once.
+- If a connection is lost during a transaction, the server ends the transaction and frees its locks after 30 s, instead of after up to two hours.
+- The erasure and takedown runbooks pin `search_path`, read the value from a file, so that it cannot run as SQL or as a command, and say which login
+  they need and what `DELETE 0` means.
 - The integration tests' own pools wait 20 s for a new connection. Tests of the app's pool and of the real programs still need one within 2 s.
--- a/docs/adr/0002-tls-checker.md
+++ b/docs/adr/0002-tls-checker.md
@@ -262,4 +262,6 @@
 
-The consumer is a TypeScript entry point run with `tsx` (`npm run worker:tls`), so it reuses the
-shared zod schemas and grading code without a separate build. `tsx` is a runtime dependency of
+The consumer is a TypeScript entry point run with `node --import tsx` (`npm run worker:tls`),
+so it reuses the shared zod schemas and grading code without a separate build. After SIGTERM or
+SIGINT it takes no new check, stores the results of running ones and ends with exit code 0.
+Further signals: ADR 0003 §1, "End of the maintenance worker". `tsx` is a runtime dependency of
 `apps/web`. A bundled build can replace it later without changing behaviour.
--- a/docs/adr/0003-checker-ui.md
+++ b/docs/adr/0003-checker-ui.md
@@ -39,3 +39,6 @@
   because ROLLBACK waits too; `db:migrate` after 60 s and 120 s), and the client is closed, unless the answer still arrives while ROLLBACK waits. The
-  server may still have stored the change, or keep the open transaction and its locks until it notices the loss. The operating system probes an idle
+  server may still have stored the change, or keep the open transaction and its locks until 30 s after its last statement. That limit
+  (`idle_in_transaction_session_timeout`) is set in every transaction with `SET LOCAL`, not for the session, so a pooler does not matter. Without it
+  the locks stayed until the server noticed the loss, on Linux by default after two hours: `db:migrate` failed until then, and so did every sweep that
+  needed a locked row. So a transaction must never wait 30 s for something else, for example a mail server. The operating system probes an idle
   connection after 10 s (TCP keepalive). `end()` does not wait until the server confirms the end of a connection, so a silent one does not keep a
@@ -45,5 +48,7 @@
   is idle, and at the latest after about 35 s. If Redis does not record a sweep, or the worker is killed, BullMQ runs that job again (after a second
-  loss it gives the job up, and the worker logs `failed`); this is harmless, because a sweep only deletes what has expired. A signal before the first
-  contact with Redis ends the worker at once, with the signal's default effect. The worker replaces a Redis connection that owes an answer for 30 s;
-  without this, it stopped sweeping without a log line.
+  loss it gives the job up, and the worker logs `failed`); this is harmless, because a sweep only deletes what has expired. Several signals within 2 s
+  count as one: Ctrl-C and some supervisors signal the whole process group, and npm passes the signal on. After 2 s, another signal ends the worker at
+  once, so that a person can always stop it. The npm scripts of both workers start `node --import tsx`, not the `tsx` command: that command kills its
+  program if a signal is not confirmed within about 60 ms (p7-1). A signal before the first contact with Redis ends the worker at once, with the
+  signal's default effect. The worker replaces a Redis connection that owes an answer for 30 s; without this, it stopped sweeping without a log line.
 - **Connect timeout:** the 2 s protect visitors: without a database, the API answers 503 instead of waiting. It includes the name lookup. The
@@ -376,3 +381,3 @@
 | G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) | builder | Before the first production deployment, meaning the first `db:migrate` against a production database. Original condition: `migrate.ts` and `role-guard.ts` pin `search_path`; the advisory-lock call is schema-qualified; `schema_migrations` must be an ordinary table owned by the migration owner; the guard refuses CREATE on the database and also judges the rights of `qr_web` if the login can reach it. These parts are closed by `.reviews/checker-ui/g-14/verdict.md`. SEC-checker-ui-g14-1 (`migrate()` refuses a session whose role was switched) is closed by `.reviews/checker-ui/g-14/verdict-pass2.md`. SEC-checker-ui-p2b-1 (safe steps after a refusal) and p2b-2 (fixed isolation level) are closed by `.reviews/checker-ui/g-14/verdict-pass3.md`. SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (a planted table gives `failed`) and p3-3 (every form of a default role) are closed by `.reviews/checker-ui/g-14/verdict-pass4.md`. **Closed.** |
-| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. **Implemented, pending review.** |
+| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. **Implemented, pending review.** |
 
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -431,8 +431,13 @@
     expect(adr).toMatch(/closed, unless the answer still arrives while ROLLBACK waits/);
+    const before = part("### Before a runbook", "### Runbook: Art. 17");
+    inOrder(before, ["Never type or paste it into `psql` or a shell", "with a text editor as `request.txt`", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`"]);
     for (const [from, to] of [["### Runbook: Art. 17", "Then delete the 24 h Redis"], ["### Runbook: domain-owner takedown", "then answers 404 at once"]] as const) {
-      inOrder(part(from, to), ["a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "in single quotes in place of `$1`", "DELETE FROM public.check_snapshots", "`DELETE 0` means that no row matched, or that this login cannot see the rows", "before you record success"]);
+      const runbook = part(from, to);
+      inOrder(runbook, ['the steps in "Before a runbook" first', "DELETE FROM public.check_snapshots WHERE host = :'value';", "`DELETE 0` means that no row matched, or that this login cannot see the rows", "before you record success"]);
+      // SEC-checker-ui-p7-2: a value inside quotes that a person types can delete every row or run a command.
+      expect(runbook).not.toMatch(/\$1|single quotes|'</);
     }
     const failed = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
-    // Reproduced on 17.11: the server logs the loss as an unexpected EOF, and until then the lost session keeps the locks.
-    inOrder(failed, ["run `db:migrate` again. Do the same", "`unexpected EOF on client connection`", "an object already exists", "stop and find out who uses it", "your own migration login", "`SELECT pg_terminate_backend(<pid>);`", "a session in another database can hold the lock", "`SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`"]);
+    // Reproduced on 17.11: the server logs the loss as an unexpected EOF, and the lost session keeps its locks for up to 30 s.
+    inOrder(failed, ["run `db:migrate` again. Do the same", "`unexpected EOF on client connection`", "`terminating connection due to idle-in-transaction timeout`", "Wait a minute first", "an object already exists", "stop and find out who uses it", "a session in another database can hold the lock", "`SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`"]);
     expect(changelog).not.toMatch(/no longer fail when a new connection/);
@@ -449,2 +454,15 @@
     expect(oneLine(read(".env.example")).replace(/ # /g, " ")).toContain("a member of qr_maintenance and inherits its rights");
+  });
+
+  it("SEC-checker-ui-p7-1 to p7-5, JUDGE-checker-ui-p7-6: repeated signals, lost locks, long migrations, killed test runs", () => {
+    inOrder(readme, ["wait at least 40 s before it kills the worker", "Several signals within 2 s count as one", "a second Ctrl-C, ends the worker at once, without finishing the sweep", "`npm run worker:tls` ends in the same way", "if Redis does not answer, it does not end by itself: send the second signal"]);
+    expect(readme).toContain("one migration file needed more than 60 s in total: then split it");
+    expect(readme).toContain("(if a run is killed, they stay: drop them if nothing else uses them)");
+    inOrder(adr, ["locks until 30 s after its last statement", "a transaction must never wait 30 s for something else", "Several signals within 2 s count as one", "After 2 s, another signal ends the worker at once", "start `node --import tsx`, not the `tsx` command"]);
+    expect(changelog).toMatch(/Several signals within 2 s count as one; after that, another signal ends the worker at once/);
+    expect(changelog).toMatch(/frees its locks after 30 s/);
+    // The `tsx` command kills its program with SIGKILL if a signal is not confirmed within about 60 ms.
+    const { scripts } = JSON.parse(read("apps/web/package.json")) as { scripts: Record<string, string> };
+    for (const name of ["worker:tls", "worker:maintenance"]) expect(scripts[name], name).toMatch(/^node --import tsx src\//);
+    for (const id of ["SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW)", "SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO)"]) expect(gate("Preconditions for the first public deployment", "G-15"), id).toContain(id);
   });
--- a/apps/web/src/server/db/int-roles.test.ts
+++ b/apps/web/src/server/db/int-roles.test.ts
@@ -44 +44,10 @@
 });
+
+/** That is why vitest.config.ts may leave them out of the unit coverage: `npm run test:int` runs them, and no product file does. */
+it("no product file imports int-global-setup.ts, migrate-run.ts or worker-run.ts", () => {
+  const importsHelper = (text: string) => /["'][^"']*\/(int-global-setup|migrate-run|worker-run)["']/.test(text);
+  const others = fs.readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f));
+  expect(others.length).toBeGreaterThan(50);
+  expect(others.filter((f) => importsHelper(fs.readFileSync(path.join(src, f), "utf8")))).toEqual([]);
+  expect(importsHelper(fs.readFileSync(path.join(src, "server/db/migrate-main.int.test.ts"), "utf8"))).toBe(true);
+});
--- a/apps/web/src/server/db/migrate-main.int.test.ts
+++ b/apps/web/src/server/db/migrate-main.int.test.ts
@@ -1 +1,2 @@
+import { setTimeout as sleep } from "node:timers/promises";
 import { afterAll, describe, expect, it, vi } from "vitest";
@@ -40,2 +41,15 @@
 
+  it("JUDGE-checker-ui-p7-6: the network stays silent: the next run fails while the lost session has the lock, and works half a minute later", { timeout: 180_000 }, async () => {
+    await through({ silentFrom: "CREATE TABLE check_snapshots", delivered: true }, async (d, proxy) => {
+      const lost = dbMigrate(proxy.url);
+      await vi.waitFor(() => expect(proxy.isSilent()).toBe(true), { timeout: 15_000, interval: 50 });
+      await sleep(1_000);
+      expect(line(await dbMigrate(d.url))).toMatchObject({ outcome: "failed" });
+      await sleep(33_000);
+      expect(line(await dbMigrate(d.url))).toMatchObject({ outcome: "ok", applied: "0001_checker_ui" });
+      expect(proxy.isSilent()).toBe(true);
+      expect(line(await lost)).toMatchObject({ outcome: "failed" });
+    });
+  });
+
   it("before the login: `failed` after the 2 s for a new connection", async () => {
--- a/apps/web/src/server/db/pool.int.test.ts
+++ b/apps/web/src/server/db/pool.int.test.ts
@@ -207,2 +207,37 @@
 
+  it.each([
+    ["a query that the server runs", "SELECT 2", true],
+    ["COMMIT that never arrives", "COMMIT\0", false],
+    ["ROLLBACK", "ROLLBACK\0", false],
+  ])("JUDGE-checker-ui-p7-6: silent from %s on: the server frees the locks after 30 s, although the network stays silent", { timeout: 60_000 }, async (name, silentFrom, delivered) => {
+    await through({ silentFrom, delivered }, async (db, proxy) => {
+      const id = randomUUID();
+      await insert(t.db, id);
+      const call = db.transaction(async (tx) => {
+        await tx.query("SELECT 1 FROM public.probe WHERE id = $1 FOR UPDATE", [id]);
+        if (name === "ROLLBACK") throw new Error("app error");
+        await tx.query("SELECT 2");
+      });
+      await expect(call).rejects.toThrow();
+      const locked = "SELECT 1 FROM public.probe WHERE id = $1 FOR UPDATE NOWAIT";
+      await expect(t.db.query(locked, [id])).rejects.toMatchObject({ code: "55P03" });
+      const started = Date.now();
+      await vi.waitFor(() => t.db.query(locked, [id]), { timeout: 32_000, interval: 250 });
+      expect(Date.now() - started).toBeGreaterThan(10_000); // the server's limit, not the end of the call
+      expect(proxy.isSilent()).toBe(true);
+    });
+  });
+
+  it("JUDGE-checker-ui-p7-6: the limit ends with the transaction: a pooled connection does not keep it", async () => {
+    const db = createDb(t.url, { max: 1 });
+    try {
+      const limit = (q: Queryable) => q.query<{ v: string }>("SELECT current_setting('idle_in_transaction_session_timeout') AS v").then((r) => r.rows[0]!.v);
+      const before = await limit(db);
+      expect(await db.transaction(limit)).toBe("30s");
+      expect(await limit(db)).toBe(before);
+    } finally {
+      await db.end();
+    }
+  });
+
   it("while it is idle in the pool: the next call rejects, the one after it works", async () => {
--- a/apps/web/src/server/retention/main.int.test.ts
+++ b/apps/web/src/server/retention/main.int.test.ts
@@ -12,2 +12,3 @@
 import { createTestDb, dbProxy, type TestDb } from "../db/testing";
+import { npmWorker } from "../worker-run";
 
@@ -216,3 +217,3 @@
 
-  it("SEC-checker-ui-p6-1: Redis goes silent: the worker connects again and sweeps, also without a restart", { timeout: 80_000 }, async () => {
+  it("SEC-checker-ui-p6-1: Redis goes silent: the worker connects again and sweeps, also without a restart", { timeout: 100_000 }, async () => {
     const proxy = await redisProxy();
@@ -220,3 +221,3 @@
     proxy.silence();
-    await sleep(12_000); // longer than one waiting command of BullMQ, so that both connections lose an answer
+    await sleep(22_000); // longer than two waiting commands of BullMQ, so that its other connection also loses an answer every time
     proxy.restore();
@@ -292,2 +293,54 @@
   });
+
+  /** The real npm command; a sweep waits for a lock while `during` runs. */
+  async function npmDuringSweep(during: (w: ReturnType<typeof npmWorker>) => Promise<void>) {
+    vi.stubEnv("DATABASE_URL", dbUrl);
+    vi.stubEnv("REDIS_URL", redisUrl.toString());
+    const w = npmWorker("worker:maintenance", "src/server/retention/main.ts");
+    vi.unstubAllEnvs();
+    cleanups.push(() => w.kill());
+    await vi.waitFor(() => expect(w.output()).toContain("maintenance worker ready"), { timeout: 15_000, interval: 50 });
+    await queue.removeJobScheduler("retention-sweep");
+    await sleep(500);
+    await expired();
+    const before = w.output().length;
+    await duringSweep(async (release) => {
+      await during(w);
+      release();
+    });
+    return { w, log: () => w.output().slice(before) };
+  }
+
+  it.each([
+    ["TERM", "group", false],
+    ["INT", "group", false],
+    ["TERM", "group", true],
+    ["INT", "group", true],
+    ["TERM", "npm", true],
+  ] as const)("SEC-checker-ui-p7-1: npm run, SIG%s to the %s during a sweep (worker busy: %s): the sweep finishes, exit code 0", async (signal, to, busy) => {
+    const { w, log } = await npmDuringSweep(async (run) => {
+      if (busy) run.pause();
+      if (to === "group") run.signalGroup(signal);
+      else run.signalNpm(signal);
+      await sleep(400);
+      run.signalGroup(signal); // still the same stop
+      await sleep(1_000);
+      expect(await run.ended(0)).toBe("still running");
+    });
+    expect(await w.ended(10_000), w.output()).toBe(0);
+    expect(log()).toMatch(/"outcome":"ok".*"check_snapshots":1/);
+    expect(await expiredRows()).toBe(0);
+    expect(await queue.getActiveCount()).toBe(0);
+  });
+
+  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p7-1: a person can end it: another SIG%s after 2 s stops a running sweep at once", async (signal) => {
+    const { log } = await npmDuringSweep(async (run) => {
+      run.signalGroup(signal);
+      await sleep(2_300);
+      expect(await run.ended(0)).toBe("still running");
+      run.signalGroup(signal);
+      expect(await run.ended(1_500)).toBe(`SIG${signal}`);
+    });
+    expect(log()).not.toContain("retention_sweep");
+  });
 });
--- /dev/null
+++ b/apps/web/src/server/worker-run.ts
@@ -0,0 +1,47 @@
+import { execFileSync, spawn } from "node:child_process";
+import { once } from "node:events";
+import { setTimeout as sleep } from "node:timers/promises";
+import { appDir } from "@/lib/runtime";
+
+type StopSignal = "TERM" | "INT";
+const send = (signal: string, target: number) => void execFileSync("kill", [`-${signal}`, String(target)], { stdio: "ignore" });
+
+/**
+ * Integration-test helper: runs the real `npm run <script>` of a worker in its own group, so that a signal can reach npm and the worker
+ * together, as with Ctrl-C. The caller sets the environment with vi.stubEnv().
+ */
+export function npmWorker(script: "worker:maintenance" | "worker:tls", file: string) {
+  const child = spawn("npm", ["run", "--silent", script], { cwd: appDir(), detached: true, stdio: ["ignore", "pipe", "pipe"] });
+  let output = "";
+  for (const stream of [child.stdout, child.stderr]) stream.on("data", (b: Buffer) => void (output += b));
+  const exited = once(child, "close") as Promise<[number | null, string | null]>;
+  const group = child.pid!;
+  return {
+    output: () => output,
+    signalGroup: (signal: StopSignal) => send(signal, -group),
+    signalNpm: (signal: StopSignal) => send(signal, group),
+    /** Pauses the worker itself for 200 ms, as on a busy machine: it handles a signal only after that. */
+    pause() {
+      const rows = execFileSync("ps", ["-axo", "pid=,pgid=,command="], { encoding: "utf8" }).split("\n").map((l) => l.trim().split(/\s+/));
+      const own = rows.filter((r) => Number(r[1]) === group && r.includes(file) && !/(^|\/)(npm|sh|bash|dash)$/.test(r[2]!)).map((r) => Number(r[0]));
+      const pid = Math.max(...own);
+      send("STOP", pid);
+      setTimeout(() => send("CONT", pid), 200);
+    },
+    /** How it ended, or "still running". A signal and the exit code 128 + n count as the same. */
+    async ended(limitMs: number) {
+      const how = await Promise.race([exited, sleep(limitMs, "still running" as const)]);
+      if (typeof how === "string") return how;
+      const [code, by] = how;
+      return code === 143 || by === "SIGTERM" ? "SIGTERM" : code === 130 || by === "SIGINT" ? "SIGINT" : code;
+    },
+    async kill() {
+      try {
+        send("KILL", -group);
+      } catch {
+        // already gone
+      }
+      await exited;
+    },
+  };
+}
--- /dev/null
+++ b/apps/web/src/server/tls-check/main.int.test.ts
@@ -0,0 +1,97 @@
+import { randomBytes, randomUUID } from "node:crypto";
+import { once } from "node:events";
+import http from "node:http";
+import type { AddressInfo } from "node:net";
+import { setTimeout as sleep } from "node:timers/promises";
+import { Queue } from "bullmq";
+import { Redis } from "ioredis";
+import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
+import { loadEnv } from "@/lib/env";
+import { dbProxy } from "../db/testing";
+import { npmWorker } from "../worker-run";
+import { QUEUE_NAME } from "./queue";
+import { TlsCheckStore, redisKv } from "./store";
+
+/** The real `npm run worker:tls` with a slow stand-in for the Go worker. Redis database 14, because the queue name is fixed. */
+const redisUrl = new URL(loadEnv().REDIS_URL);
+redisUrl.pathname = "/14";
+let redis: Redis;
+let queue: Queue;
+let calls = 0;
+const goWorker = http.createServer((_req, res) => {
+  calls++;
+  setTimeout(() => res.end(JSON.stringify({ error: "timeout" })), 3_000);
+});
+const cleanups: (() => Promise<unknown>)[] = [];
+
+beforeAll(async () => {
+  goWorker.listen(0, "127.0.0.1");
+  await once(goWorker, "listening");
+  redis = new Redis(redisUrl.toString(), { maxRetriesPerRequest: null });
+  queue = new Queue(QUEUE_NAME, { connection: redis });
+  await queue.obliterate({ force: true });
+});
+afterEach(async () => {
+  for (const undo of cleanups.splice(0).reverse()) await undo();
+  await queue.obliterate({ force: true });
+});
+afterAll(async () => {
+  await queue.close();
+  redis.disconnect();
+  goWorker.close();
+});
+
+async function start(url = redisUrl.toString()) {
+  vi.stubEnv("REDIS_URL", url);
+  vi.stubEnv("TLS_WORKER_URL", `http://127.0.0.1:${(goWorker.address() as AddressInfo).port}`);
+  vi.stubEnv("TLS_WORKER_TOKEN", randomBytes(32).toString("hex"));
+  const w = npmWorker("worker:tls", "src/server/tls-check/main.ts");
+  vi.unstubAllEnvs();
+  cleanups.push(() => w.kill());
+  await vi.waitFor(() => expect(w.output()).toContain("tls-check consumer ready"), { timeout: 15_000, interval: 50 });
+  await sleep(300);
+  return w;
+}
+/** Requests a check and waits until the Go worker has it. */
+async function check() {
+  const checkId = randomUUID();
+  cleanups.push(async () => {
+    for (const key of await redis.keys(`tlscheck:*${checkId}*`)) await redis.del(key);
+  });
+  const before = calls;
+  await queue.add(QUEUE_NAME, { checkId, host: "example.com" }, { jobId: checkId, attempts: 1, removeOnComplete: true, removeOnFail: true });
+  await vi.waitFor(() => expect(calls).toBe(before + 1), { timeout: 5_000, interval: 25 });
+  return checkId;
+}
+
+describe("SEC-checker-ui-p7-1: npm run worker:tls ends after a signal", () => {
+  it.each(["TERM", "INT"] as const)("SIG%s to the group while idle: exit code 0", async (signal) => {
+    const w = await start();
+    w.signalGroup(signal);
+    expect(await w.ended(5_000), w.output()).toBe(0);
+  });
+
+  it.each([["TERM", false], ["INT", false], ["TERM", true]] as const)("SIG%s to the group during a check (worker busy: %s): the result is stored, then exit code 0", async (signal, busy) => {
+    const w = await start();
+    const checkId = await check();
+    if (busy) w.pause();
+    w.signalGroup(signal);
+    await sleep(500);
+    expect(await w.ended(0)).toBe("still running");
+    expect(await w.ended(8_000), w.output()).toBe(0);
+    expect(await new TlsCheckStore(redisKv(redis)).getResult(checkId)).toMatchObject({ status: "failed", error: "timeout" });
+    expect(await queue.getActiveCount()).toBe(0);
+  });
+
+  it("Redis is silent: the first signal cannot finish, another one after 2 s ends it", async () => {
+    const proxy = await dbProxy(redisUrl.toString());
+    cleanups.push(() => proxy.close());
+    const w = await start(proxy.url);
+    await check();
+    proxy.silence();
+    w.signalGroup("TERM");
+    expect(await w.ended(2_500)).toBe("still running");
+    w.signalGroup("TERM");
+    expect(await w.ended(1_500)).toBe("SIGTERM");
+  });
+});
~~~~

**The independent reviewer must check** (the judge wrote this patch, so the judge's own check is not enough):

1. Both workers with the real npm command: signals to npm, to the group, repeated, on a busy machine, and a second signal after 2 s. Also `npm run e2e`, because its script for `worker:tls` changes.
2. That `node --import tsx` behaves like the `tsx` command in all other respects (path aliases, exit codes, a missing setting).
3. The runbooks word for word in a terminal, with hostile values, a missing file, a file with Windows line ends, and the command for the email key.
4. That 30 s ends no legitimate transaction, and that the server's message for an ended session causes no unhandled error.
5. Every changed sentence in README, ADR 0002, ADR 0003 and CHANGELOG, and that the new tests fail without their fix.

## 4. Gates run by the judge

On the tree as it stands, with `caffeinate -i`:

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, one complete run | **exit 0** |
| 1 | Lint, typecheck, `npm test` | pass; web 47 files / 689 tests (95.64 / 95.32 / 93.12 / 96.18); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `test:int`, local server | 13 files / 201 tests (99.32 / 98.18 / 100 / 100) |
| 1 | `test:int`, 17.11 (CI image by digest, fresh container, data in memory) | **exit 0**, 13 / 201, same coverage, 122 s |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go vet, tests, coverage, OpenSSL cross-check; `npm audit`; `govulncheck` | pass; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules, 480 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 541 files |
| 5 | Open HIGH or CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: p7-1, p7-2 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. No command was refused.

Failed or invalid runs of the judge, all in the scratch copy: the first mutation run (a shell error, no test ran) and the first try of the file form (a pager opened in a terminal without a size); both repeated correctly.

**Acceptance criteria (plan §8):** the documentation criterion is not met. The suites that cover the others pass.

**Not tested:** Supabase, poolers, TLS to PostgreSQL, CI, systemd and Docker as supervisors, a real network failure, Linux for the signal tests.

## 5. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| Section 3 | builder, then an independent reviewer, then the judge | Before the commit; G-15 stays open until then |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before the worker first runs in production; not a gate |
| A silent Redis connection of the web app and `worker:tls`: test it, and set `socketTimeoutMs` if confirmed | builder | Before the first public deployment |
| A mail transport gives up well before 30 s, or sends outside the transaction | builder | With G-1 to G-6, before any mail transport in production |
| JUDGE-g14-1 (CI e2e and Semgrep jobs); Supabase staging check | builder, when the user decides; operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6, p6-4 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- When to fix CI, and whether to merge while it is red.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
