# Security audit: checker-ui gate G-14, pass 3 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Server: PostgreSQL 17.11 (CI image by digest, own container, data in memory, removed). Every role had its own login.
The probes called the real `migrate()` or `npm run db:migrate`, and psql/dropdb/createdb 17.11. The hostile login `h` planted 4,714 operators and three functions that log each call and make `h`
a superuser if a superuser runs them. Control: `\d` without the pin made `h` superuser.

**Count: 0 CRITICAL, 0 HIGH, 0 MEDIUM, 3 LOW, 3 INFO.**

| Earlier finding | Result |
| --- | --- |
| p2b-1 | **Closed as reported**: no documented psql step ran planted code. Two neighbouring gaps remain: p3-1, p3-2 |
| p2b-2 | **Closed** |
| p2b-3 | **Closed**: still refused (test), documents corrected, the failing repair is gone |
| p2b-4 | **Closed**: the repair steps are gone |
| p2b-5 | **Closed**: README, ADR and CHANGELOG state the consequence |

**Fix before this commit (text only):** p3-1 and p3-2. Both make the new recovery text unsafe or silent in a state it is meant for. **Later:** p3-3 to p3-6.

## Findings

### [LOW] `createdb` can bring the planted objects back
- ID: SEC-checker-ui-p3-1
- Severity: LOW
- Location: README.md, "`db:migrate` is refused", `dropdb <name> && createdb <name>`; also reached from step 4 of the PostgreSQL 14 upgrade
- Evidence: `createdb` copies `template1`. With `CREATE` on `public` for `PUBLIC` in `template1`, `h` planted there. After the documented commands `db:migrate` logged `ok`, but the **new** database
  had 4,714 operators of `h`, and `h` could again create in `public`. A later `\d public.check_snapshots` as `postgres` made `h` superuser. When `h` also planted `schema_migrations` in `template1`,
  both replacements that were tried were refused again (`schema_migrations_foreign_owner`).
- Impact: the operator believes that the database is clean, and it is not. Preconditions: development cluster, and a `template1` in which an untrusted login may, or once could, create. A default
  17.11 `template1` does not allow it (`permission denied for schema public`). An upgraded cluster may, and the upgrade section sends the operator here.
- Reproduce: in `template1`, `GRANT CREATE ON SCHEMA public TO PUBLIC`; plant as `h`; run the README commands and `db:migrate`; list the operators owned by `h`.
- Fix: `createdb -T template0 <name>`. Tested: `ok`, 0 operators of `h`, no CREATE for `h`. `template0` accepts no connections by default. Extend `dod-docs.test.ts`.
- Confidence: high for the behaviour; medium that a real upgrade leaves `template1` like this (simulated)

### [LOW] A planted table can give `failed` instead of `refused`, and then no text says stop
- ID: SEC-checker-ui-p3-2
- Severity: LOW
- Location: README.md, "`db:migrate` is refused", first paragraph; ADR 0003 §1, limit "None is known to affect migration 0001"
- Evidence: `h` created `public.check_snapshots` with a trigger before the first migration. `db:migrate` logged `failed`; server log: `relation "check_snapshots" already exists`. The README calls
  `failed` "a database error instead, for example a missing right", and the "stop, do not open it" rule covers only `refused`. `\d public.check_snapshots` as `postgres` then made `h` superuser.
- Impact: the same result as p2b-1, in a state that needs replacement but is not named. It is LOW because the README does not tell the operator to run `\d` here; it only fails to warn.
  Precondition: `h` had CREATE on `public` before a migration that creates that name.
- Reproduce: as in the evidence, on a database that was never migrated.
- Fix: add to the README: if the server log says that an object already exists, or shows an error that you cannot explain, treat it like a refusal: do not open the database, replace it. In the ADR:
  "none is known to run during migration 0001; a planted object with the name of a new table makes it fail".
- Confidence: high

### [LOW] An operator's own `IN DATABASE` or database setting leads to a needless replacement
- ID: SEC-checker-ui-p3-3
- Severity: LOW
- Location: README.md, table row `role_switched`, and "Only two causes are harmless"
- Evidence: after `ALTER ROLE mig IN DATABASE <db> SET role grp`, the documented `ALTER ROLE mig RESET role` succeeds, but the run is still refused with `role_switched`.
  `ALTER ROLE mig IN DATABASE <db> RESET role` gives `ok`. The same holds for the operator's own `ALTER DATABASE <db> SET role`, which `ALTER DATABASE <db> RESET role` repairs.
  The README then says "a refusal that remains after the step": replace the database.
- Impact: loss of all stored data because of the operator's own, repairable setting. For security it is on the safe side: `h` could not make the `IN DATABASE` setting for another login
  (`permission denied to alter role`).
- Reproduce: as in the evidence; `grp` needs CREATE on `public`. Without it, the log says `failed`, not `role_switched`.
- Fix: in the row, name the other forms and give the matching `RESET` for each, still only for the operator's own change and from another database.
- Confidence: high

### [INFO] The owner change does not remove the power of an old owner who owns the database
- ID: SEC-checker-ui-p3-4
- Severity: INFO
- Location: README.md, "Changing the migration owner", steps 1, 2 and 4
- Evidence: (a) old owner `mig` owned the database. After step 4 (`REVOKE CREATE ON SCHEMA public FROM mig`, no warning) it still had CREATE through `pg_database_owner`. It dropped
  `public.schema_migrations` and created its own; `new` was then refused. (b) A hostile database owner replaced `schema_migrations` between steps 1 and 2 by a table with a planted column default.
  Step 2 gave it to `new`, `db:migrate` logged `ok`, and the default ran as `new` with the next migration.
- Impact: denial of migrations (a), code as the new migration owner (b). Precondition: ownership of the database or of `public`. The documents warn about that owner, but only for a swap **during** a run.
- Reproduce: as in the evidence.
- Fix: step 4: if the old role owns the database or `public`, change that owner too. Step 1: only if the owner of the database and of `public` is trusted.
- Confidence: high

### [INFO] The destructive steps do not limit their target
- ID: SEC-checker-ui-p3-5
- Severity: INFO
- Location: README.md, `dropdb <name>` and "Delete the old server and its backups"
- Evidence: `dropdb` ignores `DATABASE_URL`: with `DATABASE_URL` on the test container and `PGPORT=1`, it tried port 1. Without `-i` it asks for no confirmation. The step for other environments
  deletes a whole server and does not mention other databases on it (text only).
- Impact: with several servers on one machine, a database of the same name on the wrong server can be dropped. On a shared server, data of other applications would be deleted.
- Reproduce: `DATABASE_URL=<server A> PGPORT=<server B> dropdb <name>`.
- Fix: `dropdb -i -h <host> -p <port> <name>` and `createdb` with the same host and port, taken from `DATABASE_URL`; "delete the old server only if nothing else uses it, otherwise the database, its
  logins and its backups".
- Confidence: high for `dropdb`; medium for the server step

### [INFO] A connection ended by the server during a transaction crashes the process
- ID: SEC-checker-ui-p3-6
- Severity: INFO
- Location: apps/web/src/server/db/pool.ts, `transaction()` (not changed by G-14)
- Evidence: with `ALTER DATABASE <db> SET transaction_timeout = '5ms'`, `npm run db:migrate` ended with `Unhandled 'error' event ... Connection terminated unexpectedly` and exit 1; no `db_migrate`
  line was seen in the captured first 12 lines. Nothing was applied. The `error` handler is on the pool, not on a client that is in use.
- Impact: the README sentence that database errors are logged as `failed` is not true here. The web app uses the same function; whether it also ends was not tested.
- Reproduce: as in the evidence.
- Fix: an `error` listener on the client while it is in use.
- Confidence: high for `db:migrate`

## Gates for the later items

| Item | Existing gate |
| --- | --- |
| p3-3, p3-5 | None fits. Proposal: the same text edit as p3-1 and p3-2, otherwise before the first production `db:migrate` |
| p3-4 | G-13 (e) covers the untrusted owner of `public` or of the database; the README wording can go with p3-3 |
| p3-6 | None. Proposal: add to G-15 (before the app first runs in production) |

## 1. `SET TRANSACTION ISOLATION LEVEL READ COMMITTED`

The trigger was committed while `LOCK TABLE` waited, with 0002 pending:

| Default | Result |
| --- | --- |
| `serializable` on the database, login, login in database, server (`ALTER SYSTEM`), `PGOPTIONS` | refused, trigger not run |
| Pooled client with `SESSION CHARACTERISTICS ... SERIALIZABLE` and a leftover `search_path` | refused, not run |
| `serializable` with `default_transaction_deferrable` | refused, not run |
| `session_replication_role = replica`, `row_security = off`, `statement_timeout = 0` | refused, not run |
| `lock_timeout = 200ms` | `failed` (55P03), not run |
| `default_transaction_read_only = on` | `failed` (25006): denial only |
| `transaction_isolation` on the database | PostgreSQL rejects the setting |
| **Control:** `serializable`, this one statement left out | 0002 applied, **trigger ran** |

Except with read-only, 0002 was applied after the trigger was dropped. If a query runs before the statement in the same transaction, PostgreSQL raises an error, so it fails closed.
`repeatable read` was covered only by the builder's tests, which passed here. Nothing tried defeated the line, and no unsafe side effect was found.

## 2. Recovery text

| Case | Result |
| --- | --- |
| Upgrade steps, one session, word for word, 5,206 rows in the object list | no planted call; all 4,714 operators listed; `h` not superuser |
| `role_switched` | the documented step does not cover the other forms: p3-3. The plain form is covered by the tests |
| `dropdb && createdb` | the server log showed no session in the refused database. If `h` stays connected, `dropdb` fails and `createdb` does not run. A setting made with `IN DATABASE` is gone afterwards. p3-1 |
| The same for a database owned by a non-superuser, run by a superuser | the owner changes, and `db:migrate` logs `failed`; `createdb -O <owner>` avoids it |
| Owner change | works; step 2 called no planted operator or function; p3-4 |
| New server | only a part was tested: empty database with a non-superuser owner, `ok` |

Replacement is advised for every `refused` state that needs it, but not for `failed` (p3-2).

## 3. Documents and diff

True and consistent as tested, except for the points above. The remaining limits (g14-3, g14-5, g14-6) are stated. The open status of p2b-1 and p2b-2 in the ADR is correct until `verdict-pass3.md` exists.
The patch reverse-applies cleanly to the tree, so it is contained unchanged; the two extra builder edits are text or comments and correct. Nothing in the diff is unrelated to G-14: the
`deps.ts` and `role-guard.ts` comments belong to JUDGE-checker-ui-p3-1 and p3-2.

## Tools

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11 | 9 files / 137 tests passed (99.27 / 97.95 / 97.29 / 100) |
| `dod-docs.test.ts` and the unit tests in `server/db` | 69 passed |
| `npm run semgrep` | 332 rules, 460 files, 0 findings |
| gitleaks: history, the changed files, this review directory (before this file) | no leaks |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

A real upgrade from PostgreSQL 14, including what it does to `template1` (no 14 image here); Supabase and connection poolers; the steps for a new server as a whole; psql tab completion; servers other
than 17.11; whether p3-6 also ends the web app; the full `npm run dod`; the schema swap during a run (reproduced in pass 2, not repeated).
