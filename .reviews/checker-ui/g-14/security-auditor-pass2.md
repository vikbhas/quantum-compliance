# Security audit: checker-ui gate G-14, pass 2 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Server: PostgreSQL 17.11 (CI image by digest, own container, data in memory, removed). Every role used its own login
connection. The probes called the real `migrate()`; the documented steps used the real `npm run db:migrate` and psql 17.11.

**Count: 0 CRITICAL, 0 HIGH, 1 MEDIUM, 2 LOW, 2 INFO.**

| Earlier finding | Result |
| --- | --- |
| g14-1 | **Closed.** |
| g14-2 | **Closed at the default isolation level only.** With `repeatable read` or `serializable` the second check misses the trigger (p2b-2). |
| g14-4 | **The instructed text is in place and works.** The new recovery text has one unsafe step (p2b-1) and two incomplete ones (p2b-3, p2b-4). |

## Findings

### [MEDIUM] The README's trigger recovery makes a superuser run a planted operator
- ID: SEC-checker-ui-p2b-1
- Severity: MEDIUM
- Location: README.md, table under "`db:migrate` is refused", row `schema_migrations_trigger` (`\d public.schema_migrations`)
- Evidence: psql's `\d` sends `CASE WHEN t.tgparentid != 0`, which is `oid <> int4`. `pg_catalog` has no exact match, so with the default `search_path` a planted
  `public.<>(oid, int4)` is used. It is evaluated only when the table has a trigger, which is this row's case. Output, after the `REVOKE` steps:
  `before: f`, then `\d public.schema_migrations`, then `after: t` (`rolsuper` of the hostile login). `=(oid, int4)` ran too. Same with psql 17.1.
- Impact: the login that planted the trigger becomes superuser while the operator follows the repair steps. The `REVOKE` does not remove the operator, and step 4, which
  would list it and pins the path, comes only after `\d`. Precondition: that login once had CREATE on `public` and TRIGGER on the table.
- Reproduce: as a login with those rights, create the function `public.ne(oid, int4)`, which runs `ALTER ROLE <itself> SUPERUSER` if the caller is a superuser; create the
  operator `public.<>` on it; create a trigger on `public.schema_migrations`. Then follow the README row as `postgres`.
- Fix: put `SET search_path = pg_catalog, pg_temp;` first in the "is refused" section, for the whole psql session. With it, none of `\d`, `\dp`, `\dn+`, `\l+`, `\drds` ran a
  planted operator. Extend `dod-docs.test.ts`: the pin comes before the first `\d`.
- Confidence: high. Rated above the LOW findings because the hostile login is already a fact here, and the documented step itself triggers the code.

### [LOW] The second check does not see a new trigger if the default isolation is `repeatable read` or `serializable`
- ID: SEC-checker-ui-p2b-2
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts, `migrate()` (check, `LOCK TABLE`, check); apps/web/src/server/db/pool.ts, plain `BEGIN`
- Evidence: the check reads `pg_trigger` with the transaction snapshot, taken at the advisory-lock query. The INSERT uses the current catalog. Result:

  | Default isolation | Trigger committed while `LOCK TABLE` waits |
  | --- | --- |
  | read committed | `schema_migrations_trigger`, not run |
  | repeatable read | 0002 applied, trigger **ran as `postgres`** |
  | serializable | 0002 applied, trigger **ran as `postgres`** |

  Same result with the setting on the database (set by its non-superuser owner) and on the migration login.
- Impact: g14-2 again. No lucky timing within the run is needed: the login opens a transaction with `CREATE TRIGGER` before the run, which makes `LOCK TABLE` wait, and commits within
  the 5 s statement timeout. Preconditions: TRIGGER on the table and a trigger function, a pending migration, and the non-default isolation setting. The database owner can make that
  setting even where it does not own `public` (upgraded databases). It also breaks legitimate parallel runs: of 4, 3 failed (`Cannot read properties of undefined (reading 'as_login')`, or
  `relation "later_probe" already exists`), logged as `failed`; nothing was damaged.
- Reproduce: `ALTER DATABASE <db> SET default_transaction_isolation = 'repeatable read'`; the login runs `BEGIN; CREATE TRIGGER ...`; start `migrate()` with a new 0002; the login commits.
- Fix: `SET TRANSACTION ISOLATION LEVEL READ COMMITTED` as the first statement in `migrate()`. Prototyped with a `Db` wrapper under `serializable`: refused, not run; 4 parallel runs ok.
  Add this test for both levels. README row `role_switched`: also `ALTER DATABASE <database> RESET ALL;`, or check every setting in `\drds`; after the documented steps the
  hostile owner's isolation setting was still there.
- Confidence: high

### [LOW] A foreign key to `schema_migrations` blocks `db:migrate`, and the documented repair fails
- ID: SEC-checker-ui-p2b-3
- Severity: LOW
- Location: README.md, row `schema_migrations_trigger`; ADR 0003 §1, same reason ("creating one needs the TRIGGER privilege"); migrate.ts, `has_trigger`
- Evidence: a login with only REFERENCES (also on the single column) created `elsewhere.fk (v text REFERENCES public.schema_migrations)`. PostgreSQL then adds two internal
  triggers. Every run was refused with `schema_migrations_trigger`, also with nothing to apply. `\dp` shows `x`, not `t`, and `\d` lists no trigger name. `DROP TRIGGER` fails:
  `cannot drop trigger RI_ConstraintTrigger_a_... because constraint fk_v_fkey on table elsewhere.fk requires it`.
- Impact: denial of migrations, and an operator who follows the README gets stuck. No planted code ran.
- Reproduce: grant REFERENCES on the table, create the foreign key from another schema, run `db:migrate`, follow the README row.
- Fix: keep the refusal. In the README: also revoke REFERENCES (`x`, also column privileges); if `\d` shows "Referenced by", run `ALTER TABLE <table> DROP CONSTRAINT <name>;`
  (tested: `db:migrate` works again). Correct the ADR sentence. Add a test.
- Confidence: high

### [INFO] Two recovery commands do not cover dependent objects and passed-on grants
- ID: SEC-checker-ui-p2b-4
- Severity: INFO
- Location: README.md, "Unknown `schema_migrations`" step 2, and row `schema_migrations_trigger`
- Evidence: with a planted view or foreign key on the unknown table, `DROP TABLE` fails: `cannot drop table schema_migrations because other objects depend on it`. If TRIGGER was passed
  on through WITH GRANT OPTION, `REVOKE ... FROM` the second login reports success but it keeps the right; from the first: `dependent privileges exist`.
- Impact: the recovery stops or is incomplete, until the next `db:migrate` refuses again. No code runs.
- Reproduce: as in the evidence.
- Fix: say that dependent objects must be reviewed and then dropped with `CASCADE`, that such a grant needs `REVOKE ... CASCADE`, and that `\dp` must be checked again.
- Confidence: high

### [INFO] README and CHANGELOG do not say what a schema swap leads to
- ID: SEC-checker-ui-p2b-5
- Severity: INFO
- Location: README.md, bullet "`public` stays in the `search_path`"; CHANGELOG, G-14 "Limits"
- Evidence: both say that the owner of `public` can "swap the schema". Reproduced after the lock: the rename succeeded and the planted view **ran as `postgres`**.
- Impact: a reader can take a superuser compromise for a failed migration.
- Reproduce: rename `public` and a prepared schema just before the SELECT.
- Fix: add "and so run code as the migration owner".
- Confidence: high

## 1. Attack variants

| Variant | Runs as the migration owner? | Precondition or reason |
| --- | --- | --- |
| `ALTER DATABASE ... SET role` | No, `role_switched` | database owner |
| `SET role` = the superuser itself, or `none` | No. The session is not switched; a foreign table is still refused | database owner |
| `SET session_authorization` on the database | No, it has no effect at login | database owner |
| `ALTER ROLE ALL SET role`; `ALTER ROLE postgres IN DATABASE` | Not possible | permission denied |
| `session_replication_role`, `session_preload_libraries` on the database | Not possible | permission denied |
| `default_transaction_read_only`, unknown `local_preload_libraries` | No; the run fails | database owner: denial only |
| `search_path`, `standard_conforming_strings`, `row_security`, `check_function_bodies`, `array_nulls`, `transform_null_equals` | No; 0001 applied | database owner |
| Trigger: row, statement, deferred constraint, disabled, replica, always | No, `schema_migrations_trigger`; after `DROP TRIGGER` 0002 is applied | TRIGGER; changing the enabled state needs ownership |
| Trigger committed while the lock waits | No at read committed; **yes** otherwise | p2b-2 |
| Internal foreign-key triggers | No, refused | REFERENCES: p2b-3 |
| Rule, column default, generated column, CHECK, index expression on the own table | **Yes**, all five | table ownership; a login with ALL table privileges was refused each one |
| RLS policy, also with FORCE | No for a superuser. A non-superuser owner was not tested | table ownership |
| Statistics object, INHERITS child, ATTACH PARTITION by another login | Not possible | must be owner |
| Child table owned by another login, with a trigger | No. But its rows are read as applied versions, so 0002 was skipped | the table owner must have created the child |
| Partitioned `schema_migrations` | No, `schema_migrations_not_a_table` | |
| About 8,600 planted operators, fresh database, 0001 and 0002 | No (control query: yes) | CREATE on `public` |
| Schema renamed after the lock | **Yes** | owner of `public`: g14-6, documented |

The ADR limit "column defaults, constraints or rules ... needs ownership" is therefore correct; index expressions and generated columns belong to it too.

## 2. False refusals and deadlocks

- 4 parallel runs (fresh, migrated, new 0002), as a superuser and, for the fresh case, as a non-superuser owner: all ok at read committed.
- 10 rounds of 6 parallel runs with an open `ACCESS SHARE` lock and a parallel `ANALYZE`: no failure.
- A login with only SELECT cannot take the lock. One with MAINTAIN can hold it: the run fails after 5 s and works afterwards.
- One deadlock, forced by hand: another session read `check_snapshots` and then asked for a write lock on `schema_migrations`. PostgreSQL ended the migration (`40P01`). Nothing in the app
  writes `schema_migrations`, so this is not a legitimate case.
- False refusal: only a foreign key to the table (p2b-3).

## 3. Documented steps and the builder's deviations

- `role_switched` with a hostile database owner: the steps work, it cannot plant again, no planted code ran. Its other database settings stay (p2b-2).
- Unknown table: works, except with dependent objects (p2b-4). On a migrated database `db:migrate` then fails on 0001, as documented.
- Owner change, both ways: works. `REASSIGN OWNED BY postgres` fails as documented; the `ALTER TABLE` way works; from a normal role tables and a database moved. The old owner is refused,
  and gets `failed` after its CREATE is revoked.

| Deviation | Assessment |
| --- | --- |
| 1. `SET search_path` before the queries | **Right and necessary**: without it `=(oid, regclass)` ran as `postgres`; with it, nothing did, also in step 4. **Incomplete**: `\d` has no pin (p2b-1) |
| 2. Warning names a column default | Right: after an owner change the default ran as `postgres` |
| 3. No ADMIN, CREATEROLE only if the roles do not exist | Right: a new owner with neither migrated successfully |
| 4. Dropping repairs only a database that was never migrated | Right |
| 5. "Database errors" are logged as `failed` | Right (code read) |
| 6. No CREATE on `public` gives `failed` | Right |

**The branch for exactly 17.1 hides no failure.** It applies only to `server_version_num` 170001, and then checks the switched state with an assertion. On any other version where the
setting does not work, that assertion fails. On 17.11 both tests use the real setting, and a separate probe confirmed the attack state.

## 4. Are the documents true?

True as tested, except: the trigger row of the README (p2b-1, p2b-3); ADR "creating one needs the TRIGGER privilege" (p2b-3); ADR "the lock keeps a login ... from adding a trigger before the
table is used" and CHANGELOG "no longer runs ... a trigger on it" (p2b-2).
g14-3 and g14-5 are stated plainly, with their consequences in README and ADR, and both still behave as described. g14-6 is stated, but without its consequence (p2b-5).

## Tools

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11 | 9 files / 130 tests passed (99.27 / 97.95 / 94.59 / 100) |
| `migrate.int.test.ts`, local 17.1 | 20 passed |
| `dod-docs.test.ts` | 39 passed |
| `npm run semgrep` (four rule sets) | 332 rules, 457 files, 0 findings |
| gitleaks, history | no leaks. A scan of the working directory hits only generated files in the ignored `apps/web/.next` |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

Supabase and connection poolers; a real upgrade from PostgreSQL 14; servers other than 17.11 and 17.1; psql clients other than 17.1 and 17.11; restoring a backup; the builder's mutant
results; tablespaces in `REASSIGN OWNED`; the full `npm run dod`.
