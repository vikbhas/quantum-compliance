# Security audit: checker-ui gate G-14 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Probes ran the real `migrate()`, `checkSessionRole()` and `npm run db:migrate` from a scratch copy on
PostgreSQL 17.11 (CI image by digest, disposable container) with real logins. Application code was not changed.

**Counts: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 5, INFO 1.** None is a regression: the code of `53b3a81` is exposed to g14-1, g14-2 and g14-6 too (measured), and
g14-3 and g14-5 are in code that G-14 did not touch. g14-4 is new documentation for a new refusal.

| G-14 part | Status |
| --- | --- |
| p2-1 lock function | **Closed** |
| p2-2 planted `schema_migrations` | **Closed as instructed** (original probes and 9 other relation kinds). Two other routes still run planted code: g14-1, g14-2 |
| p2-3 schema named like the migration owner; CREATE on the database | **Closed** |
| p2-4 blinded guard | **Closed** |
| p2-6 rights of `qr_web` | **Closed** |
| p3-1, p3-2 comments | **Closed** |

LOW follows the judge's standard in `verdict-pass2.md`: an operator mistake plus a login that runs hostile SQL.

## Findings

### [LOW] A database owner can make its planted `schema_migrations` pass the ownership check
- ID: SEC-checker-ui-g14-1
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts, `assertOwnSchemaMigrations` (comparison with `current_user`)
- Evidence: a login that owned the database planted the table with an INSERT trigger and ran `ALTER DATABASE <db> SET role = '<itself>'`. A new superuser session
  then had `current_user` = the login and `session_user` = `postgres`. The check passed and `migrate()` returned `0001_checker_ui`. The trigger ran
  `SET ROLE NONE; CREATE ROLE esc_probe SUPERUSER`, and afterwards `pg_roles` showed that role with `rolsuper = t`.
- Impact: the login gains superuser on the first `db:migrate`. Precondition: it owns the database (`CREATE DATABASE ... OWNER <app>` is a common setup command) and a
  superuser runs the migration. The guard refuses such a login as `schema_owner`, but only when the app starts, which is normally after `db:migrate`.
- Reproduce: as above, on 17.11.
- Fix: also require `session_user = current_user`, with its own refusal reason. This refuses a migration login that uses `ALTER ROLE ... SET role`; document that.
  Tell operators that the app login must not own the database. Prototyped: refused, trigger not run, all 123 integration tests passed.
- Confidence: high

### [LOW] A trigger planted on the migration owner's own `schema_migrations` still runs
- ID: SEC-checker-ui-g14-2
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts, `assertOwnSchemaMigrations`; docs/adr/0003-checker-ui.md §1 ("a view or a trigger would run as the migration owner")
- Evidence: on a migrated database the login briefly held `GRANT ALL ON ALL TABLES IN SCHEMA public` and CREATE on `public`, and created an INSERT trigger on
  `public.schema_migrations`. After both REVOKEs the guard said `{ safe: true }`. A rerun without a new migration did not run it. With a new migration
  0002, `migrate()` succeeded and the trigger ran with `current_user` = `session_user` = `postgres`.
- Impact: code of the login runs as the migration owner when the next migration is recorded. TRIGGER needs no ownership, so the check does not see it. The first
  production migration is not affected; migration 0002 is.
- Reproduce: as above, on 17.11.
- Fix: also refuse if `pg_class.relhastriggers` is true (this table has no foreign key, so it is false). Rules and RLS need ownership. Prototyped together with
  g14-1: refused, all 123 integration tests passed. Due at the latest before migration 0002 merges.
- Confidence: high

### [LOW] The guard accepts a login that can write `schema_migrations` and so suppress a later migration
- ID: SEC-checker-ui-g14-3
- Severity: LOW
- Location: apps/web/src/server/db/role-guard.ts, `EXCESS_PRIVILEGES`
- Evidence: after `GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO <login>` the guard said `{ safe: true }`. The login inserted version
  `0002_probe`. `migrate()` with that migration then returned `[]`, and its table did not exist.
- Impact: the app login can silently prevent a future migration, for example one that tightens RLS; the log says `ok`, `applied: none`. Outside the G-14 instructions.
- Reproduce: as above, on 17.11.
- Fix: refuse any write privilege on `schema_migrations` (INSERT and UPDATE, also on columns) as `excess_privilege`. Not prototyped.
- Confidence: high

### [LOW] The documented recovery does not cover a real change of the migration owner, and the obvious shortcut is unsafe
- ID: SEC-checker-ui-g14-4
- Severity: LOW
- Location: README.md, `db:migrate` paragraph on `schema_migrations_foreign_owner`; docs/adr/0003-checker-ui.md §1 "Consequence"; CHANGELOG "Security" entry
- Evidence:
  1. "A database must always be migrated by the role that migrated it first" is too absolute. After `REASSIGN OWNED BY <old> TO <new>`, `<new>` migrated successfully.
     What counts is the present owner of the table. A restore with `pg_dump --no-owner` also changes it (by reasoning, not run).
  2. The only advice is to run as the old role. No step is given if that role must be retired. A superuser could do this before G-14 and is now refused.
  3. Moving only `schema_migrations` fails for a non-superuser owner (`must be owner of relation check_snapshots`). If the table was planted,
     `ALTER TABLE ... OWNER TO postgres` makes the check pass, and the planted trigger ran as `postgres`.
  4. For an unknown object the text says to drop it first and revoke CREATE afterwards, so the other login can plant it again in between.
- Impact: an operator is blocked without a documented way forward, or takes the unsafe shortcut. The documented drop itself is correct: it worked for a superuser and for a
  non-superuser schema owner, and the next `db:migrate` succeeded without running planted code.
- Reproduce: as above, on 17.11.
- Fix: say "the role that owns `public.schema_migrations`". Document the owner change: check that the old owner is yours and the table has no unknown trigger, then
  `REASSIGN OWNED BY <old> TO <new>` in this database (it moves everything the old role owns there), then `db:migrate` as `<new>`. Warn never to change the owner of an
  unknown table. Put the REVOKE before the drop.
- Confidence: high

### [LOW] The app and the retention sweep still search `"$user"` first
- ID: SEC-checker-ui-g14-5
- Severity: LOW
- Location: apps/web/src/server/db/pool.ts, `createDb`; apps/web/src/server/retention/sweep.ts, `SWEEP_STATEMENTS`
- Evidence: another login with CREATE on the database created schemas named like the app login and the `qr_maintenance` login, with tables of the same names. For the app login
  `share_links` no longer resolved to `public.share_links`, and its guard said `{ safe: true }`. The real `sweep()` reported 0 deleted rows, while a snapshot that had
  expired 10 days earlier stayed in `public.check_snapshots`.
- Impact: expired data is kept past its retention without an error, and new app rows could go to tables of the other login. This is p2-3 for the runtime sessions. The guard
  judges only the app's own login. Outside the G-14 instructions.
- Reproduce: as above, on 17.11.
- Fix: qualify the table names, or set `search_path` to `public, pg_temp` for every pool connection (check that the pooler accepts it). Not prototyped.
- Confidence: high

### [INFO] A schema owner can replace `schema_migrations` between the check and its use
- ID: SEC-checker-ui-g14-6
- Severity: INFO
- Location: apps/web/src/server/db/migrate.ts, between `assertOwnSchemaMigrations` and the SELECT
- Evidence: the check takes no lock. With a pause injected before the SELECT, the owner of the database dropped the table and created a view; its function ran as `postgres`.
  A login with only CREATE on `public` could not do this (`must be owner of table schema_migrations`).
- Impact: small. The attacker must own schema `public` or the database and hit a very short window.
- Reproduce: as above, on 17.11.
- Fix: check, `LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE`, check again. Prototyped with g14-1 and g14-2: the swap was blocked, all 123 integration tests passed.
  Locking only before the first check loses the refusal reasons.
- Confidence: high

## `public` in the migration search_path (left to G-13)

**Acceptable for the first production `db:migrate`**, if no untrusted login has CREATE on `public` or owns the database. A login with CREATE planted 450 functions, operators,
types and views (overloads with defaults, VARIADIC and polymorphic arguments for every function and operator that the runner and SQL files use, and copies of `pg_roles` and
`pg_class`). On a fresh and on a migrated database `migrate()` ran none of them, and no constraint, default or policy depended on one. The same set made the old code run the
planted lock function. A planted relation or type with a needed name only makes the migration fail.

The limit is stated truthfully in README, ADR, CHANGELOG and the code comment. Migration 0002 has no such evidence, so G-13 (e) must stay before its merge.

## Other probes that found nothing

- `schema_migrations` as partitioned table, materialized view, sequence, composite type, index, enum, foreign table, inherited or unlogged table, and with a rule: all stopped, nothing ran.
- The attacker cannot give its table to the migration owner, inherit from the owner's table, create an event trigger, or create a cast between built-in types.
- Guard: planted overloads of its privilege functions, `current_database`, `bool_or`, `unnest(anyarray)`, `=` and `<>`, views `pg_class` and `pg_namespace`, plus the login's own
  `search_path`; temp view `pg_roles` in the same session; `ALTER ROLE <self> SET role`; membership with `SET FALSE`. Each excess right was still found, and a plain member stayed safe.
- Pooled session: after a refusal `search_path` was the old value, no transaction was open and no advisory lock was held.
- A login that holds advisory lock 727001 makes `db:migrate` fail after 5 s. It fails closed and is older than G-14.

## Legitimate setups and documents

- Work: fresh and migrated database, non-superuser owner run twice, normal app login, simulated PostgreSQL 14 upgrade steps. An owner without USAGE on `public` fails cleanly.
- Now refused: a changed migration owner, superusers included (documented, but see g14-4).
- Logged reason: a constant with no name, SQL text or value. The real command logged only time, `msg`, `outcome: refused` and the reason, exited 1 and left no change.
- README, ADR, CHANGELOG and comments are true except for g14-4.

## Gates

| Check | Result |
| --- | --- |
| `npm run test:int` on 17.11 | 9 files / 123 tests passed (99.23% statements, 97.77% branches) |
| `npm run semgrep` | 332 rules, 455 files, 0 findings; separate run with `p/typescript`: 0 findings |
| gitleaks, `dod:committable` | no leaks; passed for 516 files before this report was written |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

- Supabase: roles, default grants (including TRIGGER for its own roles), schema owner, pooler behaviour.
- A real PostgreSQL 14 dump or `pg_upgrade`; only the simulated state in the integration test was run. e2e, lint, typecheck and unit tests were not run.
- One run of an early prototype (lock before the check) failed in 6 test files, right after a heavy probe run. The errors were not captured; a repeat failed only the
  one test that this prototype breaks. The unchanged code passed both times it was run.
