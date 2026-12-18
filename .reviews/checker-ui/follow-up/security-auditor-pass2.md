# Security audit: checker-ui follow-up, pass 2 (security-auditor, 2026-12-18)

Tree: `feat/checker-ui`, uncommitted on `d185b1d`. Probes ran the real `migrate()` and `checkSessionRole()` on PostgreSQL 17.11 (CI image by
digest, disposable container), with real logins. Application code was not changed.

**Counts: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 5, INFO 2.**

| Item | Status |
| --- | --- |
| fu-1 REPLICATION | **Closed** |
| fu-2 CREATE on `public`, CREATEROLE, `format` | **Closed as instructed.** The same impact is still reachable by other routes: p2-1, p2-2, p2-3 |
| fu-3 documentation of the function revoke | **Closed** |
| Upgrade steps for PostgreSQL 14 (new text) | Accurate, not sufficient: p2-5 |

The builder's three remaining cases are all real. p2-3 and the wider form of p2-4 are new.

## Is there one fix for the class?

**Not `pg_catalog` first.** `pg_catalog` is already searched first by default. The order only decides between functions with *identical* argument
types; a planted function with a better match wins from any schema in the path. Measured on 17.11:

| `search_path` | Planted lock function | Planted `unnest` in the guard | Planted `"$user"` schema | Fresh `migrate()` |
| --- | --- | --- | --- | --- |
| default (`"$user", public`) | runs | hides the grant | runs | works |
| `pg_catalog, public` | **runs** | **hides the grant** | not tested | **fails**: cannot create `pg_catalog.schema_migrations` |
| `pg_catalog, pg_temp` | does not run | grant found | not tested | fails as above (tested as `pg_catalog`) |
| `public, pg_temp` | not tested; `public` is still in the path | not tested | does not run | works |

So two fixes are needed, one for each session:

- **Guard:** run the query in a transaction after `SET LOCAL search_path = pg_catalog, pg_temp`. It names `public` only in strings, so nothing breaks.
  This closes p2-4 completely.
- **Migration:** `public` must stay in the path, because 0001 and `roles.sql` use unqualified names. The fix for the class is a **preflight** that
  refuses to migrate while an untrusted role can create objects, or while `public` holds an object of an untrusted owner. Add
  `SET LOCAL search_path = public, pg_temp` (removes `"$user"`) and the qualified lock call.

Both were prototyped together in a scratch copy: every probe for p2-1 to p2-4 was stopped, the existing integration tests passed on 17.11, and the guard
unit tests passed. The prototype had no tests of its own and was not run on Supabase, whose roles may need an allowlist.

## Findings

### [LOW] The migration owner runs a planted `pg_advisory_xact_lock(text)`
- ID: SEC-checker-ui-p2-1
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts:34
- Evidence: `SELECT pg_advisory_xact_lock($1)` has an untyped parameter. Probe result after `migrate()`: `{ tag: 'lock', who: 'postgres', super: true }`.
- Impact: a login with CREATE on `public` gets code run with the rights of the migration owner, on every `db:migrate`. Same impact as fu-2.
- Precondition: an untrusted login has, or once had, CREATE on `public` and can run its own SQL; then `db:migrate` runs.
- Reproduce: as that login, create `public.pg_advisory_xact_lock(text)` that inserts `current_user` into a table. Run `migrate()` as the owner.
- Fix: `SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)`. Qualifying or casting alone was also enough. Add the planted-function test first.
- Confidence: high

### [LOW] A planted `schema_migrations` runs code as the migration owner on a database that was never migrated
- ID: SEC-checker-ui-p2-2
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts:19, 37, 38, 44
- Evidence: `CREATE TABLE IF NOT EXISTS` accepts any existing relation. Two variants ran as `postgres` (superuser) and `migrate()` reported success: a
  table with an INSERT trigger, and a **view** whose function runs on the SELECT.
- Impact: as p2-1, once. The attacker also owns the migration record and could make the runner skip migrations.
- Precondition: as p2-1, but before the first `db:migrate`. On a migrated database the login gets `must be owner of table schema_migrations`.
- Reproduce: as a login with CREATE, create either object and grant it to PUBLIC, then run the first `migrate()`.
- Fix: the preflight. Minimum: before the SELECT, require that `public.schema_migrations` is absent, or is an ordinary table owned by `current_user`.
  Qualifying the name does not help, because the planted object is in `public`.
- Confidence: high

### [LOW] CREATE on the database is not checked: a schema named like the migration owner takes over `db:migrate`
- ID: SEC-checker-ui-p2-3
- Severity: LOW
- Location: apps/web/src/server/db/role-guard.ts:115; apps/web/src/server/db/migrate.ts:33
- Evidence: after `GRANT ALL PRIVILEGES ON DATABASE ... TO <login>` the guard said `{ safe: true }`. The login created schema `postgres` (the owner's
  name) with a view `schema_migrations`. The default path is `"$user", public`, so `migrate()` read that view. It ran as the superuser and the login
  then had `rolbypassrls: true`.
- Impact: as fu-2, but it also works on a **database that is already migrated**, needs no CREATE on `public`, and the guard reports nothing.
- Precondition: the login has CREATE on the database and can run its own SQL. It is not a default, but `GRANT ALL PRIVILEGES ON DATABASE` is a common setup
  command and includes it.
- Reproduce: as above, on 17.11.
- Fix: (1) new guard reason, e.g. `database_create`:
  `has_database_privilege(role, current_database(), 'CREATE')` for `session_user` or `current_user`; (2) `SET LOCAL search_path = public, pg_temp` at
  the start of the migration transaction. With the path of (2) alone the planted view was not read. Add both tests first.
- Confidence: high

### [LOW] Objects planted earlier can blind the role guard after CREATE is revoked
- ID: SEC-checker-ui-p2-4
- Severity: LOW
- Location: apps/web/src/server/db/role-guard.ts:91-115
- Evidence: two variants, both planted while the login had CREATE and judged after the REVOKE:
  1. `public.unnest(text[])` hides a direct DELETE grant: `excess_privilege` before planting, `{ safe: true }` after the REVOKE.
  2. Wider than the build log says: a login may change its **own** default path. With `ALTER ROLE <self> SET search_path = public, pg_catalog` and a
     planted view `public.pg_roles`, the guard said `{ safe: true }` for a login with BYPASSRLS, REPLICATION and CREATEROLE. With the default path the
     same login was refused as `bypassrls`.
- Impact: a later configuration mistake is not reported. The planted object gives no privilege itself. While CREATE is held, the guard still
  refuses with `schema_create`, because that check is qualified.
- Precondition: the login once had CREATE and ran its own SQL; the object was not removed; then an operator gives the login too many rights.
- Reproduce: as above, on 17.11.
- Fix: the pinned path for the guard described above. Qualifying `unnest` alone closes only variant 1.
- Confidence: high

### [LOW] The PostgreSQL 14 upgrade steps are not sufficient
- ID: SEC-checker-ui-p2-5
- Severity: LOW
- Location: README.md:199-202; docs/adr/0003-checker-ui.md:89-92
- Evidence: the facts are correct. A real 14.25 database restored into 17.11 with `pg_dump` kept `=UC/postgres` on `public`, owned by `postgres`. Gaps:
  1. The documented REVOKE can break `db:migrate`. If the migration owner is a non-superuser that only had CREATE through PUBLIC, it fails
     with `permission denied for schema public`. It worked after `GRANT CREATE ON SCHEMA public TO <migration owner>`.
  2. The REVOKE covers only PUBLIC. A direct grant to another login stays, and the guard judges only the app's own login.
  3. Run by the wrong role, the REVOKE changes nothing and raises no error. The text names the right role but no check of the result.
  4. "Check that `public` contains no ... object that you do not know" gives no query. Operators, types and the owner column are easy to miss.
- Impact: an operator may undo the REVOKE to make migrations work again, or miss a planted object that `db:migrate` then runs.
- Reproduce: give a database the upgraded layout (`public` owned by `postgres`, CREATE for PUBLIC) and a non-superuser owner, run the documented
  REVOKE, then the first `db:migrate`.
- Fix: add the GRANT for the migration owner; add `\dn+ public` as the check of the result, and say that only trusted roles may have `C`; revoke
  direct grants, and CREATE on the database; give one query that lists relations, functions, operators and types in `public` with their owner. The
  preflight would do these checks automatically.
- Confidence: high

### [INFO] CREATE or DELETE held by `qr_web` is not seen for a NOINHERIT login
- ID: SEC-checker-ui-p2-6
- Severity: INFO
- Location: apps/web/src/server/db/role-guard.ts:94-115
- Evidence: CREATE on `public` and DELETE on `share_links` were granted to `qr_web`. A NOINHERIT member was `{ safe: true }`, and after `SET ROLE qr_web`
  it created a function.
- Impact: small. This login cannot serve the app (`permission denied for table share_links`) unless its default role is `qr_web`, and then
  `current_user` is judged.
- Reproduce: as above, on 17.11.
- Fix: judge privileges over `reachable` instead of `judged`. Not prototyped.
- Confidence: high

### [INFO] `catalog-lint.ts` can be misled by a planted operator
- ID: SEC-checker-ui-p2-7
- Severity: INFO
- Location: apps/web/src/server/db/catalog-lint.ts:19, 48, 49
- Evidence: `n.nspname !~ '^pg_'` compares `name` with an untyped literal, so a planted `public.!~(name, name)` is preferred. The expression then returned
  0 rows for schema `public` instead of 1. `unnest(p.proconfig)` is the same pattern as p2-4 (by reading, not run).
- Impact: none today. The lint runs only on throwaway test databases, where only a migration author could plant the operator.
- Reproduce: create the operator in `public`, then run that expression on `pg_namespace`.
- Fix: the same pinned path as the guard, if G-13 changes this file anyway.
- Confidence: high

## Search for further unqualified references

By reading, against PostgreSQL's overload rules, plus the probes above:

- `db/roles.sql`, `db/default-privileges.sql`: all 11 `format` calls are qualified. No other function call. Comparisons have an exact built-in match.
- `0001_checker_ui.sql`: the functions and operators have exact built-in matches. The next migration has no such guarantee, which is why the preflight matters.
- App stores and the retention sweep: no call or operator that a planted overload would win.
- Reachable: `migrate.ts:34` (p2-1), `migrate.ts:37-44` (p2-2, p2-3), `role-guard.ts` (p2-4), `catalog-lint.ts` (p2-7).

## Recommendation

Nothing blocks by severity, and the planting findings (p2-1 to p2-4) need an operator mistake plus a login that runs hostile SQL. p2-1 and p2-3 are
small changes to the two files already under review. The preflight (p2-2) and the README (p2-5) should be done before the first production deployment.

## Gates

| Check | Result |
| --- | --- |
| `npm run test:int`, 17.11, clean copy of the committable files | 9 files / 106 tests passed (99.14% statements, 97.43% branches) |
| `npm run semgrep` | 332 rules, 451 files, 0 findings |
| gitleaks: history; committable files (`dod:committable`) | no leaks; no leaks. `dod:committable` passed for 512 files (before this report was written) |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

- Supabase: its roles, default grants, schema ownership, and whether the preflight would need an allowlist there.
- An in-place `pg_upgrade` from 14. Only dump and restore was run.
- e2e was not run. The proposed fixes exist only as a prototype.
