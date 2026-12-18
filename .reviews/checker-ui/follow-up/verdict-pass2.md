# Verdict: checker-ui follow-up, pass 2 (judge, 2026-12-18)

Tree: `feat/checker-ui`, uncommitted on `d185b1d`. Inputs: the pass-1 verdict, the build log (both passes), both security audits, plan change
request 18, `docs/decisions/checker-ui.md`, ADR 0003, README, the changed code and tests.

## Decision: FIX-AND-REREVIEW

Two documentation errors block the commit. No code change is needed for it.

- **B-1 (found by the judge, from p2-6):** the README says that the role guard checks "every role the login could switch to" for excess table
  privileges. That is false. With DELETE granted to `qr_web`, a NOINHERIT member of `qr_web` is judged safe. ADR 0003 describes it correctly.
- **B-2 (p2-5):** the new PostgreSQL 14 upgrade steps can break `db:migrate`, and the command then logs only `failed`, without a reason.

By severity nothing blocks: no CRITICAL, HIGH or MEDIUM finding is open, and every automated gate passes. The reason is DoD 6, applied as in pass 1:
documents must be correct before the commit. The README sentence was already there in pass 1, and the judge missed it.

J-7 / fu-3, fu-1 and fu-2 are closed. The planting findings p2-1 to p2-4 are real and accepted, but do not block this commit.

## Items from pass 1

Checked on PostgreSQL 17.11. The judge undid each fix in a scratch copy and ran the proving tests.

| Item | Status | Evidence |
| --- | --- | --- |
| J-7 / fu-3 | **CLOSED** | The three texts are correct. Removing "trusted extension" from README, ADR or SQL comment fails the docs test each time. Without the function revoke, the behaviour test and three others fail |
| fu-1 REPLICATION | **CLOSED** | 2 mutants caught: no check; check of the login only |
| fu-2 CREATEROLE | **CLOSED** | 1 mutant caught: no check |
| fu-2 CREATE on `public` | **CLOSED as instructed** | 2 guard mutants caught (no check; `session_user` only). Unqualified `format` in either SQL file is caught. The same impact is reachable by other routes: p2-1 to p2-3 |

J-1 to J-6 stay closed.

## Rulings on pass 2

The judge reproduced all seven on 17.11 with the real `migrate()`, `checkSessionRole()` and `catalogProblems()`.

| ID | Severity | Ruling | Blocks this commit? | Reason |
| --- | --- | --- | --- | --- |
| p2-1 lock function | LOW | **ACCEPTED**, G-14 | No | A planted `pg_advisory_xact_lock(text)` ran as superuser, on a migrated database too. Plan change request 18 is confirmed |
| p2-2 planted `schema_migrations` | LOW | **ACCEPTED** (ownership check), G-14 | No | The trigger and the view both ran as superuser. Only before the first migration; afterwards the login gets `must be owner` |
| p2-3 CREATE on the database | LOW | **ACCEPTED**, G-14 | No | Guard: safe. After the next `db:migrate` on a migrated database the login had BYPASSRLS |
| p2-4 blinded guard | LOW | **ACCEPTED**, G-14 | No | Both variants gave `safe: true`: a direct DELETE grant, and a login with BYPASSRLS, REPLICATION and CREATEROLE |
| p2-5 upgrade steps | LOW | **ACCEPTED** | **Yes (B-2)** | After the documented REVOKE, `db:migrate` failed with `permission denied for schema public`, on a new and on a migrated database. After a GRANT to the owner it worked |
| p2-6 README sentence | LOW | **ACCEPTED** | **Yes (B-1)** | A false statement about a security check |
| p2-6 guard code | INFO | **ACCEPTED**, G-14 | No | Reproduced for DELETE and CREATE. This login cannot serve the app (`permission denied for table share_links`) |
| p2-7 catalog check | INFO | **DEFERRED** to G-13 | No | Reproduced: a planted operator hid both problems of a bad table. The check runs only on throwaway test databases |
| General preflight (proposed in p2-2, p2-5) | - | **DEFERRED** to G-13 | No | No planted object besides `schema_migrations` is known to affect 0001. It needs a list of trusted roles, which must be checked on Supabase |

**Why p2-1 to p2-4 are LOW:** each needs an operator mistake (CREATE for an untrusted login) and a login that runs hostile SQL. This is the standard used for J-1
and fu-2. No production database exists yet. They share one cause: names are resolved in schemas that an untrusted role can write to.

### Disagreements

- **p2-6 fix:** Security: judge privileges over every reachable role. Judge: this makes the existing NOINHERIT `qr_maintenance` test fail
  (`excess_privilege` instead of `extra_membership`). **Ruling:** add only `qr_web`, and only if it is reachable.
- **p2-5:** Security: LOW, due before the first production deployment. Judge: the steps are new in this diff and fail as written. **Ruling:** fix before the commit.

## Are the documents true?

| Statement | Result |
| --- | --- |
| Scope of the function revoke, trusted extensions, global default grants (README, ADR, SQL comment) | True |
| `pg_catalog.format` comments in both SQL files; guard table in the ADR | True |
| A database upgraded from 14 keeps CREATE for `PUBLIC` | True: a real 14.25 database restored into 17.11 kept `=UC/postgres`, owner `postgres` |
| A REVOKE by the wrong role | Changes nothing and prints a warning; the upgrade steps do not mention it |
| Upgrade steps in README and ADR | **Not sufficient** (B-2) |
| README: guard checks every role "for ... excess table privileges" | **False** (B-1) |

## Instructions

### Blocking: documents and `dod-docs.test.ts` only
Write the docs tests first and see them fail.

**B-1, README, paragraph "Grant login".** State:
1. For the login **and every role it could switch to**: superuser, BYPASSRLS, ownership of a checker-ui table or of schema `public`, REPLICATION, CREATEROLE, and any
   membership besides `qr_web`.
2. For **the login and the current role only**: excess table privileges and CREATE on schema `public`. A right granted to `qr_web` itself is not detected for a
   NOINHERIT login (G-14).

Test: README contains `the login and the current role only`, and the old sentence (`could switch to for superuser, BYPASSRLS, ownership ... excess table
privileges`) is gone.

**B-2, README and ADR 0003 §1, upgrade from PostgreSQL 14.** Give these steps, in this order, before the next `db:migrate`:
1. As the schema owner or a superuser: `REVOKE CREATE ON SCHEMA public FROM PUBLIC;`. Also revoke direct grants of CREATE on `public` and on the database from every role
   that is not trusted.
2. If the migration owner is not a superuser and does not own the schema: `GRANT CREATE ON SCHEMA public TO <migration owner>;`. Otherwise `db:migrate` fails with
   `permission denied for schema public`, logged only as `failed`.
3. Check the result with `\dn+ public` and `\l+`: only trusted roles may have `C`. A REVOKE by the wrong role changes nothing and only prints a warning.
4. List the objects in `public` with their owners, and remove those you do not know. Then restart the app.

Query for step 4. The judge ran it on the upgraded database: it listed planted tables, views, sequences, functions, aggregates, operators and types, and no members
of an extension. The first line is necessary, because the query could otherwise call a planted object:

```sql
SET search_path = pg_catalog, pg_temp;
SELECT pg_describe_object(d.classid, d.objid, 0) AS object,
       coalesce(pg_get_userbyid(o.refobjid)::text, '(bootstrap superuser)') AS owner
  FROM pg_depend d
  LEFT JOIN pg_shdepend o ON o.classid = d.classid AND o.objid = d.objid AND o.deptype = 'o'
       AND o.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
 WHERE d.refclassid = 'pg_namespace'::regclass AND d.refobjid = 'public'::regnamespace
   AND NOT EXISTS (SELECT 1 FROM pg_depend e
                    WHERE e.classid = d.classid AND e.objid = d.objid AND e.deptype = 'e')
 ORDER BY 2, 1;
```

The query may be in the README only, with a link from the ADR. Test: both documents contain `GRANT CREATE ON SCHEMA public TO` and `\dn+ public`; the README
contains `pg_describe_object`.

**Gates.** In ADR 0003, add G-14 to §8 and extend G-13 in §9 (text below). Test: the G-14 row names `migrate.ts`, `role-guard.ts` and `search_path`.

### Not blocking: G-14, in a separate commit
Deadline: **before the first production deployment**, meaning the first `db:migrate` against a production database. Write each test first.

`migrate.ts`:
1. First statement of the transaction: `SET LOCAL search_path = public, pg_temp`.
2. `SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)`.
3. Write `public.schema_migrations` everywhere. Directly after `CREATE TABLE IF NOT EXISTS`, and before the SELECT, throw unless it is an ordinary table
   (`relkind = 'r'`) owned by `current_user`.

`role-guard.ts`:

4. Run the query in a transaction after `SET LOCAL search_path = pg_catalog, pg_temp`. The functions then need a `Db`, not a `Queryable`.
5. New reason `database_create`, after `schema_create`: `has_database_privilege(role, current_database(), 'CREATE')`.
6. `judged` = `session_user`, `current_user`, and `qr_web` if the login can reach it.

Tests (integration, real logins):
- Planted lock function; planted `schema_migrations` as a table with a trigger and as a view; schema named like the migration owner on a migrated database.
  In each case no planted code runs.
- Guard: `GRANT ALL PRIVILEGES ON DATABASE`; planted `unnest` and a planted `pg_roles` with the login's own `search_path`, both after the REVOKE; DELETE and CREATE on
  `qr_web` with a NOINHERIT login.
- Then update the README, the ADR table and B-1 sentence 2.

The judge prototyped 1 to 6 together on 17.11: every probe for p2-1 to p2-4 and p2-6 was stopped, and the 106 existing integration tests, the unit tests in
`server/db` and `server/checker-ui`, and typecheck passed. Differences: the prototype reported case 5 as `schema_create`, and it was not run on Supabase.

### Re-review
- Blocking part: the judge checks the text and docs tests and runs `npm run dod`. No new security audit is needed.
- G-14: security-auditor check of the two files, and `test:int` on 17.11.

## Gates

| Gate | Owner | Condition |
| --- | --- | --- |
| G-14 (new) | builder | Before the first production deployment: `migrate.ts` and `role-guard.ts` pin `search_path`; the lock call is qualified; `schema_migrations` must be an ordinary table of the migration owner; the guard refuses CREATE on the database and judges the rights of `qr_web`. Tests as listed above. |
| G-13 (extended) | builder | Before migration 0002 merges, also: (d) `catalog-lint.ts` pins `search_path`; (e) decide on a preflight in `migrate()` that refuses while an untrusted role can create objects in `public` or in the database, or owns an object in `public`. Check the list of trusted roles on Supabase staging first. |

## Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | lint, typecheck | pass |
| 1 | `npm test` | web 45 files / 641 tests (98.53 / 96.03 / 96.75 / 98.95); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, local PostgreSQL | 9 files / 106 tests (99.14 / 97.43 / 94.11 / 100) |
| 1 | The same suite on 17.11 (CI image by digest, throwaway container) | 9 files / 106 tests (99.14 / 97.43 / 97.05 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2 | Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| 3 | `npm audit --audit-level=high`, `govulncheck` | 0 vulnerabilities; none found |
| 4 | `npm run semgrep` (includes `p/owasp-top-ten` and `p/secrets`, with `--error`) | 332 rules on 452 files, 0 findings |
| secrets | gitleaks history; `dod:committable` | no leaks; OK for 513 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | Docs | **not met**: B-1, B-2 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the judge's hand-off
report. Nothing was tested on Supabase, and no in-place `pg_upgrade` was run.

## Only the user can decide

- **G-11** stays open: controller, legal basis, data-subject rights, legal review and the test message. Needed before any public deployment, not for this commit.
- No waiver is recorded.
