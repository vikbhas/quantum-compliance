# Build log: checker-ui gate G-14 (builder, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Scope: only G-14 as ruled in `../follow-up/verdict-pass2.md` and the two comments from
`../follow-up/verdict-pass3.md`. G-13, the CI files, the SQL files and `.env.example` are unchanged. No legal text or waiver.
Status: implemented, pending review. An earlier session was interrupted and saved nothing; everything below was done on 2026-12-21.

## Changes and proving tests

"Red": the test failed on PostgreSQL 17.11 (CI image by digest, throwaway container) with the code of `53b3a81`. All use real logins that create the
objects themselves. "Ran" is measured with a sequence, because `nextval()` survives a rollback; each test has a control showing that the planted object works.

| Item | Change | Test | Red |
| --- | --- | --- | --- |
| p2-1 | `migrate.ts`: `pg_catalog.pg_advisory_xact_lock($1::bigint)` | `migrate.int.test.ts`: planted function, database never migrated and already migrated | yes, both |
| p2-2 | `migrate.ts`: `public.schema_migrations`, checked in the catalog directly after `CREATE TABLE IF NOT EXISTS`: ordinary table, owned by `current_user` | table with a trigger; view | yes, both |
| p2-2, reason | `migrate-main.ts` logs `refused` and the reason | the real `npm run db:migrate` as a child process | yes |
| p2-3, migration | `SET LOCAL search_path = public, pg_temp` as the first statement | schema named like the migration owner, never migrated and already migrated | yes, both |
| p2-3, guard | new reason `database_create`, after `schema_create` | `GRANT ALL PRIVILEGES ON DATABASE` (`app-roles.int.test.ts`); order (`role-guard.test.ts`) | yes, both |
| p2-4 | the guard query runs in a transaction after `SET LOCAL search_path = pg_catalog, pg_temp` | planted `unnest(text[])`; planted `pg_roles` with the login's own `search_path`; both judged after the REVOKE | yes, both |
| p2-6 | `qr_web` is judged if the login can reach it | DELETE, CREATE on `public`, CREATE on the database, each granted to `qr_web`, with a NOINHERIT login | yes, all 3 |
| p3-1, p3-2 | the two comments, with the judge's wording | `dod-docs.test.ts` | yes (old files in a scratch copy) |
| Documents | README, ADR 0003 §1 and §8, CHANGELOG, plan change request 19 | `dod-docs.test.ts` "G-14 ..." and the updated B-1 test | yes, 5 tests |

## Legitimate setups

| Setup | Test | Before the fix |
| --- | --- | --- |
| Fresh database; already migrated database | existing "applies 0001 once, then nothing", and the p2-1 and p2-3 tests | existing test passed |
| Migration owner that is not a superuser, run twice | "a database migrated by one role is refused for another role, and still works for the first" | failed only on the new refusal |
| Normal app login: guard safe, reads `share_links` | upgrade test; existing guard controls | existing controls passed |
| PostgreSQL 14 upgrade steps, with the query taken from the README and a planted `schema_migrations` | "the PostgreSQL 14 upgrade steps still lead to ..." | failed only on the refusal reason (`permission denied` instead) |
| A database error is still logged only as `failed` | child process test | passed |
| `search_path` is back to its old value after `migrate()` and after the guard | one test for each | passed; fails if `SET LOCAL` becomes `SET` |

Also run by hand on 17.11: without upgrade step 2, `db:migrate` still fails with `permission denied for schema public`, also on a migrated database.
The upgraded state was simulated; no real upgrade from 14 was run.

## Mutants

13 single changes in a scratch copy, run with both integration files on 17.11; each failed at least one test. They cover each pin removed, each pin
session-wide, the old lock call, no ownership check, no `relkind` check, no owner check, the reason not logged, no `database_create`, and `qr_web` never
judged, always judged, or replaced by every reachable role. The last one fails the existing NOINHERIT `qr_maintenance` test, as the judge ruled.
Before its assertion on the schema of `check_snapshots` was added, the p2-3 test would not have needed the pin, because `schema_migrations` is now qualified.

## For the reviewers

1. The ownership check also refuses a legitimate change of the migration owner, even to a superuser. Documented; plan change request 19.
2. `public` stays in the migration's `search_path`, as ruled. Other planted objects there are not checked; that is the preflight decision in G-13.
3. Unit coverage fell slightly (98.53 to 98.32 statements): the guard query is covered only by `test:int`.

## Definition of Done

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 657 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL 17.1 | 9 files / 123 tests (99.23 / 97.77 / 94.59 / 100) |
| `npm run test:int`, 17.11 | 9 files / 123 tests (99.23 / 97.77 / 94.59 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 454 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 515 files |

`dod:committable` was run again after this file was written; the result is in the builder's hand-off report. Nothing was tested on Supabase.
DoD 5 (security-auditor and judge) is still open for this change.

# Pass 2 (builder, 2026-12-21)

Tree: `feat/checker-ui`, still uncommitted on `53b3a81`. Scope: section 6 of `verdict.md`, only g14-4, g14-1 and g14-2. g14-3, g14-5, g14-6 (code), G-13 (rest) and the CI
files are unchanged. Status in the ADR: g14-1 and g14-2 are implemented, pending review.

## Changes and proving tests

Integration tests are in `migrate.int.test.ts`. "Red" means failed on PostgreSQL 17.11 with the `migrate.ts` of pass 1; docs tests failed with the old documents.

| Item | Change | Test | Red |
| --- | --- | --- | --- |
| g14-1 | `role_switched`: refused unless `session_user = current_user`, checked first | database owner with `ALTER DATABASE ... SET role`; migration login with `ALTER ROLE ... SET role`, which works again after `RESET role` | yes, both |
| g14-2 | `schema_migrations_trigger`, read from `pg_trigger` | trigger planted, rights revoked, migration 0002: refused. After `DROP TRIGGER`, without VACUUM and with `relhastriggers` still true: 0002 applied | yes |
| g14-2, lock | check, `LOCK TABLE ... SHARE ROW EXCLUSIVE`, check again | trigger attempted just before the SELECT: lock timeout, 0002 applied; trigger added just before the lock: refused | yes, both |
| Concurrency | none needed | 4 parallel `migrate()` calls: fresh, migrated, with a new 0002 | no, it guards against a regression |
| g14-4, owner change | documents only | superuser migrates; moving only `schema_migrations` fails; with all four tables moved the new owner gets `[]` and the superuser `schema_migrations_foreign_owner` | no, the code already did this. The first run failed on a wrong expected error text in the test |
| g14-4, documents | README, ADR §1, §8 (G-14, G-15), §9 (G-13), CHANGELOG, plan item 20 | `dod-docs.test.ts` | yes, 9 tests |

Mutants, on 17.11 and on 17.1: no lock, no second check, lock before the first check, no role check, no trigger check, `relhastriggers`, and role check after the owner check each
failed at least one test. A `ROW EXCLUSIVE` lock survived: it is equivalent here, because it also conflicts with `CREATE TRIGGER`.

## Documented steps, run on 17.11

The SQL was taken from the README by a script that only filled in the placeholders; `db:migrate` was the real command.

| Case | Result |
| --- | --- |
| `role_switched`, table planted by the database owner | refused; after the steps the login could not plant again (`permission denied`), `db:migrate` ok, no planted code ran |
| Unknown view | the same. `DROP TABLE` on a view fails with a hint to use `DROP VIEW`, as the README says |
| Trigger on our own table | refused; after REVOKE and DROP TRIGGER ok; the query of step 4 listed the left-over function |
| Owner change from `postgres` | `REASSIGN OWNED` fails as documented; with the four `ALTER TABLE` ok; `postgres` is then refused |
| Owner change with `REASSIGN OWNED` | tables, two databases and a tablespace moved; the new owner ok; the old one gets `failed` (no CREATE on `public` any more), `postgres` is refused |
| `ALTER ROLE ... SET role` on an own login | refused; ok after `RESET role` |
| 4 real `db:migrate` processes in parallel, twice | 8 times exit 0; 0001 applied once |
| Limits g14-3, g14-5, g14-6 | still exist as documented: the login inserted a version; `check_snapshots` did not resolve to `public`; a renamed schema ran code as `postgres` |

## Differences from the wording of the verdict (also plan item 20)

1. **The trigger query needs `SET search_path = pg_catalog, pg_temp;` first.** As written in the verdict, it ran a planted operator `public.=(oid, regclass)` as `postgres`.
2. **The warning names a column default, not triggers.** With g14-2 fixed, a trigger is refused after an owner change; a planted default still ran as the new owner.
3. **ADMIN on `qr_web` and `qr_maintenance` is not needed** for the new owner, and CREATEROLE only if those roles do not exist.
4. **Dropping an unknown table repairs only a database that was never migrated.** Otherwise 0001 runs again and fails. The README says so.
5. "Every other error is logged only as `failed`" was wrong: an invalid `DATABASE_URL` is named. Now it says "database errors".
6. A role without CREATE on `public` gets `failed`, not a refusal reason. Documented.

`ALTER DATABASE ... SET session_authorization` was also tried: it had no effect on a superuser session.

The first DoD run failed: local PostgreSQL 17.1 does not apply `SET role` at login (ADR version note), so the two g14-1 tests had no switched session. On exactly 17.1 the tests now
run `SET ROLE` themselves; on every other version the setting itself must work. No assertion was removed.

## Definition of Done (pass 2)

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0** (second run; see above). Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 664 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL 17.1 | 9 files / 130 tests (99.27 / 97.95 / 94.59 / 100) |
| `npm run test:int`, 17.11 (CI image by digest), twice | 9 files / 130 tests (99.27 / 97.95 / 97.29 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 457 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 518 files |

`dod:committable` was run again after this file was written; the result is in the hand-off report. Not tested: Supabase, a real upgrade from PostgreSQL 14, restoring a backup.
DoD 5 (security-auditor check of `migrate.ts`, judge) is open. The 17.11 container kept its data in memory and was removed.

# Pass 3 (builder, 2026-12-21)

Tree: `feat/checker-ui`, still uncommitted on `53b3a81`. Scope: section 5 of `verdict-pass2.md` (p2b-1 to p2b-5), with `pass3-proposal.patch`.

## Patch review

It changes only README, CHANGELOG, ADR 0003, the plan, `migrate.ts`, `dod-docs.test.ts` and `migrate.int.test.ts`, and each change is described in the verdict. Nothing was left out.
`git apply` had no conflict. The seven files were compared with a copy of the pass 2 tree plus the patch: identical before the two edits below.

**Differences from the patch (text only, two lines; `migrate.ts` and the README are identical to the patch):**

| File | Edit | Reason |
| --- | --- | --- |
| ADR 0003 §1, "Order (J-2, G-14)" | "isolation level, `search_path`, lock, ..." | The list still began with `search_path`, but the isolation level now comes first |
| `app-roles.int.test.ts`, before `DROP TABLE public.schema_migrations` | comment: a test shortcut, not a documented step | The test is described as "the documented steps", and the README no longer allows this drop |

Plan item 20 still describes the old steps. It is history, and item 21 says that it replaces them.

## Red, then green (17.11)

| Tests | Before the documents and code | After |
| --- | --- | --- |
| `dod-docs.test.ts` | **5 failed**, 36 passed: the G-14 row, p2b-1/3/4 (replace), p2b-1 (pin), g14-4 (owner change), p2b-5. The verdict says 4 | 41 passed |
| `migrate.int.test.ts` | 6 failed, all p2b-2, 21 passed. In the four trigger cases the planted trigger ran | 27 passed |

The p2b-3 test passed before the change, as the verdict says.

## Documented commands, run on 17.11 (server and psql)

A script checked that each command is in the README word for word, and filled in only the placeholders. `db:migrate` was the real command. Another login had planted 6,698 operators and
five function overloads. They log each call and make that login a superuser if a superuser runs them.

| Case | Result |
| --- | --- |
| Control: `\d` without the pin | the login became superuser |
| `ALTER ROLE ... RESET role`, from another database | `role_switched` before, `ok` after |
| `dropdb` and `createdb`, on a database owned by the hostile login with a role set on it | refused before, `ok` after. The server log shows connections to `postgres` only |
| Owner change, `postgres` to a normal role, then to another normal role | new owner `ok` and old owner refused, both times; after step 4 the old role has no CREATE |
| Upgrade from PostgreSQL 14 (simulated), objects planted | nothing planted ran; step 4 lists the objects; the login can no longer plant; `db:migrate` is refused, so the database is replaced |
| The same without planted objects | step 4 lists nothing; `db:migrate` `ok` |

In every case except the control, no planted code ran. The first run of the script reported 8 failures: its own query for counting the operators had no pin and ran them. After the pin was
added to the script, and the log was cleared after planting, all checks passed. No documented command was changed.

## Definition of Done (pass 3)

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 666 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL 17.1 | 9 files / 137 tests (99.27 / 97.95 / 94.59 / 100) |
| `npm run test:int`, 17.11 (CI image by digest) | 9 files / 137 tests (99.27 / 97.95 / 97.29 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 460 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 521 files |

`dod:committable` was run again after this section was written; the result is in the hand-off report. Not tested: Supabase, a real upgrade from PostgreSQL 14, the steps for a new server, the CI
workflow. The 17.11 container kept its data in memory and was removed. DoD 5 (judge, `verdict-pass3.md`) is open.

# Pass 4 (builder, 2026-12-21)

Tree: `feat/checker-ui`, still uncommitted on `53b3a81`. Scope: `verdict-pass3.md` section 4 (p3-1 to p3-5, the sentence of p3-6), with `pass4-proposal.patch`.

## Patch review

It changes only README, CHANGELOG, ADR 0003, the plan and `dod-docs.test.ts`. `git apply` had no conflict and nothing was left out. SHA-1 sums from before and after this pass: only these
five files changed, so no application code, integration test or earlier report did.

The runs below showed that the patch text was false, silent or unsafe in some states. **Corrections (documents and two new documentation tests only):**

| # | Patch text | Evidence on 17.11 | Correction |
| --- | --- | --- | --- |
| 1 | Lost connection: "nothing is applied" (README, ADR) | False if the connection ends during COMMIT. With `synchronous_standby_names` set, the backend was terminated in the wait `SyncRep`: exit 1, no log line, but all of 0001 was applied | "unless the connection ends during the final COMMIT". README also: run `db:migrate` again (logged `ok`, `none`); if it stops again, continue as for `failed` |
| 2 | "A missing right you can grant" | Unsafe in plain `psql`. With planted operators, one Tab in `GRANT CREATE ON SCHEMA pub` made the planted login superuser. After the pin: 0 calls | Paste the `search_path` pin first |
| 3 | Upgrade section: "Begin the session with `SET search_path ...`" (older text) | Tab while typing this line (`SET search_path = pg_c`) also ran planted code | "Paste that line", with the reason |
| 4 | `failed`: "the log of the PostgreSQL server shows it" | With an unreachable port, `failed` was logged and the server log had no line | If the log shows nothing, the server was probably not reached: check `DATABASE_URL` and the network |
| 5 | Default role, `failed` | If the operator's own default role has no CREATE, the log says `failed`, not `role_switched`. Granting CREATE to the login did not help; `RESET role` did | Undo an own default role first |
| 6 | Row `role_switched` | `ALTER ROLE ALL SET role` stayed refused after the three `RESET` forms, and a plain `ALTER ROLE ALL RESET role` failed, because the superuser's session is switched too | `PGOPTIONS='-c role=none'` and `ALTER ROLE ALL RESET role;`, run as written: `ok` |

Plan item 22 records these corrections.

## Red, then green (`dod-docs.test.ts`)

| Step | Result |
| --- | --- |
| Tests of the patch, old documents | **8 failed**, 38 passed: G-14 row, G-15 row, p2b-1/3/4, p3-1/p3-5, p3-2, p3-3, p3-4, p3-6 |
| Patch complete | 46 passed |
| Two new tests, documents of the patch | **2 failed**, 46 passed |
| Corrections | 48 passed |

## Documented commands, run on 17.11 (server and psql)

A script stopped if a command was not in the README word for word, and filled in only the placeholders. `db:migrate` was the real command. Login `h` had planted 2,156 operators, in `template1` and so in
each database copied from it; they log each call and make `h` superuser if a superuser runs them. The runs were repeated after the corrections.

| State | Case | Result |
| --- | --- | --- |
| Control | `\d` without the pin; `createdb` without `-T template0` | `h` superuser; `ok`, but 2,156 planted operators in the new database |
| `ok` | Upgrade section, one session | 0 planted calls, planted objects listed, `h` can no longer create. **`db:migrate` then logs `ok` although they are still there**: only step 4 finds them, and says to replace the database |
| `ok` | After replacement | 0 planted operators, `h` cannot create, `\d` as superuser harmless |
| `refused` | view; foreign table; trigger | the expected reason; `ok` after replacement |
| `refused` | `role_switched`: login, login in database, database, all logins, `PGOPTIONS` | `ok` after the matching step |
| `failed` | planted table, index name, type name, view named `share_links` | server log "already exists"; `ok` after replacement |
| `failed` | no CREATE on `public` | "permission denied for schema public"; `ok` after the grant |
| `failed` | port closed; unknown database | correction 4; `FATAL: database ... does not exist` |
| other | invalid `DATABASE_URL` | the log line names the variable, not its value |
| no log line | terminated while waiting for the lock; `transaction_timeout`; `idle_in_transaction_session_timeout` (one run) | exit 1, unhandled `error` event, nothing applied; the server log gives the reason; `ok` when run again |
| no log line | ended during COMMIT | correction 1 |
| Owner change | old owner: normal role, owner of the database, of `public`, of both; and `postgres` | new owner `ok`, old owner refused. After step 4 a normal old role has no CREATE and cannot replace `schema_migrations`; `postgres` keeps its power as a superuser |
| `dropdb -i` | answer `n`; database named `postgres` | nothing dropped, `createdb` fails; replaced, `ok` |
| New server | only an empty database with a new login, on the same server | `ok` |

No documented command ran planted code. One rerun of the script stopped at once, because it tried to plant in `template1` a second time; it was repeated without that line and passed.

## Definition of Done (pass 4)

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**, after all corrections. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 673 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL 17.1 | 9 files / 137 tests (99.27 / 97.95 / 97.29 / 100) |
| `npm run test:int`, 17.11 (CI image by digest, fresh container, before anything was planted) | 9 files / 137 tests (99.27 / 97.95 / 94.59 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 463 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 524 files |

The 17.11 run came before the text corrections; nothing that `test:int` runs changed afterwards. `dod:committable` was run again after this section was written; the result is in the hand-off report.

Not tested: Supabase, a real upgrade from PostgreSQL 14, the steps for a new server as a whole (including deleting the old one), a missing CREATEROLE, a network failure between client and server (only
connections ended by the server), the web app after a lost connection, the CI workflow. The container kept its data in memory and was removed. DoD 5 (security-auditor, `verdict-pass4.md`) is open.
