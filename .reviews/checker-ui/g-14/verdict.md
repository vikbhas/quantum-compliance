# Verdict: checker-ui gate G-14, pass 1 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Inputs: the G-14 build log and security audit, the pass-2 and pass-3 verdicts, plan change request 19,
`docs/decisions/checker-ui.md`, ADR 0003, README, CHANGELOG, and the changed code and tests.

## Decision: FIX-AND-REREVIEW

**One item blocks the commit: g14-4, documentation only.** ADR 0003 and the CHANGELOG say that a database must always be migrated by the role that migrated it first.
That is false. The CHANGELOG also says that no planted `schema_migrations` runs any more; g14-1 and g14-2 show two that do. The README recovery steps are in an unsafe order.

By severity nothing blocks: no CRITICAL, HIGH or MEDIUM finding is open, and all Definition of Done commands pass. The reason is DoD 6, applied as for B-1 and B-2
in pass 2: README, ADR and CHANGELOG must be true before the commit.

All seven original parts of G-14 are closed. **Gate G-14 stays open for g14-1**, which blocks the first production `db:migrate`, not this commit.

## 1. The parts of G-14

The judge made 12 single changes to the code in a scratch copy and ran both integration files on 17.11. Every one failed at least one matching test.

| Part | Status | Changes that the tests caught |
| --- | --- | --- |
| p2-1 lock function | **CLOSED** | the old lock call |
| p2-2 planted `schema_migrations` | **CLOSED as instructed** | no check; no `relkind` check; no owner check; reason not logged. Two other routes remain: g14-1, g14-2 |
| p2-3 schema named like the owner; CREATE on the database | **CLOSED** | no pin; pin for the whole session; no `database_create` |
| p2-4 blinded guard | **CLOSED** | no pin; `public` searched first |
| p2-6 rights of `qr_web` | **CLOSED** | `qr_web` not judged; every reachable role judged |
| p3-1, p3-2 comments | **CLOSED** | Read: both have the required content; `dod-docs.test.ts` checks them |

## 2. Rulings on the audit

The judge reproduced all six on 17.11 with the real `migrate()`, `checkSessionRole()` and `sweep()`. No two have the same root cause.

| ID | Severity | Ruling | Blocks this commit? | Blocks the first production `db:migrate`? | Deadline and reason |
| --- | --- | --- | --- | --- | --- |
| g14-1 `SET role` on the database | LOW | **ACCEPTED** | No | **Yes** | G-14. The planted trigger ran with `session_user` = `postgres`. It defeats p2-2 on exactly the first migration |
| g14-2 trigger on the owner's own table | LOW | **ACCEPTED** | No | No | Before migration 0002 merges. A rerun did not run the trigger; recording 0002 ran it as `postgres`, with the guard at `safe: true` |
| g14-3 app login can write `schema_migrations` | LOW | **ACCEPTED** | No | No | Before migration 0002 merges. Guard: safe. Migration 0002 was silently skipped |
| g14-4 recovery text | LOW | **ACCEPTED** | **Yes** | Yes | Now. See section 4 |
| g14-5 app and sweep search `"$user"` | LOW | **ACCEPTED** | No | No | New gate G-15: before the web app or the maintenance worker first runs in production. The sweep reported 0 while a row expired for 10 days stayed |
| g14-6 swap between check and use | INFO | **DEFERRED** to G-13 (e) | No | No | Needs the owner of `public` and a very short window. The proposed fix does not close it |
| JUDGE-g14-1 CI is red | LOW | **ACCEPTED** | No | **Yes** | See section 5 |

**Why LOW:** as in pass 2, g14-1 to g14-3 and g14-5 each need an operator mistake (ownership or an excess grant for an untrusted login) and a login that runs hostile
SQL. No production database exists. No finding was rejected.

**g14-3 changes an earlier ruling.** Round 3 rejected "INSERT/UPDATE on `schema_migrations` pass the role guard" (RED-checker-ui-r3-2, part) because nothing in the repository
grants it. New evidence: the common `GRANT ... ON ALL TABLES IN SCHEMA public` is enough, and the login can then suppress a security migration while the log says `ok`.

### Is the fix "check, LOCK TABLE, check again" sound?

**Partly. Accepted for g14-1 and g14-2 with one change; not sufficient for g14-6.**

| Point | Result |
| --- | --- |
| g14-1, g14-2 | Refused, and no planted code ran |
| Test for triggers with `relhastriggers` | **Rejected.** It stays true after `DROP TRIGGER` until a VACUUM, so the correct repair would still be refused. An `EXISTS` on `pg_trigger` accepted the repaired table |
| Why the lock is needed | For g14-2: a login with TRIGGER can add one between check and use. That needs no ownership. In the shipped code it ran as `postgres`; with the lock it was blocked, or refused by the second check |
| g14-6, table dropped and replaced | Blocked |
| g14-6, schema `public` renamed and created again | **Not blocked:** a table lock does not stop `ALTER SCHEMA ... RENAME`. The planted view ran as `postgres` |
| Legitimate use | All 123 integration tests passed in 4 idle runs and one with 12 busy CPU loops (that run included the g14-3 and g14-5 prototypes). Four concurrent `migrate()` calls succeeded |

**The failed prototype run (lock before the first check):** not explained with certainty. In two idle runs it failed only the one expected test. The judge got failures across
many files, with the shipped code too, by overloading the server: the disk of the Docker VM was full (`No space left on device`). That disk is 98% full, so this is a plausible cause
of the auditor's failure after its "heavy probe run", but the original errors were not kept. Nothing points to the fix, whose order is different and whose runs all passed.

### Disagreements

- **g14-2:** Security: test `relhastriggers`. Judge: it refuses a repaired table. **Ruling:** use `pg_trigger`.
- **g14-6:** Security: the lock fixes it. Judge: a schema rename gets past it. **Ruling:** only a check of who owns `public` helps; that is the preflight in G-13 (e).
- **g14-4:** Security: LOW, no deadline; `REASSIGN OWNED` is the way. Judge: a false statement in ADR and CHANGELOG, and `REASSIGN OWNED BY postgres` fails. **Ruling:** fix before the commit, with both cases.

## 3. The builder's points

1. **Refusing a changed migration owner, superusers included: CONFIRMED.** Default privileges and ownership belong to one role, and a superuser is the most valuable target.
   A superuser exception would reopen p2-2. The documents must give the way to change the owner (g14-4).
2. **Logging `refused` with a reason: CONFIRMED.** The reason is a constant. A database error still logs only `time`, `msg` and `outcome` (tested with the real command).
3. **Unit coverage 98.53 to 98.32: ACCEPTED, no action.** The limit is 90. The guard query needs a real database, and `test:int` covers it (99.23).

## 4. Are the documents true?

| Statement | Result |
| --- | --- |
| ADR §1: "must always be migrated by the role that migrated it first"; CHANGELOG: "must be migrated by the role that migrated it first" | **False.** After the objects moved to another role, that role migrated successfully and the first one failed |
| CHANGELOG: `db:migrate` "no longer runs ... a `schema_migrations` relation ... that another login planted" | **Too broad** until g14-1 is fixed. A trigger that another login planted on it still runs too (g14-2) |
| README: drop the unknown object, then follow steps 1 to 4 (which begin with the REVOKE) | **Unsafe order.** Before the REVOKE the login planted the table again; after it, `permission denied` |
| README: "run `db:migrate` as that role" | True, but no way is given if that role is to be retired. The shortcut, changing the owner of a planted table, ran the trigger as `postgres` |
| The auditor's proposed text (`REASSIGN OWNED` only) | **Incomplete.** From `postgres` it fails: `cannot reassign ownership of objects owned by role postgres` |
| README guard list, ADR guard table, reasons, order, `search_path` limits, plan item 19, code comments | True, except that plan item 19 repeats the owner rule and may stay as a record |

## 5. CI on main

The judge confirmed both causes; neither file is changed here.
- **e2e:** on an empty 17.11 server, the query in `apps/web/e2e/global-setup.ts` fails with `role "qr_e2e_web" does not exist`. Locally the role exists, as the README requires.
- **Semgrep:** in the pinned image, `scripts/semgrep.sh` stops with git's `detected dubious ownership` (reproduced with a small repository owned by another user).

**Effect on the verdict: none.** The Definition of Done names commands, and they pass here. But DoD 1 and 4 are not enforced on `main`, so a later regression could merge unnoticed.
The user chose not to fix this now, and that stands. **Deadline: before the first production deployment;** the judge recommends fixing it before the next merge.

## 6. Instructions

### Blocking: g14-4 (README, ADR 0003 §1, CHANGELOG, `dod-docs.test.ts`)

Write the docs tests first and see them fail.

1. **ADR and CHANGELOG:** replace the "first" sentence with: "`db:migrate` must run as the role that owns `public.schema_migrations`; any other role is refused, a superuser too."
2. **CHANGELOG and ADR "Limit":** say that two cases are not covered yet: a role set on the database or the login with `SET role` (g14-1), and a trigger that another login put on
   the migration owner's own table (g14-2). Leave out a case that is fixed in the same commit.
3. **README, unknown object:** in this order: do steps 1 to 3 (REVOKE and check); drop the object as the owner of schema `public` or a superuser, without reading or writing it;
   do step 4; run `db:migrate`. Add: "Never change the owner of an unknown table to make the check pass: its triggers would then run as the migration owner."
4. **README, changing the migration owner**, as a superuser, in this database (the ADR may link to it):
   1. Check that the present owner is a role of yours, and that this lists no trigger:
      `SELECT tgname FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.schema_migrations'::pg_catalog.regclass;`
   2. The new role needs CREATE on schema `public`, and CREATEROLE or ADMIN on `qr_web` and `qr_maintenance` as described there.
   3. `REASSIGN OWNED BY <old> TO <new>;` moves everything the old role owns in this database, and also databases it owns. If the old role is the bootstrap superuser (usually
      `postgres`), this fails. Then run `ALTER TABLE public.<table> OWNER TO <new>;` for `schema_migrations`, `check_snapshots`, `share_links` and `report_requests`.
      Moving only `schema_migrations` is not enough.
   4. Run `db:migrate` as the new role.
5. **ADR §8:** the G-14 row says: original parts closed by this verdict; open: g14-1. Add G-15. **ADR §9:** add g14-2, g14-3 and g14-6 to G-13 (texts under "Gates").

Tests in `dod-docs.test.ts`: README, ADR and CHANGELOG do not match `/migrated by the role that\s+migrated it first/`; ADR and CHANGELOG contain the new sentence;
README has the REVOKE steps before the drop, `REASSIGN OWNED BY`, `OWNER TO <new>` and the warning; the G-14 row names `g14-1` as open. The existing test that expects
"implemented, pending review" must change with it.

Proving test (integration, `migrate.int.test.ts`): a superuser migrates; the four tables get a new non-superuser owner; `migrate()` as the new owner returns `[]`, and as the
superuser it is refused with `schema_migrations_foreign_owner`.

### Not blocking: g14-1 and g14-2 (`migrate.ts`; recommended in the same commit)

1. In `assertOwnSchemaMigrations`, also select `session_user OPERATOR(pg_catalog.=) current_user`, and
   `EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid OPERATOR(pg_catalog.=) c.oid)`.
2. Order of refusals: `role_switched` (new, first), `schema_migrations_not_a_table`, `schema_migrations_foreign_owner`, `schema_migrations_trigger` (new).
3. In `migrate()`: check; `LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE`; check again; then the SELECT.
4. Document both reasons in README, ADR and CHANGELOG. `role_switched`: a migration login that uses `ALTER ROLE ... SET role` is refused too. The app login must not own the database.
   `schema_migrations_trigger`: drop the trigger after the REVOKE. Update the docs test that expects two reasons.

Tests, each red on the present code, with a control that shows that the trigger works:
- The login owns the database, plants the table with a trigger and runs `ALTER DATABASE ... SET role`; a new superuser session is refused and the trigger does not run.
- TRIGGER and CREATE granted and revoked, a trigger planted in between, a migration 0002: refused, not run. After `DROP TRIGGER` and **without VACUUM**, 0002 is applied.
- With a `Db` wrapper that acts just before the SELECT: a login with TRIGGER cannot add one (it waits until its timeout), and no planted code runs.

### Not blocking: g14-3 (`role-guard.ts`)

Report INSERT and UPDATE on `schema_migrations`, also on single columns (`has_any_column_privilege`), as `excess_privilege` for the same judged roles. Update README and the ADR table.
Test: `GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public`, a column grant, and the same grant to `qr_web` with a NOINHERIT login are refused; a plain member stays safe.
Prototyped: refused, all 123 integration tests passed.

### Not blocking: g14-5 (`sweep.ts`, `share.ts`, `report-request.ts`, `snapshot-store.ts`)

Write `public.` before every table name. Do not set `search_path` when connecting: a pooler may reject it.
Test: another login creates schemas named like the app login and the maintenance login, with tables of the same names. `sweep()` deletes an expired row from
`public.check_snapshots`, and the stores read and write `public`. Prototyped for the sweep: 1 row deleted instead of 0.

### Re-review

- g14-4 only: the judge checks text and tests, and runs `npm run dod` and `test:int` on 17.11. No new security audit.
- With g14-1 and g14-2 in the same commit: also a security-auditor check of `migrate.ts`.

## 7. Gates (required text)

| Gate | Owner | Condition |
| --- | --- | --- |
| G-14 (stays open) | builder | Before the first production `db:migrate`: g14-1, with its test. p2-1 to p2-4 and p2-6 are closed |
| G-13 (extended) | builder | Before migration 0002 merges, also: (f) g14-2: refuse a trigger on `schema_migrations`, with the lock; (g) g14-3: the guard refuses write access to `schema_migrations`; (e) the preflight decision also covers an untrusted owner of schema `public` or of the database, who can rename the schema during `migrate()` (g14-6) |
| G-15 (new) | builder | Before the web app or the maintenance worker first runs in production: g14-5, all table names in the stores and the sweep are qualified with `public`, with the tests above |

## 8. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | lint, typecheck | pass |
| 1 | `npm test` | web 45 files / 657 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, local PostgreSQL 17.1 | 9 files / 123 tests (99.23 / 97.77 / 94.59 / 100) |
| 1 | The same on 17.11 (CI image by digest, own container), twice | 9 files / 123 tests (99.23 / 97.77 / 97.29 and 94.59 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2 | Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| 3 | `npm audit --audit-level=high`, `govulncheck` | 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 456 files, 0 findings |
| secrets | gitleaks history; `dod:committable` | no leaks; OK for 517 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: g14-4 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the judge's hand-off report.

**Acceptance criteria (plan §8):** the suites that prove them pass. The documentation criterion waits for g14-4.

**Not tested:** Supabase; a real upgrade from PostgreSQL 14; the CI workflow itself. The auditor's 450 planted objects in `public` were not run again.

**Side effect of the judge's load test:** for a short time it filled the disk of the Docker VM, which the user's other containers share. The space was released. The logs of the running
`maamuc-*` and `n8n` containers showed no error, and they are still up.

## 9. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| g14-4 | builder | **Before this commit** |
| G-14: g14-1 | builder | Before the first production `db:migrate` |
| Supabase: `pg_default_acl`, owners of extension functions, owner of `public` in staging | operator | Before the first production migration |
| JUDGE-g14-1: CI e2e and Semgrep jobs | builder, when the user decides | Before the first production deployment |
| G-15: g14-5 | builder | Before the app or the maintenance worker first runs in production |
| G-11 | **user** | Before the first public deployment |
| G-13, with g14-2, g14-3, g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- When to fix CI, and whether to merge while it is red.
- Legal content and review for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
- CLAUDE.md allows at most 4 rounds per feature. checker-ui had 3 rounds and 3 follow-up passes. The judge counts G-14 as separate work, and this as its pass 1. If the user counts
  differently, the next step is `docs/blockers/checker-ui.md` instead of another pass.
