# Verdict: checker-ui gate G-14, pass 2 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Inputs: pass-1 verdict, build log (Pass 2), `security-auditor-pass2.md`, plan item 20, decisions, ADR 0003, README, CHANGELOG,
changed code and tests.

## Decision: FIX-AND-REREVIEW

Two items block the commit:

- **p2b-1 (MEDIUM):** the README's repair step `\d` gives a hostile login superuser rights. SHIP requires 0 accepted MEDIUM findings.
- **p2b-2 (LOW):** ADR and CHANGELOG say that a planted trigger is not run. That is false if the default isolation level is higher (DoD 6). One line of code makes it true.

All Definition of Done commands pass. **The fix is ready and tested: `pass3-proposal.patch` in this directory.** The builder applies it, confirms red and green, and runs the gates.

## 1. Items from pass 1

| Item | Status | Evidence (17.11) |
| --- | --- | --- |
| g14-1 role set on the database or login | **CLOSED** | Without the role check, both g14-1 tests fail |
| g14-2 trigger on the owner's own table | **CLOSED at READ COMMITTED; the rest is p2b-2** | Tests fail with: no trigger check, `relhastriggers`, no lock, no second check |
| g14-4 false owner rule, unsafe order | **CLOSED as instructed** | The false sentence is gone; the owner-change test fails without the first check and without the owner check. The new text has new defects: p2b-1, p2b-3, p2b-4 |

The judge made these seven single changes to `migrate.ts` in a scratch copy. Each failed at least one test, so the tests are not vacuous.

## 2. Rulings on the audit

The judge reproduced all five. Each has its own root cause.

| ID | Severity | Ruling | Blocks this commit? | Blocks the first production `db:migrate`? | Deadline and reason |
| --- | --- | --- | --- | --- | --- |
| p2b-1 `\d` runs a planted operator | MEDIUM | **ACCEPTED** | **Yes** | **Yes** | Now. After `\d` the hostile login was superuser; with a pinned `search_path` it was not. MEDIUM, because a hostile login is already a fact when the operator follows this step |
| p2b-2 second check blind at a higher isolation level | LOW | **ACCEPTED** | **Yes**, for the false statement | No | Now. The trigger ran as `postgres` at both levels, set on the database or on the login. On a first run no table of the migration owner exists that could carry a trigger |
| p2b-3 foreign key to `schema_migrations` | LOW | **ACCEPTED** | **Yes**, documents only | No | Now. The refusal is right and stays. `DROP TRIGGER` fails, and the ADR names only the TRIGGER privilege |
| p2b-4 dependent objects, passed-on grants | INFO | **ACCEPTED** | No | No | Same pass; it disappears with the repair steps |
| p2b-5 consequence of a schema swap | INFO | **ACCEPTED** | No | No | Same pass, one clause. The planted view ran |

Nothing was rejected or deferred. No CRITICAL or HIGH finding was raised.

**Disagreements**
- **p2b-1, p2b-3, p2b-4:** Security: correct each step. Judge: that adds more cases to text that has failed in every review. **Ruling:** remove the repair steps (section 4).
- **p2b-2:** Security: also document `ALTER DATABASE ... RESET ALL`. Judge: the code no longer depends on the setting, and a refused database is replaced. **Ruling:** code fix only.

## 3. The builder's deviations

| No. | Ruling |
| --- | --- |
| 1. `SET search_path` before the queries | **ACCEPTED.** The pass-1 wording was wrong. The pin was missing before `\d`: p2b-1 |
| 2. Warning names a column default | **ACCEPTED.** The README no longer needs it; the ADR keeps the limit |
| 3. No ADMIN; CREATEROLE only if the roles do not exist | **ACCEPTED.** A new owner with neither migrated successfully |
| 4. Dropping repairs only a database never migrated | **ACCEPTED** as a fact. The drop itself is removed |
| 5. "Database errors" are logged as `failed` | **ACCEPTED** |
| 6. No CREATE on `public` gives `failed` | **ACCEPTED** |

The test branch for exactly 17.1 is accepted: it covers a known server defect, and the real setting is used on 17.11.

## 4. Recovery text: replaced, not corrected

**Ruling: a refusal that the operator did not cause means "stop and replace the database". No repair by hand.** Reasons:

- Whoever could plant one object could plant others. `migrate()` does not check them, and no list of commands can prove that a database is clean.
- Every reviewed repair had an unsafe or incomplete step.
- The data expires after at most 30 days, and no production database exists. A repair script would be new privileged code that runs in a hostile database.

What remains:

| Case | Text |
| --- | --- |
| Own mistake: `role_switched`, `schema_migrations_foreign_owner` | One step each, not run in the refused database |
| Everything else | Stop, do not open it. Development: `dropdb` and `createdb`. Otherwise: new server, new logins, nothing taken over |
| Change of the migration owner | `db:migrate` as the old owner must log `ok` (the tested code does the check), then six fixed statements without a query. `REASSIGN OWNED` is removed |
| Upgrade from PostgreSQL 14 | The steps stay. The pin comes first, and an unknown object means: replace the database |

**Tested by the judge:**

| Test | Result |
| --- | --- |
| Upgrade steps and owner change on 17.11 with 7,981 planted operators and some functions | nothing planted ran as the superuser. Control: `\d` without the pin made the login superuser |
| Owner change: superuser to normal role, then to another normal role | new owner `ok`, old owner refused |
| `role_switched`, own setting | refused; `ok` after `RESET role` from another database |
| `dropdb` and `createdb` on a hostile database with a role set on it | `ok` afterwards |
| New, empty server (17.1), non-superuser owner, new app login | `db:migrate` `ok`, role guard `safe` |

## 5. What the builder must do

1. Run `git apply .reviews/checker-ui/g-14/pass3-proposal.patch`. It changes README, CHANGELOG, ADR 0003, plan item 21, `migrate.ts` (one statement and comments), and two test files.
2. Confirm red: the new docs tests fail with the old documents (the judge saw 4 fail), and the 6 p2b-2 tests fail without the `SET TRANSACTION` line (the judge saw all 6 fail). The p2b-3 test passes
   with the old code; it protects the refusal.
3. Run `npm run dod` and `test:int` on 17.11, then add "Pass 3" to `build-log.md`.

If the builder changes the wording, these rules stay: no SQL and no `psql` command for a refused database; the pin before every `psql` step; every table of every migration in the owner change.

**Result of the patch in the scratch copy:** 666 web unit tests and 137 integration tests on 17.11 passed (coverage unchanged), `migrate.int.test.ts` also on 17.1; typecheck and lint of the changed files passed.

**Re-review:** the judge checks the difference to the patch and runs the gates. A new security audit is needed only if `migrate.ts` or the recovery text differs from the patch.

## 6. Can G-14 be closed?

**No.** Only p2b-1, p2b-2 and p2b-3 remain, all in the patch. The ADR row in the patch says that the gate closes when `verdict-pass3.md` says SHIP, so no further edit is needed then.

## 7. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | `npm test` | web 45 files / 664 tests; shared 9 / 309 |
| 1 | `npm run test:int`, local 17.1 | 9 files / 130 tests (99.27 / 97.95 / 94.59 / 100) |
| 1 | The same on 17.11 (CI image by digest) | 9 files / 130 tests (99.27 / 97.95 / 97.29 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go gates, `npm audit --audit-level=high`, `govulncheck` | pass, as part of `dod` |
| 4 | `npm run semgrep` | 332 rules on 458 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 519 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: p2b-1, p2b-2, p2b-3 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report.

**Acceptance criteria (plan §8):** the suites that prove them pass; the documentation criterion waits for the patch.

**Not tested:** Supabase, a real upgrade from PostgreSQL 14, the CI workflow.

## 8. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| p2b-1 to p2b-5 (the patch) | builder | **Before this commit** |
| Supabase: `pg_default_acl`, owners of extension functions, owner of `public` in staging | operator | Before the first production `db:migrate` |
| JUDGE-g14-1: CI e2e and Semgrep jobs | builder, when the user decides | Before the first production deployment |
| G-15: g14-5 | builder | Before the app or the maintenance worker first runs in production |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3 and g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- Whether losing all stored grades, share links and report requests after an incident is acceptable. If not, a tested export is needed before share links are enabled in production.
- Who decides, for data protection, whether a refused database may be kept as evidence beyond the retention periods.
- When to fix CI, and whether to merge while it is red.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
- The round count: the next pass is G-14 pass 3 of at most 4.
