# Verdict: checker-ui, documentation follow-up to G-14 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `c430171`. Inputs: `../g-14/verdict-pass4.md` section 4, `build-log.md`, `security-auditor.md`, the diff, `dod-docs.test.ts`, plan §8.

## Decision: SHIP

- 0 accepted CRITICAL, HIGH or MEDIUM findings are open. p4-1 to p4-4 are closed.
- The decision is for the tree as it stands, plus this file and the new entry in `docs/decisions/checker-ui.md`. Nothing needs to change before the commit.
- Five accepted items stay open (2 LOW, 3 INFO), all due with G-15: sections 3 and 4.
- **The judge's first `npm run dod` failed** in one integration test. The complete second run on the same tree passed. Ruling: p5-4.

## 1. Items of pass 4

Judge's checks on PostgreSQL 17.11 (CI image by digest, own container, data in memory), with the real `db:migrate`.

| ID | Status | Evidence |
| --- | --- | --- |
| p4-1 | **CLOSED** | Without the pin, Tab after `ALTER ROLE mi`, `ALTER DATABASE a`, and `ALTER ROLE A` with `PGOPTIONS`: 24, 4 and 24 planted calls, hostile login superuser each time. Documented order for login, login in database, database, all logins: `role_switched`, then 0 calls, then `ok` |
| p4-2 | **CLOSED** | After the complete step 4 the old login is refused, its two sessions are ended, and the new owner gets `ok` |
| p4-3 | **CLOSED** | Table lock like that of a backup: `failed`; `ok` after it ended |
| p4-4 | **CLOSED** | `ok` with a planted operator still in `public`; a planted view `schema_migrations` was refused (`schema_migrations_not_a_table`) |

**The builder's changes: all ACCEPTED.**

| Change | Reason |
| --- | --- |
| Also end the open sessions | The judge's wording was not enough: after `NOLOGIN`, a session that was already open took `qr_maintenance` and deleted a row (`DELETE 1`) |
| "Apart from `schema_migrations`" | The judge's wording was false: that object is checked |
| Plan items 19 to 22 name the verdict that closed them; new item 23 | True: each verdict lists as closed the parts assigned to it. Item 23 describes both differences correctly |

### Mutation check of the new tests

24 mutations, each in a scratch copy. **18 were found, 6 were not.** Every p4 item has at least one test that fails without its main statement.

| Found (18) | Not found (6): see p5-5 |
| --- | --- |
| p4-1: the pin; the pin for all logins | the reason (Tab key) |
| p4-2: whole paragraph, its first sentence, `NOLOGIN`, the sentence on open sessions, the query | "If nothing else uses it"; "Never do this to `postgres`" |
| p4-3: whole sentence; what to do | |
| p4-4: whole sentence, "Apart from", "can still log `ok`" | |
| ADR row (2), plan items 19 to 22 (4) | ADR status line, CHANGELOG heading, plan item 23 |

## 2. Do the documents agree?

**Yes.** Changed files: README, CHANGELOG, ADR 0003, plan, `dod-docs.test.ts` and this directory. No application code, SQL, worker, script, CI or dependency file changed. README, ADR, CHANGELOG and plan agree
that G-14 is closed, and no "pending review" for G-14 is left in them. No statement that was tested is false. Closing G-14 does not by itself allow the first production `db:migrate`: section 4.

## 3. Rulings

One ruling per root cause. Nothing was rejected or deferred. No HIGH or CRITICAL finding was raised.

| ID | Severity | Ruling | Blocks this commit? | Deadline and gate |
| --- | --- | --- | --- | --- |
| SEC-checker-ui-p5-1: rights that the old owner gave to others survive | **LOW** (auditor: INFO) | **ACCEPTED** | No | G-15; in any case before the migration owner of a production database is changed |
| SEC-checker-ui-p5-2: the query that ends sessions can match nothing | INFO | **ACCEPTED** | No | The same |
| SEC-checker-ui-p5-3: no advice for a lock that does not end | INFO | **ACCEPTED** | No | G-15 |
| JUDGE-checker-ui-p5-4: an integration test fails if the server is slow to accept connections | LOW | **ACCEPTED** | No | G-15 |
| JUDGE-checker-ui-p5-5: 6 new statements can be removed without a failing test | INFO | **ACCEPTED** | No | G-15 |

### p5-1

- **Reproduced:** `friend` (member of the old role) deleted a row, and `spare`, created from the open session after `NOLOGIN`, read the table.
- **It is wider than reported.** While `mig_old` owned the tables, it ran `GRANT SELECT, DELETE ON check_snapshots TO friend` and `CREATE POLICY x ON check_snapshots TO friend USING (true)`. After all documented steps, `friend`
  still deleted the row and `db:migrate` logged `ok`.
- **The auditor's proposed fix is REJECTED.** Its query does not show that route: it listed only `mig_old`. A reader would conclude that nothing is left. The pass-2 decision applies: no list of commands proves that such a database is clean,
  so an owner who is not trusted means replacing the database.
- **Severity raised to LOW:** another login can delete all rows after every step was followed. The auditor argues that step 1 already limits the procedure to trusted owners. It does not: it names the owner of the database and of
  schema `public`, not the old migration owner.
- **Why it does not block:** the README makes no false statement; it does not say that other logins lose access. The old owner must have been hostile while it was still trusted. The commit improves on the text before it.
- **Record:** G-13 (e) does not cover it; the auditor is right. It is now a condition of **G-15** in `docs/decisions/checker-ui.md`. The G-15 row in ADR 0003 does not say so yet; the patch in section 5 adds it.

### p5-2 and p5-3

- **p5-2 reproduced:** `'MIG_OLD'` gave 0 rows and no error, two sessions stayed open; `'mig_old'` ended both. The case of a connection in progress was not repeated.
- **p5-3 reproduced:** a login with no rights held `pg_advisory_lock(727001)`; `db:migrate` logged `failed`, then `ok` after the lock ended. The proposed `pg_blocking_pids` shows the login only during the 5 seconds in which
  `db:migrate` waits; afterwards it returned nothing. Section 5 therefore lists the sessions of the database, which still showed the login.

### p5-4: the failed DoD run

- Location: `apps/web/src/server/checker-ui/stores.int.test.ts:89`, `apps/web/src/server/db/pool.ts` (`connectionTimeoutMillis: 2_000`).
- Evidence: test D2 (concurrent share creates), `timeout exceeded when trying to connect` after 2005 ms. No assertion about data failed.
- Frequency: 1 of 32 full `test:int` runs: both DoD runs, 15 on a quiet machine, 15 under heavy load. The judge started the mutation check, and shortly afterwards a container, at about the time of the failure.
- Mechanism: with one idle client and a server that accepts new connections 2.5 s late, 8 concurrent transactions give the same error; without the delay they pass. **Why the local server was slow at that moment is not known.**
- Ruling: not caused by this change, because the pool, the store and the test are identical to `c430171`. The DoD counts as passed because a complete second run on the same tree exited 0 and 30 further runs passed.
  A second failure of this test should not be answered with another run: fix it then.
- Impact on users: a share request during such a delay gets an error; the limit of 3 links holds.

## 4. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| JUDGE-g14-1: the CI e2e and Semgrep jobs pass (the user chose not to fix it now) | builder, when the user decides | Before the first production `db:migrate` |
| Supabase staging check: `pg_default_acl`, owners of extension functions, owner of schema `public`; also whether step 4 works without a superuser | operator | Before the first production `db:migrate`; step 4 before an owner change there |
| p5-1 (LOW), p5-2 (INFO) | builder, then security-auditor | With G-15; in any case before the migration owner of a production database is changed |
| p5-3 (INFO), p5-4 (LOW), p5-5 (INFO) | builder, then security-auditor | With G-15 |
| G-15: g14-5 and p3-6 (code), and the items above | builder | Before the web app or the maintenance worker first runs in production |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## 5. Text for the follow-up (not part of this commit)

Tried in a scratch copy: the new test failed with the present documents (1 of 52) and passed with the text below (52 of 52). Each of 9 mutations of it failed the test. Lint was clean. The judge wrote it, so the
security-auditor must check it when it is applied. Plan item 23 needs no test: it is a history entry. Rewrap lines as needed.

README, "`db:migrate` fails", at the end of the paragraph, after "replace the database as described below.":

> If a lock does not end, open `psql` in this database, paste `SET search_path = pg_catalog, pg_temp;` as the first line, and list the sessions:
> `SELECT pid, usename, application_name, backend_start FROM pg_stat_activity WHERE datname = current_database();`. If there is a login that you do not know, stop and find out who uses it.

README, "Changing the migration owner", step 1, after "(gate G-13).":

> If you do not trust the old login, do not change the owner: replace the database, as described under "`db:migrate` is refused".

README, step 4, after the `pg_terminate_backend` query:

> Write the name exactly as `SELECT rolname FROM pg_roles;` shows it, and run the query again until it returns no rows. Never do this to `postgres` or another administrator login that you need.
> These steps do not take back rights that the old role gave to other logins.

ADR 0003 §8, at the end of the G-15 row:

> Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed.

`dod-docs.test.ts`, before "G-14: the plan does not call a closed pass pending":

```ts
  it("SEC-checker-ui-p5-1 to p5-3, JUDGE-checker-ui-p5-5: the limits of retiring an owner and of waiting for a lock; warnings and labels", () => {
    const owner = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
    inOrder(owner, ["If you do not trust the old login, do not change the owner", "If nothing else uses it, end its login", "Write the name exactly as `SELECT rolname FROM pg_roles;` shows it", "until it returns no rows", "Never do this to `postgres` or another administrator login that you need", "do not take back rights that the old role gave to other logins"]);
    const failed = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
    inOrder(failed.slice(failed.indexOf("replace the database as described below")), ["replace the database as described below", "If a lock does not end", "`SET search_path = pg_catalog, pg_temp;` as the first line", "`SELECT pid, usename, application_name, backend_start FROM pg_stat_activity WHERE datname = current_database();`", "stop and find out who uses it"]);
    const row = /\| `role_switched` \|.*?Then run `db:migrate` again\. \|/.exec(readme)?.[0] ?? "";
    expect(row).toContain("because without it even the Tab key can run planted code");
    expect(adr).toMatch(/gate G-14 \(closed, `\.reviews\/checker-ui\/g-14\/verdict-pass4\.md`\)/);
    expect(changelog).toContain("### Security (checker-ui, gate G-14) ");
    for (const id of ["p5-1", "p5-2", "p5-3", "p5-4", "p5-5"]) expect(gate("Preconditions for the first public deployment", "G-15"), id).toContain(id);
  });
```

p5-4 (code, not tried): the integration tests use a pool with a longer connection timeout, for example an option of `createDb`. The 2 seconds in production stay. Test: with new connections delayed by 2.5 s, the test pool still
finishes 8 concurrent transactions.

## 6. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, first run | **exit 1**: `test:int` 1 failed, 136 passed (p5-4); later gates not reached |
| 1-4 | The same, second complete run, nothing else started by the judge | **exit 0** |
| 1 | `npm test` | web 45 files / 676 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, local 17.1 | 9 files / 137 tests (99.27 / 97.95 / 94.59 / 100); 30 more runs passed |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go gates; `npm audit --audit-level=high`; `govulncheck` | pass, 98.2%; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 467 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 528 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **met** |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report.

**Acceptance criteria (plan §8):** this change touches only the documentation criterion, which is met. The suites that cover the others pass.

**Not tested:** Supabase; a real upgrade from PostgreSQL 14; a real `pg_dump` (the same lock was used); `PGOPTIONS` removed from the environment; `test:int` on 17.11; CI. CI on `main` is out of scope by the user's choice.

## Only the user can decide

- When to fix CI, and whether to merge while it is red.
- Whether to apply section 5 earlier than required.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
