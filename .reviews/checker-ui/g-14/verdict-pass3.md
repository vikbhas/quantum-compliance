# Verdict: checker-ui gate G-14, pass 3 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Inputs: `verdict-pass2.md`, build log (Pass 3), `security-auditor-pass3.md`, plan §8 and items 19 to 21, decisions, ADR 0003, README,
CHANGELOG, changed code and tests. The recovery text under review came from the judge in pass 2, so the independent audit was given more weight than that text.

## Decision: FIX-AND-REREVIEW

No CRITICAL, HIGH or MEDIUM finding is open and all DoD commands pass. **DoD 6 (documents) is not met.** Pass 2 blocked the commit for a false statement of LOW severity (p2b-2); the same bar applies here:

- **p3-1:** the documented replacement can bring the planted objects back.
- **p3-2:** ADR 0003 says that no planted object is known to affect migration 0001. A planted table makes it fail, and no text then says stop.
- **p3-3:** the README calls a repairable setting of the operator an attack and tells them to delete the data.
- **p3-6, one sentence:** "Database errors are logged only as `failed`" is not true if the server ends the connection.

The code of G-14 needs no change. **The fix is text and documentation tests only: `pass4-proposal.patch` in this directory.**

## 1. Items from pass 2

| Item | Status | Evidence |
| --- | --- | --- |
| p2b-1 `\d` runs a planted operator | **CLOSED** | No `psql` step for a refused database is left, and the pin comes first in the upgrade and owner-change steps. The gaps found next to it are p3-1 and p3-2 |
| p2b-2 isolation level | **CLOSED** | `SET TRANSACTION ISOLATION LEVEL READ COMMITTED` is the first statement; its tests pass on 17.11. The audit's control without it ran the trigger |
| p2b-3 foreign key | **CLOSED** | Refused (test); ADR names REFERENCES |
| p2b-4 dependent objects | **CLOSED** | The repair steps are gone |
| p2b-5 consequence of a swap | **CLOSED** | README, ADR and CHANGELOG state it |

## 2. Rulings on the audit

The judge reproduced all six on PostgreSQL 17.11. Nothing was rejected.

| ID | Severity | Ruling | Blocks this commit? | Blocks the first production `db:migrate`? | Deadline and reason |
| --- | --- | --- | --- | --- | --- |
| p3-1 `createdb` copies `template1` | LOW | **ACCEPTED** | **Yes** | No: the step is for development machines, production gets a new server | Now, G-14. After the documented step `db:migrate` logged `ok`, all 553 planted operators were back, and `\d` made the login superuser. LOW: it needs a `template1` where that login could create. `PUBLIC` may connect to `template1` by default, so CREATE is the only barrier |
| p3-2 a planted table gives `failed` | LOW | **ACCEPTED** | **Yes** | **Yes**: it is the text an operator reads then | Now, G-14. Log `failed`, server log `relation "check_snapshots" already exists`; `\d` then made the login superuser |
| p3-3 other forms of a default role | LOW | **ACCEPTED** | **Yes** | No: it fails on the safe side | Now, G-14. `IN DATABASE`, `ALTER DATABASE` and also `PGOPTIONS` (found by the judge) stay refused after the documented step |
| p3-4 old owner owns the database | INFO | **ACCEPTED** | No | No: a first run has no old owner | With the patch. G-13 (e) keeps the untrusted owner. Both cases reproduced; the planted default ran as the new owner |
| p3-5 destructive steps without a target | INFO | **ACCEPTED** | No | No | With the patch. `dropdb` ignored `DATABASE_URL` |
| p3-6 lost connection ends the process | INFO | **ACCEPTED** | **Yes, the sentence only** | No: exit 1, nothing applied, no connection string in the output | Sentence now; code in **G-15**. Next.js registers its own `uncaughtException` handler, so the web app probably survives; not tested |

**Disagreements**

- **p3-3:** Security: later. Judge: the README sentence is false and leads to data loss. **Ruling:** now.
- **p3-6:** Security: G-15. Judge: agreed for the code, but the sentence is part of this diff. **Ruling:** split.
- **p3-1, scope:** Security: `-T template0`. Judge: also `-O <migration login>`, because otherwise the owner changes and `db:migrate` can fail (audit, section 2). **Ruling:** both.

## 3. The builder's two edits beyond the patch

| Edit | Ruling |
| --- | --- |
| ADR 0003 §1: the order begins with the isolation level | **ACCEPTED.** It matches `migrate.ts`; the pass-2 patch had missed it |
| `app-roles.int.test.ts`: the `DROP TABLE` is a test shortcut | **ACCEPTED.** Comment only, and true |

The pass-3 patch reverse-applies cleanly to the tree, so nothing else in it was altered.

## 4. What the builder must do (pass 4)

1. Run `git apply .reviews/checker-ui/g-14/pass4-proposal.patch`. It changes README, CHANGELOG, ADR 0003, plan item 22 and `dod-docs.test.ts`. The exact wording is in the patch.
2. Confirm red: with the new tests and the old documents, the judge saw 8 of 46 tests in `dod-docs.test.ts` fail.
3. Run `npm run dod` and `test:int` on 17.11, and add "Pass 4" to `build-log.md`.

**Checked by the judge in a scratch copy:** 671 web unit tests, typecheck, and lint of the changed test file passed. The commands were taken from the patched README, with only the placeholders filled in:

| Test on 17.11 | Result |
| --- | --- |
| Replacement; objects planted in `template1`, database owned by the hostile login with a role set | `failed` before, `ok` after; 0 planted operators, no CREATE for that login, `\d` harmless |
| Each `RESET` form | `role_switched` before, `ok` after |
| Owner change, old owner owns the database, or schema `public` | new owner `ok`; the old role has no CREATE. In the first case it could no longer drop `schema_migrations` |

## 5. Independent review of pass 4

The judge wrote this text too. **So the security-auditor must check it, even if it is applied unchanged.** Pass 2 said an audit was needed only after changes; that was wrong, as the audit of pass 3 shows.

1. The difference to the patch, and that no application code changed.
2. Run every command in the three recovery sections as written, with objects planted in the database **and** in `template1`.
3. Look for a state (`ok`, `refused`, `failed`, no log line) in which the text is silent, false or tells the operator to do something unsafe.
4. The new sentence on lost connections against the real behaviour, and that the G-15 row can be tested.

## 6. If pass 4 is not SHIP

Stop; no pass 5. Write `docs/blockers/checker-ui.md` with: the open findings with evidence and severity; which statement or step is wrong; what is proven to work (the code of `migrate.ts` and
`role-guard.ts`); that the G-14 changes are uncommitted and G-14 stays open, so no production `db:migrate`; and the choices for the user: allow another pass, commit with the open LOW items listed, or remove
the recovery steps and ship the code with "stop and ask".

## 7. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | `npm test` | web 45 files / 666 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 |
| 1 | `npm run test:int`, local 17.1 | 9 files / 137 tests (99.27 / 97.95 / 97.29 / 100) |
| 1 | The same on 17.11 (CI image by digest) | 9 files / 137 tests (99.27 / 97.95 / 97.29 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go gates, `npm audit --audit-level=high`, `govulncheck` | pass, 98.2%; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 461 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 522 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: p3-1, p3-2, p3-3, p3-6 (sentence) |

Coverage order: statements / branches / functions / lines. A first 17.11 run had 22 failures, because the judge's own probes had planted objects in `template1` of that container. On a fresh container all passed.
`dod:committable` was run again after this file was written; the result is in the hand-off report.

**Acceptance criteria (plan §8):** the test suites pass; the documentation criterion waits for the patch.

**Not tested:** Supabase, a real upgrade from PostgreSQL 14, the steps for a new server as a whole, the CI workflow, the web app after a lost connection.

## 8. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| p3-1 to p3-5, p3-6 sentence (the patch) | builder, then security-auditor | **Before this commit** |
| G-14 | builder | Before the first production `db:migrate`; closes when `verdict-pass4.md` says SHIP |
| Supabase: `pg_default_acl`, owners of extension functions, owner of `public` in staging | operator | Before the first production `db:migrate` |
| JUDGE-g14-1: CI e2e and Semgrep jobs | builder, when the user decides | Before the first production deployment |
| G-15: g14-5, and p3-6 (code) | builder | Before the app or the maintenance worker first runs in production |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3 and g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

For G-15, a listener for `error` on the client between `pool.connect()` and `client.release()` in `transaction()` was tried once in the scratch copy: `db:migrate` then logged `failed`.

## Only the user can decide

- Whether losing all stored grades, share links and report requests after an incident is acceptable. If not, a tested export is needed before share links are enabled in production.
- Who decides, for data protection, whether a refused database may be kept as evidence beyond the retention periods.
- When to fix CI, and whether to merge while it is red.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
- What happens if pass 4 is not SHIP (section 6).
