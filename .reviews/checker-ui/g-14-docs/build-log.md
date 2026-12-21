# Build log: checker-ui, documentation follow-up to G-14 (builder, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `c430171`. Scope: p4-1 to p4-4 and the outdated status labels (`../g-14/verdict-pass4.md`, section 4).
Changed: README, CHANGELOG, ADR 0003, plan, `dod-docs.test.ts`. No application code, SQL or CI file.

## Red, then green (`dod-docs.test.ts`)

| Step | Result |
| --- | --- |
| Tests of the verdict, old documents | **2 failed** (G-14 row; p4-1 to p4-4), 47 passed |
| Wording of the verdict | 49 passed |
| Two more tests for the differences below | **2 failed**, 49 passed |
| Differences applied | 51 passed |

The p4 test stops at its first missing text (p4-1), so its p4-2 to p4-4 checks were not seen failing one by one.

## Differences from the verdict's wording

| # | Verdict | Evidence | Now |
| --- | --- | --- | --- |
| 1 | p4-2: `NOLOGIN` ends the login | A session opened before `NOLOGIN` then ran `GRANT qr_maintenance TO mi WITH SET TRUE; SET ROLE ...; DELETE`: `DELETE 1` | Also ends the open sessions with `pg_terminate_backend` |
| 2 | p4-4: "`db:migrate` does not look for them" | A planted view `schema_migrations` was refused (`schema_migrations_not_a_table`) | "Apart from `schema_migrations`, ..." |
| 3 | Plan not mentioned | Items 19 to 22 still said "pending review" | Each names the verdict that closed it; new item 23 records differences 1 and 2 |

Some lines were rewrapped. **Differences 1 to 3 were not in the text that the judge wrote; the security-auditor should check them with the rest.**

## Documented steps on PostgreSQL 17.11 (CI image by digest, server and psql)

Commands were checked against the README text; only placeholders were filled in. `db:migrate` was the real command. Login `h` planted 2,700
operators in `template1` (and so in databases copied from it) and in `postgres`; each logs its call and makes `h` superuser if a superuser runs it.

| Case | Result |
| --- | --- |
| Control without the pin: Tab after `ALTER ROLE mi`, `ALTER DATABASE ct`, `SET search_path = pg_c`; `ALTER ROLE A` with `PGOPTIONS`; `\d` | planted calls, `h` superuser in all five |
| p4-1: login, login in database, database, all logins: pin, Tab at two places, documented command | `role_switched` before, 0 planted calls, `ok` after |
| p4-1: `PGOPTIONS` removed | `role_switched`, then `ok` |
| The same five with a default role without CREATE | `failed`, then `ok` after the same step |
| p4-2: step 4 without `NOLOGIN` | old login: `DELETE 1` |
| p4-2: final text, complete step 4, Tab at four places after the pin | login refused, open session ended, row still there, 0 planted calls, new owner `ok` |
| p4-3: a real `pg_dump` held its lock on `check_snapshots` | `failed`, server log `canceling statement due to statement timeout`; `ok` after it ended |
| p4-4: upgrade section in one session, Tab at four places after the pin | 0 planted calls, `h` can no longer create, objects listed; `db:migrate` `ok` with all 2,700 operators still there |
| Planted table `share_links` | `failed`, "already exists" |
| Replacement (`dropdb -i ... && createdb -T template0 ...`) | `ok`, 0 planted operators, `h` cannot create |

## Definition of Done

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 676 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL 17.1 | 9 files / 137 tests (99.27 / 97.95 / 97.29 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 465 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 526 files |

`dod:committable` was run again after this file was written; the result is in the hand-off report.

## Not done or not tested

- `test:int` on 17.11 was not repeated: nothing that it runs has changed.
- Supabase, a real upgrade from PostgreSQL 14, CI.
- `NOLOGIN` does not undo rights that the old role gave to other logins before. An untrusted owner stays in G-13 (e).
- DoD 5: the security-auditor has not checked this change yet. `docs/decisions/checker-ui.md` still lists p4-1 to p4-4 as due "With G-15"; it is
  the judge's record and was not changed.
