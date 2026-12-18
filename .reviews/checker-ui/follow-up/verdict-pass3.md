# Verdict: checker-ui follow-up, pass 3 (judge, 2026-12-18)

Tree: `feat/checker-ui`, uncommitted on `d185b1d`. Inputs: `verdict-pass2.md`, the build log (pass 3 and its continuation), `docs/decisions/checker-ui.md`,
README, ADR 0003, CHANGELOG, `.env.example`, the SQL comments, `dod-docs.test.ts`, and the code they describe.

## Decision: SHIP

Nothing blocks this commit. B-1 and B-2 are closed, the six further corrections are true, and every gate passes.

SHIP covers the commit of this tree only. It does not approve a production or public deployment, `SHARE_LINKS=enabled` or mail; see "Open items".

## Items

| ID | Severity | Ruling | Reason |
| --- | --- | --- | --- |
| B-1 README guard sentence (p2-6) | LOW | ACCEPTED, **CLOSED** | The text matches the guard query. With DELETE or CREATE granted to `qr_web`, a NOINHERIT login is judged safe and an INHERIT login is refused, as the README says |
| B-2 upgrade steps (p2-5) | LOW | ACCEPTED, **CLOSED** | Steps run on 17.11, on a never migrated and on a migrated database. Without step 2, `db:migrate` fails with the documented error; with it, it succeeds twice and the app login works. The README query lists both planted objects |
| G-14 recorded | - | **Yes** | ADR §8 has every part of the ruling and its deadline, and links to the test list |
| G-13 extended | - | **Yes** | ADR §9 has (d) and (e), including the check on Supabase staging |
| JUDGE-checker-ui-p3-1 `ownsPublicSchema` comment | INFO | **ACCEPTED**, not blocking | See below |
| JUDGE-checker-ui-p3-2 `deps.ts` comment (found by the judge) | INFO | **ACCEPTED**, not blocking | See below |

No finding was rejected or deferred in this pass, and there was no disagreement to rule on.

## The six further corrections

All true on PostgreSQL 17.11. README, ADR, CHANGELOG, `.env.example` and the SQL comments agree wherever they make the statement.

| # | Statement | What the judge observed |
| --- | --- | --- |
| 1 | A login in no role is not refused but has no access | Guard `safe: true`; query: `permission denied for table share_links` |
| 2 | After a refusal: API and OG image 503, `/g/{token}` 200 | Production build with a superuser login: shares, report-requests and confirm 503 `busy`; OG image 503; page 200 "temporarily unavailable". Share links disabled: page and image 404, shares 503 `share_disabled` |
| 3 | `schema_migrations` is the only table without RLS and `expires_at` | Catalog query returns only that table. Only its owner has rights on it |
| 4 | Database owner: `schema_owner` or `extra_membership` | Both cases reproduced by changing the owner of `public` |
| 5 | A non-superuser migration owner needs CREATEROLE while the two roles do not exist | Without it exit 1, `permission denied to create role`, log only `failed`. Works with it, and without it once the roles exist |
| 6 | `db:migrate` does not remove other grants | DELETE for `qr_web` survived a second run. A DELETE by a member removed 0 of 1 rows |

The docs tests check wording, not behaviour. The judge made 12 single changes in a scratch copy, at least one for each of B-1, B-2, G-13, G-14 and the six corrections;
each one failed the matching test.

## Two code comments

- **p3-1, `role-guard.ts`, `ownsPublicSchema` ("e.g. the database owner"):** true only where `pg_database_owner` owns `public`, the default since PostgreSQL 15.
  The field and the check are correct in both cases, and the ADR gives the exact rule. The comment lacks a condition.
- **p3-2, `checker-ui/deps.ts`, "every request answers 503 busy; one log line":** false, for the reason in correction 2. One process logged two
  `checker_ui_refused` lines, because the page and the API each ran the check. The sentence is older than this follow-up.

**Why they do not block:** DoD 6 covers README, ADR and CHANGELOG, and these are correct. Both are comments in application code, with no effect on
behaviour or on an operator's steps. **Due:** with the G-14 commit, which already changes `role-guard.ts`. Required text:
- p3-1: "... e.g. the database owner where `pg_database_owner` owns the schema (default since PostgreSQL 15)".
- p3-2: "... the API and the OG image answer 503, `/g/{token}` a 200 'unavailable' page; `checker_ui_refused` is logged".

## Did this pass change code or SQL statements?

**No.** The judge compared the tree with the copy made at 10:26 during pass 2:
- Outside `.reviews/`, only these differ: `.env.example`, CHANGELOG, README, `dod-docs.test.ts`, `0001_checker_ui.sql`, `roles.sql`, ADR 0003 and the decisions file.
- With comments removed, all three SQL files are identical to that copy. `default-privileges.sql` is identical including comments.
- `.env.example` differs only in comment lines. The only changed TypeScript file is the docs test.

No new security audit is needed, as ruled in pass 2.

## Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | lint, typecheck | pass |
| 1 | `npm test` | web 45 files / 651 tests (98.53 / 96.03 / 96.75 / 98.95); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, local PostgreSQL | 9 files / 106 tests (99.14 / 97.43 / 94.11 / 100) |
| 1 | The same suite on 17.11 (CI image by digest, throwaway container) | 9 files / 106 tests (99.14 / 97.43 / 94.11 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2 | Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass |
| 3 | `npm audit --audit-level=high`, `govulncheck` | 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 453 files, 0 findings |
| secrets | gitleaks history; `dod:committable` | no leaks; OK for 514 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **met** |

Coverage order: statements / branches / functions / lines. Function coverage of `test:int` varies between 94.11 and 97.05 from run to run without a code change; the
limit is 90. `dod:committable` was run again after this file was written; the result is in the judge's hand-off report.

**Not tested:** Supabase, and a real upgrade from PostgreSQL 14 in this pass (the upgraded state was simulated; pass 2 restored a real 14.25 database).

**Acceptance criteria (plan §8):** the unit, integration and e2e suites that prove them pass, and no tested code changed. The documentation criterion is met with this pass.

## Open items (none blocks this commit)

| Item | Owner | Deadline |
| --- | --- | --- |
| G-14: `migrate.ts` and `role-guard.ts` against planted objects (p2-1 to p2-4, p2-6) | builder | Before the first `db:migrate` against a production database |
| p3-1, p3-2: two code comments | builder | With the G-14 commit |
| Supabase: check `pg_default_acl` and the owners of extension functions in staging | operator | Before the first production migration |
| G-11: controller, legal basis, data-subject rights, legal review, test message | **user** | Before the first public deployment |
| G-13: catalog rules, `search_path`, preflight decision | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- The legal content and review for G-11 and G-10.
- Enabling share links or mail in production, or waiving any gate. No waiver is recorded.
