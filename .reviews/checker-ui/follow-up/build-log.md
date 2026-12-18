# checker-ui: build log, follow-up to round 3 (J-1 to J-7)

Scope: only the seven fixes accepted in `.reviews/checker-ui/round-3/verdict.md`. G-1 to G-12 were not implemented. No legal text,
controller identity, legal basis or waiver was written. No cryptographic primitive was touched. Branch `feat/checker-ui` on top of
`d185b1d`, uncommitted. The round-1 to round-3 review reports are unchanged. **Still needed (verdict): a security-auditor check of the
role-guard and SQL changes.**

## Fix, change, proving test

"Red" = the test was run and failed before the fix.

| Fix | Change | Proving test | Red |
| --- | --- | --- | --- |
| J-1 | `role-guard.ts`: judges `session_user`; superuser and BYPASSRLS on every role it is a MEMBER of (`qr_web` included); new reasons `schema_owner` and `extra_membership` (allowlist: itself and `qr_web`), judged after the old ones; table-owner and excess-privilege checks for `session_user` and `current_user` | `app-roles.int.test.ts` "J-1 ..." with real logins: NOINHERIT `qr_maintenance`, NOINHERIT BYPASSRLS role, NOINHERIT superuser role, three `pg_*server*` roles, NOINHERIT chain, database owner, direct owner of `public`, superuser with default role, same with explicit `SET ROLE`, `qr_web` with BYPASSRLS (restored in `finally`). Controls: plain member, plain member with default role. `role-guard.test.ts` "J-1 ..." | yes: 13 int tests on 17.11, 12 on 17.1, 1 unit test. The superuser login with `ALTER ROLE ... SET role` **failed on 17.11 and passed on 17.1**, as the verdict says |
| J-2 | new `db/default-privileges.sql`; `migrate()` applies it after the lock and before `schema_migrations` and all migrations; statements removed from `roles.sql` | `roles.int.test.ts` "J-2 ... fresh / incremental" (later table, view, function, sequence); `migrations.test.ts` "L-8 / F-6 / J-2" | fresh: yes (34 open privileges). Incremental: no, it already held; regression guard |
| J-3 | "up to 8 days" / "bis zu 8 Tage" in both emails, both notices and the `/privacy` paragraph; `CONSENT_TEXT_VERSION` `2026-12-v3`; retention table and `RETENTION` unchanged | new `retention-copy.test.ts` (maximum derived from `RETENTION`, five texts); `templates.test.ts`, `consent-copy.test.ts`, `checker-ui.test.ts`; e2e `landing.spec.ts` | yes |
| J-4 | new `catalog-lint.ts` (catalog query, not a regex); header comment of `migration-lint.ts` corrected; its regexes are unchanged, the column pattern is now a shared constant | new `catalog-lint.int.test.ts`: real schema clean, the 11 TE cases, a plain view, nullable or wrongly typed `expires_at`, other schema; controls: correct table, invoker view, pinned function, extension. Rolled-back transactions | yes: 13 tests against a stub that reports nothing |
| J-5 | `app/page.tsx`: FAQ answer has one part per flag, read per request (`force-dynamic`) | new `app/page.test.tsx` (all four combinations); e2e "J-5 ..." on the production-defaults server and the main server | yes: 3 of 4 unit (both-on already held) and the e2e test |
| J-6 | `env.ts`: the example domains also match as suffixes with the leading dot; `.alt` added | `env.test.ts` F-1(b) list: 2 TE and 3 RED cases plus a nested one; near misses (`myexample.com`, `mail.myexample.com`, `alt.eu`, `basalt.eu`) accepted | yes: 6 tests |
| J-7 | ADR 0003 §1 and README: scope of the global function revoke, explicit `GRANT EXECUTE`, Supabase unverified; G-11 (new §8, owner: user), G-12 (§6 and §7); status line | `dod-docs.test.ts` "follow-up J-1 to J-7" (4 tests) and "F-6 / J-2" | yes: 5 tests |

## Moved or removed round-3 proofs

`tests/adversarial/round-3/role-guard.int.test.ts` (4 of 4 passed against the fix on 17.11 before removal), `migration-lint.test.ts` and
`vitest.int.config.ts` are deleted; their cases are in the normal suites. The J-5 and J-6 proofs were removed from
`gates-and-cert.test.tsx`. It keeps TE-r3-5 (deferred to G-12) and TE-r3-6 (rejected), which fail by design.
`tests/adversarial/vitest.config.ts`: 13 failed, 81 passed (27 and 82 at `d185b1d`); all 13 belong to G-4, G-6, G-12 or the rejected TE-r3-6.

## Deviations (plan change requests 14 to 17)

- `default-privileges.sql` is a constant in `migrate.ts`, not an option, so no caller can skip it.
- The older `table_owner` guard test also used a superuser session with `SET LOCAL ROLE`; it now uses a real login. Same expected reason.
- `page.tsx` is `force-dynamic`, like `/privacy`, so a build without runtime env cannot fix the flags.

## Known limits

- The sweep runs every 15 minutes, so a row can outlive the stated 8 days by up to that interval. The wording follows the verdict.
- The default-role case cannot fail on 17.1, so only CI (17.11) or a local 17.11 proves it. The explicit `SET ROLE` variant fails on both.
- e2e ran on 17.1 only (its port is fixed). Behaviour on Supabase was not tested.

## Definition of Done (2026-12-18, macOS)

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass, 0 warnings |
| `npm test` | web 45 files / 637 tests (98.52 / 95.98 / 96.75 / 98.94); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, PostgreSQL 17.1 | 9 files / 96 tests (99.09 / 96.96 / 94.11 / 100) |
| `npm run test:int`, PostgreSQL 17.11 (CI image by digest, throwaway container) | 9 files / 96 tests (99.09 / 96.96 / 97.05 / 100) |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2%; race tests cached in `go:test`, uncached in `dod:committable` |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| `govulncheck ./...` | no vulnerabilities found |
| `npm run semgrep` | 332 rules on 448 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 509 files |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the
result is in the builder's hand-off report.

# Pass 2: FU-1, FU-2, FU-3 (2026-12-18)

Scope: only the items accepted in `verdict.md` (this folder). The G-13 code and the rejected parts were not implemented. No legal text or
waiver was written. Uncommitted, on `d185b1d`.

## Change and proving test

Every test in this table was run on 17.11 (docs and unit tests: no database) and failed before the fix.

| Item | Change | Proving test |
| --- | --- | --- |
| FU-3 / J-7 | README, ADR 0003 §1 and the `default-privileges.sql` comment: the revoke covers functions owned by the role that ran it; functions of a trusted extension created by a non-superuser stay executable; a global default grant is not undone; `pg_default_acl` check on Supabase. "This fails closed" removed. G-13 in ADR §9 | `dod-docs.test.ts` "SEC-checker-ui-fu-3 ..." (2 tests); `roles.int.test.ts` "SEC-checker-ui-fu-3 ..." |
| FU-1 | `role-guard.ts`: reason `replication`, over every reachable role | `app-roles.int.test.ts`: attribute on the login, and on `qr_web`; exact-facts assertion; `role-guard.test.ts` (order) |
| FU-2 guard | reasons `createrole` (every reachable role) and `schema_create` (`session_user` or `current_user`) | `app-roles.int.test.ts`: CREATEROLE on the login and on `qr_web`; CREATE granted to the login, to the current role only, and to `PUBLIC` |
| FU-2 SQL | `pg_catalog.format` in all 11 calls of the two SQL files | `roles.int.test.ts`: planted `public.format(text, text)`, fresh and incremental |
| Upgrade from PostgreSQL 14 or earlier | refused as `schema_create`; README and ADR give the `REVOKE` and the order of steps | `app-roles.int.test.ts` "CREATE granted to PUBLIC ..." (safe again after the documented REVOKE); `dod-docs.test.ts` |

- The FU-3 behaviour test describes PostgreSQL, so no code change turns it green. It was first run with the old documented claim (`qr_web`
  cannot execute `gen_random_bytes`) and failed: `qr_web` and `anon` can. It now asserts the real behaviour.
- Mutants on 17.11, all caught: unqualified `format` in each SQL file separately; `replication` and `createrole` for the login only;
  `schema_create` for `session_user` only.

## Other references that planting can reach (reported, not fixed)

Method: on 17.11, a login with CREATE on `public` planted overloads of the functions and operators that the SQL files, 0001 and the runner use
(`format`, `now`, `gen_random_uuid`, `char_length`, `octet_length`, `=`, `~`, `>`), a view `pg_roles` and a type `text`. None was called by two
`migrate()` runs or by an insert. **No further reference was found in the two SQL files.** Outside them:

1. **`migrate.ts`, `SELECT pg_advisory_xact_lock($1)`: reachable.** The parameter is untyped, so a planted `pg_advisory_xact_lock(text)` is
   preferred. Reproduced: it ran as the owner (superuser). Same impact and precondition as FU-2. The verdict names only the two SQL files, so it is
   not fixed; plan change request 18.
2. **`schema_migrations` planted before the first `db:migrate`: reachable.** `CREATE TABLE IF NOT EXISTS` accepts a foreign table, and its INSERT
   trigger ran as the owner. Possible only on a database that has never been migrated and where an untrusted login has CREATE.
3. **`role-guard.ts`, `unnest($2::text[])`:** a planted `public.unnest(text[])` hid a direct DELETE grant (`excess_privilege`). While the login has
   CREATE, the guard still refuses it as `schema_create`. After CREATE is revoked, the planted function remains and the guard said safe.

The README and ADR therefore say to revoke CREATE and check `public` for unknown objects **before** the next `db:migrate`.

## Deviations

- Extra cases beyond the verdict: attributes on `qr_web` itself, CREATE held only by the current role, the planted function on a migrated database.
- The documents add that a `REVOKE` by a role that does not own the extension functions only prints a warning (checked on 17.11).
- The upgraded database was simulated with `GRANT CREATE ON SCHEMA public TO PUBLIC`; no real upgrade from 14 was run.

## Definition of Done

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 641 tests (98.53 / 96.03 / 96.75 / 98.95); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, PostgreSQL 17.1 | 9 files / 106 tests (99.14 / 97.43 / 94.11 / 100) |
| `npm run test:int`, PostgreSQL 17.11 (CI image by digest, throwaway container) | exit 0, 9 files / 106 tests (99.14 / 97.43 / 97.05 / 100) |
| `npm run e2e` | 28 passed (PostgreSQL 17.1) |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 451 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 512 files |

`dod:committable` was run again after this section was written; the result is in the builder's hand-off report. Nothing was tested on Supabase.

# Pass 3: B-1, B-2, gates (2026-12-18)

Scope: only the "Blocking" section of `verdict-pass2.md`. Changed: README, ADR 0003, CHANGELOG, `dod-docs.test.ts`. No application code and no SQL
file was changed. G-14 and G-13 are recorded, not implemented. No legal text or waiver. Uncommitted, on `d185b1d`.

| Item | Change | Proving test (`dod-docs.test.ts`, "follow-up pass 3") | Red |
| --- | --- | --- | --- |
| B-1 | README "Grant login": checks over every reachable role, and checks over the login and the current role only | "B-1 ..." | yes |
| B-2 | README and ADR §1: four steps in the verdict's order; the query is in the README, the ADR links to it. CHANGELOG line aligned | "B-2 ..." (2 tests) | yes |
| Gates | ADR §8 G-14, §9 G-13 (d) and (e) | "G-14 blocks ..." | yes |

After the red run, the first-line check of the query test was changed to ignore indentation, because the query is inside a numbered list.

## Upgrade steps run verbatim

PostgreSQL 17.11, CI image by digest, throwaway container. The SQL was extracted from the README by a script; only the placeholders were filled in.
Migration owner: LOGIN CREATEROLE, not a superuser, CREATE only through `PUBLIC`. The upgraded state was simulated (`public` owned by `postgres`,
`=UC/postgres`); no real upgrade from 14 was run. An untrusted role had direct CREATE on `public` and the database, and planted a function and a view.

| Step | Never migrated database | Already migrated database |
| --- | --- | --- |
| Guard before the steps | not run | `schema_create` |
| REVOKE by the wrong role | warning, nothing changed | same |
| Step 1, then `db:migrate` without step 2 | exit 1, `failed`; CREATE TABLE as the owner: `permission denied for schema public` | same |
| Steps 2 and 3 | only `postgres` and the migration owner have `C` on `public`; only `postgres` on the database | same |
| Step 4 | lists both planted objects | lists both planted objects and our four tables |
| `db:migrate` twice after the steps | exit 0 (0001 applied, then none) | exit 0 (none) |
| App login (member of `qr_web`) | `safe: true`, can read `share_links` | same |

## Other statements checked against the code (reported, not changed)

(Corrected later in this pass, see "Pass 3, continued".)

None is the false claim of B-1 or B-2. Items 1, 3, 4, 5 and 6 were reproduced on 17.11; item 2 was read in the code.

1. README, ADR (§1, Consequences) and `roles.sql` say that the app refuses a login that is not a member of `qr_web`. A login in **no** role is judged
   `safe: true`; its queries then fail with `permission denied`. It gains no access.
2. README and ADR say that a refusal answers 503 for every checker-ui request. The `/g/{token}` page answers 200 "unavailable" (ADR §6 says so).
3. ADR §1 and the comment in 0001 say that RLS is on every table, and ADR, README and CHANGELOG that every table has `expires_at`.
   `schema_migrations` has neither. "Schema checks" in the ADR and the retention table in the README state the exception.
4. ADR guard table, `schema_owner`: the database owner is refused for this reason only where `pg_database_owner` owns `public`. Where `postgres` owns
   it (upgraded database) the reason is `extra_membership`. Refused in both cases.
5. Omission: on a cluster without the two app roles, a non-superuser migration owner needs CREATEROLE. Without it, `db:migrate` logs only `failed`.
6. Omission: `db:migrate` does not remove a stray DELETE grant to `qr_web`. "DELETE on no table" describes what `roles.sql` grants.

## Definition of Done

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Coverage order: statements / branches / functions / lines.

| Gate | Result |
| --- | --- |
| lint, typecheck | pass |
| `npm test` | web 45 files / 645 tests (98.53 / 96.03 / 96.75 / 98.95); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int`, local PostgreSQL | 9 files / 106 tests (99.14 / 97.43 / 94.11 / 100); not repeated on 17.11, no code changed |
| `npm run e2e` | 28 passed |
| Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities; none found |
| `npm run semgrep` | 332 rules on 453 files, 0 findings |
| gitleaks (history), `dod:committable` | no leaks; OK for 514 files |

`dod:committable` was run again after this section was written; the result is in the builder's hand-off report. Nothing was tested on Supabase.

# Pass 3, continued: the six reported statements (2026-12-18)

On the coordinator's instruction, items 1 to 6 above are corrected in README, ADR 0003, CHANGELOG and the comments of `roles.sql` and 0001. Text and
comments only: compared with the state before this step, the three SQL files are identical apart from comment lines.

| # | Now stated | Evidence on PostgreSQL 17.11 |
| --- | --- | --- |
| 1 | A login in no role is not refused; it has no access and its queries fail | guard `safe: true`; `permission denied for table share_links` |
| 2 | After a refusal the API and the OG image answer 503; `/g/{token}` answers 200 "temporarily unavailable" | production build started with a superuser login: shares, report-requests and confirm 503 `busy`, OG image 503, page 200. With share links disabled: page and image 404, shares 503 `share_disabled` |
| 3 | RLS and `expires_at` on every table except `schema_migrations`; 0001: "in this file" | `pg_class.relrowsecurity` false only for `schema_migrations` |
| 4 | Database owner: `schema_owner` if `pg_database_owner` owns `public`, otherwise `extra_membership` | both cases run with a real login |
| 5 | A non-superuser migration owner needs CREATEROLE while the two roles do not exist | fails without it, works with it; works again without it once the roles exist, also on a new database |
| 6 | `db:migrate` does not remove other grants to the two roles | a DELETE grant to `qr_web` survived; its DELETE removed 0 rows (no policy) |

- Found while reproducing item 2: the ADR said that **one** `checker_ui_refused` line is logged. One process logged two when both a page and an API
  route were requested. The ADR now gives no count.
- Beyond the listed files: the comment in `.env.example` made the claim of item 1, so it is corrected too.
- Tests: `dod-docs.test.ts` "statements about the app login, the refusal and the tables match the code", 6 tests, one per item. All failed before the
  text changed. They check the wording, not the behaviour.

## Definition of Done, after this step

`DATABASE_URL=postgres://localhost:5432/postgres npm run dod`: **exit 0**. Same results as above except: web 45 files / **651** tests (same coverage);
`test:int` (17.1) functions 97.05 instead of 94.11, with no code change (one function in `pool.ts`; cause not investigated); semgrep 332 rules on
453 files, 0 findings; `dod:committable` OK for 514 files. `dod:committable` was run again after this section was written; the result is in the
builder's hand-off report.
