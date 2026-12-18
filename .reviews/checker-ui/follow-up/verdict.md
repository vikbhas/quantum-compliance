# Verdict: checker-ui, follow-up to round 3 (judge, 2026-12-18)

Tree: `feat/checker-ui`, uncommitted changes on `d185b1d`. Inputs: the round-3 verdict, the follow-up build log, the follow-up security
audit, `docs/decisions/checker-ui.md`, ADR 0003, the changed code and tests.

## Decision: FIX-AND-REREVIEW

One item blocks the commit: **J-7 is not closed.** The README, ADR 0003 and the comment in `db/default-privileges.sql` say that the
function revoke covers the functions of every extension the migration owner creates. That is false for a trusted extension created by
a non-superuser owner. The user asked for J-7 to be fixed now, J-7 is only documentation, and DoD 6 requires correct documents.
The wording came from the round-3 verdict, so the error is the judge's, not the builder's.

J-1 to J-6 are closed. No CRITICAL, HIGH or MEDIUM finding is open, and every automated gate passes. The blocker is a correction of
three passages and one docs test. FU-1 and FU-2 (LOW) do not block by severity, but should go into the same pass, because it avoids
a second review of the same guard.

## J-1 to J-7

"Mutants" = the judge undid the fix in a scratch copy and ran the proving tests. All 24 mutants were caught.

| Fix | Status | Evidence |
| --- | --- | --- |
| J-1 role guard | **CLOSED** as instructed; remaining gaps are FU-1, FU-2 | 6 mutants caught on 17.11 (`current_user` instead of `session_user`, own attributes only, USAGE instead of MEMBER, no `schema_owner`, no `extra_membership`, `current_user` not judged). Real logins are used |
| J-2 default privileges | **CLOSED** | Applying the file after the migrations fails the "fresh" test. The "incremental" test also passes without the fix; it is a regression guard, as the build log says |
| J-3 retention copy | **CLOSED** | 3 mutants caught, including a change of `RETENTION` alone (all five texts then fail) |
| J-4 catalog check | **CLOSED** as instructed; extension is FU-4 | 8 mutants caught: one per rule, case-insensitivity and the extension exemption |
| J-5 landing FAQ | **CLOSED** | 2 mutants caught; e2e passes on the production-defaults server |
| J-6 contact domain | **CLOSED** | 2 mutants caught (no subdomains or `.alt`; match without the leading dot) |
| J-7 documentation | **OPEN** | G-11, G-12, status line and explicit grant are correct, and 2 mutants were caught. The extension sentence is false (FU-3) and no test notices |

## Rulings

| ID | Severity | Ruling | Before this commit? | Reason |
| --- | --- | --- | --- | --- |
| SEC-checker-ui-fu-1 REPLICATION | LOW | **ACCEPTED** | Not blocking; do it in this pass. Deadline: first production deployment | Reproduced on 17.11 with `wal_level=logical`: the guard said safe, a direct SELECT was denied, and a logical slot returned the row. Needs an operator mistake and a second bug that runs SQL |
| SEC-checker-ui-fu-2 CREATE on `public` | LOW (from INFO) | **ACCEPTED** | Same as fu-1 | The report found no escalation. The judge found one, see below |
| SEC-checker-ui-fu-2 CREATEROLE | INFO | **ACCEPTED** | Same as fu-1 | No escalation shown, but the app never needs it and it is one more column in the same query |
| SEC-checker-ui-fu-2 ADMIN OPTION on `qr_web` (and CREATEDB) | INFO | **REJECTED** as a required fix | No | Real, but gives the login no data or privilege it does not already have |
| SEC-checker-ui-fu-3 case 1, extension sentence | INFO | **ACCEPTED** | **Yes, blocking (J-7)** | Reproduced: with a non-superuser owner, `gen_random_bytes` of `pgcrypto` belongs to `postgres` and `qr_web` can execute it. With a superuser owner it cannot |
| SEC-checker-ui-fu-3 case 2, global default grants | INFO | Wording **ACCEPTED** with case 1; code **DEFERRED** to G-13 | Wording only | Reproduced: after a global default grant, `anon` can read a later table. Nothing sets such a grant today |
| SEC-checker-ui-fu-4 grants, policies, `"$user"` | INFO | **DEFERRED** to G-13 | No | Reproduced: no problem reported. No migration does it, and J-4 did not ask for it |
| SEC-checker-ui-fu-4 `ALTER EXTENSION ... ADD TABLE` | INFO | **REJECTED** | No | Needs a migration author who deliberately hides a table. The lint guards against mistakes, not against its author |

### FU-2: the escalation the report did not find

`db/roles.sql` calls `format('...', r)` without a schema, as the migration owner. Reproduced on 17.11:
1. A `qr_web` member with CREATE on schema `public` passes the guard.
2. It creates `public.format(text, text)`. PostgreSQL prefers this exact match to `pg_catalog.format(text, VARIADIC "any")`.
3. The next `db:migrate` succeeds and runs the planted function as the owner. The login then had BYPASSRLS.

The owner was a superuser in this probe. With a weaker owner, the planted function still runs with that owner's rights. PostgreSQL 15 and later do not
give CREATE to `PUBLIC`, but a database upgraded from 14 or earlier can still have it. Severity LOW, as for J-1.

### Disagreements and deviations

- **fu-2:** Security: INFO, no escalation. Judge probe: escalation through `db:migrate`. **Ruling: LOW** for CREATE on `public`.
- **fu-3:** Build log: J-7 done. Security: the sentence is wrong. **Ruling: Security.** J-7 stays open.
- **Change request 14** (constant path in `migrate.ts`): **CONFIRMED.** No caller can skip it.
- **Change request 15** (older guard tests use real logins): **CONFIRMED.** The expected reason is unchanged and the guard is not weaker.
- **Change requests 16 and 17, `force-dynamic` on `/`:** **CONFIRMED.**
- **The sweep can exceed 8 days by up to 15 minutes:** accepted. The wording is the one the round-3 verdict ordered; legal review is under G-11.
- **Removed round-3 proofs:** confirmed. Their cases are in the normal suites.

## Instructions

Write each test first and see it fail.

### FU-3 / J-7 (blocking)
Files: README ("The function revoke covers..."), ADR 0003 §1 ("Scope of the function revoke" and "Later objects"), comment "J-7" in
`db/default-privileges.sql`. State these facts:
1. The revoke covers functions **owned by** the role that ran the file, in every schema. This includes extension functions only if that role
   owns them.
2. A trusted extension created by a non-superuser has functions owned by the bootstrap superuser. They stay executable by `PUBLIC`,
   `anon` and `qr_web` included. A migration that creates an extension must revoke and grant EXECUTE on them explicitly, or the
   extension must be created by a role that can.
3. The per-schema revokes for `anon`/`authenticated` do not undo a **global** default grant. The staging check on Supabase includes
   `SELECT * FROM pg_default_acl` and the owner of each extension's functions.

Also remove "This fails closed" as a general statement: it holds only for functions the migration owner owns.
- Docs test in `dod-docs.test.ts`: README, ADR and the SQL comment contain `trusted extension`; README and ADR contain `pg_default_acl`; none
  matches `/functions of every extension/`. After joining comment lines, the SQL file does not match `/functions of extensions this role creates/`.
- Behaviour test in `roles.int.test.ts`, so the sentence stays true: a non-superuser database owner runs 0001 plus a 0002 with
  `CREATE EXTENSION pgcrypto` and its own function. `qr_web` can execute `gen_random_bytes(integer)` and cannot execute the own function.
  For `roles.sql`, the owner needs CREATEROLE and ADMIN OPTION on `qr_web` and `qr_maintenance`, because the roles already exist.

### FU-1 and FU-2 (same pass recommended; latest before the first production deployment)
In `role-guard.ts`, with new reasons judged **after** `extra_membership`:
1. `replication`: `bool_or(rolreplication)` over `reachable`.
2. `createrole`: `bool_or(rolcreaterole)` over `reachable`.
3. `schema_create`: `has_schema_privilege(role, 'public', 'CREATE')` for `session_user` or `current_user`. This also catches a grant to `PUBLIC`.

In `db/roles.sql` and `db/default-privileges.sql`, write `pg_catalog.format(...)` in every `DO` block. The guard protects only the web login; this
protects the migration owner.
- Tests in `app-roles.int.test.ts`, real logins: REPLICATION; CREATEROLE; CREATE on `public` granted to the login; CREATE on `public` granted to `PUBLIC`
  (revoke it in `finally`). The plain member stays safe. Add the three fields to the existing exact-facts assertion.
- Test for the SQL files: plant `public.format(text, text)` that raises an exception, then run `migrate()`; it must succeed. It fails today.
- Add the reasons to the ADR table, the README sentence and `role-guard.test.ts`.

The judge prototyped the three guard rules: all four cases were refused, and the existing guard suite passed on 17.11 and 17.1. The
`pg_catalog.format` change was not prototyped.

### Re-review
Limited to this diff: the new tests, a full `npm run dod`, `npm run test:int` on 17.11, and a security-auditor check of `role-guard.ts` and both SQL
files if FU-1/FU-2 are included. If only FU-3 is done, the judge checks the text and tests; no new audit is needed.

## New gate

| Gate | Owner | Condition |
| --- | --- | --- |
| G-13 | builder | Before migration 0002 merges: `catalog-lint.ts` also reports (a) any table or column privilege held by PUBLIC, `anon` or `authenticated` on a non-extension relation, (b) any policy that applies to one of them, (c) a SECURITY DEFINER `search_path` that contains `"$user"`. Decide whether the default-privilege revokes for `anon`/`authenticated` are also issued without `IN SCHEMA`. Tests: the fu-3 case 2 and fu-4 probes, and an extension as a control. |

The judge's prototype query for (a) to (c) returned nothing on the current schema or for an extension, and caught all four probes. Add G-13 to ADR 0003
with the FU-3 changes.

## Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, build log and audit present | **exit 0** |
| 1 | lint, typecheck | pass |
| 1 | `npm test` | web 45 files / 637 tests (98.52 / 95.98 / 96.75 / 98.94); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, PostgreSQL 17.1 | 9 files / 96 tests (99.09 / 96.96 / 94.11 / 100) |
| 1 | The same suite on 17.11 (CI image by digest, throwaway container), no coverage | 9 files / 96 tests |
| 1 | `npm run e2e` | 28 passed |
| 2 | Go vet, race tests, coverage, e2e-seam check, OpenSSL cross-check | pass; 98.2% |
| 3 | `npm audit`, `govulncheck` | 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 450 files, 0 findings |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error` (348 committable files, `.reviews` excluded) | exit 0 |
| secrets | gitleaks history; `dod:committable` | no leaks; OK for 511 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | Docs | **not met**: FU-3 |

Adversarial unit suite: 13 failed, 81 passed, as the build log says. All 13 belong to G-4, G-6, G-12 or the rejected TE-r3-6.
`dod:committable` was run again after this file was written; the result is in the judge's hand-off report. Nothing was tested on Supabase.

## Only the user can decide

- **G-11** stays open: controller, legal basis, data-subject rights, legal review and the test message. Needed before any public deployment, not
  for this commit. No waiver is recorded.
