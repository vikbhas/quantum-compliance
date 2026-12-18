# Security audit: checker-ui, follow-up to round 3 (J-1 to J-7)

Date 2026-12-18. Tree: `feat/checker-ui`, uncommitted changes on `d185b1d`. Application code was not modified.
Database probes ran on PostgreSQL 17.11 (the CI image digest) in throwaway containers, now removed. They called the real
`migrate()`, `checkSessionRole()` and `catalogProblems()`.

**Counts: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 1, INFO 3.**

## Findings

### [LOW] The role guard accepts a login with the REPLICATION attribute, which can read rows past RLS and grants
- ID: SEC-checker-ui-fu-1
- Severity: LOW
- Location: `apps/web/src/server/db/role-guard.ts:62` (the `reachable` query reads only `rolsuper` and `rolbypassrls`)
- Evidence: on 17.11, a login that is a member of `qr_web` only, plus `ALTER ROLE ... REPLICATION`:
  - guard: `{"safe":true}`
  - direct `SELECT` on a table it has no grant on (RLS on, no policy): `permission denied for table sec_private`
  - `pg_logical_slot_get_changes(...)` in the same session, with `wal_level=logical`:
    `table public.sec_private: INSERT: x[text]:'not-readable-by-app'`
  - with the default `wal_level=replica`: `pg_create_physical_replication_slot('sec_phys', true)` succeeds and reserves WAL
- Impact: with `wal_level=logical`, SQL run as this login reads new changes to every table of the database, whatever the grants and
  policies say. With any `wal_level` that allows replication, an abandoned slot makes the server keep WAL until the disk is full. Like J-1, it
  needs an operator mistake plus a second bug that runs SQL; no such bug was found. This attribute was not in the J-1 instructions, so
  it is a gap in the rule, not a missed instruction.
- Reproduce: `CREATE ROLE x LOGIN REPLICATION; GRANT qr_web TO x;`, connect as `x`, run `checkSessionRole`.
- Fix: first add a failing case to `app-roles.int.test.ts` (login with REPLICATION). Then read `rolreplication` for every reachable
  role, as for BYPASSRLS, and refuse with a new reason `replication`, judged after the existing ones.
- Confidence: high

### [INFO] The guard does not judge CREATEROLE, or CREATE on schema public
- ID: SEC-checker-ui-fu-2
- Severity: INFO
- Location: `apps/web/src/server/db/role-guard.ts:60-84`
- Evidence: the guard returns `{"safe":true}` for a `qr_web` member with CREATEROLE, one holding `qr_web` WITH ADMIN OPTION, and one
  with `GRANT CREATE ON SCHEMA public`. The CREATEROLE login could create and drop a role.
- Impact: no escalation was found. On 17.11 the CREATEROLE login was denied `pg_execute_server_program`, `qr_maintenance` and
  `ALTER ROLE qr_web REPLICATION`. These logins are still more than "a plain member of `qr_web`", the rule stated in `deps.ts` and the ADR.
- Reproduce: create each login and run `checkSessionRole`.
- Fix: optional, together with fu-1: also refuse `rolcreaterole`, and `has_schema_privilege(session_user, 'public', 'CREATE')`.
- Confidence: high (behaviour), medium (no escalation exists)

### [INFO] Default-privilege coverage has two gaps that the documentation does not state
- ID: SEC-checker-ui-fu-3
- Severity: INFO
- Location: `db/default-privileges.sql:20-22` and `:31-32`; README "The function revoke covers..."; ADR 0003 §1 "Scope of the function revoke"
- Evidence:
  1. Trusted extension created by a non-superuser migration owner (`CREATE EXTENSION pgcrypto` in 0002): its functions are owned by the
     bootstrap superuser, so the revoke does not apply. `gen_salt`: owner `postgres`, EXECUTE for `qr_web` true, for `anon` true. The same
     migration run by the superuser gives `qr_web` false. The documentation says that extension functions are covered.
  2. If the migration owner has **global** default grants to `anon` (`ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO anon`), the
     per-schema revokes do nothing: `anon` held SELECT, INSERT, DELETE and MAINTAIN on the later table and view, and EXECUTE on the functions.
- Impact: none today. No migration creates an extension, and the Supabase defaults modelled by the tests use `IN SCHEMA public`, which is
  revoked correctly. Case 1 can mislead the author of a later migration on a host where the migration owner is not a superuser.
- Reproduce: run `migrate()` with such a 0002 as a non-superuser database owner; for case 2, set the global default first.
- Fix: correct the two sentences (functions of a trusted extension can belong to another role). Optionally also issue the revokes for
  `anon`/`authenticated` without `IN SCHEMA`. Include `SELECT * FROM pg_default_acl` in the staging check on Supabase.
- Confidence: high on PostgreSQL 17.11; Supabase not tested

### [INFO] The catalog lint does not check who can reach a table, and accepts a search_path with writable schemas
- ID: SEC-checker-ui-fu-4
- Severity: INFO
- Location: `apps/web/src/server/db/catalog-lint.ts:17-62`
- Evidence: `catalogProblems()` returns `[]` for each of these:
  - `CREATE POLICY x ON share_links USING (true); GRANT SELECT ON share_links TO anon`
  - a SECURITY DEFINER function with `SET search_path = "$user", public`
  - `CREATE TABLE leads(email text); ALTER EXTENSION pgcrypto ADD TABLE leads` (contrived)
- Impact: a later migration could open a table to `anon` with every lint rule green. `roles.int.test.ts` covers the 0001 tables, but not
  an explicit grant on a later one. The J-4 instructions did not ask for this, and no migration does it.
- Reproduce: run the statements in a rolled-back transaction and call `catalogProblems`.
- Fix: before migration 0002, also report any privilege held by PUBLIC, `anon` or `authenticated` on a non-extension relation, and any
  policy that applies to PUBLIC.
- Confidence: high

## Status of J-1 to J-7

| Fix | Correct? | What I checked |
| --- | --- | --- |
| J-1 | Yes, as instructed; fu-1 is a remaining gap | Refused in my probes: transitive membership through `qr_web`, membership with `INHERIT FALSE, SET FALSE`, `qr_web` as table owner, superuser with `session_authorization` set on the role. The setting is not applied at login, at role or database level. The suite covers NOINHERIT roles, BYPASSRLS, superuser, predefined roles, database and schema owner, and passes on 17.11. No false refusal: plain member, NOINHERIT member with default role `qr_web`, and `qr_web` itself as the login are all accepted |
| J-2 | Yes | Fresh and incremental, as superuser and as a non-superuser owner: `anon` and `authenticated` hold nothing on a later table, view, function, procedure or sequence. Explicit grants to `qr_web` work. A failing 0002 rolls back 0001 too. A second run applies nothing |
| J-3 | Yes | All five texts say 8 days, derived from `RETENTION` in the test; version `2026-12-v3`; retention unchanged. The sweep runs every 15 minutes, so a row can exceed 8 days by up to that interval (stated in the build log) |
| J-4 | Yes, as instructed; see fu-4 | The real schema is clean. Also caught: definer procedures, `ALTER FUNCTION ... RESET search_path`, a partition without RLS, a quoted upper-case column |
| J-5 | Yes | One part per flag, read per request; the unit test covers all four combinations |
| J-6 | Yes | Subdomains (any case) and `.alt` refused; `myexample.com`, `notexample.org` and `example.com.eu` accepted |
| J-7 | Yes, except the extension sentence in fu-3 | G-11 and G-12 match the verdict |

- **Production defaults:** `parseEnv` with production values and neither flag set gives `SHARE_LINKS=disabled` and `MAIL_TRANSPORT=disabled`;
  `memory` and `outbox` are refused.
- **Legal text and waivers:** none invented. The `/privacy` change is the single number 7 to 8. The ADR leaves the G-11 text to the user and says
  that no waiver is recorded.
- **Removed round-3 proofs:** the role-guard and migration-lint cases exist in the normal suites.

## Tools

| Command | Result |
| --- | --- |
| semgrep (`owasp-top-ten`, `secrets`, `typescript`, `golang`; untracked files included, `.reviews` excluded) | 0 findings, 185 rules, 1194 files |
| `npm audit --audit-level=moderate` | 0 vulnerabilities |
| `govulncheck ./...` | none found |
| `gitleaks detect` (history) and `gitleaks dir` on a copy of all committable files | no leaks |
| `npm run test:int` suite on 17.11, without coverage | 9 files, 96 tests passed |
| Unit tests in `src/app`, `src/lib`, `src/server/{db,checker-ui,mail}` | 30 files, 490 tests passed |

## Not verified

- Behaviour on a real Supabase project: default privileges, extension ownership, `wal_level`, pooler logins.
- `npm run e2e`, the Go tests and the full `npm run dod` were not re-run; those results come only from the build log.
- Reading data over the replication protocol (base backup) was not tried; fu-1 is proven through SQL functions only.
- The guard runs once per process, so a grant made after startup is not noticed until a restart (existing design, not tested).
- That each new test failed before its fix; only the final state was run.
