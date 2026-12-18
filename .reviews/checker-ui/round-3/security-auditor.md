# Security audit: checker-ui, round 3 (security-auditor, 2026-12-18)

Scope: branch `feat/checker-ui`, uncommitted tree, read against the plan (change requests 12 and 13), ADR 0003,
`docs/decisions/checker-ui.md`, the round-2 verdict and the round-3 build log. No application code was changed.

**Open findings: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 3, INFO 2.** None is reachable by an anonymous visitor in the current
production defaults (mail disabled, `SHARE_LINKS` disabled).

## Scanner results

| Tool | Result |
| --- | --- |
| `scripts/semgrep.sh` (owasp-top-ten, secrets, typescript, golang; tracked + untracked) | exit 0, 332 rules on 425 files, 0 findings |
| `npm audit --audit-level=moderate` | exit 0, 0 vulnerabilities |
| `govulncheck ./...` (workers/tls) | exit 0, no vulnerabilities found |
| `gitleaks detect` (git history, 4 commits) | exit 0, no leaks |
| `gitleaks dir` over `.reviews` | exit 0, no leaks |
| `npm run dod:committable` script (includes Go and unit tests, gitleaks on the copy) | exit 0, 486 committable files |

These ran on 2026-12-17, before this report existed; gitleaks was run again over `.reviews` after writing it.
Not re-run by this audit: `npm run test:int` and `npm run e2e` (results in the build log are the builder's).

The database findings were reproduced in a disposable PostgreSQL 17.1 cluster, using the repository's own
`migrate()`, `db/roles.sql` and `checkSessionRole()`. No Supabase project was available, so statements about
Supabase ownership are marked as unverified.

## Findings

### [LOW] Default-privilege protection does not cover later migrations on a fresh database
- ID: SEC-checker-ui-r3-1
- Severity: LOW
- Location: apps/web/src/server/db/migrate.ts (`migrate()`: all migration files, then `rolesFile`); db/roles.sql:26,36-54
- Evidence: `migrate()` applies every pending migration first and `roles.sql` last. `ALTER DEFAULT PRIVILEGES` affects only
  objects created afterwards, and the explicit REVOKE names only the four existing tables. With a probe migration 0002
  (one table, one `SECURITY DEFINER` function with a pinned `search_path`) and Supabase-style default grants:

  | Path | anon SELECT / DELETE on new table | anon EXECUTE | qr_web EXECUTE |
  | --- | --- | --- | --- |
  | fresh database: 0001 + 0002 in one run | true / true | true | true |
  | incremental: 0001 + roles.sql, then 0002 | false / false | false | false |

  `roles.int.test.ts` (L-8 and F-6) tests only the incremental path, so it passes.
- Impact: the L-8 and F-6 guarantee ("tables and functions created by later migrations are never exposed") is false for every
  newly built environment. Production has never been deployed, so its first run can be exactly this case once Scanner
  migrations exist. A later `SECURITY DEFINER` function would be callable by `anon` through PostgREST. For tables, the
  migration lint requires RLS, which still hides rows when no policy exists (the probe table had no RLS). Nothing is
  exposed today: migration 0001 has no functions and its tables are revoked by name.
- Reproduce: create a database with default grants to `anon`, run `migrate()` with 0001 plus a 0002 that creates a function,
  then check `has_function_privilege('anon', ..., 'EXECUTE')`.
- Fix: add the failing int test for the fresh path first. Then set the default privileges before any migration runs in the
  same transaction (for example a `db/default-privileges.sql` applied ahead of the files) and keep grants and policies in
  `roles.sql`. Do not use a blanket revoke on all functions in `public`: it could break extension functions.
- Confidence: high

### [LOW] Startup role guard accepts NOINHERIT membership in a DELETE or BYPASSRLS role
- ID: SEC-checker-ui-r3-2
- Severity: LOW
- Location: apps/web/src/server/db/role-guard.ts (`sessionRoleFacts`: `has_table_privilege(current_user, ...)`, `r.rolbypassrls`)
- Evidence: F-2 made the owner check use `MEMBER`, but the other checks see only privileges that are active without
  `SET ROLE`. Logins that are members of `qr_web` plus one role granted `WITH INHERIT FALSE, SET TRUE`:

  | Extra role | Guard verdict | After `SET ROLE` |
  | --- | --- | --- |
  | none (control) | safe | not applicable |
  | `qr_maintenance` | **safe** | `DELETE FROM check_snapshots` deleted 1 row (rolled back) |
  | a NOLOGIN role with BYPASSRLS | **safe** | effective role has `rolbypassrls = true` |

  `app-roles.int.test.ts:169` covers only an inheriting `qr_maintenance` member; the NOINHERIT test (line 182) covers only the owner.
- Impact: this misconfiguration starts without the refusal that the README and ADR promise. Using it needs a second bug that runs
  arbitrary SQL as the web role; none was found (all app SQL is constant and parameterised). Same class and severity as R2-ROLE.
- Reproduce: grant as above, then call `checkSessionRole()` as that login; it returns `{ safe: true }`.
- Fix: evaluate every role the session can become: over `pg_roles r` where `pg_has_role(current_user, r.oid, 'MEMBER')`, refuse if
  any is superuser, has BYPASSRLS, or holds an excess privilege on a checker-ui table. Add both cases to `app-roles.int.test.ts`.
- Confidence: high

### [LOW] Email and gate notice say "up to 7 days", but the pseudonymous code can be kept for 8
- ID: SEC-checker-ui-r3-3
- Severity: LOW
- Location: apps/web/src/server/mail/templates.ts (EN and DE bodies); apps/web/src/lib/consent-copy.ts (`notice`);
  apps/web/src/app/privacy/page.tsx ("PDF report by email" paragraph); apps/web/src/server/checker-ui/retention-policy.ts
- Evidence: all three texts say the code derived from the address is kept "for up to 7 days". `report_requests.recipient_key` is
  that code. A link can be confirmed up to 24 h after sending (`confirmLinkValidMs`), and confirmation sets `expires_at` to
  confirmation + 7 days (`confirmedRequestMs`). Computed maximum: 192 h = 8 days after the request, plus up to 15 minutes
  until the next sweep. The `/privacy` retention table ("7 days after confirmation") is correct, so the page
  contradicts its own paragraph.
- Impact: a false retention statement in the GDPR notice and in the email a third party receives. Not reachable in production while mail is
  disabled, except the `/privacy` paragraph, which is public.
- Reproduce: confirm a request 23 h 59 min after creation and read `expires_at - created_at`.
- Fix: either state the real limit in all three places (EN and DE, with a new `CONSENT_TEXT_VERSION`), or set the confirmed expiry to
  `created_at + 7 days`. Add a test that derives the maximum from `RETENTION` and compares it with the copy.
- Confidence: high

### [INFO] The global function revoke also affects extensions and other schemas; this is not documented
- ID: SEC-checker-ui-r3-4
- Severity: INFO
- Location: db/roles.sql:54; README.md:169-174; docs/adr/0003-checker-ui.md:38-41
- Evidence: after `roles.sql`, `pg_default_acl` holds one database-wide entry for the migration role (namespace 0, functions,
  owner-only). The same role then ran `CREATE EXTENSION pgcrypto` and created a function in another schema: `qr_web` had
  EXECUTE on neither. Existing functions and objects created by other roles are not changed.
- Impact: it fails closed, so it is an availability and surprise risk, not an exposure. A later extension, or a helper function used in an RLS
  policy, gives "permission denied" until EXECUTE is granted. On Supabase, objects owned by platform roles should be
  unaffected, because the entry applies only to the role that ran the file; whether an extension enabled by the
  migration role is owned by that role or a platform role there is **unverified**.
- Reproduce: run `roles.sql`, create an extension as the same role, check `has_function_privilege('qr_web', ...)`.
- Fix: keep the statement. Document that it covers all schemas and extensions for that role, that later functions need explicit
  grants, and how to undo it (`ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC`). Check it once on a Supabase staging project.
- Confidence: high for PostgreSQL 17.1, low for Supabase extension ownership

### [INFO] Subdomains of the reserved example domains are accepted as the privacy contact
- ID: SEC-checker-ui-r3-5
- Severity: INFO
- Location: apps/web/src/lib/env.ts (`isPlaceholderMailDomain`)
- Evidence: `parseEnv` refused addresses at `example.com`, `x.invalid`, `corp.local` and `corp.internal`, but accepted
  `foo.example.com` and `mail.example.org`. The second-level domains are compared by equality, the TLDs by suffix.
- Impact: an operator could deploy with an undeliverable takedown contact. An unlikely typo; no attacker influence.
- Reproduce: `parseEnv({ PRIVACY_CONTACT_EMAIL: "p@foo.example.com" })` succeeds.
- Fix: also refuse domains that end in `.example.com`, `.example.net` or `.example.org`; add the cases to `env.test.ts`.
- Confidence: high

## Requested focus areas

- **Plan change request 12:** the builder is right. A per-schema revoke cannot remove the built-in PUBLIC EXECUTE, and the global form works for
  later functions made by the same role. Accept it, with r3-1 (ordering) and r3-4 (documentation).
- **Split RLS policies:** correct. `qr_web` has SELECT, INSERT and UPDATE policies and none for DELETE; the old `qr_web_all` policy is dropped.
  `qr_maintenance_all` is still FOR ALL, but that role is granted only SELECT and DELETE.
- **SHARE_LINKS:** defaults to `disabled` in production. Creation returns 503, and the page and OG lookups return not-found before any DB or Redis
  work; the handlers check the flag again. An empty value fails validation instead of enabling the feature.
- **PRIVACY_CONTACT_EMAIL:** required in production, rendered as a React text node. Gap: r3-5 only.
- **Email copy:** the round-2 errors are gone and no user-supplied text enters the email. Remaining mismatch: r3-3.
- **F-0:** the edited table holds only placeholders, and gitleaks is clean over `.reviews`, git history and the committable copy. The
  allowlist is still one anchored public group name. `.reviews/` is committable, so this gate must stay.

## Also reviewed, no finding

- **Access control:** no accounts exist. `checkId`, share and confirm tokens are the capabilities; share and confirm tokens are stored as hashes and
  misses are uniform. Every new POST checks the exact `Origin`, requires JSON, caps the body at 2 KiB and is rate-limited.
- **Injection and SSRF:** SQL is parameterised; the share page and OG image use text nodes; the OG font is local; no new outbound path.
- **Concurrency:** download counting is one atomic UPDATE; the share cap takes a row lock; the send ledger is one Lua script.
- **Headers and logs:** nonce CSP on pages, `no-store`, `noindex` and `no-referrer` on `/g` and `/report`; email, token, IP and URL keys are dropped from logs.
- **Not applicable to this feature:** GitHub App, repository sandbox and Stripe.
- **Deferred items** G-1 to G-10 remain open as ruled in round 2 and are not counted again.
