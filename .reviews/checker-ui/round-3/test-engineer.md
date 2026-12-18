# Test-engineer review: checker-ui, round 3 (2026-12-18)

Counts: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 4, INFO 2.

All round-2 fixes F-0 to F-12 are present. No share surface was reachable under production defaults.
New tests: `apps/web/tests/adversarial/round-3/` (45 tests: 26 pass, 19 are PROOFS that fail on purpose until fixed).

```
cd apps/web
npx vitest run --config tests/adversarial/vitest.config.ts tests/adversarial/round-3
DATABASE_URL=postgres://localhost:5432/postgres npx vitest run --config tests/adversarial/round-3/vitest.int.config.ts
```

## Gates run

| Gate | Result |
| --- | --- |
| lint, typecheck | exit 0 (with the new tests present) |
| `npm test` | web 43 files / 614 tests (98.52 / 95.23 / 96.75 / 98.94); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run test:int` | 8 files / 62 tests (98 / 93.93 / 93.75 / 100) |
| `npm run e2e` | 27 passed |
| go:vet, go:test, go:coverage, go:e2e-check, go:integration | exit 0; 98.2% (go:test partly from cache) |
| audit, govulncheck, semgrep, secrets | exit 0 |
| `npm run dod:committable` | exit 0 on the re-run. The first run exited 1 at step 6: 3 gitleaks hits in the red-team review's own output file (`round-3/red-team-poc/web/web-poc-output.txt`), written while I was testing and since cleaned. Run it again after all reviews finish. |

## Round-2 fixes: is each one done, and does a test fail without it?

I removed each fix in a scratch copy of the repo and re-ran its tests. "Caught" means at least one test failed.

| Fix | Result |
| --- | --- |
| F-0 | Done. `security-auditor.md` of round 2 no longer triggers gitleaks. |
| F-1(a) | Env default, lookup gate, route gate, both handler gates and the button: caught. Changing `check/[checkId]/page.tsx` to always pass `shareEnabled={true}` survives `npm test`; the e2e asserts the button is absent on :3101 (e2e was not mutated). |
| F-1(b) | Required, reserved-domain refusal and page rendering: caught. Gap: TE-checker-ui-r3-3. |
| F-1(c), F-10, F-11, F-12 | Read and covered by `dod-docs.test.ts`; not mutated. |
| F-2 | MEMBER, excess privileges and policy layer: caught. Gap: TE-checker-ui-r3-1. |
| F-3 | Read; `templates.test.ts` passes; not mutated. |
| F-4, F-6, F-7, F-8 | Caught. The global form of F-6 (plan change request 12) works: removing it fails the int test. |
| F-5 | Count check: caught. Gap: TE-checker-ui-r3-2. |
| F-9 | OG, PDF and `/g` page: caught. Gaps: TE-checker-ui-r3-5, -6. |

Share surfaces with `SHARE_LINKS` unset in production: the e2e creates a real token on the enabled server, gets 200 for the page and
the PNG, then requests the same URLs from a second server started from the same build. It gets 404 for both, 503 for the
POST, and no button. The flag is checked before the in-process PNG cache, and the route sends `no-store`, so a cached PNG is not served.

OG cache: distinct snapshots never share a render, a synchronous throw or rejection leaves no stuck entry, expired
snapshots are not stored, and the LRU bound holds with 50 concurrent renders. No finding.

Acceptance criteria (plan §8): every criterion has a test or a gate. I ran each `npm run dod` step separately, not as one command; all pass.

## Findings

### [LOW] Role guard still accepts three logins that can delete or drop checker-ui data
- ID: TE-checker-ui-r3-1
- Severity: LOW
- Location: apps/web/src/server/db/role-guard.ts:35-47
- Evidence: `checkSessionRole` returns `{ safe: true }` for each of these, on PostgreSQL 17.1:
  - (a) `GRANT qr_maintenance TO app WITH INHERIT FALSE`. `has_table_privilege` ignores non-inherited rights, but
    `SET LOCAL ROLE qr_maintenance; DELETE FROM check_snapshots WHERE id = $1` deleted 1 row.
  - (b) A superuser session whose current role is `qr_web`. The guard reads only `current_user`; `SET ROLE NONE` returned
    `is_superuser = on`. The test sets the role explicitly. The operator route would be `ALTER ROLE app SET role = 'qr_web'`,
    which the local 17.1 server does not apply at login; I could not test it on the CI version (17.11).
  - (c) A login that owns schema `public` (by default, the database owner through `pg_database_owner`).
    `DROP TABLE share_links` succeeded (rolled back) although the login does not own the table.
- Impact: the guard is meant to catch operator misconfiguration and misses these. An attacker also needs a way to run SQL, such as
  an injection, so this has the same reach as R2-ROLE (LOW). Case (a) is the remainder of the F-2 case; ADR 0003 §1 names
  "membership in `qr_maintenance`" as refused without this exception, and I found no doc that records the residual.
- Reproduce: `role-guard.int.test.ts` (a), (b), (c); the plain `qr_web` control passes.
- Fix: also refuse when `session_user <> current_user`, when `pg_has_role(session_user, 'qr_maintenance', 'MEMBER')`, or when
  `pg_has_role(session_user, <owner of schema public>, 'MEMBER')`. More generally, check excess privileges for every role the
  login is a MEMBER of. Otherwise record the residual in ADR 0003 §1.
- Confidence: high for (a) and (c); medium for the operator route in (b)

### [LOW] Migration lint passes SQL that breaks the rules it enforces
- ID: TE-checker-ui-r3-2
- Severity: LOW
- Location: apps/web/src/server/db/migration-lint.ts (`CREATE_TABLE`, `stripSqlComments`, `lintSql`, `securityDefinerProblems`); apps/web/src/server/db/migrations.test.ts:49-62
- Evidence: each of these returns no problem:
  - `ALTER TABLE t DISABLE ROW LEVEL SECURITY` or `DROP COLUMN expires_at` after a correct table
  - `SELECT * INTO copy FROM report_requests`, `CREATE FOREIGN TABLE`, `CREATE MATERIALIZED VIEW`
  - `SELECT 1 AS "a--b"; CREATE TABLE hidden (...)`, and `COMMENT ... IS $$paths like src/*$$; CREATE TABLE hidden (...)`:
    the comment stripper does not know quoted identifiers or dollar quotes, so it blanks the real table
  - `SECURITY DEFINER` with `SET search_path` only inside the function body
  - M-1(e) check (its expressions are copied into the proof): `ALTER TABLE report_requests ADD COLUMN email_address text`,
    `EMAIL text`, `"contactEmail" text`
- Impact: no current migration does this. The lint's header claims a new spelling "can never hide a table", and Scanner
  migrations will rely on it. The likeliest miss is a later `ALTER TABLE ... ADD COLUMN email_address`, which would store
  addresses against the "no table stores an email address" criterion.
- Reproduce: `migration-lint.test.ts` (11 proofs; controls pass)
- Fix: prefer checking the migrated database in the existing int suite: every relation in `public` has RLS on and a NOT NULL
  `expires_at`, no column name matches the email pattern, and every `prosecdef` function has `search_path` in `proconfig`.
  Keep the text lint for `-- retention:` headers, and handle dollar quotes and quoted identifiers there.
- Confidence: high

### [LOW] Landing page offers share links and the PDF while production disables both
- ID: TE-checker-ui-r3-4
- Severity: LOW
- Location: apps/web/src/app/page.tsx:19
- Evidence: with `SHARE_LINKS=disabled` the page still renders "If you create a share link or ask for the PDF report, a snapshot of the
  grade is kept for 30 days." Production allows only `MAIL_TRANSPORT=disabled`, so neither action exists.
- Impact: visitors are told about two features they cannot find. No data is exposed and no share action is reachable.
- Reproduce: `gates-and-cert.test.tsx`, "PROOF TE-checker-ui-r3-4"
- Fix: include that sentence only for enabled features (make the page dynamic, as `/privacy` is, so the flag is read at run time).
- Confidence: high

### [LOW] An ML-DSA certificate signed by a classical CA counts as quantum-safe
- ID: TE-checker-ui-r3-5
- Severity: LOW
- Location: packages/shared/src/checker-ui.ts (`certQuantumStatus`, `toSharedGrade`)
- Evidence: `grade-a-cert-mldsa.json` with `signatureAlgorithm: "SHA256-RSA"` gives `ogTextLines(g).cert === null`, so the image has no
  certificate caveat. The PDF and `/g` page use the same function. `SharedGrade` does not carry the signature algorithm.
- Impact: the certificate can be forged by whoever breaks the RSA issuer key, so the missing caveat is a false quantum-safe
  signal, the class F-9 was meant to close. Not HIGH: no publicly trusted ML-DSA certificates exist today (an untrusted chain
  grades F), the image says "Not a quantum-safety rating", and share links and the PDF are off in production.
- Reproduce: `gates-and-cert.test.tsx`, "PROOF TE-checker-ui-r3-5"
- Fix: treat a certificate as "safe" only if its key and its signature algorithm are both known PQ; otherwise show the caveat.
  Add a fixture for the mixed case.
- Confidence: high on behaviour, medium on near-term reachability

### [INFO] Subdomains of example.com, .net and .org are accepted as the privacy contact
- ID: TE-checker-ui-r3-3
- Severity: INFO
- Location: apps/web/src/lib/env.ts (`isPlaceholderMailDomain`)
- Evidence: `PRIVACY_CONTACT_EMAIL=p@mail.example.com` parses; `p@example.com` is refused. This matches the verdict's wording ("is
  `example.com`"), so it is a gap in the rule, not in the build. Empty values, uppercase, trailing dots, `.local`, `.internal`, IP
  literals, address lists and oversized values are refused; a punycode domain is accepted.
- Impact: a copied placeholder could go live as the takedown contact.
- Reproduce: `gates-and-cert.test.tsx`, "PROOF TE-checker-ui-r3-3"
- Fix: also refuse domains that end in `.example.com`, `.example.net` or `.example.org`.
- Confidence: high

### [INFO] The live result page has no "not determined" line for an unknown certificate key
- ID: TE-checker-ui-r3-6
- Severity: INFO
- Location: packages/shared/src/tls-grade.ts (`QUANTUM_VULNERABLE_KEYS.has(keyAlg)`); apps/web/src/components/check-result.tsx
- Evidence: `grade-a-cert-unknown.json` gives grade A and no `tls.cert.*` finding. F-9 added the line to OG, `/g` and PDF, which are all
  off in production; `/check/{id}` is the live page.
- Impact: small. The page shows "Certificate key: unknown" and the note "The grade does not mean the certificate is quantum-safe."
- Reproduce: `gates-and-cert.test.tsx`, "PROOF TE-checker-ui-r3-6"
- Fix: render `CERT_UNDETERMINED_EN` on `/check` when `certQuantumStatus` is "undetermined". The judge should confirm whether
  "page" in F-9 included `/check`.
- Confidence: high
