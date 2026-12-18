# checker-ui — build log, round 2 (fixes from review round 1)

Scope: only the fixes accepted in `.reviews/checker-ui/round-1/verdict.md` (M-1..M-4, L-1..L-8, D-1, D-2).
Deferred items (G-1..G-7, TE-6, TE-7 status code, TE-11, RED-3/SEC-4, RED-6 timing) were not implemented; they are
recorded in ADR 0003 §6/§7. No cryptographic primitive was implemented or changed (Node `crypto.createHmac` /
`createHash` / `randomBytes` only). Branch `feat/checker-ui`, uncommitted.

## Fix -> change -> proving test

| Fix | Change | Test(s) |
| --- | --- | --- |
| M-1 (a) | Marketing checkbox and copy removed (`report-gate.tsx`, `consent-copy.ts`); `marketingConsent` removed from `ReportRequestSchema` (strict → 400) | `packages/shared/src/checker-ui.test.ts`; `handlers.test.ts` (body with marketingConsent → 400); `consent-copy.test.ts`; e2e `report-gate.spec.ts` "flow 4 (plan change request 9)" |
| M-1 (b) | `email_leads`, `lead-store.ts`, lead branch, `X-QR-Unsubscribe-Url`, `/api/v1/leads/unsubscribe`, `/unsubscribe`, `unsubscribe-button.tsx`, lead grants/policies deleted; 0001 edited in place; `qr_web` DELETE on no table | `roles.int.test.ts` "DELETE on no table (M-1(b))"; `app-roles.int.test.ts` "M-1(b): qr_web cannot run the sweep"; `migrations.test.ts` (no DELETE grant for qr_web); e2e flow 4 (old routes 404) |
| M-1 (c) | Email template unchanged | `templates.test.ts` "M-1(c): the en/de confirmation email has no marketing wording…" |
| M-1 (d) | `CONSENT_TEXT_VERSION = "2026-12-v2"` | `checker-ui.test.ts`, `consent-copy.test.ts`, e2e uses v2 |
| M-1 (e) | `report_requests` has no `email`; stores `recipient_key` (64-hex HMAC, CHECK); notice EN/DE, `/privacy`, README, ADR updated | `stores.int.test.ts` "M-1(e) / DA-5: after request and confirm through the real handlers, no table holds the address"; `migrations.test.ts` (lint: no email/marketing/lead columns); e2e flow 4 (`dumpAllTables`) |
| M-1 (f) | Acceptance criterion and e2e flow 4 replaced; plan change request 9 | e2e flow 4; `dod-docs.test.ts` (CR 9 present) |
| M-2 | P-RCPT: `recipientKey` = HMAC(canonical) (`rate-limit.ts`), sliding 7-day sorted sets + global ceiling in one Lua reserve script, release on any failure (`recipient-ledger.ts`), first confirmation frees the slot, row insert + send in one transaction (`report-request.ts`), `sent` copy EN/DE | `recipient-policy.test.ts`: RT-1, TE-checker-ui-2 (+control), TE-checker-ui-1, RT-2, TE-checker-ui-3 (global cap, transport failure, orphan row, DB failure release, failed release logged), RT-6, 10-parallel concurrency → 2 sends, DA-checker-ui-2, backstop (7th dropped), RED-checker-ui-5 residual, first-confirmation-only, ledger failure at confirm; `ledger-contract.ts` run on memory (`store-contract.test.ts`) and Redis (`ledger.int.test.ts`); `recipient-ledger.test.ts`; `store-contract.ts` "create: the row is committed only if the send succeeds (TE-3)"; `app-roles.int.test.ts` "a failed send rolls the insert back without any DELETE privilege (TE-3)"; e2e flow 5 (wall-clock independent, `+tag` shares the budget, confirm frees a slot) |
| M-3 | `lib/database-url.ts` (`pg-connection-string` 2.14.1 parse; allowlist, no duplicates, verify-full off loopback, every NODE_ENV) used by `env.ts` and `loadMaintenanceEnv` | `database-url.test.ts` (4 TE PROOF URLs, 2 SEC URLs, remote without sslmode under unset/development/test, loopback accepted, verify-full ± sslrootcert); `env.test.ts` (`sslmode=require` now rejected) |
| M-4 | `QUANTUM_VULNERABLE_KEYS` exported from `tls-grade.ts`; `SharedGrade.certQuantumVulnerable` (+ refine); caveat line on OG, share page, PDF EN/DE; OG "Not a quantum-safety rating" | `render.test.ts` grade-a golden EN/DE (`pdf-golden-a.*.txt`) + negative (ML-DSA / null); `share-image.test.tsx` element-tree text tests (+ negative); `checker-ui.test.ts` (M-4); e2e `share.spec.ts` "M-4 (DA-1)…shows the certificate caveat" |
| L-1 | PDF `hardBreak` in `wrap`; OG host font by length + break-all, padding 72 | `src/server/report-pdf/pdf-layout.test.ts`, `src/server/og/og-layout.test.tsx` (moved from tests/adversarial; 253-char host, bottom padding), `share-image.test.tsx` |
| L-2 | Non-vacuous D-7, non-ASCII/IDN/IP email, JS confirm page, flow 1 from `/` moved to `apps/web/e2e`; `app-roles.int.test.ts` moved to `src/server/checker-ui`; "9 polls" → 10 requests in `docs/decisions/tls-checker.md` | e2e `landing.spec.ts` "L-2 … flow 1 from the landing page", "L-2 (TE-checker-ui-8) D-7 non-vacuous" (exactly 10 requests); `report-gate.spec.ts` "L-2 … non-ASCII / IDN / IP-literal", "L-2 … D3 JS-executing browser"; `npm run test:int` runs app-roles |
| L-3 | OG font read once (cached promise, retry on failure); LRU PNG cache (100, never past `expires_at`) | `share-image.test.tsx` (font once, second render no readFile/no re-render, expiry, LRU eviction, failed read retried) |
| L-4 | README runbook "domain-owner takedown"; contact placeholder on `/privacy` | e2e `landing.spec.ts` (L-4 comment: `privacy-contact` text) |
| L-5 | `server/db/role-guard.ts`; production `getCheckerUiDeps()` refuses (503 busy + `checker_ui_refused`) for superuser/BYPASSRLS/owner; e2e app logs in as `qr_e2e_web` | `role-guard.test.ts` (unit); `app-roles.int.test.ts` "L-5 … qr_web is safe", "migration owner refused", "non-superuser inheriting the owner refused"; whole e2e suite runs under the guard |
| L-6 | `scripts/semgrep.sh` scans `git ls-files --cached --others --exclude-standard` minus `.semgrepignore`; `roles.int.test.ts` parse error fixed (`as(` helper renamed `runAs(`: `as` is a TS keyword for semgrep's parser) | `dod-docs.test.ts` "L-6 …"; semgrep now reports 390 targets incl. untracked files, verbose run shows no partially analysed file |
| L-7 | `parseMaintenanceEnv` / `loadMaintenanceEnv` (DATABASE_URL with M-3 rule, REDIS_URL with rediss rule) in `db/migrate-main.ts` and `retention/main.ts` | `env.test.ts` (L-7: starts without TLS_WORKER_TOKEN / RATE_LIMIT_HMAC_KEY, rejects bad URLs) |
| L-8 | `db/roles.sql`: `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon/authenticated` (guarded) | `roles.int.test.ts` "L-8 (SEC-checker-ui-9): a table created after roles.sql is not granted"; `migrations.test.ts` (every table RLS + in revoke list + default-privilege revoke present) |
| D-1 | ADR 0003: pdf-lib maintenance risk, 7-day confirmed validity (plan S2 aligned), `/g` 200 status, per-client UTC-day bucket, P-RCPT, M-1, CR 9 | `dod-docs.test.ts` "D-1 …" |
| D-2 | ADR 0003 §7 "Preconditions for enabling MAIL_TRANSPORT in production" (G-1..G-6); plan CR 9 says the email-provider plan must link to it (that plan does not exist yet) | `dod-docs.test.ts` "D-2 …" |

Proof tests from round 1: moved into normal suites as above. `apps/web/tests/adversarial/` now keeps only tests that are
not in the normal suite: TE-6 punycode TLD proof (deferred G-6) and TE-11 logger denylist (deferred G-4) — these 11
still fail by design —, boundary-input tests (pass), and the TE-7 `/g` 429 e2e proof (INFO, deferred). The
`.reviews/checker-ui/round-1/red-team-poc/` files were left untouched; RT-1, RT-2, RT-6 live in `recipient-policy.test.ts`.

Other changes: plan change requests 9-11; README (P-RCPT, DATABASE_URL rule, role guard, retention, runbooks, e2e
role); CHANGELOG; `.env.example`; CI (`web` job gets a Redis service for the ledger int test; e2e notes);
`.gitleaks.toml` (default rules + anchored allowlist for the public TLS group name `X25519MLKEM768`, a
`generic-api-key` false positive in the new grade-A PDF golden; a path-scoped AND allowlist was tried first but
gitleaks 8.30.1 then suppressed other values in the same file, so the value-only, anchored form is used — for the
judge to confirm as a false positive).

## Definition of Done (run 2026-12-17, local macOS, Postgres 17 + Redis 7.2 on loopback)

| Gate | Result |
| --- | --- |
| `npm run lint` | exit 0, 0 warnings |
| `npm run typecheck` | exit 0 (web + shared) |
| `npm test` | web: 34 files, 488 tests passed; coverage stmts 98.14 / branch 95.01 / funcs 96.47 / lines 98.77. shared: 9 files, 308 passed; 99.47 / 99.23 / 100 / 100 |
| `npm run test:int` (DATABASE_URL superuser, Redis loopback) | 6 files, 44 tests passed; coverage 97.93 / 93.1 / 93.75 / 100 |
| `npm run e2e` | 26 passed (0 failed, 0 flaky) |
| `go test ./... -race` (workers/tls) | all 6 packages ok; `go:vet` ok; `go:coverage` 98.2% (threshold 90); `go:e2e-check` ok; `go:integration` "OK: OpenSSL cross-check ran without skips" |
| `npm audit --audit-level=high` | found 0 vulnerabilities |
| `govulncheck ./...` | No vulnerabilities found |
| `npm run semgrep` (owasp-top-ten, secrets, typescript, golang, `--error`, tracked + untracked) | 332 rules on 390 files: 0 findings |
| `npm run secrets` (gitleaks git) | 4 commits scanned, no leaks found |
| `npm run dod:committable` | OK for 451 committable files (gitleaks dir: no leaks) |

Local setup needed once (documented in README): the e2e database was recreated (round-1 0001 schema was applied
there) and `qr_e2e_web` created as a superuser (`CREATE ROLE qr_e2e_web LOGIN; GRANT qr_web TO qr_e2e_web`).
