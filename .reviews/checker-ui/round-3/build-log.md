# checker-ui: build log, round 3 (fixes from review round 2)

Scope: only the fixes accepted in `.reviews/checker-ui/round-2/verdict.md` (F-0 to F-12). Deferred items (G-1..G-10,
DA-r2-2 → G-9, R2-TXSEND → G-8, RED-r2-2 → G-3, SEC-r2-4 → G-4, TE-r2-7 → G-1, CODEOWNERS) were not implemented; they
appear only as ADR text where the verdict says so. **SHARE_LINKS was not waived or enabled and no waiver was recorded**:
production default is `disabled`; enabling it is the owner's decision (ADR 0003 §6, docs/decisions/checker-ui.md).
No cryptographic primitive was implemented or changed. Branch `feat/checker-ui`, uncommitted. Test first: every new
test was run and seen failing before the change (F-11 and F-12 tests are guards on config that already held/was
pinned first; see notes).

## Fix -> change -> proving test

| Fix | Change | Test(s) |
| --- | --- | --- |
| F-0 (JUDGE-r2-1) | `.reviews/checker-ui/round-2/security-auditor.md` corpus table: the 4 synthetic secret-like values replaced by placeholders (`"<32 random alphanumerics>"`, `"<random alphanumeric token>"`, `"X25519MLKEM768<18 random alphanumerics>"`, `"<the group name in lower case>"`); table meaning kept. No allowlist for `.reviews/`, no `gitleaks:allow` | `gitleaks dir -c .gitleaks.toml .reviews` → no leaks; `npm run dod:committable` → OK (485 files) |
| F-1(a) | `env.ts`: `SHARE_LINKS` zod enum, default `disabled` in production / `enabled` otherwise. `handlers.ts`: `CheckerUiDeps.shareLinks`; `handleCreateShare` → 503 `share_disabled`, `loadSharedGrade` → `not_found` before any limiter/store call. `shares/route.ts` and `g/[token]/lookup.ts` check `shareLinksEnabled()` before wiring deps (so OG + page 404). New `components/result-actions.tsx` (button only when enabled); `check/[checkId]/page.tsx` passes the flag | `env.test.ts` "F-1(a) …" (2); `handlers.test.ts` "F-1 … SHARE_LINKS=disabled" (2); `app/api/v1/shares/route.test.ts`; `app/g/[token]/share-disabled.test.tsx` (lookup, page 404, OG 404, control); `components/result-actions.test.tsx`; e2e `share.spec.ts` "F-1 (DA-checker-ui-r2-1): SHARE_LINKS unset in production = disabled …" against the :3101 server (production defaults; main stack sets `SHARE_LINKS=enabled`) |
| F-1(b) | `env.ts`: `PRIVACY_CONTACT_EMAIL` = `EmailSchema`, required in production, refused (every NODE_ENV) for `.invalid/.example/.test/.localhost` (is or ends in) and `example.com/.net/.org`. `/privacy` renders it (`force-dynamic`, runtime env), placeholder removed | `env.test.ts` "F-1(b) …" (required, EmailSchema, 9 refused domains, near-miss accepted); `app/privacy/page.test.tsx`; e2e `landing.spec.ts` reads `privacy-contact-email` = `privacy@e2e-fixture.eu` |
| F-1(c) | ADR 0003 §6 "Preconditions for `SHARE_LINKS=enabled` in production" (G-7, G-9, G-10; no waiver recorded); README env table + share/privacy bullets; `.env.example` | `dod-docs.test.ts` "F-1(c) …" |
| F-2 (R2-ROLE) | `role-guard.ts`: `pg_has_role(..., 'MEMBER')`; new `excessPrivileges` (DELETE/TRUNCATE/REFERENCES/TRIGGER via `has_table_privilege`, all checker-ui tables) → reason `excess_privilege`. `roles.sql`: `qr_web_all` dropped; `qr_web_select` / `qr_web_insert` / `qr_web_update` per table | `role-guard.test.ts` (unit); `app-roles.int.test.ts` "F-2 (R2-ROLE)": control plain LOGIN member safe; RED-r2-1 (a)/TE-r2-4 (b) pg_write_all_data refused; policy layer: pg_write_all_data member deletes 0 rows; RED-r2-1 (b) qr_maintenance member refused; direct TRUNCATE/REFERENCES/TRIGGER/DELETE refused; RED-r2-1 (c)/TE-r2-4 (a) NOINHERIT owner (SET ROLE shown working) refused; inheriting owner control. e2e (`qr_e2e_web`) passes the guard |
| F-3 | `templates.ts` EN/DE: removed "48 hours"/"not email you again"/"nicht erneut"; now states the address is not stored and a pseudonymous code is kept up to 7 days; no numeric promise; "ignore this email" kept. `/privacy` already matched | `templates.test.ts` "F-3 …" (3 tests + M-1(c) narrowed to marketing wording) |
| F-4 | `copy.ts` `noReasons` EN "Nothing on this connection lowered the grade." / DE "Auf dieser Verbindung hat nichts die Note gesenkt."; goldens `pdf-golden-a.{en,de}.txt` updated | `render.test.ts` "F-4 …" (4 fixtures × RSA/ECDSA/Ed25519 × EN/DE, none says "No issues"/"keine Mängel") + golden tests |
| F-5 | New `server/db/migration-lint.ts` (comment stripping, count regex from the verdict, widened parser, fail on count mismatch, RLS check, SECURITY DEFINER without `SET search_path`); `migrations.test.ts` uses it on all migrations and roles.sql | `migrations.test.ts` "F-5 …": the 8 TE cases moved (each parsed AND linted), GLOBAL/LOCAL TEMP, unparseable forms fail, comments ignored, malformed input fails closed, SECURITY DEFINER cases |
| F-6 | `roles.sql`: per-schema REVOKE ALL ON FUNCTIONS/SEQUENCES from anon/authenticated (guarded); **global** `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`. README: migrations must run as the role that ran roles.sql. **Deviation (plan change request 12):** the verdict's per-schema `IN SCHEMA public ... FROM PUBLIC` was applied first and the test still failed (PostgreSQL cannot revoke a global default per schema), so the global form is used | `roles.int.test.ts` "F-6 …" (function + sequence created after roles.sql: not executable/usable by qr_web, qr_maintenance, anon, authenticated; ACL has no PUBLIC EXECUTE) |
| F-7 | `deps.ts`: `db.end()` when `checkSessionRole` throws | `src/server/checker-ui/deps-refusal.test.ts` (moved from tests/adversarial/round-2; now in `npm test`) |
| F-8 | `OgPngCache`: in-flight promise map, deleted on settle; rejection not cached | `share-image.test.tsx` "F-8 …" (20 concurrent → 1 render; rejection shared then re-rendered; expiry cases moved from og-cache.test.ts) |
| F-9 | `packages/shared`: `PQ_CERT_KEYS`, `certQuantumStatus()` (vulnerable/safe/undetermined), `CERT_UNDETERMINED_EN`; OG, `/g` page and PDF (EN/DE "Zertifikat: Quantensicherheit nicht bestimmt") show it for `unknown` and unobserved keys. Fixtures `grade-a-cert-unknown.json` (positive), `grade-a-cert-mldsa.json` (negative) | `checker-ui.test.ts` "F-9 …"; `render.test.ts` "F-9 … positive/negative" (EN/DE); `share-image.test.tsx` "F-9 … positive" + ML-DSA negative; `app/g/[token]/page.test.tsx` |
| F-10 | ADR §4 global key 1 day; "Confirm and unsubscribe" → "Confirm"; README retention 1 day; `/unsubscribe` header rule removed from `next.config.ts`; `env.ts` and `pool.ts` comments fixed; ADR + README "Redis >= 7.0, single shard (no cluster)" | `dod-docs.test.ts` "F-10 …"; `ledger-redis.int.test.ts` (moved) asserts the real TTL is 1 day |
| F-11 | `ci.yml`: `redis:7.4-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` in both jobs (index digest read from Docker Hub on 2026-12-17) | `dod-docs.test.ts` "F-11 …" (every redis/postgres service image digest-pinned). Note: the pin was applied before this test was written, so it was not seen failing |
| F-12 | none (config already conforms) | `dod-docs.test.ts` "F-12 …" (each `regexes` entry is `^<literal>$`, literal in `PQ_KEX_GROUPS`; no paths/stopwords/commits allowlist) |
| Docs | ADR 0003: §1 (F-2/F-6/F-7), §4, §5 (F-4/F-9), §6 share-launch section, §7 G-8 + G-1/G-3/G-4 amended; README; CHANGELOG; `.env.example`; plan change requests 12-13 | `dod-docs.test.ts` "ADR 0003 §7 has G-8 …" |

## Proof tests

`apps/web/tests/adversarial/round-2/` now holds only `report-store.int.test.ts` (TE-r2-1 pool-starvation PROOF,
deferred to G-8; still fails by design) and its vitest config. Moved into normal suites: `deps-refusal` → `src/server/checker-ui/`,
`og-cache` → `share-image.test.tsx`, `migration-lint` → `migrations.test.ts`, `role-guard.int` → `app-roles.int.test.ts`,
`database-url-fuzz` → `src/lib/`, `og-wide-host` → `src/server/og/`, `pdf-page-fit` → `src/server/report-pdf/`,
`ledger-redis.int` → `src/server/checker-ui/` (ADR TTL case now asserts 1 day), the confirm race → new
`src/server/checker-ui/report-confirm-race.int.test.ts`. The og-cache "LRU thrash" INFO observation (not an accepted
fix) was dropped. Round-1 adversarial suite: 11 deferred proofs still fail by design (G-6, G-4).
Red-team int PoC (`red-team-poc/int`): RT2-8 "observed today" pins now fail because the guard refuses
(`excess_privilege`, `table_owner`, deleted 0); the qr_maintenance case errors on a seed-row duplicate (the previous
case's row is no longer deletable), its scenario is covered by `app-roles.int.test.ts`.

## Definition of Done (2026-12-17, macOS, Postgres 17.1 + Redis on loopback; `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` exit 0)

| Gate | Result |
| --- | --- |
| `npm run lint` | exit 0, 0 warnings |
| `npm run typecheck` | exit 0 (web + shared) |
| `npm test` | web 43 files / 614 tests passed; coverage stmts 98.52 / branch 95.23 / funcs 96.75 / lines 98.94. shared 9 / 309; 99.49 / 99.28 / 100 / 100 |
| `npm run test:int` | 8 files / 62 tests passed; 98 / 93.93 / 93.75 / 100 |
| `npm run e2e` | 27 passed |
| `go test ./... -race -count=1` (workers/tls) | 6 packages ok; `go:vet` ok; `go:coverage` 98.2% (threshold 90); `go:e2e-check` ok; `go:integration` "OK: OpenSSL cross-check ran without skips" |
| `npm audit --audit-level=high` | found 0 vulnerabilities |
| `govulncheck ./...` | No vulnerabilities found |
| `npm run semgrep` (tracked + untracked) | 332 rules on 424 files: 0 findings |
| `semgrep --config p/owasp-top-ten --config p/secrets --error --no-git-ignore` (excl. node_modules/.next/.reviews/coverage) | exit 0 |
| `npm run secrets` | no leaks found |
| `npm run dod:committable` | OK for 485 committable files (step 6 gitleaks dir: no leaks) |
