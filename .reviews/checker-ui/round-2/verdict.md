# Verdict: checker-ui, round 2 (judge, 2026-12-17)

Branch `feat/checker-ui`, uncommitted working tree. Inputs: `round-2/{test-engineer,security-auditor,red-team,devils-advocate,build-log}.md`,
`round-1/verdict.md`, `docs/decisions/checker-ui.md`, `docs/adr/0003-checker-ui.md`, `docs/plans/checker-ui.md` §8, the proof tests in
`apps/web/tests/adversarial/round-2/` and `round-2/red-team-poc/`, and the code.

## Decision: FIX-AND-REREVIEW

Two blocking reasons:
1. **DoD/acceptance criterion 1 fails.** `npm run dod:committable` (step 6, part of `npm run dod`) exits 1: gitleaks finds 3
   `generic-api-key` hits in the committable tree (JUDGE-r2-1).
2. **One MEDIUM is ACCEPTED and open** (DA-checker-ui-r2-1: share links and `/privacy` go live with no enforced launch gate).

No finding is HIGH or CRITICAL. Every round-1 fix (M-1..M-4, L-1..L-8, D-1, D-2) holds; all four reviewers and the judge's re-runs agree.

## What the judge re-ran

| Gate | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | exit 0 |
| 1 | `npm run typecheck` | exit 0 |
| 1 | `npm test` | exit 0. web 34 files / 488 tests (98.14 / 95.01 / 96.47 / 98.77); shared 9 / 308 (99.47 / 99.23 / 100 / 100) |
| 1 | `DATABASE_URL=postgres://localhost:5432/postgres npm run test:int` | exit 0. 6 files / 44 tests (97.93 / 93.1 / 93.75 / 100) |
| 1 | `npm run e2e` | exit 0. 26 passed |
| 2 | `go test ./... -race -count=1` (workers/tls, uncached) | all 6 packages ok; `go:vet`, `go:coverage` (98.2%), `go:e2e-check`, `go:integration` ok |
| 3 | `npm audit --audit-level=high` | 0 vulnerabilities |
| 3 | `govulncheck ./...` | No vulnerabilities found |
| 4 | `npm run semgrep` (tracked + untracked) | exit 0, 332 rules on 416 files, 0 findings |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error --no-git-ignore` (excl. node_modules/.next/.reviews) | exit 0 |
| secrets | `npm run secrets` (gitleaks git) | no leaks |
| secrets | `npm run dod:committable` | **exit 1. step 6 `gitleaks dir`: leaks found: 3** (all in `.reviews/checker-ui/round-2/security-auditor.md:52,54,55`; JUDGE-r2-1) |
| proofs | `vitest --config tests/adversarial/vitest.config.ts tests/adversarial/round-2` | 10 failed / 63 passed: 8 migration-lint (TE-r2-2), 1 og-cache (TE-r2-3), 1 pool leak (TE-r2-5). Reproduces |
| proofs | `tests/adversarial/round-2/vitest.int.config.ts` (PG 17, Redis 7.2) | 4 failed / 6 passed: ADR TTL (TE-r2-6a), 2 role guard (TE-r2-4), pool starvation (TE-r2-1). Reproduces |
| proofs | `red-team-poc/web/run-web-poc.sh` | 4 failed / 128 passed: RT-3 (accepted residual), RT-5 (G-2), RT2-2, RT2-3. Reproduces |
| proofs | `red-team-poc/int/int-poc-output.txt`, `live/live-poc-output.txt` (read) | 3 role-guard bypasses; L14 300 vs 299; L8 timing (G-3). Consistent with the code |
| read | `check-result.tsx:152`, `privacy/page.tsx:31,86`, `env.ts` | ShareButton unconditional; contact `privacy@quantumready.invalid`; no share/contact env. Confirmed |
| read | `templates.ts:45,61`, `copy.ts:43,68`, `pdf-golden-a.en.txt:8,13` | "48 hours"/"not email you again"; "No issues were found" under the caveat. Confirmed |
| probe | gitleaks 8.30.1 on a scratch corpus with the repo `.gitleaks.toml` | bare `X25519MLKEM768` suppressed; same-line token, prefixed value and `SecP256r1MLKEM768` still reported. Allowlist is narrow |

## Rulings (one row per root cause; duplicates merged)

| ID | Merged | Severity (final) | Ruling | Reason |
| --- | --- | --- | --- | --- |
| JUDGE-r2-1 | (judge) | gate failure, blocking | ACCEPTED (fix F-0) | `dod:committable` exits 1. The 3 values are synthetic strings the auditor typed into its own report to test the allowlist (FALSE POSITIVE in substance, recorded in docs/decisions), but the gate must pass on the tree that would be committed. Fix by replacing the literals with non-secret placeholders, not by allowlisting `.reviews/`. |
| DA-checker-ui-r2-1 | | MEDIUM | ACCEPTED (fix F-1) | Confirmed. Deploying this branch is the public launch of share links, which the round-1 ruling made conditional on G-7, and the only takedown/Art. 13 contact is an undeliverable `.invalid` address. Mail is gated in code; share links are gated only in prose. No launch checklist exists in the repo. |
| DA-checker-ui-r2-2 | | LOW | DEFERRED to share-launch gate G-9 | Confirmed (no opt-out; `handleCreateShare` accepts any graded host). With F-1, share links are off in production until the operator enables them, so a durable opt-out is a precondition of enabling, not of merging. |
| R2-ROLE | TE-checker-ui-r2-4, SEC-checker-ui-r2-5a, RED-checker-ui-r2-1 | LOW | ACCEPTED (fix F-2) | Reproduced on PG 17 (3 RED cases, 2 TE cases). The guard exists to catch operator misconfiguration and passes three misconfigurations, one of which (NOINHERIT owner membership, SET ROLE) is inside its own stated purpose. `qr_web_all` is `FOR ALL`, so "qr_web has DELETE on no table" (ADR §1) holds only at the grant layer. Exploitation needs a second bug, so not MEDIUM. |
| R2-TXSEND | TE-checker-ui-r2-1, SEC-checker-ui-r2-2, RED-checker-ui-r2-3, DA-checker-ui-r2-5 | LOW (TE-1/SEC-2), INFO (RED-3, DA-5) | DEFERRED to new mail launch gate **G-8** | Reproduced (pool starvation proof; RT2-3). Unreachable: `handleReportRequest` returns 503 `email_disabled` (handlers.ts:134) before any ledger, row or send, and env.ts allows only `disabled` in production. The fix reopens the round-1 TE-3 "no orphan row" design and needs the provider's failure semantics, so it belongs to `email-provider`. |
| R2-COPY | SEC-checker-ui-r2-1, DA-checker-ui-r2-3 | LOW | ACCEPTED (fix F-3) | Confirmed. Both sentences in the only text a third party receives are false: the address is never stored (M-1(e)), and P-RCPT permits a second unconfirmed email (and more every 7 days). The round-1 M-1(c) note that the sentence "is true again once leads are gone" was wrong; corrected here. Copy fix in code this feature owns; does not wait for the provider. |
| DA-checker-ui-r2-4 | | LOW | ACCEPTED (fix F-4) | Confirmed in `pdf-golden-a.en.txt`: "Certificate: not quantum-safe (ECDSA)" then "No issues were found on the negotiated connection." The PDF is the audit deliverable; this is the DA-1 false all-clear class. |
| TE-checker-ui-r2-2 | | LOW | ACCEPTED (fix F-5) | Reproduced with the real regex (8 forms unseen). The lint is the only enforcement of CLAUDE.md "retention for every table" and of M-1(e) "no email column"; Scanner tables are next. |
| SEC-checker-ui-r2-3 | | INFO (from LOW) | ACCEPTED (fix F-6) | PUBLIC EXECUTE default confirmed by SEC. DA is right that an INVOKER function as `anon` reaches nothing and only a future SECURITY DEFINER function is dangerous, so INFO. Fixed now because `roles.sql` is owned by this feature and L-8 closed the same class for tables. |
| TE-checker-ui-r2-5 | | INFO | ACCEPTED (fix F-7) | Reproduced. The leak is minor; the more important half is that the L-5 refusal wiring (`deps.ts`, coverage-excluded) has no test in a DoD suite. |
| TE-checker-ui-r2-3 | | INFO (from LOW) | ACCEPTED (fix F-8) | Reproduced (20 concurrent misses, 20 renders). DA's cost argument (about 16 ms per render, unfurlers cache) is correct, so INFO. Fixed now: five lines and the proof exists. |
| DA-checker-ui-r2-6 | | INFO | ACCEPTED (fix F-9) | Confirmed: `isCertQuantumVulnerable("unknown") === false`, so the caveat fails open. Low reachability today, but the product rule is that a false quantum-safe signal is worse than none. |
| R2-DOCS | TE-checker-ui-r2-6, SEC-checker-ui-r2-6, TE-checker-ui-r2-8 (docs half) | INFO | ACCEPTED (fix F-10) | Confirmed: README:170 and ADR:101 say 2 days, code sets 86400 s; ADR:102 "and unsubscribe"; `next.config.ts:33` `/unsubscribe`; `env.ts:42` "leads"; `pool.ts:6` "verify-full\|require in production". README says Redis 7+ but nowhere says single shard. |
| SEC-checker-ui-r2-7 | | INFO | ACCEPTED (fix F-11) | Confirmed `redis:7.4-alpine` unpinned next to digest-pinned images. |
| SEC-checker-ui-r2-5 | | INFO | FALSE POSITIVE confirmed for the gitleaks hit; allowlist entry ACCEPTED as is; shape test ACCEPTED (fix F-12); CODEOWNERS DEFERRED to the human (repo governance, not this feature) | Judge probe confirms: anchored, case-sensitive, value-only; adjacent/prefixed secrets still reported. `X25519MLKEM768` is a public IANA TLS group name. |
| RED-checker-ui-r2-2 | | LOW | DEFERRED to G-3 (condition amended) | Reproduced (unit 300 vs 299; live L14). Unreachable while mail is disabled, and it requires the RT-5 drain (G-2). RED's fix changes the counter's meaning from provider quota to requests, which is a provider-budget decision. G-3 now must make global-unit consumption independent of recipient state. |
| TE-checker-ui-r2-7 | | INFO | DEFERRED to G-1 | Confirmed. Stricter, not a bypass; part of the canonicalisation decision G-1 already owns. |
| TE-checker-ui-r2-8 | | INFO | docs ACCEPTED (F-10); startup version check DEFERRED to G-8 | No Redis < 7 or cluster in any supported deployment; README pins 7+. |
| SEC-checker-ui-r2-4 | | INFO | DEFERRED to G-4 (condition amended) | No `report_request_*` log line can be written while mail is disabled. Before enabling mail: either `/privacy` names the logged pseudonymous recipient code, or `checkId` is dropped from those lines. |
| RT-3 / RT-5 / L8 | (round-1 residuals) | LOW / LOW / INFO | unchanged (accepted residual RED-5 / G-2 / G-3) | Reproduce exactly as ruled in round 1. Nothing new. |

No HIGH or CRITICAL finding was raised, so none is rejected. Findings rejected as false positives: the gitleaks hit on
`pdf-golden-a.en.txt:6` (SEC-r2-5) and, in substance, the 3 synthetic values behind JUDGE-r2-1 (they must still be removed).

## Disputes (one line per side, then the ruling)

- **DA-r2-1 severity.** DA: MEDIUM, a judge condition (G-7) and the takedown promise (L-4) depend on a deploy step nothing checks. Counter (implied by DA itself): LOW if a human launch checklist exists. **Ruling: MEDIUM.** The judge found no checklist in the repo. The fix mirrors the mail gate (env flag + required contact). Waiving G-7 instead is a product decision that only the user can make; the judge does not invent one. If the user waives it, the waiver and its reason go in docs/decisions/checker-ui.md in the user's name, and F-1(a) may then default to `enabled`; F-1(b) (a real contact) stays required either way.
- **Role guard severity.** RED: LOW, the guard passes misconfigurations it exists to catch. DA: INFO, two independent failures needed, guard matches its spec. **Ruling: LOW.** The NOINHERIT/SET ROLE case is owner reachability, which is the guard's own spec, and it was passed. Fix now (DA agrees it is cheap), including DA's policy scoping.
- **TE-r2-1/SEC-r2-2: fix now or gate.** TE/SEC: add `idle_in_transaction_session_timeout` and a send timeout. DA: defer; the fix reopens TE-3 and depends on provider semantics. **Ruling: DEFER to G-8.** Unreachable with `disabled`; the round-1 TE-3 decision and RED-r2-3/DA-r2-5 must be resolved together, once, with the provider.
- **RED-r2-2: LOW or INFO; charge capped drops to the global counter?** RED: LOW, the "no oracle" promise (D1) is broken, reproduced live. DA: INFO, needs ~300 real emails at midnight, noisy, visible. **Ruling: LOW, DEFERRED to G-3.** The promise is explicit and the attack reproduced; but it is unreachable today and the counter semantics are a provider decision.
- **TE-r2-3 severity.** TE: LOW. DA: INFO (16 ms per render; unfurlers cache). **Ruling: INFO**, fixed now because it is cheap.
- **SEC-r2-3 severity.** SEC: LOW. DA: INFO (only SECURITY DEFINER is dangerous). **Ruling: INFO**, fixed now in `roles.sql`.

## Fix list for the builder (round 3)

Rule for every item: move the proof test into the normal suite first, watch it fail, then fix. Afterwards
`tests/adversarial/round-2/` keeps only the proofs of deferred items (TE-r2-1 pool starvation for G-8).

### Blocking

- **F-0 (JUDGE-r2-1).** Make `npm run dod:committable` pass. Replace the synthetic secret literals in
  `.reviews/checker-ui/round-2/security-auditor.md:52-55` with placeholders that do not look like keys (for example
  `api_key = "<32 random alphanumerics>"`), keeping the table's meaning. Do not allowlist `.reviews/` or add `gitleaks:allow`.
  Re-run `npm run dod` end to end.
- **F-1 (DA-r2-1, MEDIUM).** Gate share links and the privacy contact in code.
  (a) `SHARE_LINKS` env (`enabled`|`disabled`, zod enum), default `disabled` when `NODE_ENV=production`. When disabled: the
  share button is not rendered, `POST /api/v1/shares` answers 503 `{error:"share_disabled"}`, `/g/*` answers the normal 404, and
  the OG route answers 404. Unit tests for all four; one e2e against a server running with `SHARE_LINKS=disabled` (the existing
  e2e stack sets `enabled` explicitly).
  (b) `PRIVACY_CONTACT_EMAIL` env, validated with `EmailSchema`, required in production, refused if its domain is or ends in
  `.invalid`, `.example`, `.test`, `.localhost` or is `example.com/.net/.org`; rendered on `/privacy` instead of the placeholder.
  Unit tests for required/refused; e2e reads the rendered value.
  (c) ADR 0003 gets a section "Preconditions for `SHARE_LINKS=enabled` in production": G-7 (coarse /48 view bucket or edge limit),
  G-9 (durable takedown opt-out, DA-r2-2), G-10 (legal review of `/privacy`, the draft banner removed by that review). README env
  table and `.env.example` updated.

### LOW

- **F-2 (R2-ROLE).** In `role-guard.ts`: `pg_has_role(current_user, c.relowner, 'MEMBER')` instead of `'USAGE'`; refuse (new reason
  `excess_privilege`) when `has_table_privilege(current_user, t, 'DELETE'|'TRUNCATE'|'REFERENCES'|'TRIGGER')` is true for any
  checker-ui data table. In `db/roles.sql`: replace each `qr_web_all` FOR ALL policy with explicit `FOR SELECT`, `FOR INSERT`,
  `FOR UPDATE` policies matching the grants. Move the 3 RED cases (`pg_write_all_data`, `qr_maintenance` member, NOINHERIT owner)
  and the 2 TE cases into `app-roles.int.test.ts`; add a test that a `qr_web` member holding `pg_write_all_data` still cannot DELETE
  (policy layer). The `qr_e2e_web` e2e role must still pass.
- **F-3 (SEC-r2-1, DA-r2-3).** Test first in `templates.test.ts`: EN/DE contain neither "48 hours"/"48 Stunden" nor "not email you
  again"/"nicht erneut", and do state that the address is not stored and a pseudonymous code is kept up to 7 days (same facts as
  `CONSENT_COPY` v2). Then reword both locales. Make no numeric promise ("at most two emails") that G-1 residuals (provider
  canonicalisation) could break. Keep "If you did not ask for this, ignore this email." Align `/privacy` if it differs.
- **F-4 (DA-r2-4).** `noReasons` EN: "Nothing on this connection lowered the grade." DE: "Auf dieser Verbindung hat nichts die Note
  gesenkt." Update both goldens; add a test that no PDF with `certQuantumVulnerable: true` contains "No issues"/"keine Mängel".
- **F-5 (TE-r2-2).** Migration lint: strip comments, count `\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\b`
  case-insensitively and assert it equals the number of parsed tables; widen the parser (IF NOT EXISTS, `public.`, quoted, digits,
  indented `)`, trailing options, case-insensitive). Also fail on `SECURITY DEFINER` without `SET search_path` (SEC-r2-3). Move the
  8 TE cases into `migrations.test.ts` (each must now be either parsed and linted or make the lint fail).

### INFO (fix now)

- **F-6 (SEC-r2-3).** `roles.sql`: `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`, and REVOKE ALL
  ON FUNCTIONS and SEQUENCES from `anon`/`authenticated` (guarded). Int test: a function created after `roles.sql` is not executable
  by `qr_web`/`anon`. README: migrations must run as the role that ran `roles.sql`.
- **F-7 (TE-r2-5).** `deps.ts`: `db.end()` when `checkSessionRole` throws. Move `deps-refusal.test.ts` into `src/` (DoD suite).
- **F-8 (TE-r2-3).** In-flight de-duplication in `OgPngCache` (store the render promise; delete on rejection). Move the concurrent test
  into `share-image.test.tsx`.
- **F-9 (DA-r2-6).** Caveat fails closed: only a known PQ certificate algorithm suppresses it; `unknown` shows "Certificate: quantum
  safety not determined" (EN/DE) on OG, page and PDF. Positive and negative fixtures.
- **F-10 (R2-DOCS).** ADR §4 and README: global key 1 day; delete "and unsubscribe"; remove the `/unsubscribe` header rule; fix the
  `env.ts:42` and `pool.ts:6` comments; ADR and README state "Redis >= 7.0, single shard (no cluster)".
- **F-11 (SEC-r2-7).** Pin `redis:7.4-alpine@sha256:<digest>` in both CI jobs.
- **F-12 (SEC-r2-5).** Test in `dod-docs.test.ts`: every `regexes` entry in `.gitleaks.toml` is `^<literal>$` and the literal is in
  the shared PQ group list.

### Docs

- ADR 0003 §7 and docs/decisions: add G-8, amend G-1/G-3/G-4 (see docs/decisions/checker-ui.md); add the share-launch section (F-1(c)).
  CHANGELOG and README for all of the above.

## Acceptance criteria status (plan §8)

| Criterion | Status |
| --- | --- |
| `npm run dod` passes; new server logic >= 90% | **FAILS** (`dod:committable` gitleaks, F-0). Coverage meets 90% |
| `expires_at` + `-- retention:`; sweep per table | passing tests; lint has blind spots (F-5) |
| Tokens 128/256-bit, hashed | passing tests |
| Fixed-text email; per-recipient cap is silent | property test passes; **text is false** (F-3) |
| CRLF/non-ASCII 400, empty outbox (e2e) | passing e2e |
| GET confirm never mutates; token in fragment; PDF via POST | passing e2e |
| PDF no active content; zero network calls | passing tests |
| URLs only from APP_ORIGIN | passing tests |
| No raw HTML; no PII in logs; outbox rejected in prod | passing tests |
| No marketing consent; no table stores an address; `marketingConsent` 400 | passing int + e2e |
| RLS on, anon denied; parameterised | passing; role guard gaps (F-2) |
| One e2e per flow incl. D-24; D-7 etc. closed | passing |
| ADR 0003, README, /privacy, CHANGELOG | updated, but drift (F-10) and placeholder contact (F-1) |
