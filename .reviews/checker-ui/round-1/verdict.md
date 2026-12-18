# Verdict: checker-ui, round 1 (judge, 2026-12-17)

Branch `feat/checker-ui`, uncommitted working tree. Inputs: `test-engineer.md`, `security-auditor.md`,
`red-team.md`, `devils-advocate.md`, `build-log.md`, `docs/plans/checker-ui.md` (incl. plan change requests 1-8),
the proof tests in `apps/web/tests/adversarial/` and `red-team-poc/`, and the code.

## Decision: FIX-AND-REREVIEW

6 MEDIUM root causes are ACCEPTED and open. Several acceptance criteria are only covered by tests that sit
outside the DoD suites (`tests/adversarial/`) or by tests that do not test the criterion (TE-8, TE-10). Every
DoD command passes. No finding is HIGH or CRITICAL.

## What the judge re-ran

| Gate | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | exit 0 |
| 1 | `npm run typecheck` | exit 0 |
| 1 | `npm test` | exit 0. web 27 files / 338 tests (98.93 / 95.6 / 98.37 / 99.64); shared 9 / 305 (99.46 / 99.21 / 100 / 100) |
| 1 | `npm run test:int` (local superuser) | exit 0. 4 files / 22 tests; 100 / 100 / 92.85 / 100 |
| 1 | `npm run e2e` | exit 0. 21 passed |
| 2 | `go test ./... -race -count=1` (workers/tls) | all packages ok |
| 3 | `npm audit --audit-level=high` | 0 vulnerabilities |
| 3 | `govulncheck ./...` | No vulnerabilities found |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error` | exit 0. It scans tracked files only (SEC-7), so the judge also ran it with `--no-git-ignore --exclude node_modules --exclude .next`: exit 0 |
| proofs | `npx vitest run --config tests/adversarial/vitest.config.ts` | 23 failed / 70 passed. Every TE PROOF reproduces |
| proofs | `red-team-poc/web/run-web-poc.sh` | 7 failed / 39 passed (RT-1 to RT-7 reproduce) |
| proofs | `tests/adversarial/vitest.int.config.ts` | 13/13 pass (store contract and sweep as `qr_web`/`qr_maintenance`) |
| probe | `pg-connection-string.parse()` on the TE-4/SEC-3 URLs | `sslmode=require&sslmode=disable` gives `ssl:false`; `localhost/?host=db.internal` gives host `db.internal`, no ssl; `uselibpqcompat=true` gives `rejectUnauthorized:false`. Confirmed |
| probe | env.ts line 66 and the NODE_ENV default | `NODE_ENV` defaults to `development`, and the DB TLS rule runs only in production. `tsx` scripts skip it (DA-6). Confirmed |
| read | `toSharedGrade`, `share-image.tsx`, `grade-a.json`, `tls-grade.ts` | An A with `tls.cert.quantum-vulnerable-key` loses that finding in every artefact. The OG image has no caveat line (DA-1). Confirmed |

## Rulings (one row per root cause; duplicates merged)

| ID | Merged | Severity (final) | Ruling | Reason |
| --- | --- | --- | --- | --- |
| R1-CONSENT | SEC-checker-ui-1, RED-checker-ui-1 | MEDIUM | ACCEPTED: drop marketing consent and leads from this feature (fix M-1) | Reproduced (RT-4, live L2). The stored "DOI proof" shows that someone downloaded a PDF, not that the mailbox owner consented to marketing. Dropping is the correct fix (see Disputes). |
| R1-RCPT-KEY | TE-checker-ui-2, RED-checker-ui-2, SEC-checker-ui-2 (first half) | MEDIUM | ACCEPTED (fix M-2, policy P-RCPT) | Reproduced (RT-1, TE PROOF). With `+tag`, one mailbox gets 15 emails where the cap says 2. Not reachable in prod today, but the policy belongs to this feature. Gmail dots, `-tag` and a per-domain cap are DEFERRED to the `email-provider` launch gates (G-1). |
| R1-RCPT-PRODUCT | DA-checker-ui-2, RED-checker-ui-5 | MEDIUM (DA-2), LOW (RED-5) | ACCEPTED (fix M-2) | Reproduced: a user who confirms every email silently loses the third report. P-RCPT counts only unconfirmed sends. RED-5 still has a residual (see Disputes), recorded in docs/decisions. |
| R1-WINDOW | TE-checker-ui-1, RED-checker-ui-4, SEC-checker-ui-2 (second half) | LOW | ACCEPTED for the recipient cap (fix M-2); per-client daily bucket DEFERRED (document) | Reproduced (RT-2). The window gives 2x around a public boundary, not a bypass. It also makes e2e flow 5 flaky across Thursday 00:00 UTC. The per-client day bucket matches the daily rotation of `clientKey()`, so a sliding window adds nothing there. Document it in ADR 0003. |
| R1-ORDER | TE-checker-ui-3, SEC-checker-ui-4 (last sentence), RED-checker-ui-6 (status-code half) | LOW (TE-3), INFO (RED-6) | ACCEPTED (fix M-2) | Reproduced. `recipientSend` counts before `globalSend` and before `mailer.send`, and a failed send leaves a pending row with the address. RED-6 timing half: DEFERRED to G-3 (make both 202 paths do the same work by enqueueing). |
| R1-GLOBAL | SEC-checker-ui-4, RED-checker-ui-3 | LOW | DEFERRED to `email-provider` launch gates G-2 | Reproduced (RT-5). It cannot be reached in any deployable config: env.ts allows only `MAIL_TRANSPORT=disabled` in an https production deployment, and `handleReportRequest` returns 503 before any limiter runs. The right control (/48 and /24 aggregate buckets, alerting, CAPTCHA or PoW) depends on the provider. RED's fix (b) is rejected: `clientKey()` rotates daily, so "client has confirmed before" cannot be remembered. |
| R1-DBURL | TE-checker-ui-4, SEC-checker-ui-3 | MEDIUM | ACCEPTED (fix M-3) | Reproduced with `parse()`. env.ts checks `new URL()`, pg uses `pg-connection-string`. The two disagree on duplicate params, `host=` and `uselibpqcompat`. pg's own deprecation warning points operators to `uselibpqcompat=true&sslmode=require`, which turns off certificate checks. That makes this reachable without an unusual mistake. |
| DA-checker-ui-6 | (same fix area as R1-DBURL) | MEDIUM | ACCEPTED (fix M-3) | Confirmed: `NODE_ENV` defaults to `development`, and `db:migrate`/`worker:maintenance` run under `tsx`. So the owner/superuser credential gets no TLS check by default. |
| DA-checker-ui-7 | | LOW | ACCEPTED (fix L-7). Heartbeat part DEFERRED (G-5) | The maintenance worker cannot start in production unless it is given `TLS_WORKER_TOKEN` and `RATE_LIMIT_HMAC_KEY`. That violates least privilege and pushes operators to drop NODE_ENV (DA-6). |
| DA-checker-ui-1 | | MEDIUM | ACCEPTED (fix M-4) | Confirmed from `grade-a.json` + `toSharedGrade` + `share-image.tsx`. The OG image ("A", "Post-quantum key exchange: yes" in green) and the PDF of an A say nothing about the quantum-vulnerable certificate. A false "quantum-safe" impression is the failure this product exists to prevent. |
| SEC-checker-ui-5 / TE-checker-ui-9 | | LOW | ACCEPTED (fix L-5) | Nothing enforces that the app runs as `qr_web`, and RLS/grants were never exercised on the real statements. The `FORCE ROW LEVEL SECURITY` suggestion is rejected: it would make the owner-run Art. 17 runbook delete 0 rows without any error (DA's point). |
| TE-checker-ui-5 | | LOW | ACCEPTED (fix L-1) | Reproduced: a 78-char host overruns the PDF margin and a 79-char host is clipped in the OG image. The PDF is the "audit-ready" deliverable. |
| TE-checker-ui-6 | | INFO | DEFERRED to G-6 | Reproduced. The gate is hidden in production. Fix before `MAIL_TRANSPORT` is enabled. |
| TE-checker-ui-7 / RED-checker-ui-8 | | INFO | DEFERRED (document in ADR 0003) | Confirmed: a 200 status with "Too many requests" in the body. Enumeration is still throttled, `noindex`/`no-store` are set, and OG returns 429/503. App Router pages cannot set 429 without an extra route layer. Required now: an ADR note. Revisit when monitoring for `/g` is added. |
| TE-checker-ui-8 | | LOW | ACCEPTED (fix L-2) | The D-7 assertion also passes with fixed 1 s polling. The non-vacuous test exists and passes and must be in `e2e/`. Fix the "9 polls" wording (it is 10 requests). |
| TE-checker-ui-10 | | LOW | ACCEPTED (fix L-2) | The acceptance criteria name tests that did not exist in the DoD suites. A criterion counts as passing only if a test in `npm test`/`npm run e2e`/`npm run test:int` covers it. |
| TE-checker-ui-11 | | INFO | DEFERRED to G-4 | No current caller leaks data (the full-flow test passes). The `email-provider` feature adds provider/bounce logging, so switch to an allowlist logger before then. |
| SEC-checker-ui-6, DA-checker-ui-3, DA-checker-ui-4, DA-checker-ui-10, DA-checker-ui-11, RED-checker-ui-7 | | LOW / INFO | ACCEPTED, closed by M-1 (removal). Recorded as design conditions for the follow-up `marketing-consent` feature (docs/decisions) | Each one is a defect of the lead/unsubscribe design that M-1 removes. They are real and must not come back with the feature. |
| DA-checker-ui-5 | | LOW | ACCEPTED (fix M-1(e)) | Confirmed: after M-1 nothing reads `report_requests.email` after the send. Do not persist it. |
| DA-checker-ui-8 | | LOW | ACCEPTED in part (fix L-3); /48 view bucket DEFERRED to `edge-rate-limits` (G-7, before public launch of share links) | Confirmed: `loadOgFont()` reads the file on every request, the PNG is re-rendered on every request, and both are reachable in production today. |
| DA-checker-ui-9 | | LOW | ACCEPTED (fix L-4, docs only) | Real, and normal for public TLS testers. The runbook has to cover domain-owner takedown requests. |
| SEC-checker-ui-7 | | INFO | ACCEPTED (fix L-6) | Confirmed: the DoD semgrep gate does not see untracked files, so it cannot vouch for a feature before it is committed. |
| SEC-checker-ui-8 | | INFO | ACCEPTED (fix D-1, ADR note) | pdf-lib is write-only with fixed inputs. Record the maintenance risk. |
| SEC-checker-ui-9 | | LOW | ACCEPTED (fix L-8) | Latent today, serious once Scanner tables exist. The fix costs about 10 lines. |
| SEC-checker-ui-10 | | INFO | ACCEPTED (fix D-1, docs) | The threat-model text says 24 h; the code keeps confirmed downloads valid 7 days, capped at 5. Align the docs. |

No finding is REJECTED as a false positive. Rejected fix *proposals*: RED-3 fix (b) and SEC-5 `FORCE ROW LEVEL SECURITY`
(reasons above). SEC-checker-ui-2 broke the one-issue-per-finding rule, so it was split and ruled under R1-RCPT-KEY and R1-WINDOW.

## Disputes (one line per side, then the ruling)

- **Marketing consent: fix or drop.** RED/SEC: keep it and fix it with a second fixed-text template plus an explicit unticked
  control on the confirm page. DA: drop it, because plan §1 excludes marketing email, so the addresses would be stored
  12 months with no processing that uses them, and the schema cannot support per-email unsubscribe (DA-3) or keep the
  consent history (DA-4). **Ruling: DROP** (M-1). The data has no purpose under Art. 5(1)(b)/(c), the drop closes
  7 findings at once, and the fix would need a new template, a confirm-page control, a token table, a consent-history
  table and DE UI copy for a mailing that does not exist. The conditions for bringing it back are in docs/decisions/checker-ui.md.
- **Recipient key: stricter or looser.** TE/RED/SEC: canonicalise (`+tag`) so one mailbox has one budget. DA/RED-5: a
  stricter key makes griefing easier and hurts honest multi-domain users. **Ruling: both**, in one policy, P-RCPT (M-2): a
  canonical key, and confirmed sends stop counting toward the strict cap.
- **TE-4/SEC-3 severity.** SEC: LOW, because it needs operator error. TE/DA: MEDIUM, because pg's own warning leads operators to
  `uselibpqcompat=true&sslmode=require`. **Ruling: MEDIUM.** The judge confirmed the warning text in `pg-connection-string`.
- **RED-3/SEC-4 severity.** RED: MEDIUM, because one /56 switches the gate off for everyone. SEC/DA: LOW, because no deployable config sends
  mail. **Ruling: LOW, DEFERRED** as a hard launch gate (G-2). The env schema enforces the "unreachable" claim, so the claim is
  not just an assertion.
- **TE-1 severity.** TE: MEDIUM. RED/SEC/DA: LOW (a constant factor of 2). **Ruling: LOW**, fixed anyway by P-RCPT.
- **TE-3 severity.** TE: MEDIUM. DA: LOW (unreachable today, rare later). **Ruling: LOW**, fixed now because it is a reorder.
- **TE-7 severity.** TE: LOW. RED/DA: INFO. **Ruling: INFO**, because throttling works and the visible difference is only the status code.

## Fix list for the builder (round 2)

Rule for every item: move the proof test (from `tests/adversarial/` or `red-team-poc/`) into the normal suite first, watch it
fail, then fix. When this round is done, `tests/adversarial/` may keep only tests that are not yet in the normal suite.

### MEDIUM (blocking)

- **M-1 (SEC-1/RED-1, closes SEC-6, DA-3, DA-4, DA-5, DA-10, DA-11, RED-7). Remove marketing consent and leads from this feature.**
  (a) Remove the marketing checkbox from `report-gate.tsx` and the `marketing` string from `consent-copy.ts` (EN/DE). Remove
  `marketingConsent` from `ReportRequestSchema` (`.strict()` then rejects it: test that a body with `marketingConsent` gets 400).
  (b) Remove the `email_leads` table from `db/migrations/0001_checker_ui.sql` (never deployed, so editing 0001 is allowed; say so in
  the ADR), plus `lead-store.ts`, the lead branch in `report-request.ts`, `X-QR-Unsubscribe-Url`, `POST /api/v1/leads/unsubscribe`,
  `/unsubscribe`, `unsubscribe-button.tsx`, and the lead grants/policies in `db/roles.sql`. That also ends plan change requests 2 and 4.
  `qr_web` then has DELETE on no table (int test).
  (c) Keep the confirmation email template unchanged. Its sentence "we will not email you again" is true again once leads are gone.
  Add a test that the template has no marketing wording.
  (d) Bump `CONSENT_TEXT_VERSION` (for example `2026-12-v2`), because the notice wording changes with (e).
  (e) DA-5: do not persist the plaintext address. `report_requests` stores no `email` column (P-RCPT needs only the HMAC
  recipient key; see M-2). Update the notice copy (EN/DE), `/privacy`, the README retention table and ADR 0003 to say this.
  Tests: a DB row inspection shows no address in any table after request and confirm; a migration lint keeps it that way.
  (f) Replace acceptance criterion "Marketing consent is optional ... unsubscribe deletes the lead immediately" and e2e flow 4 with:
  "No marketing consent is collected; no table stores an email address (int test); a request carrying `marketingConsent` is 400."
  Record this as plan change request 9 in `docs/plans/checker-ui.md`.
- **M-2 (TE-2/RED-2/SEC-2, DA-2/RED-5, TE-1/RED-4, TE-3/RED-6 status half). Implement recipient policy P-RCPT, documented in ADR 0003 §4:**
  1. Key = `HMAC(EMAIL_HMAC_KEY, canonical(email))`, where `canonical` lowercases and cuts the local part at the first `+`. Send to
     the address as entered. No provider-specific heuristics in this feature (G-1).
  2. Sliding 7-day window (for example a Redis sorted set per key: members = report request id, score = send time; trim entries
     older than 7 days; key TTL 7 days). No epoch buckets for the recipient cap.
  3. Strict cap: at most **2 unconfirmed** sends per canonical key in any 7 days. When a request is confirmed for the first time,
     remove its member, so confirmed sends no longer count. Backstop: at most **6 sends in total** (confirmed or not) per
     canonical key in any 7 days. To find the key at confirm time, store the recipient key (hex HMAC, not the address) on the
     `report_requests` row. It is deleted with the row.
  4. Order in `handleReportRequest`: client limit, body, graded check, **global ceiling check without incrementing** (503 if
     reached, before any recipient state is touched), recipient check, insert row, `mailer.send`. Only after a successful send are the
     recipient entry and the global count committed. Any failure after the insert deletes the pending row and leaves both
     counters as they were. Concurrency must not allow more than the cap (atomic Lua/MULTI or equivalent; add a concurrent test).
  5. A capped recipient still gets 202 with no row and no email. Change the `sent` copy (EN/DE) to say that a new email is not sent
     if one was sent recently, and to check the earlier email.
  Required tests in the unit suite: RT-1 and the TE `+tag` proof; RT-2 and the TE boundary proof; both TE-3 proofs (global cap,
  transport failure, and no orphan row); RT-6 (same status for capped and fresh recipients when the global cap is spent); DA-2
  (three confirmed requests in a row all send); the backstop (the 7th send in 7 days is dropped even if all were confirmed); RED-5
  residual (after a stranger's 2 unconfirmed sends, the owner confirms one received link, then their own request sends). Make
  e2e flow 5 independent of the wall clock.
- **M-3 (TE-4/SEC-3, DA-6). DATABASE_URL TLS rule on what pg actually uses, in every NODE_ENV.**
  Write a validator that runs whenever `DATABASE_URL` is set, whatever `NODE_ENV` is, and uses `pg-connection-string.parse()`:
  - reject the URL if any query parameter appears more than once;
  - allow only the query parameters `sslmode`, `sslrootcert`, `application_name`, `connect_timeout` (rejects `host`, `hostaddr`,
    `port`, `ssl`, `uselibpqcompat`, `sslcert`/`sslkey` until needed);
  - if the parsed `host` (not `URL.hostname`) is not loopback: require `sslmode=verify-full` exactly (not `require`, whose
    meaning changes in pg 9) and a parsed `ssl` object without `rejectUnauthorized === false`. `sslrootcert` is allowed (Supabase CA).
  Use the same validator in `db:migrate` and `worker:maintenance` (see L-7). Unit cases: the 4 TE PROOF URLs, the 2 SEC URLs, a
  remote URL with no `sslmode` under NODE_ENV unset/development/test (all rejected), `[::1]`, `127.0.0.1` and `localhost` without TLS
  (accepted), and `verify-full` with and without `sslrootcert` (accepted). Update `.env.example`, the README and ADR 0003 (Supabase: `sslmode=verify-full&sslrootcert=<path to the Supabase CA>`).
- **M-4 (DA-1). Show the certificate caveat on every exported artefact.**
  Add `certQuantumVulnerable: boolean` to `SharedGradeSchema`. Derive it in `toSharedGrade` from the certificate algorithm, using the
  **existing** `QUANTUM_VULNERABLE_KEYS` set from `tls-grade.ts` (export it, do not copy it). This is detection metadata, not crypto.
  Show a fixed line on the OG image (for example "Certificate: not quantum-safe (ECDSA)"), the share page and the PDF (EN/DE), with
  the existing remediation text on the page and the PDF. Always add a fixed "Not a quantum-safety rating" line to the OG image (it now
  says only "Grade of one negotiated connection"). Tests: golden PDF EN/DE for `grade-a.json` contains the line; the OG render test
  for `grade-a.json` checks the element tree or text input for the line; the share-page e2e for an A fixture shows it; a negative case
  (cert algorithm not in the set, or null) shows no line.

### LOW and INFO (must be done this round unless marked deferred)

- **L-1 (TE-5):** hard-break over-long words in the PDF `wrap` (after `.` or `-` first) and shrink or break the OG host by length. Move
  `pdf-layout.test.ts` and `og-layout.test.tsx` into the unit suite.
- **L-2 (TE-8, TE-10, TE-9):** move the non-vacuous D-7 test, the non-ASCII/IDN/IP-literal email e2e, the JS-executing confirm-page e2e
  and "flow 1 from `/`" into `apps/web/e2e/`. Move `app-roles.int.test.ts` into `src/` (it runs in `npm run test:int`). Correct "9 polls"
  to 10 requests in `docs/decisions/tls-checker.md`.
- **L-3 (DA-8):** load the OG font once per process. Cache the rendered PNG in process (bounded LRU, keyed by snapshot id; never serve
  an entry past the snapshot's `expires_at`). Test: second render does not call `readFile` or re-render.
- **L-4 (DA-9):** extend the README runbook to domain-owner takedown requests (`DELETE FROM check_snapshots WHERE host = $1`), and put a
  contact (placeholder until legal review) on `/privacy`.
- **L-5 (SEC-5):** in production, `getCheckerUiDeps()` checks once at startup that `current_user` owns none of the checker-ui tables and
  has neither BYPASSRLS nor superuser; otherwise it refuses to serve (`busy` plus one log line). Int test for both branches.
- **L-6 (SEC-7):** `scripts/semgrep.sh` scans `git ls-files --cached --others --exclude-standard` (as `dod:committable` does). Fix or
  exclude the parse error in `roles.int.test.ts` so the file is actually analysed.
- **L-7 (DA-7):** give `db:migrate` and `worker:maintenance` a narrower env schema (`DATABASE_URL` with the M-3 rule, `REDIS_URL` with the
  `rediss:` rule, nothing else required). Unit test: the worker env starts without `TLS_WORKER_TOKEN`/`RATE_LIMIT_HMAC_KEY`.
- **L-8 (SEC-9):** `db/roles.sql` adds `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated`
  (guarded by role existence). The migration lint checks that every `CREATE TABLE` has `ENABLE ROW LEVEL SECURITY` and appears in the
  revoke list.
- **D-1 (docs, SEC-8, SEC-10, TE-7, R1-WINDOW):** ADR 0003 records the pdf-lib maintenance risk, the 7-day confirmed-download validity
  (align plan S2), the `/g` 200 status for rate-limited/unavailable, the per-client UTC-day bucket, P-RCPT, M-1 and plan change request 9.
- **D-2: ADR 0003 gets a section "Preconditions for enabling MAIL_TRANSPORT in production"** with the launch gates G-1 to G-6 from
  docs/decisions/checker-ui.md. The `email-provider` plan must link to it.
- CHANGELOG and README updated for all of the above.

## Acceptance criteria status (plan §8) after this round

| Criterion | Status |
| --- | --- |
| `npm run dod` passes; new server logic >= 90% | passes now; re-check after fixes |
| `expires_at` + `-- retention:`; sweep per table | has tests; must still pass after `email_leads` is removed |
| Tokens 128/256-bit, hashed | passing tests |
| Fixed-text email; per-recipient cap is silent | property test passes; cap semantics fail (M-2) |
| CRLF/non-ASCII 400, empty outbox (e2e) | non-ASCII e2e only in `tests/adversarial` (L-2) |
| GET confirm never mutates; token only in fragment; PDF only via POST | JS-browser e2e only in `tests/adversarial` (L-2) |
| PDF no active content; zero network calls | passing tests |
| URLs only from APP_ORIGIN | passing tests |
| No raw HTML; no PII in logs; outbox rejected in prod | passing tests |
| Marketing consent ... | replaced by plan change request 9 (M-1(f)) |
| RLS on, anon denied; parameterised | passing; app-role test must move (L-2) |
| One e2e per flow incl. D-24; D-7 etc. closed | D-7 e2e is vacuous; flow 1 does not start at `/` (L-2) |
| ADR 0003, README, /privacy, CHANGELOG | to be updated (D-1, D-2, M-1, M-3) |
| DATABASE_URL TLS off-loopback (plan §6) | not enforced (M-3) |
