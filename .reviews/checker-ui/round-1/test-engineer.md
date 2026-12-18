# Test-engineer review: checker-ui, round 1

Reviewer: test-engineer. Branch `feat/checker-ui` (uncommitted working tree), plan `docs/plans/checker-ui.md` incl. plan
change requests 1-8, build log `.reviews/checker-ui/round-1/build-log.md`. No application code was changed.

## What I ran

| Suite | Command | Result |
| --- | --- | --- |
| Unit (web + shared) | `npm test` | 27 + 9 files, 338 + 305 tests pass. web coverage 98.93 / 95.6 / 98.37 / 99.64 (stmts/branches/funcs/lines); shared 99.46 / 99.21 / 100 / 100 |
| Integration | `DATABASE_URL=postgres://<superuser>@127.0.0.1:5432/postgres npm run test:int` | 4 files, 22 tests pass; 100 / 100 / 92.85 / 100. No `qr_int_*` DB left behind |
| E2E, flakiness | `npx playwright test --repeat-each=3` (apps/web) | 63/63 pass (21 tests x 3). No flake observed |
| Adversarial unit | `npx vitest run --config tests/adversarial/vitest.config.ts` (apps/web) | 93 tests: 70 pass, **23 fail = proofs of the findings below** |
| Adversarial int | `DATABASE_URL=... npx vitest run --config tests/adversarial/vitest.int.config.ts` | 13/13 pass (store contract + sweep as `qr_web` / `qr_maintenance`) |
| Adversarial e2e | `npx playwright test -c tests/adversarial/playwright.config.ts` | 6 tests: 5 pass, 1 fails = proof of TE-checker-ui-7 |
| Lint / types of the new tests | `npx eslint apps/web/tests/adversarial --max-warnings=0`; `tsc --noEmit` with `tests/adversarial` added | clean |

Not re-run by me: Go gates, `npm audit`, govulncheck, semgrep, gitleaks (the builder's log shows them green).

New test files (all under `apps/web/tests/adversarial/`; NOT part of `npm test`, so the proof tests do not break the DoD
gates; the builder should move each into the normal suite once it is fixed):
`vitest.config.ts`, `vitest.int.config.ts`, `playwright.config.ts`, `helpers.ts`, `email-schema.test.ts`,
`report-gate-abuse.test.ts`, `env-database-url.test.ts`, `pdf-layout.test.ts`, `og-layout.test.tsx`,
`lead-and-logs.test.ts`, `app-roles.int.test.ts`, `e2e/checker-ui-adversarial.spec.ts`.

## Acceptance criteria (plan §8) vs tests

| Criterion | Test before this review | Gap |
| --- | --- | --- |
| `npm run dod` passes; new server logic >= 90% | builder log; unit + int coverage re-run here | none for the parts I re-ran |
| Every table: `expires_at` + `-- retention:`; sweep per table | `migrations.test.ts`, `sweep.int.test.ts` | the sweep was only tested as the table owner, never as `qr_web` or `qr_maintenance` (TE-checker-ui-9, now covered) |
| Tokens 128/256-bit, CSPRNG, only hashes stored (DB rows inspected) | `tokens.test.ts`, `stores.int.test.ts`, e2e flow 2 | none |
| Fixed-text email (property test); per-recipient cap is silent | `templates.test.ts`, handler test | the cap can be bypassed or burned (TE-checker-ui-1, -2, -3) |
| CRLF/**non-ASCII** emails 400, nothing in the outbox (**e2e**) | e2e covers CRLF only | non-ASCII had no e2e (TE-checker-ui-10, now covered, passes) |
| GET `/report/confirm` never changes state | e2e uses `page.request.get(link)`, which never runs the page JS | no test with a JS-running browser (TE-checker-ui-10, now covered, passes) |
| PDF has no active content; PDF/OG make zero network calls | `render.test.ts`, `share-image.test.tsx` | none (layout defect TE-checker-ui-5) |
| Absolute URLs only from `APP_ORIGIN`; no redirect params | handler tests, e2e, grep test | none |
| No `dangerouslySetInnerHTML`; logs without email/token/IP; outbox rejected in prod | grep test, `log.test.ts`, `env.test.ts` | denylist is narrow (TE-checker-ui-11, INFO) |
| Marketing consent optional/unticked/versioned/after DOI; unsubscribe deletes now | store contract, e2e flows 3/4 | none (extra lifecycle test added, passes) |
| RLS on, `anon` denied; queries parameterised | `roles.int.test.ts` | the app paths were never run under RLS as `qr_web` (TE-checker-ui-9, now covered, passes) |
| One e2e per flow in §6 incl. D-24; D-7/D-18/D-25/D-31 closed | e2e specs | flow 1 never starts at `/`; the D-7 e2e assertion is vacuous (TE-checker-ui-8, TE-checker-ui-10) |
| ADR 0003, README, `/privacy`, CHANGELOG | docs present | not testable |

## Findings

### [MEDIUM] Per-recipient email cap is a fixed epoch-week bucket: 4 emails to one third party within 2 minutes
- ID: TE-checker-ui-1
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/rate-limit.ts:48-54 (`window()`), :79-81 (`recipientSend`)
- Evidence: `const bucket = Math.floor(t / windowMs);` with `windowMs = WEEK`. The bucket flips every Thursday 00:00 UTC
  (epoch-aligned), so 2 sends at 23:59 Wednesday and 2 more at 00:01 Thursday are all allowed. The same pattern makes
  "5 report requests/day/client" 10 within 2 minutes around 00:00 UTC.
  Test output: `AssertionError: expected [ {...}, {...}, {...}, ...(1) ] to have a length of 2 but got 4`.
- Impact: Plan D1 says "2 sends per recipient per 7 days". An attacker who times requests to the bucket edge doubles
  the emails a third party receives. The e2e flow 5 ("3rd request -> 202 but 2 files") also becomes flaky if a run
  crosses Thursday 00:00 UTC: the 3rd request then sends a 3rd email.
- Reproduce: `apps/web/tests/adversarial/report-gate-abuse.test.ts` > "PROOF: at most 2 emails reach one recipient within
  any 7-day span (window boundary)".
- Fix: Use a sliding window for the recipient key (for example a Redis sorted set of send times trimmed to 7 days, or
  `SET key NX EX 604800` per slot with 2 slots). Keep the boundary test as the regression test.
- Confidence: high

### [MEDIUM] Sub-addressing (`+tag`) gives one mailbox an unlimited number of per-recipient budgets
- ID: TE-checker-ui-2
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/rate-limit.ts:38-40 (`recipientKey`), apps/web/src/server/checker-ui/handlers.ts:150-155
- Evidence: `createHmac("sha256", emailHmacKey).update(email)` keys on the full address. `victim@`, `victim+1@` ...
  `victim+4@example.org` are 5 keys, so all 5 requests send. Test output: `expected 5 to be less than or equal to 2`.
  (Case and outer spaces are normalised correctly; the control test passes.)
- Impact: D1 ("spamming third parties via the gate") is bounded only by 5/day/client and the 300/day global ceiling.
  An attacker with a few client IPs can send dozens of DOI emails per day to one mailbox (most providers deliver `+tag`
  mail to the base mailbox), and exhausting the global 300/day also blocks the gate for every real user (D2).
  Mitigated today because production runs `MAIL_TRANSPORT=disabled`; it becomes live with the email-provider feature.
- Reproduce: `report-gate-abuse.test.ts` > "PROOF: sub-addressing does not multiply the per-mailbox budget".
- Fix: Derive the recipient key from a canonical mailbox: strip `+...` from the local part before the HMAC (send to the
  address as typed). Optionally also count per recipient domain. Add the test above to the unit suite.
- Confidence: high

### [MEDIUM] A failed send burns the recipient budget; later requests get 202 "confirmation_sent" with no email
- ID: TE-checker-ui-3
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/handlers.ts:150-176
- Evidence: `recipientSend(rcpt)` is counted first, then `globalSend()` (503 when over 300), then `reports.create(...)`,
  then `mailer.send(...)` (503 on throw). Any 503 after `recipientSend` keeps the count. Two 503s use up the 7-day
  budget; the next request is silently dropped with 202.
  Global-cap case: `expected [] to deeply equal [ 'ciso@example.com' ]`. Transport-error case: same output.
  Side effect: when `mailer.send` throws, the `report_requests` row with the address is already stored for 48 h
  although no email went out (the "a transport failure leaves an orphan pending row" test shows it).
- Impact: A real user who hits the global ceiling or a provider outage and retries is told "we sent you an email" and
  gets nothing for up to 7 days, with no way to tell. That breaks the gate's main job. It also stores personal data with
  no purpose (data minimisation).
- Reproduce: `report-gate-abuse.test.ts` > "PROOF: two 503 busy (global cap) then a retry next day still sends the
  email" and "PROOF: two transport failures then a working send still delivers".
- Fix: Check the global ceiling before the recipient counter. Count the recipient only after `mailer.send` succeeds, or
  roll back the count (DECR) and delete the pending row when the send fails. Keep the 202 for a capped recipient.
- Confidence: high

### [MEDIUM] DATABASE_URL validation can be bypassed: pg connects without TLS or without certificate checks
- ID: TE-checker-ui-4
- Severity: MEDIUM
- Location: apps/web/src/lib/env.ts:107-117
- Evidence: env.ts reads `new URL(u).hostname` and `searchParams.get("sslmode")` (the FIRST value).
  `pg-connection-string` 2.14.1 copies every query parameter (the LAST value wins), lets `host=` override the URL host,
  and honours `uselibpqcompat=true`. All four URLs below pass `parseEnv` in production:
  - `...@db.internal:5432/qr?sslmode=require&sslmode=disable` -> pg `ssl: false`
  - `...@db.internal:5432/qr?sslmode=verify-full&sslmode=no-verify` -> `rejectUnauthorized: false`
  - `...@localhost:5432/qr?host=db.internal` -> host `db.internal`, no TLS (the loopback check sees `localhost`)
  - `...@db.internal:5432/qr?sslmode=require&uselibpqcompat=true` -> `rejectUnauthorized: false`
  Test output: `expected { accepted: true, ... } to match object { safe: true }` (`"safe": false`) for each.
- Impact: The plan's guarantee "DATABASE_URL TLS required off-loopback" (§6, acceptance) is not enforced. A pasted or
  templated connection string (pooler URLs often carry extra parameters) can send DB credentials and personal data
  (emails) in cleartext or to an unauthenticated server, and the env check reports it as safe. Needs an operator
  mistake, so MEDIUM.
- Reproduce: `apps/web/tests/adversarial/env-database-url.test.ts` (4 PROOF cases).
- Fix: Validate what pg will actually use: run `parse()` from `pg-connection-string` in env.ts and require
  `host` in the loopback set OR (`ssl` is an object without `rejectUnauthorized === false`). Also refuse duplicate
  parameters and `host`/`uselibpqcompat`/`sslrootcert` overrides. Keep the 4 URLs as negative cases in `env.test.ts`.
- Confidence: high

### [LOW] PDF report (and OG image) clip long host names past the page edge
- ID: TE-checker-ui-5
- Severity: LOW
- Location: apps/web/src/server/report-pdf/render.ts:26-39 (`wrap` splits on spaces only), :81; apps/web/src/server/og/share-image.tsx:37
- Evidence: `Domain: <host>` is one unbreakable "word" at 13 pt bold. Right edge measured with pdf-lib metrics
  (margin limit 539.28, page width 595.28): 78-char host `kundenportal-authentifizierung.produktion.eu-central-1.example-versicherung.de`
  -> 556.07 (past the margin); 63-char label + `.example-bank.eu` -> 620.27 (cut off by the page); 253-char host -> 1942.24.
  OG image: the 79-char host puts 1176 ink pixels in the 72 px right padding (clipped at the image edge). Hosts of 36
  and 50 characters render correctly in the OG image (control tests pass).
- Impact: The deliverable of the email gate (and the social preview) can show a truncated domain, which is wrong in an
  "audit-ready" document. Rare (needs host names of about 80+ characters), no security impact.
- Reproduce: `apps/web/tests/adversarial/pdf-layout.test.ts`, `apps/web/tests/adversarial/og-layout.test.tsx`.
- Fix: In `wrap`, hard-break a word that is wider than the line (break after `.` or `-` first); in the OG image, shrink
  the host font size by length or allow `wordBreak: "break-all"`. Keep the layout tests.
- Confidence: high

### [LOW] Email addresses under IDN ccTLDs (punycode TLD) are refused although the checker accepts the same host
- ID: TE-checker-ui-6
- Severity: LOW
- Location: packages/shared/src/checker-ui.ts:47-56 (`.pipe(z.email())`)
- Evidence: `EmailSchema.safeParse("info@example.xn--p1ai").success === false` (also `.xn--fiqs8s`), while
  `normalizeHost("example.xn--p1ai") === "example.xn--p1ai"`. zod's email regex requires an alphabetic TLD (`[A-Za-z]{2,}`).
  The rest of the 46-case corpus (CRLF, U+2028, NEL, zero-width, RTL override, unicode IDN, IPv4/IPv6 literals, hex IP,
  reserved TLDs, display names, 1 MiB input, 255 chars, 254 chars exactly, punycode second-level domains, `+tag`,
  apostrophe) behaves correctly.
- Impact: Users of those TLDs cannot get the PDF (a false rejection). Small user base for an EU product.
- Reproduce: `apps/web/tests/adversarial/email-schema.test.ts` > "PROOF: accepts a punycode TLD that HostSchema accepts".
- Fix: Replace `z.email()` with a local-part check plus the existing `domainPartIsPublicHost` (which already enforces
  LDH and the TLD rules), or use a zod email pattern that allows `xn--` TLDs.
- Confidence: high

### [LOW] Rate-limited (and unavailable) `/g/{token}` pages answer HTTP 200
- ID: TE-checker-ui-7
- Severity: LOW
- Location: apps/web/src/app/g/[token]/page.tsx:17-27
- Evidence: For `rate_limited`/`unavailable` the page returns normal JSX, so Next sends 200. E2E: the first request for
  an unknown token is 404, and after 120 requests/min the body says "Too many requests", but the status is
  `Received: 200` (expected 429). The OG route does return 429/503 correctly.
- Impact: Clients, crawlers and monitoring see a "Too many requests" or "temporarily unavailable" page as a success.
  S1 enumeration is still throttled, so the security impact is low. But the plan's limit (§4) is not visible as a 429,
  and a DB outage on share pages looks healthy (200).
- Reproduce: `apps/web/tests/adversarial/e2e/checker-ui-adversarial.spec.ts` > "PROOF (TE-checker-ui-7)".
- Fix: Return the 429/503 status for these states (for example a route handler or middleware for `/g/*` that does the
  lookup, or render through a status-setting error boundary), and assert the status in e2e.
- Confidence: high

### [LOW] The D-7 e2e assertion is vacuous: it also passes with the old fixed 1 s polling
- ID: TE-checker-ui-8
- Severity: LOW
- Location: apps/web/e2e/tls-check.spec.ts:45-46; docs/decisions/tls-checker.md (D-7 row)
- Evidence: `expect(polls.length).toBeGreaterThan(0); expect(polls.length).toBeLessThanOrEqual(9);` on a PQ check that
  finishes in about 1-2 s. A fixed 1 s poller makes 2-3 requests there and passes too. The behaviour the decision log
  claims (backoff, stop after 30 s) was never exercised: `check-result.tsx` has no unit test, and no e2e keeps a check
  running. Also, the log says "9 polls at most", but there are 10 requests (1 initial + 9 scheduled).
- Impact: A regression back to fixed polling, or a poller that never stops, would not be caught.
- Reproduce: Reading the assertions is enough. The new test
  `checker-ui-adversarial.spec.ts` > "D-7 (non-vacuous)" seeds a result that stays `running` and asserts 10 polls,
  growing gaps (first < 0.9 s, fourth > 3.5 s), at most 30 s in total, "still running" shown and no poll afterwards.
  It **passes**: the implementation is correct and only the test was weak.
- Fix: Move the non-vacuous test into `e2e/` (or unit-test `CheckResult` with fake timers) and correct the "9 polls"
  wording.
- Confidence: high

### [LOW] Store and sweep integration tests never ran under the app roles (RLS and grants untested on real paths)
- ID: TE-checker-ui-9
- Severity: LOW
- Location: apps/web/src/server/checker-ui/stores.int.test.ts, apps/web/src/server/retention/sweep.int.test.ts, apps/web/e2e/constants.ts:15
- Evidence: Every store or sweep test connects as the superuser or table owner (the e2e as owner `qr_e2e`), which
  bypasses RLS and GRANTs. `roles.int.test.ts` checks only single statements. The real statements (`ON CONFLICT DO
  UPDATE ... RETURNING`, `SELECT ... FOR UPDATE`, the confirm CTE + lead upsert, cascading DELETE) were never run as
  `qr_web` / `qr_maintenance`, although plan change request 1 exists exactly because of RLS.
- Impact: A grant or policy regression (for example dropping UPDATE, which `FOR UPDATE` needs) would pass CI and fail
  only in production.
- Reproduce: `apps/web/tests/adversarial/app-roles.int.test.ts` runs the full store contract, concurrent upserts and
  share caps as `qr_web`, the sweep as `qr_maintenance`, and asserts that `qr_web` cannot sweep. All 13 tests **pass**
  (no defect today, only a coverage gap).
- Fix: Move `app-roles.int.test.ts` into `src/` so `npm run test:int` runs it.
- Confidence: high

### [LOW] Acceptance tests that did not test what the criterion says (now covered; all pass)
- ID: TE-checker-ui-10
- Severity: LOW
- Location: apps/web/e2e/report-gate.spec.ts:40-43, :88-96; apps/web/e2e/tls-check.spec.ts:31; apps/web/e2e/landing.spec.ts
- Evidence:
  (a) Criterion "CRLF/non-ASCII emails are rejected (400) and nothing is written to the outbox (e2e)": the e2e sends
  only CRLF payloads.
  (b) Criterion "GET /report/confirm never changes state": the e2e uses `page.request.get(link)`, which never runs the
  page's JS. A JS-executing link scanner (sandbox browser) is the realistic risk.
  (c) Flow 1 "landing -> PQ fixture -> grade A": the e2e starts at `/check`, not at `/`; `landing.spec.ts` never submits
  the form.
- Impact: The criteria were marked done without the test they name. The behaviour turned out to be correct.
- Reproduce: `checker-ui-adversarial.spec.ts` > "acceptance gap: non-ASCII / IDN / IP-literal emails..." (`ü`, IDN
  domain, `[127.0.0.1]`, U+2028 -> 400, nothing in the outbox), "D3: opening the confirm link in a JS-executing browser"
  (status stays `pending`, `downloads` 0, no lead), and "flow 1 from the landing page itself". All **pass**.
- Fix: Move these three tests into `e2e/`.
- Confidence: high

### [INFO] Logger denylist misses common names for personal data
- ID: TE-checker-ui-11
- Severity: INFO
- Location: apps/web/src/server/tls-check/log.ts:16-29
- Evidence: `redactFields` keeps `ipAddress`, `remoteAddr`, `xForwardedFor`, `recipient`, `rcpt`, `mail`, `address`,
  `e_mail`, `confirm_link`, `link` (`DENY_PATTERN` only matches `ip$`, `url$`, `email`, `token`, ...). No current caller
  uses these keys. A full-flow test (request -> confirm -> unsubscribe) shows that no address, token or client IP
  reaches the logs today (it passes).
- Impact: None today. A future caller using one of these names would leak personal data to the logs.
- Reproduce: `apps/web/tests/adversarial/lead-and-logs.test.ts` > "logger denylist ..." (10 cases).
- Fix: Change to an allowlist of log keys (`checkId`, `client`, `lead`, `outcome`, `host`, `durationMs`, counts), which
  closes the class.
- Confidence: medium

## Edge cases that held (no finding)
- Every POST: empty body, `null`, `[]`, number, string, broken JSON, 2 KiB + 1, 1000-deep nesting, a streamed
  oversize body with no Content-Length, emoji in fields: 400 / 404 / 204 as specified, never 5xx.
- Content-Type `Application/JSON; charset=utf-8` accepted; `text/plain`, form, multipart and `json-patch+json` refused.
- After unsubscribe, downloads 2-5 of the same link never re-create the lead or return a new unsubscribe URL.
- 4th share link -> 429 `share_limit`, and the UI shows the right message (e2e).
- Concurrent snapshot upserts and share creates under `qr_web` keep one row and the cap of 3.
- Main e2e suite x3 (63 runs): no flake.

## Severity count
CRITICAL 0, HIGH 0, MEDIUM 4, LOW 6, INFO 1.
