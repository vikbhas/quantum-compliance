# checker-ui round 2: devil's advocate

Date: 2026-12-17. Branch `feat/checker-ui`, uncommitted working tree. Agent: devils-advocate.
Inputs: `round-2/test-engineer.md`, `round-2/security-auditor.md`, `round-2/red-team.md` (and `red-team-poc/`),
`round-2/build-log.md`, `round-1/verdict.md`, `docs/decisions/checker-ui.md`, `docs/adr/0003-checker-ui.md`,
the proof tests in `apps/web/tests/adversarial/round-2/`, and the code. No application code was changed. No
files were created outside this report.

## What I re-ran

| Suite | Result |
| --- | --- |
| `npx vitest run --config tests/adversarial/vitest.config.ts tests/adversarial/round-2` (apps/web) | 10 failed / 63 passed: 8 migration-lint (TE-r2-2), 1 og-cache (TE-r2-3), 1 deps-refusal pool leak (TE-r2-5). Identical to TE |
| `DATABASE_URL=postgres://localhost:5432/postgres npx vitest run --config tests/adversarial/round-2/vitest.int.config.ts` (PG 17, Redis 7.2) | 4 failed / 6 passed: ADR "2 days" TTL (TE-r2-6a, `expected 86400 to be greater than 86400`), NOINHERIT owner membership and `pg_write_all_data` (TE-r2-4), pool starvation (TE-r2-1, `timeout exceeded when trying to connect`). Identical to TE |
| Read | `red-team-poc/int/int-poc-output.txt` (3 role-guard failures, same mechanism as TE-r2-4 plus the `qr_maintenance` case) |

I checked that `migration-lint.test.ts` copies the real lint regex verbatim (`migrations.test.ts:12`), so TE-r2-2 tests the
real rule, not a strawman. I did not re-run the live stack or the Go suites.

## The fact that still drives most severities

Production accepts only `MAIL_TRANSPORT=disabled` (`env.ts:102-104`), and `handleReportRequest` returns
`503 email_disabled` (`handlers.ts:134`) before any limiter, ledger, row or send. So **every finding about the send
path is unreachable in any deployable configuration**: TE-r2-1, SEC-r2-2, SEC-r2-1, SEC-r2-4, RED-r2-2, RED-r2-3,
TE-r2-7, TE-r2-8, and my DA-r2-3 and DA-r2-5. They belong in the `email-provider` launch gates unless the fix is a
one-line copy or doc change in code this feature owns.

The opposite is true for **share links, `/g/{token}`, the OG image, the landing page and `/privacy`**: they are live in
production the moment this branch is deployed. No reviewer attacked the gap between what the decisions file says must
happen "before the public launch of share links" and the fact that this feature *is* that launch (DA-r2-1).

## Duplicates (one ruling per root cause)

| Root cause | Findings | Note |
| --- | --- | --- |
| DB transaction held across `mailer.send` | TE-r2-1 = SEC-r2-2 | Same mechanism, same fix. RED-r2-3 and DA-r2-5 share the same design decision (send coupled to the transaction and to the release), so all four should be ruled together as one launch gate (proposed G-8) |
| Role guard checks attributes, not effective rights | TE-r2-4 = SEC-r2-5a = RED-r2-1 | RED adds a third case (`qr_maintenance` member). Three severities filed (INFO, INFO, LOW) |
| Stale docs after round 2 | TE-r2-6 = SEC-r2-6 | SEC also lists `next.config.ts:33` (`/unsubscribe` rule), `env.ts:42` ("leads") and `README.md:170` |
| Redis >= 7 / `EXPIRE NX` / no rollback | TE-r2-8 = RED "Note, not a finding" | Agree with both: document, no code change needed |
| Email-template retention sentence | SEC-r2-1, extended by DA-r2-3 | Same two lines of `templates.ts`; fix once |

Bookkeeping: SEC filed both `SEC-checker-ui-r2-5` (gitleaks) and `SEC-checker-ui-r2-5a` (role guard). The judge should
keep them apart; they are unrelated.

## Part A: ruling proposals per finding

### TE-r2-1 / SEC-r2-2 (transaction held open during send): AGREE LOW, DEFER to a new launch gate G-8

Reproduced (`report-store.int.test.ts`, connect timeout after 2 s). The mechanism is real. But:
- It cannot happen in production: `disabled` returns before the transaction, and `outbox`/`memory` are instant and
  never run in an https production deployment.
- The fix changes the shape of a decision the judge made in round 1 (TE-3: "a failed send leaves no orphan row"; ADR §3
  "Row and send in one transaction", so `qr_web` needs no DELETE). Both proposed fixes (commit first and let the sweep
  clean up, or enqueue after commit) reopen that decision. That is a design choice for the `email-provider` feature,
  which will also choose the transport timeout semantics (RED-r2-3). It should not be patched now against a transport
  that does not exist.
- Proposed gate **G-8**: "No DB transaction or pooled connection is held across network I/O to the mail provider; the
  transport has a hard timeout; `idle_in_transaction_session_timeout` is set for `qr_web`; ambiguous provider failures
  (timeout after accept) keep the reservation and do not deliver a dead link (RED-r2-3, DA-r2-5)." Keep the TE proof as
  the regression test for that feature.

Not blocking.

### TE-r2-2 (migration lint misses CREATE TABLE variants): AGREE LOW, fix now

Reproduced (8 failures). The proof uses the real regex. The lint is the only automated enforcement of the CLAUDE.md
rule "define retention for every table" and of the M-1(e) "no email column" rule, and the Scanner feature adds tables
next. The fix is two lines (count `\bCREATE\s+(UNLOGGED\s+)?TABLE\b` in comment-stripped SQL and compare with the
parsed count). Cheap and in scope, but not a security exposure today: no current table is missed (control passes).

### TE-r2-3 (OG cache has no in-flight de-duplication): SEVERITY-CHANGE LOW to INFO

Reproduced (20 concurrent misses give 20 renders). The severity is inflated:
- Round 1 measured one OG render at about 16 ms (`round-1/devils-advocate.md`, "og_ms=15.8"). Twenty concurrent
  misses cost about 0.3 s of CPU once per snapshot. After that, every hit is served from the cache.
- Unfurlers (Slack, Teams, LinkedIn) fetch once per platform and cache on their side. "Many crawlers within
  milliseconds" is a handful of requests, not hundreds.
- The "cycle through 101 snapshots" case is the same as having no cache, which is exactly the round-1 state the judge
  accepted at LOW. It is bounded by the 120/min view limit and by G-7.
The fix is five lines and harmless. Do it if convenient, but it does not block.

### TE-r2-4 / SEC-r2-5a / RED-r2-1 (role guard): merged, SEVERITY-CHANGE RED's LOW to INFO; fix now because it is cheap

Reproduced (TE int proofs, RED int output). I dispute LOW:
- Every case needs two independent failures: the operator ignores `README.md:154` ("give the app a login that is only
  a member of `qr_web`") **and** an attacker gets SQL execution through the web app. All three reviewers looked for
  the second failure and found none. Every statement is constant text with `$n` parameters (SEC verified this).
- The guard does what ADR 0003 §1 says it does (superuser, BYPASSRLS, owns or inherits the owner). It was never
  specified to prove "no DELETE". The NOINHERIT case is the only one that slips past the written spec, and it needs a
  deliberate `GRANT ... WITH INHERIT FALSE`, which an operator does not do by accident.
- In the realistic misconfiguration (one login for both web and worker, RED's `qr_maintenance` case) RLS is still in
  force. Only the grant set is wider.

The fix is still worth doing now, because it costs about 10 lines and the int test exists:
1. `pg_has_role(current_user, c.relowner, 'MEMBER')` instead of `'USAGE'` (catches SET-only membership).
2. Refuse if `has_table_privilege(current_user, t, 'DELETE' | 'TRUNCATE')` is true for any checker-ui table. That one
   check covers `pg_write_all_data` and `qr_maintenance` membership by effect, so no denylist of role names is needed.
3. Belt and braces (TE's optional point, which I would make mandatory): scope the `qr_web_all` policies to
   `FOR SELECT`, `FOR INSERT`, `FOR UPDATE` instead of the implicit `FOR ALL` (`db/roles.sql:53-57`). Then RLS denies a
   DELETE by a `qr_web` member even when another grant provides the privilege. This is the fix that makes the ADR's
   "qr_web has DELETE on no table" true at the policy layer as well as the grant layer.

Not blocking.

### TE-r2-5 (pool leak when the role check throws): AGREE INFO

Reproduced. The pg pool closes idle clients after its idle timeout, so the impact is a few extra connections for about
30 s during a DB incident. Fix it with the try/finally TE gave, and move `deps-refusal.test.ts` into `src/`, because
the L-5 refusal wiring otherwise has no test in a DoD suite (`deps.ts` is excluded from coverage). The second point is
more important than the leak.

### TE-r2-6 / SEC-r2-6 (doc drift): AGREE INFO, fix now

Reproduced (`TTL = 86400`). The README and the ADR are the retention record for an auditor. They should match the code
(1 day). Also delete the `/unsubscribe` header rule and "leads" in the `env.ts` comment. Nothing about this blocks, but it
costs minutes.

### TE-r2-7 (`+x@` canonicalises to `@domain`): AGREE INFO

It makes the budget stricter, not looser. Folding it into G-1 is fine.

### TE-r2-8 (Redis >= 7, no cluster): AGREE INFO

Document "Redis >= 7.0, single shard" in ADR 0003 and the README. One more reason to do it: the likely managed EU Redis
offerings differ in Lua and `EXPIRE NX` support. A cheap startup check of `INFO server` would turn a 7-day recipient
lockout (TE's failure mode) into a refusal to serve.

### SEC-r2-1 (email template still says "we delete your address after 48 hours"): AGREE LOW, fix now

This is the only text a third-party mailbox owner ever sees, and it describes processing that no longer exists (the
address is never stored). This is a copy fix in a file this feature owns. It does not wait for the provider. See DA-r2-3
for the second false sentence in the same paragraph, and fix both together.

### SEC-r2-3 (default privileges cover tables, not functions): SEVERITY-CHANGE LOW to INFO

The PUBLIC `EXECUTE` default is real (verified by SEC). But the impact claim needs a further step that is not stated:
- A `SECURITY INVOKER` function called by `anon` runs as `anon`, which has no table grants and no RLS policy. It can
  reach nothing.
- Only a future `SECURITY DEFINER` function is dangerous. That is the most-reviewed Postgres pattern there is, and the
  next feature's review would have to approve it.
- checker-ui creates no function and no sequence that matters (UUID keys).
So this is latent hardening, not a LOW in this feature. Adding the three `REVOKE ... ON FUNCTIONS` lines to
`roles.sql` now is fine and cheap. The README note "migrations run as the role that ran `roles.sql`" is the more useful
part, because the L-8 table revoke has the same limitation.

### SEC-r2-4 (rcptRef + checkId link a recipient pseudonym to a domain in logs): AGREE INFO

Belongs in G-4 and the legal review of `/privacy`. It is unreachable while mail is disabled: no `report_request_*`
line can be written.

### SEC-r2-5 (gitleaks allowlist): AGREE INFO, record as a FALSE POSITIVE in docs/decisions

SEC's corpus test is convincing (anchored, case-sensitive, value-only, adjacent secrets still reported). The CODEOWNERS
suggestion is good practice but does not belong to this feature.

### SEC-r2-7 (Redis CI image not pinned by digest): AGREE INFO

Only the `web` job line is new. The `e2e` job line predates this feature. Fix both in one line each.

### RED-r2-2 (global-ceiling counting oracle): SEVERITY-CHANGE LOW to INFO, fold into G-3

Reproduced by RED (unit and live). The mechanism is real. The attack is not practical:
- Unreachable in production (mail disabled).
- To read one bit, the attacker must be first after 00:00 UTC, with no other user's request in the window, and must
  then **send about 300 real emails from our provider** to fresh mailboxes they control. That run is the RT-5 drain
  (G-2), which G-2's 50%-of-ceiling alert is designed to flag. It also turns the gate off for everyone for the rest of
  the day, so it is noticed.
- One legitimate request anywhere in the run shifts the count by one, which is the size of the signal. The answer
  ("someone sent this mailbox at least 2 unconfirmed or 6 total reports this week") is worth very little.
- The probe itself mails the target when it is not capped, so it is visible to the victim.

The fix RED proposes (count a capped drop against the global ceiling) changes what the counter means. It is "emails sent
per day", the provider quota, and the fix would make it "requests per day". That is a provider-budget decision. G-3
already requires the capped and uncapped paths to do the same work (enqueue, then drop in the job). If G-3 is built as
written, the job can charge the global unit in both cases, so G-3 is where this belongs. Not blocking.

### RED-r2-3 (send accepted, then reported as failed, is released): AGREE INFO, and it is worse than stated

RED rates the impact as cap overflow only. It also **delivers a dead link**: the provider delivered the email, `send`
threw, so `create()` rolled the INSERT back (`report-request.ts:55-63`). The recipient's confirm link then hits a row
that does not exist and gets 404. Rule it together with TE-r2-1/SEC-r2-2 under G-8. See DA-r2-5 for the mirror case.

### Residuals RT-3 / RT-5 / L8 (RED): no change

All three were ruled in round 1 (accepted residual, G-2, G-3). They reproduce as expected. Nothing new.

## Conflicting fixes the judge must reconcile

1. **TE-r2-1/SEC-r2-2 option (a) "commit the pending row first, then send" vs round-1 TE-3 "no orphan row".** The ADR
   currently promises that `qr_web` needs no DELETE *because* the row and the send share a transaction. If the row is
   committed first, a failed send leaves a row. That row is harmless (it has no address and only a dead token hash),
   and the sweep removes it after 48 h, but the ADR text and the TE-3 test must change. Decide this once, in G-8.
2. **RED-r2-3 "treat timeouts as sent" vs DA-checker-ui-2/P-RCPT "only successful sends count".** With a real
   provider, "successful" must be defined as "not definitely rejected". Write that into G-8 as well, so the
   email-provider builder does not have to guess.
3. **RED-r2-2 "charge capped drops to the global counter" vs the counter's meaning (provider quota).** Resolve in G-3.

## Part B: what everyone missed

### [MEDIUM] Share links and `/privacy` go live in production with no enforced launch gate, while the decisions file says share links need G-7 and a working takedown contact first
- ID: DA-checker-ui-r2-1
- Severity: MEDIUM
- Location: apps/web/src/components/check-result.tsx:152 (`<ShareButton>` is unconditional); apps/web/src/app/privacy/page.tsx:31, 84-87; docs/decisions/checker-ui.md "Other deferrals" (G-7); apps/web/src/lib/env.ts (no share or contact setting)
- Evidence: mail is gated in code: `env.ts:102-104` refuses any transport except `disabled` in production. Share links
  are not gated at all. `check-result.tsx:152` renders `<ShareButton checkId={r.scanId} />` for every graded result,
  and `/g/{token}` plus the OG image are served whenever `DATABASE_URL` is set (it is required in production). The judge
  deferred G-7 with the condition "it must be done before the public launch of share links". Deploying this branch
  *is* that launch, and nothing enforces the condition. Likewise, the only takedown and Art. 17 channel the L-4 runbook
  names is "the address on `/privacy`", and that address is
  `privacy@quantumready.invalid (placeholder until legal review; the operator replaces it before launch)`, a reserved TLD
  that can never receive mail. The page also shows "Draft: this notice is pending legal review." The ADR (§7,
  Consequences) asks for legal review "before launch" in prose only. No env check, test or CI gate exists.
- Impact: as soon as this branch is deployed, anyone can publish a QuantumReady-branded "Grade F" page and social-card
  image for any company's domain (DA-9, accepted in round 1 only because a takedown path was promised). The company has
  no working address to ask for removal, and data subjects have no working Art. 13(1)(a)/(b) contact. For a product
  that sells GDPR and NIS2 readiness to EU CISOs, a draft privacy notice with an undeliverable contact on the public
  site is a credibility and regulatory risk. It also breaks a judge condition (G-7) without any record. It needs no
  attacker, only a deploy.
- Reproduce: `grep -n "ShareButton" apps/web/src/components/check-result.tsx` (no `emailEnabled`-style guard);
  `grep -n "quantumready.invalid" apps/web/src/app/privacy/page.tsx`; `grep -rn "SHARE" apps/web/src/lib/env.ts` (no
  result). Build with `NODE_ENV=production` and valid env: the share button, `/g` and `/privacy` with the placeholder are served.
- Fix: mirror the mail gate. (1) Add `PRIVACY_CONTACT_EMAIL` to the env schema, required in production, refused if it
  ends in `.invalid`/`.example`/`.test`, rendered on `/privacy` (unit test for the refusal; e2e reads the rendered
  value). (2) Add `SHARE_LINKS` (`enabled`/`disabled`, default `disabled` in production): when disabled, hide the share
  button, and answer `POST /api/v1/shares` with 503 and `/g/*` with 404. The operator turns it on only after G-7 and the
  legal review. One e2e test runs with it disabled. Alternatively the judge records in docs/decisions that G-7 is
  waived for launch, and why. Either way the condition must not stay in prose only.
- Confidence: high (evidence); medium (severity: the judge may rate it LOW if a human-run launch checklist exists, but I
  found none in the repo)

### [LOW] Domain-owner takedown (L-4) is not durable: the deleted grade page can be re-created within seconds
- ID: DA-checker-ui-r2-2
- Severity: LOW
- Location: README.md:192-203 (takedown runbook); apps/web/src/server/checker-ui/snapshot-store.ts:43-55; apps/web/src/server/checker-ui/handlers.ts:99-117
- Evidence: the runbook's only action is `DELETE FROM check_snapshots WHERE host = $1`. There is no opt-out list.
  `handleCreateShare` checks only the client rate limit and that the check is graded. `snapshots.upsert` inserts any
  host. Anyone (including whoever posted the original link) can run a new free check of the same host and share it again
  at once, within the 20/h share limit.
- Impact: the round-1 DA-9 ruling accepted the "branded grade page for any domain" risk because a takedown runbook would
  exist. The runbook removes one instance. An adversarial sharer (a competitor, or a disgruntled ex-employee) re-posts
  within a minute, and the domain owner has to email again each time. The promise "we delete matching records without
  delay" on `/privacy` is literally kept, but the owner's actual request ("stop publishing grades of my domain") is not.
- Reproduce: follow the runbook for host H; `POST /api/v1/tls-check {target: H}`; poll; `POST /api/v1/shares
  {checkId}` returns 201 and a working `/g/{token}` for H.
- Fix: a `share_optouts(host text PRIMARY KEY, created_at, expires_at)` table with a `-- retention:` header (for
  example 12 months, renewable on request). `handleCreateShare` returns 403 `share_disabled_for_domain` for a listed
  host (unit + int test), and `loadSharedGrade` treats a listed host as `not_found`. Extend the runbook to insert the
  row. The free check itself stays available (it is a public handshake). If the judge prefers, this can be part of the
  DA-r2-1 launch condition instead of this round.
- Confidence: high

### [LOW] The confirmation email promises "we will not email you again", which P-RCPT does not keep
- ID: DA-checker-ui-r2-3
- Severity: LOW
- Location: apps/web/src/server/mail/templates.ts:45 (EN), :61 (DE: "und schreiben Ihnen nicht erneut")
- Evidence: P-RCPT allows **2 unconfirmed** sends per canonical address in any 7 days (`recipient-ledger.ts:23`), with
  no lifetime limit. Anyone can trigger the second email the next day, and two more every week after that. RED's
  RT-1 re-run shows the cap working as designed: "2 emails from 15 requests". The round-1 verdict, M-1(c), said this
  sentence "is true again once leads are gone". It is not: removing leads removed *marketing* email, not repeat
  confirmation emails.
- Impact: the only text a non-consenting third party receives makes a promise that the system breaks by design. When
  the second email arrives, the recipient is likely to report it as spam, which hurts deliverability once the provider
  is live, and it makes the DOI evidence inconsistent with what actually happened. This is the same transparency class
  as SEC-r2-1, in the next sentence of the same paragraph. Unreachable while mail is disabled.
- Reproduce: unit level with the memory ledger: two `handleReportRequest` calls for `x@example.com` from two
  clients 1 day apart each send an email (`recipient-policy.test.ts` already asserts 2 sends for the cap).
- Fix: fix together with SEC-r2-1 in one test-first change: `templates.test.ts` asserts that the template contains
  neither "48 hours"/"48 Stunden" nor "not email you again"/"nicht erneut". Suggested EN wording: "We do not store your
  address. If you did not ask for this, ignore this email: we send at most two such emails to one address in 7 days."
  Mirror it in DE, and state the same facts in `/privacy`.
- Confidence: high

### [LOW] The PDF says "No issues were found" directly under "Certificate: not quantum-safe"
- ID: DA-checker-ui-r2-4
- Severity: LOW
- Location: apps/web/src/server/report-pdf/copy.ts:43 (EN `noReasons`) and the DE equivalent ("wurden keine Mängel gefunden"); apps/web/test-fixtures/checker-ui/pdf-golden-a.en.txt
- Evidence: the grade-A golden, the "audit-ready" deliverable, reads, in order:
  ```
  Certificate: not quantum-safe (ECDSA)
  Track PQ certificate support (ML-DSA) ... so this does not lower the grade.
  ...
  Why this grade
  No issues were found on the negotiated connection.
  ```
  The M-4 fix added the caveat but kept the sentence that says the opposite. The share page avoids this: it hides the
  reasons block when it is empty (`g/[token]/page.tsx:58`).
- Impact: a CISO who forwards the PDF to an auditor gets one document that says both "not quantum-safe" and "no issues".
  The summary line is the one that gets quoted. This product exists to prevent exactly that false "all clear" (round-1
  DA-1, accepted at MEDIUM). Here it is LOW, because the caveat is on the same page.
- Reproduce: `cat apps/web/test-fixtures/checker-ui/pdf-golden-a.en.txt`.
- Fix: change `noReasons` to "Nothing on this connection lowered the grade." / "Auf dieser Verbindung hat nichts die
  Note gesenkt." Update both goldens, and add a golden assertion that "No issues" never appears when
  `certQuantumVulnerable` is true.
- Confidence: high

### [INFO] An email that was sent but whose row commit failed carries a dead link and holds a recipient slot that can never be freed
- ID: DA-checker-ui-r2-5
- Severity: INFO
- Location: apps/web/src/server/checker-ui/handlers.ts:174-183; apps/web/src/server/checker-ui/report-request.ts:54-63
- Evidence: `mailed = true` is set inside the transaction callback, and then `COMMIT` runs. If `COMMIT` fails (connection
  drop, failover), the catch sees `mailed === true` and does not release the reservation (the comment says this is on
  purpose), but the row is gone. The recipient holds a link whose token hash exists nowhere, so confirm gives 404. The
  ledger member is a request id that no row will ever confirm, so it counts as **unconfirmed** for the full 7 days.
  RED-r2-3 is the mirror case: send accepted, `send` throws, the row is rolled back *and* the reservation is released.
- Impact: rare (it needs a commit failure after a successful send). The user gets a broken email and cannot recover the
  slot by confirming, which is exactly the recovery path the RED-5 residual relies on. Unreachable while mail is disabled.
- Reproduce: unit test with a `Db` fake whose `transaction` runs the callback and then throws on commit: one email in
  the memory mailer, `reports.confirm` of its token returns null, and `ZCARD report:rcpt:u:{key}` stays 1.
- Fix: no change now. Add it to G-8. Decoupling the send from the transaction (commit the row first, then send) removes
  both this case and RED-r2-3's dead link.
- Confidence: high (mechanism, from the code); low (likelihood)

### [INFO] The certificate caveat fails open for an `unknown` certificate algorithm
- ID: DA-checker-ui-r2-6
- Severity: INFO
- Location: packages/shared/src/checker-ui.ts:106-108 (`isCertQuantumVulnerable`); workers/tls/internal/checker/observe.go:175-189
- Evidence: `isCertQuantumVulnerable` returns true only for `RSA`/`ECDSA`/`Ed25519`. The worker maps every other
  `x509.PublicKeyAlgorithm` (DSA, and any future type) to `"unknown"`, and `unknown` gives `certQuantumVulnerable: false`:
  no caveat on the PDF, the share page or the OG image. Only `ML-DSA` actually justifies "no caveat".
- Impact: low reachability today, because a Go TLS client cannot complete a handshake with a DSA or unparsed key, so such a
  result is normally not graded A. But the product rule is that a false "quantum-safe" signal is worse than none, and
  the default runs the wrong way. A future worker change (for example a TLS 1.2 path, or a new key type) would silently
  drop the caveat.
- Reproduce: `isCertQuantumVulnerable("unknown") === false` (unit).
- Fix: make it fail closed. Show the caveat unless the algorithm is a known PQ algorithm (`ML-DSA`). For `unknown` print
  "Certificate: quantum safety not determined (unknown key algorithm)". Add a negative fixture with `unknown`.
- Confidence: medium

## Severity count (new findings)

| Severity | Count | IDs |
| --- | --- | --- |
| MEDIUM | 1 | DA-checker-ui-r2-1 |
| LOW | 3 | DA-checker-ui-r2-2, DA-checker-ui-r2-3, DA-checker-ui-r2-4 |
| INFO | 2 | DA-checker-ui-r2-5, DA-checker-ui-r2-6 |

## Bottom line for the judge

- No finding from any reviewer this round is HIGH or CRITICAL, and I would not raise any. Every round-1 fix holds
  under my re-runs.
- **Fix now (in scope, cheap, mostly copy/docs):** DA-r2-1 (env gate for share links and the privacy contact, or a
  recorded waiver of G-7), SEC-r2-1 + DA-r2-3 (one template change), DA-r2-4 (one PDF string), TE-r2-6/SEC-r2-6 (docs),
  TE-r2-2 (lint), the role-guard hardening (merged TE-r2-4/SEC-r2-5a/RED-r2-1, policy scoping included), moving
  `deps-refusal.test.ts` into `src/` (TE-r2-5).
- **Defer to email-provider launch gates:** a new G-8 for TE-r2-1/SEC-r2-2/RED-r2-3/DA-r2-5 (send outside the
  transaction, transport timeout, ambiguous-failure semantics); RED-r2-2 into G-3; SEC-r2-4 into G-4; TE-r2-7 into
  G-1; TE-r2-8 as a documented requirement.
- **INFO, optional:** TE-r2-3, SEC-r2-3, SEC-r2-5 (FALSE POSITIVE to record), SEC-r2-7, DA-r2-2 (or fold it into the
  DA-r2-1 launch condition), DA-r2-6.
- DA-r2-1 is the only item I would treat as blocking, and only because a judge condition (G-7) and the takedown promise
  (L-4) currently depend on a deploy step that nothing checks. A one-line waiver in docs/decisions would also close it,
  but someone has to make that decision on purpose.
