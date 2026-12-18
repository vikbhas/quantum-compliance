# checker-ui round 1: devil's advocate

Date: 2026-12-17. Branch `feat/checker-ui`, uncommitted working tree. Agent: devils-advocate.
Inputs: `docs/plans/checker-ui.md` (incl. plan change requests 1-8), `build-log.md`, `test-engineer.md`,
`security-auditor.md`, `red-team.md`, the proof tests in `apps/web/tests/adversarial/` and
`red-team-poc/`, and the code. No application code was changed. I created two throwaway probe tests
(timing and a multi-domain user), ran them, and deleted them again; their output is quoted below.

## What I re-ran

| Suite | Result |
| --- | --- |
| `npx vitest run --config tests/adversarial/vitest.config.ts` (apps/web) | 23 failed / 70 passed, identical to the test-engineer's report. Every TE PROOF reproduces |
| `red-team-poc/web/run-web-poc.sh` | 7 failed / 39 passed (RT-1 to RT-7), identical to the red-team report |
| Probe: OG and PDF render cost (20 runs each, M-series laptop) | `og_ms=15.8 pdf_ms=2.5` per render |
| Probe: one honest user, three of their own check IDs, confirms every email | `b1 request=202 email=true confirm=200` / `b2 request=202 email=true confirm=200` / `b3 request=202 email=false confirm=-` |

I did not re-run the live stack (`red-team-poc/live`) or the Go and DB integration suites.

## The fact that changes most severities: no email can leave production today

`env.ts:108-110` rejects `memory` in production, and rejects `outbox` unless the app origin is loopback
**and** `QR_E2E_ALLOW_HTTP_LOOPBACK=1`. A real https deployment can only run `MAIL_TRANSPORT=disabled`,
and then `handleReportRequest` returns `503 email_disabled` (`handlers.ts:130`) before any limiter, row,
counter or lead is touched. So in any deployable configuration of this feature:

- no `report_requests` row, no `email_leads` row, no `report:rcpt:*` counter and no email can exist;
- every finding about the recipient cap, the global cap, DOI/marketing consent, unsubscribe and the
  oracle is **not reachable in production** until the `email-provider` feature turns a transport on.

That is not a reason to drop them. The email-provider plan (plan §1) is defined as a transport feature
(SPF/DKIM/DMARC, bounces, DPA). Nobody will reopen the rate-limit or consent design there unless the
judge writes it down now. My recommendation is to split them into two groups:

1. **Fix in this feature.** These are design decisions in code this feature owns. They are cheap now
   and expensive to retrofit once leads exist: the consent/DOI semantics (SEC-1/RED-1), the check order
   in `handleReportRequest` (TE-3/RED-6), and the recipient-cap policy as a whole (DA-checker-ui-2
   below). One coherent policy is needed, because the proposed fixes conflict (see "Conflicting fixes").
2. **Record as launch gates for `email-provider`** (a decision entry or ADR 0003 "preconditions for
   enabling mail"): `+tag` normalisation, sliding windows, the coarser /48 bucket, CAPTCHA or
   proof-of-work, and alerting on the global ceiling. Their right shape depends on the provider
   (suppression lists, provider quotas, bounce feedback).

Findings that **are** reachable in production today: TE-4/SEC-3 (DATABASE_URL), SEC-5/TE-9 (app role),
TE-5 (PDF/OG clipping), TE-6 (punycode TLD; the gate is hidden anyway, so effectively not reachable),
TE-7/RED-8 (`/g` 200), SEC-7/8/9, and my DA-1, DA-6, DA-7, DA-8, DA-9.

## Duplicates (the judge should rule once per root cause)

| Root cause | Findings | Note |
| --- | --- | --- |
| A third party can set `marketingConsent`; the PDF click becomes the "DOI proof" | SEC-checker-ui-1, RED-checker-ui-1 | Same evidence (SEC probe = RED RT-4/L2). Both MEDIUM |
| Recipient key is the full address (`+tag`, Gmail dots) | TE-checker-ui-2, SEC-checker-ui-2 (first half), RED-checker-ui-2 | Severity split: TE MEDIUM, SEC LOW, RED MEDIUM |
| Fixed epoch-aligned windows (`floor(t / windowMs)`) | TE-checker-ui-1, SEC-checker-ui-2 (second half), RED-checker-ui-4 | TE MEDIUM, SEC LOW, RED LOW |
| Recipient counter is incremented before the global check and before the send | TE-checker-ui-3, SEC-checker-ui-4 (last sentence), RED-checker-ui-5 (griefing variant), RED-checker-ui-6 (oracle variant) | One reorder fixes TE-3 and the status-code half of RED-6. RED-5 needs a policy change, not only a reorder |
| Global 300/day ceiling exhaustible from one IPv6 /56 | SEC-checker-ui-4, RED-checker-ui-3 | SEC LOW, RED MEDIUM |
| `DATABASE_URL` TLS check reads the URL, not what `pg` uses | TE-checker-ui-4, SEC-checker-ui-3 | TE MEDIUM, SEC LOW |
| App never runs as `qr_web` (owner bypasses RLS) | SEC-checker-ui-5, TE-checker-ui-9 | TE-9 is the test gap; SEC-5 is the missing runtime guard |
| `/g/{token}` answers 200 when rate-limited or unavailable | TE-checker-ui-7, RED-checker-ui-8 | TE LOW, RED INFO |

**SEC-checker-ui-2 breaks the format rule "one issue per finding"** (docs/FINDINGS_FORMAT.md): it combines
the `+tag` bypass and the fixed bucket. Rule on the two halves through TE-2/RED-2 and TE-1/RED-4.

## Part A: ruling proposals per finding

Column "Prod today" = reachable in a production deployment of this feature as it stands.

| Finding | Verdict | Prod today | Belongs to |
| --- | --- | --- | --- |
| SEC-1 / RED-1 marketing consent via PDF click | AGREE (MEDIUM) | no | **this feature** |
| TE-2 / RED-2 / SEC-2a `+tag` | SEVERITY-CHANGE to LOW for this feature; MEDIUM launch gate for email-provider | no | email-provider (gate) |
| TE-1 / RED-4 / SEC-2b fixed buckets | SEVERITY-CHANGE TE-1 MEDIUM to LOW (agree with RED/SEC) | no | email-provider (gate); e2e flake part: this feature |
| TE-3 send failure burns the budget | SEVERITY-CHANGE MEDIUM to LOW; still fix here (two-line reorder) | no | this feature |
| SEC-4 / RED-3 global ceiling exhaustion | SEVERITY-CHANGE RED-3 MEDIUM to LOW (agree with SEC) | no | email-provider (gate) |
| RED-5 recipient-cap griefing | AGREE (LOW); fold into one recipient policy with DA-2 | no | this feature (policy) |
| RED-6 "no oracle" does not hold | SEVERITY-CHANGE LOW to INFO; fixed by the TE-3 reorder | no | this feature |
| RED-7 unsubscribe shares the confirm bucket | AGREE (LOW) | no | this feature (one-line fix) |
| SEC-6 unsubscribe link shown once | AGREE (LOW); see DA-3, the schema cannot do better | no | this feature |
| TE-4 / SEC-3 DATABASE_URL | AGREE with TE: **MEDIUM**, not LOW | **yes** | this feature |
| SEC-5 / TE-9 app role not enforced | AGREE (LOW) | **yes** | this feature |
| TE-5 PDF/OG clip long hosts | AGREE (LOW) | yes | this feature |
| TE-6 punycode TLD emails | SEVERITY-CHANGE LOW to INFO | no (gate hidden) | either |
| TE-7 / RED-8 `/g` 200 | AGREE with RED: INFO | yes | this feature (accept or fix) |
| TE-8 vacuous D-7 assertion | AGREE (LOW) | n/a (test quality) | this feature |
| TE-10 acceptance tests that did not test the criterion | SEVERITY-CHANGE LOW to INFO (behaviour correct, tests exist now) | n/a | this feature |
| TE-11 logger denylist | AGREE (INFO) | n/a | either |
| SEC-7 semgrep skips untracked files | AGREE (INFO) | n/a | tooling |
| SEC-8 pdf-lib unmaintained | AGREE (INFO) | n/a | ADR note |
| SEC-9 Supabase default privileges | AGREE (INFO), but add the RLS migration lint now | latent | this feature (cheap) |
| SEC-10 confirmed token valid 7 days | AGREE (INFO) | no | docs |

### SEC-checker-ui-1 / RED-checker-ui-1: AGREE, MEDIUM, fix in this feature
The evidence is real: `report-request.ts:90` creates the lead from `row.was_pending && row.marketing_consent`,
the email template has no marketing sentence, and the confirm page says only "confirm your email address
and download your TLS report". I tried to refute it three ways:
- *"Not reachable"*: true today (see above). But the defect is in the consent model, the template and the
  confirm page, all owned by this feature. The email-provider feature will not touch them.
- *"The real requester saw the checkbox"*: yes, but DOI exists to prove that the **mailbox owner**
  consented. The stored record cannot tell the two cases apart, so it proves nothing for either.
- *"MEDIUM is too high for something that cannot fire"*: I keep MEDIUM because the outcome when it fires
  is an unlawful marketing list that cannot be repaired afterwards (you cannot tell good rows from bad).

Additional evidence that neither reviewer mentions: the notice next to the checkbox (`consent-copy.ts`,
`notice`) says "We use your address only for this and delete it 7 days after you confirm". That is false
for anyone who ticks the box (12-month lead). The notice and the checkbox contradict each other in the
same form.

**Cheaper alternative the judge should consider:** remove the marketing checkbox and lead creation from
this feature. Plan §1 puts "sending marketing emails" out of scope. Collecting consent for a mailing that
does not exist yet means storing addresses for 12 months with no processing that uses them (Art. 5(1)(b)/(c)).
Removing it also closes SEC-6, RED-7, DA-3 and DA-4 at once. If the checkbox stays, the RED fix (a separate
fixed-text template plus an explicit unticked control on the confirm page) is the right one.

### TE-2 / RED-2 / SEC-2a (`+tag`): SEVERITY-CHANGE to LOW now, launch gate for email-provider
Reproduced (RT-1, TE PROOF). Points against the current severities:
- Not reachable in production (no transport).
- The email has fixed text with no attacker content, so the harm is nuisance and sender reputation. This
  is the same exposure as every newsletter signup form.
- The proposed fixes are heuristics: stripping `+tag` misses `-tag` (Yahoo, qmail, configurable Postfix
  `recipient_delimiter`), and "strip dots for Gmail" misses Google Workspace custom domains (you cannot tell
  them apart without an MX lookup). The real bound has to come from a per-recipient-**domain** cap, the
  global ceiling and later a CAPTCHA, so the D1 text should stop promising "per mailbox".
- Tightening the key (canonical mailbox) makes RED-5 griefing **easier**: a stranger then burns the
  victim's whole budget with `victim+x@`. See "Conflicting fixes".

### TE-1 / RED-4 / SEC-2b (fixed buckets): SEVERITY-CHANGE TE-1 to LOW
It is a constant factor 2 (4 emails instead of 2 around a public boundary), not a bypass. RED and SEC
already rate it LOW. One part does belong to this feature: e2e flow 5 ("3rd request -> 202 but 2 files")
is flaky if a CI run crosses Thursday 00:00 UTC. Fix the test clock, or accept the fixed window and say so
in ADR 0003.

### TE-3 (failed send burns the budget): SEVERITY-CHANGE MEDIUM to LOW, but fix now
The global-cap path needs 300 sends in a UTC day, which only happens under attack (RED-3). The transport
path needs a real provider. So today: unreachable, and later: rare. The fix is a reorder in
`handlers.ts:144-167` (check the global ceiling first, count the recipient only after `mailer.send`
succeeds, or roll both back on failure). It also fixes the status-code half of RED-6. Do it here,
because it is two lines and the e2e already covers the path.

### SEC-4 / RED-3 (global ceiling exhaustion): SEVERITY-CHANGE RED-3 to LOW
Reproduced (RT-5). Against MEDIUM: (1) unreachable in production; (2) the ceiling is the fail-safe that
protects sender reputation, and losing the PDF gate for a day is a smaller business loss than having the
sending domain blocklisted; (3) RED's fix (b) ("clients that have no confirmed request") does not work,
because `clientKey()` rotates daily, so "has confirmed before" cannot be remembered per client without
storing a stable identifier. The /48 aggregate bucket (SEC fix) and alerting are the right gate items for
email-provider.

### RED-6 ("no oracle" does not hold): SEVERITY-CHANGE to INFO
The status-code oracle needs the global ceiling to be spent first (itself RED-3). The attacker's own
probes also increment the target counter, so only the first probe per address carries information. The
timing gap was measured on loopback (1.8 vs 3.3 ms), which internet jitter hides. The TE-3 reorder removes
the status-code half. INFO, closed by TE-3.

### TE-4 / SEC-3 (DATABASE_URL): AGREE with TE, MEDIUM, not LOW
SEC calls it LOW because "it needs operator error". I think the main bypass is the path the tooling
itself recommends:
- Supabase (the stack in CLAUDE.md) signs its Postgres server certificates with its own CA, which is not in
  Node's default trust store. `sslmode=verify-full` without `sslrootcert` therefore fails to connect.
  Confidence on this point: medium (from Supabase's own documentation; not re-checked live).
- `sslmode=require` also fails, because pg 8 treats it as verify-full.
- pg's own warning (`node_modules/pg-connection-string/index.js:222-227`) then tells the operator: "If you
  want libpq compatibility now, use 'uselibpqcompat=true&sslmode=require'". `env.ts` accepts that
  (TE PROOF "libpq-compat require = no certificate check" fails), and the connection then runs without
  certificate verification.
So an operator who follows the error messages ends up with unverified TLS, and env.ts reports it as safe.
That is MEDIUM. It is also in scope and reachable today. See DA-6 and DA-7 for two related gaps.

### SEC-5 / TE-9: AGREE (LOW)
Both are right and they are different things: TE-9 is a missing test (now written, passes), SEC-5 is a
missing runtime guard. One caution on SEC-5's "consider FORCE ROW LEVEL SECURITY": that also filters the
table owner, and the owner has no policy, so the README Art. 17 runbook and any owner-run maintenance would
silently delete zero rows. Prefer the startup check (`current_user` must not own the tables or have
BYPASSRLS).

### TE-5 (clipping): AGREE (LOW)
Reproduced. It matters more than "cosmetic" because the PDF is sold as audit-ready, but 80+ character hosts
are rare.

### TE-6 (punycode TLD): SEVERITY-CHANGE to INFO
Reproduced. The gate is hidden in production, and addresses under IDN ccTLDs are very rare for EU
mid-market buyers. Fix when convenient.

### TE-7 / RED-8 (`/g` 200): AGREE with RED, INFO
`no-store` and `noindex` are set, enumeration is still throttled, and the OG route returns 429/503. App
Router pages cannot set a status code other than through `notFound()`/redirect. A route handler or proxy
just to change 200 to 429 is not worth it in this feature. Accept with a note in ADR 0003, or emit a log
event for monitoring.

### TE-8 / TE-10 / TE-11: AGREE (LOW / INFO / INFO)
The implementation is correct in all three. The tests the test-engineer wrote should move into `e2e/`
and `src/`. TE-10 is INFO: nothing is broken, only the acceptance-criteria bookkeeping was optimistic.

### RED-5, RED-7, SEC-6: AGREE (LOW)
RED-7 is a one-line fix (its own bucket). SEC-6 cannot be fixed properly with the current schema (DA-3).
RED-5 is part of a larger product problem, which DA-2 shows happens **without** any attacker.

### SEC-7, SEC-8, SEC-10: AGREE (INFO). SEC-9: AGREE (INFO), with a note
SEC-9 is latent for this feature but becomes serious with the Scanner module (tables with repository
findings). Supabase's anon key is public by design, so a future table without RLS and without a revoke can
be read through PostgREST. The migration lint "every `CREATE TABLE` has `ENABLE ROW LEVEL SECURITY` and
appears in the roles.sql revoke list" costs ten lines. Add it now while the lint file is fresh.

### Conflicting fixes the judge must reconcile
- TE-2/RED-2/SEC-2 want a **stricter** recipient key (canonical mailbox). RED-5 and DA-2 need a **looser**
  cap for real owners. Doing only the first makes griefing easier and makes DA-2 worse.
- A coherent policy: count only **unconfirmed** sends per canonical mailbox (2 per 7 days). Once that
  mailbox confirms a request, it has proven control, so allow a higher budget for it (for example 10/7 days).
  Add a per-recipient-domain cap as the backstop. Change the "sent" copy to say that a recent request can
  delay a new email. Then decide this in ADR 0003, not finding by finding.

## Part B: what everyone missed

### [MEDIUM] Every exported artefact drops the quantum-vulnerable certificate finding; the OG image is a bare "A, post-quantum: yes" badge
- ID: DA-checker-ui-1
- Severity: MEDIUM
- Location: packages/shared/src/checker-ui.ts:83-110 (`SharedGradeSchema`/`toSharedGrade` carry no findings); apps/web/src/server/og/share-image.tsx:35-47; apps/web/src/app/g/[token]/page.tsx:51-60; apps/web/src/server/report-pdf/copy.ts
- Evidence: The rubric can give an A to a server whose certificate is quantum-vulnerable. `tls-grade.ts` `CAP` has no reason for the certificate algorithm, and the fixture `test-fixtures/checker-ui/grade-a.json` is `"grade": "A"` **with** the finding `tls.cert.quantum-vulnerable-key` ("Certificate key is breakable by a quantum computer", ECDSA-256). `toSharedGrade` keeps only `grade`, `pq`, the enums and `gradeReasons` (empty for an A), so that finding and its remediation are absent from the share page, the PDF and the OG image. The OG image renders the brand line "QuantumReady TLS check", a 220 px "A", the host, and "Post-quantum key exchange: yes" in green. The only caveat is "Grade of one negotiated connection, checked <date>". It does not contain the sentence "The grade does not mean the certificate is quantum-safe", which the share page and PDF have only in the small scope note.
- Impact: The OG image is what most people see: it unfurls in LinkedIn, Slack and Teams without anyone clicking. A vendor can post its share link as a "QuantumReady: A, post-quantum yes" badge, and a CISO or a procurement reviewer reads it as "quantum-safe". The same applies to the PDF: it is the "audit-ready" deliverable, but for an A it reports no quantum risk at all, while the result page shows one. A false "quantum-safe" impression is worse for this product than no grade (it is exactly what the landing FAQ "Is my certificate quantum-safe if I get an A? No." tries to prevent).
- Reproduce: render `renderShareOgImage` with the `grade-a.json` snapshot (as `share-image.test.tsx` does) and look at the PNG; then `renderTlsReportPdf(toSharedGrade(grade-a.json), "en")` and search the text for "quantum-vulnerable", "certificate key" plus "quantum" or "ML-DSA": not present.
- Fix: Add a derived boolean `certQuantumVulnerable` (from `certKeyAlgorithm` in the existing `QUANTUM_VULNERABLE_KEYS` set) to `SharedGradeSchema`. Show it on the OG image as a second fixed line ("Certificate: not quantum-safe (ECDSA)") and on the share page and in the PDF as a line under the grade, with the existing remediation text. Add a golden-test case for `grade-a.json` that asserts the line is present in all three artefacts.
- Confidence: high

### [MEDIUM] The per-recipient cap silently drops a legitimate user's third report in a week (no attacker needed)
- ID: DA-checker-ui-2
- Severity: MEDIUM (product; becomes live with email-provider, but the policy is this feature's design)
- Location: apps/web/src/server/checker-ui/handlers.ts:141-147; apps/web/src/server/checker-ui/rate-limit.ts:76-78; apps/web/src/lib/consent-copy.ts (`sent`)
- Evidence: Throwaway probe with the real handlers (adversarial `harness()`): one address requests the PDF for three different check IDs and confirms every email it receives. Output: `b1 request=202 email=true confirm=200`, `b2 request=202 email=true confirm=200`, `b3 request=202 email=false confirm=-`. The third request is answered "Check your inbox: we sent you a link", and nothing is sent. Confirming the first two does not raise the budget: `recipientSend` counts every send and ignores confirmation.
- Impact: The most valuable user of module 1 (a CISO who checks the main site, the customer portal and the API host) silently loses the third report for up to 7 days, and the UI says it was sent. That user cannot tell what happened, and support cannot see it (the drop is silent by design). RED-5 described the same outcome as an attack; this happens in normal use.
- Reproduce: in `tests/adversarial`, save three `grade-a.json` fixtures with different `scanId`s, then for each: `handleReportRequest(reportBody(sameEmail, {checkId}))`, extract the token from the memory mailer, `handleConfirm({token})`. The third request sends nothing.
- Fix: Count only unconfirmed sends toward the strict cap (or give a mailbox that has confirmed a request in the window a higher budget). Change the `sent` copy (EN/DE) to "If you requested a report recently, it can take ... / check your earlier email". Test: three confirmed requests in a row all send.
- Confidence: high

### [LOW] The unsubscribe schema cannot support "the link in every email"
- ID: DA-checker-ui-3
- Severity: LOW
- Location: db/migrations/0001_checker_ui.sql:59 (`unsubscribe_token_hash bytea NOT NULL UNIQUE`, one per lead); apps/web/src/server/checker-ui/lead-store.ts:35; plan change request 4
- Evidence: Plan change request 4 says "The future marketing-email feature must issue a fresh token per email (only hashes are stored)". A lead has exactly one hash column, and the upsert replaces it. Issuing a fresh token per email therefore invalidates the unsubscribe link of every earlier email. The consent wording promises "I can withdraw at any time via the link in every email".
- Impact: The design handed to the follow-up feature either breaks old unsubscribe links (Art. 7(3)) or forces a schema migration first. This is the reason SEC-6 cannot be fixed with copy alone.
- Reproduce: Read `upsertConfirmedLead` (`ON CONFLICT (email) DO UPDATE SET unsubscribe_token_hash = EXCLUDED...`) and the store contract test "a later consent rotates the token".
- Fix: Either a child table `lead_unsubscribe_tokens(lead_id fk cascade, token_hash, expires_at)` or a stateless unsubscribe token (HMAC of the lead id with a server key, verified rather than looked up). Decide in ADR 0003 now, or drop leads from this feature (see SEC-1 ruling).
- Confidence: high

### [LOW] A re-consent overwrites the earlier consent evidence
- ID: DA-checker-ui-4
- Severity: LOW
- Location: apps/web/src/server/checker-ui/lead-store.ts:29-36
- Evidence: `ON CONFLICT (email) DO UPDATE SET consent_text_version = EXCLUDED..., consented_at = EXCLUDED..., confirmed_at = EXCLUDED...`. The only DOI evidence row is replaced on every new confirmed consent, including one started by a third party (SEC-1 flow).
- Impact: R1 ("repudiation of consent") depends on this row. After any overwrite, the operator can no longer show which wording the person agreed to first, or when. Combined with SEC-1, a third party can replace a genuine record with an unproven one.
- Reproduce: store contract: two confirmed requests with marketing for the same address, then inspect `email_leads`: one row, the first `consented_at` is gone.
- Fix: Keep `first_consented_at` (never updated) and append consent events (version, consented_at, confirmed_at) to a small history table with the same retention. Or drop leads from this feature.
- Confidence: high

### [LOW] Email addresses are kept after they stop being needed (24 h after the link dies, 7 days after confirmation)
- ID: DA-checker-ui-5
- Severity: LOW
- Location: apps/web/src/server/checker-ui/retention-policy.ts:9-13; report-request.ts:61-87; docs/adr/0003-checker-ui.md:41
- Evidence: A pending row keeps the email for 48 h, but the link stops working after 24 h. After confirmation the row keeps the email for 7 days, but nothing reads `r.email` after the first confirm. The only reader is the lead upsert, which runs only when `was_pending`. Downloads 2-5 use the token alone. ADR 0003 gives no purpose for either period.
- Impact: Storing personal data without a purpose (Art. 5(1)(c)/(e)). It also enlarges what leaks if the DB or a backup leaks.
- Reproduce: `grep -n "email" apps/web/src/server/checker-ui/report-request.ts`: the column is written in `create` and read only in the `was_pending` branch of `confirm`.
- Fix: On the first confirm, set `email` to NULL (nullable column, CHECK `status='pending' OR email IS NULL`), and set pending expiry to the link validity plus the sweep interval. Or write the purpose (for example abuse handling) into ADR 0003 and `/privacy`.
- Confidence: high

### [MEDIUM] The DATABASE_URL TLS rule does not apply to the operator scripts that hold the most privileged credential
- ID: DA-checker-ui-6
- Severity: MEDIUM
- Location: apps/web/src/lib/env.ts:66 (`if (env.NODE_ENV !== "production") return;` before the DATABASE_URL check); apps/web/src/server/db/migrate-main.ts:15; apps/web/src/server/retention/main.ts:18; README "npm run db:migrate"
- Evidence: `db:migrate` and `worker:maintenance` are `tsx` scripts that call `loadEnv()`. `tsx` does not set `NODE_ENV`, so unless the operator exports `NODE_ENV=production`, env.ts skips every production check, including "off-loopback Postgres needs sslmode". `db:migrate` needs the table owner or superuser (it creates roles and runs DDL), the most privileged credential in the system. A URL such as `postgres://postgres:<pw>@db.<ref>.supabase.co:5432/postgres` without `sslmode` passes, and `pg` then connects without TLS.
- Impact: The plan's guarantee "DATABASE_URL TLS required off-loopback" covers the web app, not the scripts where the owner password is used. This happens by default (a CLI run from a laptop or a deploy job), not through an unusual mistake. Whether the server accepts cleartext depends on the Supabase project's "enforce SSL" setting (confidence medium on how common that is).
- Reproduce: throwaway probe: `parseEnv({ DATABASE_URL: "postgres://postgres:pw@db.example.eu:5432/postgres" })` (no NODE_ENV) -> `accepted`; `pg-connection-string` `parse()` of that URL -> `ssl: undefined` (no TLS). The same URL with `NODE_ENV=production` is rejected, so only the production branch protects it.
- Fix: Apply the DATABASE_URL TLS rule whenever the host is not loopback, whatever the NODE_ENV (the e2e and int stacks are all loopback, so nothing breaks). Validate what `pg-connection-string.parse()` returns, as TE-4 proposes. Unit test: non-production plus remote host without verify-full is rejected.
- Confidence: high (code path); medium (server-side acceptance of cleartext)

### [LOW] The maintenance worker must be given the web app's secrets to start in production
- ID: DA-checker-ui-7
- Severity: LOW
- Location: apps/web/src/lib/env.ts:67-69; apps/web/src/server/retention/main.ts:18
- Evidence: With `NODE_ENV=production`, `loadEnv()` requires `NEXT_PUBLIC_APP_URL`, `TLS_WORKER_TOKEN` and `RATE_LIMIT_HMAC_KEY`, and `TRUSTED_PROXY_HOPS >= 1`. The retention worker needs only `DATABASE_URL` (qr_maintenance) and `REDIS_URL`.
- Impact: The operator must either give the qr_maintenance process the TLS worker bearer token and the rate-limit HMAC key (against least privilege, which the plan builds roles for), or run it without `NODE_ENV=production`, which also turns off the DB TLS check (DA-6). Both outcomes are worse than intended. The retention sweep is also the only thing that enforces the GDPR retention table, and a failure is only logged (`worker.on("failed")`), with no health signal.
- Reproduce: throwaway probe `parseEnv({NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"https://qr.example.eu", REDIS_URL:"rediss://r.example.eu:6379", TRUSTED_PROXY_HOPS:"1", DATABASE_URL:"postgres://postgres:pw@db.example.eu:5432/postgres"})` -> `Invalid environment variables: TLS_WORKER_TOKEN, RATE_LIMIT_HMAC_KEY, DATABASE_URL` (the worker env has to carry the two web secrets).
- Fix: Give the worker (and `db:migrate`) a narrower env schema (`DATABASE_URL` with the TLS rule, `REDIS_URL`). Emit a heartbeat or a "last successful sweep" key that monitoring can alert on.
- Confidence: high

### [LOW] Unbounded OG render cost: `no-store` plus a per-/64 limit
- ID: DA-checker-ui-8
- Severity: LOW
- Location: apps/web/src/app/g/[token]/opengraph-image.tsx:12-18; rate-limit.ts:71-73 (120/min per client, /64 for IPv6)
- Evidence: Measured `og_ms=15.8` CPU per render on an M-series laptop (slower on a small cloud vCPU), plus one Postgres query and one font `readFile` per request. `no-store` (correct for privacy) means no CDN can absorb repeats. One IPv6 /56 has 256 /64 client identities, giving 256 x 120/min = about 512 renders/s, about 8 CPU cores, in the same Next process that serves the checker and the API.
- Impact: A cheap CPU and DB-pool (max 10) denial of service against the whole web app, cheaper than RED-3 and reachable in production today.
- Reproduce: render timing as above; the limit arithmetic follows from `CHECKER_UI_LIMITS.viewsPerMinute` and `clientIdentity` (/64).
- Fix: Cache the rendered PNG per token hash in process (LRU, a few MB; the snapshot is immutable until it expires) and read the font once at module load. Add the same coarser /48 bucket proposed for RED-3 to `view`.
- Confidence: medium (cost extrapolated from one machine)

### [LOW] Anyone can mint a branded, non-revocable grade page for any company's domain; the runbook covers only data subjects
- ID: DA-checker-ui-9
- Severity: LOW
- Location: apps/web/src/server/checker-ui/handlers.ts:101-125 (any checkId, no ownership); README "Runbook: Art. 17 erasure requests"; plan §1 ("revoking a share link" out of scope)
- Evidence: A share needs only a checkId the requester created for any host. The snapshot lives 30 days and cannot be revoked. The README runbook is framed as Art. 17, which protects natural persons; a company whose domain shows a stale F has no documented route.
- Impact: A competitor or critic can post a QuantumReady-branded "F" for a company's domain for 30 days, even after the company has fixed it. That puts QuantumReady in the middle of disputes (in Germany, claims about disparaging statements under UWG are aimed at the publisher of the statement). This is the norm for public TLS testers (SSL Labs publishes results too), and "checked at" plus "the server may have changed since" already help, so LOW.
- Reproduce: create a check for any public host, then `POST /api/v1/shares {checkId}` from a different client: 201.
- Fix: Extend the runbook to domain-owner takedown requests (`DELETE FROM check_snapshots WHERE host = $1` already works), name a contact on `/privacy` or an imprint page, and add a "check again now" link on `/g/*` so viewers can see the current state.
- Confidence: medium

### [INFO] The confirm and unsubscribe UI are English-only, including the consent statement shown to German users
- ID: DA-checker-ui-10
- Severity: INFO
- Location: apps/web/src/components/confirm-download.tsx:65-83; apps/web/src/app/unsubscribe/
- Evidence: A user who chose `de` saw the German consent text and gets a German email, but the confirm page ("You agreed to receive emails about post-quantum readiness. You can withdraw at any time with this link") and the unsubscribe page are English only. The plan excludes DE translation of the web UI but includes "the consent text" in DE/EN.
- Impact: The withdrawal instructions, which are part of the consent information, are not in the language the consent was given in.
- Fix: Carry the locale in the confirm response (or the fragment) and move these strings into `consent-copy.ts` (EN/DE), versioned with the consent text. This becomes moot if leads are dropped.
- Confidence: high

### [INFO] Confirm commits the download and the lead before the PDF is rendered
- ID: DA-checker-ui-11
- Severity: INFO
- Location: apps/web/src/server/checker-ui/handlers.ts:191-207; report-request.ts:58-103
- Evidence: `reports.confirm(...)` (transaction: download counted, status confirmed, lead upserted) runs first. `renderPdf` and `toSharedGrade` run after the commit. If either throws, the user gets 503 (or 404 if `grade` were null), but the lead exists, and the unsubscribe URL (`X-QR-Unsubscribe-Url`, only on the first `was_pending` success) is never shown again.
- Impact: Rare (render failure only through the 200 KiB cap or a bug), but the result is a marketing consent recorded while the user saw an error, with no withdrawal link.
- Fix: Render inside the confirm flow before commit (the render is about 2.5 ms), or return the unsubscribe URL on any download where the lead was created within the last N minutes.
- Confidence: medium

## Severity count (new findings)
MEDIUM 3 (DA-1, DA-2, DA-6), LOW 6 (DA-3, DA-4, DA-5, DA-7, DA-8, DA-9), INFO 2 (DA-10, DA-11). No HIGH or CRITICAL.

## Bottom line for the judge
- Nothing in round 1 (any reviewer, including mine) is HIGH or CRITICAL, and nothing in the email path is
  reachable in production. The open MEDIUMs that are reachable **today** are TE-4/SEC-3 (rate it MEDIUM)
  plus DA-6 (DB TLS outside production mode) and DA-1 (artefacts that read as "quantum-safe").
- Decide in this feature, not in email-provider: the marketing-consent design (or drop leads, which also
  closes SEC-6, RED-7, DA-3, DA-4 and DA-10), the order of the checks in `handleReportRequest` (TE-3,
  RED-6), and one recipient-cap policy that covers TE-2/RED-2, RED-5 and DA-2 together.
- Write the rest (`+tag`, sliding windows, /48 buckets, CAPTCHA, global-ceiling alerting) into ADR 0003 as
  conditions that must be met before `MAIL_TRANSPORT` can be anything other than `disabled` in production.
