# Plan: checker-ui (module 1: landing, result page, shareable grade, email-gated PDF)

Branch `feat/checker-ui`. Builds on [`tls-checker`](tls-checker.md) (ADR 0002). It reuses `POST/GET /api/v1/tls-check` and
`TlsCheckStore` without duplicating them. **This is the first feature that adds Postgres tables** (ADR 0001 §8), so it also
adds the migration runner, DB roles/RLS and the retention sweep. New ADR: `docs/adr/0003-checker-ui.md` (Postgres access,
`pdf-lib`, `Mailer` interface, double opt-in, and the 7-day recipient-key exception to ADR 0001's "rate-limit keys <= 24 h").

## 1. Goal and non-goals
**Goal:** a visitor (1) lands on `/`, enters a domain and sees the result; (2) can create an opt-in, unguessable **share link**
showing a snapshot of the grade, with an OG image; (3) can enter an email to get the **PDF report** (EN/DE) through a double
opt-in link.
**Closes deferred UI items:** D-7 (polling backoff), D-18 (UI side: retry a 404 briefly), D-24 (e2e "No grade"), D-25, D-31 (copy).
**Out of scope:** a real email provider (SPF/DKIM/DMARC, bounces, EU DPA). It sits behind the `Mailer` interface, and
production runs `MAIL_TRANSPORT=disabled` (the gate is hidden and the API returns 503 `email_disabled`) until the follow-up
`email-provider` feature. Also out of scope: sending marketing emails, accounts, CAPTCHA, DE translation of the web UI
(the PDF, the email and the consent text are DE/EN), revoking a share link (it expires; Art. 17 requests are handled by the
operator runbook), SEO indexing of results, analytics or any cookies, Reports module integration, and new TLS checks or
changes to the rubric.

## 2. Routes and UI
| Route | Kind | Notes |
|---|---|---|
| `/` | page | Hero, `CheckForm` (existing), "what we check / what we do not do (one handshake, port 443)", FAQ, link to `/privacy` |
| `/check/[checkId]` | page (existing) | Adds: backoff polling 0.5→1→2→4 s (cap 4 s, 30 s total); 404 retried 3× over 3 s; **Share** button; **Get PDF** form. Both appear only when `grade` is set |
| `/g/[token]` | page | Public snapshot: host, grade, PQ yes/no, TLS version, kex group, cert key algorithm, reasons, "checked at", scope note (DA-4), CTA. `noindex` |
| `/g/[token]/opengraph-image` | `next/og` | 1200×630 PNG: host + grade + PQ yes/no. Bundled local font, explicit `fonts`, no remote assets |
| `/report/confirm` | page | Reads the token from the **URL fragment** `#t=…`; a "Download PDF" button POSTs it. GET never confirms (mail scanners prefetch links) |
| `/unsubscribe` | page | Fragment token → POST; withdraws marketing consent |
| `/privacy` | page | Privacy notice (checker, share, lead processing, retention table below). Needs legal review before launch |

All text is rendered as React text nodes. No `dangerouslySetInnerHTML` (grep test). Absolute URLs (share, confirm,
unsubscribe) are built **only from `APP_ORIGIN`**, never from `Host`/`X-Forwarded-Host`. There are no `next`/`redirect`/`returnTo`
parameters anywhere; the only navigation is `router.push('/check/'+uuid)` (existing regex guard).

## 3. Data model (`db/migrations/0001_checker_ui.sql`; every table has `expires_at` and a `-- retention:` header, lint-tested)
| Table | Columns | Retention |
|---|---|---|
| `check_snapshots` | `id uuid pk`, `check_id uuid unique`, `host text ≤253`, `result jsonb` (`TlsCheckResponseSchema` on write and read), `created_at`, `expires_at` | 30 days (ADR 0001 "free checks 30 days") |
| `share_links` | `token_hash bytea pk` (SHA-256 of a 16-byte random token), `snapshot_id fk cascade`, `created_at`, `expires_at` | Same as the snapshot (≤30 days) |
| `report_requests` | `id`, `snapshot_id fk cascade`, `email text ≤254`, `locale en\|de`, `marketing_consent bool`, `consent_text_version`, `confirm_token_hash bytea unique`, `status pending\|confirmed`, `downloads smallint ≤5`, `created_at`, `confirmed_at`, `expires_at` | Pending: 48 h after creation (link valid 24 h). Confirmed: 7 days after confirmation. The email is deleted with the row |
| `email_leads` | `id`, `email unique`, `locale`, `consent_text_version`, `consented_at`, `confirmed_at`, `last_consent_at`, `unsubscribe_token_hash unique`, `expires_at` | 12 months after `last_consent_at`; deleted **immediately** on unsubscribe (ADR 0001 §6) |
| `schema_migrations` | `version`, `applied_at` | Permanent (no personal data) |

Redis (new): `share:client:{hmac}` ≤1 h; `report:client:{hmac}` 24 h; `report:rcpt:{HMAC(EMAIL_HMAC_KEY, email)}` **7 days**
(pseudonymous, needed for the per-recipient cap; recorded in ADR 0003); `report:global:{day}` 24 h.
**No IP, UA, cookies or referrer stored.** DOI proof = consent text version + `consented_at` + `confirmed_at`.
RLS is enabled on all tables with no policies, and everything is revoked from Supabase `anon`/`authenticated`. Role `qr_web`: SELECT/INSERT/UPDATE.
Role `qr_maintenance`: DELETE (retention). Driver: `pg`, parameterised only. A BullMQ repeatable job `retention-sweep`
runs every 15 min (`npm run worker:maintenance`) and deletes `WHERE expires_at < now()`.

**Double opt-in: yes.** (a) The PDF goes only to someone who controls the mailbox. (b) German case law (BGH I ZR 164/09) expects
DOI evidence for marketing consent. (c) The only email an unconfirmed address can receive has **fixed text with no
user-supplied content** (not even the host), so the gate cannot relay attacker text. The PDF itself is under Art. 6(1)(b)
(the user's request); marketing is under Art. 6(1)(a), with a separate optional checkbox that is unticked by default and never
a condition for the PDF (Art. 7(4)).
**Consent wording v`2026-12-v1`** (the DE version is in `consent-copy.ts`, shown for `locale=de`):
- Notice (no checkbox): "We will email you a link to download this report. We use your address only for this and delete it
  7 days after you confirm, or after 48 hours if you do not. [Privacy notice]"
- Optional checkbox: "Yes, QuantumReady may email me about post-quantum readiness (about monthly). I can withdraw at any time
  via the link in every email. Not required for the report."

## 4. API contracts (`packages/shared/src/checker-ui.ts`, all `.strict()`, JSON only, body ≤2 KiB, exact `Origin` on POST)
```ts
ShareTokenSchema   = z.string().regex(/^[A-Za-z0-9_-]{22}$/)              // 16 bytes base64url
ConfirmTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/)              // 32 bytes base64url
EmailSchema = z.string().trim().max(254).refine(noControlOrNonAscii)      // rejects \r \n \0 and U+0080+
  .pipe(z.email()).refine(domainPartPassesHostSchema)                     // no [ip], reserved TLDs, IP-ish TLDs
ShareCreateRequest  = z.object({ checkId: z.uuid() })
ShareCreateResponse = z.object({ shareUrl: z.url(), expiresAt: z.iso.datetime() })
ReportRequest = z.object({ checkId: z.uuid(), email: EmailSchema, locale: z.enum(["en","de"]),
  marketingConsent: z.boolean(), consentTextVersion: z.literal("2026-12-v1") })
ConfirmRequest = z.object({ token: ConfirmTokenSchema }); UnsubscribeRequest = z.object({ token: ConfirmTokenSchema })
SharedGrade = z.object({ host: HostSchema, grade: GradeSchema, pq: z.boolean(), tlsVersion, kexGroup, certKeyAlgorithm,
  gradeReasons: z.array(GradeReasonSchema), checkedAt: z.iso.datetime() })  // derived from the snapshot; enums only
```
- `POST /api/v1/shares` → `201 ShareCreateResponse` | 400 `invalid_request` | 403 `forbidden_origin` | 404 `not_found` |
  409 `not_ready` (queued/running/ungraded) | 429 | 503 `busy`. Snapshot upsert by `check_id`; max 3 tokens per snapshot.
- `POST /api/v1/report-requests` → `202 {status:"confirmation_sent"}` (also when the per-recipient cap silently drops the
  send: no oracle) | 400 | 403 | 404 | 409 | 429 (per client) | 503 `busy`/`email_disabled`.
- `POST /api/v1/report-requests/confirm` → `200 application/pdf` (`Content-Disposition: attachment; filename="quantumready-tls-report.pdf"`,
  a fixed name, no host) | 404 `not_found` (unknown, expired or downloads exhausted: one code) | 403 | 429.
- `POST /api/v1/leads/unsubscribe` → `204` always (idempotent, no oracle) | 403 | 429.
- All responses: `Cache-Control: no-store`, `X-Robots-Tag: noindex`. Share page/OG also `Referrer-Policy: no-referrer`.
- Limits: shares 20/h/client; report requests 5/day/client, **2 sends per recipient per 7 days**, 300 emails/day globally (then 503);
  confirm 30/h/client; `/g/*` and OG 120/min/client. Client key = the existing `clientKey()` (HMAC, never an IP).
- `Mailer` (`apps/web/src/server/mail/`): `send({to, template:"report_confirm", locale, confirmUrl})`. Templates are constants;
  `confirmUrl` is the only variable and is built from `APP_ORIGIN`. Transports: `disabled` (prod default), `outbox`
  (writes JSON to `MAIL_OUTBOX_DIR`; **env rejects it when `NODE_ENV=production`**), `memory` (unit tests).
- PDF (`apps/web/src/server/report-pdf/`): `renderTlsReportPdf(snapshot, locale): Uint8Array` using **`pdf-lib`** (pure TS,
  no HTML, no template engine, no network, no JS). Text only: enum-mapped copy plus the LDH host. Standard Helvetica (WinAnsi).
  No links, annotations, actions, attachments or forms. Fixed metadata. Output ≤200 KiB. Rendered on each confirm POST.

## 5. Threat model (STRIDE + required cases)
| # | Threat | Mitigation |
|---|---|---|
| S1 | Guessing/enumerating share tokens | 128-bit CSPRNG token; only a SHA-256 hash is stored; 120/min/client on `/g/*`; uniform 404; no listing; 30-day expiry |
| S2 | Guessing confirm tokens | 256-bit tokens, hashed at rest, valid 24 h until first confirmation and then 7 days (the row's retention; ADR 0003 §2, aligned in round 2), ≤5 downloads in total, one 404 code, 30/h/client |
| I1 | Leaking scans of other people's domains | Share is opt-in and holds only public TLS facts (no findings evidence, no requester identity); result/share pages `noindex`, `no-store`; the PDF is reachable only via the mailbox-bound token; the email names no host; no listing endpoint; Art. 17 runbook (delete by host) |
| I2 | Token leakage via logs/Referer/history | Confirm and unsubscribe tokens sit in the URL fragment (never sent to servers or Referer); `no-referrer` on share pages; the logger drops `token`/`email` keys |
| T1 | Email header injection | `EmailSchema` rejects CR/LF/NUL/non-ASCII; constant subject; recipient passed as a structured field (no raw SMTP); unit corpus incl. `%0d%0a`, `\r\nBcc:` |
| D1 | Spamming third parties via the gate | DOI with a fixed-text email; 2 sends/recipient/7 days (silent); 5/day/client; 300/day global; no user text in email |
| T2 | XSS via host or cert fields (page, OG, PDF) | The host is LDH ASCII (`HostSchema`); cert data is enums only; React escaping; no `dangerouslySetInnerHTML` (grep test); nonce CSP; OG uses text nodes; the PDF draws plain text |
| T3 | PDF template injection / SSRF in rendering | `pdf-lib` drawing API, no HTML/headless browser, no URL loading; test asserts no `/JavaScript /URI /Launch /OpenAction /AA /EmbeddedFile` in bytes and that `fetch` is never called |
| T4 | SSRF via OG image (next/og fetching fonts/emoji) | Local font buffer passed explicitly; ASCII-only text; a test stubs `fetch` to throw |
| T5 | CSRF on share/report/confirm/unsubscribe | Exact `Origin` == `APP_ORIGIN` (missing → 403); `application/json` only; no cookies or ambient auth |
| T6 | Open redirect / link poisoning in emails | No redirect params; email URLs come only from `APP_ORIGIN`; test with a spoofed `Host`/`X-Forwarded-Host` |
| T7 | Tampered snapshot / stale data shown as current | Snapshot parsed with `TlsCheckResponseSchema` on write and read; "checked at" date and scope note on page/PDF/OG |
| D2 | Rate abuse / DB or mail exhaustion | Limits in §4; body ≤2 KiB; 3 tokens/snapshot; PDF ≤200 KiB with ≤5 downloads; global email ceiling → 503 |
| D3 | Mail scanner prefetch auto-confirms DOI | GET never mutates; confirmation needs a human POST from the page |
| R1 | Repudiation of consent | Consent text version + `consented_at` + `confirmed_at`; logs carry `lead` = truncated HMAC, never the email |
| I3 | PII in logs / dev outbox | Logger key denylist (`email`, `token`, `ip`) + redaction test; outbox forbidden in prod and dir gitignored; no IPs stored |
| E1 | DB privilege misuse / Supabase anon access | RLS on + no policies, revoke from `anon`/`authenticated`, least-privilege `qr_web`/`qr_maintenance` roles; integration test as `anon` fails |

**Scanner abuse cases.** SSRF: no new outbound path (PDF and OG are offline; the mailer reaches only an env-fixed endpoint in a
later feature). Unowned targets: no new checks; share and PDF only reuse an existing checkId. Repo-token leakage: N/A; the
analogue is the confirm/share token handling (I2). Zip/clone bombs: N/A; the analogue is the body/PDF/OG size caps (D2).
Report injection: T2/T3.

## 6. Test plan
- **Unit (Vitest, server logic in the 90% gate):** `EmailSchema`/token/request corpora; handler status matrices (fakes for
  `Kv`, stores, `Mailer`) incl. 202-on-silent-drop and the single 404 code; URL builder ignores spoofed headers; email
  template property test (any input → subject/body constant except `confirmUrl`); PDF: text extraction == golden EN/DE,
  forbidden-token scan, size cap, `fetch` stub; OG render with `fetch` stub; logger denylist; backoff and 404-retry
  schedule (pure); `check-copy` for D-25/D-31; migration lint (each table has `-- retention:` + `expires_at`);
  `dangerouslySetInnerHTML` grep; env: `outbox` rejected in production, `DATABASE_URL` TLS required off-loopback.
- **Integration (Vitest `*.int.test.ts`, Postgres 17 service in CI):** migrations from empty; stores round-trip; retention
  sweep with an injected clock (every table, both report-request states, unsubscribe delete); `anon` role denied; FK cascade.
- **E2E (Playwright, one per flow):** (1) landing → PQ fixture → grade A (existing, extended for backoff); (2) share → open in a
  fresh context → host/grade, `noindex`, `og:image` returns `image/png`; random/malformed token → 404; (3) PDF gate without
  marketing → outbox has a fragment link → download → `%PDF`, host + grade in text; (4) [replaced by plan change
  request 9: no marketing checkbox; after request + confirm no table holds the address; a body with `marketingConsent`
  is 400; the old leads/unsubscribe routes are 404]; (5) abuse: CRLF email → 400 and no outbox file; a 3rd request to the same
  recipient → 202 but 2 files; cross-origin POST → 403; 6th download → 404; (6) failed ungraded check → "No grade", no
  share/gate (D-24); (7) `MAIL_TRANSPORT=disabled` → gate hidden.
- **Fixtures (`apps/web/test-fixtures/checker-ui/`, not detection rules):** `TlsCheckResponse` JSON for A, B, F, failed-ungraded;
  `pdf-golden.{en,de}.txt`; e2e emails `*@e2e-fixture.eu`. No secrets; tokens are generated at run time.

## 7. Files
**Create:** `packages/shared/src/checker-ui.ts` (+test); `db/migrations/0001_checker_ui.sql`, `db/roles.sql`;
`apps/web/src/server/db/{pool.ts,migrate.ts}`; `apps/web/src/server/checker-ui/{snapshot-store.ts,share.ts,report-request.ts,
lead-store.ts,tokens.ts,urls.ts,handlers.ts,deps.ts,rate-limit.ts}` (+tests, `*.int.test.ts`);
`apps/web/src/server/mail/{mailer.ts,templates.ts,outbox.ts,memory.ts}` (+tests); `apps/web/src/server/report-pdf/render.ts` (+test);
`apps/web/src/server/retention/{sweep.ts,main.ts}` (+tests); API routes `apps/web/src/app/api/v1/{shares,report-requests,
report-requests/confirm,leads/unsubscribe}/route.ts`; pages `apps/web/src/app/{g/[token]/page.tsx,g/[token]/opengraph-image.tsx,
report/confirm/page.tsx,unsubscribe/page.tsx,privacy/page.tsx}`; components `{share-button,report-gate,confirm-download}.tsx`;
`apps/web/src/lib/{consent-copy.ts,poll-schedule.ts}` (+tests); `apps/web/public/fonts/` (OFL font + licence);
`apps/web/e2e/{share,report-gate,landing}.spec.ts`; `apps/web/test-fixtures/checker-ui/*`; `docs/adr/0003-checker-ui.md`.
**Modify:** `apps/web/src/app/page.tsx`, `check/[checkId]/page.tsx`, `components/check-result.tsx`, `lib/check-copy.ts`,
`lib/env.ts` (`DATABASE_URL`, `EMAIL_HMAC_KEY`, `MAIL_TRANSPORT`, `MAIL_OUTBOX_DIR`, `MAIL_FROM`), `server/tls-check/log.ts`
(key denylist), `packages/shared/src/index.ts`, `apps/web/package.json` (`pg`, `pdf-lib`; scripts `db:migrate`,
`worker:maintenance`), `.env.example`, `.gitignore` (outbox dir), `.github/workflows/ci.yml` (Postgres service pinned by
digest, migrate before e2e), `playwright.config.ts`, `README.md` (Art. 17 runbook, retention), `CHANGELOG.md`.

## 8. Acceptance criteria
- [ ] `npm run dod` passes (lint, typecheck, unit, e2e, Go, audit, govulncheck, semgrep, gitleaks); new server logic ≥90%
- [ ] Every new table has `expires_at` + a `-- retention:` header (lint test); the retention sweep is integration-tested per table
- [ ] Share tokens 128-bit and confirm/unsubscribe tokens 256-bit, from a CSPRNG, stored only as hashes (test inspects DB rows)
- [ ] Unconfirmed addresses receive only a fixed-text email with no host or user text (property test); per-recipient cap is silent
- [ ] CRLF/non-ASCII emails are rejected (400) and nothing is written to the outbox (e2e)
- [ ] GET `/report/confirm` never changes state; the token is only in the fragment; PDF only via POST with a valid `Origin`
- [ ] PDF contains no `/JavaScript /URI /Launch /OpenAction /AA /EmbeddedFile`; PDF and OG make zero network calls (tests)
- [ ] All absolute URLs come from `APP_ORIGIN` (spoofed-Host test); no redirect parameters exist
- [ ] No `dangerouslySetInnerHTML`; logs contain no email, token or IP (redaction test); `outbox` is rejected in production env
- [ ] No marketing consent is collected; no table stores an email address (int test); a request carrying `marketingConsent` is 400 (plan change request 9)
- [ ] RLS enabled, `anon` denied (integration test); every query parameterised (semgrep clean)
- [ ] One Playwright e2e per flow in §6, incl. D-24; D-7/D-18/D-25/D-31 closed in `docs/decisions/tls-checker.md`
- [ ] ADR 0003, README (runbook, env, retention), `/privacy`, CHANGELOG updated

## Plan change requests (builder, round 1)

1. **RLS policies for the app roles.** §3 says "RLS enabled on all tables with no policies". With RLS on and no policy,
   a role that is not the table owner (and has no BYPASSRLS) sees zero rows and cannot write, so `qr_web` could not
   work. `db/roles.sql` therefore adds permissive policies **only** `TO qr_web` and `TO qr_maintenance`. `PUBLIC`,
   `anon` and `authenticated` still have no policy and no grant (integration test: every SELECT/DELETE as `anon` or
   `authenticated` is denied). Alternative rejected: BYPASSRLS on `qr_web` (needs superuser on Supabase and disables
   RLS for the app entirely).
2. **`qr_web` gets DELETE on `email_leads` only.** §3 gives DELETE only to `qr_maintenance`, but the plan (and ADR 0001
   §6) requires unsubscribe to delete the lead **immediately**, in the web request. No other table is deletable by
   `qr_web` (integration-tested).
3. **`outbox` in the e2e production build.** §4 says "env rejects it when NODE_ENV=production", but the Playwright stack
   runs `next start` with `NODE_ENV=production` and the §6 e2e flows need the outbox. `env.ts` allows `outbox` in
   production only when the origin is a loopback host **and** `QR_E2E_ALLOW_HTTP_LOOPBACK=1` (the existing
   SEC-scaffold-r2-2 opt-in); a real https deployment can never enable it (unit-tested). `memory` is always rejected
   in production.
4. **Unsubscribe link delivery.** The plan has no marketing emails, so nothing would carry the unsubscribe link. The
   confirming POST that creates the lead returns it once in `X-QR-Unsubscribe-Url` (APP_ORIGIN, fragment token) and the
   confirm page shows it. A later consent for the same address rotates the token (old link stops working). The future
   marketing-email feature must issue a fresh token per email (only hashes are stored).
5. **D-24 e2e uses a seeded result.** The `qr_e2e` Go worker has no fixture host that fails ungraded. Instead of
   changing the Go e2e binary, the e2e specs for share/report/no-grade seed a finished `TlsCheckResponse` fixture into
   the e2e Redis (DB 15) under the key the API reads. This also keeps these specs from enqueuing jobs, which
   `tls-check.spec.ts` asserts on. Flow 1 (real PQ check) still runs through the worker.
6. **Small extra files** not in §7: `server/checker-ui/retention-policy.ts` (lifetimes in one place),
   `server/checker-ui/store-contract.ts` + `testing.ts` (one store contract run against the memory fakes and Postgres),
   `server/db/{migrate-main.ts,testing.ts}`, `server/og/share-image.tsx` (OG renderer, unit
   tested outside the route), `server/report-pdf/{copy.ts,testing.ts}`, `components/{fragment-token.ts,
   unsubscribe-button.tsx}`, `app/g/[token]/lookup.ts`, `vitest.int.config.ts`, `lib/no-raw-html.test.ts`.
   `lib/runtime.ts` gains `appDir()` (the working directory, for the font path; no env access).
7. **`npm run test:int`** (separate Vitest config, `*.int.test.ts`, needs `DATABASE_URL` of a superuser) is added to
   `npm run dod` and to the CI `web` job; the SQL stores, runner and sweep are held to 90% there and excluded from the
   unit-coverage run.
8. **Plan change for the OG `fetch` test.** satori/yoga load their own wasm through `fetch("data:…")`. The test allows
   `data:` URLs (no network I/O) and fails on any other URL, instead of "fetch is never called".

## Plan change requests (builder, round 2: fixes from review round 1)

9. **Marketing consent and leads removed; recipient policy P-RCPT; transaction instead of DELETE** (judge verdict
   `.reviews/checker-ui/round-1/verdict.md`, fixes M-1 and M-2). This supersedes parts of §2, §3, §4, §5, §6 and §8:
   - §1 excludes marketing email, so the optional marketing checkbox, `email_leads`, `/unsubscribe`,
     `POST /api/v1/leads/unsubscribe`, `X-QR-Unsubscribe-Url` and `unsubscribe-button.tsx` are removed. Plan change
     requests **2 and 4 are void**. `ReportRequestSchema` no longer has `marketingConsent` (`.strict()` → 400).
     `CONSENT_TEXT_VERSION` is `2026-12-v2`; the notice now says the address is used only for this one email, is not
     stored, and that a pseudonymous code derived from it is kept up to 7 days.
   - §3: `report_requests` has **no `email` and no `marketing_consent` column**; it stores `recipient_key`
     (64-hex HMAC of the canonical address, `CHECK` constrained). Migration 0001 was never deployed and is edited in
     place. A migration lint forbids email/marketing/lead columns; an int test and an e2e inspect every table after
     request + confirm. Row R1 (repudiation): logs carry `rcptRef` (16 hex of the recipient key) instead of `lead`.
   - §4/§5 D1: the per-recipient limit is P-RCPT (ADR 0003 §4): canonical key (lowercase, local part cut at the first
     `+`), sliding 7-day window in Redis sorted sets, at most 2 **unconfirmed** sends and 6 sends in total per key, a
     first confirmation frees its unconfirmed slot; the global 300/day ceiling is checked first (503). The `sent` copy
     (EN/DE) says no new email is sent if one was sent recently.
   - "Only after a successful send are the counters committed; any failure deletes the pending row" is implemented as
     (a) an atomic **reservation** in one Lua script that is **released** on any failure (same end state, and safe
     under concurrency, which a check-then-commit is not), and (b) the row insert and `mailer.send` in **one DB
     transaction**, so a failed send rolls the row back. `qr_web` therefore needs DELETE on no table.
   - §6 e2e flow 4 is replaced (see §6), flow 5 no longer depends on the wall clock (sliding window).
   - §8: the marketing criterion is replaced (see §8).
   - The `email-provider` plan (not yet written) must link to ADR 0003 §7 "Preconditions for enabling MAIL_TRANSPORT
     in production" (launch gates G-1 to G-6).
10. **App login for e2e (L-5).** The production build refuses to serve checker-ui as a table owner, superuser or
    BYPASSRLS role. The e2e app therefore logs in as `qr_e2e_web` (member of `qr_web`; global-setup creates it), while
    migrations and test inspection keep using the owner `qr_e2e`.
11. **Small extra files (round 2):** `lib/database-url.ts` (M-3 validator, shared by web and maintenance env),
    `server/db/role-guard.ts` (L-5), `server/checker-ui/recipient-ledger.ts` (P-RCPT Lua scripts) and
    `ledger-contract.ts` (one ledger contract run against the memory fake and Redis), `checker-ui/recipient-policy.test.ts`,
    `checker-ui/ledger.int.test.ts`, `checker-ui/app-roles.int.test.ts` (moved from `tests/adversarial`), and new
    dependency `pg-connection-string` 2.14.1 (already a transitive dependency of `pg`; now a direct one).

## Plan change requests (builder, round 3: fixes from review round 2)

12. **F-6: the default-privilege revoke for PUBLIC must be the global form.** The round-2 verdict specifies
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`. Per the PostgreSQL docs,
    per-schema default privileges are only *added* to the global defaults and cannot revoke a privilege that is
    granted globally; PUBLIC EXECUTE on functions is such a built-in global default. The literal statement was
    applied first and the F-6 int test (`roles.int.test.ts`) still failed (`qr_web` could EXECUTE a later function).
    `db/roles.sql` therefore uses `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` (no schema;
    applies to objects created by the role that runs `roles.sql`, per database). The per-schema form is kept for
    `anon`/`authenticated` (Supabase grants those per schema, so a per-schema revoke works). Same intent and the same
    test as the verdict; for the judge to confirm.
13. **F-1: share links and the privacy contact are env-gated.** `SHARE_LINKS` (`enabled`|`disabled`, default
    `disabled` in production) and `PRIVACY_CONTACT_EMAIL` (required in production, reserved domains refused). The
    second e2e server (port 3101) now runs with the production defaults for both gates (mail disabled, `SHARE_LINKS`
    unset), so flow 7 no longer asserts that the share button is shown there. New small files:
    `components/result-actions.tsx` (share + PDF actions, unit-testable), route/page unit tests under `src/app`.

## Plan change requests (builder, round 3 follow-up: fixes J-1 to J-7)

14. **J-2: `migrate()` always applies `db/default-privileges.sql`.** The verdict says that `migrate()` applies the file; it
    is a constant path in `migrate.ts`, not an option like `rolesFile`, so that no caller (CLI, tests, e2e setup) can skip it.
15. **J-1: two older guard tests now use real logins.** Besides "qr_web is safe" (named in the verdict), the test for a role
    that owns a table also ran through a superuser session with `SET LOCAL ROLE`. The new guard correctly calls such a
    session `superuser`, so the test logs in as the owning role and still expects `table_owner`.
16. **J-3: item 9 above is historical.** It says `2026-12-v2` and "up to 7 days"; the current values are `2026-12-v3` and
    "up to 8 days". The retention periods did not change.
17. **New files:** `db/default-privileges.sql`, `server/db/catalog-lint.ts` (J-4; covered by `npm run test:int`),
    `server/db/catalog-lint.int.test.ts`, `server/checker-ui/retention-copy.test.ts`, `app/page.test.tsx`.
18. **FU-2 leaves one call of the same kind in `migrate.ts` (not changed; for the judge).** The verdict orders `pg_catalog.format` in the
    two SQL files. `migrate()` also runs `SELECT pg_advisory_xact_lock($1)` unqualified with an untyped parameter. On 17.11 a planted
    `public.pg_advisory_xact_lock(text)` is preferred and ran as the migration owner. Proposed fix: `pg_catalog.pg_advisory_xact_lock($1)` and
    the same test. Two weaker cases are in `.reviews/checker-ui/follow-up/build-log.md` (Pass 2).

## Plan change requests (builder, gate G-14)

19. **G-14 resolves item 18 and adds a refusal reason (closed by `.reviews/checker-ui/g-14/verdict.md`).** `migrate.ts` and `role-guard.ts` follow steps 1 to 6 in
    `.reviews/checker-ui/follow-up/verdict-pass2.md`. Two points for the judge:
    - The verdict says that `migrate()` must "throw". It throws `MigrationRefused` with a constant reason, and `migrate-main.ts` logs
      `refused` with that reason instead of only `failed`. Database errors are still logged only as `failed`.
    - The ownership check also refuses a **legitimate** change of the migration owner: a database migrated by one role can no longer be
      migrated by another one, not even by a superuser. Until now a superuser could. README and ADR 0003 §1 say so.
20. **G-14 pass 2 (from `.reviews/checker-ui/g-14/verdict.md`; closed by `.reviews/checker-ui/g-14/verdict-pass2.md`).** This replaces the last point of item 19: what counts is the role that
    owns `public.schema_migrations` now. After a documented owner change the new owner can migrate. `migrate()` has two new reasons,
    `role_switched` and `schema_migrations_trigger`. Four points differ from the wording of the verdict, because running it gave another result:
    - The query for triggers starts with `SET search_path = pg_catalog, pg_temp;`. Without it, a planted operator `public.=(oid, regclass)`
      ran as the superuser who made the check.
    - The warning about an unknown table names a column default instead of triggers. With g14-2 fixed, a trigger is refused; a planted
      default still ran as the new owner.
    - The new owner needs CREATEROLE only if `qr_web` and `qr_maintenance` do not exist. ADMIN on them is not needed.
    - Dropping an unknown `schema_migrations` repairs only a database that was never migrated. Otherwise migration 0001 runs again and fails.
21. **G-14 pass 3 (from `.reviews/checker-ui/g-14/verdict-pass2.md`; closed by `.reviews/checker-ui/g-14/verdict-pass3.md`).** A refusal that the operator did not cause is no longer repaired by
    hand: the README says to replace the database. This replaces the steps of item 20 for an unknown table and for a trigger, and `REASSIGN OWNED`.
    `migrate()` sets READ COMMITTED, so that a default isolation level cannot blind the second check (p2b-2).
22. **G-14 pass 4 (from `.reviews/checker-ui/g-14/verdict-pass3.md`; closed by `.reviews/checker-ui/g-14/verdict-pass4.md`).** Text only: a new database comes from `template0` (p3-1), an unexplained
    `failed` run is treated like a refusal (p3-2), every form of a default role is named (p3-3), and p3-4 and p3-5. The code part of p3-6 is in gate G-15.
    Corrections to the judge's patch, from runs on 17.11: a connection ended during COMMIT can leave the migrations applied; a `failed` run
    without a server log entry did not reach the server; a right is granted only after the `search_path` pin, because Tab completion ran a
    planted operator; and `ALTER ROLE ALL SET role` is named.
23. **Documentation follow-up after G-14 (p4-1 to p4-4; `.reviews/checker-ui/g-14/verdict-pass4.md` section 4).** Text only, applied earlier than required.
    Two corrections to the judge's wording, from runs on 17.11: `NOLOGIN` does not end a session that is already open, and such a session could
    still delete all rows, so the README also ends the open sessions; and `db:migrate` does check a planted `schema_migrations`, so step 4 of
    the PostgreSQL 14 upgrade says "Apart from `schema_migrations`".

## Plan change requests (builder, gate G-15)

24. **G-15 (from `docs/decisions/checker-ui.md`; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Points that differ from the gate text or from the verdicts:
    - g14-5: the gate asks for table names with `public`. On 17.11 that was not enough: with a `search_path` that names another schema before
      `pg_catalog`, a planted operator `<` still made the sweep delete nothing. So operators and `count` are qualified too.
    - p3-6: the gate names only the `error` event. Two cases were found with it and are fixed: a client whose ROLLBACK failed went to the next
      caller, and a COMMIT that PostgreSQL answered with ROLLBACK counted as success.
    - p5-4: the verdict suspected a server that accepts connections late. Measured: the lookup of the name `localhost` sometimes takes 5 s on the
      development Mac, also without Node.js and PostgreSQL, and gives the same error. Whether it was the cause of that one run cannot be proven. The test pools
      wait longer, as the verdict proposed, and the lookup is done once.
    - README, "`db:migrate` fails": one more sentence for a terminated connection, so that nobody replaces the database for it.
    - Not changed, for the judge: the sweep does not notice a login that is not a member of `qr_maintenance` (README, "Known limits").
25. **G-15 pass 2 (from `.reviews/checker-ui/g-15/verdict.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Limits for an answer (p6-1), READ COMMITTED (p6-2),
    the runbooks and other text (p6-3, p6-5, p6-7, p6-8), roles for the whole test run (p6-6), the end of the worker (p6-9). Differences from the verdict's patch,
    each because running it gave another result:
    - p6-1: `end()` of the pool lets go of connections that the server has not closed. With the patch alone, `db:migrate` logged `ok` but did not end if the
      network went silent after COMMIT, and the worker did not end after SIGTERM with a silent idle connection.
    - p6-9: the worker waits at most 5 s for Redis after the last sweep. With the patch alone, it did not end if Redis stopped during a sweep.
    - p6-1, worker: it logs `failed` itself. The BullMQ event that logged it comes only after Redis has recorded the failure. A sweep that failed while
      Redis was silent too left no line.
    - p6-1, worker: a Redis connection that owes an answer for 30 s is replaced (`socketTimeoutMs` in `tls-check/deps.ts`, used only by this worker). Without it,
      the worker did not sweep again after a silent Redis connection, and logged nothing.
    - ADR: a single query runs at the default isolation level, not "every transaction"; and after a late answer the client is kept, not closed.
    - Runbooks: `psql` rejects the statements with `$1` as written, so the text says to put the value there.
    - README, "`db:migrate` fails": a lost connection appears in the server log as `unexpected EOF on client connection`, which could be taken for an error that nobody
      can explain; and the lost session can keep its locks, so the next run fails until it is ended.
    - p6-6: the global setup keeps the message for a missing `DATABASE_URL`.
    - For the judge, not changed: the server keeps a lost transaction and its locks until it notices the loss (on Linux by default after two hours).
      `idle_in_transaction_session_timeout` would limit this, but it is a new startup parameter, which a pooler may refuse. The web app's
      Redis connections give up a command after 2 s, but a silent one is not replaced; `worker:tls` has no limit for a silent Redis connection.
26. **G-15 pass 3 (from `.reviews/checker-ui/g-15/verdict-pass2.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Both workers start with `node --import tsx` and end after repeated
    and group signals (p7-1, p7-8); the runbooks read the value from a file (p7-2); every transaction has a limit of 30 s for idle time (p7-6); a longer silence in one
    test (p7-7); README text (p7-3 to p7-5); the test helpers are left out of the unit coverage. Differences from the verdict's patch, each because running it gave another result:
    - p7-2, key of an email address: the command gave a key, and `ok` was `t`, for an empty file, two addresses, a display name, invalid UTF-8 and a missing
      `EMAIL_HMAC_KEY`. The operator would have recorded an erasure that deleted nothing. Now it checks the address with `EmailSchema`, as the app does, and
      the length of the key, and stops with an error. A unit test runs the command as it stands in the README.
    - p7-2, personal data: the text now says where to save the file (a new directory that only the operator can read), how to give `EMAIL_HMAC_KEY`
      without the shell history, and to delete the directory. The editor must have its own window: in `vim`, a pasted control character ran a command.
    - p7-1: "if Redis does not answer, `worker:tls` does not end by itself" was not always true: idle, it ended in some cases. The text says "may".
    - p7-4: a migration file that needs more than 120 s does leave a line, `unexpected EOF on client connection`, and "run it again" would never end. The README says so.
    - Tests: also signals while idle, before the first contact with Redis, and to a worker that is paused after the first signal; a transaction that waits 25 s
      and one that waits 31 s; a migration file that runs for 36 s. The helper signals only a group that still exists.
    - Not changed, for the judge: if npm itself is stalled for more than 2 s, the signal that it passes on late counts as the second one and ends a running sweep.
27. **G-15 pass 4 (from `.reviews/checker-ui/g-15/verdict-pass3.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Text and tests only, no product code: what a signal
    does while a worker starts (p8-1), the directory, the key, `psql -X` and the editor's copies in the runbooks (p8-2 to p8-4, p8-6), the stricter limit of
    a login (p8-5), gate G-8 (p8-8), the import check (p8-7). Differences from the verdict's patch, each because running it gave another result:
    - p8-1, `worker:tls`: "a signal while it is still starting ends it at once" was false if Redis has not answered since the start: the worker went on after one
      signal. Only while the program is still loading does one signal end it. README and ADR 0002 say so. Two new tests run the real npm command for both cases;
      the test helper `worker-run.ts` can now tell that the worker's process exists.
    - p8-2, step 1: a `mktemp` that fails without a message prints nothing at all, so the text says "an error or no directory".
    - p8-2, step 5: without quotes, `rm -r` on a name with a space names another directory. The name is quoted now, and it is the one "that step 1 printed".
    - p8-3: "a wrong key gives no error" was false for a key under 32 characters. And after a change of the key, the new key shows `DELETE 1` while a request
      stored under the old key stays: the text says to repeat the runbook with the old key even then.
    - ADR 0003 §4, not in the verdict: after a change of `EMAIL_HMAC_KEY`, rows younger than 8 days are orphaned, not 7 (24 h to confirm plus 7 days).
    - ADR 0003 §1, not in the verdict: "after a second loss BullMQ gives the job up, and the worker logs `failed`" was false for the scheduled sweep. BullMQ never
      gives up a job that belongs to a schedule: with the worker killed twice, the third one ran it and logged `ok`. The ADR and one comment in
      `retention/main.ts` say so now (a comment only; the program is unchanged).
28. **G-15 pass 5 (from `.reviews/checker-ui/g-15/verdict-pass4.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
    p9-1. README "Before a runbook" and its tests only, no product code: quotes around both paths of the key command, and what an error of it means.
    Differences from the verdict's patch, each because running it gave another result:
    - Step 2: the patch said "the file is missing", directly after "do not use `key.txt`". With a mistyped directory, the shell's error names `key.txt`, so "the file"
      could be read as that one. The text now names `request.txt`, and the mistyped directory as a cause of its own.
    - Step 5, not in the verdict: "close the terminal, which still has `EMAIL_HMAC_KEY`" was false for a host, because step 2 is then left out and the variable
      is not set. It now says "which after step 2 still has".
29. **G-15 pass 6 (from `.reviews/checker-ui/g-15/verdict-pass5.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
    p10-1, with the test change p10-3. README "Before a runbook", both runbooks and `dod-docs.test.ts` only, no product code. Differences from the verdict's
    patch, each because running the text gave a wrong record or a wrong deletion:
    - Recovery: the patch said to correct `request.txt` and repeat steps 2 to 4. If the address was corrected before step 4, the new check of `request.txt`
      passed, `key.txt` was still the old one, and the row of another person was deleted. The same after a correction that was not saved. Now there is one rule
      for every mistake, every interruption and the next value: delete the directory and start again at step 1, so that no old `key.txt` is left.
    - `DELETE 0`: the text did not say what to do after a wrong key, value, database or login was found. It does now, and it names the wrong command as a cause.
    - Step 3 did not say which database; in a copy with the same host, `DELETE 1` is shown too.
    - "Everything about a domain" was false: the command deletes one exact host, and `www.` stays. The text says so and has a query for the other hosts.
    - Step 1: a host with a dot at the end passes the check and matches no row.
30. **G-15 pass 7 (from `.reviews/checker-ui/g-15/verdict-pass6.md` section 3; implemented; G-15 is closed by
    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
    p11-2, with the test change p11-8. README "Before a runbook" step 5 and `dod-docs.test.ts` only, no product code. Difference from the verdict's patch,
    because running it gave another result:
    - The patch ended with a complete list: a host, a computed key or an address. If the whole message is saved in `request.txt`, the server's log can also hold
      the other text of it, such as a name. The list now begins with "for example".
