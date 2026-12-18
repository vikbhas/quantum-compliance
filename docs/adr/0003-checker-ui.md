# ADR 0003: Checker UI, share links and the email-gated PDF report (module 1)

- Status: Proposed (build round 2; fixes from review round 1, see `.reviews/checker-ui/round-1/verdict.md`)
- Date: 2026-12-17 (round 2 revision)
- Plan: [docs/plans/checker-ui.md](../plans/checker-ui.md)
- Builds on [ADR 0002](0002-tls-checker.md). First feature with Postgres tables (closes the ADR 0001 §8 gap
  "DB schema, RLS policies and migrations with retention").

## Context

The free TLS check (ADR 0002) shows a grade to the visitor who ran it. To be useful for lead generation it needs a
landing page, an opt-in way to share a grade, and a PDF report sent by email. That adds the first persistent data
(snapshots, share links, a pseudonymous recipient key), the first outbound email, and the first PDF and image rendering. All of
them handle values that an anonymous visitor controls (host, email, tokens).

## Decision

### 1. Postgres access

- Driver `pg` (node-postgres), pooled (`apps/web/src/server/db/pool.ts`), 2 s connect timeout, 5 s statement timeout.
  SQL text is always a constant; every value is a `$n` parameter. The only interpolated identifier is the random
  hex name of a throwaway database in the integration-test helper.
- Migrations: forward-only `db/migrations/NNNN_name.sql`, applied by a 60-line runner
  (`src/server/db/migrate.ts`, `npm run db:migrate`) in one transaction under `pg_advisory_xact_lock`, recorded in
  `schema_migrations`. `db/roles.sql` (grants, roles, RLS policies) is idempotent and re-applied on every run.
- **TLS (round 2, M-3):** `databaseUrlProblem()` (`src/lib/database-url.ts`) validates `DATABASE_URL` on what `pg`
  actually uses (`pg-connection-string.parse`, not `URL`), **in every `NODE_ENV`**, in the web app, `db:migrate` and
  `worker:maintenance` (L-7: the two maintenance entry points use a narrower schema, `loadMaintenanceEnv`, that needs
  only `DATABASE_URL` and `REDIS_URL`). Rules: no query parameter twice; only `sslmode`, `sslrootcert` (absolute path),
  `application_name`, `connect_timeout`; a non-loopback parsed host needs `sslmode=verify-full` exactly (`require`
  is refused because its meaning changes in pg 9 and `uselibpqcompat` downgrades it) and a parsed `ssl` object without
  `rejectUnauthorized: false`. Supabase: `?sslmode=verify-full&sslrootcert=<absolute path to the Supabase CA>`.
- **Roles (least privilege):** `qr_web` (web app) has SELECT/INSERT/UPDATE on the three tables and **DELETE on no
  table** (round 2, M-1: the lead table is gone; a failed send rolls its insert back inside a transaction instead of
  deleting it). `qr_maintenance` (retention sweep) has SELECT/DELETE only. Both are created NOLOGIN; the operator
  enables login outside the repository. Everything is revoked from `PUBLIC`, `anon` and `authenticated` (Supabase
  grants new tables to those by default privileges), and `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON
  TABLES FROM anon, authenticated` (guarded by role existence) keeps later tables closed too (L-8). Round 3 (F-6):
  the same per-schema revoke for FUNCTIONS and SEQUENCES, and the **global** `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE
  ON FUNCTIONS FROM PUBLIC` (a per-schema revoke cannot remove PostgreSQL's built-in PUBLIC EXECUTE; plan change
  request 12). Default privileges bind the role that set them: migrations must run as the role that ran `roles.sql`.
- **Policies per command (round 3, F-2):** `qr_web` has one policy each `FOR SELECT`, `FOR INSERT` and `FOR UPDATE`
  (matching its grants) and none for DELETE, so "qr_web deletes nothing" also holds at the policy layer: a `qr_web`
  member that gets DELETE through another route (`pg_write_all_data`, a stray grant) still deletes no row. The migration
  lint (F-5) also fails on `SECURITY DEFINER` without `SET search_path`.
- **Startup role guard (round 2, L-5; round 3, F-2):** in production, `getCheckerUiDeps()` checks once that the
  session role is not a superuser, has no BYPASSRLS, is not a member of the owner of any checker-ui table with or
  without INHERIT (`pg_has_role(current_user, relowner, 'MEMBER')`: a NOINHERIT member can still `SET ROLE` to the
  owner), and holds none of DELETE, TRUNCATE, REFERENCES, TRIGGER on a checker-ui table (`has_table_privilege`; new
  reason `excess_privilege`, e.g. `pg_write_all_data` or membership in `qr_maintenance`). Otherwise every checker-ui request answers 503 `busy` and one
  `checker_ui_refused` line is logged (RLS would not apply to such a role). A failed check (DB down) is retried on the
  next request; the pool created for a failed check is closed (F-7). The e2e app logs in as `qr_e2e_web`, a plain
  member of `qr_web`.
- **Migration 0001 edited in place (round 2):** 0001 was never deployed, so the `email_leads` table and the `email`
  and `marketing_consent` columns were removed from it directly instead of by a new migration. Any database that ran
  the round-1 0001 (dev, e2e) must be recreated.
- **RLS** is enabled on every table. Policies exist only `TO qr_web` and `TO qr_maintenance` (see plan change request 1):
  `anon`/`authenticated` have no policy and no grant, so PostgREST exposes nothing. Integration-tested with `SET ROLE`.
- Every table has `expires_at` and a `-- retention:` header (lint test). The BullMQ repeatable job `retention-sweep`
  (`npm run worker:maintenance`, every 15 min) deletes `WHERE expires_at < now` per table.

| Table | Retention |
| --- | --- |
| `check_snapshots` | 30 days (ADR 0001 "free checks 30 days") |
| `share_links` | Same as the snapshot; FK cascade |
| `report_requests` (no address; `recipient_key` = 64-hex HMAC) | Pending: 48 h after creation (link valid 24 h). Confirmed: 7 days after confirmation |
| Email address | Not stored anywhere (used only for the one send) |
| `schema_migrations` | Permanent (no personal data) |

### 2. Capability tokens

Share tokens are 128-bit, confirm tokens 256-bit, from `crypto.randomBytes`, base64url. Only
`SHA-256(token)` is stored (standard library; no primitive is implemented). Confirm tokens travel in
the URL **fragment** (`/report/confirm#t=…`), which browsers never send to a server or in a Referer. A GET never
changes state; the page POSTs the token after a click (mail scanners prefetch links). Every failure of a token
lookup gives one answer (404 `not_found`).

**Confirmed-download validity (D-1, SEC-checker-ui-10):** a confirm link is valid 24 h before its first confirmation.
After it, the same link keeps working for **7 days** (the row's retention) for at most 5 downloads in total. The plan's
threat-model entry S2 said 24 h for both; it is aligned to this behaviour.

### 3. Mailer interface and double opt-in

- `Mailer.send({to, template: "report_confirm", locale, confirmUrl})`. The template is a constant (EN/DE); the only
  variable is the confirm URL, which `buildEmail` re-validates as `APP_ORIGIN + /report/confirm#t=<43 chars>`. The
  recipient is passed through `EmailSchema` (printable ASCII only, so no CR/LF/NUL; public-DNS domain part).
- Transports: `disabled` (production default; the gate is hidden and the API answers 503 `email_disabled`),
  `outbox` (JSON files, mode 0600, gitignored directory), `memory` (unit tests). `env.ts` rejects `memory` in
  production, and `outbox` in production unless the origin is loopback **and** `QR_E2E_ALLOW_HTTP_LOOPBACK=1`
  (the existing e2e opt-in). A real provider is the follow-up feature `email-provider`.
- **Double opt-in:** the only email an unconfirmed address receives has fixed text with no host or user text. The
  PDF is delivered only after the human POST from the confirm page (Art. 6(1)(b)).
- **No marketing consent, no stored address (round 2, M-1; plan change request 9).** The round-1 optional marketing
  checkbox, `email_leads`, the unsubscribe API/page and `X-QR-Unsubscribe-Url` are removed: plan §1 excludes marketing
  email, so the addresses would have been kept 12 months for no processing (Art. 5(1)(b)/(c)). `ReportRequestSchema`
  is `.strict()`, so a body that still carries `marketingConsent` is 400. `report_requests` has no `email` column: the
  address is used for the one send and then dropped; only `recipient_key` (see §4) is kept. Notice version
  `2026-12-v2`. The conditions for bringing marketing back are in `docs/decisions/checker-ui.md`.
- **Row and send in one transaction:** `reports.create(row, now, send)` inserts the pending row and calls
  `mailer.send` inside one DB transaction. A failed send rolls the insert back, so no orphan row exists and `qr_web`
  needs no DELETE.

### 4. Rate limits and recipient policy P-RCPT

| Limit | Key | TTL |
| --- | --- | --- |
| Shares 20/h/client | `share:client:{clientKey}:{bucket}` | 1 h |
| Report requests 5/day/client (UTC-day bucket) | `report:client:{clientKey}:{bucket}` | 24 h |
| **P-RCPT: 2 unconfirmed sends per recipient, sliding 7 days** (silent: still 202) | `report:rcpt:u:{recipientKey}` (sorted set) | **7 days** after the last send |
| **P-RCPT backstop: 6 sends in total per recipient, sliding 7 days** (silent) | `report:rcpt:a:{recipientKey}` (sorted set) | **7 days** after the last send |
| 300 emails per UTC day globally (then 503 `busy`) | `report:global:{utc-day}` | 1 day |
| Confirm 30/h/client | `confirm:client:{clientKey}:{bucket}` | 1 h |
| `/g/*` and the OG image 120/min/client | `share:view:{clientKey}:{bucket}` | 1 min |

All limits run on Redis >= 7.0, single shard (no cluster): the P-RCPT Lua script touches the global key and both
recipient keys in one call, which a cluster would refuse across slots (a startup version/topology check is part of
mail launch gate G-8).

`clientKey` is ADR 0002's daily-rotating HMAC (never an IP). Clients without a derivable IP share one bucket per
action with a 20x higher ceiling. **The per-client report limit stays a UTC-day bucket** (R1-WINDOW): it matches the
daily rotation of `clientKey`, so a sliding window adds nothing there; around midnight UTC one client can send up to
2x5 requests in a short span, which is a constant factor, not a bypass (and P-RCPT caps what reaches any one mailbox).

**Recipient policy P-RCPT (round 2, M-2).**
1. `recipientKey = HMAC-SHA-256(EMAIL_HMAC_KEY, canonical(email))` (Node `crypto.createHmac`; no primitive is
   implemented). `canonical` lowercases the address and cuts the local part at the first `+`, so `a+1@x` and `A@x`
   share one budget. The email is sent to the address as entered. No provider-specific heuristics (Gmail dots,
   `-` tags): launch gate G-1.
2. Sliding 7-day window: one Redis sorted set per key and kind (members = report request id, score = send time),
   entries older than 7 days are trimmed, the key's TTL is 7 days. No epoch buckets, so there is no boundary to straddle.
3. Strict cap: at most **2 unconfirmed** sends per key in any 7 days. A request's **first** confirmation removes its
   member from the unconfirmed set, so a recipient who confirms can keep requesting. Backstop: at most **6 sends in
   total** (confirmed or not) per key in any 7 days. The row stores `recipient_key` (hex, never the address) so the
   key is known at confirm time; it is deleted with the row.
4. Order in `handleReportRequest`: client limit, body, graded check, then one atomic Lua script that checks the global
   ceiling **first** (503 before any recipient state is touched), then the backstop and the strict cap, and reserves
   one slot in the global counter and both sets. Then the row insert and `mailer.send` (one transaction). **Any failure
   after the reservation releases it** (both members removed, global count decremented), so the counters end as if
   the request never happened. This reservation is the concurrency-safe form of "commit only after a successful send":
   two parallel requests cannot both pass a check-then-commit gap (concurrency test: 10 parallel requests, 2 sends).
5. A capped recipient gets the same 202 `confirmation_sent`, with no row and no email. The "sent" copy says that no new
   email is sent if one was sent recently and asks the user to check the earlier email (EN/DE).
6. Logs carry `rcptRef` (the first 16 hex characters of the recipient key), never the address.

**Exception to ADR 0001 §6 ("rate-limit keys <= 24 hours"):** the two P-RCPT sets live up to 7 days after the last
send. A shorter window would let one address be mailed every day by anyone (D1). The key is a keyed HMAC of the
canonical address, holds only request ids and times, and cannot be reversed without `EMAIL_HMAC_KEY` (kept in the
secret store like `RATE_LIMIT_HMAC_KEY`). Rotating `EMAIL_HMAC_KEY` resets all recipient budgets and orphans the
`recipient_key` of rows younger than 7 days (they still expire normally).

### 5. PDF: `pdf-lib`

`pdf-lib` 1.17.1 (pure TypeScript, MIT, no native code, no network). The report is drawn with the drawing API in
standard Helvetica (WinAnsi; covers German umlauts): enum-mapped copy plus the LDH host. No HTML, template engine or
headless browser; no links, annotations, actions, attachments, forms or JavaScript. `useObjectStreams: false` keeps
every dictionary in plain text, and a test scans the bytes and inflated streams for `/JavaScript /JS /URI /Launch
/OpenAction /AA /EmbeddedFile /Annots /AcroForm`. Metadata is fixed and dated from the snapshot. Size cap 200 KiB.
Rendered on every confirm POST (at most 5 per request). Golden text files (EN/DE) pin the content.

Rejected: a headless browser (SSRF and template-injection surface, heavy), `pdfkit` (larger dependency tree, same
capability), React-PDF (more dependencies, renders through a layout engine we do not need).

**Maintenance risk (D-1, SEC-checker-ui-8):** `pdf-lib` 1.17.1 has had no release since 2021. We use it write-only,
with fixed inputs (enum copy and an LDH host), and never parse a PDF, so its parser history does not apply. If an
advisory appears, or the package is flagged by `npm audit`, replace it (candidates: a maintained fork, or `pdfkit`).
Long words are hard-broken after `.` or `-` first so text never leaves the page (L-1).

**Certificate caveat (round 2, M-4):** an A grade describes the negotiated key exchange; the certificate signature can
still be quantum-vulnerable. `SharedGrade.certQuantumVulnerable` is derived from the existing
`QUANTUM_VULNERABLE_KEYS` set in `tls-grade.ts` (exported, not copied; detection metadata, not crypto) and a schema
refinement keeps it consistent with `certKeyAlgorithm`. The PDF (EN/DE), the share page and the OG image show a fixed
"Certificate: not quantum-safe (<alg>)" line; the PDF and share page add the existing remediation text.
**Round 3:** the caveat fails closed (F-9): only a known PQ certificate algorithm (`PQ_CERT_KEYS` = ML-DSA) suppresses
it; `unknown` or a certificate that was not observed shows "Certificate: quantum safety not determined" (DE
"Zertifikat: Quantensicherheit nicht bestimmt") on the OG image, the share page and the PDF (`certQuantumStatus` in
`packages/shared`). The PDF line for a grade without reasons is "Nothing on this connection lowered the grade." (F-4),
never "No issues were found", because the certificate caveat may still apply.

### 6. Share page and OG image

`/g/{token}` shows host, grade, PQ yes/no, TLS version, key-exchange group, certificate key algorithm, reasons, the
checked-at date and the DA-4 scope note. `noindex`, `no-store`, `Referrer-Policy: no-referrer`. The OG image
(`next/og`) uses a bundled OFL font (`public/fonts/Geist-Regular.ttf`, licence beside it) passed explicitly, ASCII
text only; a test fails on any non-`data:` fetch. `metadataBase` is `APP_ORIGIN`, so `og:image` never comes from a
request header. Snapshots are parsed with `TlsCheckResponseSchema` on write and read; `SharedGrade` is enums only.
The OG image always carries "Not a quantum-safety rating" and, when it applies, the certificate caveat (M-4). Hosts
are drawn smaller by length and break anywhere, so a 253-character host stays inside the image (L-1).

**OG cost (round 2, L-3):** the font is read once per process (a failed read is retried). Rendered PNGs are cached in
process in an LRU of 100 entries keyed by snapshot id (a snapshot never changes), and an entry is never served after
the snapshot's `expires_at`. Concurrent misses for one snapshot share one render (F-8); a failed render is not
cached. A coarser `/g` rate-limit bucket is launch gate G-7 (deferred).

**Preconditions for `SHARE_LINKS=enabled` in production (round 3, F-1):** share links are gated in code by
`SHARE_LINKS` (`enabled`|`disabled`, zod enum), **default `disabled` when `NODE_ENV=production`** (`enabled` outside
it). While disabled, the share button is not rendered, `POST /api/v1/shares` answers 503 `{error:"share_disabled"}`,
and `/g/*` and its OG image answer the normal 404 (checked before any DB or Redis work). `/privacy` shows
`PRIVACY_CONTACT_EMAIL`, validated with `EmailSchema`, required in production, and refused (every `NODE_ENV`) if its
domain is or ends in `.invalid`, `.example`, `.test`, `.localhost` or is `example.com/.net/.org`. The operator must
not set `SHARE_LINKS=enabled` in production until **all** of these are closed (`docs/decisions/checker-ui.md`):

| Gate | From | Required before enabling share links in production |
| --- | --- | --- |
| G-7 | DA-checker-ui-8 (round 1) | A coarser (/48) bucket for `/g/*` and OG views, or an edge rate limit. |
| G-9 | DA-checker-ui-r2-2 (LOW) | A durable per-host takedown opt-out (table with `-- retention:`), checked by share creation and by the `/g` and OG lookups; the takedown runbook inserts the row. |
| G-10 | DA-checker-ui-r2-1 | Legal review of `/privacy`; the "Draft" banner is removed by that review, not by a builder. |

Waiving any of them is a product decision for the owner, recorded in `docs/decisions/checker-ui.md` in the owner's
name with the reason. No waiver has been recorded.

**`/g/{token}` status codes (TE-checker-ui-7, INFO, deferred):** when the view limit is hit or the store is
unavailable, the share page answers **200** with a "Too many requests" / "unavailable" body, because App Router pages
cannot set 429/503 without an extra route layer. Enumeration is still throttled, the page is `noindex`/`no-store`, and
the OG image route does answer 429/503. Revisit when monitoring for `/g` is added.

### 7. Preconditions for enabling MAIL_TRANSPORT in production (D-2)

Production accepts only `MAIL_TRANSPORT=disabled` (env.ts; the gate is hidden and the API answers 503). The
`email-provider` feature must not enable a sending transport in production until **all** of these launch gates from
`docs/decisions/checker-ui.md` are closed, and its plan must link to this section:

| Gate | From | Required before sending |
| --- | --- | --- |
| G-1 | TE-2/RED-2/SEC-2 (residual); amended round 2 (TE-checker-ui-r2-7) | A per-recipient-**domain** cap, and a decision on provider-specific canonicalisation (Gmail dots, `-tag` delimiters); the decision also covers a local part that starts with `+`. |
| G-2 | SEC-4/RED-3 | Aggregate daily report-request buckets per IPv6 /48 and IPv4 /24; an operator alert at 50% of the global ceiling; a decision on CAPTCHA or proof-of-work. |
| G-3 | RED-6 (timing half); amended round 2 (RED-checker-ui-r2-2) | The capped and uncapped 202 paths do the same work (for example both enqueue a job, and the job drops capped recipients). Global-ceiling consumption must not depend on the recipient's cap state (ledger-contract test: the global count after a capped request equals the count after a fresh one); whether the unit means "emails" or "requests" is decided with the provider quota. |
| G-4 | TE-11; amended round 2 (SEC-checker-ui-r2-4) | The logger uses an allowlist of keys before any provider, bounce or webhook logging is added. Before any `report_request_*` line is written in production, `/privacy` names the logged pseudonymous recipient code (14 days), or `checkId` is dropped from those lines. |
| G-5 | DA-7 (second half) | The retention sweep publishes a "last successful sweep" heartbeat that monitoring alerts on. |
| G-6 | TE-6 | `EmailSchema` accepts punycode TLDs that `HostSchema` accepts. |
| G-8 | TE-checker-ui-r2-1, SEC-checker-ui-r2-2 (LOW); RED-checker-ui-r2-3, DA-checker-ui-r2-5 (INFO) | No DB transaction or pooled connection is held across network I/O to the provider (commit the row first or enqueue after commit; this reopens round-1 TE-3 "no orphan row" and §3, decide both together). The transport has a hard timeout. `idle_in_transaction_session_timeout` is set for `qr_web`. A send counts as sent unless the provider definitively rejected it: ambiguous failures (timeout after accept) keep the reservation, and every delivered email has a row its link can confirm. A commit failure after a send must not leave an unfreeable slot. Startup check: Redis >= 7.0, single shard (TE-checker-ui-r2-8). The proof `apps/web/tests/adversarial/round-2/report-store.int.test.ts` becomes the regression test. |

Also before launch: SPF/DKIM/DMARC, bounce handling and an EU DPA with the provider; legal review of `/privacy`.

## Consequences

- The web app now needs Postgres (`DATABASE_URL`, required in production) and a maintenance worker.
- `npm run test:int` (Postgres 17, superuser, one throwaway database per file; Redis for the P-RCPT script) is part of
  `npm run dod` and CI.
- The production app login must be a plain `qr_web` member, or checker-ui refuses to serve.
- The e2e stack runs a second `next start` with `MAIL_TRANSPORT=disabled`.
- Production cannot send email until the `email-provider` feature (SPF/DKIM/DMARC, bounces, EU DPA) lands.
- Legal review is required before launch for `/privacy`, the consent wording and the retention values.

## Alternatives considered

- **Single opt-in:** rejected. The gate would mail arbitrary third parties.
- **Keeping marketing consent and fixing it** (second template, confirm-page control, token and consent-history tables):
  rejected in round 2; no marketing mailing exists to use the data (judge ruling, M-1).
- **A plain (non-canonical) recipient key, or a stricter cap that also counts confirmed sends:** rejected; P-RCPT
  combines a canonical key (no `+tag` bypass) with confirmed sends leaving the strict cap (no griefing of the owner).
- **Storing share snapshots in Redis:** rejected. 30-day retention, FK cascade and an Art. 17 delete-by-host need a
  database, and ADR 0001 already chose Postgres.
- **An ORM / migration framework:** rejected for now; four tables and constant SQL do not justify the dependency.
