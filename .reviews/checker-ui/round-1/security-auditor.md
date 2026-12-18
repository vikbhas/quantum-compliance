# Security audit: checker-ui, round 1 (security-auditor, 2026-12-17)

Scope: the uncommitted working tree on `feat/checker-ui`: new and changed code, SQL, config and CI listed in
`docs/plans/checker-ui.md` §7, including plan change requests 1-8. I did not modify any application code. I ran the
repro probes below as temporary test files, then deleted them.

## Tool output

| Tool | Command | Result |
|---|---|---|
| semgrep 1.188.0 | `semgrep --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang --no-git-ignore --exclude node_modules --exclude .next .` | 0 findings, 924 targets. 3 parse errors: `apps/web/src/server/db/roles.int.test.ts` (TS parser), `.git/hooks/pre-rebase.sample`, `.reviews/tls-checker/round-4/adversarial/go/run-go.sh` |
| npm audit | `npm audit --audit-level=moderate` | 0 vulnerabilities (`pg` 8.23.1, `pg-connection-string` 2.14.1, `pdf-lib` 1.17.1) |
| govulncheck | `cd workers/tls && govulncheck ./...` | No vulnerabilities found |
| gitleaks | `gitleaks detect --no-banner` | 4 commits, no leaks |
| gitleaks | `gitleaks dir .` | 9 `generic-api-key` hits, all in the gitignored `apps/web/.next/` build output (Next preview keys). None in a committable file |

## Threat-model verification (plan §5)

| # | Status | Evidence |
|---|---|---|
| S1 | OK | `tokens.ts` uses `randomBytes(16)`. `share_links.token_hash` stores only the SHA-256. `loadSharedGrade` rate-limits before parsing and returns one `not_found` |
| S2 | OK (see INFO-3) | `randomBytes(32)`, stored as a hash. One atomic UPDATE in `report-request.ts:61-87` enforces 24 h pending and 5 downloads |
| I1 | OK | `SharedGradeSchema` holds enums and the LDH host only. The email template has no host. There is no listing route |
| I2 | OK | Tokens travel only in the fragment (`urls.ts`). `no-referrer` is set on `/g`, `/report` and `/unsubscribe` (`next.config.ts`). The logger denylist covers `token`, `email` and `url` |
| T1 | OK | `EmailSchema` allows printable ASCII only, then lowercases and runs `z.email()`. `buildEmail` re-validates `to` and pins `confirmUrl` to a regex |
| D1 | **Partial** | The per-recipient cap can be bypassed (SEC-checker-ui-2). The global cap can be exhausted (SEC-checker-ui-4) |
| T2 | OK | No `dangerouslySetInnerHTML` (grep). Every dynamic `href` is checked against the origin or a regex (`share-button.tsx:30`, `confirm-download.tsx:39`) |
| T3 | OK | `render.ts` uses pdf-lib draw calls only, deletes `/Annots`, writes no object streams, and caps output at 200 KiB |
| T4 | OK | The OG font comes from a local file and is passed explicitly (`share-image.tsx`) |
| T5 | OK | `handlers.ts:89` checks for an exact `Origin`; a missing one gets 403. JSON-only, 2 KiB cap, no cookies |
| T6 | OK | `urls.ts` builds URLs from APP_ORIGIN only. `metadataBase` comes from APP_ORIGIN (`layout.tsx`). There is a spoofed-Host test |
| T7 | OK | The snapshot is parsed on write (`snapshot-store.ts:44`) and on read (`snapshotFromRow`) |
| D2 | OK | Body cap, 3 shares per snapshot, PDF cap, 5 downloads, global ceiling |
| D3 | OK | GET pages are read-only. Confirm happens only on a button-click POST |
| R1 | **Partial** | The DOI evidence does not cover the marketing consent itself (SEC-checker-ui-1) |
| I3 | OK | `log.ts` denylist. The outbox is limited to the loopback opt-in, uses file mode 0600 and dir 0700, and is gitignored |
| E1 | **Partial** | RLS, grants and revokes are correct in `db/roles.sql`. Nothing makes the app actually run as `qr_web` (SEC-checker-ui-5), and the TLS check on `DATABASE_URL` can be bypassed (SEC-checker-ui-3) |

## Findings

### [MEDIUM] Marketing consent is recorded for a mailbox owner who was never shown it (DOI does not cover the consent)
- ID: SEC-checker-ui-1
- Severity: MEDIUM
- Location: `apps/web/src/server/mail/templates.ts:33-66`; `apps/web/src/components/confirm-download.tsx:65`; `apps/web/src/server/checker-ui/report-request.ts:90-100`
- Evidence: `marketingConsent` is whatever the requester POSTs. The confirmation email says only "someone (hopefully you) asked for a QuantumReady TLS report ... To download the PDF, open this link". It even says "we will not email you again". The confirm page says "Click the button to confirm your email address and download your TLS report as a PDF." Neither mentions marketing. Then `confirm()` runs `const leadCreated = row.was_pending && row.marketing_consent; if (leadCreated) await upsertConfirmedLead(...)`. The user learns about the subscription only after the click ("You agreed to receive emails...").
- Impact: Anyone can enter someone else's address with the box ticked. If that person wants the report (or just clicks "Download PDF"), an `email_leads` row with `consent_text_version` and `confirmed_at` is stored as "DOI proof". The data subject never saw or confirmed the marketing wording. The proof therefore fails Art. 7(1) GDPR, and DOI case law (BGH I ZR 164/09 requires the confirmation to relate to the specific consent). This undermines threat R1 and the ADR claim that DOI evidences marketing consent, and it creates leads that are unlawful to email. It is not exploitable in production today (`MAIL_TRANSPORT=disabled`), but the design ships now.
- Reproduce: a temporary Vitest probe using the `handlers.test.ts` `setup()` sends `handleReportRequest(reportBody({email:"victim@example.com", marketingConsent:true}))` and then `handleConfirm({token})` from a different client IP. Output: `PROBE2 email mentions marketing: false confirm 200 lead stored: true`.
- Fix: First add a failing test: "when marketingConsent=true, the confirm email/page shows the versioned marketing text and the lead is created only by an explicit marketing confirmation". Options: (a) add a second fixed-text sentence in the email when consent was requested, plus an explicit, unticked "Also subscribe me" control on the confirm page, sent as `{token, marketing:true}`; or (b) send a separate marketing-DOI confirmation. Also remove "we will not email you again" when consent was requested, and state the 12-month lead retention next to the checkbox. Bump `CONSENT_TEXT_VERSION`.
- Confidence: high

### [LOW] Per-recipient send cap (2 per 7 days) can be bypassed with sub-addressing and the fixed weekly bucket
- ID: SEC-checker-ui-2
- Severity: LOW
- Location: `apps/web/src/server/checker-ui/rate-limit.ts:34-36,44-49,76-78`; `packages/shared/src/checker-ui.ts:48-57`
- Evidence: `recipientKey = HMAC(EMAIL_HMAC_KEY, email)` uses the lowercased address verbatim, so `victim+a@`, `victim+b@` (and Gmail dot variants) are separate recipients. The window is `bucket = Math.floor(t / WEEK)`: a fixed epoch-aligned week (it rolls over Thursday 00:00 UTC), not a 7-day sliding window. That allows 2 sends just before the rollover and 2 just after.
- Impact: The D1 control against "spamming third parties via the gate" is weaker than claimed. One client can send 5 confirm emails per day to the same human mailbox, and N clients can send 5N. The text is fixed, so the harm is nuisance plus sender-reputation damage once a real provider exists.
- Reproduce: in the probe, 5 requests from 5 client IPs to `victim@`, `victim@`, `victim@`, `victim+a@`, `victim+b@example.com` all return 202 and 4 emails are sent (`PROBE1 statuses 202,202,202,202,202 emails sent: 4`). Expected: at most 2.
- Fix: Derive the cap key from a canonical mailbox: strip `+tag` from the local part, and strip dots for known dot-insensitive providers. Store only the canonical address in the HMAC, and keep sending to the address as entered. Use a sliding window, for example a Redis sorted set of send timestamps, or two overlapping buckets. Start with a failing test for `+tag` variants.
- Confidence: high

### [LOW] `DATABASE_URL` production TLS check can be bypassed (`?host=` override, `uselibpqcompat=true&sslmode=require`)
- ID: SEC-checker-ui-3
- Severity: LOW
- Location: `apps/web/src/lib/env.ts` (checker-ui `DATABASE_URL` superRefine block)
- Evidence: the check looks only at `new URL(DATABASE_URL).hostname` and `sslmode`. `pg-connection-string` 2.14.1 copies every query parameter into the config: `if (!config.host) config.host = hostname`. With `uselibpqcompat=true`, `sslmode=require` sets `rejectUnauthorized=false`. A probe with `parseEnv({NODE_ENV:"production", ...})` printed:
  `accepted | host: db.remote.example.eu | ssl: undefined | postgres://qr_web:pw@127.0.0.1:5432/qr?host=db.remote.example.eu`
  `accepted | host: db.remote.example.eu | ssl: {"rejectUnauthorized":false} | postgres://...@db.remote.example.eu:5432/qr?sslmode=require&uselibpqcompat=true`
- Impact: A misconfigured (or copy-pasted Supabase-pooler) URL passes validation, and the app then sends the DB password and personal data (emails) in plaintext, or over unauthenticated TLS. This weakens the "TLS required off-loopback" acceptance criterion. It needs operator error, hence LOW.
- Fix: In production, reject any `host`/`hostaddr`/`port`/`ssl`/`uselibpqcompat` query parameter. Check the hostname that `pg-connection-string.parse()` returns, not the URL's. Require `sslmode=verify-full` (with `sslrootcert` for Supabase's private CA) for non-loopback hosts. Add unit cases for both URLs above.
- Confidence: high

### [LOW] Global email ceiling (300/day) can be exhausted by one actor with an IPv6 prefix, disabling the gate for everyone
- ID: SEC-checker-ui-4
- Severity: LOW
- Location: `apps/web/src/server/checker-ui/handlers.ts:144-151`; `rate-limit.ts:52-57,81-85`; `tls-check/client-ip.ts:60-69`
- Evidence: each client is one IPv4 /32 or one IPv6 /64 (`clientIdentity`), with `reportsPerDay: 5`. 60 /64s exhaust `emailsPerDayGlobal: 300`, and a single /56 holds 256 /64s. The recipient slot is also consumed before the global check (`recipientSend` runs before `globalSend`), so requests rejected with 503 still burn the victim's per-recipient budget.
- Impact: Until 00:00 UTC, every legitimate report request gets 503 `busy`. The attacker also chooses who receives the 300 emails. Exposure is deferred: production currently runs `disabled`.
- Fix: Add an aggregate per-/48 (IPv6) and per-/24 (IPv4) daily cap for report requests. Check `globalSend` before `recipientSend`. Consider a proof-of-work or CAPTCHA once the real provider lands (the email-provider feature). Add a test that a 503 does not consume the recipient budget.
- Confidence: medium

### [LOW] Nothing ensures the web app connects as `qr_web`; e2e runs as the table owner, so RLS and grants are never exercised by the app
- ID: SEC-checker-ui-5
- Severity: LOW
- Location: `db/roles.sql:3-4` (roles are `NOLOGIN`); `.github/workflows/ci.yml` (e2e `DATABASE_URL: postgres://qr_e2e@...`, where `qr_e2e` is `POSTGRES_USER` and owns the tables); `apps/web/src/server/checker-ui/deps.ts`
- Evidence: the e2e app and the migration use the same owner role. Table owners bypass RLS (no `FORCE ROW LEVEL SECURITY`). There is no startup check that `current_user` is `qr_web`, and no e2e that runs the app as `qr_web`. `roles.int.test.ts` tests the roles with `SET ROLE` only.
- Impact: A production deploy that reuses the Supabase `postgres`/owner URL (the path of least resistance, since `qr_web` cannot log in out of the box) silently loses the least-privilege boundary claimed under E1. For example, the web app could DELETE or alter any table. A query that only works as owner would also go unnoticed in CI.
- Fix: In production, have `getCheckerUiDeps()` run `SELECT current_user, pg_has_role(...)` once and refuse to serve if the role owns the tables or has BYPASSRLS. Run the e2e web server as a `qr_web` login (`ALTER ROLE qr_web LOGIN` in global-setup, test only). Consider `ALTER TABLE ... FORCE ROW LEVEL SECURITY`.
- Confidence: medium

### [LOW] Unsubscribe link is shown once; consent text promises "the link in every email"
- ID: SEC-checker-ui-6
- Severity: LOW
- Location: `apps/web/src/lib/consent-copy.ts` (`marketing`); `apps/web/src/components/confirm-download.tsx:77-83`; plan change request 4
- Evidence: the unsubscribe URL exists only in the `X-QR-Unsubscribe-Url` response of the first confirming POST, and only its hash is stored. No email carries it. The checkbox wording says "I can withdraw at any time via the link in every email." A later consent rotates the token, which silently invalidates the old link.
- Impact: A user who closes the tab has no self-service way to withdraw (Art. 7(3): withdrawal must be as easy as giving consent). The consent text is inaccurate for the current version, which weakens the R1 evidence.
- Fix: Either adjust the wording for this version (withdraw via the link shown after confirming, or by emailing a stated address), or add a "manage my email" flow that emails a fresh fixed-text unsubscribe link (DOI-style) to the address. Add a test that the consent copy matches the delivered mechanism.
- Confidence: medium

### [INFO] Semgrep DoD gate does not cover this feature until it is committed
- ID: SEC-checker-ui-7
- Severity: INFO
- Location: `scripts/semgrep.sh`; build log gate 4
- Evidence: semgrep's default git-aware mode skips untracked files. My `--no-git-ignore` run covered them (0 findings). `roles.int.test.ts` failed to parse, so semgrep did not analyse it.
- Fix: Have `scripts/semgrep.sh` scan `git ls-files --cached --others --exclude-standard`, as `dod:committable` does.
- Confidence: high

### [INFO] `pdf-lib` 1.17.1 is unmaintained (last release 2021)
- ID: SEC-checker-ui-8
- Severity: INFO
- Location: `apps/web/package.json`
- Evidence: no advisories (`npm audit` is clean). Usage is write-only with fixed inputs (no parsing of untrusted PDFs), which limits the risk.
- Fix: Record the maintenance risk in ADR 0003 and keep pdf-lib away from parsing untrusted PDFs.
- Confidence: high

### [INFO] Supabase default privileges: future tables and `service_role`
- ID: SEC-checker-ui-9
- Severity: INFO
- Location: `db/roles.sql:26-40`
- Evidence: the REVOKE lists the five current tables by name. Supabase's `ALTER DEFAULT PRIVILEGES ... GRANT ALL ON TABLES TO anon, authenticated, service_role` stays in place, so any table a future migration adds is exposed via PostgREST until someone remembers to add it here. `schema_migrations` has no RLS (its grants are revoked, so this is acceptable).
- Fix: Add `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated` (guarded by role existence). Add a migration lint that every `CREATE TABLE` has `ENABLE ROW LEVEL SECURITY`.
- Confidence: medium

### [INFO] Confirmed download tokens stay valid 7 days (plan S2 says "24 h validity")
- ID: SEC-checker-ui-10
- Severity: INFO
- Location: `apps/web/src/server/checker-ui/report-request.ts:67-68`
- Evidence: `(r.status = 'confirmed' AND r.confirmed_at > now - 7 days)`. The 5-download cap still bounds use. This deviates from the threat-model text, not from the retention table.
- Fix: Align plan S2 and ADR 0003 with the implemented behaviour, or shorten the post-confirmation window.
- Confidence: high

## Severity count
CRITICAL 0 · HIGH 0 · MEDIUM 1 · LOW 5 · INFO 4
