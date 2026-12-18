# checker-ui round 1: red-team

Date: 2026-12-17. Branch `feat/checker-ui` (uncommitted working tree). Agent: red-team.
Scope: own code and a throwaway loopback stack only. No traffic went to any third-party host. Every
recipient address is on reserved fixture domains (`*@corp-fixture.eu`, `*@attacker-fixture.eu`), and
the outbox transport writes files only. No application code was changed.
No security-auditor report existed for this round when this was written, so the cross-check covered
only the plan's threat model (§5).

## PoC layout and how to run

Convention (same as tls-checker): every PoC asserts the **secure** behaviour, so a **failing test means
the attack worked**. The PoCs live under `.reviews/` (as in earlier rounds), not in `tests/security/`. That
keeps failing tests out of `npm test` and `dod:committable`. The builder should move each one into the
app suite as the failing test that comes before its fix.

| Path | What | Run |
| --- | --- | --- |
| `red-team-poc/web/redteam.test.ts` | Handler-level attacks with the real handlers, limiter, mail templates, PDF and OG renderers (memory stores/KV) | `red-team-poc/web/run-web-poc.sh` |
| `red-team-poc/live/live-poc.mjs` + `run-live.sh` | Live attacks on the existing production build (`next start`, loopback :3301 with outbox, :3302 with Postgres unreachable), Redis DB 13, scratch database `qr_rt_cui` (dropped after the run) | `red-team-poc/live/run-live.sh` |

Captured outputs: `red-team-poc/web/web-poc-output.txt` (7 failing of 46) and
`red-team-poc/live/live-poc-output.txt` (3 of 9 live attacks worked: L1, L2, L8).
Live-stack note: no proxy runs in front of `next start`, so `X-Forwarded-For` (hops=1) stands in for
distinct client IPs. A real attacker needs real distinct addresses, which one IPv6 /56 provides (RT-5).

---

### [MEDIUM] A third party can sign anyone up for marketing; the victim's "Download PDF" click becomes the DOI proof
- ID: RED-checker-ui-1
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/handlers.ts:161 (`marketingConsent: body.marketingConsent`, taken from the anonymous request); apps/web/src/server/mail/templates.ts:35-68 (one fixed text for both cases, no mention of marketing); apps/web/src/components/confirm-download.tsx:65 (the page says only "confirm your email address and download your TLS report"); apps/web/src/server/checker-ui/report-request.ts:90-92 (lead upserted on the first confirm when `marketing_consent`)
- Evidence: live L2: `request 202; email mentions marketing: false; confirm 200 application/pdf; X-QR-Unsubscribe-Url set: true; email_leads rows: [{"consent_text_version":"2026-12-v1","consented_at":"2026-12-17T17:35:00.261Z","confirmed_at":"2026-12-17T17:35:00.271Z"}]`. Unit RT-4: `lead stored with DOI 'proof' for a consent the victim never saw: expected true to be false`.
- Impact: anyone can POST `{email: victim, marketingConsent: true}`. The victim gets the fixed DOI email, which says only that a TLS report was requested. They open the link and click "Download PDF", the only action the email asks for. That click writes an `email_leads` row with `consent_text_version`, `consented_at` and `confirmed_at`: what the plan (R1, §3, BGH I ZR 164/09) treats as proof of consent. The victim is told about the subscription only after the click. So the stored DOI record does not show that the mailbox owner agreed to marketing; it shows only that they downloaded a PDF. When the follow-up marketing feature ships, those emails would rest on consent the business cannot prove (Art. 7(1) GDPR, §7(2) UWG). This also defeats the purpose of DOI as a control against third-party sign-ups. No marketing email exists yet, so this is MEDIUM, not HIGH.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-4); `red-team-poc/live/run-live.sh` (L2).
- Fix: failing test first (RT-4). Make the confirmation step state the consent and require a separate act for it. (a) Add a second **fixed** template `report_confirm_marketing` (still no user text). It says "you also asked to receive emails about post-quantum readiness (about monthly)" and that ignoring the email means no subscription. (b) On `/report/confirm`, show that sentence plus a separate "Yes, subscribe me" control, unticked by default. Create the lead only when the confirm POST carries `{subscribe: true}` and the request row has `marketing_consent = true`. Store which confirmation text version was shown.
- Confidence: high

### [MEDIUM] Per-recipient cap (2 sends / 7 days) is bypassed with sub-addressing: one mailbox gets unbounded confirmation emails
- ID: RED-checker-ui-2
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/rate-limit.ts:34-36 (`recipientKey` HMACs the full lowercased address); apps/web/src/server/checker-ui/handlers.ts:143-147
- Evidence: live L1: `2 clients x 5 requests -> statuses [202 x10]; emails delivered to mailbox victim@corp-fixture.eu: 10 (cap is 2/7 days)`. Unit RT-1: `emails delivered to victim@corp-fixture.eu: expected 15 to be less than or equal to 2` (3 client IPs x 5/day, `victim+N@`).
- Impact: D1 claims at most 2 emails per recipient per 7 days. Gmail, Outlook/M365, Fastmail, Proton and most corporate Exchange/Postfix setups deliver `victim+anything@domain` to `victim@domain`, so every `+tag` is a fresh cap. The only remaining limit is 5/day per client identity (one IPv6 /64), and one /56 holds 256 of those. The global 300/day ceiling is the real ceiling. One actor can therefore send up to 300 QuantumReady emails a day into one inbox. The text is fixed, so this is harassment and sender-reputation damage (spam complaints and blocklisting of the sending domain once a real provider is wired), not content relay. Prod runs `MAIL_TRANSPORT=disabled` today, so the impact starts with the `email-provider` feature.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-1); `red-team-poc/live/run-live.sh` (L1).
- Fix: failing test first (RT-1). Normalise before computing the recipient HMAC: drop `+tag` from the local part (and `-tag` for providers known to use it), and for `gmail.com`/`googlemail.com` remove dots and map to one domain. Keep the unnormalised address for delivery. Also add a per-recipient-domain cap (for example 20/day) so tags the normaliser misses are still bounded.
- Confidence: high

### [MEDIUM] The global 300/day email ceiling can be exhausted by one actor, switching the PDF gate off for every user until UTC midnight
- ID: RED-checker-ui-3
- Severity: MEDIUM
- Location: apps/web/src/server/checker-ui/rate-limit.ts:81-85 (`globalSend`), :52-57 (per-client buckets keyed on a /64); apps/web/src/server/checker-ui/handlers.ts:148-151 (503 `busy`)
- Evidence: unit RT-5: 256 /64 identities inside one `2001:db8:0::/56`, 5 requests each to throwaway `@attacker-fixture.eu` addresses. Then `legitimate user after one actor's flood: expected 503 to be 202`. Only 60 identities (300 / 5) are needed.
- Impact: the D2 global ceiling is meant to protect the mail budget, but nothing stops one party from spending all of it. Any customer with an ordinary IPv6 /56 or /48 (home ISPs, any cloud VM with a routed prefix), or 60 IPv4 addresses, sends 300 requests to addresses it controls or to random addresses on the fixture-like domains it owns. Every visitor then gets `503 busy` from the report gate for the rest of the UTC day. That is the lead-generation path of module 1. Repeating it daily costs the attacker 300 HTTP requests. In combination with RED-checker-ui-2 the attacker can spend the 300 on one victim's inbox at the same time.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-5).
- Fix: failing test first (RT-5). (a) Add a coarser per-client bucket (IPv6 /48, IPv4 /24) with a small daily limit (for example 15) next to the /64 bucket. (b) Count unconfirmed sends separately. Once unconfirmed sends today pass a threshold (for example 150), new requests from clients that have no confirmed request return 503. Confirmations do not count against the ceiling, so real users who confirm keep the gate open. (c) Alert the operator when the global counter passes 50%. A CAPTCHA (out of scope now) is the long-term answer and should be in ADR 0003's follow-ups.
- Confidence: high

### [LOW] Rate-limit windows are fixed calendar buckets: 4 emails to one address within 2 minutes (and 10/client across midnight)
- ID: RED-checker-ui-4
- Severity: LOW
- Location: apps/web/src/server/checker-ui/rate-limit.ts:44-50 (`bucket = Math.floor(t / windowMs)`), used by `recipientSend` (7-day bucket aligned to the Unix epoch, a Thursday 00:00 UTC) and `report` (UTC day)
- Evidence: unit RT-2: 2 requests one minute before the 7-day bucket boundary, 2 one minute after -> `emails within 2 minutes: expected 4 to be less than or equal to 2`.
- Impact: the "2 per recipient per 7 days" and "5 per client per day" limits are really "2 per epoch-aligned week" and "5 per UTC day". The boundaries are public, so an attacker can double each limit with no effort. On its own this is low impact. It multiplies RED-checker-ui-2/3.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-2).
- Fix: for the recipient cap, use a key whose TTL starts at the first send (`INCR` + `EXPIRE NX` on `report:rcpt:{hmac}` without a bucket suffix) or a sliding window (sorted set of send times, `ZREMRANGEBYSCORE` older than 7 days). Do the same for the per-client daily limit, or accept and document it in ADR 0003.
- Confidence: high

### [LOW] Recipient-cap griefing: a stranger can silently block a named person from receiving the report for 7 days
- ID: RED-checker-ui-5
- Severity: LOW
- Location: apps/web/src/server/checker-ui/handlers.ts:143-147 (silent drop answers 202); apps/web/src/server/checker-ui/rate-limit.ts:76-78
- Evidence: unit RT-3: 2 requests for `ciso@corp-fixture.eu` from attacker IP 198.51.100.66, then the owner's own request from 203.0.113.10 -> `202` but `emails to the real owner: expected +0 to be 1`.
- Impact: the cap counts sends to an address no matter who asks. Two anonymous requests, which the attacker never has to confirm, use up a target's quota for up to 7 days. The real owner sees "Check your inbox" and never gets an email, with no way to tell why. This is a cheap, targeted denial of the lead funnel (for example against a competitor's or prospect's security team), and support cannot diagnose it because the drop is silent by design.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-3).
- Fix: count only **unconfirmed** sends toward the 2-per-7-days cap. Once a request for that address is confirmed, reset or raise the cap: the owner has proven control of the mailbox. Alternatively key the strict cap on (recipient, client) with a looser recipient-only cap (for example 5/7 days). Also change the success copy to "If you do not receive it within a few minutes, you may already have requested it recently."
- Confidence: high

### [LOW] The "no oracle" property of the silent recipient cap does not hold (status code under the global cap, and timing)
- ID: RED-checker-ui-6
- Severity: LOW
- Location: apps/web/src/server/checker-ui/handlers.ts:143-151 (recipient check runs, and returns 202, before the global check returns 503; the capped path skips the DB insert and mail write)
- Evidence: unit RT-6: after the global ceiling is spent, a recipient with 2 sends this week -> `202`, a fresh recipient -> `503` (`capped recipient: expected 202 to be 503`). Live L8 (loopback): `median capped 1.8 ms vs fresh 3.3 ms; distributions fully separated: true` (15 samples each).
- Impact: the plan says the per-recipient drop gives "no oracle". In practice, once the global ceiling is spent (RED-checker-ui-3), a 202 means "this address was sent at least 2 QuantumReady emails this week", i.e. someone there is evaluating QuantumReady. That is a small confidentiality leak about named people. The timing difference gives the same signal, more weakly, at any time. Each probe also uses one of the attacker's 5 daily requests per client and adds one to the target's counter, which limits volume. Over the internet, network jitter will hide much of the timing gap.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-6); `red-team-poc/live/run-live.sh` (L8).
- Fix: check (without incrementing) the global ceiling **before** the recipient cap, so both cases return the same 503. Make the two 202 paths do the same work: enqueue the send (BullMQ) in both cases and let the job drop capped recipients, or do the DB insert in both paths.
- Confidence: medium (status-code oracle: high; timing on a real network: low)

### [LOW] Unsubscribe shares the `confirm` rate-limit bucket, so withdrawing consent can be blocked
- ID: RED-checker-ui-7
- Severity: LOW
- Location: apps/web/src/server/checker-ui/handlers.ts:220 (`deps.limiter.confirm(c.id)` in `handleUnsubscribe`)
- Evidence: unit RT-7: 30 confirm attempts from 203.0.113.50, then `POST /api/v1/leads/unsubscribe` from the same client -> `expected 429 to be 204`.
- Impact: Art. 7(3) GDPR requires withdrawal to be as easy as giving consent. Users behind one office NAT share a client key. A few colleagues downloading reports (5 downloads each), or anyone sending junk confirm POSTs from that NAT, make unsubscribe fail with 429 for the rest of the hour. If a deployment uses `QR_ALLOW_NO_PROXY=1`, every visitor shares the `unidentified` bucket (600/h), and one actor can block unsubscribe for everyone.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-7).
- Fix: give unsubscribe its own bucket with a high ceiling (for example `unsub:client` 60/h, `unidentified` x20). Unsubscribe is idempotent and needs a 256-bit token, so guessing is not a concern.
- Confidence: high

### [INFO] `/g/{token}` answers HTTP 200 for "rate limited" and "unavailable"
- ID: RED-checker-ui-8
- Severity: INFO
- Location: apps/web/src/app/g/[token]/page.tsx:17-27
- Evidence: live L6: after 120 lookups, `"200(rate-limited page)":5`; live L7: `GET :3302/g/AAAA… (Postgres down) -> 200`. The OG route returns 429/503 correctly.
- Impact: no security impact (`no-store` and `noindex` are set). Monitoring and clients cannot tell a throttled or broken share page from a working one, and enumeration tooling gets no `Retry-After`.
- Reproduce: `red-team-poc/live/run-live.sh` (L6, L7).
- Fix: optional. Set the status through a route handler or the `unstable_` status APIs. Otherwise accept it.
- Confidence: high

## Attacks that failed (controls held)

These PoCs pass and should stay as regression tests.

| Attack | Result |
| --- | --- |
| Share-token enumeration (S1) | 120 random tokens -> 120 x 404, then the rate-limited page; OG -> 429; malformed tokens count against the limit; 128-bit space (RT-12, L6) |
| Confirm/unsubscribe token guessing and replay (S2) | Unknown, malformed (`{"$ne":null}`, padded, case-changed) and exhausted tokens all return the identical 404 body; the 6th download returns 404 (RT-13) |
| CSRF / Origin bypass (T5) | Missing, `null`, suffix-domain, trailing-slash, scheme/case/port variants and `localhost` vs `127.0.0.1` -> 403 on all 4 POSTs; simple content types refused (RT-9, L4). A same-origin non-JSON unsubscribe returns 204 by design with no effect |
| Host / X-Forwarded-Host / Forwarded link poisoning (T6) | Share URL, email confirm link, `og:image` (metadataBase) and the trailing-slash redirect (`Location: /g/…`, relative) all use APP_ORIGIN (RT-10, L3) |
| Email header injection (T1) | CRLF, LF, `%0d%0a`, U+2028, U+0085, NUL, TAB, quoted local parts, display names, comma/semicolon lists, `[ip]`, `localhost`, internal TLDs, encoded words -> 400, 0 outbox files (RT-8, L5) |
| XSS / PDF / OG injection through host or cert fields (T2/T3) | A forged snapshot host (`<script>`, PDF operators, newline, RLO) is rejected by `SharedGradeSchema` before any renderer runs. The PDF has no `/JavaScript /JS /URI /Launch /OpenAction /AA /EmbeddedFile /AcroForm /XFA /GoToR /SubmitForm`. Fixed `Content-Disposition`; API CSP `default-src 'none'` (RT-11, L9) |
| Info leaks in error responses | Bad JSON, a 5 KB body and `__proto__` -> `{"error":"invalid_request"}`; Postgres down -> `{"error":"busy"}`; a NUL path, a 5000-char token and path traversal -> plain 404; no stack traces, paths, driver or Zod messages (L7). App log had 0 lines with an email address or token |
