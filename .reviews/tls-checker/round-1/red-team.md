# tls-checker round 1: red-team

Date: 2026-12-14. Branch `feat/tls-checker` (uncommitted working tree). Agent: red-team.
Scope: own code and a throwaway local stack only (loopback). No traffic was sent to third-party
hosts: the Go PoCs use a hand-written DNS stub on 127.0.0.1 and a recording dialer; the live PoC
submits only invalid hosts (rejected before DNS) and the `*.e2e-fixture.eu` hosts that the
`qr_e2e` worker maps to loopback TLS servers. No application code was changed.

## PoC layout and how to run

Convention: every PoC asserts the **secure** behaviour, so a **failing test means the attack worked**.

| Path | What | Run |
| --- | --- | --- |
| `red-team-poc/go/netguard_redteam_test.go` | SSRF via real pure-Go resolver + DNS stub (private/metadata/mapped/NAT64/6to4/Teredo/CNAME/mixed answers, TTL-0 rebinding), IP-literal encodings, Dial/Control | `red-team-poc/go/run-go-poc.sh` (uses `go test -overlay`, nothing copied into `workers/`) |
| `red-team-poc/go/server_redteam_test.go` | Worker auth bypass attempts against `server.NewWorker`; slot starvation | same |
| `red-team-poc/go/checker_redteam_test.go` | Trickle (slowloris) target, 635-cert chain bomb under the 256 KiB cap | same |
| `red-team-poc/web/redteam.test.ts` | Rate-limit lockout/bypass, per-target cap, dedupe capability leak, host-encoding/IDN corpus, checkId probing | `red-team-poc/web/run-web-poc.sh` |
| `red-team-poc/live/live-poc.mjs` + `run-live.sh` | Live attacks on a local production build (`next start`, consumer, `qr_e2e` worker, Redis DB 14) | `red-team-poc/live/run-live.sh` |

Captured outputs: `red-team-poc/go/go-poc-output.txt`, `red-team-poc/web/web-poc-output.txt`,
`red-team-poc/live/live-poc-output.txt`.

Results: Go 1 failing of 11 (RED-tls-checker-5); web 6 failing of 52 (RED-1 to RED-4);
live 3 of 7 attacks worked (L1 = RED-1, L2 = RED-6, L4 = RED-4).

---

### [HIGH] Default `TRUSTED_PROXY_HOPS=0` lets one anonymous client rate-limit every visitor (10/min, then the whole UTC day)
- ID: RED-tls-checker-1
- Severity: HIGH
- Location: apps/web/src/lib/env.ts:31 (`TRUSTED_PROXY_HOPS ... .default(0)`, not in the production-required list at :43); apps/web/src/server/tls-check/client-ip.ts:10 (`if (trustedHops <= 0) return null`); apps/web/src/server/tls-check/rate-limit.ts:24 (`ip ?? "unknown"`); apps/web/src/server/tls-check/handlers.ts:61-67 (limit before parse)
- Evidence: live, local production build with the default `TRUSTED_PROXY_HOPS=0`:
  `ATTACK WORKED L1 hops=0 global lockout: attacker 10x invalid host -> [400,400,400,400,400,400,400,400,400,400]; unrelated visitor -> 429 {"error":"rate_limited","retryAfterSeconds":20}`.
  Unit: `RT-12 ... 50 junk requests from an attacker must not block a different visitor` -> `expected 429 to be 202` (50 requests spread over 50 minutes exhaust the shared day bucket; every visitor then gets 429 until UTC midnight).
- Impact: with the shipped default every client maps to the single `"unknown"` bucket. Anyone with curl (setting `Origin` is trivial outside a browser) sends 10 requests per minute, or 50 requests once per day, with an invalid host (`{"host":"localhost"}`: no job, no DNS, no log beyond `invalid_host`) and module 1 answers 429 to every user for the rest of the UTC day. Cost to the attacker: 50 HTTP requests per day. The production env check (env.ts:42-45) requires `REDIS_URL`, `TLS_WORKER_TOKEN`, etc. but not `TRUSTED_PROXY_HOPS`, so a deployment that forgets it starts cleanly in this state. ADR 0002 §4 calls this "fails limited, not open", but for a public free tool "limited for everyone" amounts to a total denial of service.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-12, both cases fail); `red-team-poc/live/run-live.sh` (L1).
- Fix: failing test first (RT-12). (a) In `EnvSchema.superRefine`, require `TRUSTED_PROXY_HOPS >= 1` in production (or an explicit `TRUSTED_PROXY_HOPS=0` plus a separate opt-in such as `RATE_LIMIT_ALLOW_SHARED_BUCKET=1` that should not be used in a real deployment). (b) Do not apply per-client limits to the `unknown` bucket. Give it its own much higher global ceiling (for example 300/min), and rely on the queue cap and the per-host cap. Then a missing IP degrades protection without letting one person lock out everyone.
- Confidence: high

### [MEDIUM] Per-client limit is keyed on the full IPv6 address: one /64 gets unlimited checks and can fill the global queue
- ID: RED-tls-checker-2
- Severity: MEDIUM
- Location: apps/web/src/server/tls-check/rate-limit.ts:21-25 (`clientKey` HMACs the raw address string); apps/web/src/server/tls-check/client-ip.ts:17
- Evidence: unit `RT-13 one /64 must not get more than the per-client budget` -> `checks accepted from a single /64 within one minute: expected 60 to be less than or equal to 10`; root cause `clientKey(2001:db8:1:2::1) !== clientKey(2001:db8:1:2::2)`.
- Impact: a single host with an ordinary /64 (every IPv6 ISP and cloud VM) can set any of 2^64 source addresses, so it gets unlimited per-client budget even when `TRUSTED_PROXY_HOPS` is set correctly. Combined with RED-tls-checker-3 (wildcard DNS gives distinct hostnames, so the per-host cap and dedupe never trigger), one attacker can enqueue at the API rate. The worker drains about 48 checks/min (8 slots; a tarpit target holds a slot for about 5 s, proven by the PoC `TestRedTeam_TrickleServerBoundedByHandshakeDeadline: released after 5.003s`). So the 500-job cap (`MAX_QUEUE_DEPTH`) fills in seconds and every legitimate user gets `503 busy` for as long as the attack lasts. It also removes the per-client part of the D1 "using us to hammer a third party" control.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-13).
- Fix: normalise before keying. For IPv6 use the /64 prefix (`netip`-style masking, e.g. `ipaddr.js` or a small helper) and for IPv4 the /32. Also consider a /48 secondary bucket with a higher limit. Add the RT-13 test to `rate-limit.test.ts`.
- Confidence: high

### [LOW] Per-target cap and dedupe are keyed on the hostname, so one target IP can be hit without limit through distinct names
- ID: RED-tls-checker-3
- Severity: LOW
- Location: apps/web/src/server/tls-check/rate-limit.ts:46-48 (`tlscheck:rl:h:${host}`); apps/web/src/server/tls-check/store.ts:60 (`tlscheck:host:${host}`)
- Evidence: unit `RT-14 one victim server must not receive more than 12 checks/hour via distinct names` -> `expected 40 to be less than or equal to 12` (40 clients, `n1..n40.wildcard-to-victim.eu`, all queued).
- Impact: plan §5.7 describes the per-target limit as "anti-amplification ... across all users". An attacker who controls wildcard DNS pointing at a victim IP (or uses a victim's own wildcard subdomains) sends unlimited handshakes to that IP, capped only by the per-client limits, which RED-tls-checker-2 removes for IPv6. Amplification stays 1:1 (one handshake per request), which keeps this LOW.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT-14).
- Fix: also count per resolved target. The worker knows the pinned address: have the consumer (or the worker) keep a per-`/24` or per-`/64` hourly counter and return a `rate_limited`-style error code when it is exceeded. Alternatively, key the web-side cap on the registrable domain (PSL eTLD+1) in addition to the full host.
- Confidence: medium

### [LOW] Dedupe gives one visitor's checkId (the only capability) to anyone who names the same host, and acts as a "was X checked recently" oracle
- ID: RED-tls-checker-4
- Severity: LOW
- Location: apps/web/src/server/tls-check/handlers.ts:84-88 and :95-96 (`return reply(202, { checkId: recent ... })`)
- Evidence: live L4: `A=202 61ed3039-...-7834aa818f05  B=202 61ed3039-...-7834aa818f05; B reads A's result: completed grade=B startedAt=2026-12-14T16:45:40.922Z`. Unit RT-15 fails the same way (`B got A's checkId (startedAt leaked ...)`). The input `CLASSICAL.e2e-fixture.eu.` normalises to the same key.
- Impact: plan §6/I2 says "the checkId (UUIDv4) is the only capability", but any second client can obtain it by guessing the host. Each check covers a public endpoint, so the result data is low-sensitivity. However, the plan itself treats the host as possible personal data (`jane-doe.de`). B learns that someone checked that host in the last 5 minutes and exactly when (`startedAt`), with no rate limit on the oracle beyond the normal per-client limit (a dedupe hit is not counted against the host cap).
- Reproduce: `red-team-poc/live/run-live.sh` (L4); `red-team-poc/web/run-web-poc.sh` (RT-15).
- Fix: keep the dedupe (it is the anti-amplification control) but mint a fresh checkId per requester. Store `{checkId -> sharedResultId}` or copy the result to the new id when the shared check finishes, and set `startedAt` to the requester's own time. Alternatively, accept and document that results are host-addressable and drop "only capability" from the plan.
- Confidence: high

### [LOW] SIIT "IPv4-translated" IPv6 (`::ffff:0:0:0/96`, RFC 2765) is classed public, including embedded loopback and metadata
- ID: RED-tls-checker-5
- Severity: LOW
- Location: workers/tls/internal/netguard/netguard.go:52-60 (`defaultDeny`) and :91-106 (`isPublic`)
- Evidence: `TestRedTeam_EmbeddedIPv4FormsDenied`: `FINDING: ::ffff:0:7f00:1 (embeds a private IPv4) is classed public`, `FINDING: ::ffff:0:a9fe:a9fe (embeds a private IPv4) is classed public`. `Unmap()` handles only `::ffff:0:0/96`, and Go treats `::ffff:0:x:y` as global unicast.
- Impact: an AAAA record of `::ffff:0:a9fe:a9fe` passes the guard and the worker dials it. It reaches 169.254.169.254 only if a stateless SIIT/NAT64 translator on the egress path handles that prefix (rare, but the same reasoning is why `64:ff9b::/96` and `::/96` are already denied). Defence in depth only; the egress firewall (layer 2) should also block it.
- Reproduce: `red-team-poc/go/run-go-poc.sh` (`TestRedTeam_EmbeddedIPv4FormsDenied`).
- Fix: add `::ffff:0:0:0/96` to `defaultDeny` with first/last-address tests. Consider switching to an allowlist for IPv6 (only `2000::/3` minus the existing denies), which removes this class of oddities.
- Confidence: high

### [LOW] With `TRUSTED_PROXY_HOPS>=1` and Next.js reachable directly, X-Forwarded-For is fully attacker-chosen
- ID: RED-tls-checker-6
- Severity: LOW
- Location: apps/web/src/server/tls-check/client-ip.ts:12-18; apps/web/playwright.config.ts:20 (e2e runs exactly this configuration)
- Evidence: live L2 (hops=1, no proxy in front): `25 requests with rotating spoofed XFF: 25 not rate-limited; without XFF the 11th -> 429 (Next does not add the socket IP)`. Next only fills `x-forwarded-for` when it is absent, so a client-supplied header is the "rightmost" entry.
- Impact: if the app is reachable without the proxy (a misrouted port, health-check path, second ingress, or a proxy that forwards instead of appending), per-client limits are bypassed entirely. The behaviour is correct for a correctly appending proxy (RT-16 passes), so this is a deployment hazard, not a code bug. Severity LOW.
- Reproduce: `red-team-poc/live/run-live.sh` (L2).
- Fix: document in README "the app port must not be reachable except through the N trusted proxies". Optionally accept XFF only when a shared secret header set by the proxy is present (`X-QR-Proxy-Auth`), and fall back to the RED-tls-checker-1 global bucket otherwise.
- Confidence: high

### [INFO] Worker waits for a free slot with no server-side deadline
- ID: RED-tls-checker-7
- Severity: INFO
- Location: workers/tls/internal/server/server.go:142-148
- Evidence: `TestRedTeam_WorkerSlotsQueueWithoutDeadline`: `9th request held for 1.503s until the caller gave up (no server-side 503)`.
- Impact: none externally, because only the authenticated consumer (concurrency 8 = slots 8, 12 s timeout) reaches the worker. If concurrency is ever raised above `MaxConcurrent`, requests silently queue inside the worker until the consumer times out, and results become `timeout` instead of a clear `busy`.
- Reproduce: `red-team-poc/go/run-go-poc.sh`.
- Fix: optional. Use `select` with a short `time.After` (for example 1 s) and return 503 `busy`, which the consumer maps to `internal`.
- Confidence: high

### [INFO] Attacks attempted that did NOT reproduce (controls held)
- ID: RED-tls-checker-8
- Severity: INFO
- Location: workers/tls/internal/netguard, workers/tls/internal/server, workers/tls/internal/checker, packages/shared/src/tls-check.ts, apps/web
- Evidence (all PoCs pass):
  - SSRF through the real pure-Go resolver and a local DNS stub: A/AAAA to 127.0.0.1, ::1, 169.254.169.254, 169.254.170.2 (ECS), 100.100.100.200 (Alibaba), 192.0.0.192 (Oracle), 10/8, 0.0.0.0, 255.255.255.255, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::127.0.0.1`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo, `fd00:ec2::254`, fe80::/10, fec0::/10, ff02::1. Also CNAME to a private A, mixed public+private and mixed v4/v6 answers, and `x.127.0.0.1.poc-attacker.eu`. All give `ErrForbiddenAddress`, and the recording dialer was never reached (`TestRedTeam_DNSAnswersToInternalTargetsNeverDialed`).
  - TTL-0 rebinding (public, then 127.0.0.1): exactly 1 A query per check, only `1.1.1.1:443` dialed; the next check fails closed (`TestRedTeam_DNSRebindingTTL0`).
  - IP-literal encodings and reserved names (`127.1`, `2130706433`, `0x7f000001`, `0x7f.1`, octal, `[::1]`, `::ffff:127.0.0.1`, trailing dots, `localhost.`, `foo.localhost`, `*.internal`, `:port`, `/path`, `a@b`) never reach DNS in Go (`TestRedTeam_HostEncodingsNeverQueried`). The TS `normalizeHost` corpus of 43 inputs (full-width digits and letters, ideographic dots, soft hyphen, ZWSP/ZWJ, enclosed digits, percent-encoding, `#`, `\`, newline, `ß`, `İ`) never yields a non-LDH, numeric-TLD or reserved-TLD host (RT-17). Over HTTP, 15 encodings all return `400 invalid_host` (L5).
  - `0x7f.0x0.0x0.0x1` passes Go `ValidateHost` (the TLD `0x1` is not all digits) but is queried as a DNS name, not parsed as an IP (`TestRedTeam_HexDottedNameIsNotAnIPLiteralInGo`). The web tier rejects it anyway (the WHATWG parser turns it into 127.0.0.1, then the numeric-TLD rule applies).
  - Dial/Control given private, mapped, NAT64 or non-443 targets directly, zoned addresses or names: all refused.
  - Worker without token, empty bearer, wrong scheme, case-changed or truncated token, double space: 401, resolver never called; with a valid token a loopback answer returns `no_public_address`. Live: `POST /v1/check -> [401,401,401]`.
  - Slowloris/trickle target: released at 5.003 s (`timeout`). Chain bomb of 635 certs under the 256 KiB cap: 14-22 ms. The existing oversized-chain test covers the cap itself.
  - Body tricks (duplicate `host` key, `__proto__`, array, `text/plain`, 5 KB host): all 400 (L6). checkId path probing (`../../x`, `*`, nil UUID): 404 (RT-18).
  - UI/report injection (X1): the result component renders only enums, booleans, numbers, ISO dates and the LDH-normalised host via React text nodes. There is no `dangerouslySetInnerHTML` in `apps/web/src`, and the result page sends a nonce CSP with `'strict-dynamic'`, `frame-ancestors 'none'`, `X-Robots-Tag: noindex` and `Cache-Control: no-store` (L7).
  - `qr_e2e` seam in production: `workers/tls/check-no-e2e.sh` -> `OK: production tlsworker has no qr_e2e code`. The Go PoCs ran without the tag, so `testSeam` is nil. The only e2e flag in the web production bundle is `QR_E2E_ALLOW_HTTP_LOOPBACK`, which relaxes only the https requirement for a loopback `NEXT_PUBLIC_APP_URL` and does not affect SSRF controls.
  - Hosts-file check (`TestRedTeam_ResolverConsultsHostsFile`): `NewDNSResolver` pointed at a dead loopback port did not answer `localhost.` from `/etc/hosts` on this platform.
- Impact: none; recorded so the judge and later rounds do not repeat them.
- Reproduce: the run scripts above.
- Fix: none. Consider moving the DNS-stub tests (`rtStartDNS`) into `netguard_test.go`, because they exercise the real resolver path, which the existing fake-resolver tests do not.
- Confidence: high

## Count by severity

CRITICAL 0, HIGH 1, MEDIUM 1, LOW 4, INFO 2.
