# tls-checker round 1: security-auditor

Date: 2026-12-14. Branch `feat/tls-checker`, uncommitted working tree (git diff + untracked files).
Scope: all changed/new code and config for the free TLS checker (web API + consumer, shared schemas,
Go worker: netguard, checker, server, cmds, e2e seam), CI, env, CSP/headers, docs.

## Tool output

| Tool | Command | Result |
| --- | --- | --- |
| semgrep 1.188.0 | `semgrep --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang --metrics=off .` | 0 findings, 0 errors |
| npm audit | `npm audit --audit-level=moderate` | found 0 vulnerabilities |
| govulncheck | `govulncheck ./...` and `govulncheck -tags qr_e2e ./...` (workers/tls) | No vulnerabilities found (both) |
| gitleaks | `gitleaks detect --no-banner` (git history) | no leaks |
| gitleaks | `gitleaks detect --no-git` (working tree) | 9 `generic-api-key` hits, all in `apps/web/.next/**` (build output: prerender/preview manifests, server chunk). `.next/` is gitignored (`.gitignore:9`) and `.semgrepignore`d; not a repo leak. See SEC-scaffold-7 (never ship a dev `.next/`). |

Suppression check: `nosemgrep` appears only in `workers/tls/internal/checker/helpers_test.go:56,58`.
With `--disable-nosem`, semgrep flags **both** lines (`use-of-weak-rsa-key` fires for 1024 and 2048),
so both suppressions are necessary (ruling in SEC-tls-checker-11).

## Controls verified (no finding)

- **Worker auth** (`internal/server/server.go:88,100-105`): SHA-256 of both sides then
  `subtle.ConstantTimeCompare`; neither length nor content leaks. Token >= 32 chars is enforced in
  `Routes` and in `cmd/tlsworker` `loadConfig` on every address (stricter than plan). Missing/garbled
  `Authorization` -> 401 before any parsing. `/healthz` is unauthenticated and returns a constant.
- **Worker input**: `MaxBytesReader` 1 KiB, `DisallowUnknownFields`, trailing-data check, JSON
  media type, `netguard.ValidateHost` + UUID regex; concurrency semaphore 8; server timeouts set.
- **SSRF core path** (`internal/netguard/netguard.go`): host re-validated in Go; resolver is a pure-Go
  `net.Resolver` whose `Dial` ignores the system nameserver and always targets `TLS_WORKER_DNS`; query
  uses a rooted name (no search domains); 0 or >16 answers fail; **every** answer must pass
  `Unmap()` + `IsGlobalUnicast()` + denylist (mixed public/private fails closed); the first answer is
  pinned to port 443; `Dial` re-checks and `net.Dialer.Control` re-validates the literal socket
  address before `connect()`; no proxy, no second lookup. Zones rejected. Operators can only add
  CIDRs. Tests exist for rebinding (`TestRebindingDialGoesToPinnedAddress`), Control bypass,
  first/last address of every deny prefix, fuzzing. Empirically confirmed denied:
  `::ffff:127.0.0.1`, `::a9fe:a9fe`, `64:ff9b::a9fe:a9fe`, Teredo, 6to4, `fd00:ec2::254`,
  `169.254.169.254`, `100.100.100.200` (Alibaba metadata, inside 100.64/10).
- **Checker DoS bounds** (`internal/checker/checker.go`): 10 s budget, 5 s handshake deadline on the
  raw conn, 256 KiB read cap, single handshake, no application data sent.
- **Web input** (`packages/shared/src/tls-check.ts`, `apps/web/src/server/tls-check/handlers.ts`):
  zod `.strict()` request; JSON content type; streaming 1 KiB cap (declared and actual); WHATWG
  host parser with label-count check (blocks `127.1`, `0x7f.1`, `2130706433`, full-width dots);
  numeric/reserved TLDs rejected; job payload and worker response re-parsed with zod; worker
  response is enum/number/bool/datetime only (`.strict()`), so no attacker-controlled free text
  reaches Redis or the UI. Results are re-validated on read.
- **Redis keys**: only validated LDH hostnames, UUIDs and hex HMACs are interpolated into keys;
  TTLs 24 h / 5 min / <=24 h; rate-limit `INCR` + `EXPIRE NX` in one `MULTI`; BullMQ jobs
  `removeOnComplete/removeOnFail`, `attempts: 1`.
- **CSRF**: exact `Origin` match on POST, missing Origin -> 403 (`handlers.ts:58`).
- **Output encoding**: no `dangerouslySetInnerHTML`/`innerHTML` anywhere in `app/` or `components/`;
  all values rendered as React text; error/reason text comes from fixed maps keyed by enums.
- **CSP/headers**: per-request 128-bit nonce + `'strict-dynamic'`, no `'unsafe-inline'` scripts in
  production (`src/lib/csp.ts`, e2e test at `e2e/tls-check.spec.ts:102`); `frame-ancestors 'none'`,
  `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`; API CSP `default-src 'none'`; HSTS,
  nosniff, XFO DENY, Referrer-Policy `strict-origin-when-cross-origin` (capability URL path is not
  sent cross-origin), COOP; `/check/*` and API replies `no-store` + `noindex`.
- **Secrets**: none in code/fixtures; e2e generates token and HMAC key per run
  (`playwright.config.ts`); env errors print names only; Redis client never logs its URL.
- **Client IP derivation** (`client-ip.ts`): rightmost-N with `isIP` check; client-prepended
  entries ignored. Note Next.js only fills `x-forwarded-for` from the socket when absent
  (`node_modules/next/dist/server/base-server.js:620`, `??=`), so it does not shift the hop index.
- **CI**: new actions pinned by SHA; `persist-credentials: false`; Redis bound to 127.0.0.1;
  `check-no-e2e.sh` runs with a positive control.

---

### [MEDIUM] Production silently defaults to one global rate-limit bucket (TRUSTED_PROXY_HOPS=0)
- ID: SEC-tls-checker-1
- Severity: MEDIUM
- Location: apps/web/src/lib/env.ts:31 and :44; apps/web/src/server/tls-check/client-ip.ts:11; apps/web/src/server/tls-check/rate-limit.ts:24
- Evidence:
  ```ts
  // env.ts:31
  TRUSTED_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),
  // env.ts:44 — production-required list does not include it
  for (const name of ["NEXT_PUBLIC_APP_URL", "REDIS_URL", "TLS_WORKER_TOKEN", "RATE_LIMIT_HMAC_KEY"] as const) {
  // client-ip.ts:11
  if (trustedHops <= 0) return null;
  // rate-limit.ts:24
  return createHmac("sha256", dayKey).update(ip ?? "unknown").digest("hex");
  ```
  A production deploy that omits the variable starts cleanly and every visitor maps to the single
  `"unknown"` client key. ADR 0002 lists this only under "Negative" consequences. Nothing enforces it.
- Impact: one person with `curl` spends the shared 10/min and 50/UTC-day budget. Every other
  visitor then gets 429 until UTC midnight, so the free checker is down all day for the cost of 50 requests.
  The same applies behind a proxy whose XFF entry fails `isIP` (e.g. proxies that append `ip:port`).
- Reproduce: `parseEnv({NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"https://qr.eu", REDIS_URL:"rediss://r:6380", TLS_WORKER_TOKEN:"x".repeat(32), RATE_LIMIT_HMAC_KEY:"y".repeat(32)})` succeeds with `TRUSTED_PROXY_HOPS: 0`.
  Then send 51 POSTs with distinct `x-forwarded-for` values and valid hosts. The 51st and every later request from any client gets 429 with a day-scale `retryAfterSeconds`.
- Fix: add `TRUSTED_PROXY_HOPS` to the production-required list with no default. An explicit `0` stays
  allowed for single-node deploys. Log a startup warning when it is 0 in production. Failing test
  first in `env.test.ts`: "production without TRUSTED_PROXY_HOPS is rejected". Consider also logging
  (rate-limited) when `clientIp` returns null while hops > 0, so a proxy-format mismatch is visible.
- Confidence: high

### [MEDIUM] Per-client limits are keyed on the full IPv6 address, so a /64 gives unlimited buckets
- ID: SEC-tls-checker-2
- Severity: MEDIUM
- Location: apps/web/src/server/tls-check/client-ip.ts:16-17; apps/web/src/server/tls-check/rate-limit.ts:22-25
- Evidence: `clientIp` returns the raw string (`return isIP(candidate) ? candidate : null;`) and
  `clientKey` HMACs it unchanged. `2001:db8:1:2::1` and `2001:db8:1:2::2` produce different keys.
- Impact: ISPs and every cloud VM routinely get a /64 (often a /56 or /48), and the host can source
  from any address in it. An attacker rotates source addresses per request, which removes the per-client
  10/min and 50/day limits. The remaining controls are global: the per-host cap only limits repeats of the
  same name. So one client can (a) fill the 500-job queue, giving every user 503 (DoS), and (b) use
  QuantumReady as a free mass TLS-handshake scanner across arbitrary hostnames from our egress IPs
  (abuse complaints, IP reputation).
- Reproduce: unit test with `trustedProxyHops: 1` and a `MemoryKv`. Send 11 requests with
  `x-forwarded-for: 2001:db8:1:2::<n>` for n = 1..11 and distinct hosts. All 11 return 202, where the
  11th should be 429.
- Fix: normalise before HMAC. IPv4 stays as-is, IPv4-mapped IPv6 unmaps to IPv4, and other IPv6
  is masked to /64. Optionally add a second, looser bucket on /48. Add a test that two addresses in one /64 share a key.
- Confidence: high

### [LOW] Per-target cap and dedupe are keyed on hostname, not on the address actually contacted
- ID: SEC-tls-checker-3
- Severity: LOW
- Location: apps/web/src/server/tls-check/rate-limit.ts:49-51; apps/web/src/server/tls-check/store.ts:54
- Evidence: `checkHost(host)` uses `tlscheck:rl:h:${host}`; dedupe uses `tlscheck:host:${host}`. The
  Go worker resolves the name, but the pinned IP never feeds a limit.
- Impact: an attacker publishes wildcard DNS `*.attacker.tld -> <victim IP>` and submits
  `a1.attacker.tld`, `a2.attacker.tld`, ... Each name is "new", so the anti-amplification cap
  (12/hour per target, plan D1) does not protect the victim IP. Volume is bounded by per-client limits
  (void for IPv6, see SEC-tls-checker-2) and worker concurrency 8 (about 1 handshake/s). Amplification
  is roughly 1:1 (one ClientHello per request), so the impact is reputational and low-rate.
- Reproduce: resolver stub in a Go test returning the same public IP for 20 distinct names; all 20
  `Check` calls dial the same address. In the web layer, 20 distinct names all pass `checkHost`.
- Fix: add a per-resolved-address limit, e.g. per IPv4 /32 and IPv6 /64, ~12/hour. Either keep it in
  the worker (in-memory LRU is fine for one instance; Redis if scaled) after `Resolve`, or have the worker
  return an HMAC of the pinned address so the consumer can count it. Fail with `connect_failed` or a new
  `rate_limited` code. Test: 13 names -> same IP -> 13th refused.
- Confidence: medium

### [LOW] IPv6 denylist misses several special-purpose ranges; IPv6 is not restricted to 2000::/3
- ID: SEC-tls-checker-4
- Severity: LOW
- Location: workers/tls/internal/netguard/netguard.go:57-59, 92-106
- Evidence: scratch copy of `netguard.go` (application code untouched), `IsPublic` results:
  ```
  ::ffff:0:7f00:1     public=true   (RFC 2765/6145 SIIT "IPv4-translated" ::ffff:0:0:0/96, embeds 127.0.0.1)
  ::ffff:0:a9fe:a9fe  public=true   (same prefix, embeds 169.254.169.254)
  3fff::1             public=true   (RFC 9637 documentation prefix 3fff::/20)
  5f00::1             public=true   (RFC 9602 SRv6 SIDs 5f00::/16)
  1::1, 4000::1       public=true   (outside 2000::/3, unallocated)
  64:ff9b:2::1        public=true   (outside both NAT64 prefixes; fine, listed for completeness)
  ```
  `IsGlobalUnicast()` in Go accepts any non-special IPv6, so anything not explicitly denied passes.
- Impact: on a plain host these addresses are not routable to internal services, and the egress
  firewall (README) is the second layer. Where a SIIT/stateless translator or an SRv6 domain sits in
  the worker's path, `::ffff:0:a.b.c.d` or a SID could reach an internal IPv4 target or a
  segment-routing function. Defence-in-depth gap, not a direct bypass in a default deployment.
- Reproduce: add to `TestIsPublicTable`: `{"::ffff:0:a9fe:a9fe", false}`, `{"3fff::1", false}`,
  `{"5f00::1", false}`, `{"4000::1", false}`. All currently fail.
- Fix: for IPv6 (after `Unmap`), require `netip.MustParsePrefix("2000::/3").Contains(a)` before the
  denylist. That removes `::ffff:0:0:0/96`, `5f00::/16` and all unallocated space in one rule. Add
  `3fff::/20` to the denylist (it is inside 2000::/3). Keep the existing entries. Update ADR 0002 §5 and
  the plan's list.
- Confidence: high

### [LOW] Production accepts cleartext transport for the worker bearer token and for Redis
- ID: SEC-tls-checker-5
- Severity: LOW
- Location: apps/web/src/lib/env.ts:18, 27-28; workers/tls/cmd/tlsworker/main.go:26; workers/tls/internal/server/server.go:156-166
- Evidence: `TLS_WORKER_URL: HttpUrl.default(...)` accepts `http://10.0.3.7:8081` in production.
  `REDIS_URL: z.url({ protocol: /^rediss?$/ })` accepts `redis://` to any host. The worker only offers
  plain HTTP (`ListenAndServe`), and its docs suggest `TLS_WORKER_ADDR` "to expose it on a private network".
- Impact: in a split deployment (consumer and worker on different hosts, managed Redis), the bearer
  token travels in cleartext. So do the Redis AUTH password, rate-limit keys and results. Anyone on that
  network path can replay the token, use the worker as a TLS-probe proxy (still under netguard) or
  tamper with results and limits in Redis.
- Reproduce: `parseEnv({...validProd, TLS_WORKER_URL: "http://10.0.0.5:8081", REDIS_URL: "redis://:pw@10.0.0.6:6379"})` succeeds.
- Fix: in production, allow `http:` for `TLS_WORKER_URL` only when the host is loopback, and
  `redis:` only when the host is loopback. Otherwise require `https:` / `rediss:`. Add matching tests.
  If a remote worker is ever needed, add TLS (or mTLS) to the worker in an ADR.
- Confidence: high

### [LOW] Threat-model control R1 (traceable abuse) is not implemented; client-limit rejections are not logged
- ID: SEC-tls-checker-6
- Severity: LOW
- Location: apps/web/src/server/tls-check/handlers.ts:63-69; docs/plans/tls-checker.md §7 R1
- Evidence: plan R1 says "structured log of checkId+host+outcome; HMAC'd client key in rate-limit
  log". In `handleCreate`, the client-limit 429 branch returns without calling `deps.log`. No log line
  anywhere carries the client key. So `tls_check_queued` cannot be tied to a requester, even pseudonymously.
- Impact: when a target complains ("your service probed us 500 times"), operators cannot tell
  whether it was one client or many, cannot block one abusive key and cannot see limit saturation
  (which would also expose SEC-tls-checker-1/2 in production).
- Reproduce: in `handlers.test.ts`, trigger a client 429 and assert `log` was called. It is not. Assert
  `tls_check_queued` fields contain a client key. They do not.
- Fix: log a truncated daily-rotating client key (e.g. first 16 hex of `clientKey`) on queued,
  deduped and rejected events, and log the client-limit 429. The key is already non-reversible and
  rotates daily, consistent with I3. Keep the 14-day retention. Add the redaction test that no raw IP
  appears.
- Confidence: high

### [INFO] Dedupe hands any visitor the checkId of someone else's recent check of the same host
- ID: SEC-tls-checker-7
- Severity: INFO
- Location: apps/web/src/server/tls-check/handlers.ts:89-92, 107-108
- Evidence: `const recent = await deps.store.findRecent(host); if (recent) ... reply(202, { checkId: recent, ... })`
- Impact: the checkId is described as "the only capability" (plan §6, I2), but for 5 minutes it is
  shared by anyone who submits the same host. A visitor learns that someone checked `host` in the
  last 5 minutes and when (`startedAt`). The data itself is public TLS facts, so this is a privacy
  nuance, not a leak of private data. It is the intended anti-amplification design.
- Reproduce: two POSTs of the same host from different clients return the same `checkId`.
- Fix: accept and document in ADR 0002 §5 that the checkId is per host+5-minute window, not per
  user. Alternatively mint a fresh checkId that aliases the shared result.
- Confidence: high

### [INFO] Every checked hostname goes to a third-party resolver over unauthenticated UDP
- ID: SEC-tls-checker-8
- Severity: INFO
- Location: workers/tls/cmd/tlsworker/main.go:28; workers/tls/internal/netguard/netguard.go:168-181
- Evidence: `defaultDNS = "9.9.9.9:53"` (Quad9, Switzerland); plain DNS, no DoT/DNSSEC validation.
- Impact: GDPR: hostnames can be personal data (plan §6), and they are disclosed to a processor
  outside the EU. Switzerland has an adequacy decision, but it must be in the record of processing.
  On-path DNS spoofing can only change *which public address* is checked (result integrity). SSRF
  checks still apply after resolution.
- Reproduce: n/a (configuration review).
- Fix: document the resolver as a processor (or default to an EU resolver/own recursive resolver
  in-region). Consider DoT to the resolver later. No code change needed for SSRF.
- Confidence: high

### [INFO] 14-day log retention exists only in documentation
- ID: SEC-tls-checker-9
- Severity: INFO
- Location: apps/web/src/server/tls-check/log.ts:5-10; workers/tls/internal/server/server.go:147-149; docs/adr/0002-tls-checker.md §5
- Evidence: both web and worker log `host` to stdout; retention is "14 days at the sink", and
  nothing in repo or deploy config sets it.
- Impact: if the log sink's default retention is longer (often 30-400 days), hosts that are personal
  data are kept beyond the documented period (CLAUDE.md: "define retention for every table").
- Reproduce: n/a.
- Fix: add the sink retention setting to the deploy docs/IaC when deployment is defined. Track it in
  `docs/decisions/` as a deploy item like SEC-scaffold-7.
- Confidence: medium

### [INFO] Ruling: InsecureSkipVerify in checker.go is safely contained
- ID: SEC-tls-checker-10
- Severity: INFO
- Location: workers/tls/internal/checker/checker.go:98-116, 146-158
- Evidence: the `tls.Config` is built per call, used for one `tls.Client` and never shared or cached.
  It has no `ClientSessionCache`, so no resumption that could skip `VerifyConnection`. `VerifyConnection`
  always runs `leaf.Verify` (system roots or injected roots, intermediates from the peer, injected
  clock, default ExtKeyUsage ServerAuth) and `VerifyHostname(h)`, then records `chainValid` /
  `hostnameMatch`, which drive F caps (`cert_untrusted`, `cert_hostname`). After `HandshakeContext` the
  code only reads `ConnectionState()`. There is no `Write` and no HTTP, and `defer raw.Close()` closes the TCP conn.
  `Roots` is non-nil only in the `qr_e2e` binary (`cmd/tlse2e`). Production `NewWorker` passes `cfg.Roots`,
  which `cmd/tlsworker` never sets. Chain-bomb cost is bounded by the 256 KiB read cap and Go's built-in
  signature-check limit in `Verify`.
- Impact: none. Skipping verification here cannot cause trust in an unverified peer, because no
  secret or data is ever sent and the outcome is recorded, not ignored.
- Reproduce: golden tests `self-signed.json`, `wrong-hostname.json`, `expired-cert.json` show
  `chainValid/hostnameMatch: false` and F caps.
- Fix: none required. Keep the `#nosec` comment. If the checker ever sends bytes after the
  handshake (e.g. HTTP), this ruling must be revisited.
- Confidence: high

### [INFO] Ruling: the two semgrep suppressions are justified
- ID: SEC-tls-checker-11
- Severity: INFO
- Location: workers/tls/internal/checker/helpers_test.go:56, 58
- Evidence: with `--disable-nosem`, `use-of-weak-rsa-key` fires on both lines, so the RSA-2048
  suppression is also needed (this rule's threshold is above 2048). The file is `_test.go`, never compiled
  into binaries. Keys are generated in memory at test time as detection inputs for
  `tls.cert.weak-key` / `tls.cert.quantum-vulnerable-key`. The suppressions name the exact rule ID, not a blanket `nosemgrep`.
- Impact: none. This is detection-test input, consistent with CLAUDE.md ("we DETECT crypto").
- Reproduce: copy the file elsewhere and run `semgrep --config p/golang --disable-nosem --no-git-ignore <file>` (2 results).
- Fix: none. Accept as false positive; the judge may record it in `docs/decisions/`.
- Confidence: high

### [INFO] Ruling: qr_e2e seam is contained; the CI check covers a fresh build, not a shipped artifact
- ID: SEC-tls-checker-12
- Severity: INFO
- Location: workers/tls/internal/netguard/netguard_e2e.go; netguard.go:202-207, 234-252; workers/tls/check-no-e2e.sh; .github/workflows/ci.yml
- Evidence: `testSeam` is assigned only in `init()` of a `//go:build qr_e2e` file. There is no env var or
  flag. `E2EMapHost` accepts only `*.e2e-fixture.eu` -> loopback. The `qr_e2e` binary is `cmd/tlse2e`
  (separate main, also tag-gated). `check-no-e2e.sh` greps the production build for the marker and
  `netguard.e2e*` symbols, with a positive control. Under the tag, `permits()` bypasses the port-443
  and denylist checks for mapped loopback endpoints, which is acceptable only because it never ships.
- Impact: none today. Residual: there is no Dockerfile/release pipeline yet, so the check proves the
  property for a binary CI builds itself, not for the artifact that will be deployed.
- Reproduce: `./check-no-e2e.sh` -> `OK: production tlsworker has no qr_e2e code`.
- Fix: when the release build is added, run the same check against the exact shipped binary and
  assert `go version -m <bin>` shows no `-tags` containing `qr_e2e`.
- Confidence: high

### [INFO] CI OpenSSL cross-check always skips on ubuntu-latest
- ID: SEC-tls-checker-13
- Severity: INFO
- Location: .github/workflows/ci.yml (step "OpenSSL cross-check (skips unless OpenSSL >= 3.5 is installed)")
- Evidence: GitHub `ubuntu-latest` ships OpenSSL 3.0.x, so the test self-skips and the step passes.
  Plan §10 "x25519mlkem768 ... OpenSSL cross-check passes where available" is therefore never
  exercised in CI. The detection's correctness evidence rests on the local run in the build log.
- Impact: a regression in X25519MLKEM768 detection (the product's headline fact) would not be caught by CI.
- Reproduce: CI log shows the test `SKIP`.
- Fix: install OpenSSL >= 3.5 in that job (pinned container or build step), or fail rather than
  skip in CI (`CI=true` -> `t.Fatal` when the version is too old).
- Confidence: medium

### [INFO] CI Redis service image pinned by tag, not digest
- ID: SEC-tls-checker-14
- Severity: INFO
- Location: .github/workflows/ci.yml (`services.redis.image: redis:7.4-alpine`)
- Evidence: tag only; the builder already marked TODO(ci-maintenance).
- Impact: supply-chain drift for the e2e job only. The image runs with no secrets and is bound to loopback.
- Reproduce: n/a.
- Fix: pin `redis:7.4-alpine@sha256:...` and add it to SEC-scaffold-8's tracking list.
- Confidence: high

## Summary

| Severity | Count | IDs |
| --- | --- | --- |
| CRITICAL | 0 | |
| HIGH | 0 | |
| MEDIUM | 2 | SEC-tls-checker-1, -2 |
| LOW | 4 | SEC-tls-checker-3, -4, -5, -6 |
| INFO | 8 | SEC-tls-checker-7 to -14 |

No open HIGH/CRITICAL. The SSRF core (validate, resolve once, all-public, pin, `Dialer.Control`),
worker auth, input validation, output encoding and CSP hold up. The MEDIUMs are both
abuse-limit weaknesses in client identity (production default and IPv6 granularity). They should be fixed
before SHIP because the free checker is anonymous and internet-facing.
