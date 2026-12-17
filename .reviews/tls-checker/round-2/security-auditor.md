# tls-checker round 2: security-auditor

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. Defensive review of the whole
feature, focused on the round-2 fix list (verdict items 1-16). No application code was modified.
PoC scripts live outside the repo (session scratchpad); their exact commands and output are quoted below.

## Summary

| Severity | Count | IDs |
| --- | --- | --- |
| CRITICAL | 0 | |
| HIGH | 0 | |
| MEDIUM | 1 | SEC-tls-checker-15 |
| LOW | 5 | SEC-tls-checker-16, -17, -18, -19, -20 |
| INFO | 6 | SEC-tls-checker-21 .. -26 |

The round-1 HIGH (DA-tls-checker-1, platform verifier AIA fetch) is **fixed in code**: I found no path that
reaches `Verify` with nil roots or a system pool. But the pinned bundle that the fix depends on is
gitignored, so the tree that would be committed does not build (SEC-15).

## Tool output

| Tool | Command | Result |
| --- | --- | --- |
| semgrep 1.188.0 | `semgrep --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang --metrics=off .` | 0 findings, 0 errors, 186 files scanned |
| semgrep `--disable-nosem` | `p/golang` + `p/owasp-top-ten` on `workers/tls` | only `use-of-weak-rsa-key` at `internal/checker/helpers_test.go:58,60` (test file; accepted false positive. docs/decisions cites the old lines `:56,:58`, so the doc is stale but the ruling still holds) |
| npm audit | `npm audit --audit-level=moderate` | found 0 vulnerabilities |
| govulncheck | `govulncheck ./...` and `govulncheck -tags qr_e2e ./...` in `workers/tls` | No vulnerabilities found (both) |
| gitleaks 8.30.1 | `gitleaks detect --no-banner --redact` | no leaks (but only **2 commits** scanned: all feature work is uncommitted, see SEC-24) |
| gitleaks | `gitleaks dir .` | 9 `generic-api-key` hits, all in `apps/web/.next/**` (gitignored Next build output, per-build preview keys). Not committable. |
| Suppressions | grep for `nosemgrep`, `#nosec`, `eslint-disable`, `@ts-ignore` in committable files | `helpers_test.go:58,60` (accepted), `checker.go:110` `#nosec G402` (InsecureSkipVerify, see "Verified"), `trust.go:123` `#nosec G304` (operator path, absolute-only, 4 MiB cap: acceptable) |
| Go tests | `go test -race -count=1 ./...` | all 6 packages ok; `TestDA1_*`, `TestSEC4_*`, `TestTE1_Client*` pass |

## Findings

### [MEDIUM] Pinned root bundle `mozilla-roots.pem` is gitignored; the committable tree does not build
- ID: SEC-tls-checker-15
- Severity: MEDIUM
- Location: `.gitignore:33` (`*.pem`); `workers/tls/internal/trust/trust.go:26` (`//go:embed mozilla-roots.pem`)
- Evidence:
  ```
  $ git check-ignore -v workers/tls/internal/trust/mozilla-roots.pem
  .gitignore:33:*.pem	workers/tls/internal/trust/mozilla-roots.pem
  $ git status --porcelain --ignored workers/tls/internal/trust/
  !! workers/tls/internal/trust/mozilla-roots.pem
  ```
  I copied only the files git would commit (`git ls-files -co --exclude-standard -- workers/tls`) to a scratch dir and built:
  ```
  $ go build ./...
  internal/trust/trust.go:26:12: pattern mozilla-roots.pem: no matching files found
  ```
  The build log's DoD table (all PASS) and its "gitleaks dir on every file git would commit" check pass only because the
  ignored file exists in the local working tree.
- Impact: The fix for the round-1 HIGH (DA-1) is not actually delivered by the commit. `go vet`, `go test`, coverage, e2e (`go run -tags qr_e2e ./cmd/tlse2e`),
  `check-no-e2e.sh` and the OpenSSL job all fail on CI and on any fresh clone. This fails closed (the worker cannot be built, so it cannot fall back to system roots),
  so it is not a direct bypass. The security risk is in the likely workarounds:
  1. A developer regenerates the bundle from whatever Node they have and updates `BundledSHA256` to match. The pin then proves nothing about provenance.
  2. Someone "fixes" the build by dropping the embed in favour of the OS store, which reintroduces DA-1.
  DoD items 1-2 are not met for the committed state.
- Reproduce: in a fresh clone of the committed branch, run `cd workers/tls && go build ./...`. Or run the copy-and-build command above.
- Fix:
  - Add `!workers/tls/internal/trust/mozilla-roots.pem` after the `*.pem` line in `.gitignore`. The file holds public CA certificates, not keys. Keep `*.pem` for everything else.
  - Run `gitleaks dir` on the file to confirm it is not flagged.
  - Add a CI or DoD guard, for example `git ls-files --error-unmatch workers/tls/internal/trust/mozilla-roots.pem`. Better: run the Go build from a clean `git worktree` in `npm run dod`, so ignored local files can never mask a missing input again.
- Confidence: high

### [LOW] IPv6 /64 normalisation still gives one /48 holder 65,536 rate-limit identities
- ID: SEC-tls-checker-16
- Severity: LOW
- Location: `apps/web/src/server/tls-check/client-ip.ts:44-53`, `rate-limit.ts:35-38,60-64`, `queue.ts:5`
- Evidence: PoC (`clientIdentity` from the tree, run with `node --experimental-strip-types`):
  ```
  "2001:db8:1:2::1"      -> 2001:db8:1:2::/64
  "2001:db8:1:2:ffff::9" -> 2001:db8:1:2::/64     (same /64 shares a key: fix 6 works)
  "2001:db8:1:3::1"      -> 2001:db8:1:3::/64
  distinct buckets from one /48: 65536 => per-day budget 3276800
  ```
  No aggregate limit exists above the /64, and no global ceiling exists for identified clients.
- Impact:
  - Free tunnel brokers hand out routed /48s, and business lines commonly get a /48 or /56. With one, an attacker gets 10/min and 50/day per /64, times 65,536.
  - Using slow or blackholed targets (each holds a worker slot for up to 10 s, so the queue drains at about 48 jobs/min with concurrency 8), the attacker can keep the queue at `MAX_QUEUE_DEPTH` 500. Every legitimate visitor then gets 503 `busy`.
  - With wildcard DNS (deferred D-1), the attacker can also keep all 8 worker slots busy against one victim IP.
  - Availability of the free tool only. Outbound load stays bounded by concurrency 8.
  - Rated LOW rather than SEC-2's MEDIUM because the attacker now needs a routed /48 or /56, not just one host.
- Reproduce: in `handlers.test.ts`, send 60 requests from 60 different /64s inside one /48 (`2001:db8:1:<i>::1`, one trusted hop). All 60 return 202. The RT-13 test only covers a single /64.
- Fix: hierarchical buckets. Keep /64 at 10/min and 50/day, and add an aggregate for the /56 (for example 30/min, 200/day) and the /48 (for example 60/min, 500/day). Apply all of them and use the first that fails. Optionally cap any single /48 at a share of `MAX_QUEUE_DEPTH`. Write the 60-request test first.
- Confidence: medium (the arithmetic is certain; the queue-fill rate depends on target latency)

### [LOW] Proxies that append `ip:port` to X-Forwarded-For make every client "unidentified" (SEC-1 lockout returns)
- ID: SEC-tls-checker-17
- Severity: LOW
- Location: `apps/web/src/server/tls-check/client-ip.ts:10-18`; `handlers.ts:70-80`
- Evidence: PoC with `trustedHops = 1`:
  ```
  "203.0.113.9"              -> 203.0.113.9
  "203.0.113.9:51234"        -> null
  "[2001:db8::1]:443"        -> null
  "spoof, 203.0.113.9:51234" -> null
  ```
  `isIP("203.0.113.9:51234")` is 0, so every request takes the `ip === null` branch. That branch uses the single shared bucket `tlscheck:rl:um` / `tlscheck:rl:ud` (120/min, 5000/day). The only signal is one `tls_check_client_ip_missing` line per minute per process.
- Impact: Some load balancers append the client as `IP:port` (Azure Application Gateway is a common one in EU deployments). Behind such a proxy, the production config (`TRUSTED_PROXY_HOPS=1`, which passes validation) silently puts all visitors in one bucket. One client sending 120 requests a minute locks everyone out for that minute. About 42 minutes of that exhausts the 5000/day ceiling until 00:00 UTC. This is the round-1 SEC-1/RED-1 outcome with a higher threshold, and the operator did nothing wrong except pick a common proxy.
- Reproduce: unit test with `trustedProxyHops: 1` and XFF `"198.51.100.7:4711"`. 121 requests in one minute: the 121st gets 429, and so does a different client `"198.51.100.8:4712"`.
- Fix:
  - Accept `a.b.c.d:port` and `[v6]:port` in `clientIp` by stripping the port, then validate with `isIP`.
  - Log `tls_check_client_ip_missing` at error level with a counter.
  - Optionally fail readiness when more than N% of requests in a window are unidentified while hops > 0.
  - Document the port form in the README deployment section.
- Confidence: high

### [LOW] The AIA regression test cannot detect a regression on CI (Linux only), and there is no static guard
- ID: SEC-tls-checker-18
- Severity: LOW
- Location: `workers/tls/internal/checker/round2_test.go:44-95`; `.github/workflows/ci.yml` (every job `runs-on: ubuntu-latest`)
- Evidence:
  - `TestDA1_NoAIAOrOCSPFetchDuringVerify` fails only where `Verify` delegates to a platform verifier (darwin, Windows). The build log confirms the mutation check was done on darwin.
  - On Linux, Go's pure verifier never fetches, so `Roots: nil` or `x509.SystemCertPool()` passes the test there.
  - `grep -rn 'SystemCertPool' --include='*_test.go' workers/tls` finds no source-scanning test or lint rule that bans those calls.
  - The type-level `*trust.Anchors` protects `checker.Options`, but the private `verify()` helper (`checker.go:161-172`) and any future caller of `x509.Verify` elsewhere (for example the Scanner module) are unguarded.
- Impact: A later change that reintroduces nil or system roots (DA-1, round-1 HIGH) passes every CI job. It would only be caught by a developer who happens to run the tests on macOS.
- Reproduce: change `checker.go:170` to `Roots: nil`, then run `GOOS=linux go test -run TestDA1 ./internal/checker/` in a Linux container. It passes. The build log shows the same change fails on darwin.
- Fix (either, ideally both):
  - (a) Add a `macos-latest` CI job that runs `go test -race -run 'TestDA1' ./internal/checker/`.
  - (b) Add a Go test or custom semgrep rule over non-test `.go` files that fails on `SystemCertPool`, `SetFallbackRoots`, and `x509.VerifyOptions{` literals without a `Roots:` field.
- Confidence: high

### [LOW] Root bundle provenance rests on an unverified local Node binary; no staleness gate
- ID: SEC-tls-checker-19
- Severity: LOW
- Location: `workers/tls/internal/trust/update-roots.sh:7`; `trust.go:30-37`; ADR 0002 §1 provenance table
- Evidence:
  - I reproduced the hash: local `node v22.23.5` (`~/.nvm/versions/node/v22.23.5/bin/node`) gives `require('tls').rootCertificates` → SHA-256 `c2929361…c64f`, 116 certs, identical to the file. So the bundle is what the builder says it is.
  - However, the source of truth is "whatever Node binary is on PATH". Neither the binary's integrity (Node's signed `SHASUMS256.txt`) nor the NSS/certdata revision it embeds is recorded or checked.
  - The machine also has `/opt/homebrew/bin/node` and `v22.11.0` on PATH. `update-roots.sh` uses whichever comes first, and they produce different bundles.
  - Nothing fails when the bundle ages: no export-date constant and no test.
- Impact: A reviewer cannot verify the bundle against Mozilla's own data. A tampered or simply different local Node would yield a different root set, and the update process would just re-pin it (see SEC-15, workaround 1). A stale bundle drifts from browser trust: Mozilla removals keep being trusted, and new roots grade valid sites F (`cert_untrusted`). Impact is limited to grading accuracy. The checker never sends data, so a rogue root cannot leak anything.
- Reproduce: `PATH=/opt/homebrew/bin:$PATH workers/tls/internal/trust/update-roots.sh` (or with the v22.11.0 binary), then compare the printed SHA-256 with `BundledSHA256`.
- Fix:
  - Make `update-roots.sh` use an explicit Node path and verify the binary against the signed `SHASUMS256.txt`. Or, better, derive the bundle from Mozilla `certdata.txt` / the CCADB "included CA certificate" CSV at a pinned revision, and record that revision and its hash in `trust.go` and the ADR.
  - Add a `BundledExported` date constant and a test that fails when it is more than 120 days old (the ADR already promises a quarterly review).
- Confidence: medium

### [LOW] Logged client keys are pseudonymous personal data, reversible with `RATE_LIMIT_HMAC_KEY`; ADR §5 does not list them
- ID: SEC-tls-checker-20
- Severity: LOW
- Location: `apps/web/src/server/tls-check/handlers.ts:68-89,111,115,122,130,147,150`; `rate-limit.ts:35-43`; `docs/adr/0002-tls-checker.md` §5
- Evidence:
  - Every queued, deduped and rejected event carries `client` (first 16 hex characters of `HMAC(HMAC(secret, day), identity)`) together with `host`.
  - The daily key is *derived* from the static `RATE_LIMIT_HMAC_KEY`, so anyone holding that key can recompute any day's key.
  - Measured throughput: 892,715 HMACs/s on one core, so the whole IPv4 space takes about 1.3 core-hours per day of logs. Matching a 64-bit prefix is enough.
  - ADR 0002 §5 still says "Logs: checkId, host, outcome, duration". Plan §6 was updated; the ADR was not.
  - The 14-day sink retention is still not enforced (D-9).
- Impact: Under GDPR this is pseudonymised, not anonymous, personal data. Within one day the logs link one subscriber line to every host it checked, and the host itself may name a person (`jane-doe.de`, per the plan). Anyone with log access plus the HMAC key (operators, or a leaked env) can recover IPv4 addresses. The "daily rotation" only prevents linking across days for parties who lack the secret.
- Reproduce: take one log line's `client` value, then HMAC every IPv4 address under `HMAC(secret, "<day>")` and compare the first 16 hex characters. The throughput PoC above gives the cost.
- Fix:
  - Update ADR 0002 §5 and the record of processing to list the `client` field as pseudonymous personal data with 14-day retention.
  - Restrict access to `RATE_LIMIT_HMAC_KEY` as a re-identification key.
  - For real unlinkability, use a separate log-only key that is truly random per day (for example stored in Redis with a 48 h TTL and never derived from a static secret). Once it is gone, the log pseudonyms cannot be reversed.
  - Close D-9 before launch.
- Confidence: high

### [INFO] DA-6 residual: racers get 202 with a checkId that is never stored; the UI then shows "not found or expired" for good
- ID: SEC-tls-checker-21
- Severity: INFO
- Location: `apps/web/src/server/tls-check/handlers.ts:109-132`; `store.ts:86-93`; `components/check-result.tsx:29`
- Evidence:
  - The winner sets `tlscheck:host:{host}` (`claimHost`) *before* `checkHost` and `saveResult`.
  - Over the cap, it calls `releaseHost` and returns 429. A request that arrives between those two steps reads the winner's id through `findRecent` (line 109) or the loser branch (line 121) and gets 202 with that id.
  - `getResult` then returns 404 forever, and the client stops polling on the first 404 (`if (res.status === 404) return setState({ kind: "not_found" })`).
  - The build log (note 4) acknowledges this.
  - `releaseHost` is an unconditional `DEL`, not compare-and-delete. That is harmless today because the release follows the claim within milliseconds, far inside the 5-minute TTL.
- Impact: A wrong user-facing message during bursts on an over-cap host. Not exploitable for anything beyond what the cap already does.
- Fix:
  - When over the cap, store a short-lived (5 min) `failed` result with a rate-limit error for that checkId before releasing, or check the cap read-only before claiming.
  - Use compare-and-delete (a Lua `GET`==id then `DEL`) for `releaseHost`.
  - Let the UI retry a 404 once or twice in the first seconds.
- Confidence: high

### [INFO] New `openssl-crosscheck` CI container is pinned by mutable tag
- ID: SEC-tls-checker-22
- Severity: INFO
- Location: `.github/workflows/ci.yml:107-108` (`image: golang:1.27.5-trixie`, `TODO(ci-maintenance, D-11)`)
- Evidence: tag, not `@sha256:`. The job has `contents: read`, `persist-credentials: false` and no secrets, so a poisoned image could only falsify this gate's result.
- Impact: Integrity of one required check (supply chain), same class as D-11.
- Fix: pin by digest together with `redis:7.4-alpine` (extend D-11 to cover both images).
- Confidence: high

### [INFO] Production requires `https:` for a non-loopback worker, but the worker serves only plaintext HTTP
- ID: SEC-tls-checker-23
- Severity: INFO
- Location: `apps/web/src/lib/env.ts:63-74`; `workers/tls/cmd/tlsworker/main.go:92` (`srv.ListenAndServe()`); README "Deployment: worker egress rules"
- Evidence: `grep -rn 'ListenAndServeTLS' workers/` finds nothing. The README does not say what terminates TLS in front of the worker.
- Impact: The rule is correct (it fails closed), but operators must add an undocumented TLS terminator. The tempting shortcut is to expose the worker port with `http://` through a loopback-looking tunnel.
- Fix: document the expected TLS sidecar or mesh, or add optional `TLS_WORKER_CERT_FILE`/`KEY_FILE` support with `ListenAndServeTLS`.
- Confidence: high

### [INFO] `npm run secrets` (`gitleaks git`) does not cover uncommitted work
- ID: SEC-tls-checker-24
- Severity: INFO
- Location: `package.json` script `secrets`; build-log DoD row
- Evidence: `gitleaks detect` reports `2 commits scanned`, and none of the feature files are in them. The builder compensated with a manual `gitleaks dir` over committable files, and the pre-commit hook scans staged files.
- Impact: The DoD row "PASS" says nothing about this feature until it is committed. That is acceptable given the hook, but the DoD should not rely on it.
- Fix: make `npm run secrets` run both `gitleaks git` and `gitleaks dir` over `git ls-files -co --exclude-standard`.
- Confidence: high

### [INFO] NAT64 network-specific prefixes inside 2000::/3 cannot be recognised by the denylist
- ID: SEC-tls-checker-25
- Severity: INFO
- Location: `workers/tls/internal/netguard/netguard.go:51-67,99-116`; README worker egress section
- Evidence: Only the well-known `64:ff9b::/96` and `64:ff9b:1::/48` are denied. A worker on an IPv6-only host behind NAT64 with an operator-specific prefix (RFC 6052 NSP, often a global /96) would accept the AAAA `<NSP>::a9fe:a9fe`, which the NAT64 gateway turns into `169.254.169.254`.
- Impact: Deployment-dependent SSRF to IPv4 private/metadata ranges via the NAT64 gateway. No NAT64 deployment exists today.
- Fix: in the README and ADR §2, require operators on NAT64 networks to add their NSP to `TLS_WORKER_DENY_CIDRS`. Optionally, decode the IPv4 tail when the address is inside an operator-declared NAT64 prefix and run it through the IPv4 denylist.
- Confidence: medium

### [INFO] `QR_ALLOW_NO_PROXY=1` lets one client exhaust the daily ceiling for all visitors
- ID: SEC-tls-checker-26
- Severity: INFO
- Location: `apps/web/src/lib/env.ts:39-62`; `rate-limit.ts:15-16,67-71`; ADR 0002 "Consequences"
- Evidence: With the opt-in, every request is unidentified. 120/min reaches 5000/day in about 42 minutes, and then everyone gets 429 until 00:00 UTC. The ADR's "never for identified ones" is true, but under this flag nobody is identified.
- Impact: Availability only, and behind an explicit, documented opt-in (`.env.example`: "Avoid in real deployments").
- Fix: add one sentence to the ADR consequences that, with `QR_ALLOW_NO_PROXY=1`, the global ceiling is the only limit for all users.
- Confidence: high

## Verified (no finding)

- **Trust anchors (fix 1).**
  - `trust.Anchors` can only be built by `FromCerts`/`FromPEM` into `x509.NewCertPool()` (`trust.go:72-110`), which never sets `systemPool`. Go therefore always uses its pure verifier, even when `TLS_WORKER_CA_BUNDLE` points at an OS bundle file.
  - `Check` returns `internal` before resolve or dial if the anchors are nil or empty (`checker.go:76`). `verify` refuses a nil pool (`:162`). `NewWorker` refuses unusable anchors (`server.go:181`). Both binaries refuse to start (`tlsworker/main.go:75-79`, `tlscheck/main.go:50-54`).
  - A grep of non-test Go for `SystemCertPool|SetFallbackRoots|http.Get|DefaultClient|net.Dial|LookupHost` finds no hits outside netguard's own dialer and resolver.
  - `PEM` parsing is strict (non-CERTIFICATE blocks and trailing data are rejected). Operator files must use absolute paths and are capped at 4 MiB.
  - `VerifyHostname` and OCSP stapling are offline. No AIA, OCSP or CRL code exists.
- **InsecureSkipVerify containment** (`checker.go:105-126`):
  - The config is per call, with no `ClientSessionCache` (so no resumption) and the default no-renegotiation setting.
  - `VerifyConnection` always runs `verify`.
  - `GetClientCertificate` sends an empty certificate.
  - `defer raw.Close()` closes the TCP socket without even a close_notify, and no application data is ever written.
  - SEC-10's condition is met.
- **Widened cipher suites (fix 2a):** `clientCipherSuites` filters by `strings.Contains(Name, "RC4")` over `CipherSuites()+InsecureCipherSuites()`, and the test asserts that no RC4 suite is offered. The extra suites (RSA key transport, 3DES, CBC-SHA256) only change what the server may pick. The client encrypts a random pre-master secret and decrypts only the server Finished message, and no data follows, so CBC/RSA weaknesses have nothing to expose. Still one ClientHello, no GODEBUG.
- **IPv6 2000::/3 allowlist (fix 8):**
  - `isPublic` checks validity and zone, then `Unmap()`, then `IsGlobalUnicast`, then `2000::/3` for IPv6, then the denylist. Order is correct.
  - `3fff::/20`, `2001::/23` (Teredo, ORCHID, benchmarking), `2001:db8::/32` and `2002::/16` are denied inside 2000::/3. NAT64 well-known, SIIT, SRv6, `4000::/2`, ULA and link-local are refused by the allowlist.
  - IPv4 metadata hosts: Alibaba `100.100.100.200` (100.64/10), Oracle `192.0.0.192` (192.0.0/24), Azure wireserver and AWS IMDSv6 are covered.
  - DNS is resolved once, the first answer is pinned, and `Dialer.Control` re-checks it. DNS rebinding is closed.
- **https/rediss enforcement (fix 9):**
  - `env.ts:63-74` uses the WHATWG `URL` hostname, and ioredis 6.2.0 `parseURL` also uses `new URL()` and takes the host from `hostname`, so there is no parser differential.
  - Query options are applied with lodash `defaults` and cannot override the host. Userinfo tricks (`redis://127.0.0.1@evil`) resolve to `evil` in both parsers.
- **TRUSTED_PROXY_HOPS:** integer 0..10 with an empty-string guard. Production requires >= 1 unless `QR_ALLOW_NO_PROXY` is the literal `"1"`. Right-to-left selection ignores entries the client prepends. With a correctly appending proxy, an attacker cannot force the unidentified path (`parts.length >= hops` always holds).
- **Logging:** no handler, consumer or worker log call emits a raw IP, `/64` prefix, user agent or header. `parseEnv` reports variable names only. The Redis error handler never logs the URL.
- **Origin check, CSP, security headers:** unchanged from round 1 and still correct (exact-origin POST check, nonce + `strict-dynamic`, HSTS, frame-ancestors none, `nosniff`, noindex/no-store on results and API).
- **Supply chain:**
  - New runtime deps `bullmq 6.7.14`, `ioredis 6.2.0` and `tsx 4.23.16` are exact-pinned. All lockfile `resolved` URLs point at `registry.npmjs.org` (except workspace links).
  - CI uses `npm ci --ignore-scripts`. Actions are SHA-pinned. gitleaks is installed with a checksum check. `permissions: contents: read`.
  - `openssl-crosscheck.sh` runs with `pipefail`, `QR_REQUIRE_OPENSSL=1` and a `--- SKIP` grep. The version-assert awk is correct for both 3.x and 4.x.

## Deferred items in docs/decisions/tls-checker.md: are they genuinely LOW/INFO?

| # | Verdict | Note |
| --- | --- | --- |
| D-1 per-address cap | LOW, confirmed | SEC-16 makes it cheaper to exploit, but load on one victim stays bounded by 8 concurrent handshakes, with no data sent. Must still close before public launch, as recorded. |
| D-3 chain completion | LOW, confirmed | Grading accuracy only; the copy no longer overclaims (`check-copy.ts`). |
| D-4 netguard e2e mode | LOW, confirmed | Wiring is covered by `TestNewWorker`. |
| D-5 golden join | INFO, confirmed | |
| D-6 proxy shared-secret header | LOW, confirmed | README now says the app port must be reachable only through the proxies. |
| D-7 polling backoff | INFO, confirmed | |
| D-8 resolver as processor | INFO, confirmed | Quad9 is in CH (adequacy decision). |
| D-9 log retention in IaC | LOW, confirmed, slightly more important | Logs now also carry pseudonymous client keys (SEC-20). Keep it as a pre-launch item. |
| D-10 check shipped artifact | INFO, confirmed | |
| D-11 image digests | INFO, confirmed | Now covers two images (SEC-22). |
| D-12 slot wait deadline | INFO, confirmed | Consumer concurrency (8) equals worker slots, and the consumer has a 12 s timeout. |
| D-13 bundle consumer / drop tsx | INFO, confirmed | `tsx` (with esbuild) is runtime attack surface, but it is pinned and only runs our own entry point. |

None of the deferred items is HIGH or CRITICAL.
