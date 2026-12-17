# tls-checker round 2: red-team

Date: 2026-12-15. Branch `feat/tls-checker` (uncommitted working tree). Agent: red-team.
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
round-1 `verdict.md` and `red-team.md`, round-2 `build-log.md`.

Scope: only our own code and a throwaway loopback stack. No traffic went to third-party hosts.
- Go PoCs use a DNS stub on 127.0.0.1 and either loopback TLS servers or a recording dialer.
- The live stack runs the **production** `tlsworker` (no `qr_e2e` tag, embedded anchors) with
  `TLS_WORKER_DNS` pointing at `live/dns_stub.py`. That stub answers only `*.poc-attacker.eu`, always with
  non-public addresses, and returns NXDOMAIN for every other name. The captured query log shows that
  only those names were asked.
- DNS rebinding was not run live, because its first answer must be a real public address. It is
  covered by the Go PoC with a recording dialer.
- No application code was changed. All processes I started were stopped. Redis DB 13 is empty
  afterwards.

## PoC layout and how to run

Convention: every PoC asserts the **secure** behaviour, so a **failing test means the attack worked**.

| Path | What | Run |
| --- | --- | --- |
| `red-team-poc/go/checker_rt2_test.go` | AIA, OCSP and CRL fetches with the production anchors on darwin. Ungraded-outcome laundering. Alert-type mislabelling. Widened-suite cost. Trickle. Chain bomb against the 116 bundled roots. | `red-team-poc/go/run-go-poc.sh` (`go test -overlay`, nothing copied into `workers/`) |
| `red-team-poc/go/netguard_rt2_test.go` | IPv6 outside `2000::/3`; mapped, SIIT, NAT64, 6to4 and Teredo forms; special-purpose space inside `2000::/3`; rebinding variants. All go through the real resolver and the round-1 DNS stub. | same |
| `red-team-poc/go/server_rt2_test.go` | Production `NewWorker` (resolver from `DNSServer`, embedded anchors) end to end over HTTP. 18 internal targets. Auth bypass. | same |
| `red-team-poc/web/redteam-r2.test.ts` | /48 rotation and queue fill. Exhausting the unidentified ceiling. XFF with hops=2, `ip:port` and mapped forms. Host-cap lock race, using a Kv with real TTL expiry. | `red-team-poc/web/run-web-poc.sh` |
| `red-team-poc/live/run-live.sh` + `live-poc.mjs` + `dns_stub.py` | Live: production tlsworker, consumer, two `next start` servers, CA-bundle and env start-up refusals | `red-team-poc/live/run-live.sh` |

Captured outputs:
- `go/go-poc-output.txt`
- `go/round1-rerun-output.txt`
- `web/web-poc-output.txt`
- `web/round1-rerun-output.txt`
- `live/live-poc-output.txt`

Results:
- Go: 2 of 18 fail (RED-11, RED-13).
- Web: 4 of 8 fail (RED-9, RED-10 twice, RED-12).
- Live: 2 of 4 attacks worked (L1 = RED-10, L2 = RED-9).

### Status of the round-1 PoCs (re-run unchanged)

| Round-1 item | Re-run result |
| --- | --- |
| RED-1 (RT-12, hops=0 shared bucket) | **Fixed.** RT-12 passes. Production refuses to serve without `TRUSTED_PROXY_HOPS`: live, the app answers `HTTP 500`, log `Invalid environment variables: TRUSTED_PROXY_HOPS`. The residual risk is RED-10. |
| RED-2 (RT-13, full IPv6 address) | **Fixed for the /64.** RT-13 passes. Live control: 30 requests from one /64 let 10 through. The residual risk is RED-9 (/48). |
| RED-3 (RT-14, per-target cap by name) | Still reproduces (40 > 12). Deferred as D-1, as expected. |
| RED-4 (RT-15, dedupe shares checkId) | Still reproduces. Ruled a documentation fix, as expected. |
| RED-5 (SIIT `::ffff:0:0:0/96`) | **Fixed.** `TestRedTeam_EmbeddedIPv4FormsDenied` passes. |
| RED-7 (slot wait without deadline) | Unchanged: 9th request held 1.50 s. Deferred as D-12. |
| Round-1 Go `TestRedTeam_WorkerRequiresToken`, `..._TrickleServer...` | Fail only from **API drift**: `Roots` is now mandatory, so the old PoCs build a worker without anchors and get `internal`. They were ported to `TestRT2_WorkerRequiresToken` and `TestRT2_TrickleServerBoundedByHandshakeDeadline`, and both pass (401 for every forged header; trickle released at 5.005 s as `timeout`). Not a finding. |

---

### [MEDIUM] Per-client identity is the /64: one routed /48 has 65 536 budgets and fills the global queue (503 for everyone)
- ID: RED-tls-checker-9
- Severity: MEDIUM
- Location:
  - apps/web/src/server/tls-check/client-ip.ts:48-52 (`clientIdentity`: every non-mapped IPv6 address becomes `<first 4 hextets>::/64`)
  - apps/web/src/server/tls-check/rate-limit.ts:46-49 (`clientKey`) and :63-67 (`checkClient`: the only per-client buckets are 10/min and 50/day per identity)
  - apps/web/src/server/tls-check/queue.ts:6 (`MAX_QUEUE_DEPTH = 500`)
- Evidence:
  - Unit `RT2-W1` (hops=1, with the test acting as a correctly appending proxy). 600 requests in one minute from `2001:db8:abcd::/48`, one per /64, each for a distinct wildcard name:
    `RT2-W1: accepted 500/600 from one /48 in one minute; jobs=500; MAX_QUEUE_DEPTH=500`
    `RT2-W1: unrelated visitor -> 503 {"error":"busy"}`
  - Live L2 against `next start` with `TRUSTED_PROXY_HOPS=1`:
    `ATTACK WORKED L2 /48 rotation (hops=1): 60 requests from one /48 (one per /64): 60 passed the per-client limit; control: 30 from one /64 -> 10 passed (fix for SEC-2 holds)`
- Impact:
  - The round-1 fix moved the identity from /128 to /64. However:
    - a free tunnel-broker account gives one person a routed /48, which is 65 536 /64s;
    - many hosting and cloud providers give a /56 or /48 per customer, which is 256 to 65 536 /64s;
    - residential lines commonly get a /56.
  - One attacker can therefore post at network speed and is limited only by the 500-job queue cap. Wildcard DNS names (RED-3, deferred) avoid dedupe and the per-host cap.
  - Once the queue is full, every visitor gets `503 busy`.
  - If the names point at a tarpit that the attacker controls, each check holds a worker slot for 5 s (proven again: `released after 5.005s`). The queue then drains at about 96 jobs per minute, so the outage lasts as long as the attacker keeps posting.
  - The 50/day limit does not help, because it is also per /64.
  - The same budget also drives RED-3 (hammering a third party).
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT2-W1); `red-team-poc/live/run-live.sh` (L2).
- Fix:
  1. Turn RT2-W1 into a failing test in `handlers.test.ts` first.
  2. Add aggregate IPv6 buckets alongside the /64 bucket: a /56 bucket (for example 30/min and 150/day) and a /48 bucket (for example 60/min and 300/day). Key each with the same HMAC scheme. A request must pass all of them.
  3. Consider reserving part of the queue for identified clients that have no recent jobs, so that one aggregate cannot take all 500 slots.
- Confidence: high

### [MEDIUM] The unidentified ceiling is consumed by pre-parse junk: 120 invalid requests per minute, or 5 000 per day, lock out every unidentified visitor (everyone, under `QR_ALLOW_NO_PROXY=1`)
- ID: RED-tls-checker-10
- Severity: MEDIUM
- Location:
  - apps/web/src/server/tls-check/handlers.ts:69-83 (the `checkUnidentified()` ceiling runs before the content type, body and schema are checked)
  - apps/web/src/server/tls-check/rate-limit.ts:14-15 and :70-74 (`unidentifiedPerMinute: 120`, `unidentifiedPerDay: 5000` on one fixed UTC-day key `tlscheck:rl:ud`)
  - apps/web/src/lib/env.ts:41-42 (`QR_ALLOW_NO_PROXY`)
- Evidence:
  - Live L1 (`next start`, `TRUSTED_PROXY_HOPS=0 QR_ALLOW_NO_PROXY=1`):
    `ATTACK WORKED L1 ...: attacker 120x invalid host -> {"400":120}; unrelated visitor -> 429 {"error":"rate_limited","retryAfterSeconds":50}`
  - Unit RT2-W2b, 5 000 junk requests between 00:00 and 00:51 UTC:
    `visitor at 09:00 -> 429 {"error":"rate_limited","retryAfterSeconds":54000}` (locked until UTC midnight)
  - No job and no DNS query is ever created: every attacker request is a `400 invalid_host`.
- Impact:
  - Round 1's RED-1 (10/min and 50/day) became 120/min and 5 000/day. The class of attack is unchanged:
    - Every client is unidentified whenever the operator uses the documented opt-in `QR_ALLOW_NO_PROXY=1`.
    - The same happens with hops ≥ 1 whenever the proxy's XFF entry cannot be parsed (RED-12).
    - In those cases, one anonymous client with curl takes module 1 offline for the rest of the UTC day in about 42 minutes of light traffic (100 req/min), or for every minute in which it sends 120 requests.
  - The requests are junk (`{"host":"localhost"}`). The ceiling is meant to bound outbound work, but it is spent on requests that never create work.
  - ADR 0002's "Negative" consequences mention that unidentified clients can exhaust the ceiling for other unidentified clients. They do not say that under `QR_ALLOW_NO_PROXY=1` this means every visitor, nor that 5 000 invalid requests are enough.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT2-W2a, RT2-W2b); `red-team-poc/live/run-live.sh` (L1).
- Fix:
  1. Turn RT2-W2a and RT2-W2b into failing handler tests first.
  2. Unidentified requests that fail validation (`invalid_host`, wrong content type, oversize body) should count against their own junk bucket, which never blocks valid requests. Apply `checkUnidentified()` only to requests that would create a job, after the dedupe lookup, the same way DA-6 counts jobs rather than requests.
  3. Replace the fixed UTC-day key with a rolling or hourly window, so that one burst cannot block the rest of the day.
  4. Then either state in the README and ADR that `QR_ALLOW_NO_PROXY=1` lets any single client disable the checker, or remove the opt-in from production.
- Confidence: high

### [MEDIUM] Every server alert before the certificate becomes `no_common_params` (F, "refused every protocol version, cipher suite and key exchange"), including `internal_error` and the alerts PQ-intolerant parsers send
- ID: RED-tls-checker-11
- Severity: MEDIUM
- Location:
  - workers/tls/internal/checker/checker.go:199-210 (`isRemoteAlert` matches every `remote error`) and :226-238 (`case isRemoteAlert(err) && !f.certSeen: return ErrNoCommonParams`)
  - apps/web/src/lib/check-copy.ts:38 (the copy)
- Evidence: `TestRT2_NonParameterAlertsMislabelledNoCommonParams`. A raw loopback server reads the ClientHello and answers with a single fatal alert:
  ```
  server alert internal_error(80)       -> "no_common_params"
  server alert unrecognized_name(112)   -> "no_common_params"
  server alert access_denied(49)        -> "no_common_params"
  server alert decode_error(50)         -> "no_common_params"
  server alert illegal_parameter(47)    -> "no_common_params"
  server alert record_overflow(22)      -> "no_common_params"
  server alert user_canceled(90)        -> "no_common_params"
  ```
  Control: `handshake_failure(40)` gives `no_common_params` as intended.
- Impact:
  - The round-1 fix 2b made a peer that closes silently after our large (about 1.5 KB, ML-KEM key share) ClientHello ungraded. The reason was that it may be PQ-intolerant or temporarily failing (TE-3/DA-5, MEDIUM).
  - A stack that rejects the same ClientHello with a `decode_error`, `illegal_parameter` or `record_overflow` alert is instead published as **F** with the false statement "The server refused every protocol version, cipher suite and key exchange offered".
  - So does a server that answers a transient overload with `internal_error`.
  - The result is shareable for 24 h. It is the same "public F for a transient or intolerance failure" defect that the judge rated MEDIUM in TE-3; only the trigger is different.
  - Any server operator, or anything on-path, can also choose this outcome. That is less important than the false claim made about honest servers.
- Reproduce: `red-team-poc/go/run-go-poc.sh` (`TestRT2_NonParameterAlertsMislabelledNoCommonParams`).
- Fix:
  1. Turn the PoC table into a failing test first.
  2. Only `handshake_failure(40)`, `protocol_version(70)` and `insufficient_security(71)` mean "no common parameters".
  3. Pre-ServerHello alerts are plaintext, so `cappedConn.Read` can record the description byte of the first record when its content type is 21. Alternatively, map the alert's `Error()` string.
  4. Every other pre-certificate alert should get a new **ungraded** code, for example `server_alert`, with copy like the copy for `closed_after_hello`.
  5. Add goldens for 40, 70 and 80 at least.
- Confidence: high

### [LOW] `X-Forwarded-For` entries in `ip:port` or `[v6]:port` form are discarded, so a proxy that appends ports silently makes every client "unidentified"
- ID: RED-tls-checker-12
- Severity: LOW
- Location: apps/web/src/server/tls-check/client-ip.ts:16-17 (`return isIP(candidate) ? candidate : null`)
- Evidence: Unit RT2-W2c:
  - `clientIp(XFF "198.51.100.7:51234", 1) === null` and `clientIp(XFF "[2001:db8::7]:51234", 1) === null`.
  - With hops=1 and port-suffixed entries, 120 requests from one attacker give the next visitor `429`.
- Impact:
  - Some proxies append the client address with its source port. Azure Application Gateway is a known example (`IP:port`); others add brackets for IPv6.
  - A deployment behind such a proxy passes the new production check (`TRUSTED_PROXY_HOPS=1`), but every request falls into the shared unidentified ceiling. That re-creates RED-10 for all users.
  - The only signal is one throttled `tls_check_client_ip_missing` warning per minute.
  - This is a deployment-compatibility hazard, not an attacker-controlled bypass, so LOW.
- Reproduce: `red-team-poc/web/run-web-poc.sh` (RT2-W2c).
- Fix: in `clientIp`, accept `a.b.c.d:port` and `[v6]:port` (strip the port, then `isIP`). Add unit tests for both forms. Optionally, after N consecutive unidentified requests with hops ≥ 1, fail the health check, which is louder than a log line.
- Confidence: high

### [LOW] Grade laundering via `client_cert_required`: an observed F becomes "not graded" and the UI says the configuration "could not be observed"
- ID: RED-tls-checker-13
- Severity: LOW
- Location:
  - workers/tls/internal/checker/checker.go:126-129 (`GetClientCertificate` sets a flag) and :232-233 (`case f.clientCertRequested: return ErrClientCertRequired` discards everything observed)
  - apps/web/src/lib/check-copy.ts:39-40 (copy)
- Evidence: `TestRT2_ClientCertRequestLaundersAnFGrade`.
  - Control, the same server without client authentication:
    `observed TLS 1.0 TLS_RSA_WITH_3DES_EDE_CBC_SHA sig=SHA1-RSA key=1024 -> graded`
  - With `ClientAuth: tls.RequireAnyClientCert` added:
    `-> {Observation:<nil> Error:client_cert_required}`
- Impact:
  - In TLS 1.2 and lower, the CertificateRequest arrives after ServerHello and Certificate. The checker has already observed the version, suite, key exchange and leaf, but reports none of it.
  - A vendor whose public endpoint would grade F (TLS 1.0, RSA key transport, 3DES, SHA-1, RSA-1024) can turn that into an ungraded result by requesting a client certificate. A visitor checking that vendor reads "its public TLS configuration could not be observed", which is false.
  - The server operator controls the outcome anyway (they can also time out or reset). The cost is one config line and the copy makes a false claim, hence LOW rather than INFO.
- Reproduce: `red-team-poc/go/run-go-poc.sh` (`TestRT2_ClientCertRequestLaundersAnFGrade`).
- Fix:
  - Record the `ConnectionState` facts in `VerifyConnection`; it already runs before the CertificateRequest is processed in TLS ≤ 1.2.
  - When `clientCertRequested` is set and a certificate was seen, return the observation, graded normally, together with a `clientCertRequired` flag or reason, instead of an ungraded code.
  - Keep `client_cert_required` only for the case where no certificate was seen.
  - At a minimum, change the copy so it does not claim nothing was observed.
- Confidence: high

### [INFO] `closed_after_hello` can be chosen by any server (RST after ClientHello gives no grade)
- ID: RED-tls-checker-14
- Severity: INFO
- Location: workers/tls/internal/checker/checker.go:234-235
- Evidence: `TestRT2_ResetAfterHelloIsUngraded`: `RST after ClientHello -> "closed_after_hello" (ungraded)` (was `not_tls`, F, in round 1).
- Impact: a server operator can avoid a grade by resetting our connection. This is inherent: any server can refuse to complete a handshake or time out, and the judge chose this design on purpose (DA-5). No third party can force it on someone else's domain without being on-path. Recorded so that later rounds do not raise it again.
- Reproduce: `red-team-poc/go/run-go-poc.sh`.
- Fix: none required.
- Confidence: high

### [INFO] CA-bundle override (`TLS_WORKER_CA_BUNDLE` / `-ca-bundle`) is not abusable; the strict parser also refuses the macOS OS bundle
- ID: RED-tls-checker-15
- Severity: INFO
- Location: workers/tls/internal/trust/trust.go:95-137; workers/tls/cmd/tlsworker/main.go:80-85
- Evidence: live start-up of the production `tlsworker`:
  ```
  TLS_WORKER_CA_BUNDLE=relative/roots.pem -> "... bundle path must be absolute"
  TLS_WORKER_CA_BUNDLE=/etc/ssl/cert.pem -> "... certificate 10: x509: negative serial number"
  TLS_WORKER_CA_BUNDLE=/dev/null -> "... no usable trust anchors"
  TLS_WORKER_CA_BUNDLE=<missing> -> "... no such file or directory"
  ```
  `TestRT2_NoCertificateDrivenFetchWithProductionAnchors` (darwin): the embedded bundle (116 roots) verified a leaf and intermediate whose AIA, OCSP and CRL URLs point at a loopback listener, with and without the intermediate sent. Result: **0 HTTP requests**, `chainValid=false`.
- Impact:
  - The override is read once at start-up from an absolute path that only the operator sets. Any bundle it loads goes into a fresh `x509.NewCertPool()`, so the pure-Go verifier is used and nothing is fetched.
  - Setting the env var requires control of the worker's environment, which already means full compromise.
  - Every bad input fails closed.
  - Side note for operators: `/etc/ssl/cert.pem` on this macOS host cannot be used as an override, because Go rejects a root with a negative serial. Distro bundles may behave the same way. This is worth one README line.
- Reproduce: `red-team-poc/live/run-live.sh` (first block); `red-team-poc/go/run-go-poc.sh`.
- Fix: none required; optional README note.
- Confidence: high

### [INFO] Attacks attempted that did NOT reproduce (controls held)
- ID: RED-tls-checker-16
- Severity: INFO
- Location: workers/tls/internal/{netguard,checker,server,trust}, apps/web/src/server/tls-check, apps/web/src/components/check-result.tsx, apps/web/src/lib/check-copy.ts
- Evidence (all PoCs pass):
  - **Certificate-driven SSRF on macOS (DA-1):**
    - There are 0 AIA, OCSP or CRL fetches with the production anchors (RED-15).
    - `grep` finds no `SystemCertPool`, `RootCAs`, `http.Client` or `http.Get` in non-test worker code.
    - The only `Verify` call uses the explicit pool (`checker.go:170`).
  - **IPv6 forms and embedded IPv4, through the real resolver and DNS stub:**
    - Outside `2000::/3`: `4000::1`, `5f00::1`, `1::1`, `100::1`, `8000::1`, `e000::1`, `fe00::1`.
    - Mapped, SIIT and compatible: `::ffff:127.0.0.1`, `::ffff:0:7f00:1`, `::127.0.0.1`.
    - NAT64: `64:ff9b::/96`, `64:ff9b:1::/48`.
    - 6to4 and Teredo: `2002:a9fe:a9fe::1`, `2001:0:...`.
    - Special-purpose space inside `2000::/3`: `2001:db8::1`, `3fff::1` and the last address of `3fff::/20`, `2001:2::1`, `2001:10::1`, `2001:20::1`.
    - ULA, link-local and multicast, and the IMDS address `fd00:ec2::254`.
    - Mixed answers (public AAAA plus `5f00::1`).
    - All of these give `ErrForbiddenAddress`, and the recording dialer was never reached. The control `2a00:1450:...` is dialed on :443 only.
  - **Rebinding:** a TTL-0 flip from public to `127.0.0.1` gives one lookup per check and fails closed on the second check; a public A plus `::1` AAAA is refused; only the public address was ever dialed.
  - **Production worker end to end (`NewWorker` -> `NewDNSResolver` -> netguard -> checker):** 18 internal targets return `{"error":"no_public_address"}` in under 1 s, so no dial happened. Live, through web -> BullMQ -> consumer -> production tlsworker, 14 targets gave `no_public_address` (L3). The stub's query log shows only `*.poc-attacker.eu`.
  - **Worker auth:** missing, lower-case, `Basic`, truncated, double-space and upper-case tokens all get 401, and DNS is never queried.
  - **Host-cap claim race (DA-6):** an attacker sending 25 parallel requests every 15 s for 3 hours, using a Kv with real TTL expiry, caused 0 visitor 429s. Live, 30 parallel requests gave 1 checkId, all 202, and the visitor got 202. With a 5-minute dedupe and a cap of 12 per hour, one host cannot exceed the cap.
  - **XFF with hops=2:** client-prepended entries (`1.1.1.1`, `garbage`, `::1, , ,`, `unknown`) never change the identity. Two XFF header lines are joined correctly.
  - **Normalisation:** `::ffff:203.0.113.9`, `::FFFF:cb00:7109`, `0:0:0:0:0:ffff:…` and `0::ffff:…` share one key with `203.0.113.9`. SIIT and compatible forms all collapse into one bucket, so they cannot mint fresh keys. Zone IDs are ignored. No `isIP`-valid input makes `clientIdentity` throw.
  - **Worker cost of the widened suites:** a TLS 1.0 RSA-4096 key-transport 3DES handshake averages **9.5 ms** per check. crypto/tls refuses RSA keys above 8192 bits. A chain of 637 certificates checked against the 116 bundled roots took 14 ms. A trickling target is released at 5.005 s.
  - **UI injection through the new copy:**
    - `check-copy.ts` contains only constant strings, plus interpolation of zod enums (`kexGroup`, `resolvedFamily`) and an integer (`kexGroupId`).
    - `check-result.tsx` renders React text nodes only, and there is no `dangerouslySetInnerHTML` or `innerHTML` in `apps/web/src`.
    - The host is LDH-normalised before storage.
  - **`qr_e2e` seam:** `check-no-e2e.sh` reports `OK: production tlsworker has no qr_e2e code`. The live run used the production build, which ignores fixture names. `E2EMapHost` accepts only `*.e2e-fixture.eu` mapped to loopback.
  - **Production env:** with no `TRUSTED_PROXY_HOPS` and no opt-in, every API call returns 500 (`Invalid environment variables: TRUSTED_PROXY_HOPS`), so the app fails closed.
- Impact: none; recorded so the judge and later rounds do not repeat them.
- Reproduce: the run scripts above.
- Fix: none.
- Confidence: high

## Count by severity

CRITICAL 0, HIGH 0, MEDIUM 3 (RED-9, RED-10, RED-11), LOW 2 (RED-12, RED-13), INFO 3 (RED-14, RED-15, RED-16).
