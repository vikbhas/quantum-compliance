# ADR 0002: Free TLS checker (module 1)

- Status: Accepted. Review round 4 verdict: SHIP (`.reviews/tls-checker/round-4/verdict.md`)
- Date: 2026-12-14
- Plan: [docs/plans/tls-checker.md](../plans/tls-checker.md)
- Implements ADR 0001 §2 "Free TLS check" and closes the ADR 0001 §8 gap "exact SSRF denylist and egress firewall".

## Context

Module 1 lets an anonymous visitor enter one domain and see whether it already uses a
quantum-safe (ML-KEM hybrid) TLS key exchange, plus a certificate summary and an A-F grade.
The server opens an outbound connection to a host chosen by an untrusted user, so SSRF,
amplification against third parties and leakage of internal topology are the main risks.

## Decision

### 1. Flow and split of responsibilities

```
Browser -> POST /api/v1/tls-check {host}   (zod HostSchema, same-origin Origin, rate limits, dedupe)
        -> BullMQ "tls-check" (Redis)      -> 202 {checkId}
consumer (npm run worker:tls, separate Node program, concurrency 8)
        -> POST http://127.0.0.1:8081/v1/check  (Bearer TLS_WORKER_TOKEN, 12 s timeout)
Go worker: ValidateHost -> resolve once -> all answers public -> pin first -> dial :443 (Dialer.Control)
        -> one crypto/tls handshake -> Observation JSON (facts only)
consumer: zod-parse -> gradeTls() (packages/shared) -> Redis result, TTL 24 h
Browser polls GET /api/v1/tls-check/{checkId} (1 s, max 20)
```

- **Go observes, TypeScript grades.** `workers/tls/internal/checker` returns enums, numbers,
  booleans and timestamps only. `packages/shared/src/tls-grade.ts` is the single, pure grading
  function (rubric in plan §4), so Reports can reuse it and it is held to the 90% coverage gate.
- **One handshake, no application data.** `MinVersion` TLS 1.0, `MaxVersion` TLS 1.3,
  `CurvePreferences` = X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, X25519,
  P-256, P-384, P-521. The negotiated group is read from `ConnectionState().CurveID`.
  The TCP connection is closed directly after the handshake (not even close_notify is sent).
- **Cipher suites (round 2, TE-tls-checker-1).** `tls.Config.CipherSuites` is set explicitly to
  every suite in `tls.CipherSuites()` plus `tls.InsecureCipherSuites()`, **minus every RC4 suite**.
  No GODEBUG is used. This is standard-library configuration, not a primitive, and it is still
  one ClientHello on one connection with no enumeration or retry (the judge ruled this compatible
  with CLAUDE.md). It lets the checker observe legacy servers that offer only RSA key transport,
  TLS 1.0 RSA-kex or 3DES instead of reporting them as "not TLS". crypto/tls orders insecure
  suites last in the ClientHello, so a server that honours the client's order still negotiates
  ECDHE-AEAD (tested). **Side effect:** a server that enforces its own order and prefers RSA key
  transport is graded on that choice; that is a true statement about the server. An RC4-only
  server answers with an alert and gets `no_common_params` (F).
- **Handshake failure outcomes (round 3, DA-tls-checker-9).** F is given **only for positively
  observed facts**; a handshake the client could not finish for any other reason is not graded.
  `cappedConn` keeps the first 3 bytes read (no other parsing). A failed handshake is classified in
  this order:
  1. read cap exceeded, or crypto/tls refused a **certificate** message above its 262144-byte
     limit (it rejects it by its length header, before our equal read cap) -> `not_tls` (F,
     cert-chain bomb). Round 4 (TE-tls-checker-r3-2, PCR-16 narrowed): the 65536-byte limit
     crypto/tls applies to every other handshake message is a client limit, not a server fact,
     so it is not matched here and falls through to rule 8;
  2. timeout or context done -> `timeout` (no grade);
  2a. (round 4, SEC-tls-checker-27) the leaf certificate was seen in `VerifyConnection` and its
     RSA key is under 1024 bits -> `cert_key_too_small` (F, reason `weak_key`, one
     `tls.cert.weak-key` finding without `keySizeBits`). crypto/tls refuses such keys after
     `VerifyConnection` has run, in TLS 1.2 and 1.3, so the size is a positively observed fact.
     The rule is keyed on `leafRSABits`, recorded in `VerifyConnection`, never on error text. It
     sits above rule 3 because in TLS 1.2 our client answers a CertificateRequest before RSA key
     transport fails on the small key (DA-tls-checker-14). No GODEBUG is set: lowering the
     process-wide RSA minimum would also widen x509 chain verification (option b, rejected);
  3. the server requested a client certificate -> `client_cert_required` (no grade);
  4. the ClientHello was written and the peer closed or reset before sending **any** byte ->
     `closed_after_hello` (no grade; the UI names both causes: a temporary failure, or a
     server/middlebox that cannot handle a large post-quantum ClientHello, about 1.5 KB);
  5. the first bytes read are not a TLS record header (content type 0x14-0x17, major version 0x03)
     -> `not_tls` (F, "did not answer with TLS");
  6. a peer alert handshake_failure(40), protocol_version(70) or insufficient_security(71)
     **before** the certificate -> `no_common_params` (F, "refused every protocol version, cipher
     suite and key exchange offered");
  7. our client aborted because the server selected a version below TLS 1.0 (SSL 3.0) ->
     `no_common_params` (F);
  8. **everything else** -> `handshake_aborted` (no grade): any other alert (decode_error,
     illegal_parameter, internal_error, unrecognized_name, access_denied, ...), any alert after
     the certificate, EOF or reset after valid TLS bytes, a non-certificate handshake message
     above 64 KiB (for example a CertificateRequest with a very long CA list), and local parse or
     validation aborts (for example a leaf with a negative serial, which Go's x509 parser refuses).

  crypto/tls reports a peer alert (plaintext or an encrypted TLS 1.3 alert) as
  `*net.OpError{Op: "remote error"}` whose `Err` is the **unexported** `alert` type; on go1.27.5
  `errors.As(err, &tls.AlertError)` never matches it. The description is therefore read from
  `oe.Err` by its `uint8` kind. A bare `tls.AlertError` is not treated as a peer alert. Still one
  handshake: no retries and no extra connections.
- **mTLS asymmetry (TE-tls-checker-4).** `GetClientCertificate` records that a certificate was
  requested and sends an empty one. With TLS 1.2 the server aborts inside the handshake, so the
  result is `client_cert_required`. With TLS 1.3 the client's handshake completes before the
  server rejects the empty certificate, so the observation is returned and graded normally. Both
  are honest: in TLS 1.3 the checker really did see the negotiated parameters.
- **Certificate verification is recorded, not enforced.** `InsecureSkipVerify` is set only so an
  invalid certificate can still be graded; `VerifyConnection` runs `x509.Certificate.Verify`
  (explicit roots, intermediates from the peer) and `VerifyHostname` separately and records
  `chainValid` / `hostnameMatch`. Nothing is sent over the connection afterwards.
- **Explicit trust anchors only (round 2, DA-tls-checker-1/2).** `Verify` never gets `Roots: nil`
  or `x509.SystemCertPool()`. On darwin and Windows those select the platform verifier, which
  fetches the AIA (caIssuers) URL named in the peer's certificate over HTTP, outside netguard and
  `Dialer.Control` (reproduced by the judge on go1.27.5 darwin/arm64). With a pool built by
  `x509.NewCertPool()`, Go's pure verifier is used, which never touches the network. This is
  enforced by type: `checker.Options.Roots` is a `*trust.Anchors`, which can only be built from
  PEM or parsed certificates into a fresh pool, and `Check` returns `internal` before any DNS or
  dial when it is nil or empty. `server.NewWorker`, `cmd/tlsworker` and `cmd/tlscheck` refuse to
  start without usable anchors. A regression test runs `checker.Check` on a leaf whose AIA, OCSP
  and CRL URLs point at a loopback listener and asserts 0 requests and `chainValid: false`; it
  fails on darwin if `Verify` is given nil roots. No AIA fetching exists in Go (an offline
  intermediate bundle is deferred, D-3). The judge's ruling that `InsecureSkipVerify` is
  acceptable (SEC-tls-checker-10) depends on this control.
- **Root bundle provenance and update process.**

  | Field | Value |
  | --- | --- |
  | File | `workers/tls/internal/trust/mozilla-roots.pem`, embedded with `go:embed` |
  | Source | Mozilla NSS root store built into Node.js v22.23.5 (`require("tls").rootCertificates`), exported locally; no download |
  | Certificates | 116 |
  | SHA-256 | `c2929361a5be0afcf231461fa8b4b00e4454d49cfea9592c12089d8efdc8c64f` |
  | Exported | 2026-12-14 |

  Anyone with the same Node.js version can regenerate the identical file with
  `workers/tls/internal/trust/update-roots.sh`. A test pins the SHA-256 and the count
  (`trust.BundledSHA256`, `trust.BundledCount`). To update: upgrade Node.js to a release with a
  newer NSS store (or replace the file with another verifiable Mozilla export), run the script,
  update the three constants in `trust.go` and this table in the same change, and run the tests.
  Review this at least quarterly and whenever Mozilla distrusts a root.
  **Limitation (round 3, DA-tls-checker-11):** the bundle is a flat list of Mozilla roots
  **without** NSS partial-distrust (distrust-after) constraints. A certificate issued under such a
  root after its cutoff is therefore graded as chain-valid, although browsers reject it. Applying
  distrust-after dates from a CCADB-derived bundle is deferred as D-17 (docs/decisions/tls-checker.md).
  The bundle holds public CA certificates only; `.gitignore` excludes `*.pem` except this file, and
  `npm run dod:committable` fails if it is ever ignored again (SEC-tls-checker-15). Operators can instead
  point `TLS_WORKER_CA_BUNDLE` (worker) or `-ca-bundle` (CLI) at an absolute PEM path; a missing,
  empty, oversized (> 4 MiB) or unparsable bundle stops the process at start.
- **Toolchain check (requested in plan review).** The pinned toolchain `go1.27.5` defines
  `tls.X25519MLKEM768` (4588), `tls.SecP256r1MLKEM768` (4587), `tls.SecP384r1MLKEM1024`
  (4589) and `tls.MLKEM1024` (514). All four are offered; tests negotiate each of them against a
  Go server. Pure ML-KEM-1024 is a post-quantum group (grade A row) since round 2 (TE-tls-checker-2);
  it is referenced as `tls.CurveID(514)` because the module language is go1.26.
  `go.mod` declares language `go 1.26`, so the go1.27-only `x509.MLDSA*` constants are matched
  by their `String()` names instead of being referenced.

- **What the letter grades (round 2, DA-tls-checker-4).** The A-F letter grades the **one
  connection the checker negotiated** with one address of the domain (key exchange, protocol,
  certificate). Because there is exactly one handshake and no enumeration, it cannot say whether
  older TLS versions or weaker ciphers are *also* enabled, or what other addresses serve. The UI
  labels the letter "Grade of the connection we negotiated" and shows a scope note with every
  observed connection (which also says the grade does not mean the certificate is quantum-safe;
  since round 3, TE-tls-checker-r2-9, not on failures without an observation). **Reports must not reuse this
  letter as a configuration grade**; a configuration grade needs a separate, enumerating scan of
  a verified domain.

### 2. SSRF defence (workers/tls/internal/netguard)

1. Hostname only, validated twice (zod `HostSchema` and Go `ValidateHost`, same rules): LDH
   labels, 2+ labels, <= 253 chars, numeric TLDs rejected (blocks `127.1`, `0x7f.1`, `2130706433`),
   reserved TLDs rejected (`localhost local internal test invalid example onion arpa lan home corp
   intranet`). IDNs are converted to A-labels with the WHATWG URL host parser (same UTS-46
   processing as `node:url` `domainToASCII`, but it also runs in the browser).
2. Port is the constant 443. There is no user-controlled port, scheme or path.
3. Resolve once with a pure-Go resolver that only dials `TLS_WORKER_DNS` (default Quad9
   `9.9.9.9:53`), with a rooted name (`host.`), so search domains (`*.svc`, corporate suffixes)
   are never appended. 3 s timeout; more than 16 answers fails the check.
4. Allowlist = global unicast minus the denylist below, after `netip.Addr.Unmap()`. Zoned
   addresses are rejected. An IPv6 address must also be inside `2000::/3` (the only space IANA
   allocates for global unicast), so SRv6 `5f00::/16`, unallocated `4000::/2`, `1::/16` and the
   SIIT-style `::ffff:0:0:0/96` are refused before the denylist is consulted (round 2,
   SEC-tls-checker-4). If ANY answer is denied, the check fails (`no_public_address`).
   - IPv4: `0/8 10/8 100.64/10 127/8 169.254/16 172.16/12 192.0.0/24 192.0.2/24 192.88.99/24
     192.168/16 198.18/15 198.51.100/24 203.0.113/24 224/4 240/4 255.255.255.255/32 168.63.129.16/32`
   - IPv6: `::/128 ::1/128 ::/96 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23
     2001:db8::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8 fd00:ec2::254/128 3fff::/20`
   - `::/96` (deprecated IPv4-compatible, e.g. `::127.0.0.1`) is an addition to the plan's list:
     Go classes those addresses as global unicast.
   - `3fff::/20` (documentation, RFC 9637) lies inside `2000::/3`, so it is denied explicitly.
   - Operators can add CIDRs with `TLS_WORKER_DENY_CIDRS` (e.g. the VPC range). Nothing can remove one.
5. The first answer is pinned. `Guard.Dial` refuses a non-public address or a port other than
   443 before dialing, and `net.Dialer.Control` re-checks the literal socket address before
   `connect()`. There is no second lookup and no proxy.
6. Budgets: DNS 3 s, connect 4 s, handshake 5 s, whole job 10 s; reads are capped at 256 KiB
   by a counting `net.Conn` wrapper (certificate-chain bomb).
7. Errors are folded to `dns_failed | no_public_address | connect_failed | timeout | not_tls |
   internal | closed_after_hello | no_common_params | client_cert_required | handshake_aborted |
   cert_key_too_small` (`closed_after_hello`, `no_common_params` and `client_cert_required` since
   round 2, `handshake_aborted` since round 3, `cert_key_too_small` since round 4; only `not_tls`,
   `no_common_params` and `cert_key_too_small` are graded, F, see §1). A forbidden address is reported as `no_public_address`, so the API is not an
   oracle for internal DNS. No IP, raw error or certificate text is ever returned.
8. **Egress firewall (deploy layer 2, not testable in CI).** The worker's network may only open
   tcp/443 to the internet and udp+tcp/53 to the configured resolver. RFC 1918, link-local,
   CGNAT and cloud metadata ranges are denied at the network layer as well. See README.
9. **Test seam.** Loopback mapping exists only in `netguard_e2e.go` behind the `qr_e2e` build tag,
   accepts only `*.e2e-fixture.eu` hostnames and loopback targets, and is used by
   `cmd/tlse2e` (Playwright backend). `check-no-e2e.sh` (CI) builds the production `tlsworker`
   and fails if it contains the `qr_e2e` marker string or any `netguard.e2e*` symbol, with a
   positive control on the e2e build. There is no runtime flag or env var that relaxes netguard.

### 3. Worker authentication (closes SEC-scaffold-9)

`POST /v1/check` requires `Authorization: Bearer $TLS_WORKER_TOKEN`, compared as SHA-256
digests with `crypto/subtle.ConstantTimeCompare`. The worker **refuses to start without a token
of at least 32 characters on any address**, including loopback. This is stricter than the plan
("non-loopback only"): any local program could otherwise use the worker as a TLS prober. Bodies
are capped at 1 KiB, decoded strictly, and host/checkId are re-validated. At most 8 checks run
concurrently. The **Go worker's** logs carry checkId, host, outcome and duration only (never the
caller IP or headers); the web app's logs additionally carry the pseudonymous `client` field (§4, §5).

### 4. Abuse limits (apps/web, Redis)

- Per client: 10/min and 50/UTC day. Client key = `HMAC(HMAC(RATE_LIMIT_HMAC_KEY, utc-day),
  identity)`, so keys rotate daily and no raw IP is stored. The identity is normalised first
  (round 2, SEC-tls-checker-2): IPv4 per address, IPv4-mapped IPv6 unmapped to IPv4, every other
  IPv6 address masked to its /64. The IP comes from `X-Forwarded-For` only through
  `TRUSTED_PROXY_HOPS` proxies (rightmost-N). Limits apply before the body is parsed.
- **Proxy hops are mandatory in production (round 2, SEC-tls-checker-1).** `env.ts` refuses to
  start in production unless `TRUSTED_PROXY_HOPS` is 1..10, or `QR_ALLOW_NO_PROXY=1` explicitly
  accepts 0. Requests whose client IP cannot be derived are **not** put in one shared per-client
  bucket (that let one abuser lock out every visitor). They share a separate global ceiling of
  120/min and 5000/day (`LIMITS.unidentified*`), and a rate-limited warning
  (`tls_check_client_ip_missing`, at most once a minute) is logged when proxies are trusted but
  no IP was found. The per-host cap, dedupe, queue cap and worker concurrency still bound the
  outbound load.
- Per target host: 12 **jobs**/hour across all users; same host within 5 minutes reuses the
  earlier checkId (dedupe, `SET NX`). Since round 2 (DA-tls-checker-6) only the request that wins
  the dedupe claim is counted; if it exceeds the cap, the claim is released and it gets 429, so a
  burst of parallel requests cannot lock a host for an hour.
- Logging (threat R1, round 2, SEC-tls-checker-6): queued, deduped and rejected events (including
  the per-client 429, outcome `client_rate_limited`) carry `client` = the first 16 hex characters
  of the daily-rotating client key (or `unidentified`), never an IP.
- Queue depth >= 500 -> 503. Same-origin `Origin` header required on POST (403 otherwise).

### 5. Data and retention (GDPR)

Redis only: `tlscheck:result:{checkId}` 24 h, `tlscheck:host:{host}` 5 min, `tlscheck:rl:*`
<= 24 h. BullMQ jobs are removed on completion or failure. Stored: host + observation, no IP,
user agent or cookie. Logs: checkId, host, outcome, duration and, in the web app, `client`
(14-day retention target at the sink, D-9). **`client` is pseudonymous personal data**
(round 3, SEC-tls-checker-20): it is the first 16 hex characters of the daily client key
`HMAC(HMAC(RATE_LIMIT_HMAC_KEY, utc-day), identity)`. Anyone who holds `RATE_LIMIT_HMAC_KEY` can
reverse it for IPv4 by brute force over the 2^32 addresses. `RATE_LIMIT_HMAC_KEY` must therefore be
access-restricted like a re-identification key (secret store, no log or developer access). A
random per-day log-only key is deferred (D-9 extended).
Result pages and APIs send `X-Robots-Tag: noindex` and `Cache-Control: no-store`.
The UUIDv4 checkId is a capability for **one host and its 5-minute dedupe window, not per
user** (round 2, SEC-tls-checker-7 / RED-tls-checker-4): anyone who submits the same host within
5 minutes receives the same checkId (anti-amplification), and so learns that the host was
checked recently and the result. The data is public TLS facts about that host; per-user
capabilities are not needed for it. There is no listing endpoint.

### 6. Browser hardening (closes SEC-scaffold-3, r2-1, r2-2)

- **CSP:** `src/proxy.ts` sets a per-request nonce with `'strict-dynamic'`; production
  `script-src` has no `'unsafe-inline'` or `'unsafe-eval'`. Pages are dynamically rendered
  (`connection()` in the root layout) so every response gets a fresh nonce. API responses get
  `default-src 'none'`. Styles still allow `'unsafe-inline'` (no script execution).
- **Env ban (r2-1):** `no-restricted-globals` for `process`/`global`, selectors for
  `globalThis[...]`, `import("(node:)process|module")`, `require(...)`, `node:module` imports,
  and `linterOptions.noInlineConfig`, so `eslint-disable` comments have no effect. A
  lint-independent Vitest grep (`process-grep.test.ts`) fails on the word `process` outside
  `env.ts`, `runtime.ts` (signals/exit only, never env) and the named config files.
- **App URL (r2-2):** origin only (no userinfo/path/query/fragment) in every environment;
  https-only in production unless `QR_E2E_ALLOW_HTTP_LOOPBACK=1` AND the host is loopback.

### 7. Consumer runtime

The consumer is a TypeScript entry point run with `node --import tsx` (`npm run worker:tls`), so
it reuses the shared zod schemas and grading code without a separate build. After SIGTERM or
SIGINT it takes no new check, stores the results of running ones and ends with exit code 0. If
Redis does not answer, it may wait without a limit; another signal after 2 s ends it (ADR 0003
§1, "End of the maintenance worker"). A signal while the program is still loading ends it at
once, with the signal's default effect. `tsx` is a runtime dependency of `apps/web`. A bundled
build can replace it later without changing behaviour.

## Consequences

- Positive: the outbound surface is one handshake on 443 to a pinned, public address, with two
  independent validation layers plus a network firewall; grading is deterministic and testable;
  results expire after 24 h.
- Negative: Redis is now required for the web app; production must state its proxy topology
  (`TRUSTED_PROXY_HOPS`), and a deployment where clients can bypass the proxies lets them choose
  their rate-limit identity (README); unidentified clients share one high global ceiling, so a
  flood of them can still exhaust that ceiling for other unidentified clients (never for
  identified ones). With `QR_ALLOW_NO_PROXY=1` (round 3, SEC-tls-checker-26 / RED-tls-checker-10)
  **every** visitor is unidentified, so any single client can exhaust the shared ceiling
  (120/min, 5000/day until 00:00 UTC) for everyone, even with invalid requests (D-15); dynamic rendering for every page (CSP nonces) costs some caching; goldens
  assume AES-capable CPUs (TLS 1.3 suite order) in CI; the pinned root bundle must be refreshed by
  hand (§1); the letter grade covers one negotiated connection only (§1).
- OCSP/CT, cipher enumeration, other ports, STARTTLS, CAPTCHA and PDF export stay out of scope.

## Alternatives considered

- **Grading in Go:** rejected; Reports needs the same logic in TS, and one implementation is easier to audit.
- **Verifying certificates during the handshake (fail on invalid):** rejected; invalid certificates
  are exactly what the grade must show.
- **Token optional on loopback:** rejected (see §3).
- **Runtime env var to allow loopback in tests:** rejected; a build tag cannot be flipped in production.
- **Postgres storage for free checks:** deferred; no table is needed for a 24 h result.
