# Plan: tls-checker (module 1, free public TLS grade)

Branch `feat/tls-checker`. Implements ADR 0001 §2 "Free TLS check" and closes the ADR 0001 §8 gap
"exact SSRF denylist and egress firewall". New ADR: [`docs/adr/0002-tls-checker.md`](../adr/0002-tls-checker.md) (design decisions from §2 and §5; test plan in §9).

## 1. Goal, scope, non-goals
**Goal:** a visitor enters one domain and gets: negotiated TLS version, cipher suite, key-exchange group,
whether a post-quantum key exchange (ML-KEM hybrid such as **X25519MLKEM768**, or pure ML-KEM-1024) was negotiated (yes/no), leaf cert public-key algorithm + size, signature
algorithm, expiry, chain/hostname validity, an A–F grade with reason codes, and `Finding[]`.
**In scope:** web form + result page, 2 API routes, BullMQ `tls-check` queue + consumer, Go worker
`POST /v1/check`, SSRF guard, rate limits, grading in `packages/shared`, fixtures, tests, ADR 0002.
**Out of scope:** more than one handshake per check, cipher/version enumeration, ports other than 443,
IP literals, STARTTLS, HTTP requests of any kind (so no redirects to follow), deep scans,
domain verification, Postgres tables (results are only in Redis, TTL 24 h), PDF/email lead gate,
accounts, CBOM export, CAPTCHA (left as a follow-up if abuse shows up), OCSP/CT checks.

## 2. Architecture and data flow
```
Browser -> POST /api/v1/tls-check {host}            (apps/web route: zod, Origin check, rate limit)
        -> dedupe: same host checked < 5 min ago? return that checkId
        -> BullMQ add("tls-check", {checkId, host}) -> 202 {checkId}
consumer (apps/web/src/server/tls-check/consumer.ts, separate Node process, concurrency 8)
        -> POST http://127.0.0.1:8081/v1/check {checkId, host} (bearer token, 12 s timeout)
Go worker: re-validate host -> resolve A/AAAA once -> ALL addrs must be public -> pin first one
        -> dial pinned IP:443 (Dialer.Control re-checks it) -> one crypto/tls handshake, SNI=host
        -> TlsObservation JSON (facts only, no grading)
consumer: zod-parse observation -> gradeTls(obs) (packages/shared) -> Redis result, TTL 24 h
Browser polls GET /api/v1/tls-check/{checkId} (1 s, max 20 polls) -> result page
```
Grading stays in TS (`packages/shared`, pure, 90% coverage gate, reusable by Reports). Go only observes.
The handshake sets `InsecureSkipVerify: true` **only** so invalid certs can still be graded, then runs
`x509.Certificate.Verify` (explicit pinned roots from `internal/trust`, never nil or system roots; round 2)
and `VerifyHostname` inside `VerifyConnection` and records the outcome. No data is sent after the handshake; the connection is closed straight away.
Client config: `MinVersion: TLS 1.0`, `MaxVersion: TLS 1.3`, cipher suites = `tls.CipherSuites()` +
`tls.InsecureCipherSuites()` minus RC4 (round 2, TE-1), explicit `CurvePreferences` starting with the three
ML-KEM hybrids, then pure ML-KEM-1024, then classical groups, and the group read from
`ConnectionState().CurveID`. CurveIDs map to an enum. Unknown IDs become `"unknown"` plus a numeric
`kexGroupId`.

## 3. API contract (zod, `packages/shared/src/tls-check.ts`)
- `HostSchema`: string 1–253, trimmed, lowercased, trailing dot stripped, IDN to A-label (`domainToASCII`),
  LDH labels 1–63 with no leading/trailing `-`, at least 2 labels, TLD must not be all-numeric (this blocks
  `127.1`, `0x7f.1`, `2130706433`), no `:`/`/`/`@`/`[`, reserved TLDs rejected (`localhost local internal test
  invalid example onion arpa lan home corp intranet`). The Go side checks the same rules again (`netguard.ValidateHost`).
- `POST /api/v1/tls-check` body `{host}` (`.strict()`, JSON only, ≤1 KiB, same-origin `Origin` required)
  → `202 {checkId: uuid, status: "queued"}` | `400 {error: "invalid_host"}` | `403 {error: "forbidden_origin"}`
  | `429 {error: "rate_limited", retryAfterSeconds}` | `503 {error: "busy"}`.
- `GET /api/v1/tls-check/{checkId}` (uuid-validated) → `200 TlsCheckResponse` | `404 {error: "not_found"}`.
  `TlsCheckResponse = ScanResult (kind "tls-public") & { tls?: TlsObservation, gradeReasons: GradeReason[] }`.
- `TlsObservation`: `{ tlsVersion: "1.0"|"1.1"|"1.2"|"1.3", cipherSuite: enum, kexGroup: enum
  ("X25519MLKEM768"|"SecP256r1MLKEM768"|"SecP384r1MLKEM1024"|"MLKEM1024"|"X25519"|"P-256"|"P-384"|"P-521"|"none"|"unknown"),
  kexGroupId: int, x25519mlkem768: boolean, cert: { publicKeyAlgorithm: "RSA"|"ECDSA"|"Ed25519"|"ML-DSA"|"unknown",
  keySizeBits: int, signatureAlgorithm: enum, notBefore, notAfter: iso, chainValid: boolean, hostnameMatch: boolean },
  resolvedFamily: "ipv4"|"ipv6" }`. **No attacker-controlled free text** (no subject/issuer/SAN strings, no IP).
  Cross-field refinements (round 2, TE-10): TLS 1.3 requires a `TLS_AES_*`/`TLS_CHACHA20_*` suite and TLS 1.0-1.2
  forbid them; PQ groups require TLS 1.3; `kexGroup: "none"` requires TLS <= 1.2.
- `error` codes when `status: "failed"`: `dns_failed | no_public_address | connect_failed | timeout |
  not_tls | internal | closed_after_hello | no_common_params | client_cert_required | handshake_aborted |
  cert_key_too_small`.
  F is given only for positively observed facts (round 3, DA-tls-checker-9). `forbidden_address` is folded into
  `no_public_address` so the response is not an oracle.

  Classification order in `checker.classifyHandshake` (round 4): rule 1 (read cap / 262144-byte certificate
  message), 2 (timeout), **2a (`cert_key_too_small`)**, 3 (`client_cert_required`), 4 (`closed_after_hello`),
  5 (first bytes not TLS), 6 (parameter alert before the certificate), 7 (version below TLS 1.0), 8 (everything
  else). Rule 2a sits above rule 3 because in TLS 1.2 our client answers a CertificateRequest before RSA key
  transport fails on the small key (DA-tls-checker-14).

  | Code | Graded | Meaning (classification order in `checker.classifyHandshake`) |
  |---|---|---|
  | `not_tls` | F (`handshake_failed`) | Read cap exceeded, or crypto/tls refused a **certificate** message above its 262144-byte limit (cert-chain bomb; round 4 narrowed PCR-16: the 64 KiB limit on other messages is not matched); or the first bytes read are not a TLS record header (content type 0x14-0x17, major version 0x03). |
  | `timeout` | no | Handshake deadline or job budget reached. |
  | `cert_key_too_small` | F (`weak_key`, plus one `tls.cert.weak-key` finding) | Rule 2a: the leaf certificate was seen in `VerifyConnection` and its RSA key is under 1024 bits (`leafRSABits`), which standard clients refuse, so the handshake could not complete (SEC-tls-checker-27). Keyed on the recorded fact, never on error text. No GODEBUG. |
  | `client_cert_required` | no | The server requested a client certificate and the handshake then failed (mutual TLS; TLS 1.2 only, see ADR 0002). |
  | `closed_after_hello` | no | ClientHello sent, peer closed or reset before any byte (temporary failure or a server/middlebox that cannot handle a large PQ ClientHello). |
  | `no_common_params` | F (`handshake_failed`) | Peer alert handshake_failure(40), protocol_version(70) or insufficient_security(71) **before** the certificate, or the server selected a version below TLS 1.0 (e.g. SSL 3.0). |
  | `handshake_aborted` | no | Everything else after valid TLS bytes: any other alert, any alert after the certificate, EOF/reset mid-handshake, a non-certificate handshake message above crypto/tls's 64 KiB limit (e.g. a large CertificateRequest CA list, TE-tls-checker-r3-2), or a certificate/message a standard client could not parse or validate (e.g. a negative serial). |
  | `dns_failed`, `no_public_address`, `connect_failed`, `internal` | no | Not evidence about the TLS configuration. |
- Worker: `POST /v1/check` `{checkId, host}` → `200 {observation}` | `200 {error: code}`; requires
  `Authorization: Bearer $TLS_WORKER_TOKEN` (constant-time compare), and refuses to start on a non-loopback addr without a token.

## 4. Grading rubric (deterministic; final = worst cap via `worseGrade`, start at A)
| Cap | Condition (any) | Reason code |
|---|---|---|
| F | handshake failed / not TLS / no common parameters; TLS 1.0 or 1.1; chain invalid; hostname mismatch; expired or not yet valid; RSA < 2048; ECDSA < 256; SHA-1/MD5 signature | `handshake_failed`, `legacy_tls`, `cert_untrusted`, `cert_hostname`, `cert_expired`, `weak_key`, `weak_signature` |
| E | TLS 1.2 with a non-AEAD (CBC) suite; TLS <= 1.2 without (EC)DHE (`kexGroup: none`, RSA key transport) | `non_aead_cipher`, `no_forward_secrecy` |
| D | cert valid but expires in ≤ 7 days | `cert_expiring` |
| C | TLS 1.2 (AEAD, ECDHE) | `no_tls13` |
| B | TLS 1.3 with a classical-only group | `classical_kex` |
| A | TLS 1.3 + post-quantum group (X25519MLKEM768, another ML-KEM hybrid, or pure MLKEM1024) + no caps above | none |

`weak_key` also applies to the worker error `cert_key_too_small` (RSA leaf < 1024 bits seen, handshake refused by
the client): F, reason `weak_key`, one `tls.cert.weak-key` finding with `algorithm: "RSA"`, no `keySizeBits`, and
evidence `publicKeyAlgorithm=RSA keySizeBits<1024` (round 4, SEC-tls-checker-27). The other graded errors keep
`handshake_failed` with no findings.
Unparsable `notBefore`/`notAfter` count as `cert_expired` (fail closed, round 2 TE-8). An `unknown` group keeps the B
cap but its finding says `quantumRisk: unknown` (TE-7). The letter grades the one negotiated connection, not the
server's configuration (DA-4); the UI says so and Reports must not reuse it as a configuration grade.
Certificate quantum vulnerability (RSA/ECDSA) produces a finding (`quantumRisk: vulnerable`) but **no cap**,
because no PQ WebPKI certificates exist yet. Days are computed from the job's `finishedAt` (injected clock in tests).
Findings (rule IDs): `tls.kex.classical-only`, `tls.version.legacy`, `tls.cipher.non-aead`,
`tls.cert.quantum-vulnerable-key`, `tls.cert.weak-key`, `tls.cert.weak-signature`, `tls.cert.invalid`, `tls.cert.expiring`.

## 5. SSRF defence (`workers/tls/internal/netguard`)
1. **Input:** hostname only, validated in web and Go. Port is fixed at 443 and cannot be set by the user. IP literals are rejected.
2. **Resolve once** with `net.Resolver` pointed at a configured public recursive resolver (`TLS_WORKER_DNS`,
   so cluster DNS and `*.svc`/search domains are never used); 3 s timeout, max 16 addrs, CNAME chain depth via resolver only.
3. **Allowlist = global unicast minus denylist**, applied after `netip.Addr.Unmap()` (catches `::ffff:127.0.0.1`).
   IPv6 must also be inside `2000::/3` before the denylist applies (round 2, SEC-4).
   Deny v4: `0/8 10/8 100.64/10 127/8 169.254/16 172.16/12 192.0.0/24 192.0.2/24 192.88.99/24 192.168/16
   198.18/15 198.51.100/24 203.0.113/24 224/4 240/4 255.255.255.255/32 168.63.129.16/32` (Azure wireserver).
   Deny v6: `::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16
   fc00::/7 fe80::/10 fec0::/10 ff00::/8 fd00:ec2::254/128 3fff::/20` (plus `::/96`, PCR-2). Operators can **add** CIDRs (`TLS_WORKER_DENY_CIDRS`, e.g. own VPC); there is no way to remove one.
   **If any resolved address is denied, the whole check fails** (blocks mixed public+private records).
4. **Pin + rebinding:** dial the chosen `netip.AddrPort` directly. `net.Dialer.Control` re-validates the
   actual socket address before `connect()`. There is no second DNS lookup, no proxy (`Proxy` unused, env proxies ignored).
5. **No redirects:** no HTTP is ever spoken. Only the TLS handshake happens, then close.
6. **Timeouts/size:** DNS 3 s, connect 4 s, handshake 5 s, whole job 10 s (context); conn deadline set; reads
   capped at 256 KiB via a counting `net.Conn` wrapper (cert-chain bomb).
7. **Rate limits (Redis, apps/web):** per client 10/min and 50/day, keyed by `HMAC(daily-rotating key, identity)`
   where identity is the IPv4 address, the unmapped IPv4 of a mapped IPv6, or the IPv6 /64 (round 2, SEC-2)
   (IP taken from `x-forwarded-for` only through `TRUSTED_PROXY_HOPS`, which production requires to be >= 1 unless
   `QR_ALLOW_NO_PROXY=1`, SEC-1). Requests with no derivable IP share a separate global ceiling of 120/min and
   5000/day, never the per-client bucket. Per target host 12 **jobs**/hour across all users, counted only for the
   request that wins the dedupe claim (DA-6), plus 5-min result dedupe (anti-amplification); global queue depth
   500 → 503; consumer concurrency 8.
8. **Egress firewall (deploy layer 2):** the worker network allows only tcp/443 to the internet and udp+tcp/53 to the
   configured resolver. RFC1918 and metadata are denied. Documented in ADR 0002 and README; not testable in CI.
9. **Test seam:** loopback/port overrides exist only in `netguard_e2e.go` behind the build tag `qr_e2e`. CI asserts that
   the production binary does not contain the `qr_e2e` symbol, so there is no runtime env var that disables the guard.

## 6. Data retention / GDPR
Redis only: `tlscheck:result:{checkId}` with TTL 24 h (stricter than the ADR's 30 days, because there is no Postgres table yet);
`tlscheck:host:{host}` dedupe 5 min; rate-limit keys ≤ 24 h, HMAC'd and never raw IPs. Stored data: host plus the observation.
No IP, UA or cookies. Logs: checkId, host, outcome code, duration, and `client` = first 16 hex chars of the
daily-rotating HMAC client key (round 2, R1); never an IP (host may be personal data, e.g. `jane-doe.de`, so
logs keep 14 days). Result pages send `X-Robots-Tag: noindex` and `Cache-Control: no-store`. The checkId (UUIDv4) is
a capability for **one host and its 5-minute dedupe window, not per user**: anyone who submits the same host within
5 minutes gets the same checkId (round 2, SEC-7/RED-4).

## 7. Threat model (STRIDE)
| # | Component | Threat | Control |
|---|---|---|---|
| S1 | worker | Rogue caller uses worker as SSRF proxy | loopback bind, bearer token, not internet-routable |
| S2 | netguard | DNS rebinding / TTL-0 swap to 169.254.169.254 | resolve once, pin IP, `Dialer.Control` recheck |
| T1 | API | Crafted host (`127.1`, `[::1]`, `a@b`, IDN homoglyph, `x.internal`) | zod + Go revalidation, fuzz tests |
| T2 | consumer | Malicious worker/TLS output tampers the result | zod-parse observation; enums only; grade computed in TS |
| R1 | API/consumer | Abuse cannot be traced | structured log of checkId+host+outcome; truncated daily HMAC client key on queued, deduped and rejected events (incl. client 429), 14 days |
| I1 | API | Internal topology oracle (private vs public DNS) | single `no_public_address` code; no IP in response |
| I2 | result page | Leakage of other users' checks | unguessable UUID, noindex, no listing endpoint, 24 h TTL. The checkId is shared by everyone who checks the same host within 5 min (dedupe); results are public TLS facts about that host |
| I3 | logs | PII/IPs in logs | no IPs; HMAC keys only; slog redaction test |
| D1 | API | Flooding / using us to hammer a third party; locking out other visitors | per-client (IPv6 /64) + per-target (jobs) limits, separate ceiling for unidentified clients, required proxy hops in prod, dedupe, queue cap, one handshake |
| D2 | worker | Slowloris target, huge cert chain | per-phase timeouts, 10 s budget, 256 KiB read cap, concurrency 8 |
| E1 | worker | Reaching metadata/VPC to escalate cloud privileges | denylist + mapped-v6 unmap + IPv6 `2000::/3` allowlist + egress firewall + deny-CIDR env |
| S3 | worker | OS certificate verifier fetches attacker AIA/OCSP URLs outside netguard (DA-1) | explicit pinned root pool only (`internal/trust`), never nil/system roots; loopback AIA regression test |
| E2 | build | Test bypass shipped to prod | `qr_e2e` build tag only; CI symbol check |
| X1 | UI | Report/HTML injection via cert fields or host | no free-text cert fields; React escaping; no `dangerouslySetInnerHTML`; CSP |

Scanner abuse cases: **SSRF** (§5). **Unowned targets:** one normal handshake on 443, the same as what a browser does, with per-target cap and dedupe;
no enumeration. **Repo token leakage / zip-clone bombs:** N/A, no repo access. The analogue is the cert-chain byte cap.
**Report injection:** covered by X1.

## 8. Files
Create: `packages/shared/src/{tls-check.ts,tls-grade.ts,tls-check.test.ts,tls-grade.test.ts,tls-golden.test.ts}`;
`apps/web/src/app/api/v1/tls-check/route.ts`, `.../[checkId]/route.ts`; `apps/web/src/app/check/page.tsx`,
`apps/web/src/app/check/[checkId]/page.tsx`; `apps/web/src/server/tls-check/{queue.ts,consumer.ts,rate-limit.ts,
client-ip.ts,store.ts}` + `*.test.ts`; `apps/web/e2e/tls-check.spec.ts`; `workers/tls/internal/netguard/{netguard.go,
netguard_test.go,netguard_e2e.go,fuzz_test.go}`; `workers/tls/internal/checker/{observe.go,observe_test.go,
openssl_integration_test.go}`; `fixtures/<rule-id>/{positive,negative,golden.json,README.md}` for the 8 rules;
`docs/adr/0002-tls-checker.md`; `.env.example` entries.
Modify: `workers/tls/internal/checker/checker.go` (`Check(ctx, host, Options)` with injectable resolver/dialer/clock),
`internal/server/server.go` (`POST /v1/check`, auth), `cmd/tlsworker/main.go`, `cmd/tlscheck/main.go` (+ tests; drop exit 3),
`packages/shared/src/index.ts`, `apps/web/src/lib/env.ts` (`REDIS_URL`, `TLS_WORKER_URL`, `TLS_WORKER_TOKEN`,
`RATE_LIMIT_HMAC_KEY`, `TRUSTED_PROXY_HOPS`), `apps/web/package.json` (`bullmq`, `ioredis`, script `worker:tls`),
`apps/web/src/app/page.tsx` (form), `.github/workflows/ci.yml` (Redis service, `qr_e2e` worker for e2e, symbol check),
`README.md`, `CHANGELOG.md`.

## 9. Test plan
- **Go unit (`-race`, ≥90%):** netguard table tests covering every deny CIDR edge (first/last addr), mapped v6, NAT64, 6to4,
  Teredo, mixed public+private answers, >16 answers, resolver timeout; `Dialer.Control` rejects a private addr even
  if the resolver is bypassed; fuzz seeds for `ValidateHost`/`IsPublic`. checker: in-process `httptest`-style TLS
  servers on loopback (guard injected via Options) for these cases: X25519MLKEM768-only, X25519-only, P-256 HRR, TLS 1.2 AEAD,
  TLS 1.2 CBC, TLS 1.0, expired cert, wrong hostname, self-signed, RSA-1024, SHA-1 sig, slowloris (hangs → timeout),
  oversized chain (cap), plaintext server (`not_tls`). Certs are **generated at test time** (never committed).
  Each case is compared to a golden observation JSON (volatile dates normalised).
- **Integration (tag `integration`, skips if `openssl` 3.5 is absent):** `openssl s_server -groups X25519MLKEM768` →
  Go observes X25519MLKEM768. `openssl s_client -groups X25519MLKEM768` against the Go test server agrees.
- **TS unit (Vitest):** HostSchema accept/reject corpus (IDN, trailing dot, numeric TLD, reserved TLDs, 254 chars);
  `gradeTls` covering every row plus combinations (worst cap wins); golden test running each `fixtures/tls.*/{positive,negative}/*.json`
  observation through `gradeTls` → equals `golden.json` (negative `[]`); route handlers (400/403/429/503/202/404) with mocked Redis/queue;
  rate-limit key never contains a raw IP; consumer rejects a malformed worker response.
- **Fixtures:** 8 rule folders, each with ≥1 positive and ≥1 negative observation JSON and `golden.json`.
- **E2E (Playwright, CI with Redis + `qr_e2e` worker + local Go TLS server):** (1) submit `pq.e2e-fixture.eu`
  (static-mapped to loopback in the `qr_e2e` build) → grade A, "Post-quantum key exchange: yes (X25519MLKEM768)", connection-grade label and scope note; (2) classical host → grade B;
  (3) `localhost`, `127.0.0.1`, `169.254.169.254`, `[::1]`, `example.internal` → 400 and the UI error, with no job enqueued (BullMQ counts and event stream unchanged);
  (4) 11th request/min → 429; (5) result page has `noindex` and `no-store`.

## 10. Acceptance criteria
- [ ] `npm run dod` passes (lint, typecheck, test, e2e, go vet, `go test -race`, coverage ≥90%, audit, govulncheck, semgrep, gitleaks)
- [ ] One handshake per check (test counts accepted conns == 1), port fixed at 443, no HTTP bytes sent
- [ ] All deny CIDRs in §5 have Go tests; mapped-v6 and mixed-answer cases fail closed
- [ ] Rebinding test: resolver returns public then private → connection only goes to the pinned public IP
- [ ] `qr_e2e` code absent from production binary (CI check); there is no env var that disables netguard
- [ ] Grading is purely in `packages/shared/src/tls-grade.ts`; every rubric row has a test; golden fixtures pass
- [ ] `x25519mlkem768` is true only when `CurveID == X25519MLKEM768` (OpenSSL cross-check passes where available)
- [ ] Responses contain no IPs, no raw error strings, no cert free text; logs contain no client IPs
- [ ] Redis TTLs: result 24 h, dedupe 5 min, rate-limit ≤24 h (unit-tested)
- [ ] ≥1 Playwright e2e for the happy path plus the SSRF rejection e2e
- [ ] ADR 0002 written; README (deployment egress rules) and CHANGELOG updated

## Plan change requests

Raised by the builder in round 1. None of these weakens a control; each is recorded so the
reviewers and the judge can accept or reject it.

1. **Worker token required on every address** (plan §3 said non-loopback only). Stricter; also
   closes SEC-scaffold-9 without a loopback exception. `cmd/tlsworker` refuses to start without
   a token of >= 32 chars.
2. **Extra deny prefix `::/96`** (IPv4-compatible IPv6, e.g. `::127.0.0.1`), which Go classes as
   global unicast. Addition only.
3. **IDN conversion uses the WHATWG URL host parser** instead of `node:url` `domainToASCII`
   (same UTS-46 algorithm) so `HostSchema` also runs in the browser bundle. Inputs whose label
   count changes during parsing (IPv4 shorthands, full-width dots) are rejected.
4. **`tsx` added as a runtime dependency** of `apps/web` to run the consumer
   (`npm run worker:tls`) from TypeScript source. The plan listed only `bullmq` and `ioredis`.
5. **Body errors (non-JSON, wrong content type, > 1 KiB, extra fields) all return
   `400 {error: "invalid_host"}`**, the only 400 code in the contract. The worker itself answers
   401/413/415/400 to bad internal calls; the consumer maps any non-200 to `internal`.
6. **Scaffold deferrals closed here** because `docs/decisions/scaffold-deferred.md` targets them at
   this feature (the plan did not list them): SEC-scaffold-3 (nonce CSP via `src/proxy.ts`),
   SEC-scaffold-9 (worker auth), SEC-scaffold-r2-1 (extended env ban, `noInlineConfig`, grep test;
   adds `apps/web/src/lib/runtime.ts` as the only other file allowed to use the Node global, for
   signals/exit), SEC-scaffold-r2-2 (origin-only app URL, https-only in production unless
   `QR_E2E_ALLOW_HTTP_LOOPBACK=1` on loopback).
7. **e2e backend is a separate `qr_e2e` binary `cmd/tlse2e`** (generates a throwaway CA in memory,
   starts the PQ and classical fixture servers, runs the real worker). The production
   `cmd/tlsworker` has no e2e code path at all.
8. **ML-DSA enum values are matched by name** in Go, because `go.mod` declares language `go 1.26`
   and `x509.MLDSA*` are go1.27 API. Bumping the language version was not needed.
9. **Wiring files are excluded from the web unit-coverage gate** (`deps.ts`, `main.ts`,
   `runtime.ts`, `testing.ts`); they are exercised by the e2e suite. All logic in
   `src/server/tls-check` is inside the 90% gate.

### Round 2 plan change requests (builder, fix round)

None of these weakens a control.

10. **Trust anchors: embedded bundle plus optional override.** Fix 1b allowed either an embedded bundle or an env
    path. Both exist: the pinned Mozilla bundle is embedded (`go:embed`, SHA-256 pinned by a test), and
    `TLS_WORKER_CA_BUNDLE` / `-ca-bundle` may replace it with an absolute path. Any failure stops the process.
    The bundle was exported from the local Node.js v22.23.5 runtime's built-in Mozilla store (no download).
11. **Remote-alert detection.** Fix 2c named `errors.As(err, &tls.AlertError)`. crypto/tls reports a peer alert
    as `*net.OpError{Op: "remote error"}` wrapping an unexported `alert` type, which `tls.AlertError` does not
    match. The checker matches that `OpError` (and `tls.AlertError` too, for forward compatibility).
12. **`tls-check.spec.ts` runs its tests one at a time** (`test.describe.configure({ mode: "default" })`), so the
    SSRF test can wait for the queue to drain and then assert that `getJobCounts()` is unchanged and that no
    `added` event appears in BullMQ's event stream. Jobs are removed on completion, so counts alone would not be
    meaningful while other tests enqueue in parallel.
13. **Result-page copy moved to `apps/web/src/lib/check-copy.ts`** (pure functions) so fix 4e is covered by unit
    tests without adding a React testing library.
14. **`npm run go:integration` now requires OpenSSL >= 3.5** (`workers/tls/openssl-crosscheck.sh`,
    `QR_REQUIRE_OPENSSL=1`), so the local DoD also fails instead of skipping. CI runs the same script in a
    `golang:1.27.5-trixie` container (Debian 13 ships OpenSSL 3.5.x).

### Round 3 plan change requests (builder, fix round)

None of these weakens a control.

15. **Ratified (round 3).** **Peer alerts are matched only as `*net.OpError{Op: "remote error"}`** (fix 2b.6). The round-2 forward-compat
    match on a bare `tls.AlertError` (PCR 11) is dropped: a bare `AlertError` is not evidence that the *peer* sent
    it. The description is read from `oe.Err` by its `uint8` kind (reflect), which covers both the unexported
    `alert` type (go1.27.5) and `tls.AlertError`; a test drives a real crypto/tls client to pin it.
16. **Ratified in narrowed form (round 3): 262144-byte certificate message only.** Round 4 implements the
    narrowing: `isOversizedHandshakeMessage` matches only `... exceeds maximum of 262144 bytes`; the 65536-byte
    limit for other messages falls through to `handshake_aborted` (TE-tls-checker-r3-2).
    **Oversized handshake messages stay `not_tls` (F)** under rule 1. crypto/tls rejects a certificate message
    above 256 KiB (= our `DefaultMaxReadBytes`) by its length header, *before* our read cap is reached, with
    `tls: handshake message of length N bytes exceeds maximum of M bytes`. The round-2 tree graded this F only
    by the old fallthrough; under the new rule 8 it would have become ungraded `handshake_aborted`, so any
    F-grade server could launder its grade by padding its chain. Mapping it to rule 1 keeps the existing
    `TestErrorCases/oversized_chain_from_server` assertion and the plan's cert-chain-bomb outcome. Asks the
    judge to ratify.
17. **Ratified (round 3).** **`handshake_aborted` copy says "could not handle"** instead of the verdict's suggested "could not process":
    the SEC-scaffold-r2-1 grep test (no source file outside the allowlist may contain the Node global's name,
    strings included) rejects the word. The control was not relaxed; the copy was reworded.
18. **Ratified (round 3).** **The scope note is rendered via `scopeNoteFor(r)`**, a pure function in `check-copy.ts` that returns null
    without an observation (fix 6); unit-tested there, like PCR 13.
19. **Ratified (round 3).** **`dod-committable.sh` runs `gitleaks dir` after removing dependency symlinks and test output** from the
    copy (`node_modules`, `coverage/`, `*.tsbuildinfo`), so only committable files are scanned. The verdict
    lists gitleaks last; the order is kept.

### Round 4 plan change requests (builder, last fix round)

None. Fixes 1-3 were implemented as the round-3 verdict specified. Notes, not changes:
- The new rule is "2a" in the code comment so rules 3-8 keep their round-3 numbers used across the reviews.
- `minRSABits = 1024` is a named constant in `checker.go` (the bound in the verdict's condition).
- `dod-committable.sh` runs the partial-staging guard as "step 2b", immediately before the copy (step 3).
