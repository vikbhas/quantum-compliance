# tls-checker round 1: test-engineer findings

Date: 2026-12-14. Branch `feat/tls-checker`, uncommitted working tree. No application code was changed.

## What I ran

| Suite | Result |
| --- | --- |
| `go test ./... -race -cover` (workers/tls) | PASS. checker 97.7%, netguard 96.9%, server 100%, cmd/tlscheck 95.8%, cmd/tlsworker 70.0% (outside the `internal/` gate) |
| `go test -race -tags qr_e2e ./internal/netguard/` | PASS |
| `npm run go:integration` (OpenSSL 4.1.1 locally) | PASS 3/3, not skipped locally (CI skip: see TE-tls-checker-12) |
| `npm test` | PASS. web 123/123 (98.28% stmts / 93.15% branches), shared 193/193 (99.32% / 98.91%) |
| `npm run e2e` (Redis on :6379) | PASS 11/11 |
| Adversarial Go, checker (`adversarial/go/zz_adversarial_test.go`) | **6 FAIL** / 7 PASS |
| Adversarial Go, netguard (`adversarial/go/zz_adversarial_netguard_test.go`) | **1 FAIL** (4 addresses) / 1 PASS |
| Adversarial TS (`adversarial/ts/*.test.ts`) | **6 FAIL** / 71 PASS |

How to run the adversarial files (they live outside the build on purpose):
- Go: copy `.reviews/tls-checker/round-1/adversarial/go/zz_adversarial_test.go` into `workers/tls/internal/checker/`
  (and `zz_adversarial_netguard_test.go` into `internal/netguard/`), run `go test -race -count=1 -run TestAdv -v ./internal/...`, then delete the copies.
- TS: `node_modules/.bin/vitest run --config .reviews/tls-checker/round-1/adversarial/ts/vitest.config.mts` from the repo root.

## Grading rubric check (plan §4 vs `packages/shared/src/tls-grade.ts`)

I wrote an independent oracle straight from the plan table and ran all 3,456 combinations of version
(1.0–1.3) × suite (TLS 1.3 / CBC / GCM) × group (X25519MLKEM768, SecP384r1MLKEM1024, X25519) × notAfter
(valid / expiring / expired) × key (ECDSA 256/224, RSA 2048/1024) × signature (SHA-256 / SHA-1) × chainValid × hostnameMatch.
**Every reachable combination matches the rubric.** The only differences are CBC suites on TLS 1.3, which cannot be negotiated (see TE-tls-checker-10).
Row by row: F (all 7 reasons), E, D (boundary at exactly 7 days, and 7 days + 1 s is not expiring), C, B, A (all 3 hybrids). Worst cap wins and reason order is canonical.
`x25519mlkem768` is true only when `CurveID == X25519MLKEM768`, and the schema `refine` enforces it.
The OpenSSL cross-check agrees. I found no false positive or false negative **in the TS grader for observations Go can produce**.
The HIGH findings are in what Go can observe: some real servers never produce an observation at all.

## Fixtures

All 8 rules have `positive/`, `negative/`, `golden.json` and `README.md`, and the golden test enforces the 1:1 file match.
Every Go golden observation in `workers/tls/internal/checker/testdata/golden/*.json` parses against `WorkerResponseSchema`
(adversarial TS test "pipeline drift", 17/17 pass), so the Go and TS contracts agree.
Gap: several positive fixtures describe states the Go checker cannot reach (RC4, ECDSA-224, unknown group), and the most common
real legacy profiles (RSA key transport, 3DES) cannot be observed at all (TE-tls-checker-1). See TE-tls-checker-13.

## Acceptance criteria without a (sufficient) test

- "no env var that disables netguard": enforced by design (only `cmd/tlsworker` reads env, via `loadConfig`). No test asserts it. Acceptable, noted.
- "SSRF rejection e2e": present, but it only exercises zod syntax rejection, never netguard (TE-tls-checker-6).
- "OpenSSL cross-check passes where available": CI may skip it silently (TE-tls-checker-12).
- "`npm run dod` passes": I did not rerun audit, govulncheck, semgrep or gitleaks. I took them from the build log.
- README egress rules: documentation only, not testable in CI (the plan says so).

---

### [HIGH] Legacy servers (RSA key transport, 3DES) are reported as "not TLS" with zero findings
- ID: TE-tls-checker-1
- Severity: HIGH
- Location: workers/tls/internal/checker/checker.go:102-108 (`tls.Config` has no `CipherSuites`, so Go's default list applies) and checker.go:192-199 (`classifyHandshake` maps every handshake error to `not_tls`)
- Evidence: Go 1.22+ removed RSA key-exchange suites from the client default (GODEBUG `tlsrsakex`), and Go 1.23+ removed 3DES (`tls3des`). The checker therefore never offers them. Adversarial tests:
  ```
  TestAdvRSAKeyTransportOnlyTLS12: got error "not_tls", want an observation with kexGroup=none
  TestAdvLegacyTLS10RSAKex:        got error "not_tls", want observation (legacy_tls + non_aead findings)
  TestAdv3DESOnly:                 got error "not_tls", want observation with cipherSuite=TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
  ```
  `gradeTls({error:"not_tls"})` returns `{grade:"F", gradeReasons:["handshake_failed"], findings:[]}`.
- Impact: These are the real legacy servers the product exists to find (old IIS, appliances, TLS 1.0 + `AES128-SHA`). They are shown "The server on port 443 did not complete a TLS handshake" and get **no** `tls.version.legacy`, `tls.cipher.non-aead` or `tls.kex.classical-only` finding. The F grade is right by accident, but the findings that feed Reports and the CBOM are false negatives. The schema values `kexGroup:"none"`, `TLS_RSA_*` and `*_3DES_*`, the grader's "RSA key transport" branch and the related fixtures are unreachable in production.
- Reproduce: `adversarial/go/zz_adversarial_test.go` → `TestAdvRSAKeyTransportOnlyTLS12`, `TestAdvLegacyTLS10RSAKex`, `TestAdv3DESOnly`.
- Fix: Set `CipherSuites` explicitly to every suite in `tls.CipherSuites()` plus the TLS 1.0–1.2 RSA-kex and 3DES suites from `tls.InsecureCipherSuites()`. This is observe-only: nothing is sent after the handshake, and it is client configuration, not a crypto primitive. Add a checker golden case for each of the three tests above. Optionally, when the alert is `handshake_failure` / `protocol_version`, report a distinct `no_common_params` reason instead of `not_tls`. Note that adding RSA kex makes TE-tls-checker-9 reachable.
- Confidence: high

### [HIGH] A pure ML-KEM server (MLKEM1024, IANA 0x0202) is graded F "handshake_failed"
- ID: TE-tls-checker-2
- Severity: HIGH
- Location: workers/tls/internal/checker/observe.go:58-61 (`curvePreferences`), packages/shared/src/tls-check.ts:129 (`KEX_GROUPS` has no `MLKEM1024`)
- Evidence: the pinned go1.27.5 exports `tls.MLKEM1024 CurveID = 514`. With a server whose `CurvePreferences = []tls.CurveID{514}` (TLS 1.3):
  `pure MLKEM1024 server: got error "not_tls" (graded F handshake_failed), want a PQ observation`
- Impact: A quantum-safe server using the CNSA 2.0 / government profile (pure ML-KEM-1024) gets the worst possible grade with "did not complete a TLS handshake". That is a false negative on the core quantum-readiness signal, and the target audience (EU regulated companies) is the most likely to deploy it.
- Reproduce: `TestAdvPureMLKEM1024Server`.
- Fix: Add `tls.MLKEM1024` (as `tls.CurveID(514)` while the module language is go1.26) to `curvePreferences`. Add `"MLKEM1024"` to `KEX_GROUPS` and `kexGroups`, and include it in `PQ_HYBRID_GROUPS`, or rename that set to `PQ_GROUPS` and decide in the rubric whether pure ML-KEM is A. Add a golden case and a negative fixture in `tls.kex.classical-only`.
- Confidence: high (behaviour). Real-world prevalence is low today.

### [MEDIUM] A TCP accept followed by an immediate close (or a mid-handshake drop) is publicly graded F
- ID: TE-tls-checker-3
- Severity: MEDIUM
- Location: workers/tls/internal/checker/checker.go:192-199
- Evidence: `TestAdvServerDropsImmediately`: `immediate close -> "not_tls"`. A server that reads the ClientHello, writes a 5-byte record header and closes also returns `not_tls`. Both become grade F + `handshake_failed`.
- Impact: A load balancer with no healthy backend, a connection-limit drop or a SYN-proxy hiccup gives a real domain a public F (cached and deduped for 5 min, result kept 24 h). Zero TLS bytes is not evidence of a bad TLS configuration.
- Reproduce: `TestAdvServerDropsImmediately`, `TestAdvServerDropsMidHandshake`.
- Fix: Classify `io.EOF` / `ECONNRESET` before any server byte was read as `connect_failed`, which gets no grade (track bytes read in `cappedConn`). Keep `not_tls` for non-TLS bytes and for TLS alerts. Add golden cases.
- Confidence: high (behaviour). Medium on whether the judge treats it as a rubric bug or a design choice.

### [MEDIUM] A server that requires a client certificate gets an observation on TLS 1.3 but F on TLS 1.2
- ID: TE-tls-checker-4
- Severity: MEDIUM
- Location: workers/tls/internal/checker/checker.go:120-122
- Evidence: `mTLS max=303 -> obs=false err="not_tls"` and `mTLS max=304 -> obs=true`. In TLS 1.3 the client's `Handshake` returns before the server's `certificate_required` alert. In TLS 1.2 it does not.
- Impact: Identical mTLS server configurations (common for API gateways that the EU target customers will scan) get an A/B grade or an F depending only on the protocol version. In the TLS 1.2 case, the cert, kex and cipher facts are lost.
- Reproduce: `TestAdvClientCertRequiredConsistency`.
- Fix: Record observation facts in `VerifyConnection` (which runs before the client sends its certificate) and return them when the only failure is a client-certificate alert. Alternatively, add an error code `client_cert_required` that gets no grade. Add a test for both versions.
- Confidence: high

### [MEDIUM] The per-client rate limit is keyed on the full IPv6 /128 (trivial bypass)
- ID: TE-tls-checker-5
- Severity: MEDIUM
- Location: apps/web/src/server/tls-check/rate-limit.ts:22-24
- Evidence: `clientKey("2001:db8:1:2::1") !== clientKey("2001:db8:1:2::ffff")` (`f442b2...` vs `09fb11...`). `clientKey("::ffff:198.51.100.7") !== clientKey("198.51.100.7")`.
- Impact: Any client with an IPv6 /64 (every home connection and VPS) has 2^64 buckets, so the 10/min and 50/day limits (plan §5.7, threat D1) do not apply. Combined with the per-host cap being per *name* (wildcard DNS `*.victim.tld` gives unlimited names for one IP), the service can be made to handshake one IP far beyond 12/h, bounded only by consumer concurrency 8.
- Reproduce: `adversarial/ts/host-and-limits.adversarial.test.ts` → "rate-limit client key".
- Fix: Normalise before the HMAC: unmap v4-mapped addresses, and truncate IPv6 to /64 (or /56). Add unit tests. Consider a per-resolved-IP cap in the worker or consumer as well.
- Confidence: high

### [MEDIUM] The SSRF e2e only exercises zod; the netguard path is never covered end to end
- ID: TE-tls-checker-6
- Severity: MEDIUM
- Location: apps/web/e2e/tls-check.spec.ts:40-55
- Evidence: All 5 `SSRF_HOSTS` (`localhost`, `127.0.0.1`, `169.254.169.254`, `[::1]`, `example.internal`) fail `HostSchema` syntax and return 400 before any queue or worker call. The "nothing enqueued" assertion checks `tlscheck:host:${host}` dedupe keys for the *raw* input strings, not the BullMQ queue. No e2e or integration test sends a syntactically valid name that resolves to a private address (e.g. `127.0.0.1.nip.io`, which `normalizeHost` accepts) through the real consumer → worker → netguard, which would expect `status:"failed", error:"no_public_address"` and no grade. The e2e build's `E2EMapHost` can only map to loopback and *permits* that address, so the current harness cannot express this case.
- Impact: A regression that bypasses netguard in the worker wiring (e.g. `server.NewWorker` building the checker with a non-guard `Network`) passes every e2e. Acceptance criterion "SSRF rejection e2e" is met only for the syntax layer.
- Reproduce: Read the spec. Run `normalizeHost("127.0.0.1.nip.io")`, which returns the name (adversarial TS test).
- Fix: Add a `qr_e2e` fixture resolver mode (for example `private.e2e-fixture.eu` answers `10.0.0.1` from a fake resolver *inside* netguard, without the permit seam). Add an e2e test that expects `no_public_address`, no grade and no IP in the body. Assert the BullMQ job count (`getJobCounts`) instead of dedupe keys.
- Confidence: high

### [LOW] An unknown key-exchange group is reported as "classical-only, quantumRisk: vulnerable"
- ID: TE-tls-checker-7
- Severity: LOW
- Location: packages/shared/src/tls-grade.ts:107-120
- Evidence: `kexGroup:"unknown", kexGroupId:0x0202` gives a `tls.kex.classical-only` finding with `quantumRisk:"vulnerable"` (adversarial test fails: `expected 'vulnerable' not to be 'vulnerable'`). The fixture `tls.kex.classical-only/positive/tls13-unknown-group.json` encodes this as intended.
- Impact: A false positive claim in a compliance report. It is LOW only because the Go client offers only known groups today, so "unknown" is currently unreachable.
- Reproduce: `grading.adversarial.test.ts` → "unknown key-exchange group…".
- Fix: For `unknown`, emit `quantumRisk:"unknown"` with a separate title, and keep the B cap.
- Confidence: high

### [LOW] `gradeTls` fails open on unparsable dates
- ID: TE-tls-checker-8
- Severity: LOW
- Location: packages/shared/src/tls-grade.ts:87-91
- Evidence: `notBefore/notAfter: "garbage"` produces `NaN` comparisons, which give `expired=false` and `expiring=false`, so the grade is **A**.
- Impact: Today the consumer zod-parses first. `gradeTls` is exported for reuse by Reports, and any caller that skips the schema gets a fail-open grade.
- Reproduce: `grading.adversarial.test.ts` → "unparsable dates must fail closed".
- Fix: Treat `NaN` as `cert_expired` (or throw, as the code already does for an invalid `now`).
- Confidence: high

### [LOW] Rubric row C says "AEAD, ECDHE", but non-ECDHE TLS 1.2 AEAD also gets C
- ID: TE-tls-checker-9
- Severity: LOW
- Location: packages/shared/src/tls-grade.ts (no `kexGroup === "none"` cap), plan §4 row C
- Evidence: `tlsVersion:"1.2", cipherSuite:"TLS_RSA_WITH_AES_128_GCM_SHA256", kexGroup:"none"` grades C, the same as ECDHE.
- Impact: No forward secrecy is not penalised beyond ECDHE. Unreachable today (TE-tls-checker-1), but it becomes reachable once TE-tls-checker-1 is fixed.
- Reproduce: `grading.adversarial.test.ts` → "C requires ECDHE".
- Fix: The judge or architect decides the cap (D or E) for `kexGroup:"none"`. Add a rubric row and a fixture.
- Confidence: medium (this is a rubric ambiguity)

### [LOW] `TlsObservationSchema` accepts impossible combinations
- ID: TE-tls-checker-10
- Severity: LOW
- Location: packages/shared/src/tls-check.ts (observation schema `refine`)
- Evidence: `{tlsVersion:"1.0", kexGroup:"X25519MLKEM768"}` and `{tlsVersion:"1.3", cipherSuite:"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}` both parse. The second grades **E** on TLS 1.3 (rubric E is TLS 1.2 only).
- Impact: Threat T2 (tampered worker output) is controlled by enums only, not by cross-field consistency.
- Reproduce: `grading.adversarial.test.ts` → "schema rejects impossible combinations".
- Fix: Add refines so that TLS 1.3 requires a `TLS_AES_*`/`TLS_CHACHA20_*` suite, TLS ≤1.2 requires a non-1.3 suite, and PQ groups require TLS 1.3.
- Confidence: high

### [LOW] The denylist misses non-routable IPv6 prefixes 3fff::/20, 5f00::/16 and ::ffff:0:0:0/96
- ID: TE-tls-checker-11
- Severity: LOW
- Location: workers/tls/internal/netguard/netguard.go:56-59
- Evidence: `IsPublic` returns true for `3fff::1` (RFC 9637 documentation prefix), `5f00::1` (RFC 9602 SRv6 SIDs), `::ffff:0:7f00:1` and `::ffff:0:a9fe:a9fe` (RFC 2765 IPv4-translated, which a SIIT translator maps to 127.0.0.1 / 169.254.169.254).
- Impact: Small. These are not globally routed, and the egress firewall is layer 2. The SIIT form is a defence-in-depth gap in networks that run a stateless translator.
- Reproduce: `adversarial/go/zz_adversarial_netguard_test.go` → `TestAdvNonRoutableSpecialPurposeDenied`. Public neighbours such as 100.63.255.255 and 172.32.0.0 are correctly allowed.
- Fix: Add the three prefixes to `defaultDeny` and to the plan §5 list, with first/last tests.
- Confidence: high

### [LOW] The OpenSSL X25519MLKEM768 cross-check may silently skip in CI
- ID: TE-tls-checker-12
- Severity: LOW
- Location: .github/workflows/ci.yml:93-94; workers/tls/internal/checker/openssl_integration_test.go:31-39
- Evidence: The test skips when OpenSSL is older than 3.5, and the CI step runs on `ubuntu-latest` with the distro `openssl` (Ubuntu 24.04 ships 3.0.x). Locally it ran and passed with OpenSSL 4.1.1.
- Impact: Acceptance criterion "x25519mlkem768 … OpenSSL cross-check passes" may never run in CI while CI stays green.
- Reproduce: Check `openssl version` on the runner image. The step uses `-v`, so look for `SKIP` in the log.
- Fix: Install OpenSSL ≥3.5 in the job (or a pinned container), and fail if the test reports SKIP in CI (`QR_REQUIRE_OPENSSL=1`).
- Confidence: medium (depends on the runner image at run time)

### [INFO] Fixtures cover unreachable states; reachable legacy states have no Go case
- ID: TE-tls-checker-13
- Severity: INFO
- Location: fixtures/tls.cipher.non-aead/positive/tls12-rc4.json, fixtures/tls.cert.weak-key/positive/ecdsa-224.json, fixtures/tls.kex.classical-only/positive/tls13-unknown-group.json
- Evidence: Go never offers RC4. A P-224 leaf cannot complete a Go handshake (no matching signature scheme). "unknown" requires a group the client did not offer. Meanwhile the real legacy profiles fail (TE-tls-checker-1). By the same mechanism, `tls.cert.weak-key` likely cannot fire for RSA <1024, because crypto/rsa rejects such keys during the handshake. This was inferred and not tested, since generating the key needs `GODEBUG=rsa1024min=0`.
- Impact: The golden tests prove the grader, not the pipeline.
- Fix: For each rule, add at least one positive that comes from a real Go handshake golden (`testdata/golden`) run through `gradeTls`, joining the two golden sets.
- Confidence: medium

### [INFO] Result-page polling gives up after about 20 s, while queue wait can be minutes
- ID: TE-tls-checker-14
- Severity: INFO
- Location: apps/web/src/components/check-result.tsx:6-7
- Evidence: `MAX_POLLS = 20`, `POLL_MS = 1000`. With queue cap 500, concurrency 8 and up to 10 s per job, the worst-case wait is about 625 s.
- Impact: UX only. The "still running, refresh" state handles it.
- Fix: Back off exponentially instead of using a fixed 20 polls.
- Confidence: high

## Counts
CRITICAL 0 · HIGH 2 · MEDIUM 4 · LOW 6 · INFO 2
