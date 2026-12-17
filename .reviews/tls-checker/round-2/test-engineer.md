# tls-checker round 2: test-engineer findings

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. No application code or existing test was changed.
All new tests are under `.reviews/tls-checker/round-2/adversarial/`. Go tests are injected with `go test -overlay`, so nothing
is copied into `workers/`.

## What I ran

| Suite | Result |
| --- | --- |
| `go test ./... -race -count=1` + `-tags qr_e2e ./internal/netguard/` | PASS (6 packages + e2e-tag netguard) |
| `npm test` | PASS: web 177/177 (98.70% stmts / 94.71% branches), shared 240/240 (99.36% / 99.05%) |
| `npm run e2e` (Redis 127.0.0.1:6379) | PASS 11/11 |
| `npm run go:integration` (OpenSSL 4.1.1) | PASS 3/3 + version gate, "ran without skips" |
| `npm run lint`, `typecheck`, `go:coverage` (98.1%), `go:e2e-check` | PASS |
| `npm run audit`, `go:vulncheck`, `semgrep` (332 rules, 207 files), `secrets` | 0 / 0 / 0 findings / no leaks |
| Round-1 adversarial TS suite (re-run, unchanged) | **84/84 PASS** (6 failed in round 1) |
| Round-1 adversarial Go suite (re-run via overlay) | All pass except `TestAdvClientCertRequiredConsistency`, which is the TLS 1.2/1.3 mTLS asymmetry the judge accepted (fix 2e) and ADR 0002 documents. Expected. |
| Round-2 adversarial Go, checker (`adversarial/go/zz_r2_adversarial_test.go`) | **3 FAIL** / 11 PASS |
| Round-2 adversarial Go, netguard (`adversarial/go/zz_r2_adversarial_netguard_test.go`) | 5/5 PASS |
| Round-2 adversarial TS (`adversarial/ts/*.r2.test.ts`) | **6 FAIL** / 120 PASS |
| Mutation checks (overlay, see below) | 5 of 6 mutants killed. **1 survivor** (TE-r2-3). |
| Root bundle provenance | Reproduced byte for byte from Node v22.23.5 `tls.rootCertificates`: 116 roots, SHA-256 `c2929361…c64f` |

### How to run the adversarial files

```sh
# Go (from workers/tls). Overlay maps a virtual file in the package to the review file.
cat > /tmp/ov.json <<EOF
{"Replace":{
 "$PWD/internal/checker/zz_r2_adversarial_test.go":"$PWD/../../.reviews/tls-checker/round-2/adversarial/go/zz_r2_adversarial_test.go",
 "$PWD/internal/netguard/zz_r2_adversarial_netguard_test.go":"$PWD/../../.reviews/tls-checker/round-2/adversarial/go/zz_r2_adversarial_netguard_test.go"}}
EOF
go test -overlay /tmp/ov.json -race -count=1 -run TestR2Adv -v ./internal/checker/ ./internal/netguard/
# The checker file has `//go:build go1.27` because it uses crypto/mldsa (go1.27 API; module language is go1.26).

# TS (from the repo root)
node_modules/.bin/vitest run --config .reviews/tls-checker/round-2/adversarial/ts/vitest.config.mts
```

## Verification of the 16 accepted fixes

| # | Fix | Works? | Covered by a test that fails without it? | Notes |
| --- | --- | --- | --- | --- |
| 1 | Explicit roots (DA-1/2) | Yes | Yes. Mutant `Roots: nil` in `verify` fails 4 tests on darwin, including `TestDA1_NoAIAOrOCSPFetchDuringVerify` | The AIA test only discriminates on darwin/Windows; CI is ubuntu-only (TE-r2-7) |
| 2a | Wider suites minus RC4 | Yes | Yes | Legacy RSA-kex / TLS1.0 / 3DES observed; RC4-only falls into `no_common_params` |
| 2b | `closed_after_hello` | Yes for 0 bytes | Yes (mutant killed) | But a drop after **valid** TLS bytes is still graded F `not_tls` (TE-r2-2) |
| 2c | `no_common_params` | Partly | **No** for the "before the certificate" half (mutant survives, TE-r2-3) | Any alert is treated as "refused every parameter" (TE-r2-1) |
| 2d | `no_forward_secrecy`, cap E | Yes | Yes | Independent oracle agrees on every schema-valid combination |
| 2e | `client_cert_required` | Yes | Yes (mutant killed) | Masks other failures after an *optional* request (TE-r2-8, INFO) |
| 2f | Codes in Go/TS/UI/plan | Yes | Yes | Every code round-trips; grading per code is correct; every code has UI text |
| 3 | Pure ML-KEM-1024, grade A | Yes | Yes | `pqStatusText` gives "yes (MLKEM1024)" |
| 4 | Honest result page | Yes | Yes (unit + e2e) | Scope note also renders for checks that never connected (TE-r2-9, INFO) |
| 5 | No shared bucket (SEC-1) | Yes | Yes | |
| 6 | /64 and mapped identity (SEC-2) | Yes | Yes | Uppercase, zero-padded, hex-tail mapped, zoned link-local, and 20 rotating IIDs in one /64 are all limited to 10/min and 50/day |
| 7 | Count jobs, not requests (DA-6) | Yes | Yes | Edge: the race loser gets a dead checkId (TE-r2-5) |
| 8 | IPv6 `2000::/3` + `3fff::/20` | Yes | Yes (mutant killed) | 40+ boundary/metadata/NAT64/6to4/Teredo/SIIT/zone cases pass |
| 9 | No cleartext off-host in prod | Yes | Yes | |
| 10 | R1 logging | Yes | Yes | |
| 11 | NaN dates, unknown group, refinements | Yes for the 4 listed rules | Yes | Further impossible combinations are still accepted (TE-r2-4) |
| 12 | SSRF e2e asserts on the queue | Yes | Partly: no positive control (TE-r2-6) | |
| 13 | OpenSSL cross-check in CI | Yes locally | n/a | The CI job was not executed (no push), same as the build log |
| 14 | Docs (checkId capability, proxies) | Yes | n/a | |
| 15 | `.reviews/**` lint-ignored | Yes | Yes | `npm run lint` exits 0 with my new review files present |
| 16 | DoD | Yes | n/a | All locally runnable steps pass |

## Acceptance criteria vs tests (plan §10)

| Criterion | Test(s) | Status |
| --- | --- | --- |
| `npm run dod` passes | All steps run individually above | PASS locally |
| One handshake, port 443, no HTTP bytes | `observe_test.go:216-219` (accepted==1, appBytes==0); my `TestR2Adv_OneConnectionForEveryNewOutcome` (the 3 new codes: 1 resolve, 1 dial, 1 accept); netguard port tests | Covered |
| Deny CIDRs tested; mapped-v6 and mixed answers fail closed | `netguard_test.go`, `TestSEC4_*`; my `TestR2Adv_IPv6AllowlistBoundaries`, `TestR2Adv_MixedAnswersWithNewDenyClasses` | Covered |
| Rebinding goes only to the pinned IP | `netguard_test.go:353 TestRebindingDialGoesToPinnedAddress` | Covered |
| `qr_e2e` absent from the production binary | `check-no-e2e.sh` | Covered |
| Grading only in `tls-grade.ts`; every row tested; goldens pass | `tls-grade.test.ts`, `tls-round2.test.ts`, `tls-golden.test.ts`; my oracle over every schema-valid combination (0 mismatches) | Covered |
| `x25519mlkem768` only for that CurveID; OpenSSL cross-check | Schema refine, goldens, `openssl_integration_test.go` | Covered |
| No IPs, raw errors or cert free text in responses; no client IPs in logs | e2e test 10, `handlers.test.ts` SEC-6 | Covered |
| Redis TTLs | `store.test.ts`, `rate-limit.test.ts:61,92` | Covered |
| e2e happy path + SSRF | `tls-check.spec.ts` | Covered (the SSRF assertion lacks a positive control, TE-r2-6) |
| ADR, README, CHANGELOG | Docs | Present |

Every criterion has at least one test. No new outcome code has an e2e test (TE-r2-10, INFO).

## Grading rubric and detection rules

- **Oracle:** I wrote an independent oracle from plan §4 and ran it over every schema-valid combination of 4 versions × 26 suites × 10 groups × 9 certificate variants (incl. ML-DSA, expiring, expired, not-yet-valid, weak key, weak signature). **0 mismatches.**
- **Real-world samples:** 24 realistic profiles (CDN with PQ, AWS ALB without PQ, nginx on Ubuntu 20.04, IIS 2012 RSA-kex CBC, an embedded appliance on TLS 1.0 + 3DES + RSA-1024 + SHA-1, Java 8 on TLS 1.1, forgotten LE renewal, missing intermediate, default-vhost certificate, BSI-style SecP384r1MLKEM1024, a pure ML-KEM + ML-DSA lab, Ed25519/Caddy, RSA-PSS, ECDSA-SHA1, MD5, RSA-1536, ECDSA P-224, and the 7-day boundary ±1 s). Each asserts the exact rule set and grade. **All pass. Every rule has ≥3 positive samples.**
- **Fixtures:** all 8 rules have `positive/`, `negative/`, `golden.json` and `README.md`. An independent check, not driven by `golden.json`, confirms that every positive fires its rule and every negative does not, and that every fixture parses under the round-2 refinements.
- **Go-side unusual certificates:** ML-DSA-44/65/87 leaves (Go 1.27 negotiates them in TLS 1.3) are observed as `ML-DSA` / `ML-DSA-xx` with a valid chain. An ML-DSA leaf on a TLS 1.2-only server gives `no_common_params`, which is correct. P-384 and P-521 leaves give 384 and 521 bits. An RSA-PSS leaf gives `SHA256-RSAPSS`. An IPv6 listener gives `resolvedFamily: ipv6`.
- **No false positive or false negative was found in the letter grade for any observation Go can produce.** Defects are in how failed handshakes are *classified and explained* (TE-r2-1, TE-r2-2).

---

### [MEDIUM] Every server alert before the certificate is reported as "refused every protocol version, cipher suite and key exchange"
- ID: TE-tls-checker-r2-1
- Severity: MEDIUM
- Location: `workers/tls/internal/checker/checker.go:236-247` (`isRemoteAlert`, `classifyHandshake` case 5); `apps/web/src/lib/check-copy.ts` `ERRORS.no_common_params`
- Evidence: `classifyHandshake` matches any `*net.OpError{Op:"remote error"}` and does not look at the alert description. A raw server that answers the ClientHello with a single fatal alert gives:
  ```
  alert decode_error(50)       -> "no_common_params"
  alert illegal_parameter(47)  -> "no_common_params"
  alert unrecognized_name(112) -> "no_common_params"
  alert internal_error(80)     -> "no_common_params"
  alert access_denied(49)      -> "no_common_params"
  --- FAIL: TestR2Adv_NonParameterAlertsAreNotNoCommonParams
  ```
  Each is graded F (`handshake_failed`), and the page shows "The server refused every protocol version, cipher suite and key exchange offered."
- Impact: The public result makes a false technical claim about the domain. `internal_error` is often a transient server fault. `unrecognized_name` is an SNI/vhost miss. `decode_error` and `illegal_parameter` are what a stack that cannot parse a 1.2 KB ML-KEM key share sends back. That is the PQ-intolerance case DA-5/TE-3 asked to keep apart, and here it returns as a graded "no common parameters" verdict. Fix 2c required honest text, and the text is only true for handshake_failure(40), protocol_version(70) and insufficient_security(71). I rate this MEDIUM, not HIGH. The F letter follows the rubric's literal "handshake failed" row; what is false is the reason code and the explanation. The judge may escalate under the rule that a detection false positive is HIGH.
- Reproduce: `go test -overlay … -run 'TestR2Adv_(Non)?ParameterAlerts' -v ./internal/checker/` (positive control `TestR2Adv_ParameterAlertsAreNoCommonParams` passes for 40/70/71).
- Fix: Read-only, no new handshakes: have `cappedConn` remember the first 7 bytes it reads. If they form an alert record (`0x15 0x03 0x0X 0x00 0x02 <level> <desc>`), map desc ∈ {40, 70, 71} to `no_common_params`. Map any other alert to a separate code (for example `handshake_alert`, ungraded or graded with text that says "the server aborted the handshake with a TLS alert"). Add the five failing cases above as goldens.
- Confidence: high

### [MEDIUM] A valid TLS server that drops mid-handshake is graded F as `not_tls`
- ID: TE-tls-checker-r2-2
- Severity: MEDIUM
- Location: `workers/tls/internal/checker/checker.go:236-248` (case 6, fallback `ErrNotTLS`); pinned by `round2_test.go` "partial record then close stays not_tls"
- Evidence: The real `crypto/tls` server runs, and the connection is cut after valid TLS bytes:
  ```
  TLS1.2 drop after server flight (certificate already received) -> err="not_tls"   --- FAIL: TestR2Adv_DropAfterServerFlightIsNotGradedNotTLS
  truncated ServerHello (first 60 valid bytes, then close)        -> err="not_tls"   --- FAIL: TestR2Adv_TruncatedServerHelloIsNotGradedNotTLS
  plaintext fatal alert after the certificate                     -> err="not_tls"   (TestR2Adv_AlertAfterCertificate…, logged)
  ```
  Plan §3 defines `not_tls` as "non-TLS bytes or read cap", and fix 2b says "Keep `not_tls` (F) for non-TLS bytes and for the read-cap case". These bytes are valid TLS.
- Impact: A load-balancer reset, a worker crash or a network blip during the handshake produces a public F with "did not complete a TLS handshake", under the `not_tls` code that means "not a TLS server". This is the same transient-failure class the judge made ungraded in TE-3. The TE-3 fix only covers "zero bytes read", so moving the drop by one packet flips the result from ungraded to F.
- Reproduce: `go test -overlay … -run 'TestR2Adv_(DropAfter|Truncated)' -v ./internal/checker/`
- Fix: Classify by what was read, not by whether anything was read. If the first byte read is a TLS record type (0x15/0x16) with a 0x03xx version, and the handshake then fails with EOF/reset (not an alert or a local verification error), return an ungraded code (reuse `closed_after_hello` with broader text, or add `connection_dropped`). Keep `not_tls` for a first byte that is not a TLS record header, and for the read cap. Update the "partial record then close stays not_tls" test, which currently pins the defect.
- Confidence: high

### [LOW] The "before the server certificate" condition of `no_common_params` is untested (surviving mutant)
- ID: TE-tls-checker-r2-3
- Severity: LOW
- Location: `workers/tls/internal/checker/checker.go:245` `case isRemoteAlert(err) && !f.certSeen:`
- Evidence: Mutation via overlay: replace it with `case isRemoteAlert(err):`, and `go test ./internal/checker/` gives `ok`. No builder test sends an alert after the certificate. My test `TestR2Adv_AlertAfterCertificateIsNotNoCommonParams` passes on the real code (`not_tls`) and fails on the mutant (`no_common_params`).
- Impact: A regression that labels post-certificate failures as "refused every parameter" would ship unnoticed. Fix 2c's precondition has no guard.
- Reproduce: Overlay `checker.go` with the mutant and run the builder suite (passes), then run my test (fails).
- Fix: Move my `TestR2Adv_AlertAfterCertificateIsNotNoCommonParams` (with its `alertAfterFlightConn` helper) into `round2_test.go`, with a golden.
- Confidence: high

### [LOW] The observation schema still accepts impossible cross-field combinations that change the grade
- ID: TE-tls-checker-r2-4
- Severity: LOW
- Location: `packages/shared/src/tls-check.ts` `TlsObservationSchema` refinements
- Evidence: `grading.r2.test.ts` "should reject impossible observation" (5 FAIL). All are accepted by the schema:
  - `tlsVersion 1.2, TLS_RSA_WITH_AES_128_GCM_SHA256, kexGroup X25519` gives grade **C**. The suite name says RSA key transport, but `no_forward_secrecy` (E) is not applied because the grader looks only at `kexGroup`.
  - `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, kexGroup none` gives E with the false title "RSA key transport, no forward secrecy".
  - A GCM suite at TLS 1.0 (GCM needs TLS 1.2).
  - `kexGroup X25519MLKEM768` with `kexGroupId 29`, and `kexGroup none` with `kexGroupId 4588`.
- Impact: Threat T2 (tampered or buggy worker output). Go cannot produce these today, so the impact is defence in depth only. The first case lowers the cap from E to C, and Reports will reuse `gradeTls`.
- Reproduce: `node_modules/.bin/vitest run --config .reviews/tls-checker/round-2/adversarial/ts/vitest.config.mts grading`
- Fix: Add refinements: for TLS ≤ 1.2, `cipherSuite.startsWith("TLS_RSA_")` ⇔ `kexGroup === "none"`; `_GCM_`/`CHACHA20`/`_SHA256`/`_SHA384` suites require TLS 1.2; for named groups, `kexGroupId` must equal the IANA code point (none ⇒ 0).
- Confidence: high

### [LOW] The loser of a dedupe-claim race can receive a checkId that never resolves
- ID: TE-tls-checker-r2-5
- Severity: LOW
- Location: `apps/web/src/server/tls-check/handlers.ts` (claimHost → checkHost → releaseHost; enqueue-failure path); `components/check-result.tsx` (404 is terminal)
- Evidence: `limits.r2.test.ts` "loser of a claim race whose winner is then host-capped…": the winner gets 429 and releases its claim, and the loser gets `202 {checkId}`. `GET` of that checkId returns **404**, and keeps returning it (`AssertionError: loser's checkId 404s forever`). The enqueue-failure path (`releaseHost` + `deleteResult`) has the same effect. On the normal path there is also a window between `claimHost` and `saveResult` in which the loser's checkId 404s, and the UI stops polling at the first 404.
- Impact: The visitor sees "not found or has expired" for a check they just submitted. The build log (note 4) acknowledges this. It is rare in practice: the host cap is almost unreachable, because 5-minute dedupe already limits a host to 12 jobs per hour.
- Reproduce: see test.
- Fix: Write the `queued` result before `claimHost`, under the candidate checkId, and delete it if the claim is lost. Or let the loser poll for a few seconds before treating 404 as terminal. Or return 429/503 to requests that were deduped onto a claim that is later released (a compare-and-delete marker).
- Confidence: high

### [LOW] The SSRF e2e "no `added` event" assertion has no positive control
- ID: TE-tls-checker-r2-6
- Severity: LOW
- Location: `apps/web/e2e/tls-check.spec.ts:69-78`
- Evidence: The test asserts that `xrange(bull:tls-check:events)` contains no `fields[1] === "added"` entry after the five rejections. No test anywhere asserts that a *valid* submission produces such an entry. If BullMQ event streams were disabled or trimmed (`streams.events.maxLen: 0`), or if the key or field layout changed in a BullMQ upgrade, the assertion would pass vacuously. Job counts are also 0 before and after by construction (`removeOnComplete`, drained first).
- Impact: The test can pass for the wrong reason, which is the TE-6 concern again in a different form.
- Reproduce: By inspection. Grep `e2e/` for any assertion that an `added` event exists: there is none.
- Fix: In the same test, after the five rejections, submit one valid fixture host and assert that exactly one `added` event appears after `last`.
- Confidence: medium

### [INFO] The DA-1 AIA regression test only discriminates on darwin/Windows; CI runs only on Linux
- ID: TE-tls-checker-r2-7
- Severity: INFO
- Location: `round2_test.go` `TestDA1_NoAIAOrOCSPFetchDuringVerify`; `.github/workflows/ci.yml` (all jobs `ubuntu-latest`)
- Evidence: On Linux, Go's pure verifier never fetches AIA, so this test cannot fail there whatever roots are passed. The `Roots: nil` mutant is still caught on any OS by `TestHandshakeCases`, `TestTE1_LegacyServersAreObserved` and `TestTE2_PureMLKEM1024` (test CA not in the system pool) and by `TestDA1_RootsAreMandatory`, so the regression is guarded.
- Impact: None today. The test name suggests more protection in CI than it gives.
- Fix: Optional: add a `macos-latest` job for `go test ./internal/checker/ -run TestDA1`, or note the limitation in the test comment.
- Confidence: high

### [INFO] `client_cert_required` masks any later failure after an *optional* client-certificate request
- ID: TE-tls-checker-r2-8
- Severity: INFO
- Location: `checker.go` `classifyHandshake` case 3
- Evidence: A TLS 1.2 server with `ClientAuth: RequestClientCert` (accepts no certificate) that then drops gives `client_cert_required` (ungraded), although the server does not require a certificate (`TestR2Adv_ClientCertFlagMasksOtherFailures`, logged).
- Impact: Ungraded with slightly wrong text. No false grade.
- Fix: Optional: only return `client_cert_required` when the failure is a remote alert (certificate_required(116) / bad_certificate(42) / handshake_failure(40)) after the request.
- Confidence: high

### [INFO] The scope note claims a connection was made for checks that never connected
- ID: TE-tls-checker-r2-9
- Severity: INFO
- Location: `apps/web/src/components/check-result.tsx` (scope note rendered unconditionally); `check-copy.ts` `scopeNote(undefined)`
- Evidence: For `dns_failed` / `no_public_address` / `connect_failed` the page still says "This check makes one connection to one address of the domain and grades only what was negotiated on it."
- Impact: Minor copy inaccuracy on failure pages.
- Fix: Render the scope note only when `r.grade` or `r.tls` is present.
- Confidence: high

### [INFO] No e2e covers a failed check (new outcome codes) in the UI
- ID: TE-tls-checker-r2-10
- Severity: INFO
- Location: `apps/web/e2e/tls-check.spec.ts`
- Evidence: The e2e fixtures are only the PQ and classical servers. `closed_after_hello` / `no_common_params` / `client_cert_required` rendering is covered by `check-copy.test.ts` only.
- Fix: Optional: add a `closed.e2e-fixture.eu` server in `cmd/tlse2e` that closes after the ClientHello, and assert "No grade" in the UI.
- Confidence: high

### [INFO] Proxies that append `ip:port` to X-Forwarded-For put everyone on the shared unidentified ceiling
- ID: TE-tls-checker-r2-11
- Severity: INFO
- Location: `apps/web/src/server/tls-check/client-ip.ts` `clientIp`
- Evidence: `clientIp(XFF "203.0.113.9:51234", 1)` and `"[2001:db8::1]:443"` both return `null` (`limits.r2.test.ts`). Some managed proxies (for example Azure Application Gateway) append the port.
- Impact: Deployment hazard. All visitors would share 120/min, and the `tls_check_client_ip_missing` warning would fire. This is the observable symptom, so it is not silent.
- Fix: Add a README deployment note, or strip a trailing `:port` / `[v6]:port` before `isIP`.
- Confidence: medium

## Mutation checks (overlay on the production file, builder suite only)

| Mutant | Killed by |
| --- | --- |
| `verify`: `Roots: nil` | 4 tests (darwin) |
| Remove `closed_after_hello` branch | `TestTE3_ClosedAfterHello` |
| Remove `client_cert_required` branch | `TestTE4_ClientCertRequired` |
| `no_common_params` ignores `certSeen` | **survives** (TE-r2-3) |
| Remove IPv6 `2000::/3` rule | `TestSEC4_IPv6MustBeInside2000Slash3` |
| Client suite list with insecure first | Equivalent mutant: crypto/tls ignores `Config.CipherSuites` order (Go ≥ 1.17), so the ClientHello is unchanged |

## Counts

CRITICAL 0, HIGH 0, MEDIUM 2, LOW 4, INFO 5.

## Files

- `.reviews/tls-checker/round-2/adversarial/go/zz_r2_adversarial_test.go`
- `.reviews/tls-checker/round-2/adversarial/go/zz_r2_adversarial_netguard_test.go`
- `.reviews/tls-checker/round-2/adversarial/ts/grading.r2.test.ts`
- `.reviews/tls-checker/round-2/adversarial/ts/limits.r2.test.ts`
- `.reviews/tls-checker/round-2/adversarial/ts/vitest.config.mts`
