# tls-checker round 1: judge verdict

Date: 2026-12-14. Branch `feat/tls-checker`, uncommitted working tree.
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
round-1 `build-log.md`, `test-engineer.md`, `security-auditor.md`, `red-team.md`, `devils-advocate.md`, and the PoCs.

## Decision: FIX-AND-REREVIEW

Reasons:
1. There are accepted, open findings: 1 HIGH (DA-1) and 7 MEDIUM (DA-2, DA-4, TE-1, TE-3, SEC-1 with RED-1 merged, SEC-2 with
   TE-5 and RED-2 merged, and JUDGE-1).
2. DoD 1 fails: `npm run lint` exits 1 (JUDGE-1). `npm run dod` therefore fails, and the first acceptance criterion is not met.
3. The acceptance criterion "OpenSSL cross-check passes where available" has no test that runs in CI (TE-12).

## What I verified myself

| Check | Result |
| --- | --- |
| `npm run dod` | **FAIL** at the first step. `eslint .` lints `.reviews/tls-checker/round-1/red-team-poc/live/live-poc.mjs` (6 `process.env` errors). With `--ignore-pattern '.reviews/**'`, lint passes. |
| `npm run typecheck`, `npm test` | PASS (web 123/123, shared 193/193, coverage gates met) |
| `npm run e2e` | PASS 11/11 (Redis on :6379) |
| `go:vet`, `go:test` (`-race`, and `-tags qr_e2e`), `go:coverage` (98.0%), `go:e2e-check` | PASS |
| `go:integration` uncached (`-count=1 -v`), OpenSSL 4.1.1 locally | PASS 3/3, no SKIP |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 vulnerabilities |
| `semgrep` (owasp-top-ten, secrets, typescript, golang, `--error`) | 0 findings (185 rules, 168 files) |
| `gitleaks git` | no leaks |
| DA-1 PoC, reproduced in a scratch module (go1.27.5 darwin/arm64) | `leaf.Verify` with `Roots: nil` sends **`GET /inter.cer` to the loopback URL named in the cert**. Control: the same leaf verified against a fresh `x509.NewCertPool()` makes **0 fetches**. |
| TE adversarial Go (run with `go test -overlay`, tree untouched) | Fail as reported: RSA-kex TLS 1.2, TLS 1.0 RSA-kex, 3DES-only, pure MLKEM1024, immediate close, and TLS 1.2 mTLS give `not_tls`. Netguard: `3fff::1`, `5f00::1`, `::ffff:0:7f00:1` and `::ffff:0:a9fe:a9fe` are classed public. |
| DA-6 PoC | Reproduced: burst `202x12, 429`, 1 job, then a legitimate visitor gets `429 retryAfterSeconds:3590` |
| RED web PoCs | Reproduced: 6/52 fail (RT-12 x2, RT-13 x2, RT-14, RT-15) |
| TE-6 dispute | `internal/server/server_test.go:301-311` builds `NewWorker` with a resolver that answers `169.254.169.254` and asserts `{"error":"no_public_address"}` through the HTTP handler. So DA is right that the netguard wiring is unit-tested. TE is right that no e2e reaches netguard, and that the e2e checks dedupe keys for raw strings instead of the queue. |
| DA-7 | `check-result.tsx:94-96` prints only `tls.x25519mlkem768`, so a SecP384r1MLKEM1024 (grade A) result shows "X25519MLKEM768: no". |
| TE-8 | `tls-grade.ts:87-91`: `Date.parse("garbage")` is NaN, both comparisons are false, so the certificate is not expired and the grade is A. |
| SEC-1/2/3/6 | Confirmed by reading `env.ts:31,44`, `client-ip.ts:11-17`, `rate-limit.ts:22-25,46-48`, and `handlers.ts:63-69` (the client 429 branch has no log call). |
| PCR-8 | Already pinned: `checker_test.go` `findPK("ML-DSA")` panics if the name changes. |

## Disputes (both arguments, then the ruling)

- **TE-1 severity.** TE: HIGH, because the legacy servers the product exists to find produce zero findings. DA: MEDIUM, because the grade (F) is correct and nobody gets a falsely safe grade. **Ruling: MEDIUM, ACCEPTED.** The letter grade is right. The defects are a false statement ("not TLS") and missing findings. Both must be fixed this round.
- **TE-1 / TE-9: is widening the client cipher list allowed by the project rules?** **Ruling: yes.**
  - "NEVER implement/modify crypto primitives": `tls.InsecureCipherSuites()` is standard-library *configuration* of the existing stack, not a primitive.
  - "Standard library TLS stack": unchanged.
  - "One normal TLS handshake": it is still one ClientHello on one connection, with no enumeration and no retry. Offering RSA-kex AES suites is what OpenSSL's `DEFAULT` list still does.
  - "Read-only / no data sent": nothing is sent after the handshake, so a weak negotiated suite protects no data and exposes none.
  - DA showed that Go orders insecure suites last, so a server that honours the client's order is unaffected. A server that enforces its own order and prefers RSA-kex will be graded on that choice, which is a true fact about the server. This must be stated in ADR 0002.
  - RC4 stays out, so RC4-only servers fall into the alert outcome (fix 2c).
  - TE-9 must be fixed in the same change, because the wider list makes `kexGroup:"none"` reachable.
- **TE-2 severity.** TE: HIGH, a false negative on the core PQ signal. DA: LOW, because browsers cannot reach a pure-ML-KEM-only server, a server that also offers a hybrid already gets A, and EU guidance (BSI, ANSSI) prefers hybrids. **Ruling: LOW, ACCEPTED** (cheap, and it is the headline signal). DA's argument about reachability is correct.
- **TE-3 fix.** TE: map "EOF before any server byte" to `connect_failed`, with no grade. DA: that would hide PQ intolerance (our ClientHello is 1500 bytes and spans two segments), so use a distinct code. **Ruling: DA's design.** Use a distinct, ungraded code whose text names both possible causes.
- **TE-4 severity.** TE: MEDIUM. DA: LOW (rare, and the grade is too harsh rather than falsely safe). **Ruling: LOW, but ACCEPTED this round.** The new alert classification in fix 2c would otherwise label a TLS 1.2 mTLS server "refused every parameter set", which is a new false statement.
- **TE-6 severity.** TE: MEDIUM, "a regression in NewWorker wiring passes every test". DA: LOW, because `TestNewWorker` covers exactly that. **Ruling: LOW** (verified at `server_test.go:301-311`). The assertion fix is ACCEPTED. The private-resolver e2e mode is DEFERRED.
- **TE-7 severity.** TE: LOW. DA: INFO, because crypto/tls aborts when the server picks a group the client did not offer. **Ruling: INFO**, but ACCEPTED as a trivial fix, because Reports will reuse `gradeTls`.
- **RED-1 / SEC-1 severity.** RED: HIGH, because 50 requests a day lock out every visitor under the shipped default. SEC/DA: MEDIUM, because it affects availability of a free tool only, there is no data exposure, and one env requirement fixes it. **Ruling: MEDIUM, ACCEPTED with both fix parts (a) and (b).** No deployment exists yet, and the impact is availability only. The default must still not survive this round.
- **RED-4 / SEC-7 severity.** RED: LOW, the capability leaks. DA/SEC: INFO, intended anti-amplification behaviour on public data. **Ruling: INFO, ACCEPTED as a documentation fix.** The plan's claim "the checkId is the only capability" is false and must be corrected. No aliasing machinery is required.
- **DA-1 severity.** DA: MEDIUM (HIGH if any deploy target is not Linux). SEC-10: InsecureSkipVerify is safely contained because "no data is ever sent". **Ruling: HIGH, ACCEPTED, and SEC-10's "no impact" conclusion is overturned for nil/system roots.** I reproduced the fetch. Nothing in the code restricts the worker or `cmd/tlscheck` to Linux, no deploy target or Dockerfile exists, and on darwin (and Windows, whose platform verifier also chases AIA) the OS makes an HTTP request to an attacker-chosen URL, outside netguard and `Dialer.Control`. That bypasses the feature's central SSRF control and the plan's "no HTTP of any kind" invariant.
- **DA-3 severity.** DA: MEDIUM, because F for a missing intermediate is a claim a visitor can disprove in their browser. Counter-argument: plan §4 says "chain invalid -> F", the code implements the plan, and non-browser clients (curl, Go, Java, Python) really do fail on such a chain. **Ruling: LOW.** The copy fix is ACCEPTED, because the reason text must not overclaim. Offline intermediate completion with a `cert_chain_incomplete` reason is DEFERRED.
- **DA-4.** Nobody disputed it. **Ruling: MEDIUM, ACCEPTED.** The no-enumeration rule is correct, so the honest fix is scope labelling, not more handshakes.

## Rulings on every finding

Severity is the final severity. "Merged" rows follow their canonical row.

| ID | Final severity | Ruling | Reason |
| --- | --- | --- | --- |
| DA-tls-checker-1 | HIGH | ACCEPTED | Reproduced. On darwin, the platform verifier fetches an attacker AIA URL during `leaf.Verify` with nil or system roots, which bypasses netguard. Fix 1. |
| DA-tls-checker-2 | MEDIUM | ACCEPTED | An empty or missing root store silently grades every site F, and dev and prod disagree. Same fix as DA-1 (fix 1). |
| TE-tls-checker-1 | MEDIUM (was HIGH) | ACCEPTED | Reproduced. RSA-kex, TLS 1.0 RSA-kex and 3DES servers give `not_tls` with zero findings. Fix 2. |
| TE-tls-checker-3 | MEDIUM | ACCEPTED | Reproduced. An immediate close gives a public F. Fix 2b (DA's design). |
| DA-tls-checker-5 | LOW | ACCEPTED (merged into TE-3 fix) | A PQ-intolerant peer is mislabelled `not_tls`. Fix 2b. |
| TE-tls-checker-9 | LOW | ACCEPTED | Made reachable by TE-1. Rubric decision: new reason `no_forward_secrecy`, cap **E**. Fix 2d. |
| TE-tls-checker-4 | LOW (was MEDIUM) | ACCEPTED | Reproduced. Must be handled with fix 2c, which would otherwise make it worse. Fix 2e. |
| TE-tls-checker-2 | LOW (was HIGH) | ACCEPTED | Reproduced. Cheap, headline PQ signal. Fix 3. |
| DA-tls-checker-4 | MEDIUM | ACCEPTED | Reproduced (TLS 1.0-1.3 server gets A). Scope labelling. Fix 4. |
| DA-tls-checker-7 | LOW | ACCEPTED | Confirmed in code. The page contradicts its grade. Fix 4. |
| DA-tls-checker-8 | INFO | ACCEPTED | Folded into the fix-4 scope text; no extra handshakes. |
| DA-tls-checker-3 | LOW (was MEDIUM) | ACCEPTED (copy) + ACCEPTED-DEFERRED (chain completion) | The text must not overclaim (fix 4). Offline intermediate bundle is tracked in docs/decisions/tls-checker.md, D-3. |
| SEC-tls-checker-1 | MEDIUM | ACCEPTED | Confirmed. The production default is one shared bucket. Fix 5 (a + b). |
| RED-tls-checker-1 | MEDIUM (was HIGH) | ACCEPTED (merged into SEC-1) | PoC valid. See the dispute ruling. |
| SEC-tls-checker-2 | MEDIUM | ACCEPTED | Confirmed (RT-13). A /64 has unlimited buckets. Fix 6. |
| TE-tls-checker-5 | MEDIUM | ACCEPTED (merged into SEC-2) | Duplicate. |
| RED-tls-checker-2 | MEDIUM | ACCEPTED (merged into SEC-2) | Duplicate. Adds the queue-fill impact. |
| DA-tls-checker-6 | LOW | ACCEPTED | Reproduced. 13 parallel requests lock a host for about 1 h. Fix 7. |
| SEC-tls-checker-3 | LOW | ACCEPTED-DEFERRED | Real. Amplification is 1:1 and is bounded by per-client limits once fix 6 lands and by concurrency 8. Per-resolved-address cap tracked in docs/decisions/tls-checker.md, D-1. |
| RED-tls-checker-3 | LOW | ACCEPTED-DEFERRED (merged into SEC-3) | Duplicate. |
| SEC-tls-checker-4 | LOW | ACCEPTED | Reproduced. Cheap and in the core SSRF guard. Fix 8 (`2000::/3` rule + `3fff::/20`). |
| TE-tls-checker-11 | LOW | ACCEPTED (merged into SEC-4) | Duplicate. |
| RED-tls-checker-5 | LOW | ACCEPTED (merged into SEC-4) | Duplicate. |
| SEC-tls-checker-5 | LOW | ACCEPTED | Confirmed. Production accepts `http://` worker and `redis://` to non-loopback hosts. Small zod refinement. Fix 9. |
| SEC-tls-checker-6 | LOW | ACCEPTED | Confirmed. Threat-model control R1 is claimed but not implemented. Fix 10. |
| TE-tls-checker-7 | INFO (was LOW) | ACCEPTED | Unreachable today but wrong for Reports. Trivial. Fix 11. |
| TE-tls-checker-8 | LOW | ACCEPTED | Confirmed. Fails open on NaN. Fix 11. |
| TE-tls-checker-10 | LOW | ACCEPTED | Cross-field consistency for threat T2. Fix 11. |
| TE-tls-checker-6 | LOW (was MEDIUM) | ACCEPTED (assertion) + ACCEPTED-DEFERRED (netguard e2e mode) | See the dispute ruling. Fix 12. Private-resolver e2e is tracked in docs/decisions/tls-checker.md, D-4. |
| TE-tls-checker-12 | LOW | ACCEPTED | The acceptance criterion's OpenSSL evidence never runs in CI. Fix 13. |
| SEC-tls-checker-13 | LOW | ACCEPTED (merged into TE-12) | Duplicate. |
| SEC-tls-checker-7 | INFO | ACCEPTED (docs) | The plan's "only capability" claim is false. Fix 14. |
| RED-tls-checker-4 | INFO (was LOW) | ACCEPTED (merged into SEC-7) | Duplicate. |
| RED-tls-checker-6 | LOW | ACCEPTED (docs) | Correct code, deployment hazard. Fix 14 (README). The proxy shared-secret header is deferred to deploy, D-6. |
| TE-tls-checker-13 | INFO | ACCEPTED-DEFERRED | Partly closed by the fix-2 goldens. Joining the Go and TS golden sets is tracked in D-5. |
| TE-tls-checker-14 | INFO | ACCEPTED-DEFERRED | UX only; the "still running" state exists. D-7. |
| SEC-tls-checker-8 | INFO | ACCEPTED-DEFERRED | GDPR processor record and EU resolver default belong to the deploy record of processing. D-8. |
| SEC-tls-checker-9 | INFO | ACCEPTED-DEFERRED | Sink retention is a deploy item, like SEC-scaffold-7. D-9. |
| SEC-tls-checker-10 | INFO | REJECTED in part | Its conclusion "no impact" is wrong for nil/system roots (DA-1). InsecureSkipVerify itself is acceptable once fix 1 lands. Recorded in docs/decisions/tls-checker.md. |
| SEC-tls-checker-11 | INFO | ACCEPTED as false positive | The semgrep suppressions are justified. See builder items. |
| SEC-tls-checker-12 | INFO | ACCEPTED-DEFERRED | Check the shipped artifact once a release pipeline exists. D-10. |
| SEC-tls-checker-14 | INFO | ACCEPTED-DEFERRED | Redis image digest pin. Joins SEC-scaffold-8 (ci-maintenance). D-11. |
| RED-tls-checker-7 | INFO | ACCEPTED-DEFERRED | Consumer concurrency equals worker slots today. D-12. |
| RED-tls-checker-8 | INFO | No action | Controls that held; recorded. |
| JUDGE-tls-checker-1 | MEDIUM | ACCEPTED | DoD 1 fails: root `eslint .` lints `.reviews/**` PoC files. Fix 15. |

Counts of distinct open ACCEPTED items (after merges): CRITICAL 0, HIGH 1 (DA-1), MEDIUM 7 (DA-2, DA-4, TE-1, TE-3, SEC-1, SEC-2, JUDGE-1). All other accepted items are LOW or INFO.

## Builder items

- **Semgrep suppressions** (`workers/tls/internal/checker/helpers_test.go:56,58`, rule `go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key`): **ACCEPTED, false positive.** The file is `_test.go`, never compiled into a binary. The keys are in-memory detection inputs. Each suppression names the exact rule. SEC showed both are needed (the rule also fires at 2048). Condition: this rule ID may never be suppressed in a non-test file. Recorded in docs/decisions/tls-checker.md.
- **Scaffold deferrals SEC-scaffold-3, -9, -r2-1, -r2-2: CLOSED (verified).**
  - -3: `csp.ts` builds a nonce with `'strict-dynamic'` and no production `unsafe-inline` in `script-src`. The e2e test is at `e2e/tls-check.spec.ts:102`.
  - -9: bearer auth with constant-time compare, and the worker refuses to start without a token of 32+ characters on any address.
  - -r2-1: `noInlineConfig`, an extended ban, and `process-grep.test.ts`, all passing.
  - -r2-2: `env.ts` requires an origin-only URL, https in production, and the loopback opt-in.
- **Plan change requests:**
  - PCR-1: ACCEPTED (stricter).
  - PCR-2: ACCEPTED, superseded and extended by fix 8.
  - PCR-3: ACCEPTED (Go `ValidateHost` is authoritative).
  - PCR-4: ACCEPTED AS TEMPORARY. Bundling the consumer is tracked in D-13.
  - PCR-5: ACCEPTED.
  - PCR-6: ACCEPTED.
  - PCR-7: ACCEPTED.
  - PCR-8: ACCEPTED (already pinned by the `findPK`/`findSig` panics).
  - PCR-9: ACCEPTED (the excluded files contain wiring only).

## Fix list for the builder (ACCEPTED items only; write a failing test first for each)

1. **DA-1, DA-2 (HIGH/MEDIUM): explicit trust anchors, never the platform verifier.**
   - a. `checker.Options.Roots` becomes mandatory. `Check` returns `internal` when it is nil, and `server.NewWorker` refuses a nil or empty pool. Never pass `nil` or `x509.SystemCertPool()` to `Verify`.
   - b. `cmd/tlsworker` and `cmd/tlscheck` load roots from a pinned, versioned PEM bundle into a fresh `x509.NewCertPool()`. Either vendor or embed the bundle with its source and version recorded, or read a path from a validated env var such as `TLS_WORKER_CA_BUNDLE`. Both binaries refuse to start if the bundle is missing, unparsable or empty. Add unit tests for missing, empty and valid bundles.
   - c. Add a regression test that runs on darwin and Linux: a leaf whose AIA and OCSP URLs point at a loopback `httptest` listener goes through `checker.Check`. Assert 0 hits on the listener and `chainValid:false`.
   - d. Do not add any AIA fetching in Go.
   - e. Update ADR 0002: §1 (verification uses explicit roots only, and why), §2 (no OS-level network side effects), the bundle source and update process, and a note that SEC-10's ruling now depends on this. Update the README and `.env.example` if you add an env var.
2. **TE-1, TE-3/DA-5, TE-9, TE-4: wider ClientHello and honest handshake-failure outcomes** (`workers/tls/internal/checker`, `packages/shared`).
   - a. Set `tls.Config.CipherSuites` explicitly to the IDs of `tls.CipherSuites()` plus `tls.InsecureCipherSuites()`, **excluding every RC4 suite**. No GODEBUG. Keep one handshake. Add Go golden cases for an RSA-kex-only TLS 1.2 server, TLS 1.0 RSA-kex and 3DES-only (TE's three tests). Add a test that a server offering ECDHE-GCM and RSA-kex and honouring client order negotiates ECDHE-GCM.
   - b. Track bytes written and read in `cappedConn`. If the ClientHello was written and the peer closed or reset before sending **any** byte, return a new error code (for example `closed_after_hello`). It gets **no grade**. Its UI text must say that this can be a temporary failure or a server or middlebox that cannot handle a large (post-quantum) ClientHello. Keep `not_tls` (F) for non-TLS bytes and for the read-cap case.
   - c. If the handshake fails with a TLS alert from the server (`errors.As(err, &tls.AlertError)`) **before** the server certificate was received, return a new error code (for example `no_common_params`). Grade it F with reason `handshake_failed`, and use honest text ("the server refused every protocol version, cipher suite and key exchange offered").
   - d. TE-9 rubric: add reason `no_forward_secrecy`, cap **E**, set when `kexGroup === "none"`. Add it to `GradeReasonSchema`, `CAP`, the UI `REASONS` map and plan §4. When `kexGroup` is `none`, the `tls.kex.classical-only` finding text must say "RSA key transport, no forward secrecy". Add positive fixtures (TLS 1.2 RSA-kex AEAD gives E) and negative fixtures (ECDHE AEAD), and update `golden.json`.
   - e. TE-4: set `GetClientCertificate` to record that a client certificate was requested (and return an empty certificate, as today). If the handshake then fails, return a new **ungraded** code `client_cert_required`, never `not_tls` or `no_common_params`. Add tests for TLS 1.2 and TLS 1.3 mTLS servers. TLS 1.3 may keep returning the observation; document the asymmetry in ADR 0002.
   - f. Add every new error code to `TlsErrorCodeSchema`, the Go `ErrorCode` constants, the UI `ERRORS` map and plan §3, and state in each case whether it is graded. Add schema round-trip tests.
3. **TE-2: offer pure ML-KEM-1024.** Add `tls.CurveID(514)` after the three hybrids in `curvePreferences`. Add `"MLKEM1024"` to `kexGroups` and `KEX_GROUPS`. Generalise `PQ_HYBRID_GROUPS` to a PQ-group set (`isPqKexGroup`) that includes it, so it grades A (rubric row A in plan §4). Add a Go golden case (TE's `TestAdvPureMLKEM1024Server`) and a negative fixture in `tls.kex.classical-only`.
4. **DA-4, DA-7, DA-8, DA-3 (copy): honest result page** (`check-result.tsx`, `page.tsx`).
   - a. Label the letter as a grade of the one connection the checker negotiated (key exchange, protocol, certificate).
   - b. Always show a scope note under the grade. It must say that the check makes one connection to one address (name the family from `resolvedFamily`), that it does not test whether older TLS versions or weaker ciphers are *also* enabled, and that the grade does not mean the certificate is quantum-safe.
   - c. Replace the "X25519MLKEM768: yes/no" line with "Post-quantum key exchange: yes/no (<group>)", based on the PQ-group set from fix 3. Keep `pq-status` or update the e2e selector.
   - d. Change `REASONS.cert_untrusted` so it does not overclaim, for example: "A standard TLS client could not verify the certificate chain to a trusted root (this includes a missing intermediate certificate)."
   - e. Add an e2e assertion that the scope text is present. Add a unit or e2e test that a `SecP384r1MLKEM1024` result shows "Post-quantum key exchange: yes".
   - f. Record in ADR 0002 that the letter is a negotiated-connection grade and that Reports must not reuse it as a configuration grade.
5. **SEC-1 / RED-1: no shared-bucket lockout.**
   - a. In `env.ts`, production must set `TRUSTED_PROXY_HOPS` explicitly and it must be >= 1. Reject 0 or a missing value in production unless an explicit opt-in env var is set (name it, validate it with zod, and document it in `.env.example` and the README).
   - b. When `clientIp` returns null, do **not** apply the per-client 10/min and 50/day limits to a single "unknown" key. Apply a separate, much higher global ceiling for unidentified clients (documented constant), and log a rate-limited warning when hops > 0 but no IP could be derived.
   - c. Turn RT-12 into a unit test in `handlers.test.ts`/`env.test.ts`. Update ADR 0002 §4 and the "Negative" consequences: remove "fails limited, not open".
6. **SEC-2 (+TE-5, RED-2): normalise the client identity before the HMAC.** IPv4-mapped IPv6 unmaps to IPv4. IPv4 stays /32. Other IPv6 is masked to /64. Add tests: two addresses in one /64 share a key, `::ffff:198.51.100.7` equals `198.51.100.7`, and different /64s differ. Turn RT-13 into a handler test.
7. **DA-6: count jobs, not requests.** Increment the per-host hourly counter only for the request that wins `claimHost`. If that request exceeds the cap, release the claim and return 429. Turn `host-cap-lockout.test.ts` into a unit test: 13 concurrent requests give 1 job, and a visitor after the dedupe expires gets 202.
8. **SEC-4 (+TE-11, RED-5): IPv6 allowlist.** After `Unmap()`, an IPv6 address must be inside `2000::/3` before the denylist applies. Add `3fff::/20` to `defaultDeny`. Keep all existing entries. Add first/last tests for `3fff::/20` and table tests for `::ffff:0:7f00:1`, `::ffff:0:a9fe:a9fe`, `5f00::1`, `4000::1`, `1::1` (denied) and a normal `2a00::/12` address (allowed). Update the lists in plan §5 and ADR 0002 §2.
9. **SEC-5: no cleartext transport off-host in production.** In `env.ts`, production allows `http:` for `TLS_WORKER_URL` and `redis:` for `REDIS_URL` only when the host is loopback. Otherwise it requires `https:` / `rediss:`. Add tests.
10. **SEC-6: implement threat-model control R1.** Log the client-limit 429 (`tls_check_rejected`, outcome `client_rate_limited`). Add a truncated daily-rotating client key (first 16 hex characters of `clientKey`) to the queued, deduped and rejected events. Add tests that the 429 is logged and that no raw IP appears in any log call.
11. **TE-7, TE-8, TE-10: grader and schema hardening.**
    - TE-8: `gradeTls` treats an unparsable `notBefore`/`notAfter` as `cert_expired` (fail closed).
    - TE-7: `kexGroup:"unknown"` gives `quantumRisk:"unknown"` with its own title, and keeps the B cap. Update the fixture `tls13-unknown-group.json` and its golden file.
    - TE-10: `TlsObservationSchema` refinements:
      - TLS 1.3 requires a `TLS_AES_*`/`TLS_CHACHA20_*` suite.
      - TLS 1.0-1.2 forbids those suites.
      - PQ groups require TLS 1.3.
      - `kexGroup:"none"` requires TLS <= 1.2.
    - Add tests for each case. Check that all Go goldens still parse (TE's pipeline-drift test).
12. **TE-6 (assertion part):** In the SSRF e2e test, assert BullMQ `getJobCounts()` (waiting + active + completed + failed) is unchanged before and after the five rejections, instead of checking dedupe keys for raw strings.
13. **TE-12 / SEC-13:** The CI integration step must actually run the OpenSSL cross-check. Install a pinned OpenSSL >= 3.5 (for example a pinned container or a build step) and make the test fail instead of skip when `QR_REQUIRE_OPENSSL=1`, which CI sets. Add a CI assertion that the log has no SKIP.
14. **Docs (SEC-7/RED-4, RED-6):**
    - Correct plan §6 and threat I2, and ADR 0002 §5: the checkId is a capability for one host and its 5-minute dedupe window, not per user.
    - README deployment section: the app port must be reachable only through the `TRUSTED_PROXY_HOPS` proxies, which must append (not forward) `X-Forwarded-For`.
15. **JUDGE-1:** Add `.reviews/**` to `globalIgnores` in `eslint.config.mjs`, then confirm the full `npm run dod` exits 0. Do not delete or edit the reviewers' PoCs.
16. **Docs and DoD:**
    - Update ADR 0002, plan §§3-5 and 7, the README, CHANGELOG and `.env.example` for all of the above.
    - Re-run `npm run dod` and record the result in `round-2/build-log.md`.

## Deferred and rejected (tracked in docs/decisions/tls-checker.md)

| ID | Ruling | One line |
| --- | --- | --- |
| SEC-3 / RED-3 | DEFERRED (D-1) | Per-resolved-address target cap. Amplification is 1:1 and bounded after fix 6. |
| DA-3 (chain completion) | DEFERRED (D-3) | Offline CCADB intermediate bundle and `cert_chain_incomplete`. The copy is fixed now. |
| TE-6 (netguard e2e) | DEFERRED (D-4) | A `qr_e2e` private-answer resolver mode. Wiring is already covered by `TestNewWorker`. |
| TE-13 | DEFERRED (D-5) | Join the Go and TS golden sets. |
| RED-6 (proxy auth header) | DEFERRED (D-6) | Deploy-layer control. The README note is fixed now. |
| TE-14 | DEFERRED (D-7) | Polling backoff (UX only). |
| SEC-8 | DEFERRED (D-8) | Resolver as a GDPR processor and EU default (deploy record of processing). |
| SEC-9 | DEFERRED (D-9) | Log-sink 14-day retention in IaC. |
| SEC-12 | DEFERRED (D-10) | Run `check-no-e2e` on the shipped artifact once a release pipeline exists. |
| SEC-14 | DEFERRED (D-11) | Pin the Redis image digest (ci-maintenance). |
| RED-7 | DEFERRED (D-12) | Server-side slot wait deadline. |
| PCR-4 | DEFERRED (D-13) | Bundle the consumer and drop `tsx` from runtime dependencies. |
| SEC-10 | REJECTED in part | "No impact" is false with nil/system roots (DA-1). Acceptable after fix 1. |
| semgrep `use-of-weak-rsa-key` x2 | FALSE POSITIVE | Test-only detection inputs. Recorded. |

No HIGH or CRITICAL finding was rejected. The three HIGH-to-lower re-ratings (TE-1, TE-2, RED-1) are recorded with reasons in docs/decisions/tls-checker.md.
