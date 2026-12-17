# tls-checker round 2: build log (builder, fix round)

Date: 2026-12-14/15. Branch `feat/tls-checker`, uncommitted (no commit made).
Scope: ONLY the ACCEPTED fix-list items 1-16 of `.reviews/tls-checker/round-1/verdict.md`.
No deferred (D-1..D-13) or rejected item was implemented.
Environment: macOS arm64, go1.27.5, Node 22.23.5, Redis 7.2.7 on 127.0.0.1:6379, OpenSSL 4.1.1
(Homebrew), semgrep 185 rules, govulncheck, gitleaks.

## Definition of Done results (`npm run dod`, exit 0)

| DoD | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | PASS, 0 problems (was FAIL in round 1, JUDGE-1) |
| 1 | `npm run typecheck` | PASS (web + shared) |
| 1 | `npm test` | PASS: web 177/177 (12 files), shared 240/240 (6 files); coverage thresholds met |
| 1 | `npm run e2e` | PASS 11/11 (3 smoke + 8 tls-check) against a production build, the consumer, the `qr_e2e` worker and Redis |
| 2 | `npm run go:vet` | PASS (`go vet ./...` and `-tags qr_e2e`) |
| 2 | `npm run go:test` | PASS (`go test ./... -race`, plus `-tags qr_e2e ./internal/netguard/`). 88 top-level Go tests, 0 fail, 0 skip |
| 2 | `npm run go:coverage` | PASS: 98.1% on `internal/` (checker 98.0, netguard 96.9, server 100, trust 97.9) |
| 2 | `npm run go:e2e-check` | PASS: production tlsworker has no `qr_e2e` code |
| 2 | `npm run go:integration` | PASS: `openssl-crosscheck.sh`, `QR_REQUIRE_OPENSSL=1`, 4/4 (version gate + 3 cross-checks), "ran without skips" |
| 3 | `npm run audit` | PASS: found 0 vulnerabilities |
| 3 | `npm run go:vulncheck` | PASS: No vulnerabilities found |
| 4 | `npm run semgrep` | PASS: 185 rules on 185 files, 0 findings |
| - | `npm run secrets` (gitleaks git) | PASS: no leaks found |
| - | `gitleaks dir` on every file git would commit (tracked + untracked, not ignored) | PASS: no leaks found |
| - | `gitleaks dir .` (whole tree) | 9 `generic-api-key` hits, all in `apps/web/.next/` (gitignored build output: per-build random Next.js preview/encryption keys from the e2e production build). Not committable, not a secret of ours |
| - | `gofmt -l workers/tls` | clean |
| 5 | security-auditor / red-team round 2 | NOT RUN (next workflow step) |
| 6 | Docs | ADR 0002, plan (§§1-7, 9 + round-2 change requests 10-14), README, CHANGELOG, `.env.example`, fixture README |

Coverage (scanner/grading logic):
- `packages/shared`: 99.36% stmts / 99.05% branches / 100% funcs / 100% lines (`tls-grade.ts` 100%, `tls-check.ts` 98.52%).
- `apps/web` (`src/lib` + `src/server`): 98.70% stmts / 94.71% branches / 96.82% funcs / 100% lines.
- Go `internal/`: 98.1%.

Test-first: for every item the test was written and seen failing (compile failure or assertion failure)
before the fix. Additionally, the AIA regression test was mutation-checked: with `Roots: nil`
temporarily passed to `Verify`, it failed on darwin ("verification made 1 HTTP request(s)"); restored afterwards.

## Fix list: change and covering test per item

| # | Finding(s) | Change | Test(s) |
| --- | --- | --- | --- |
| 1a | DA-1, DA-2 | `checker.Options.Roots` is now `*trust.Anchors` (only constructible into a fresh `x509.NewCertPool()`); `Check` returns `internal` before resolve/dial when nil or empty; `verify` never passes a nil pool. `server.NewWorker` refuses nil/empty anchors. | `checker/round2_test.go` `TestDA1_RootsAreMandatory`; `server_test.go` `TestNewWorker` (nil and zero anchors rejected) |
| 1b | DA-1, DA-2 | New `workers/tls/internal/trust`: embedded pinned Mozilla bundle `mozilla-roots.pem` (116 roots, SHA-256 `c2929361…c64f`), strict `FromPEM`, `FromCerts`, `LoadFile` (absolute path, <= 4 MiB), `Load`. `cmd/tlsworker` loads anchors (optional `TLS_WORKER_CA_BUNDLE`), `cmd/tlscheck` too (`-ca-bundle`); both refuse to start on missing/empty/unparsable. `cmd/tlse2e` uses `trust.FromCerts`. `update-roots.sh` regenerates the file. | `trust/trust_test.go` (pinned hash + count, empty/garbage/wrong-type/trailing data, missing/empty/relative/oversized file, valid, nil/zero anchors); `tlsworker/main_test.go` `TestLoadConfigTrustAnchors` (default, missing, empty, garbage, relative, valid); `tlscheck/main_test.go` `TestRunTrustAnchors` |
| 1c | DA-1 | — | `TestDA1_NoAIAOrOCSPFetchDuringVerify`: leaf with AIA/OCSP/CRL URLs on a loopback `httptest` listener and a missing intermediate goes through `checker.Check`; asserts 0 hits and `chainValid:false` (runs on darwin and Linux) |
| 1d | DA-1 | No AIA fetching added anywhere. | (by inspection) |
| 1e | DA-1 | ADR 0002 §1: explicit roots only and why, no OS network side effects, bundle provenance table and update process, link to the SEC-10 ruling. README and `.env.example` (`TLS_WORKER_CA_BUNDLE`). | — |
| 2a | TE-1 | `clientCipherSuites` = `tls.CipherSuites()` + `tls.InsecureCipherSuites()` minus every RC4 suite, set on `tls.Config.CipherSuites`. No GODEBUG, one handshake. | `TestTE1_ClientCipherSuitesExcludeRC4AndIncludeLegacy`; `TestTE1_LegacyServersAreObserved` (RSA-kex TLS 1.2, TLS 1.0 RSA-kex, 3DES-only; new goldens `rsa-kex-tls12`, `tls10-rsa-kex`, `3des-only`); `TestTE1_ClientHelloOrdersSecureSuitesFirst` (server offers RSA-kex + ECDHE-GCM, negotiates ECDHE-GCM; ClientHello order checked) |
| 2b | TE-3, DA-5 | `cappedConn` counts bytes written/read. ClientHello written and 0 bytes read -> new ungraded `closed_after_hello`. `not_tls` kept for non-TLS bytes and the read cap. | `TestTE3_ClosedAfterHello` (close, immediate close, RST, partial record stays `not_tls`; golden `closed-after-hello`); `TestTE3_CappedConnCountsBytes` |
| 2c | TE-1 | Peer alert before the server certificate -> new `no_common_params` (F, `handshake_failed`). Matches `*net.OpError{Op:"remote error"}` (how crypto/tls reports peer alerts) plus `tls.AlertError`; see plan change request 11. | `TestTE1_NoCommonParams` (RC4-only server, golden `no-common-params`; TLS 1.3-only server vs 1.2 client); `TestTE1_IsRemoteAlert`; existing "no common version" case now expects `no_common_params` |
| 2d | TE-9 | Reason `no_forward_secrecy` (cap E) when `kexGroup==="none"`, in `GradeReasonSchema`, `CAP`, UI `REASONS`, plan §4. Finding title "Key exchange is RSA key transport, no forward secrecy (not quantum-safe)". Positive fixture `tls.kex.classical-only/positive/tls12-rsa-kex.json`; golden regenerated. | `tls-round2.test.ts` "TE-tls-checker-9" (RSA-kex AEAD -> E; ECDHE AEAD -> C without the reason); `tls-golden.test.ts`; `tls-grade.test.ts` canonical-order test now covers every reason |
| 2e | TE-4 | `GetClientCertificate` records the request and sends an empty certificate; a failed handshake after a request -> new ungraded `client_cert_required`. TLS 1.3 asymmetry documented in ADR 0002 §1. | `TestTE4_ClientCertRequired` (TLS 1.2 required -> code, golden `client-cert-required-tls12`; TLS 1.3 -> observation; TLS 1.2 optional request -> observation) |
| 2f | TE-1/3/4 | Codes added to Go `ErrorCode` + `allErrorCodes`, `TlsErrorCodeSchema`, `isGradedError`, UI `ERRORS`, plan §3 (graded or not stated). | `checker_test.go` `TestEnumsMatchSharedSchema` (Go codes must exist in TS); `tls-round2.test.ts` round-trip through `TlsErrorCodeSchema`, `WorkerResponseSchema`, `TlsCheckResponseSchema`, and grading per code |
| 3 | TE-2 | `curveMLKEM1024 = tls.CurveID(514)` after the three hybrids; `"MLKEM1024"` in `kexGroups`/`KEX_GROUPS`; `isPqHybridGroup` generalised to `PQ_KEX_GROUPS`/`isPqKexGroup`. Negative fixture `tls.kex.classical-only/negative/tls13-mlkem1024.json`. | `TestTE2_PureMLKEM1024` (golden `mlkem1024-only`); `TestKexGroupName`, `TestCurvePreferencesOfferEveryHybridFirst`; `tls-round2.test.ts` "TE-tls-checker-2" (grade A); `tls-check.test.ts` `isPqKexGroup`; golden test |
| 4a-d | DA-4, DA-7, DA-8, DA-3 | Copy moved to `apps/web/src/lib/check-copy.ts`: `GRADE_LABEL` ("Grade of the connection we negotiated"), `scopeNote(family)` (one connection, one IPv4/IPv6 address, does not test older versions/weaker ciphers, not a quantum-safe-certificate claim), `pqStatusText` ("Post-quantum key exchange: yes/no (<group>)"), new `cert_untrusted` text. `check-result.tsx` renders label, scope note (always), and `pq-status`. `/check` intro copy adjusted. | `src/lib/check-copy.test.ts` (SecP384r1MLKEM1024 -> yes, every group, scope note per family, label, `cert_untrusted` exact text, every reason/code has text) |
| 4e | DA-4, DA-7 | — | `e2e/tls-check.spec.ts`: PQ test asserts "Post-quantum key exchange: yes (X25519MLKEM768)", the grade label and three scope-note phrases; classical test asserts "no (X25519)" and the scope note |
| 4f | DA-4 | ADR 0002 §1 "What the letter grades": negotiated-connection grade; Reports must not reuse it as a configuration grade. | — |
| 5a | SEC-1, RED-1 | `env.ts`: production requires `TRUSTED_PROXY_HOPS` 1..10 unless `QR_ALLOW_NO_PROXY=1` (zod literal). Missing/empty/0 rejected. | `env.test.ts` "SEC-tls-checker-1: TRUSTED_PROXY_HOPS in production" |
| 5b | SEC-1, RED-1 | No IP -> no per-client bucket; separate global ceiling `LIMITS.unidentifiedPerMinute=120`, `unidentifiedPerDay=5000` (`RateLimiter.checkUnidentified`). `tls_check_client_ip_missing` warning via `throttled(log, 60 s)` when hops > 0. | `rate-limit.test.ts` (ceiling separate and >= 10x, daily ceiling); `handlers.test.ts` unidentified ceiling 429 logged; warning once per minute and not with hops 0; `log.test.ts` `throttled` |
| 5c | SEC-1, RED-1 | RT-12 as a unit test; ADR 0002 §4 and "Negative" consequences updated ("fails limited, not open" removed). | `handlers.test.ts` "SEC-tls-checker-1 (RT-12)" |
| 6 | SEC-2, TE-5, RED-2 | `clientIdentity()` in `client-ip.ts` (IPv4 /32, mapped IPv6 -> IPv4, other IPv6 -> /64); `clientKey` HMACs the identity. | `client-ip.test.ts` `clientIdentity`; `rate-limit.test.ts` "SEC-tls-checker-2" (same /64 equal, mapped == IPv4, different /64 differ); `handlers.test.ts` "SEC-tls-checker-2 (RT-13)" (60 requests from one /64 -> exactly 10 accepted; mapped and plain IPv4 share a budget) |
| 7 | DA-6 | Handler order: dedupe lookup -> queue depth -> `claimHost` -> host counter only for the winner -> on 429 `releaseHost`. | `handlers.test.ts` "DA-tls-checker-6" (13 concurrent -> all 202, 1 checkId, 1 job, host counter 1, visitor after dedupe expiry 202; 13th job/hour -> 429 and claim released) |
| 8 | SEC-4, TE-11, RED-5 | `netguard.isPublic`: after `Unmap()`, IPv6 must be in `2000::/3`; `3fff::/20` added to `defaultDeny`; all old entries kept. Plan §5 and ADR 0002 §2 updated. | `netguard_test.go` `TestSEC4_IPv6MustBeInside2000Slash3` (3fff::/20 first/last, `::ffff:0:7f00:1`, `::ffff:0:a9fe:a9fe`, `5f00::1`, `4000::1`, `1::1` denied; `2a00:1450:…` allowed); `3fff::/20` added to `planDeny` so the first/last-address test covers it |
| 9 | SEC-5 | `env.ts`: in production `TLS_WORKER_URL` must be `https:` and `REDIS_URL` `rediss:` unless the host is `localhost`/`127.0.0.1`/`[::1]`. | `env.test.ts` "SEC-tls-checker-5" (accepted and rejected URLs; non-production unchanged) |
| 10 | SEC-6 | Client-limit 429 logged as `tls_check_rejected` / `client_rate_limited`. `client` (first 16 hex of the daily key via `logClientKey`, or `unidentified`) on queued, deduped (both dedupe paths) and every rejected event. | `handlers.test.ts` "SEC-tls-checker-6" (429 logged with 16-hex key; queued/deduped/rejected share one key; no raw IPv4/IPv6 or /64 prefix in any log line); `rate-limit.test.ts` `logClientKey` |
| 11 | TE-7, TE-8, TE-10 | `gradeTls`: NaN `notBefore`/`notAfter` -> `cert_expired`; `unknown` group -> `quantumRisk:"unknown"`, title "Key exchange group not recognised; cannot confirm it is quantum-safe", B cap kept (fixture golden regenerated). `TlsObservationSchema` refinements: TLS 1.3 <-> TLS 1.3 suite, PQ groups need TLS 1.3, `none` needs TLS <= 1.2. | `tls-round2.test.ts` TE-7, TE-8 (3 cases), TE-10 (each rule), and "Go golden observations parse with WorkerResponseSchema" (all 24 Go goldens: TE's pipeline-drift test) |
| 12 | TE-6 (assertion) | SSRF e2e asserts BullMQ `getJobCounts()` unchanged (after draining) and no `added` event in `bull:tls-check:events` during the five rejections; the spec file runs serially (plan change request 12). | `e2e/tls-check.spec.ts` "SSRF targets are rejected with 400 and nothing is enqueued" (passed) |
| 13 | TE-12, SEC-13 | `workers/tls/openssl-crosscheck.sh` (bash, pipefail): `QR_REQUIRE_OPENSSL=1`, fails on any `--- SKIP`. Used by `npm run go:integration` and new CI job `openssl-crosscheck` in `golang:1.27.5-trixie` (Debian 13, OpenSSL 3.5.x) with a version assertion step. Old skipping step removed from the `go` job. | `TestOpenSSLVersionGate`; verified: script exits 0 with OpenSSL 4.1.1 and exits 1 with only macOS LibreSSL on PATH |
| 14 | SEC-7, RED-4, RED-6 | Plan §6 + threat I2 and ADR 0002 §5: checkId is a capability for one host and its 5-minute dedupe window, not per user. README "Deployment: client IPs and rate limits": app port only via the proxies, proxies must append X-Forwarded-For. | — (docs) |
| 15 | JUDGE-1 | `.reviews/**` in `globalIgnores` (`eslint.config.mjs`). Reviewer PoCs untouched. | `eslint-env-ban.test.ts` "JUDGE-tls-checker-1: lint scope"; `npm run lint` exits 0 |
| 16 | all | ADR 0002, plan §§1-7 and 9, README, CHANGELOG, `.env.example`, fixture README updated; `npm run dod` re-run (above). | — |

## Notes for the reviewers and judge

1. **Root bundle provenance.** Nothing was downloaded. `mozilla-roots.pem` was exported from the local
   Node.js v22.23.5 runtime's built-in Mozilla NSS store (`require("tls").rootCertificates`), which anyone with
   that Node version can regenerate byte-for-byte (`update-roots.sh`). The exact NSS version is not exposed by the
   Node binary, so ADR 0002 records the Node version, count and SHA-256 instead.
2. **Plan change requests 10-14** are in `docs/plans/tls-checker.md` (embedded bundle + optional override;
   remote-alert matching via `net.OpError`; serial e2e spec; copy module; DoD integration now requires OpenSSL).
3. **CI image digests.** The new `golang:1.27.5-trixie` CI image is pinned by tag, not digest (I had no network
   access to look up a digest). It is marked `TODO(ci-maintenance, D-11)`, like the existing Redis image. The CI
   job was not executed (no push); the YAML parses.
4. **DA-6 edge case.** When the dedupe-claim winner is over the per-host cap and releases its claim, a request
   that raced in between can get a 202 with that winner's checkId, which then 404s ("not found or expired").
   That is the behaviour the fix list prescribes ("release the claim and return 429"), and it is rare.
5. **Round-1 red-team web PoCs RT-14 and RT-15 still fail by design.** RT-14 is deferred (D-1). RT-15 was ruled a
   documentation fix (item 14).
6. Unchanged deferred items: D-1, D-3..D-13.
