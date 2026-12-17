# tls-checker round 4: test-engineer review

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree. Nothing staged (`git diff --cached --quiet`
exits 0 before and after this review). No application file was modified. Paths are repo-relative.
New tests live under `.reviews/tls-checker/round-4/adversarial/` (Go via `-overlay`, TS via a separate vitest config,
shell probes in throwaway repos).

## Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 2 (TE-tls-checker-r4-1, TE-tls-checker-r4-2) |
| INFO | 3 (TE-tls-checker-r4-3, -4, -5) |

All four round-3 fixes meet their pass conditions (table below). I found no false positive or false negative of
`tls.cert.weak-key` via `cert_key_too_small` across 60+ in-process cases and 8 `openssl s_server` samples. Neither LOW
is a detection error: one is a gate bypass that needs deliberate index-flag use, and one is a test gap where the code
is correct.

## Suites run

| Command | Result |
| --- | --- |
| `cd workers/tls && go test ./... -race -count=1` | all 6 packages ok |
| `npm test` | web 13 files / 193 passed (cov 98.73/94.95/96.92/100); shared 8 files / 261 passed (cov 99.38/99.07/100/100) |
| `go test -tags integration -run 'TestSEC27_OpenSSL\|TestOpenSSL' ./internal/checker/` (OpenSSL 4.1.1) | 5/5 PASS, no skips, incl. `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` tls1_2 + tls1_3 |
| `round-4/adversarial/go/run-go.sh` (new, `-race`) | 11 tests / 60+ subtests PASS |
| `node_modules/.bin/vitest run --config .reviews/tls-checker/round-4/adversarial/ts/vitest.config.mts` (new) | 22/22 PASS |
| `round-4/adversarial/mutation/run-mutants.sh` (new) | 12 mutants, see TE-r4-2 |
| `round-4/adversarial/dod/guard-probe.sh` (new) | see TE-r4-1 |
| RED `round-3/red-team-poc/script/run-dod-committable-poc.sh` | P1 `dod:committable exit=1` with "partially staged changes". P2-P4 unchanged (deferred D-11 ext., D-29) |

## Round-3 fix verification (verdict "Round-4 verification criteria")

| Fix | Pass condition | Result |
| --- | --- | --- |
| 1 rule 2a | placed after rule 2, before rule 3; keyed on `leafRSABits` | **Met.** `checker.go:295` `f.certSeen && f.leafRSABits > 0 && f.leafRSABits < minRSABits`. It reads only the fact recorded in `VerifyConnection`, never error text. |
| 1 | F + `weak_key` + exactly one `tls.cert.weak-key` finding | **Met.** `tls-grade.ts:89-104`. My TS tests: IDN/punycode/long hosts give one `FindingSchema`-valid finding with no `keySizeBits`, `now`-independent; every other error code yields no weak-key finding; a failed API body with the finding passes `TlsCheckResponseSchema`. |
| 1 | RSA-512/768 on TLS 1.2 ECDHE, RSA-kex, TLS 1.3, + RequestClientCert | **Met.** Builder tests pass. TE r3 and RED r3 PoCs, judged on intent (one-line widening of their pre-ruling `graded` helper to include `ErrCertKeyTooSmall`, scratch copy via overlay, originals untouched): `TestR3_SubRSA1024LeafMustNotBeUngraded`, `TestR3_OpenSSLUnusualLeafKeys` (10/10), `TestRT3_SubKiloBitRSALeafEscapesF` (6/6) PASS. `TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate` still fails; that is RED-20, ACCEPTED-DEFERRED D-26 (RSA-1024 leaf, outside rule 2a). |
| 1 | RSA-1024 / ECDSA controls observed | **Met.** Builder controls plus my OpenSSL RSA-1024 TLS 1.2, RSA-2048 TLS 1.3 + `-verify`, and EC P-256 TLS 1.2 are all observed with the right algorithm and size. |
| 1 | OpenSSL RSA-768 in `go:integration` | **Met.** Runs with no skips (above). |
| 1 | no `go:debug`/`GODEBUG`/`rsa1024min` in `workers/` | **Met.** `grep -rnE` exit 1. |
| 1 | one dial per check | **Met.** Builder tests and all of mine assert 1 resolve / 1 dial / 1 accept. |
| 1 | `*.error.json` golden | **Met.** `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` + golden entry pass the strict `ErrorFixtureSchema`. Go golden `testdata/golden/rsa-768-leaf.json` = `{"error":"cert_key_too_small"}`. Every `fixtures/tls.*` rule still has positive + negative + golden. |
| 1 | mutation results in build log | **Met** (mutants A and B recorded). I re-ran these and 10 more mutants; see TE-r4-2. |
| 2 | narrowed `isOversizedHandshakeMessage` (262144 only) | **Met.** TE `TestR3_LargeCertificateRequestIsNotGradedNotTLS` PASS (`handshake_aborted`). Oversized-chain tests still give `not_tls`. Mutant M10 (match any limit) is killed by the repo tests. |
| 2 | `not_tls` copy | **Met.** Pinned in `check-copy.test.ts`. My TS test pins both ruled strings and checks that graded outcomes never say "try again". |
| 3 | partial-staging guard | **Met** for the ruled scenarios: RED P1 is blocked, and the real repo passes with nothing staged. Residual bypass via index flags: TE-r4-1. |
| 4 | docs | **Met.** Plan, ADR 0002, CHANGELOG and README mention `cert_key_too_small`. The plan and ADR describe the narrowed PCR-16 (262144 only; 64 KiB → `handshake_aborted`). |

Acceptance criteria (plan §10) touched by round 4 that have no test: none. One handshake per check, rubric-row
tests and golden fixtures all cover the new path.

## Regression hunt: new adversarial cases (all PASS)

`round-4/adversarial/go/zz_r4_te_test.go`:
- `TestTE4_LegacyVersionsSubKiloBitLeaf`: TLS 1.0/1.1 × {RSA-kex CBC, ECDHE-RSA CBC} × RSA-512/768 give `cert_key_too_small` (8 cases).
- `TestTE4_BitLengthBoundaryEndToEnd`: non-byte-aligned 1017/1020/1023-bit moduli give `cert_key_too_small`. Synthetic 1024 and 1032 give `handshake_aborted` (bad signature or decrypt, not a small key). Covered on TLS 1.2 ECDHE, RSA-kex and TLS 1.3. This kills `<=` end to end.
- `TestTE4_SmallRSAKeyInChainButNotLeaf` (negative): ECDSA/RSA-2048 leaf plus an RSA-512 extra chain cert is observed.
- `TestTE4_SmallIntermediateWithFailingHandshakeIsNotCertKeyTooSmall` (negative): RSA-2048 leaf, RSA-512 extra cert, and a failing handshake give `handshake_aborted`.
- `TestTE4_NonRSALeafFailingAfterCertIsNotCertKeyTooSmall` (negative): an ECDSA leaf with a mismatched signer gives `handshake_aborted`. This kills a dropped `> 0` bound end to end.
- `TestTE4_SubKiloBitWithClientAuthVariants`: RequireAnyClientCert on TLS 1.2 ECDHE/RSA-kex and on 1.3, RequestClientCert on 1.3 and on TLS 1.0 RSA-kex. All give `cert_key_too_small`.
- `TestTE4_UntrustedSubKiloBitLeafInProcess`: a self-signed/untrusted RSA-768 leaf (the embedded-device case) gives `cert_key_too_small`.
- `TestTE4_ChainBombWithSmallLeafIsNotTLS`: RSA-768 leaf in a >300 KiB chain gives `not_tls` (rule 1 order).
- `TestTE4_HugeRSALeafIsUngraded`, `TestTE4_OpenSSLRSAPSSLeaf`: documentation tests, see INFO.
- `TestTE4_OpenSSLRealWorldSamples` (real `openssl s_server`). Positives give `cert_key_too_small`: RSA-512 TLS 1.2 ECDHE, RSA-768 TLS 1.2 `AES128-SHA` + `-verify 1`, RSA-768 TLS 1.0, RSA-1023 (genpkey) TLS 1.2, RSA-768 TLS 1.3 + `-Verify 1`. Negatives are observed: RSA-1024, RSA-2048 + `-verify`, EC P-256.

`round-4/adversarial/ts/r4.test.ts`: grading, Go↔TS error-code parity (parses `observe.go` constants against `TlsErrorCodeSchema`), copy pins, worker/API schema acceptance.

---

### [LOW] Partial-staging guard (step 2b) is bypassed by skip-worktree / assume-unchanged index flags
- ID: TE-tls-checker-r4-1
- Severity: LOW
- Location: scripts/dod-committable.sh step 2b (`git diff --cached --quiet || git diff --quiet || die ...`)
- Evidence: `.reviews/tls-checker/round-4/adversarial/dod/guard-probe.sh` takes the guard condition verbatim from the script and runs it in throwaway repos:
  ```
  partial_red_p1: guard=fail commit-content-equals-gated-content=NO
  partial_skip_worktree: guard=pass commit-content-equals-gated-content=NO
  partial_assume_unchanged: guard=pass commit-content-equals-gated-content=NO
  ```
  Scenario: stage `TOKEN=staged-secret`, run `git update-index --skip-worktree app.cfg` (or `--assume-unchanged`), then redact the working copy. `git diff --quiet` trusts the flag and exits 0. The gate copies the redacted working file, but `git commit` records the staged secret.
- Impact: same class as RED-18: the local committable-tree gate passes content that differs from the commit. It needs a deliberate index flag, so it is not an accident path. CI's `gitleaks git` still scans the pushed commit. The header claim ("exactly the files git would commit when committed with `git add -A`") is still false in this state, because `git add -A` does not re-stage skip-worktree paths.
- Reproduce: `bash .reviews/tls-checker/round-4/adversarial/dod/guard-probe.sh`
- Fix: in step 2b, also fail if any index entry has these flags: `git ls-files -v | grep -qE '^([a-z]|S) ' && die "index entries with assume-unchanged/skip-worktree flags"`. Add a case to `apps/web/src/lib/dod-committable.test.ts` first. Acceptable alternative: defer with D-29 (the script already assumes a non-hostile tree).
- Confidence: high

### [LOW] Two detection mutants survive the repo's default Go suite (missing negative rows for rule 2a's fact)
- ID: TE-tls-checker-r4-2
- Severity: LOW
- Location: workers/tls/internal/checker/round4_test.go (`TestSEC27_LeafRSABits`, in-process SEC27 cases)
- Evidence: `.reviews/tls-checker/round-4/adversarial/mutation/run-mutants.sh` (overlay on a copy of `checker.go`):
  ```
  M1_drop_bits_gt0:   repo-tests=KILLED   te4-tests=KILLED
  M2_le_1024:         repo-tests=KILLED   te4-tests=KILLED
  M4_min_2048 / M5_min_512 / M7_rule_below_rule5 / M8_last_cert_not_leaf: KILLED
  M9_any_cert_small:  repo-tests=SURVIVED te4-tests=KILLED
  M12_record_only_if_verified: repo-tests=SURVIVED te4-tests=KILLED
  ```
  - M9 makes `leafRSABits` return a small size from **any** chain certificate. That is a false-positive mutant: an RSA-2048 leaf with an RSA-512 intermediate and any post-certificate failure would get F `weak_key`. It survives because `TestSEC27_LeafRSABits` has "small leaf, big intermediate" but not "big leaf, small intermediate".
  - M12 records the size only when the chain verifies. That is a false-negative mutant for self-signed devices. Every in-process SEC27 case uses a trusted CA, so only the OpenSSL test under `-tags integration` kills it. I confirmed `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` fails under M12, so the DoD (`go:integration`) catches it, but plain `go test ./... -race` does not.
  - M3 (drop `certSeen`) and M6 (rule 2a above rule 1) are killed by repo unit tests but are equivalent in practice. M11 (drop the prefix check) survives everything and is equivalent in practice: no other crypto/tls error ends in `exceeds maximum of 262144 bytes`.
- Impact: current code is correct (my integration tests prove it). A future edit that widens the fact to the whole chain would ship a `tls.cert.weak-key` false positive with the repo suite green.
- Reproduce: `bash .reviews/tls-checker/round-4/adversarial/mutation/run-mutants.sh`
- Fix: add the row `{"rsa2048 leaf, rsa512 intermediate", ..., 2048}` to `TestSEC27_LeafRSABits`. Port `TestTE4_SmallIntermediateWithFailingHandshakeIsNotCertKeyTooSmall` and `TestTE4_UntrustedSubKiloBitLeafInProcess` into `round4_test.go`.
- Confidence: high

### [INFO] RSA leaf above 8192 bits is ungraded `handshake_aborted` (pre-existing, not round 4)
- ID: TE-tls-checker-r4-3
- Severity: INFO
- Location: workers/tls/internal/checker/checker.go `classifyHandshake` rule 8; go1.27.5 `crypto/tls/handshake_client.go:1157`
- Evidence: `TestTE4_HugeRSALeafIsUngraded`: `RSA-8200 leaf: {Observation:<nil> Error:handshake_aborted}`. crypto/tls refuses RSA keys above 8192 bits (`tlsmaxrsasize`) inside `verifyServerCertificate`, before `VerifyConnection`, so no fact is recorded.
- Impact: a rare oversized-key server gets "please try again later" copy (D-31) and no grade. There is no false grade and no detection rule applies (large keys are not weak).
- Reproduce: `RUN=TestTE4_HugeRSALeafIsUngraded .reviews/tls-checker/round-4/adversarial/go/run-go.sh`
- Fix: none this round; fold into D-31 (copy) / D-25.
- Confidence: high

### [INFO] RSASSA-PSS-SPKI leaf (any size) is graded F `no_common_params` against OpenSSL (pre-existing, D-25 class)
- ID: TE-tls-checker-r4-4
- Severity: INFO
- Location: classification rule 6 (peer alert 40 before certificate)
- Evidence: `TestTE4_OpenSSLRSAPSSLeaf`: `RSA-PSS-768 TLS 1.3: err="no_common_params"`, `RSA-PSS-2048 TLS 1.3: err="no_common_params"`. The Go client does not offer `rsa_pss_pss_*` signature schemes, so OpenSSL refuses before sending its certificate.
- Impact: same class as TE-r3-7 (Ed448 → F), which the judge ruled INFO under D-25 ("a standard client"). It is not caused by round 4. An RSA-PSS-768 key can therefore never reach rule 2a, which is consistent with the RED-17 RSA-512/TLS 1.3 OpenSSL note.
- Reproduce: `RUN=TestTE4_OpenSSLRSAPSSLeaf .reviews/tls-checker/round-4/adversarial/go/run-go.sh`
- Fix: none this round; extend D-25's copy hint to RSA-PSS-only certificates.
- Confidence: high

### [INFO] Reviewer round-3 PoCs report "FALSE NEGATIVE"/"ATTACK WORKED" only because of their pre-ruling helper
- ID: TE-tls-checker-r4-5
- Severity: INFO
- Location: .reviews/tls-checker/round-3/adversarial/go/zz_r3_adversarial_test.go:47; .reviews/tls-checker/round-3/red-team-poc/go/checker_rt3_test.go:129
- Evidence: unmodified, they flag `cert_key_too_small` as ungraded. With only the helper widened (4-line diff each, scratch copy, run via overlay), every SEC-27 and TE-r3-2 test passes. The single remaining failure is RED-20 (D-26).
- Impact: none on the product. The judge should not count those unmodified failures as open findings.
- Reproduce: see "Round-3 fix verification", row "1 RSA-512/768".
- Fix: none.
- Confidence: high
