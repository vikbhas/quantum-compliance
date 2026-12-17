# tls-checker round 4: build log (last fix round)

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree. Nothing committed, nothing staged
(`git diff --cached --quiet` exit 0 before and after the build and the DoD run).
Scope: verdict `round-3/verdict.md` fix list items 1-5 only. No deferred (D-*) or rejected item was implemented.
No GODEBUG / `//go:debug` anywhere. No cryptographic primitive touched. Paths are repo-relative.

## Item 1: SEC-tls-checker-27 (+TE-r3-1, RED-17, DA-14), MEDIUM

Change
- `workers/tls/internal/checker/checker.go`: `VerifyConnection` records `leafRSABits(cs)` (`N.BitLen()` of a
  `*rsa.PublicKey` leaf, else 0) into `handshakeFacts.leafRSABits`. New rule 2a in `classifyHandshake`, directly
  after rule 2 (timeout) and before rule 3 (`client_cert_required`):
  `f.certSeen && f.leafRSABits > 0 && f.leafRSABits < minRSABits` (`minRSABits = 1024`) -> `ErrCertKeyTooSmall`.
  Keyed on the recorded fact, never on error text. Rule comment updated. Still one dial.
- `observe.go`: `ErrCertKeyTooSmall = "cert_key_too_small"`, added to `allErrorCodes`.
- `packages/shared/src/tls-check.ts`: code added to `TlsErrorCodeSchema` and `GRADED_ERRORS`.
- `packages/shared/src/tls-grade.ts`: `cert_key_too_small` -> grade F, `["weak_key"]`, exactly one
  `tls.cert.weak-key` finding (`algorithm: "RSA"`, no `keySizeBits`, `quantumRisk: vulnerable`, `severity: high`,
  title "Certificate key is too small", evidence `publicKeyAlgorithm=RSA keySizeBits<1024`, same remediation as the
  observation path via a shared `weakKeyFinding()`). Other graded errors unchanged (`handshake_failed`, no findings).
- `apps/web/src/lib/check-copy.ts`: `ERRORS.cert_key_too_small` = "The server's certificate uses an RSA key smaller
  than 1024 bits, which standard clients refuse." (passes the SEC-scaffold-r2-1 grep test).
- Fixture `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` (`{"error":"cert_key_too_small"}`), golden
  entry, README; `tls-golden.test.ts` parses `*.error.json` with `z.object({ error: TlsErrorCodeSchema }).strict()`
  and grades through `gradeTls({ host, now, error })`.

Tests (written first; red run shown failing before the rule existed: all 6 sub-1024 cases `handshake_aborted`, both
RequestClientCert cases `client_cert_required`)
- `workers/tls/internal/checker/round4_test.go`
  - `TestSEC27_SubKiloBitRSALeafIsCertKeyTooSmall`: RSA-512/768 x {TLS 1.2 ECDHE-RSA, TLS 1.2 RSA-kex, TLS 1.3},
    each asserts exactly `ErrCertKeyTooSmall`, no observation, 1 resolve / 1 dial / 1 accept. Go golden
    `testdata/golden/rsa-768-leaf.json` (RSA-768, TLS 1.3).
  - `TestSEC27_RSAKexWithRequestClientCertIsCertKeyTooSmall`: TLS 1.2 RSA-kex + `tls.RequestClientCert`, RSA-512/768.
  - `TestSEC27_ControlsAreStillObserved`: RSA-1024 and ECDSA P-256 leaves, TLS 1.2 and 1.3, observed with the right
    algorithm/size (RSA-1024 graded F `weak_key` from the observation).
  - `TestSEC27_LeafRSABits` (nil/ECDSA/nil-key/zero-modulus -> 0), `TestSEC27_ClassifyOrder` (fact-keyed, 1023/1024
    boundary, above rule 3, below rule 2).
- `openssl_integration_test.go`: `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` (real `openssl s_server`,
  RSA-768 key generated into `t.TempDir()`, TLS 1.2 and 1.3, one dial). Runs in `npm run go:integration`: PASS, no skips.
- `packages/shared/src/tls-round4.test.ts` (7 tests, SEC-27: schemas, graded, exact finding, remediation equality,
  graded set, other graded errors unchanged, failed API result may carry the finding); graded-set assertions in
  `tls-round3.test.ts` and `tls-round2.test.ts` updated to {`cert_key_too_small`, `no_common_params`, `not_tls`};
  golden `positive/rsa-below-1024.error.json` passes; Go golden cross-parse (`tls-round2.test.ts`) passes.
- `apps/web/src/lib/check-copy.test.ts` pins the copy; `consumer.test.ts` SEC-27 case (stored failed, F, `weak_key`,
  one finding).

Mutation (recorded; checker.go restored byte-identical, `cmp` OK)
- Mutant A, rule moved below rule 3: `TestSEC27_RSAKexWithRequestClientCertIsCertKeyTooSmall/rsa512` and `/rsa768`
  FAIL (`got client_cert_required`), `TestSEC27_ClassifyOrder` FAIL. (Other cases still pass, as expected.)
- Mutant B, rule deleted: all 6 `TestSEC27_SubKiloBitRSALeafIsCertKeyTooSmall` subtests, both RequestClientCert
  subtests, `TestSEC27_ClassifyOrder`, and both `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` subtests FAIL.

Pass-condition checks
- `grep -rnE "go:debug|GODEBUG|rsa1024min" workers/` -> no match (exit 1).
- Reviewer PoCs, unmodified: the checker now returns `cert_key_too_small` in every sub-1024 case (TE and RED logs show
  `Error:cert_key_too_small`; RED RSA-512/TLS 1.3 = `no_common_params`, server refuses before the cert, D-25).
  **However both PoC files hard-code their own "graded" helper as {not_tls, no_common_params}** (TE `isGraded`, line 47;
  RED `graded :=`, line 129), written before the judge created the new graded code, so unmodified
  `TestR3_SubRSA1024LeafMustNotBeUngraded`, `TestR3_OpenSSLUnusualLeafKeys/rsa768-*` and
  `TestRT3_SubKiloBitRSALeafEscapesF/RSA-{512,768}-tls1_2, RSA-768-tls1_3` still report "FALSE NEGATIVE"/"ATTACK
  WORKED" with the value `cert_key_too_small`. Review artefacts were not edited. In a scratch copy with only that
  one helper line widened to include `ErrCertKeyTooSmall` (diff: one line each), via `go test -overlay`:
  TE `TestR3_SubRSA1024LeafMustNotBeUngraded` PASS, `TestR3_OpenSSLUnusualLeafKeys` PASS (all 10),
  `TestR3_LargeCertificateRequestIsNotGradedNotTLS` PASS; RED `TestRT3_SubKiloBitRSALeafEscapesF` PASS (all 6).
  RED `TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate` still fails: RED-20, ACCEPTED-DEFERRED (D-26).
- The new test files use `r4`-prefixed helpers so both reviewer overlays still compile alongside them.

## Item 2: TE-tls-checker-r3-2 + DA-tls-checker-15, LOW

Change
- `isOversizedHandshakeMessage` matches only `tls: handshake message of length N bytes exceeds maximum of 262144 bytes`
  (prefix + suffix); doc comment fixed. The 65536 limit falls through to rule 8 (`handshake_aborted`).
- `ERRORS.not_tls` = "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS
  client accepts (over 256 KiB)."

Tests
- `TestTE_r3_2_OnlyCertificateMessageLimitIsOversized` (65536 strings false, 262144 true; red before the change).
- `TestTE_r3_2_LargeCertificateRequestIsHandshakeAborted` (65,530-byte CA list, TLS 1.2, RequestClientCert) ->
  `handshake_aborted`, one dial (red before: `not_tls`).
- `TestErrorCases/oversized_chain_hits_read_cap` and `/oversized_chain_from_server` still `not_tls` (PASS).
- `TestDA9_OversizedHandshakeMessage` 65536 row flipped to false (PCR-16 narrowed, ruled by the judge).
- TE `TestR3_LargeCertificateRequestIsNotGradedNotTLS` (unmodified) PASS: `handshake_aborted`.
- `check-copy.test.ts` "DA-tls-checker-15" pins the new string (old round-3 pin of the previous text removed).

## Item 3: RED-tls-checker-18 (+SEC-30, DA-16), LOW

Change (`scripts/dod-committable.sh`)
- New step 2b before the copy: `git diff --cached --quiet || git diff --quiet || die "partially staged changes: the
  commit would differ from the gated tree; stage everything (git add -A) or unstage"`.
- Header now says it tests "exactly the files git would commit when committed with `git add -A`".
- Still never stages, commits, stashes or creates a worktree.

Tests
- `apps/web/src/lib/dod-committable.test.ts` (6 tests): runs the real script in throwaway repos under the OS temp dir
  with every `GIT_*` variable unset. Partial staging -> non-zero, "FAIL dod:committable: partially staged changes",
  no copy (red before the change). Clean / unstaged-only / fully staged / untracked-only -> pass the guard and reach
  the copy. Header text pinned.
- RED `round-3/red-team-poc/script/run-dod-committable-poc.sh` P1: `dod:committable exit=1` with the "partially
  staged" message (was 0). P2-P4 unchanged: deferred D-11 extended / D-29.
- Real repo: `npm run dod:committable` (within `npm run dod`) exit 0, step 2b "ok"; `git diff --cached --quiet`
  exit 0 afterwards.

## Item 4: Docs
- `docs/plans/tls-checker.md`: §3 code list + table row for `cert_key_too_small` (F, `weak_key`), rule order
  1, 2, 2a, 3-8, `not_tls`/`handshake_aborted` rows narrowed; §4 note that `weak_key` also applies via
  `cert_key_too_small`; PCR 15, 17, 18, 19 marked "Ratified (round 3)"; PCR 16 marked "Ratified in narrowed form
  (round 3): 262144-byte certificate message only"; round-4 PCR section: none.
- `docs/adr/0002-tls-checker.md`: classification list (rule 1 narrowed, rule 2a, rule 8), §7 error codes.
- `CHANGELOG.md`: "Fixed (tls-checker review round 3 fixes)". `README.md`: graded outcomes, `dod:committable` row.
- `fixtures/tls.cert.weak-key/README.md`, `packages/shared/src/tls-check.ts` doc comment.

## Item 5: Definition of Done (`npm run dod`, exit 0)

| Step | Result |
| --- | --- |
| lint | `eslint . --max-warnings=0` clean |
| typecheck | web + shared `tsc --noEmit` clean |
| test | web 13 files / **193** tests passed, coverage 98.73 / 94.95 / 96.92 / 100 (stmts/branch/funcs/lines); shared 8 files / **261** passed, coverage 99.38 / 99.07 / 100 / 100 |
| e2e | Playwright **11 passed** |
| go:vet | clean (default and `qr_e2e`) |
| go:test `-race` | all 6 packages ok (+ `qr_e2e` netguard ok); 104 Go top-level tests |
| go:coverage | **98.2%** (threshold 90%) |
| go:e2e-check | OK: production tlsworker has no qr_e2e code |
| go:integration | OpenSSL 4.1.1; 5 OpenSSL tests PASS incl. `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` (tls1_2, tls1_3); "OK: OpenSSL cross-check ran without skips" |
| audit | `npm audit --audit-level=high`: found 0 vulnerabilities |
| go:vulncheck | No vulnerabilities found |
| semgrep | 332 rules on 255 files: 0 findings |
| secrets | `gitleaks git`: no leaks found |
| dod:committable | steps 1, 2 (sha256 `c2929361...c8c64f`), 2b ok, 316 files copied, Go build/vet/test ok, typecheck + tests (193 / 261) ok, `gitleaks dir` no leaks; "OK: dod:committable passed for 316 committable files" |

`git diff --cached --quiet` exit 0 after the run.

## Not done / for the judge
- The reviewer PoCs' own graded-set helpers (TE `isGraded`, RED `graded :=`) predate the ruled `cert_key_too_small`
  code; run unmodified they flag the ruled outcome. Evidence of the widened one-line runs is above.
- No deferred item implemented (D-11, D-21, D-25, D-26, D-27, D-28, D-29, D-30, D-31 remain open as ruled).
