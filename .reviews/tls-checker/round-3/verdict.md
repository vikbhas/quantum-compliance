# tls-checker round 3: judge verdict

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree. Nothing is committed and nothing is staged
(`git diff --cached --quiet` exits 0).
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md (incl. PCR 15-19), docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-2 `verdict.md`, round-3 `build-log.md`, `test-engineer.md` (+ `adversarial/`),
`security-auditor.md`, `red-team.md` (+ `red-team-poc/`), `devils-advocate.md`.
Paths in this file are repo-relative (see SEC-29).

## Decision: FIX-AND-REREVIEW

Reasons:
1. One accepted MEDIUM is open: **SEC-27** (= TE-r3-1, RED-17). An RSA leaf key under 1024 bits is positively
   observed, but the check reports it as ungraded `handshake_aborted` ("please try again later"). This is a false
   negative of detection rule `tls.cert.weak-key`, and the round-2 fix caused it.
2. Three accepted LOW items are open: TE-r3-2 (PCR-16 too broad), DA-15 (`not_tls` copy is false for rule 1) and RED-18
   (the gate builds the working tree, not the index).
3. Every DoD command passes (below). The decision is driven only by these open findings.

This is the last fix round (round 4 of max 4). The fix list is small, and each item has a mechanical check. If round 4
does not reach SHIP, write `docs/blockers/tls-checker.md` as CLAUDE.md requires.

## What I verified myself

| Check | Result |
| --- | --- |
| `npm run dod` (full chain: lint, typecheck, test, e2e, go:vet, go:test `-race`, go:coverage, go:e2e-check, go:integration, audit, go:vulncheck, semgrep, secrets, dod:committable) | **exit 0.** web 185/185, shared 252/252, e2e 11/11 (Redis 127.0.0.1:6379), Go coverage 98.2%, OpenSSL 4.1.1 cross-check "ran without skips", `npm audit` 0, govulncheck none, semgrep 332 rules / 250 files / 0 findings, gitleaks git no leaks, dod:committable OK (310 files, bundle SHA-256 `c2929361...c8c64f`, gitleaks dir no leaks). |
| SEC-27 / TE-r3-1 / RED-17 | TE `adversarial/go/run-go.sh` re-run: all 6 in-process RSA-512/768 cases (TLS 1.2 ECDHE-RSA, TLS 1.2 RSA key transport, TLS 1.3) give `{Observation:<nil> Error:handshake_aborted}`. Real `openssl s_server` RSA-768 on TLS 1.2 and 1.3 also gives `handshake_aborted`. Controls: RSA-1024 is observed (F `weak_key`); EC P-224 and Ed448 give `no_common_params`. **Reproduced.** |
| Is the leaf fact available? | go1.27.5 `handshake_client.go`: `verifyServerCertificate` (which calls `VerifyConnection`) runs before `processServerKeyExchange`. `handshake_client_tls13.go` `readServerCertificate`: `verifyServerCertificate` runs (line +47) **before** the "certificate used with invalid signature algorithm" check (+71). So `VerifyConnection` sees the sub-1024 leaf in TLS 1.2 and 1.3, and the fact is positively observed. |
| DA-14 placement claim | go1.27.5 `handshake_client.go` TLS 1.2: `getClientCertificate` (sets our `clientCertRequested`) comes before `generateClientKeyExchange` (where RSA key transport fails on the small key). So a rule placed after rule 3 lets an mTLS RSA-kex server escape as `client_cert_required`. **Confirmed from source.** |
| `rsa1024min` scope (option b) | `crypto/rsa/rsa.go:288-298`: `checkKeySize` reads a process-wide GODEBUG. `checkPublicKeySize` is also called from `VerifyPKCS1v15` (`pkcs1v15.go:55`) and the PSS/OAEP paths, which x509 chain verification uses. Setting it would therefore also change what `chainValid` means for the whole worker process. |
| TE-r3-2 | `crypto/tls/conn.go:1099-1110`: only `typeCertificate` (after `haveVers`) gets 262144 bytes; every other message gets 65536, and both produce the same error text. TE's 65,530-byte CA-list server gives `not_tls` (F), while `openssl s_client` connects. **Reproduced.** |
| DA-16 (gate condition) | Real repo: `git diff --quiet` exits 1 and `git diff --cached --quiet` exits 0, so "fail unless `git diff --quiet`" would fail permanently. In a scratch repo, `git diff --cached --quiet \|\| git diff --quiet` gives clean 0, unstaged-only 0, fully staged 0, **RED P1 (staged secret, redacted working copy) 1**, untracked-only 0. **DA is right.** |
| Golden harness | `packages/shared/src/tls-golden.test.ts` parses every fixture as `TlsObservationSchema`. An error-input fixture therefore needs a harness branch (fix 1). `gradeTls` with an error returns `findings: []` (`tls-grade.ts:72-79`), so adding the code to `GRADED_ERRORS` alone gives no `tls.cert.weak-key` finding (DA-14 confirmed). `check-result.tsx` renders `r.findings` on failed results too. |
| Bundle committable | `git check-ignore -q` exits 1 (not ignored). The negation at `.gitignore:36` is the match, and the file appears in `git ls-files -co --exclude-standard`. |
| PCR-19 removals | `git ls-files -co --exclude-standard` lists no `node_modules/`, `coverage/` or `*.tsbuildinfo` path, so step 6 hides no committable file. |

## Round-2 fix list verification

| # | Status | Evidence |
| --- | --- | --- |
| 1a-d (SEC-15, DA-10, SEC-24) | **Verified** | Negation present and exact (SEC checked look-alike paths). `dod-committable.sh` passes in my DoD run. The guard demo (build log) and TE's scenarios show it fails on an ignored bundle, a tampered bundle, ignored Go sources/goldens and ignored TS inputs. Gaps: TE-r3-3 (deferred) and RED-18 (fix 3). |
| 1e | Optional, not done | Covered by step 6 `gitleaks dir`. |
| 2 (DA-9 cluster) | **Verified, with one regression** | Rule order matches the ruling. Alerts 40/70/71 give `no_common_params`; other alerts, drops and an alert after the cert give `handshake_aborted`; non-TLS bytes give `not_tls`; SSL3 gives `no_common_params` (TE 17 samples, RED RT2 re-run). The `!f.certSeen` mutant is killed. **But** the rule-8 fallthrough swallowed RSA<1024 leaves (SEC-27), and PCR-16 is too broad (TE-r3-2). Both go into this round's fixes. |
| 3 (SEC-17) | **Verified** | TE and RED port-stripping corpora hold: one identity per client, no merge, no prepend steering. RED RT2-W2c now fails only because its precondition no longer holds. |
| 4a-c (docs) | **Verified** | ADR 0002 lines ~191/222 (pseudonymous `client`), ~264 (`QR_ALLOW_NO_PROXY`), ~115 (no distrust-after, D-17). SEC cross-checked the docs against the code. |
| 5 (RED-13 copy) | **Verified** | `ERRORS.client_cert_required` text plus its test. |
| 6 (TE-r2-9) | **Verified** | `scopeNoteFor` returns null without `r.tls`. TE checked it for every error code. |
| 7 (DoD, docs) | **Verified** | `npm run dod` exit 0 (my run). |

## Plan change requests 15-19

| PCR | Ruling | Reason |
| --- | --- | --- |
| 15 (peer alert only as `OpError{Op:"remote error"}`, read by uint8 kind) | **RATIFIED** | Matches the round-2 ruling. A bare `AlertError` is not evidence of a peer alert. A real-client test pins it. |
| 16 (oversized handshake message gives `not_tls` F) | **RATIFIED ONLY IN NARROWED FORM** | Correct for the cert-chain bomb: a Certificate message over 262144 bytes, Go's `maxHandshakeCertificateMsg`, which equals `DefaultMaxReadBytes`. Wrong for any other message: Go's 64 KiB limit there is a client limit, not a server fact (TE-r3-2, `conn.go:1103-1108`). Fix 2. |
| 17 ("could not handle" copy) | **RATIFIED** | The banned-word control is unchanged; only the wording changed. |
| 18 (`scopeNoteFor` pure function) | **RATIFIED** | Same pattern as PCR 13; unit-tested. |
| 19 (gitleaks dir after removing symlinks and test output) | **RATIFIED** | Verified: no committable path is removed. Condition: if a committable path ever matches `node_modules`, `coverage/` or `*.tsbuildinfo`, this ruling must be revisited. |

## Disputes (both arguments in one line each, then the ruling)

- **SEC-27 cluster severity.**
  - TE (HIGH): a detection FN that loses the letter itself, which is worse than DA-9's wrong text.
  - RED (LOW): no false good grade is shown, and browsers also refuse these servers.
  - **Ruling: MEDIUM**, with SEC and DA:
    - It is a regression and a true FN of an existing rule, on a positively observed fact, with false "try again" copy, so it is above LOW.
    - No false safe grade is shown, and no third party can exploit it. Precedent: DA-9, a false F, was MEDIUM. So it is not HIGH.
  - The HIGH-to-MEDIUM re-rating is recorded in docs/decisions.
- **RSA<1024 fix option (a) VerifyConnection record vs (b) `//go:debug rsa1024min=0`.**
  - For (b) (TE): the handshake would complete, and the existing `weak_key` row would grade it with the full observation.
  - Against (b) (DA): it is process-wide; it widens `chainValid` through `VerifyPKCS1v15`; it still fails RSA-512 on TLS 1.3 (PSS needs at least 66 bytes); it makes our client encrypt a premaster under a broken key; and it must be repeated in three `main` packages plus tests.
  - **Ruling: (a) ACCEPTED, (b) REJECTED.** I verified the process-wide scope and the `VerifyPKCS1v15` path myself (see the table above). The PSS size bound follows from RFC 8017 (emLen >= hLen + sLen + 2 = 66 bytes for SHA-256).
- **Placement of the new rule.**
  - SEC: after rule 4. RED: after rule 3.
  - DA: directly after rule 2, because otherwise TLS 1.2 RSA-kex + CertificateRequest escapes as `client_cert_required`.
  - **Ruling: after rule 2, before rule 3** (call order confirmed in source).
- **Name/shape of the graded outcome.**
  - SEC/TE/RED: new graded code, or reuse `no_common_params`.
  - DA: a new code, mapped by the grader to `weak_key` plus a finding. Reusing the old code repeats DA-9's false text, and `GRADED_ERRORS` alone yields `handshake_failed` with no finding.
  - **Ruling: new code `cert_key_too_small`, with the grader mapping as DA specified** (confirmed in `tls-grade.ts:72-79`).
- **RED-18 / SEC-30 severity and fix.**
  - SEC (INFO): CI still scans the pushed commit.
  - RED (LOW): the only gate that scans committable content passes a staged secret before the push.
  - Fix: RED and SEC propose `git diff --quiet` or `checkout-index`; DA shows the first blocks forever and the second builds HEAD.
  - **Ruling: LOW, ACCEPTED with DA's condition** `git diff --cached --quiet || git diff --quiet` (verified in five scenarios above).
- **TE-r3-2 severity.**
  - TE (LOW): a working server is published as F with false copy.
  - DA/RED (INFO-level impact): the trigger is a window of about 24 bytes below the uint16 maximum.
  - **Ruling: LOW, ACCEPTED**, because PCR-16 has to be ruled on now, and ratifying it as written would ratify a false rule. A one-line change.
- **SEC-29 framing.**
  - SEC (INFO, GDPR "minimal personal data"): a local username is in committable review outputs.
  - DA: the path is already in HEAD (`.reviews/scaffold/round-{1,2}/verdict.md`); commit metadata is more identifying; CLAUDE.md's rule is about product data subjects; and the proposed grep gate would match its own report.
  - **Ruling: INFO, ACCEPTED-DEFERRED as process hygiene (D-30). No gate.** DA is right that this is not a product GDPR exposure.
- **RED-20 vs SEC-27 (consistency).**
  - RED: facts seen in `VerifyConnection` should survive any abort.
  - DA: in SEC-27 the abort is caused deterministically by **our client because of the observed weakness**. In RED-20 it is **chosen by the server**, can always be replaced by another refusal (RED-14), and grading partial TLS 1.2 facts needs a new response shape and rubric.
  - **Ruling: SEC-27 is graded now. RED-20 is ACCEPTED-DEFERRED as a design item (D-26).**

## Rulings on every round-3 finding

| ID | Final severity | Ruling | Reason |
| --- | --- | --- | --- |
| **SEC-tls-checker-27** (canonical) | MEDIUM | **ACCEPTED** | Reproduced (6 in-process and 2 OpenSSL cases). An observed RSA<1024 leaf is ungraded. Fix 1. |
| TE-tls-checker-r3-1 | MEDIUM (was HIGH) | ACCEPTED (merged into SEC-27) | Same defect. Re-rated, see the disputes. Recorded in docs/decisions. |
| RED-tls-checker-17 | MEDIUM (was LOW) | ACCEPTED (merged into SEC-27) | Same defect. Its RSA-512/TLS 1.3 OpenSSL case (`no_common_params`, the server refuses before the cert) is outside fix 1 and is folded into D-25. |
| DA-tls-checker-14 | LOW | ACCEPTED (merged into SEC-27, the fix spec) | Grader mapping and placement verified. Fix 1. |
| **TE-tls-checker-r3-2** | LOW | **ACCEPTED** | Reproduced. Fix 2 narrows PCR-16. |
| **DA-tls-checker-15** | LOW | **ACCEPTED** | `not_tls` copy ("did not answer with TLS") is published with F for a real TLS server with an oversized chain (rule 1). DA-9 class. One string. Fix 2. |
| **RED-tls-checker-18** (canonical) | LOW | **ACCEPTED** | Reproduced by RED P1. Fix 3 with DA-16's condition. |
| SEC-tls-checker-30 | LOW (was INFO) | ACCEPTED (merged into RED-18) | Same defect. |
| DA-tls-checker-16 | LOW | ACCEPTED (merged into RED-18, the fix spec) | Verified: both proposed fixes are wrong, and DA's condition is correct. |
| TE-tls-checker-r3-3 | LOW | ACCEPTED-DEFERRED (D-27) | Real. The builder implemented the gate exactly as ruled. The missing inputs (lint config, `cmd/tlse2e`, cross-check script) are read by no build or unit test, so widening the gate in the last round is not proportionate. |
| DA-tls-checker-18 | LOW | ACCEPTED-DEFERRED (D-31) | "Please try again later" is wrong for deterministic `handshake_aborted` causes. No false grade. Kept out of the last round to minimise surface. |
| TE-tls-checker-r3-4 | INFO (was LOW) | ACCEPTED-DEFERRED (D-28) | Test gap on the `ctx.Err()` arm. Reachable only on parent cancellation (worker shutdown), whose result reaches no user. |
| TE-tls-checker-r3-5 | INFO | ACCEPTED-DEFERRED (D-21 extended) | Schema accepts `failed` + `error` + `tls`. Only `store.ts` writes results, and it is consistent. Note: after fix 1, a failed result may carry findings, which is intended. |
| TE-tls-checker-r3-6 | INFO | No action | Rule 6 as ruled. The server is broken either way. |
| TE-tls-checker-r3-7 | INFO | ACCEPTED-DEFERRED (D-25 extended) | Ed448 / DHE-only / CCM-only gives F, consistent with "a standard client". Copy hint only. |
| DA-tls-checker-17 | INFO | ACCEPTED-DEFERRED (D-5, already tracked) | The ECDSA-224 positive is grader-only. D-5 already requires labelling such fixtures. |
| SEC-tls-checker-28 (canonical) | INFO | ACCEPTED-DEFERRED (D-29) | No `--` in the script. Fails closed. |
| RED-tls-checker-21 | INFO | ACCEPTED-DEFERRED (merged into SEC-28, D-29) | Symlinked-parent write needs a hostile tree, which `go test`/`npm test` execute anyway. Add a header note with D-29. |
| SEC-tls-checker-29 | INFO | ACCEPTED-DEFERRED (D-30) | Path hygiene in review artifacts. Not a product GDPR issue (see disputes). The path is already in HEAD. No grep gate. |
| RED-tls-checker-19 | INFO | ACCEPTED-DEFERRED (D-11 extended) | A committable `.gitleaks.toml` can silence the scan. None exists, and one would be visible in review. |
| RED-tls-checker-20 | INFO | ACCEPTED-DEFERRED (D-26) | Partial observation after `certSeen` is a design change (schema, grader, UI). See the disputes. |

Distinct open ACCEPTED items after merges: CRITICAL 0, HIGH 0, **MEDIUM 1 (SEC-27)**, LOW 3 (TE-r3-2, DA-15, RED-18).
No finding was REJECTED as a false positive this round. One proposed fix, option (b) `rsa1024min=0`, is REJECTED.
One HIGH (TE-r3-1) was re-rated to MEDIUM; it is recorded in docs/decisions/tls-checker.md.

## Fix list for round 4 (ACCEPTED only; failing test first; do NOT commit or stage)

1. **SEC-27 (+TE-r3-1, RED-17, DA-14), MEDIUM: grade an observed RSA leaf under 1024 bits.**
   - a. `checker.go`, in `VerifyConnection`: also record `leafRSABits`, set to `N.BitLen()` if `cs.PeerCertificates[0].PublicKey` is `*rsa.PublicKey`, otherwise 0. Add it to `handshakeFacts`.
     - No GODEBUG anywhere (option b is rejected).
     - No new primitive.
     - Still one handshake.
   - b. `classifyHandshake`: add a new rule **directly after rule 2 (timeout) and before rule 3 (`client_cert_required`)**:
     - condition `f.certSeen && f.leafRSABits > 0 && f.leafRSABits < 1024`;
     - result: new code `cert_key_too_small` (`ErrCertKeyTooSmall`).
     - Key it on the recorded fact, **not** on Go error strings. Update the ordered rule comment.
   - c. Add `cert_key_too_small` to:
     - Go `ErrorCode`/`allErrorCodes`;
     - `TlsErrorCodeSchema`;
     - `GRADED_ERRORS`;
     - UI `ERRORS`, with exactly: "The server's certificate uses an RSA key smaller than 1024 bits, which standard clients refuse." (It must pass the banned-word grep test.)
     - Update the builder's graded-set assertion in `tls-round3.test.ts` to {`not_tls`, `no_common_params`, `cert_key_too_small`}.
   - d. `gradeTls`, for `error === "cert_key_too_small"`, returns:
     - `grade: "F"`, `gradeReasons: ["weak_key"]`;
     - exactly one finding: `ruleId: "tls.cert.weak-key"`, `algorithm: "RSA"`, **no** `keySizeBits` field, `quantumRisk: "vulnerable"`, `severity: "high"`, `title: "Certificate key is too small"`, `evidence: "publicKeyAlgorithm=RSA keySizeBits<1024"`, and the same `remediation` as the observation path.
     - The other graded errors are unchanged (`handshake_failed`, no findings).
   - e. Fixture:
     - Add `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` containing `{"error":"cert_key_too_small"}`, plus its entry in `golden.json`.
     - Extend `tls-golden.test.ts` so that files named `*.error.json` are parsed with `z.object({ error: TlsErrorCodeSchema }).strict()` and graded via `gradeTls({ host, now, error })`. All other files are parsed as today.
     - Update the fixture README.
   - f. Go tests, each asserting **exactly** `ErrCertKeyTooSmall` and one dial/accept:
     - TE's in-process cases (RSA-512 and RSA-768 × TLS 1.2 ECDHE-RSA, TLS 1.2 RSA-kex, TLS 1.3), using TE's `fakeRSAPub`/`leafWithPub` pattern;
     - **a TLS 1.2 RSA-kex + `ClientAuth: tls.RequestClientCert` case**;
     - a Go golden for one case;
     - an RSA-768 OpenSSL case (TLS 1.2 and TLS 1.3) in `openssl_integration_test.go`, so `go:integration` and CI run it. Port TE's `TestR3_OpenSSLUnusualLeafKeys` rsa768 setup.
     - Controls that must stay unchanged: RSA-1024 is observed (F `weak_key`), and an ECDSA P-256 leaf is observed.
   - g. Mutation, recorded in the build log:
     - moving the new rule below rule 3 must fail the RSA-kex + RequestClientCert test;
     - deleting the rule must fail all the cases above.
2. **TE-r3-2 + DA-15, LOW: narrow PCR-16 and make the rule-1 copy honest.**
   - a. `isOversizedHandshakeMessage` matches only `tls: handshake message of length N bytes exceeds maximum of 262144 bytes`. That limit is Go's certificate-message limit and equals `DefaultMaxReadBytes`. Any other oversized message falls through to rule 8 (`handshake_aborted`). Fix the doc comment.
   - b. Tests:
     - TE's `TestR3_LargeCertificateRequestIsNotGradedNotTLS` scenario (65,530-byte CA list, TLS 1.2) gives `handshake_aborted`;
     - the existing `TestErrorCases/oversized chain from server` and `oversized chain hits read cap` still give `not_tls`;
     - a unit test of `isOversizedHandshakeMessage` with the 65536 string (false) and the 262144 string (true).
   - c. `ERRORS.not_tls` becomes exactly: "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS client accepts (over 256 KiB)." Pin it in `check-copy.test.ts`.
3. **RED-18 (+SEC-30, DA-16), LOW: the gate must not pass partial staging.**
   - a. In `scripts/dod-committable.sh`, before step 3 (copy), add:
     ```
     git diff --cached --quiet || git diff --quiet || die "partially staged changes: the commit would differ from the gated tree; stage everything (git add -A) or unstage"
     ```
     - Do NOT use `git diff --quiet` alone, and do NOT use `checkout-index`.
   - b. Change the header claim to "...exactly the files git would commit **when committed with `git add -A`**".
   - c. The script must still never stage, commit, stash or create a worktree.
4. **Docs.**
   - Plan §3: add `cert_key_too_small` (graded F, reason `weak_key`) to the code table, and give the new rule order (1, 2, new, 3-8).
   - Plan §4: note that `weak_key` also applies via `cert_key_too_small`.
   - Mark PCR 15, 17, 18 and 19 "ratified (round 3)". Mark PCR 16 "ratified in narrowed form (262144-byte certificate message only)".
   - ADR 0002 classification rule list.
   - CHANGELOG.
   - README, if it lists error codes.
5. **DoD.** Re-run `npm run dod` (including `dod:committable`) and record every step in `.reviews/tls-checker/round-4/build-log.md`. Do not implement any deferred item.

## Round-4 verification criteria (judge checks each one)

| Fix | Pass condition |
| --- | --- |
| 1 | TE `round-3/adversarial/go/run-go.sh -run 'TestR3_(SubRSA1024\|OpenSSLUnusual)'` passes, and the new repo tests assert exactly `cert_key_too_small`. RED `round-3/red-team-poc/go/run-go-poc.sh` `TestRT3_SubKiloBitRSALeafEscapesF` passes. The RSA-kex + RequestClientCert test exists and passes. Both mutation results are in the build log. The `*.error.json` golden passes. A grep finds no `go:debug`/`GODEBUG`/`rsa1024min` in `workers/`. `go:integration` runs the RSA-768 case without skips. One dial per check in every new test. |
| 2 | TE `TestR3_LargeCertificateRequestIsNotGradedNotTLS` passes (`handshake_aborted`). The existing oversized-chain tests still give `not_tls`. The copy test pins the new `not_tls` string. |
| 3 | RED `round-3/red-team-poc/script/run-dod-committable-poc.sh` P1 exits non-zero ("partially staged"). `npm run dod:committable` on the real repo (nothing staged) exits 0. `git diff --cached --quiet` still exits 0 after the build (nothing staged). |
| 4 | Plan, ADR and CHANGELOG mention `cert_key_too_small` and the narrowed PCR-16. |
| 5 | `npm run dod` exit 0, re-run by the judge. |

Any new finding in round 4 rated MEDIUM or higher that is not caused by these fixes must be ruled on its merits. Because no round 5 exists, a MEDIUM+ open after round 4 means `docs/blockers/tls-checker.md`, not SHIP.

## Deferred (tracked in docs/decisions/tls-checker.md, round 3 section)

| ID | Ruling | One line |
| --- | --- | --- |
| RED-20 | D-26 | Grade the cert/version facts seen at `VerifyConnection` when the server aborts afterwards; needs schema, grader and UI design. Also covers emitting `tls.cert.quantum-vulnerable-key` for `cert_key_too_small`. |
| TE-r3-3 | D-27 | Widen `dod:committable`: lint, `go build -tags qr_e2e ./cmd/tlse2e`, and that scripts named in package.json/CI exist; or an ignored-files allowlist. |
| TE-r3-4 | D-28 | Cancelled-parent-context test for rule 2's `ctx.Err()` arm. |
| SEC-28 / RED-21 | D-29 | `--` in `mkdir`/`dirname`/`cp`, refuse a symlinked parent in the copy, and a header note that the script executes the tree's code. |
| SEC-29 | D-30 | Reviewers write repo-relative paths; transcripts are sanitised (`$HOME` to `~`); decide before the repo is public. No grep gate. |
| DA-18 | D-31 | `handshake_aborted` copy should not promise that a retry helps. |
| TE-r3-5 | D-21 extended | `TlsCheckResponseSchema` cross-field refinements (`error` excludes `tls`; `failed` requires `error`). |
| TE-r3-7, RED-17 (RSA-512 TLS 1.3 via OpenSSL) | D-25 extended | Copy hint for servers that only offer algorithms standard clients do not support. |
| DA-17 | D-5 (already tracked) | Label grader-only fixtures (ECDSA-224) as unreachable end to end. |
| RED-19 | D-11 extended | Pinned gitleaks config outside the scanned tree, plus CODEOWNERS. |
| TE-r3-6 | No action | Rule 6 as ruled. |
| Option (b) `//go:debug rsa1024min=0` | REJECTED | Process-wide, widens x509 chain acceptance, incomplete for RSA-512/TLS 1.3, needs three `main` packages plus tests. |
