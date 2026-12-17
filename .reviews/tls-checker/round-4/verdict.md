# tls-checker round 4 (final): judge verdict

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree. Nothing committed, nothing staged
(`git diff --cached --quiet` exits 0 before and after every run below).
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-3 `verdict.md`, round-4 `build-log.md`, `test-engineer.md` (+ `adversarial/`),
`security-auditor.md`, `red-team.md` (+ `red-team-poc/`), `devils-advocate.md`. Paths are repo-relative (D-30).

## Decision: SHIP

- Open ACCEPTED findings at CRITICAL, HIGH or MEDIUM: **0**. The one MEDIUM this round (DA-tls-checker-19) was in a review
  artefact. The judge corrected it with no application code change, then verified it with the DoD re-run.
- Every DoD item in CLAUDE.md passes on the final committable set (337 files, including every round-4 review artefact).
  The judge ran `npm run dod` **after** the redaction: **exit 0** (table below). Semgrep and gitleaks were also run on a
  copy of the committable set.
- The round-3 fix list (items 1-5) meets every pass condition (table below).
- Every remaining item is LOW or INFO and is tracked in docs/decisions/tls-checker.md (D-25, D-26, D-29, D-31 extended;
  new D-32, D-33). No HIGH/CRITICAL was raised, rejected or re-rated this round.
- Plan §10 acceptance criteria: each still has a passing test in this run. One handshake per check is asserted in every
  new round-4 test (`r4AssertOneHandshake`; `dials != 1` fatal in the OpenSSL test). The rubric and golden fixtures
  include `rsa-below-1024.error.json`. The OpenSSL cross-check ran with no skips. e2e is 11/11.

## Judge action on a review artefact (DA-tls-checker-19)

- `.reviews/tls-checker/round-4/security-auditor.md` lines 128 and 131 held an AWS-access-key-shaped literal. It was the
  AWS docs example key with its last character changed, so it fell outside the scanners' allowlist. Before the fix
  (DA's run): `npm run semgrep` exit 1 (2 × `detected-aws-access-key-id-value`), and `gitleaks dir` on the committable copy
  found 2 leaks.
- Fix: only those two literals were replaced with `v=<AWS-KEY-SHAPED-TEST-VALUE>`, and a one-line note in that file says the
  judge redacted them. `diff` against the original shows exactly 2 changed lines and 1 added line. No application code was touched.
- Sweep of all `.reviews/tls-checker/**`:
  - `gitleaks dir --redact` on a copy of `.reviews/`: no leaks.
  - `gitleaks dir --redact` on a copy of the 337-file committable set: no leaks.
  - `grep -E` for AWS (`AKIA`/`ASIA` + 16), PEM private-key headers, GitHub `gh[pousr]_` tokens, Stripe `sk_live/test_`,
    Slack `xox`, Google `AIza` and JWTs: 0 matches.

## Definition of Done (judge's run, after all round-4 artefacts and the redaction)

`npm run dod`: **exit 0**.

| CLAUDE.md item | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | eslint `--max-warnings=0` clean |
| 1 | `npm run typecheck` | web + shared `tsc --noEmit` clean |
| 1 | `npm test` | web 13 files / **193** passed (cov 98.73 / 94.95 / 96.92 / 100); shared 8 files / **261** passed (cov 99.38 / 99.07 / 100 / 100) |
| 1 | `npm run e2e` | Playwright **11 passed** |
| 2 | `go vet` (default + `qr_e2e`) | clean |
| 2 | `go test ./... -race` | all 6 packages ok + `qr_e2e` netguard ok. The DoD run used cached results, so the judge re-ran `go test ./... -race -count=1` and `-tags qr_e2e`: all ok (uncached). |
| rules | `go:coverage` | **98.2%** (threshold 90%) |
| rules | `go:e2e-check` | OK: production tlsworker has no qr_e2e code |
| stack | `go:integration` (OpenSSL 4.1.1) | all PASS incl. `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall` tls1_2 + tls1_3; "ran without skips" |
| 3 | `npm audit --audit-level=high` | found 0 vulnerabilities |
| 3 | `govulncheck ./...` | No vulnerabilities found |
| 4 | `npm run semgrep` (p/owasp-top-ten, p/secrets, p/typescript, p/golang, `--error`) | **332 rules, 276 files, 0 findings** (was exit 1 before the redaction). Also `semgrep --config p/owasp-top-ten --config p/secrets --error` on the 337-file committable copy: 0 findings. |
| 4 | `gitleaks git` | no leaks found |
| 4 | `dod:committable` | step 1 ok; step 2 sha256 `c2929361...c8c64f`; step 2b ok; **337** files copied; Go build/vet/test ok; typecheck + tests 193 / 261 ok; `gitleaks dir` no leaks; "OK" |
| 5 | security-auditor / red-team open HIGH/CRITICAL | none (SEC: 0 above INFO; RED: max LOW) |
| 6 | README, ADR 0002, CHANGELOG, plan | all describe `cert_key_too_small` (rule 2a, F `weak_key`, one finding) and narrowed PCR-16 (262144-byte certificate message only) |

## Round-3 fix list verification

| Fix | Pass condition | Judge evidence | Status |
| --- | --- | --- | --- |
| 1 SEC-27 | TE `TestR3_(SubRSA1024\|OpenSSLUnusual)` and RED `TestRT3_SubKiloBitRSALeafEscapesF` pass | **Unmodified**, they fail only with the value `cert_key_too_small`: TE "FALSE NEGATIVE ... reported as ungraded "cert_key_too_small"" (6 in-process + 2 OpenSSL), RED `error="cert_key_too_small" graded=false` (3 subtests). This is because the helpers hard-code graded = {not_tls, no_common_params}: TE `zz_r3_adversarial_test.go:47` `isGraded`, RED `checker_rt3_test.go:129` `graded :=`. Both were written before the judge created the code. **Judged on intent.** In a scratchpad copy that widens only that one line to include `ErrCertKeyTooSmall` (`diff` shows 1 line each), run via `-overlay`: TE `TestR3_*` 6/6 PASS, RED `TestRT3_SubKiloBitRSALeafEscapesF` 6/6 PASS. The only remaining RED failure is `TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate` = RED-20, already D-26. | **Met** |
| 1 | RSA-kex + RequestClientCert test exists and passes | `TestSEC27_RSAKexWithRequestClientCertIsCertKeyTooSmall` (rsa512/rsa768) is in `round4_test.go` and passes in the DoD | Met |
| 1 | both mutation results in the build log | Mutant A (rule below rule 3) and mutant B (rule deleted), with the failing tests listed | Met |
| 1 | `*.error.json` golden passes | `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` + golden entry; harness branch in `tls-golden.test.ts`; shared 261/261 | Met |
| 1 | no `go:debug`/`GODEBUG`/`rsa1024min` in `workers/` | `grep -rnE` exit 1 | Met |
| 1 | `go:integration` runs RSA-768 without skips | DoD log above | Met |
| 1 | one dial per check in every new test | `r4AssertOneHandshake` in every in-process SEC27/TE-r3-2 test; `dials != 1` fatal in the OpenSSL test | Met |
| 1 | rule placement and fact keying | `checker.go` `classifyHandshake`: rule 1, rule 2, then `f.certSeen && f.leafRSABits > 0 && f.leafRSABits < minRSABits`, then rule 3. `leafRSABits` reads `PeerCertificates[0]` only. Grader `tls-grade.ts` returns F, `["weak_key"]` and one `tls.cert.weak-key` finding with no `keySizeBits`. Copy string exact. | Met |
| 2 TE-r3-2/DA-15 | TE `TestR3_LargeCertificateRequestIsNotGradedNotTLS` passes; oversized-chain tests still `not_tls`; copy pinned | Unmodified TE run: PASS (`handshake_aborted`). `TestErrorCases/oversized chain*` pass in DoD. `ERRORS.not_tls` matches the ruled string and is pinned. | Met |
| 3 RED-18 | RED P1 exits non-zero; real repo `dod:committable` exit 0; nothing staged | P1: `FAIL dod:committable: partially staged changes ...`, `exit=1`. Real repo step 2b ok, exit 0. `git diff --cached --quiet` = 0. | Met |
| 4 docs | plan, ADR, CHANGELOG mention `cert_key_too_small` and narrowed PCR-16 | grep: plan §3/§4, ADR 0002 rule list and §7, CHANGELOG, README | Met |
| 5 DoD | `npm run dod` exit 0, judge re-run | above | Met |

## Disputes (one line per side, then the ruling)

- **RED-25 cluster severity.**
  - RED/TE (LOW): the guard is bypassed and the RED-18 outcome returns.
  - SEC/DA (INFO): it needs a deliberate index flag or filter, and CI scans the pushed commit.
  - **Ruling: LOW.** The judge reproduced the skip-worktree case in a scratch repo (guard exit 0, `git show :c.ini` holds the staged value). With a clean filter, the header's `git add -A` claim is false even when everything is staged.
  - LOW may be deferred, and CI `gitleaks git --exit-code 1` with `fetch-depth: 0` (ci.yml:149-162) catches the commit, so **ACCEPTED-DEFERRED (D-29 extended)**.
- **RED-23 fix in this round.**
  - RED: move rule 2a above rule 2, because the fact was recorded and a timeout cannot fake it.
  - DA: no security value while RED-22 (TLS 1.2, no fact recorded) stays open, and there is no round left to review it.
  - **Ruling: no change; D-26 sub-item.** DA is right: the same operator can negotiate TLS 1.2 and escape, so the reorder closes nothing.
- **TE-r4-2 before SHIP?**
  - TE: a false-positive mutant survives the repo suite.
  - DA: CLAUDE.md's measurable bars (coverage >= 90%, positive + negative fixture + golden per rule) are met. M12 is killed in `go:integration`/CI.
  - **Ruling: LOW, ACCEPTED-DEFERRED (D-32).** The judge verified that M9 survives both `go test ./internal/checker/` and `-tags integration`. The current code is correct (`PeerCertificates[0]` only, and RED RT4-C4 shows good leaf + weak extra cert is observed with no false F). Not an acceptance-criterion gap.
- **DA vs builder/SEC "DoD exit 0".**
  - DA: those runs predate the round-4 artefacts, and semgrep now fails.
  - **Ruling: DA is correct.** It was fixed by the judge's redaction. The judge's post-redaction run is the one that counts.

## Rulings on every round-4 finding

| ID | Final severity | Ruling | Reason |
| --- | --- | --- | --- |
| **DA-tls-checker-19** | MEDIUM | **ACCEPTED, fixed by judge (closed)** | Real DoD-item-4 failure, caused by a reviewer artefact. Two literals were redacted (no app code). Post-fix `npm run semgrep` 0 findings, `dod:committable` gitleaks no leaks, full `npm run dod` exit 0. Process rule D-33. |
| **RED-tls-checker-25** (canonical) | LOW | **ACCEPTED-DEFERRED (D-29 extended)** | Reproduced (skip-worktree by the judge; Q1-Q3 by RED). It needs a deliberate local git setting, and CI scans the commit. It is a script change with no round left. |
| TE-tls-checker-r4-1 | LOW | Merged into RED-25 (D-29 ext.) | Same defect (assume-unchanged/skip-worktree). |
| SEC-tls-checker-31 | LOW (was INFO) | Merged into RED-25 (D-29 ext.) | Same defect. Its evidence was the DA-19 artefact, now redacted. |
| DA sparse-checkout note (in DA's RED-25 row) | INFO | Merged into RED-25 (D-29 ext.) | Step 3's "deleted tracked file" comment is false under sparse checkout. The content equals HEAD, and it fails closed. |
| **RED-tls-checker-22** | INFO | **ACCEPTED-DEFERRED (D-26 ext.)** | Reproduced (8/10 escape rows). The premise is confirmed in go1.27.5 `handshake_client.go`: `readHandshake` at :690 comes before `verifyServerCertificate` at :720. Malicious operator only; never a good grade. No client-side fix without a crypto/tls fork or GODEBUG (both rejected). |
| **RED-tls-checker-23** | INFO | **ACCEPTED-DEFERRED (D-26 ext.)** | Reproduced (TLS 1.3 stall gives `timeout`). See the disputes; the order is kept. |
| **RED-tls-checker-24** | INFO | **ACCEPTED-DEFERRED (D-26 / D-25 ext.)** | Reproduced (RSA-PSS SPKI gives `handshake_aborted` from a hand-crafted server). Honest OpenSSL RSA-PSS-768 gives F `no_common_params`. We must never parse these ourselves. |
| **DA-tls-checker-20** | INFO | **ACCEPTED-DEFERRED (D-26 ext.)** | Docs/comment wording for rule 6 ("before `VerifyConnection` ran"). The RED alert40 row reproduces it. Comment only, so it is not changed in this round. |
| **TE-tls-checker-r4-2** | LOW | **ACCEPTED-DEFERRED (D-32)** | M9 survival verified by the judge. Test-only gap; code correct. |
| **TE-tls-checker-r4-3** | INFO | **ACCEPTED-DEFERRED (D-31 ext.)** | RSA > 8192 is not weak, so only the copy is affected. Pre-existing. |
| **TE-tls-checker-r4-4** | INFO | **ACCEPTED-DEFERRED (D-25 ext.)** | Same class as TE-r3-7. Pre-existing. |
| **TE-tls-checker-r4-5** | INFO | **ACCEPTED, no action** | Verified by the judge (unmodified vs one-line-widened runs above). Not an open defect. |
| **SEC-tls-checker-32** | INFO | **ACCEPTED-DEFERRED (D-29 ext.)** | `JSON.stringify` inside `bash -c` still expands `$(...)`. The input is the developer's own checkout path. Hygiene. |

Distinct open ACCEPTED items after merges: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 2 (RED-25 cluster, TE-r4-2; both deferred),
INFO 7 deferred (RED-22, RED-23, RED-24, DA-20, TE-r4-3, TE-r4-4, SEC-32) + 1 no action (TE-r4-5). REJECTED as false positive: none.

## Deferred list (docs/decisions/tls-checker.md, "Round 4" section)

| D-item | IDs | One line |
| --- | --- | --- |
| D-26 ext. | RED-22, RED-23, RED-24, DA-20 | Document the TLS 1.2 ordering (no fact before `VerifyConnection`); decide on rule 2a above rule 2 only together with a TLS 1.2 answer; honest reason for unsupported key types. |
| D-25 ext. | TE-r4-4, RED-24 (honest) | Copy hint for RSA-PSS-only certificates. |
| D-29 ext. | RED-25, TE-r4-1, SEC-31, DA sparse note, SEC-32 | Refuse index flags/filters (or `gitleaks git --staged`); fix the header and step-3 comment; pass `SCRIPT` via env. |
| D-31 ext. | TE-r4-3 | Copy for RSA > 8192 (`handshake_aborted`) must not promise that a retry helps. |
| D-32 | TE-r4-2 | Add the big-leaf/small-intermediate row and ports of the two TE4 negatives to kill M9/M12 in the default suite. |
| D-33 | DA-19 (process) | No credential-shaped literals in reviewer evidence; the judge runs the final DoD after all artefacts. |

All earlier deferrals (D-1 to D-31) remain as ruled. SEC re-checked them this round: none hides a HIGH/CRITICAL. D-1, D-9,
D-14, D-17, D-19, D-20 and D-30 are pre-launch or pre-public items and must be closed before public launch.

## Final DoD re-run (after this verdict and the docs/decisions round-4 section were written)

`npm run dod`: **exit 0**. Results:
- web 193/193, shared 261/261, e2e 11 passed;
- Go coverage 98.2%, OpenSSL cross-check without skips;
- npm audit 0, govulncheck none;
- semgrep 332 rules on 277 files, 0 findings;
- `gitleaks git` no leaks;
- `dod:committable` passed for **338** committable files (gitleaks dir: no leaks).

`git diff --cached --quiet` exit 0 afterwards. Nothing was committed or staged.
