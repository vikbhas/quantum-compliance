# tls-checker round 4: devils-advocate

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree. Final round (4 of 4).
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-3 `verdict.md`, round-4 `build-log.md`, `test-engineer.md` (+ `adversarial/`),
`security-auditor.md`, `red-team.md` (+ `red-team-poc/`). Paths are repo-relative (D-30).
No application code was modified. Nothing was staged (`git diff --cached --quiet` exit 0 after the review).
Scratch work (mutant overlay, committable-set copy) was done in the session scratchpad, not in the repo.

## What I re-ran myself

| Check | Result |
| --- | --- |
| `go test ./... -race -count=1` (workers/tls) | all 6 packages ok |
| RED `round-4/red-team-poc/go/run-go-poc.sh` | Reproduced: RT4-C1 (TLS 1.2, 8 of 10 escape), RT4-C2 (TLS 1.3 stall gives `timeout`), RT4-C5 (RSA-PSS SPKI gives `handshake_aborted`). Boundary, chain-order, OpenSSL RSA-PSS and no-fetch controls pass. |
| Go source, go1.27.5 `crypto/tls/handshake_client.go` | Line 690 reads the message after Certificate (to look for CertificateStatus); `verifyServerCertificate` (and so `VerifyConnection`) is at line 720. **RED-22's premise is correct.** |
| TE mutant M9 (`leafRSABits` scans the whole chain), overlay on a copy of `checker.go` | `go test ./internal/checker/` **ok** (survives), and `go test -tags integration ./internal/checker/` **ok** (survives there too). |
| Copy of the current committable set (`git ls-files -co --exclude-standard`, 336 files, includes the round-4 review artefacts), `gitleaks dir --redact` | **`leaks found: 2`**, both `aws-access-token` in `.reviews/tls-checker/round-4/security-auditor.md` lines 128 and 131. See DA-tls-checker-19. |
| `npm run semgrep` (the DoD semgrep gate, whole repo) | **exit 1**, `Ran 332 rules on 275 files: 2 findings` (`detected-aws-access-key-id-value`, same two lines). See DA-tls-checker-19. |
| `npm run lint` | exit 0 (`.reviews/**` is ignored by ESLint). |

## Part A: stance on every round-4 finding (duplicates merged)

| ID | Their severity | Stance | Reason |
| --- | --- | --- | --- |
| **RED-tls-checker-22** (TLS 1.2 escape: alert/FIN/stall after Certificate) | INFO | **AGREE (INFO)** | Reproduced and confirmed from source. It is **not** under-rated: (1) every honest TLS 1.2 server sends ServerKeyExchange or ServerHelloDone, so every honest RSA<1024 server is graded; (2) the escape gives no grade or an F, never a good grade; (3) only the operator of the checked server can do it, and an operator who fingerprints us can always present something else (RED-14, RED-20/D-26). There is no client-side fix without forking crypto/tls or a GODEBUG, both already rejected. Small addition: the plan and ADR describe rule 6 as "peer alert ... **before the certificate**". In TLS 1.2 the guard really means "before `VerifyConnection` ran", which comes after the server's Certificate message. RED's `alert40` row (F with copy saying the server "refused every protocol version, cipher suite and key exchange") shows the gap. A docs-only fix, D-26 scope; see DA-tls-checker-20. |
| **RED-tls-checker-23** (TLS 1.3 stall gives `timeout` although `leafRSABits` was recorded) | INFO | **AGREE (INFO); DISPUTE the optional fix for this round** | Moving rule 2a above rule 2 would be *semantically* correct: the fact was recorded, and a timeout cannot fake it. It would also not break rule 1's bound. But it has **no security value**. Our client offers TLS 1.0-1.3, so the same operator can simply negotiate TLS 1.2 and use RED-22, which no rule order can close. And it would be a code change in the last round with no round left to review it. Keep the judge's order (2, then 2a). Record the reorder as a D-26 sub-item, and do it only together with a TLS 1.2 answer, if one is ever designed. |
| **RED-tls-checker-24** (RSA-PSS SPKI / unsupported key types) | INFO | **AGREE (INFO)** | Honest servers with such keys refuse before sending a certificate and get F (`no_common_params`, RT4-C6, TE-r4-4). Only a hand-crafted server escapes. The fix must never be "parse PSS SPKIs ourselves" (CLAUDE.md: no crypto primitives or parsers). D-25/D-26. |
| **TE-tls-checker-r4-2** (surviving mutants M9, M12) | LOW | **AGREE (LOW), not a SHIP blocker**, with a correction | M9 also survives `-tags integration` (verified above), so it is a real test gap for a *false-positive* mutant. M12, however, **is** killed in CI: the `openssl-crosscheck` job runs `-tags integration -run OpenSSL`, which includes `TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall`. Is this required before SHIP? CLAUDE.md's measurable bars are scanner-logic **coverage >= 90%** (98.2%, met) and **a positive and a negative fixture plus a golden result per detection rule in /fixtures** (met: `tls.cert.weak-key` has 3 positives incl. `rsa-below-1024.error.json` and 3 negatives, all with goldens). Neither bar mentions mutation testing. My recommendation: the three test rows TE lists (big leaf + small intermediate in `TestSEC27_LeafRSABits`; ports of `TestTE4_SmallIntermediateWithFailingHandshake...` and `TestTE4_UntrustedSubKiloBitLeafInProcess`) are test-only and cannot change product behaviour. They may be added if the judge re-runs `go test -race` itself. If they are not added, defer them with a D-item. Either way they do not block. |
| **RED-tls-checker-25** (canonical) + **TE-tls-checker-r4-1** + **SEC-tls-checker-31** (step 2b bypass via assume-unchanged / skip-worktree / clean filter) | RED LOW, TE LOW, SEC INFO | **MERGE; SEVERITY-CHANGE to INFO (agree with SEC)** | (1) Each variant needs a deliberate local index flag or a hand-written `filter.*.clean` in `.git/config`. Someone who sets one of those can just as well not run the gate. (2) The real-world clean filters err in the **safe** direction. git-lfs puts a pointer in the index and git-crypt puts ciphertext there, while the gate scans the plaintext working tree, which is a superset. (3) CI is authoritative for what is committed: `actions/checkout` builds, tests, runs semgrep and runs `gitleaks git --exit-code 1` with `fetch-depth: 0` on the actual commit, so a staged secret never merges unseen. RED-18 was LOW because the *accidental* partial-staging path had no local defence; that path is now closed (Q0/P1 exit 1). One related accidental case none of the three listed: in a **sparse checkout** (skip-worktree, file absent), step 3 runs `[ -e "$f" ] \|\| [ -L "$f" ] \|\| continue`, so it silently skips files that **are** still in the commit. The comment "A tracked file deleted in the working tree would not be in the commit either" is false for them. The content equals HEAD, so there is no secrets impact, and the build fails closed if the files are needed. Fold this into D-29 with the `git ls-files -v` flag check that TE and SEC proposed. |
| **SEC-tls-checker-32** (`$(...)` in `dod-committable.test.ts`) | INFO | **AGREE (INFO)** | Verified: `spawnSync("bash", ["-c", \`SCRIPT=${JSON.stringify(script)}\n${body}\`])`. The only input is the developer's or CI's own checkout path, and the test executes the repo's code anyway. The fix (pass it through `env`) is one line, but it is hygiene, D-29. |
| **TE-tls-checker-r4-3** (RSA > 8192 ungraded) | INFO | **AGREE** | Large keys are not weak. Only the copy is affected (D-31). |
| **TE-tls-checker-r4-4** (RSA-PSS leaf gives F `no_common_params` against OpenSSL) | INFO | **AGREE** | Same class as TE-r3-7 / D-25. |
| **TE-tls-checker-r4-5** (round-3 PoCs flag the ruled code because of their pre-ruling helper) | INFO | **AGREE** | RED and the builder independently reached the same conclusion. Judge on intent. |
| SEC "no findings above INFO" / build-log "DoD exit 0" | n/a | **DISPUTE (as of now)** | Both ran before the round-4 review artefacts existed. With those artefacts in the committable set, `npm run semgrep` exits 1 and `gitleaks dir` reports 2 leaks. See DA-tls-checker-19. |

## Part B: what everyone missed

### [MEDIUM] The DoD secrets/semgrep gates now fail on the committable tree because of an AWS-key-shaped string in a round-4 review artefact
- ID: DA-tls-checker-19
- Severity: MEDIUM. It is not a product vulnerability and not a real credential. But it makes CLAUDE.md DoD item 4 (`semgrep ... p/secrets --error` clean) and `dod:committable` step 6 fail today. After commit, CI's `gitleaks git --exit-code 1` would fail too. Under CLAUDE.md, the task is "not done" until this is fixed.
- Location: `.reviews/tls-checker/round-4/security-auditor.md:128` and `:131` (SEC-tls-checker-31 Evidence block, `echo 'v=AKIA…'` and `git show :c.ini -> v=AKIA…`)
- Evidence:
  ```
  $ npm run semgrep          -> exit=1
    Ran 332 rules on 275 files: 2 findings.
    generic.secrets.security.detected-aws-access-key-id-value  (Blocking)
      128┆ echo 'v=AKIA<redacted>' > c.ini && git add c.ini
      131┆ git show :c.ini -> v=AKIA<redacted> ; cat c.ini -> v=redacted
  $ gitleaks dir --redact <copy of git ls-files -co --exclude-standard>   (336 files)
    WRN leaks found: 2
    aws-access-token .reviews/tls-checker/round-4/security-auditor.md 128
    aws-access-token .reviews/tls-checker/round-4/security-auditor.md 131
  ```
  The string is the AWS documentation example key with its last character changed (`...EXAMPL3`), which takes it outside the scanners' allowlist for the documented example. The other review files that contain `AKIA` (round-3 RED/DA, the RED PoC scripts) are **not** flagged: they build the value at run time or use the allowlisted form.
  The builder's "`npm run dod` exit 0" and SEC's "semgrep 0 findings / gitleaks no leaks" were both recorded **before** this file existed: SEC scanned 317 files, and the set is now 336.
- Impact:
  - The judge's mandatory `npm run dod` re-run (verdict pass condition 5) fails at `npm run semgrep`.
  - If the gate were bypassed, the first CI run on the commit would go red on semgrep and gitleaks, and the string would sit in git history, where only a history rewrite removes it.
  - No real secret is exposed.
- Reproduce: `npm run semgrep; echo $?` in the repo root (1), or `gitleaks dir --no-banner --redact` over a copy of the committable set.
- Fix (no application code; no round 5 needed):
  1. Replace the two literals in `security-auditor.md` with a placeholder such as `v=<AWS-key-shaped test value>`, or with the allowlisted documentation key.
  2. Re-run `npm run semgrep` and `npm run dod:committable`. Both must exit 0.
  3. For future rounds, add a rule to the reviewer agent prompts: evidence never contains a literal credential-shaped string. Generate it at run time (as RED's PoC does) or write a placeholder.
  4. The judge should re-run `npm run dod` **after** all review artefacts are final. That run is the one that counts.
- Confidence: high

### [INFO] Rule 6 is documented as "peer alert before the certificate", but in TLS 1.2 it fires on alerts sent after the server's Certificate
- ID: DA-tls-checker-20
- Severity: INFO
- Location: `workers/tls/internal/checker/checker.go` `classifyHandshake` comment (rule 6) and the `!f.certSeen && isParameterAlert(err)` case; `docs/plans/tls-checker.md:65`; ADR 0002 rule list
- Evidence: go1.27.5 `handshake_client.go:690` reads the next message before `verifyServerCertificate` (`:720`), so `certSeen` is still false when a TLS 1.2 server sends Certificate and then alert 40. RED's RT4-C1 output: `RSA-512 leaf, then alert40 -> error="no_common_params" graded=true`. The page then says "The server refused every protocol version, cipher suite and key exchange offered", although the server picked a suite and sent its certificate.
- Impact: the wrong text is shown only for a server that sends a certificate and then refuses. I found no honest stack that does this: OpenSSL and JSSE choose the signature algorithm before they send Certificate. The grade (F) is not wrong for the cases that were shown. The risk is that a future maintainer will trust "before the certificate" when designing D-26 (partial facts).
- Reproduce: `.reviews/tls-checker/round-4/red-team-poc/go/run-go-poc.sh`, `alert40` rows.
- Fix: docs/comment only, with D-26: change "before the certificate" to "before `VerifyConnection` ran (in TLS 1.2 this includes alerts sent right after the server's Certificate message)". Do not change code this round.
- Confidence: high

## Definition of Done on the committable set (CLAUDE.md), item by item

| # | Item | Status as of this review |
| --- | --- | --- |
| 1 | `lint`, `typecheck`, `test`, `e2e` | Builder, TE and SEC report green. I re-ran `lint` (exit 0). Not affected by the artefacts. |
| 2 | `go test ./... -race` | Green (my run). |
| 3 | `npm audit`, `govulncheck` | Green (SEC run). No dependency changed in round 4. |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error` clean | **FAILS NOW** (DA-tls-checker-19). |
| 5 | No open HIGH/CRITICAL from security-auditor or red-team | Met: none reported, and I found none in the code. |
| 6 | README, ADR, CHANGELOG updated | Met (cert_key_too_small, rule 2a and narrowed PCR-16 are present in all of them). Optional wording fix: DA-20. |
| Rules | Coverage >= 90% on scanner logic; positive + negative fixture + golden per rule; retention per table | Met: Go 98.2%, shared/web > 94% branch. All 8 `fixtures/tls.*` rules have positive, negative and `golden.json`. Results/dedupe/rate-limit keys all have TTLs (`store.ts`: 24 h / 5 min; `incrEx`), and no Postgres table is added. |

## SHIP recommendation

- **On the code:** no open finding blocks SHIP. Every round-4 code finding is INFO or LOW and is in the class the judge already deferred (D-25, D-26, D-29) or is a test-only gap (TE-r4-2). I recommend that RED-23's reorder **not** be done in this last round (it adds no protection, because of RED-22).
- **On the DoD:** one item blocks SHIP right now: **DA-tls-checker-19**. `npm run semgrep` exits 1, and `dod:committable` step 6 reports 2 gitleaks hits, both caused by a literal AWS-key-shaped string in `.reviews/tls-checker/round-4/security-auditor.md`. CLAUDE.md DoD item 4 is therefore false on the committable set.
  - The fix is a two-line redaction in a review artefact: no application change and no round 5.
  - Once it is fixed, the judge should re-run the full `npm run dod` **after** all round-4 artefacts (including this file) are final.
  - If that run exits 0: **SHIP**, recording RED-22/23/24, DA-20 (D-26/D-25), RED-25 cluster + SEC-32 (D-29) and TE-r4-2 (new D-item, or the test-only rows added and verified) in docs/decisions.
  - No `docs/blockers/tls-checker.md` is warranted.
