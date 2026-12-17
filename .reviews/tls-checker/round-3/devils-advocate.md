# tls-checker round 3: devil's advocate

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. No application file was modified.
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, plan (incl. PCR 15-19), ADR 0002, docs/decisions/tls-checker.md,
round-2 `verdict.md`, round-3 `build-log.md`, `test-engineer.md` (+ `adversarial/`), `security-auditor.md`,
`red-team.md` (+ `red-team-poc/`).

Round 3 of a hard maximum of 4. The next fix round is the last one, so everything below is
sorted into one small **must-fix set** that round 4 can verify mechanically, and everything else is
**deferred** honestly.

## What I re-ran or checked myself

| Check | Result |
| --- | --- |
| TE `run-go.sh -run 'TestR3_(SubRSA1024\|LargeCertificateRequest)'` | Reproduced. 6/6 RSA-512/768 cases give `{Observation:<nil> Error:handshake_aborted}`. Raw errors are `crypto/rsa: 512-bit keys are insecure`, `tls: invalid signature by the server certificate: crypto/rsa: 768-bit keys are insecure` and `tls: certificate used with invalid signature algorithm`. A 65,530-byte CA list gives raw `handshake message of length 65557 bytes exceeds maximum of 65536 bytes`, and the checker returns `not_tls`. |
| go1.27.5 `crypto/rsa/rsa.go:286-298` | `checkKeySize`: a key under 1024 bits is an error unless the GODEBUG `rsa1024min=0` is set. This is a **process-wide** switch. |
| go1.27.5 `crypto/tls/conn.go:1099-1113` | The 262,144-byte limit applies only to `typeCertificate` after `haveVers`. Every other message has a 65,536-byte limit, and both cases produce the same error text. |
| go1.27.5 `crypto/tls/handshake_client.go:720,740,757-763,795` | TLS 1.2 order: `verifyServerCertificate` (calls `VerifyConnection`, line 1245), then `processServerKeyExchange` (where the ECDHE-RSA signature check fails for <1024), then CertificateRequest and `getClientCertificate`, then `generateClientKeyExchange` (where RSA key transport fails for <1024). |
| `tls-grade.ts:72-79`, `tls-check.ts:272` | A graded error always becomes `{grade:"F", gradeReasons:["handshake_failed"], findings:[]}`. Nothing in this path can give the reason `weak_key` or a `tls.cert.weak-key` finding. |
| `git diff --quiet; git diff --cached --quiet` on this tree | `1` and `0`: every change is unstaged, as the workflow requires. |
| `git ls-files -co --exclude-standard \| xargs grep -l /Users/` | 9 files. **Two of them are already in HEAD** (`.reviews/scaffold/round-{1,2}/verdict.md`, commit 64947ef). Two more lines in `security-auditor.md` contain only the search pattern, not a username. |

---

## Part A: stance on every round-3 finding

### Merged cluster 1: RSA < 1024 leaf is ungraded (TE-r3-1 HIGH = SEC-27 MEDIUM = RED-17 LOW)

**Stance: AGREE it is real. Settle at MEDIUM. MUST-FIX. Canonical ID SEC-tls-checker-27.**

- Real and reachable. I reproduced it, and three reviewers reproduced it independently, with in-process servers and with a real `openssl s_server`.
- It is a **regression caused by the round-2 fix itself**. The servers were F by accident before (`not_tls` fallthrough) and are now "no grade, please try again later".
- The rubric is now inverted: RSA-1024 gets F, RSA-768 gets nothing.

**Arguing TE down from HIGH:**
- No false *good* grade is shown. CLAUDE.md's product line is "a false quantum-safe grade is worse than no grade". This is the no-grade side.
- Every current browser hard-fails these servers with no click-through, so the owner cannot run them unnoticed.
- CAs stopped issuing <2048 in 2013, so on public port 443 these are rare self-signed appliances.
- Precedent: the judge held DA-9, a published false F, at MEDIUM. A lost F is not worse than a false F.

**Arguing RED up from LOW:**
- It is a detection false negative of an existing rule, `tls.cert.weak-key`, for exactly the keys the rule exists for.
- The fact was **positively observed**: `VerifyConnection` ran with the leaf. The ADR principle ("F only for positively observed facts") therefore requires a grade.
- The copy promises that retrying helps, which is false for a deterministic property.

**Verdict on the two proposed fixes:**

- **(b) `//go:debug rsa1024min=0`: REJECT.**
  1. It switches off a stdlib safety check **for the whole process**, not only for the probe. `leaf.Verify` would then accept chain signatures by <1024-bit keys, so `chainValid` would change meaning. Any future crypto user in the worker binary would also inherit it. That breaks the spirit of "never weaken our own crypto", even though it is not a primitive.
  2. It **does not fully work**. Go's TLS 1.3 client requires RSA-PSS with salt = hash length, which needs a modulus of at least 66 bytes for SHA-256. A 512-bit key (64 bytes) still fails, so RSA-512 on TLS 1.3 stays ungraded.
  3. In TLS 1.2 RSA key transport, it makes **our client encrypt and send a premaster secret** under a broken key. That is more than "observation only".
  4. `//go:debug` only takes effect in `package main` and `_test.go` files. The checker's unit tests would need their own directive, so tests and production can drift apart. Three binaries also need it (`tlsworker`, `tlscheck`, `tlse2e`).
  5. It needs an ADR for a security downgrade. That is the wrong trade for a last round.

- **(a) record the leaf fact in `VerifyConnection` and classify: ACCEPT, with these precisions (see DA-tls-checker-14):**
  1. Key the rule on the **recorded fact** (`certSeen && leaf is RSA && N.BitLen() < 1024`), not on Go's error strings. The three error texts differ (see the table above) and are not a stable API.
  2. **Place it directly after rule 2 (timeout), before rule 3 (`client_cert_required`).** SEC proposed "after rule 4" and RED "after rule 3". Both let a TLS 1.2 RSA-key-transport server with optional client auth escape: `getClientCertificate` (line 763) sets `clientCertRequested` *before* `generateClientKeyExchange` (line 795) fails on the small key, so rule 3 would win.
  3. **Adding the code to `GRADED_ERRORS` alone does not fix the detection.** `gradeTls` maps every graded error to `handshake_failed` with `findings: []` (`tls-grade.ts:77-78`). The new code must map to `gradeReasons: ["weak_key"]` and emit a `tls.cert.weak-key` finding. Use the evidence `publicKeyAlgorithm=RSA keySizeBits<1024`; `keySizeBits` is optional in `finding.ts:48`, so leave it out because the error response carries no number. Otherwise the letter returns but the rule still never fires, and the Reports module and the CBOM see nothing.
  4. Name: `cert_key_too_small`. Do **not** reuse `no_common_params`: its copy ("refused every protocol version, cipher suite and key exchange offered") is false here, which is the DA-9 class again.
  5. Copy: "The server's certificate uses an RSA key smaller than 1024 bits, which standard clients refuse." SEC's "N bits" cannot work because the worker response is `{error}` only (strict schema).
  6. Fixtures: add `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` (or the existing input shape for error inputs) plus a golden. Add a Go golden from a real handshake (TE's in-process servers) and an `openssl-crosscheck.sh` case for RSA-768, which CI runs.

### SEC-tls-checker-30 = RED-tls-checker-18: gate builds the working tree, not the index

**Stance: AGREE (real). Merge, canonical RED-18. Final LOW. MUST-FIX, but NOT with either proposed fix (DA-tls-checker-16).**

- SEC rates INFO and RED LOW. The P1 PoC shows a staged secret passing the only gate that scans committable content, and the remote is GitHub, where CI gitleaks runs only after the push. That makes it LOW.
- **Both proposed fixes are wrong for this workflow:**
  - RED fix 1 / SEC: "fail unless `git diff --quiet`". On this tree `git diff --quiet` exits **1**, because every change is unstaged by rule. The gate would fail permanently until someone stages, and the builder is forbidden to stage.
  - RED fix 2: `git checkout-index -a` plus untracked files. With nothing staged this builds **HEAD's** version of the 28 modified tracked files, i.e. the tree *without* the feature, and passes vacuously.
- **Correct condition (read-only, two lines):** fail only if the index differs from HEAD **and** from the working tree. In code: `git diff --cached --quiet || git diff --quiet || die "partially staged changes: the commit would differ from the gated tree; stage everything (git add -A) or unstage"`.
  - This passes today (nothing staged) and passes after a full `git add -A`.
  - It fails in RED's P1 scenario.
  - Verify in round 4 with RED's `run-dod-committable-poc.sh` P1, plus one run on the real repo that exits 0.
- Also fix the header claim "exactly the files git would commit" so it says "...when committed with `git add -A`".

### SEC-tls-checker-28 = RED-tls-checker-21: filenames without `--`, symlinked parent

**Stance: AGREE, merge, canonical SEC-28, INFO. Optional (fold into the RED-18 edit if it is free); otherwise DEFER.**

- Fail-closed for dash names. The symlinked-parent write needs a hostile tree, and `go test`/`npm test` already execute the tree's code.
- `--` on `mkdir`/`dirname`/`cp` costs nothing, but it is not needed for SHIP.

### TE-tls-checker-r3-2: PCR-16 matches every oversized message

**Stance: AGREE on the behaviour. SEVERITY-CHANGE LOW -> INFO on impact, but MUST-FIX anyway, because the judge must rule on PCR-16 this round and the narrowing is a one-line change.**

- Argued down: RED measured that Go's 64 KiB cap can be reached only within about 24 bytes of the uint16 protocol maximum of a CertificateRequest CA list. The same applies to the 16-bit extension blocks of TLS 1.3 CertificateRequest and EncryptedExtensions. No real server is known to sit in that window.
- Still fix it: ratifying PCR-16 as written would ratify "any oversized message is a cert-chain bomb", which is false by construction (`conn.go:1103-1108`).
- Fix: parse the limit from the error and match only `262144` (`maxHandshakeCertificateMsg`, equal to `DefaultMaxReadBytes`), or match the exact suffix `exceeds maximum of 262144 bytes`. Everything else goes to rule 8 (`handshake_aborted`).
- Pin with TE's `TestR3_LargeCertificateRequestIsNotGradedNotTLS` (expect `handshake_aborted`) and the existing `oversized chain from server` (still F).
- TE's side remark ("PCR-16's rationale covers less than claimed because of RED-14") is true but irrelevant to the narrowing.

### TE-tls-checker-r3-3: gate does not cover lint, e2e, the OpenSSL cross-check

**Stance: AGREE, LOW. DEFER (new D-item).**
- The builder implemented exactly the gate the judge specified in fix 1b. The missing inputs are those no build or unit test reads.
- Widening the gate in the last round adds risk and verification work for no SHIP-relevant gain.
- TE's "ignored files outside an allowlist" idea is the right long-term shape. Record it.

### TE-tls-checker-r3-4: `ctx.Err()` arm untested

**Stance: SEVERITY-CHANGE LOW -> INFO. DEFER.**
- Reachable only when the parent job context is cancelled (worker shutdown). The result of a cancelled job is then not delivered to a user. `classifyDial` already maps `context.Canceled` to `internal`.
- It is a test gap, not a defect.

### TE-tls-checker-r3-5: schema accepts `failed` + `error` + `tls`

**Stance: AGREE, INFO. DEFER into D-21.** Only `store.ts` writes results, and it is consistent today.

### TE-tls-checker-r3-6: alert 40 after an agreed ServerHello gets "refused every ..."

**Stance: AGREE, INFO, no action.**
- Rule 6 as ruled. The server is broken either way.
- Do not add ServerHello detection in the last round.

### TE-tls-checker-r3-7: Ed448 / DHE-only / CCM-only gives F

**Stance: AGREE, INFO, fold into D-25.**
- Consistent with "a standard client".
- See DA-tls-checker-17 for the side effect on the weak-key fixtures.

### SEC-tls-checker-29: home path / username in committed `.reviews` outputs

**Stance: SEVERITY stays INFO. DISPUTE the GDPR framing. DEFER; do not add a grep gate.**
- The local account name is already in HEAD (`.reviews/scaffold/round-{1,2}/verdict.md` in 64947ef). Every commit also carries the author name and email, which is strictly more identifying. Redacting the working copy removes nothing from history.
- CLAUDE.md's "log minimal personal data" governs the product's data subjects (visitors, customers): tables, logs, retention. It does not govern the maintainer's own build metadata in their own repo. This is hygiene, not a GDPR exposure.
- **SEC's proposed gate would trip on itself.** A `dod:committable` check that fails on `/Users/` or `/home/` matches SEC's own report (`security-auditor.md` lines 130 and 133 contain the pattern) and this file. A correct gate would have to match `/Users/<name>/` and carry an exclusion list, which is not worth it in round 4.
- Should PoC outputs be committed at all? Keep the findings, verdicts, PoC sources and run scripts, because they are the audit evidence the judge cites (`.gitignore:30`).
  - Raw tool transcripts (`*-output.txt`) are reproducible from the scripts and are where paths leak (vitest prints its cwd in its `RUN` banner).
  - Recommendation (deferred, process): reviewers write `<repo>/...` in reports, and transcripts are sanitised with `sed "s#$HOME#~#g"` when captured. Decide before the repo is made public; record it in docs/decisions.
- `node_modules/` under `.reviews` is ignored (`.gitignore:2`), and the AKIA string in RED's PoC is generated at run time (`run-dod-committable-poc.sh:33`), not stored. There is no key material in committable `.reviews`.

### RED-tls-checker-19: committable `.gitleaks.toml` disables the scan

**Stance: AGREE, INFO. DEFER.**
- Any such file is visible in review, and the repo has none.
- The cheap fix (`--config` pointing outside the tree, or a committed `.gitleaks.toml` plus CODEOWNERS) belongs with D-11 CI hardening.

### RED-tls-checker-20: one alert after the certificate launders observed facts

**Stance: AGREE it is real, INFO. Do NOT implement partial observations in round 4. DEFER as a design item.**
- The argument *for* grading is strong: expiry, chain, version and key size are positively observed at `VerifyConnection`, and the ADR principle says observed facts are graded.
- The arguments *against* doing it now:
  1. It needs a new response shape (`{error, partialObservation}`), schema, grader branch, UI state and goldens. That is the largest change proposed this round, landing in a round with no further review.
  2. The operator controls the outcome anyway (RED-14: fingerprint our ClientHello and refuse). Closing one 1-byte escape does not close the class.
  3. In TLS 1.2, `CurveID` and the cipher-suite outcome are not final at that point (verdict, RED-13). The "grade only cert/version reasons" split would be a new rubric.
- **The principled line between RED-20 and SEC-27** (the judge should record it so the two rulings do not look inconsistent): in SEC-27 the abort is **caused by our client because of the observed weakness itself**. It is deterministic, not operator-chosen, and a retry can never change it. In RED-20 the abort is **chosen by the server** after we saw the facts. The first is graded now (must-fix); the second is deferred.

---

## Part B: what everyone missed

### [LOW] The proposed RSA<1024 fixes, as written, restore the letter but not the detection, and two of three placements leave an escape
- ID: DA-tls-checker-14
- Severity: LOW (as a finding about the fix specification. It decides whether the MEDIUM above is actually closed.)
- Location: `packages/shared/src/tls-grade.ts:72-79`, `packages/shared/src/tls-check.ts:272` (`GRADED_ERRORS`), `workers/tls/internal/checker/checker.go:261-280` (`classifyHandshake` order); go1.27.5 `crypto/tls/handshake_client.go:757-795`
- Evidence:
  - `gradeTls` with `observation === undefined` and a graded error returns `{ grade: "F", gradeReasons: ["handshake_failed"], findings: [] }`. SEC/TE fix (a) "add a new graded code to `isGradedError`" therefore yields F with reason `handshake_failed` and **no** `tls.cert.weak-key` finding. The detection rule still never fires for <1024. Only the letter comes back.
  - Placement: in TLS 1.2 RSA key transport, `getClientCertificate` runs at :763 (sets `clientCertRequested`) before `generateClientKeyExchange` at :795, which is where `crypto/rsa: 768-bit keys are insecure` is raised. With the new rule after rule 3 (RED) or after rule 4 (SEC), a server with optional client auth and a 768-bit RSA-kex certificate still gets the ungraded `client_cert_required`.
- Impact: the round-4 fix could pass its own new test (the letter is F) while leaving the reports, the CBOM and the fixture rule empty, and leaving an mTLS escape.
- Reproduce: read the code above. For the placement, extend TE's `rsa768-tls12-rsa-kex` case with `ClientAuth: tls.RequestClientCert` on the server. Expected today: `client_cert_required`.
- Fix: as specified in cluster 1 above:
  - rule directly after rule 2;
  - `gradeTls` maps `cert_key_too_small` to `gradeReasons:["weak_key"]` plus a `tls.cert.weak-key` finding (evidence `publicKeyAlgorithm=RSA keySizeBits<1024`, no `keySizeBits` field);
  - a fixture golden and a Go golden;
  - add the RSA-kex + RequestClientCert case to the Go test.
- Confidence: high (grader); medium-high (placement: from source order, not executed)

### [LOW] `not_tls` copy is now false for rule 1: a TLS server with an oversized chain is told it "did not answer with TLS"
- ID: DA-tls-checker-15
- Severity: LOW
- Location: `apps/web/src/lib/check-copy.ts:40` (`not_tls: "The server on port 443 did not answer with TLS."`); `checker.go:275-276` (rule 1); `observe_test.go:251-268`
- Evidence:
  - Fix 2e narrowed the `not_tls` copy to the meaning of rule 5. Rule 1 still returns `ErrNotTLS` for (i) our 256 KiB read cap being exceeded and (ii) crypto/tls refusing an oversized certificate message (PCR-16).
  - Both existing tests use a **real crypto/tls server** (`startTLS(...)`): `oversized chain hits read cap` and `oversized chain from server`. Both assert `ErrNotTLS`, so the product tells that server's owner "did not answer with TLS" while it did.
  - This is the DA-9 class (letter defensible, text false), created by the round-3 copy change. Nobody re-read rule 1 against the new text.
- Impact: rare in practice (a chain over 256 KiB), but it publishes a false statement about a named domain. The owner cannot find the cause.
- Reproduce: `go test ./internal/checker -run 'TestErrorCases/oversized'` passes, asserting `not_tls` for a TLS server; then read `ERRORS.not_tls`.
- Fix (one string + one test, together with TE-r3-2): `not_tls` = "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS client accepts (over 256 KiB)." A separate graded code would be more precise but is more surface than the last round needs. Pin the text in `check-copy.test.ts`.
- Confidence: high

### [LOW] Both proposed fixes for SEC-30/RED-18 break the gate or make it vacuous in this workflow
- ID: DA-tls-checker-16
- Severity: LOW
- Location: `scripts/dod-committable.sh:42-53`; RED-18 Fix 1-2, SEC-30 Fix
- Evidence: on this tree `git diff --quiet` gives exit **1** and `git diff --cached --quiet` gives exit **0**, because the workflow forbids staging, so all 28 modified tracked files are unstaged.
  - "Fail unless `git diff --quiet`" therefore fails permanently.
  - `git checkout-index -a --prefix=$copy/` copies the index, which equals HEAD. The gate would build the pre-feature versions of every modified tracked file (e.g. `checker.go`) and pass without testing the change.
- Impact: whichever fix is adopted verbatim either blocks `npm run dod` for the builder or silently removes most of the gate's value.
- Reproduce: run the two `git diff` commands at the repo root.
- Fix: `git diff --cached --quiet || git diff --quiet || die "..."`, i.e. fail only on partial staging. Also reword the header. Round-4 checks: the real repo exits 0, and RED P1 exits non-zero.
- Confidence: high

### [INFO] The `tls.cert.weak-key` fixtures prove the grader, not the detector: the ECDSA-224 positive cannot occur end to end
- ID: DA-tls-checker-17
- Severity: INFO
- Location: `fixtures/tls.cert.weak-key/positive/ecdsa-224.json`, `golden.json`; TE `TestR3_OpenSSLUnusualLeafKeys`
- Evidence:
  - TE's own control: a real OpenSSL server with an EC P-224 leaf gives `no_common_params` (F, reason `handshake_failed`, copy "refused every ... offered", no finding). Our client offers no P-224, so the server refuses before the certificate.
  - The golden nevertheless shows a `tls.cert.weak-key` finding with `keySizeBits: 224`, built from a synthetic observation the worker can never produce.
  - After the SEC-27 fix, the rule fires end to end only for RSA 1024-2047 and (via the new code) RSA <1024.
- Impact: CLAUDE.md's "every detection rule has a positive fixture and a golden" is met on paper, but one positive is unreachable. A CISO reading the rule list would assume P-224 certificates are reported as weak keys. They are reported as "handshake failed".
- Reproduce: `run-go.sh -run TestR3_OpenSSLUnusualLeafKeys` (ec-P-224 case).
- Fix (defer): add a line to `fixtures/tls.cert.weak-key/README.md` saying the ECDSA <256 positive is grader-level only, and why. Fold the copy aspect into D-25.
- Confidence: high

### [LOW] `handshake_aborted` promises "please try again later" for outcomes that are deterministic
- ID: DA-tls-checker-18
- Severity: LOW
- Location: `apps/web/src/lib/check-copy.ts:47-48`
- Evidence: the known members of rule 8 are mostly deterministic: negative-serial leaf, ML-DSA leaf on a TLS 1.2-only server, RSA > 8192, unsupported version 0x7f1c, alerts 22/42/47/49/50/80/90/112/116, and alert after certificate (RED-20). Retrying gives the same result every time. Today the same holds for RSA <1024 until SEC-27 is fixed.
- Impact: a CISO is told the problem is transient and retries or waits, instead of asking the vendor. This is the misleading-UX class, not a false grade.
- Fix (optional; same file and test file as DA-15, so it costs one string): "...No grade was given. If this happens again, the server's TLS setup is likely incompatible with standard clients." Check it against the SEC-scaffold-r2-1 banned-word test (PCR 17).
- Confidence: high

---

## Proposed must-fix set for round 4 (last round; each item has a mechanical check)

| # | Item | Change | Round-4 verification |
| --- | --- | --- | --- |
| 1 | **SEC-27** (= TE-r3-1, RED-17) MEDIUM + DA-14 | `VerifyConnection` records `leafRSABits` (0 if not RSA). New rule **after rule 2, before rule 3**: `certSeen && leafRSABits > 0 && leafRSABits < 1024` gives the new **graded** code `cert_key_too_small`. Add it to Go `ErrorCode`/`allErrorCodes`, `TlsErrorCodeSchema`, `GRADED_ERRORS`, UI `ERRORS`. `gradeTls` maps it to `gradeReasons:["weak_key"]` plus a `tls.cert.weak-key` finding (evidence `publicKeyAlgorithm=RSA keySizeBits<1024`). Fixture positive and golden, Go golden, `openssl-crosscheck.sh` RSA-768 case. No GODEBUG. | TE `TestR3_SubRSA1024*` and `TestR3_OpenSSLUnusualLeafKeys` (rsa768) pass. RED `TestRT3_SubKiloBitRSALeafEscapesF` passes. New RSA-kex + RequestClientCert case gives the graded result. Mutation: moving the rule below rule 3 fails a test. One handshake per check. |
| 2 | **TE-r3-2 + DA-15** (PCR-16 narrowed, honest rule-1 copy) | `isOversizedHandshakeMessage` matches only the 262144 limit. Other oversized messages go to rule 8. Widen the `ERRORS.not_tls` text to cover the oversized case. | TE `TestR3_LargeCertificateRequestIsNotGradedNotTLS` gives `handshake_aborted`. `oversized chain from server` still gives `not_tls`. Copy test pins the text. |
| 3 | **RED-18** (= SEC-30) + DA-16 | `git diff --cached --quiet \|\| git diff --quiet \|\| die ...` before step 3. Fix the header claim. (Optional, same edit: `--` for SEC-28.) | RED `run-dod-committable-poc.sh` P1 exits non-zero. `npm run dod` on the real repo exits 0. |
| 4 | Docs | Plan §3 code table (new code, rule order), PCR-16 ratified in the narrowed form, ADR 0002 §2.7 rule list, CHANGELOG. Record in docs/decisions the SEC-27 vs RED-20 distinction and the rejection of `rsa1024min=0`. | Reviewer read-through. |

Optional, only if free (same files are touched anyway): DA-18 copy (item 2's file), SEC-28 `--` (item 3's file).

## Proposed deferrals (new D-items)

| Finding | Severity | Defer as |
| --- | --- | --- |
| RED-20 | INFO | Partial observation after `certSeen` (cert + version reasons only); needs a schema/grader/UI design. |
| TE-r3-3 | LOW | Widen `dod:committable` to lint, `go build -tags qr_e2e ./cmd/tlse2e`, the existence of scripts named in package.json/CI; or an ignored-files allowlist. |
| TE-r3-4 | INFO | Cancelled-parent-context test for rule 2. |
| TE-r3-5 | INFO | Into D-21 (schema cross-field refinements). |
| TE-r3-7, DA-17 | INFO | Into D-25 (copy hint), plus a fixture README note. |
| SEC-28 / RED-21 | INFO | `--` and the symlinked-parent refusal, unless done with item 3. |
| RED-19 | INFO | Into D-11: pinned gitleaks config outside the scanned tree, CODEOWNERS. |
| SEC-29 | INFO | Process: `<repo>`-relative paths in reports, sanitised transcripts; decide before the repo goes public. History already contains the path. No grep gate. |
| DA-18 | LOW | If not done as optional above. |
| TE-r3-6 | INFO | No action. |

## Counts (new this round)

CRITICAL 0, HIGH 0, MEDIUM 0, LOW 4 (DA-14, DA-15, DA-16, DA-18), INFO 1 (DA-17).
Re-rated: TE-r3-1/SEC-27/RED-17 settled at **MEDIUM**. TE-r3-2 impact INFO, but must-fix for the PCR-16 ruling.
TE-r3-4 LOW -> INFO. SEC-30 INFO + RED-18 LOW merged at LOW. SEC-28 + RED-21 merged at INFO.
No HIGH or CRITICAL is open if the must-fix set lands.
