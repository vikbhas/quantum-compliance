# Decisions: tls-checker (judge rulings for human audit)

Source: `.reviews/tls-checker/round-1/verdict.md` (judge, 2026-12-14). CLAUDE.md DoD 5 requires that
every finding ruled a false positive, and every HIGH/CRITICAL finding that was not accepted at its
original severity, is recorded here with the reason.

## False positives

### semgrep `go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key` (2 suppressions)
- Location: `workers/tls/internal/checker/helpers_test.go:58` (RSA-1024) and `:60` (RSA-2048) (line refs updated in round 2; were :56/:58).
- Ruling: FALSE POSITIVE, suppressions accepted.
- Why:
  - The file is `_test.go`, so it is never compiled into a binary.
  - The keys are generated in memory at test time as detection *inputs* for `tls.cert.weak-key` and
    `tls.cert.quantum-vulnerable-key` ("we DETECT crypto"). Nothing is committed.
  - Each suppression names the exact rule ID, not a blanket `nosemgrep`.
  - The security-auditor ran `--disable-nosem` and showed both lines fire (the rule's threshold is above 2048).
- Condition: this rule may never be suppressed in a non-test file. Any such suppression reopens this ruling.

### SEC-tls-checker-10: `InsecureSkipVerify: true` in `workers/tls/internal/checker/checker.go`
- Ruling: the flag itself is acceptable. The auditor's "no impact" conclusion is REJECTED for nil or
  system roots.
- Why acceptable: the config is per call and not shared, has no session cache, and `VerifyConnection`
  always runs `Verify` and `VerifyHostname` and records the outcome. No application data is ever sent
  on the connection.
- Why "no impact" is wrong (DA-tls-checker-1): with `Roots: nil` or `x509.SystemCertPool()`, darwin (and
  Windows) delegate to the platform verifier. That verifier fetches the AIA URL from the attacker's
  certificate over HTTP, outside netguard. The judge reproduced this on go1.27.5 darwin/arm64, and a
  pool built with `x509.NewCertPool()` made 0 fetches.
- Condition: this ruling holds only once round-1 fix 1 lands (explicit root pool, never nil or system
  roots, regression test with a loopback AIA listener). It must be revisited if the checker ever sends
  bytes after the handshake.

## HIGH findings re-rated below HIGH (not rejected; all are fixed in round 2)

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| TE-tls-checker-1 | HIGH | MEDIUM | The letter grade (F) is correct for these servers. The defects are a false "not TLS" message and missing findings, not a falsely safe grade. |
| TE-tls-checker-2 | HIGH | LOW | No browser can reach a server that offers only pure ML-KEM-1024. A server that also offers a hybrid already negotiates it and gets A. EU guidance (BSI, ANSSI) prefers hybrids. |
| RED-tls-checker-1 | HIGH | MEDIUM (merged into SEC-tls-checker-1) | Availability of an anonymous free tool only. No data exposure and no deployment yet. Must still be fixed before SHIP. |

DA-tls-checker-1 was raised from MEDIUM to HIGH. Nothing restricts the worker or the CLI to Linux, and
the fetch bypasses the feature's central SSRF control.

## Rubric and rule decisions

- **Widening the client cipher list (TE-1) is allowed.** `tls.InsecureCipherSuites()` is standard-library
  configuration, not a primitive. It is still one ClientHello on one connection, with no enumeration and
  no data sent. RC4 is excluded.
  - Side effect: a server that enforces its own order and prefers RSA key transport is graded on that
    choice. This is a true statement about the server and is documented in ADR 0002.
- **TE-9:** TLS <= 1.2 without (EC)DHE (`kexGroup: none`) gets the new reason `no_forward_secrecy`, cap E.
- **TE-2:** pure ML-KEM-1024 counts as a post-quantum key exchange (grade A row).
- **DA-4:** the A-F letter grades the one negotiated connection, not the server's whole configuration.
  The UI must say so, and Reports must not reuse it as a configuration grade.

## Deferred (real, LOW/INFO, tracked here)

| # | ID | Target | What must happen |
| --- | --- | --- | --- |
| D-1 | SEC-tls-checker-3 / RED-tls-checker-3 | tls-checker follow-up, before public launch | Add a per-resolved-address cap (IPv4 /32, IPv6 /64, about 12/hour) in the worker or consumer, so wildcard DNS names cannot bypass the per-target cap. |
| D-3 | DA-tls-checker-3 | tls-checker follow-up | When `Verify` fails with `UnknownAuthorityError`, retry offline with a pinned CCADB intermediate bundle (data, never an AIA fetch). Add reason `cert_chain_incomplete` (cap B or C) and a golden case. |
| D-4 | TE-tls-checker-6 | tls-checker follow-up | Add a `qr_e2e` resolver mode that answers a private address *through* netguard (no permit seam), and an e2e test that expects `no_public_address`. |
| D-5 | TE-tls-checker-13 | tls-checker follow-up | For each rule, add a positive case produced by a real Go handshake golden and run it through `gradeTls`. Label grader-only fixtures (RC4, ECDSA-224) as unreachable by the pipeline. |
| D-6 | RED-tls-checker-6 | deploy | Optionally accept `X-Forwarded-For` only with a proxy-set shared-secret header. |
| D-7 | TE-tls-checker-14 | ui | Use exponential polling backoff instead of a fixed 20 x 1 s. |
| D-8 | SEC-tls-checker-8 | deploy / GDPR | Record the DNS resolver (default Quad9, CH) as a processor in the record of processing, or default to an EU or in-region resolver. |
| D-9 | SEC-tls-checker-9 | deploy | Set the 14-day log-sink retention in IaC. |
| D-10 | SEC-tls-checker-12 | release pipeline | Run `check-no-e2e.sh` against the exact shipped binary, and assert that `go version -m` shows no `qr_e2e` tag. |
| D-11 | SEC-tls-checker-14 | ci-maintenance | Pin `redis:7.4-alpine` by digest (with SEC-scaffold-8). |
| D-12 | RED-tls-checker-7 | worker | Bound the wait for a worker slot (for example 1 s, then 503 busy). |
| D-13 | Plan change request 4 | web | Bundle the consumer and remove `tsx` from runtime dependencies. |

---

# Round 2 (judge, 2026-12-15)

Source: `.reviews/tls-checker/round-2/verdict.md`. Decision: FIX-AND-REREVIEW. No HIGH or CRITICAL finding was raised
or rejected in round 2.

## Rejected / false positive (round 2)

### RED-tls-checker-13: proposed code fix ("grade the TLS 1.2 facts seen in VerifyConnection")
- Ruling: the code fix is REJECTED. The finding stays as INFO, and its copy fix is ACCEPTED.
- Why: in go1.27.5, `crypto/tls/handshake_client.go:720` (`verifyServerCertificate`, which calls
  `VerifyConnection` at :1245) runs before `processServerKeyExchange` (:740), and only that sets `c.curveID` (:746).
  At `VerifyConnection` the key-exchange group is therefore unknown (`CurveID == 0`). Grading that partial observation
  would report `kexGroup: unknown` (B cap), which is better than reality for a typical ECDHE server.
  The operator who requires a client certificate controls the outcome anyway (see RED-14).

## Severity re-ratings (MEDIUM to LOW, recorded for audit)

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| RED-tls-checker-9 (+SEC-16) | MEDIUM | LOW, deferred as D-14 | Availability of an undeployed free tool only. No data exposure, and outbound load is bounded by concurrency 8. Per-identity buckets of any size cannot close the class (IPv4 residential proxies give the same result). RED's own /48 bucket would not stay below the drain rate. The remedy is queue fairness, which needs design. Pre-launch gate. |
| RED-tls-checker-10 | MEDIUM | LOW, docs now + D-15 | With a correctly appending proxy, clients cannot force the unidentified path (SEC verified this). It is reachable only through the explicit `QR_ALLOW_NO_PROXY=1` opt-in or an `ip:port` proxy (SEC-17, fixed in round 3). Under the opt-in, one shared bucket is the definition of the mode. |

## Process ruling

- DA-10 proposed "commit, then run the Go DoD from a clean worktree of HEAD". The workflow commits only after SHIP, so
  this was replaced by a non-committing equivalent: `scripts/dod-committable.sh` builds and tests from a temp copy of
  `git ls-files -co --exclude-standard` and fails if `git check-ignore` matches the root bundle (round-2 fix 1).

## Deferred (round 2; real, LOW/INFO)

| # | ID | Target | What must happen |
| --- | --- | --- | --- |
| D-9 (extended) | SEC-tls-checker-20 | deploy / GDPR, before public launch | Besides the 14-day sink retention, use a truly random per-day log-only key (for example in Redis with a 48 h TTL), so `client` pseudonyms cannot be reversed with `RATE_LIMIT_HMAC_KEY`. |
| D-11 (extended) | SEC-tls-checker-22 | ci-maintenance | Also pin `golang:1.27.5-trixie` (openssl-crosscheck job) by digest. |
| D-14 | RED-tls-checker-9 / SEC-tls-checker-16 | tls-checker follow-up, **pre-launch gate with D-1 and D-9** | Queue fairness: aggregate IPv6 buckets (/56, /48) and a per-identity share of `MAX_QUEUE_DEPTH`, with thresholds that work for enterprises and universities behind one /48. Test first: 600 requests from one /48 must not fill the queue. |
| D-15 | RED-tls-checker-10 (remainder) / DA-tls-checker-13 | web | Count only job-creating requests against the unidentified ceiling, replace the UTC-day key with a rolling window, and reject `QR_ALLOW_NO_PROXY` when `NODE_ENV=production` (keep it for preview/local). |
| D-16 | SEC-tls-checker-18 / TE-tls-checker-r2-7 | Scanner feature (second x509 verifier) | Static guard over non-test Go: no `SystemCertPool`, `SetFallbackRoots`, or `x509.VerifyOptions` without `Roots`. Optionally a macOS CI job for `TestDA1_*`. |
| D-17 | SEC-tls-checker-19 / DA-tls-checker-11 | tls-checker follow-up, before public launch | Derive the bundle from Mozilla `certdata.txt`/CCADB at a pinned revision. Record per-root distrust-after dates and apply them after `Verify` as a policy check (not a primitive). Verify the source and add a staleness test (more than 120 days fails). |
| D-18 | SEC-tls-checker-21 / TE-tls-checker-r2-5 | web | Claim-race dead checkId: compare-and-delete `releaseHost`, store a short-lived failed result before releasing, or retry 404 briefly in the UI. |
| D-19 | SEC-tls-checker-23 (+RED-15 README note) | deploy | Document the TLS terminator in front of the worker, or add `ListenAndServeTLS`. Note that some OS bundles fail Go's strict parser for `TLS_WORKER_CA_BUNDLE`. |
| D-20 | SEC-tls-checker-25 | deploy | Operators on NAT64 networks must add their network-specific prefix to `TLS_WORKER_DENY_CIDRS` (README + ADR §2). |
| D-21 | TE-tls-checker-r2-4 | shared | More `TlsObservationSchema` refinements: `TLS_RSA_*` iff `kexGroup none`, AEAD/SHA-2 suites require TLS 1.2, and `kexGroupId` matches the group. |
| D-22 | TE-tls-checker-r2-6 | e2e | A positive control: a valid submission produces exactly one `added` event. |
| D-23 | TE-tls-checker-r2-8 | worker | `client_cert_required` only when a certificate-related failure follows the request. |
| D-24 | TE-tls-checker-r2-10 | e2e | An e2e fixture for an ungraded failure outcome ("No grade" rendered). |
| D-25 | DA-tls-checker-12 | ui | Copy hint: like browsers, this check does not support Brainpool curves or SHA-1 handshake signatures. |

---

# Round 3 (judge, 2026-12-17)

Source: `.reviews/tls-checker/round-3/verdict.md`. Decision: FIX-AND-REREVIEW (round 4 is the last fix round).
No finding was rejected as a false positive in round 3. No HIGH or CRITICAL finding was rejected. One HIGH was
re-rated (below).

## HIGH finding re-rated below HIGH (not rejected; fixed in round 4)

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| TE-tls-checker-r3-1 (merged into SEC-tls-checker-27, with RED-tls-checker-17) | HIGH | MEDIUM | Real, reproduced regression: an observed RSA leaf < 1024 bits gets the ungraded `handshake_aborted` instead of F `weak_key`. It is a detection false negative, so it is above LOW. It is not HIGH: no false *safe* grade is shown, no third party can exploit it, and every browser also refuses these servers. Precedent: DA-tls-checker-9 (a false F) was MEDIUM. Must be fixed in round 4 (fix 1). RED-17 was raised from LOW to MEDIUM by the same merge. |

## Rejected fix option

### `//go:debug rsa1024min=0` as the fix for SEC-tls-checker-27 (TE-r3-1 option b)
- Ruling: REJECTED. Option (a) is accepted instead: record the leaf RSA size in `VerifyConnection`, then a new graded code
  `cert_key_too_small`, placed after rule 2 and before rule 3, which the grader maps to `weak_key` plus a `tls.cert.weak-key` finding.
- Why (verified on go1.27.5):
  - `crypto/rsa.checkKeySize` reads a process-wide GODEBUG.
  - `checkPublicKeySize` is also on the `VerifyPKCS1v15`/PSS paths used by x509 chain verification, so the switch would
    silently widen what `chainValid` accepts for the whole worker.
  - It does not cover RSA-512 on TLS 1.3 (PSS with salt = hash length needs a modulus of at least 66 bytes).
  - It makes our client encrypt a premaster secret under a broken key.
  - It would have to be set in three `main` packages and in the tests.
  - It is configuration, not a primitive, but it weakens a stdlib safety default without need.

## Plan change requests 15-19
- PCR 15, 17, 18, 19: ratified. PCR 19 holds only while no committable path matches `node_modules`, `coverage/` or `*.tsbuildinfo`.
- PCR 16: ratified only in narrowed form. Only Go's certificate-message limit (262144 bytes, equal to `DefaultMaxReadBytes`)
  is the cert-chain-bomb outcome (`not_tls`, F). Go's 65536-byte limit on other messages is a client limit, not a server
  fact, so those messages fall to `handshake_aborted` (TE-tls-checker-r3-2).

## Consistency ruling: SEC-tls-checker-27 graded now, RED-tls-checker-20 deferred
- SEC-27: the abort is caused deterministically by **our client because of the observed weakness itself**. A retry can never
  change it, so the observed fact is graded.
- RED-20: the abort is **chosen by the server** after the certificate. The operator can always substitute another refusal
  (RED-14), and grading partial TLS 1.2 facts needs a new response shape and rubric. Deferred as D-26.

## Process ruling (gate condition)
- RED-18 / SEC-30: `dod:committable` must fail only on partial staging: `git diff --cached --quiet || git diff --quiet`.
- "Fail unless `git diff --quiet`" is rejected: it fails permanently in a workflow where nothing is staged before SHIP.
- `git checkout-index` is rejected: with nothing staged it builds HEAD, the tree without the feature (DA-tls-checker-16, verified).

## SEC-tls-checker-29 framing
- The local home path in committable review outputs is process hygiene, not a product GDPR exposure.
- CLAUDE.md's minimal-personal-data rule governs the product's data subjects.
- The path is already in HEAD (`.reviews/scaffold/round-{1,2}/verdict.md`).
- A `/Users/` grep gate is rejected, because it would match its own reports.
- Deferred as D-30.

## Deferred (round 3; real, LOW/INFO)

| # | ID | Target | What must happen |
| --- | --- | --- | --- |
| D-5 (extended) | DA-tls-checker-17 | shared / fixtures | `fixtures/tls.cert.weak-key/README.md`: the ECDSA-224 positive is grader-only. A real P-224 server gives `no_common_params`, because our client offers no P-224. |
| D-11 (extended) | RED-tls-checker-19 | ci-maintenance | Pass gitleaks a `--config` from outside the scanned tree (or a committed `.gitleaks.toml` extending defaults with no path allowlist), protected by CODEOWNERS. Fail if `.gitleaks.toml`/`.gitleaksignore` changes without a decisions entry. |
| D-21 (extended) | TE-tls-checker-r3-5 | shared | `TlsCheckResponseSchema`: `error` excludes `tls`, and `status: "failed"` requires `error`. A failed result may carry findings (`cert_key_too_small`). |
| D-25 (extended) | TE-tls-checker-r3-7, RED-tls-checker-17 (RSA-512 on TLS 1.3 via OpenSSL gives `no_common_params`) | ui | Copy hint: the server offers only algorithms that standard clients do not support (Ed448, P-224, DHE-only, CCM-only, Brainpool, SHA-1 sigalgs, RSA-512 on TLS 1.3). |
| D-26 | RED-tls-checker-20 | tls-checker follow-up | Design: when `certSeen` and the server aborts afterwards, return the cert- and version-derived facts with an explicit "handshake incomplete" marker. Grade only those reasons, never key-exchange ones (TLS 1.2 `CurveID` is 0 at that point). Also consider emitting `tls.cert.quantum-vulnerable-key` alongside `cert_key_too_small`. |
| D-27 | TE-tls-checker-r3-3 | ci / scripts | Widen `dod:committable`: `npm run lint` and `go build -tags qr_e2e ./cmd/tlse2e` in the copy, and a check that every script named in `package.json`/CI exists. Or fail on `git ls-files -oi --exclude-standard` outside an allowlist. |
| D-28 | TE-tls-checker-r3-4 | worker | Test: cancel the parent context while a raw server has sent valid TLS bytes and stalls, then assert `timeout` (or decide `internal`). This kills the `ctx.Err()` survivor. |
| D-29 | SEC-tls-checker-28 / RED-tls-checker-21 | scripts | `--` on `mkdir`/`dirname`/`cp`. Refuse when a copy parent is a symlink. Header note: the script executes the tree's code; never run it on an untrusted branch outside a sandbox. |
| D-30 | SEC-tls-checker-29 | process, before the repo is made public | Repo-relative paths in review reports. Sanitise captured transcripts (`$HOME` to `~`). Decide whether raw `*-output.txt` transcripts are committed. |
| D-31 | DA-tls-checker-18 | ui | `handshake_aborted` copy: do not promise that a retry helps (for example "If this happens again, the server's TLS setup is likely incompatible with standard clients"). Must pass the banned-word grep test. |

## Round 4 (final round; judge, 2026-12-17)

Source: `.reviews/tls-checker/round-4/verdict.md`. Decision: SHIP.

### HIGH/CRITICAL findings rejected or re-rated
- None. No reviewer raised a HIGH or CRITICAL in round 4, and no finding was ruled a false positive.

### Judge correction to a review artefact (DA-tls-checker-19, MEDIUM, ACCEPTED and fixed)
- `.reviews/tls-checker/round-4/security-auditor.md` (SEC-tls-checker-31 evidence, lines 128 and 131) contained an
  AWS-access-key-shaped literal: the AWS documentation example key with its last character changed, which took it
  outside the scanners' allowlist. It is not a real credential. It made `npm run semgrep` exit 1 and gave 2 gitleaks
  hits in `dod:committable` step 6.
- The judge replaced only those two literals with `v=<AWS-KEY-SHAPED-TEST-VALUE>` and added a one-line redaction note
  in that file. No application code was changed. The full `npm run dod` was then re-run and exited 0.
- Process rule (D-33): reviewer evidence never contains a literal credential-shaped string. Generate it at run time
  (as the red-team PoC scripts do) or write a placeholder.

### Severity disputes
- RED-tls-checker-25 / TE-tls-checker-r4-1 (LOW) vs SEC-tls-checker-31 / DA (INFO): ruled LOW. It re-opens the
  RED-18 outcome (gate scans the working tree, commit records the index), and with a clean filter the header's
  `git add -A` claim is false. It is deferred because each path needs a deliberate local git setting (index flag,
  `.git/config` filter, sparse checkout), and CI `gitleaks git --exit-code 1` with `fetch-depth: 0` scans the pushed commit.
- RED-tls-checker-23 fix (move rule 2a above rule 2) vs DA (keep the order): the reorder is not done. It is semantically
  sound, but it adds no protection while RED-22 (TLS 1.2, where no fact is ever recorded) stays open. It is recorded under D-26.

### Deferred (round 4; real, LOW/INFO)

| # | ID | Target | What must happen |
| --- | --- | --- | --- |
| D-26 (extended) | RED-tls-checker-22, RED-tls-checker-23, RED-tls-checker-24, DA-tls-checker-20 | tls-checker follow-up | TLS 1.2: crypto/tls reads the message after Certificate before `VerifyConnection`, so an alert/FIN/stall right after Certificate yields no recorded fact (go1.27.5 `handshake_client.go:690` vs `:720`). Document this next to rule 2a and rule 6 ("before `VerifyConnection` ran", not "before the certificate") in `checker.go`, the plan and ADR 0002. Decide on moving rule 2a above rule 2 (TLS 1.3 stall) only together with a TLS 1.2 answer. Unsupported key types (RSA-PSS SPKI, DSA) refused before `VerifyConnection`: honest ungraded reason, never parse them ourselves. |
| D-25 (extended) | TE-tls-checker-r4-4, RED-tls-checker-24 (honest-server case) | ui | Add RSA-PSS-only certificates to the "offers only algorithms standard clients do not support" copy hint. |
| D-29 (extended) | RED-tls-checker-25, TE-tls-checker-r4-1, SEC-tls-checker-31, DA sparse-checkout note, SEC-tls-checker-32 | scripts | In `dod-committable.sh` step 2b, fail if `git ls-files -v` shows any lowercase tag or `S` (assume-unchanged/skip-worktree), and if `git check-attr filter` reports a filter on a committable path; and/or add `gitleaks git --staged`. Fix the step-3 comment about deleted tracked files (false under sparse checkout). Correct the header claim. Tests first in `dod-committable.test.ts` (RED Q1-Q3). In that test, pass `SCRIPT` through `env` instead of interpolating it into `bash -c` (SEC-32). |
| D-31 (extended) | TE-tls-checker-r4-3 | ui | RSA leaf above 8192 bits gets ungraded `handshake_aborted`; covered by the D-31 copy change (no retry promise). |
| D-32 | TE-tls-checker-r4-2 | worker tests | The judge verified that mutant M9 (`leafRSABits` takes the smallest RSA key in the whole chain) survives both `go test ./internal/checker/` and `-tags integration`. Add `{rsa2048 leaf, rsa512 intermediate} -> 2048` to `TestSEC27_LeafRSABits`, and port TE's `TestTE4_SmallIntermediateWithFailingHandshakeIsNotCertKeyTooSmall` and `TestTE4_UntrustedSubKiloBitLeafInProcess` (kills M12 without `-tags integration`). The current code is correct. |
| D-33 | DA-tls-checker-19 (process part) | process | Reviewer prompts: no credential-shaped literals in evidence. The judge runs the final `npm run dod` after all review artefacts are written. |

No action: TE-tls-checker-r4-5 (round-3 PoC helpers predate the ruled `cert_key_too_small` code; the judge verified
on intent, see the verdict).

## Closed by checker-ui (builder, 2026-12-17; the checker-ui review ended with SHIP in round 3)

| # | How it was closed |
| --- | --- |
| D-7 | `apps/web/src/lib/poll-schedule.ts`: result polling backs off 0.5, 1, 2, 4 s (cap 4 s) for 30 s in total (10 requests at most: the initial request + 9 scheduled polls, instead of 20). Unit test; the PQ e2e counts the polls (<= 9 before a fast result), and the non-vacuous e2e `landing.spec.ts` "D-7 non-vacuous" holds a check in `running` and asserts exactly 10 requests with growing gaps (checker-ui round 2, TE-checker-ui-8). |
| D-18 (UI side) | `check-result.tsx` retries a 404 three times, 1 s apart (3 s), before "not found". Unit test of the schedule + e2e `landing.spec.ts` (4 requests, >= 2.5 s). The server-side options (compare-and-delete `releaseHost`, short-lived failed result) remain open under D-18. |
| D-24 | e2e `landing.spec.ts`: a failed, ungraded result renders "No grade" (`NO_GRADE`, `data-testid="no-grade"`) and offers no share link or PDF. The result is seeded into the e2e Redis (checker-ui plan change request 5). |
| D-25 (incl. extensions) | `COMPAT_HINT` in `check-copy.ts`, shown for `no_common_params` and `handshake_aborted`: Brainpool curves, SHA-1 handshake signatures, Ed448 or P-224 certificates, DHE-only or CCM-only suites, RSA-512 on TLS 1.3, RSA-PSS-only certificates. |
| D-31 (incl. extension) | `handshake_aborted` copy no longer promises a retry: "No grade was given. If this happens again, the server's TLS setup is likely incompatible with standard clients." A test asserts that no deterministic-failure copy contains "try again" or "retry"; the process-grep test still passes. |
