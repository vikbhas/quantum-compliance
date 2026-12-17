# tls-checker round 2: devil's advocate

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. No application code was modified.
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-1 `verdict.md`, round-2 `build-log.md`, `test-engineer.md` (+ `adversarial/`),
`security-auditor.md`, `red-team.md` (+ `red-team-poc/`).

My own PoC lives in `.reviews/tls-checker/round-2/devils-advocate-poc/`:
- `run-da-poc.sh` + `checker_da2_test.go`: loopback `openssl s_server` (OpenSSL 4.1.1) instances, checked by the
  real `checker.Check` through `go test -overlay`. Nothing is copied into `workers/`. A failing test means a
  false F was reproduced.
- `da-poc-output.txt`: the captured output.

## What I re-ran myself

| Check | Result |
| --- | --- |
| SEC-15, clean copy | I copied only what git would commit (`git ls-files -co --exclude-standard`, without `.reviews/`) into the scratchpad and symlinked `node_modules`. `go build ./...` and `go vet ./...` fail: `internal/trust/trust.go:26:12: pattern mozilla-roots.pem: no matching files found`. In the same copy, `npm run typecheck`, `npm test` (177 + 240) and `npm run lint` all pass. **Only the Go side is broken, and it is broken completely.** |
| Other ignored inputs | `git status --ignored`: the only ignored file the build needs is `workers/tls/internal/trust/mozilla-roots.pem`. `next-env.d.ts` is ignored too, but typecheck passes without it. |
| SEC-18 / TE-r2-7 | Several goldens (`3des-only`, `tls10`, `p256-hrr`, `rsa-kex-tls12`, `mlkem1024-only` and more) assert `"chainValid": true` against a throwaway test CA. On Linux, `Roots: nil` or `SystemCertPool()` would not trust that CA, so those golden tests fail. The regression **is** caught on Linux CI, just not by the test whose name suggests it. Docker had no golang image and I did not pull one, so this is reasoned from the code, not executed on Linux. |
| RED-13's proposed fix | Standalone Go 1.27.5 program. TLS 1.2 ECDHE server with `RequireAnyClientCert`. At `VerifyConnection`: `version=0303 suite=c02b curveID=0 certs=1`. **The key-exchange group is not known yet**, because ServerKeyExchange comes after Certificate. |
| New: x509 parse strictness | `run-da-poc.sh`: RSA leaf with negative serial gives `not_tls` (F). Brainpool P-256 leaf (TLS 1.2 and 1.3) and a TLS 1.2 server limited to SHA-1 signature algorithms give `no_common_params` (F). |

---

## Part A: the reviewers' findings

### Merge clusters (one canonical row each)

| Canonical | Merged into it | Why |
| --- | --- | --- |
| **DA-tls-checker-9** (new, below) | TE-r2-1 = RED-11, TE-r2-2, TE-r2-3, my negative-serial PoC | All four come from one design choice: `classifyHandshake` falls back to **graded F** for anything it cannot positively identify. One rule change fixes all of them. Fixing them separately would leave the next variant open. |
| SEC-15 | DA-tls-checker-10 (new), SEC-24 | Same root cause: every gate ran against the working tree, never against what would be committed. |
| RED-9 | SEC-16 | Same /48 arithmetic, same fix. |
| SEC-17 | RED-12, TE-r2-11 | `ip:port` in XFF. |
| RED-10 | SEC-26 | The unidentified ceiling is one shared bucket under `QR_ALLOW_NO_PROXY=1`. |
| SEC-21 | TE-r2-5 | Claim-race 404 (build-log note 4). |
| SEC-18 | TE-r2-7 | The DA-1 test only discriminates on darwin/Windows. |
| SEC-19 | DA-tls-checker-11 (new) | Root-bundle provenance and semantics. |

### Per-finding stance

| Finding | Reviewer severity | Stance | Final (proposed) | Must fix this round? |
| --- | --- | --- | --- | --- |
| SEC-15 bundle gitignored | MEDIUM | **AGREE**, reproduced | MEDIUM (blocks DoD 1-2 for the committed state) | **Yes** |
| SEC-16 /48 | LOW | AGREE with SEC over RED | LOW | No, merged into RED-9 |
| SEC-17 `ip:port` | LOW | AGREE | LOW | Cheap; recommended |
| SEC-18 Linux-only DA-1 test | LOW | **SEVERITY-CHANGE → INFO** | INFO | No |
| SEC-19 provenance | LOW | AGREE, and it is understated (see DA-11) | LOW | No, defer |
| SEC-20 pseudonymous `client` in logs | LOW | AGREE | LOW | **Yes, docs only** |
| SEC-21 claim-race 404 | INFO | AGREE | INFO | No |
| SEC-22 image tag | INFO | AGREE | INFO | No (D-11) |
| SEC-23 worker plaintext | INFO | AGREE | INFO | No (README line optional) |
| SEC-24 gitleaks vacuous | INFO | AGREE; merged into DA-10 | INFO | Covered by the SEC-15 fix |
| SEC-25 NAT64 NSP | INFO | AGREE | INFO | No (docs, deploy) |
| SEC-26 no-proxy opt-in | INFO | AGREE; merged into RED-10 | INFO | **Yes, one ADR sentence** |
| RED-9 /48 rotation | MEDIUM | **SEVERITY-CHANGE → LOW**, DEFER | LOW | No (pre-launch gate with D-1) |
| RED-10 junk drains unidentified ceiling | MEDIUM | **SEVERITY-CHANGE → LOW**; the proposed reorder does not fix it | LOW | Docs only |
| RED-11 alert mislabel | MEDIUM | AGREE; merged into DA-9 | MEDIUM | **Yes** (via DA-9) |
| RED-12 `ip:port` | LOW | AGREE; merged into SEC-17 | LOW | Cheap; recommended |
| RED-13 client-cert "laundering" | LOW | **DISPUTE fix + SEVERITY-CHANGE → INFO** | INFO | No (optional copy tweak) |
| RED-14 RST is ungraded | INFO | AGREE, no action | INFO | No |
| RED-15 CA override | INFO | AGREE | INFO | No |
| RED-16 controls held | INFO | AGREE | INFO | No |
| TE-r2-1 alert mislabel | MEDIUM | AGREE; merged into DA-9 | MEDIUM | **Yes** (via DA-9) |
| TE-r2-2 mid-handshake drop gives F | MEDIUM | AGREE; merged into DA-9 | MEDIUM | **Yes** (via DA-9) |
| TE-r2-3 surviving mutant | LOW | AGREE; the test lands with DA-9 | LOW | **Yes** (via DA-9) |
| TE-r2-4 impossible schema combos | LOW | AGREE, DEFER | LOW | No |
| TE-r2-5 claim-race 404 | LOW | **SEVERITY-CHANGE → INFO**; merged into SEC-21 | INFO | No |
| TE-r2-6 no positive control in the SSRF e2e | LOW | **SEVERITY-CHANGE → INFO** | INFO | Cheap; optional |
| TE-r2-7 | INFO | AGREE; merged into SEC-18 | INFO | No |
| TE-r2-8 optional client-cert masks failures | INFO | AGREE | INFO | No |
| TE-r2-9 scope note on failure pages | INFO | AGREE; it is a false sentence a CISO reads | INFO | Cheap; recommended |
| TE-r2-10 no e2e for failure codes | INFO | AGREE | INFO | No |
| TE-r2-11 | INFO | merged into SEC-17 | LOW | see SEC-17 |

### Arguments behind the non-trivial stances

**SEC-15: AGREE, MEDIUM, must fix.** Reproduced: a clean copy of the committable files fails `go build`. The
build log's "all PASS" is true only for this machine. I would not raise it to HIGH. It fails closed: the worker
cannot be built, so it cannot fall back to system roots. But no other item more clearly blocks SHIP, because the
committed state fails DoD 1-2. Both workarounds SEC names (re-pinning from a random Node, or dropping the embed for
the OS store) would undo the round-1 HIGH. The fix is one negation line, `!workers/tls/internal/trust/mozilla-roots.pem`,
plus a guard. See DA-10 for the guard.

**SEC-18 / TE-r2-7: SEVERITY-CHANGE LOW → INFO.** SEC's claim that "a later change that reintroduces nil or system
roots passes every CI job" is wrong for the realistic mutation. The goldens assert `chainValid: true` against a test
CA that is not in any system pool. On Linux, both `Roots: nil` and `SystemCertPool()` make those goldens fail. A
compile-time type (`*trust.Anchors`) also guards `checker.Options`. The real residual risk is a future second
`x509.Verify` caller in another module (the Scanner). That is a guard for the Scanner feature, not a gap in this
one. A one-file source-grep test is nice to have, not a blocker.

**RED-9 / SEC-16 (/48): SEVERITY-CHANGE MEDIUM → LOW, DEFER, but name it a pre-launch gate.**
- The arithmetic is right, and a free HE tunnel-broker /48 really costs nothing.
- But per-identity buckets of any size cannot prevent a global queue fill. Residential-proxy pools give the same
  result over IPv4 for a few euros. Hierarchical /56 and /48 buckets raise the attacker's cost from zero to small.
  They do not close the class.
- The class is "one global 500-slot queue with no fairness". The actual remedy belongs with D-1 (per-target cap)
  and a per-identity share of the queue. Both need design (thresholds, plus universities and enterprises behind one
  /48). Adding them in round 3 of 4 is a regression risk.
- Impact is availability of a free tool that has no deployment yet. No data is exposed, and outbound load stays
  bounded by concurrency 8.
- Record it in docs/decisions as a pre-launch blocker next to D-1 and D-9. Do not fix it this round.

**RED-10 (junk drains the unidentified ceiling): SEVERITY-CHANGE MEDIUM → LOW. The proposed fix does not work.**
- **Not reachable in a correct deployment.** SEC verified that right-to-left XFF selection prevents a client from
  forcing the unidentified path. It is reachable only through:
  - (a) the explicit `QR_ALLOW_NO_PROXY=1` opt-in, which `.env.example` labels "Avoid in real deployments";
  - (b) a proxy that appends `ip:port` (SEC-17, fixed cheaply on its own).
- **Fix step 2 is cosmetic.** Counting only valid, non-deduped requests against the ceiling does not stop the
  attacker in case (a). They send 120 distinct wildcard names a minute instead of `localhost`. That is equally
  free, and it also fills the queue: 120/min is more than the 48-96/min drain rate.
- **Under the opt-in, one shared bucket is the definition of the mode, not a bug.**
- **What is needed now:** the one ADR/README sentence from SEC-26, saying that with `QR_ALLOW_NO_PROXY=1` any
  single client can disable the checker.
- **Defer:** the rolling-window key and the reorder. A reasonable alternative is to forbid the opt-in in
  `NODE_ENV=production` entirely. It exists for local and preview builds.

**SEC-17 / RED-12 / TE-r2-11 (`ip:port`): AGREE LOW; recommend fixing now because it is cheap.**
- Azure Application Gateway v2 does append `IP:port`, and that is a plausible EU deployment.
- Without the fix, that deployment silently recreates the round-1 SEC-1 MEDIUM (one shared bucket for every user).
- The fix is about 5 lines in `clientIp` plus two unit tests, and has no design risk:
  - strip `:port` only when the remainder `isIP` as IPv4;
  - strip `[v6]:port` only for the bracket form.
- "Fail readiness when N% are unidentified" can be deferred.

**RED-11 / TE-r2-1: AGREE MEDIUM, must fix (as part of DA-9).**
- `unrecognized_name(112)` is what nginx `ssl_reject_handshake on` sends for an SNI it does not serve.
- `internal_error(80)` is what OpenSSL sends for transient and config faults.
- Publishing either for 24 h as "refused every protocol version, cipher suite and key exchange" is the same
  false-public-F class the judge fixed as MEDIUM in TE-3.
- Fix-design note against both reviewers' sniffing proposals: do not sniff raw record bytes in `cappedConn`. That
  sees only plaintext pre-ServerHello alerts and misses encrypted TLS 1.3 alerts. The peer alert is already in
  `(*net.OpError).Err`. Its `Error()` string (`"tls: handshake failure"`, `"tls: protocol version not supported"`,
  `"tls: insufficient security level"`) or its uint8 value identifies the description for both cases. Pin the
  mapping with tests on the go1.27.5 toolchain.

**TE-r2-2: AGREE MEDIUM.**
- The existing test `"partial record then close stays not_tls"` pins the defect.
- The judge's fix 2b said `not_tls` stays for "non-TLS bytes". A valid TLS record header followed by a drop is not
  non-TLS bytes, so the builder over-applied the instruction.
- Severity argument: it is rarer than a zero-byte close, but it is the same false-F class. And DA-9 fixes it with no
  extra work.

**RED-13 (client-cert "laundering"): DISPUTE the fix, SEVERITY-CHANGE LOW → INFO.**
- The proposed fix ("record the ConnectionState facts in `VerifyConnection` and grade normally") is unsound.
- I measured it: in TLS 1.2, `VerifyConnection` runs when Certificate arrives, before ServerKeyExchange, so
  `CurveID == 0`.
- Grading that partial observation would yield either `kexGroup: "unknown"` (B cap, a *better* grade than reality
  for an ECDHE-P256 server) or a schema change for "group not observed". Both are worse than the current honest
  "not graded".
- The "attack" needs the server operator, who can always avoid a grade (RED-14). Requiring a client certificate on
  public 443 also breaks every browser, so it is not a stealthy laundering.
- The only true defect is the copy: "could not be observed". Change it to "could not be fully observed" and "it was
  not graded". That is optional and one string.

**TE-r2-5 / SEC-21 (claim-race 404): INFO.** The host cap is practically unreachable: 5-minute dedupe allows 12
jobs an hour and the cap is 12. On the normal path, the window between `claimHost` and `saveResult` is two Redis
round trips, while the loser's browser needs a full HTTP round trip before its first GET. Deferring is honest. The
build log already discloses it.

**TE-r2-6 (no positive control): SEVERITY-CHANGE LOW → INFO.** All five SSRF hosts are rejected by the zod schema in
the web handler (`handlers.ts:101-105`), which returns 400 before any queue call. For the assertion to be vacuous,
someone would have to change the handler to enqueue *and* still return 400. The real e2e gap (nothing reaches
netguard) is already D-4. Adding one valid submission plus an `added` event is cheap, but it does not block.

**SEC-20 (pseudonymous `client` field): AGREE LOW. The docs part must be fixed now.**
- ADR 0002 §5 says logs contain "checkId, host, outcome, duration". That is false.
- CLAUDE.md requires minimal personal data and defined retention. A record of processing that contradicts the code
  is exactly what an auditor flags.
- The ADR fix is two sentences. The per-day random log key can be deferred (with D-9).

**TE-r2-9 (scope note on failure pages): AGREE INFO, cheap; recommended.** A CISO who reads "This check makes one
connection ... and grades only what was negotiated" above "Could not connect to port 443" is being told something
false. It is a one-line condition.

---

## Part B: what everyone missed

### [MEDIUM] `classifyHandshake` falls back to graded F: any handshake failure it cannot positively identify is published as F
- ID: DA-tls-checker-9
- Severity: MEDIUM
- Location: `workers/tls/internal/checker/checker.go:227-248` (cases 5-6 and the final `return ErrNotTLS`); `apps/web/src/lib/check-copy.ts:34,38`; `packages/shared/src/tls-grade.ts:76-78` (`isGradedError` gives F + `handshake_failed`)
- Evidence:
  - The classifier's default branch is `ErrNotTLS`, which is graded F. `no_common_params` (also F) catches *any* remote alert before the certificate.
  - Every failure the reviewers found sits in one of those two buckets: TE-r2-1/RED-11 (alerts 22, 47, 49, 50, 80, 90, 112), TE-r2-2 (drop after a valid server flight or a truncated ServerHello), and TE-r2-3 (no test for the `certSeen` half).
  - A third, unreported variant comes from failures our **own client** raises locally. Go's x509 parser is stricter than browsers, and a leaf it refuses aborts the handshake before `VerifyConnection` runs, so `certSeen` stays false. From `run-da-poc.sh` (`da-poc-output.txt`):
    ```
    rsa-negative-serial      -> dials=1 observation=<nil> error="not_tls"
    --- FAIL: TestDA2_UnparsableButValidLeafIsNotNotTLS/rsa-negative-serial
    brainpoolP256r1-tls12    -> error="no_common_params"
    brainpoolP256r1-tls13    -> error="no_common_params"
    tls12-sha1-only-sigalgs  -> error="no_common_params"
    ```
  - The negative-serial server is a complete, working OpenSSL TLS server. It is published as F with "The server on port 443 did not complete a TLS handshake". In fact *our* client gave up (`x509: negative serial number`, rejected since Go 1.23).
  - The same path catches other local aborts: an RSA key over 8192 bits, duplicate extensions, and malformed SAN encodings.
- Impact:
  - A public, shareable (24 h) F with false explanatory text, for transient faults, SNI misses, parser intolerance and our own client's strictness.
  - This is the false-F class the judge ruled MEDIUM in TE-3. Round 2 fixed only the zero-byte variant, so each round finds the next variant.
  - For a product whose credibility rests on "we say only what we observed", the classifier should fail toward "no grade", not toward F.
  - This is not a false-*safe* grade. Ungraded is never shown as good, so changing the default cannot introduce one.
- Reproduce: `.reviews/tls-checker/round-2/devils-advocate-poc/run-da-poc.sh`; TE's `go test -overlay … -run 'TestR2Adv_(Non)?ParameterAlerts|TestR2Adv_(DropAfter|Truncated)'`; RED's `TestRT2_NonParameterAlertsMislabelledNoCommonParams`.
- Fix (one rule, test-first). F is given only for **positively observed** facts:
  1. Read cap exceeded → `not_tls` (F).
  2. The first bytes read are not a TLS record header (type 0x14-0x17, version 0x03xx) → `not_tls` (F).
  3. A peer alert **before the certificate** whose description is `handshake_failure(40)`, `protocol_version(70)` or `insufficient_security(71)` → `no_common_params` (F). Read the description from `(*net.OpError).Err`, not by sniffing bytes, so that encrypted TLS 1.3 alerts are covered.
  4. Timeout, `client_cert_required` and `closed_after_hello`: unchanged (ungraded).
  5. **Everything else** (other alerts, alerts after the certificate, EOF or reset after valid TLS bytes, and local client aborts) → one new **ungraded** code, for example `handshake_aborted`. Text: "The TLS handshake did not complete (the server aborted it, the connection dropped, or the server's certificate or messages could not be processed by a standard client). No grade was given; please try again later."
  6. Tests:
     - Move TE's adversarial cases and my negative-serial case into `round2_test.go`, with goldens for at least 40, 70, 80 and 112.
     - Add TE-r2-3's alert-after-certificate test.
     - Flip the test `"partial record then close stays not_tls"`, which pins the defect today.
     - Add a not-TLS control (HTTP bytes give `not_tls`).
  7. Add the new code to Go `ErrorCode`/`allErrorCodes`, `TlsErrorCodeSchema`, `isGradedError` (false), UI `ERRORS` and plan §3.
- Confidence: high

### [LOW] Every gate ran against the uncommitted working tree; nothing verifies the artifact that would be committed
- ID: DA-tls-checker-10
- Severity: LOW
- Location: `package.json` `dod` script; `.reviews/tls-checker/round-2/build-log.md` DoD table; CLAUDE.md "Small PR-sized commits"
- Evidence:
  - Two full rounds of feature work are uncommitted (git status: dozens of `M` and `??` entries; `gitleaks git` scanned 2 commits).
  - `npm run dod` runs in the working tree, so an ignored file the build needs (SEC-15) is invisible to every gate.
  - In my clean copy of the committable files: Go build fails, while TS typecheck, tests and lint pass. So the masking is specific to ignored inputs, and no gate in the current workflow could detect it.
- Impact:
  - The judge's SHIP rests on a local `npm run dod` that may not match the commit.
  - SEC-15 shows the failure is real, not theoretical. Next time it could be a fixture, a golden or a config, and the consequence could be silent rather than a build break. Example: a gitignored `.env.test` that makes a test pass locally.
- Reproduce: `git ls-files -co --exclude-standard -z | xargs -0 -I{} rsync -R {} <scratch>/`, then `cd <scratch>/workers/tls && go build ./...`.
- Fix:
  - Add an `npm run dod:clean` step that runs the Go build/vet/test (and ideally the whole DoD) from a fresh `git worktree add` of the feature-branch HEAD, or from a copy of `git ls-files -co --exclude-standard`.
  - Add `git ls-files --error-unmatch workers/tls/internal/trust/mozilla-roots.pem` as a cheap guard.
  - Before the judge rules SHIP, the feature must be committed on `feat/tls-checker`, so that `gitleaks git` and CI see it (closes SEC-24).
- Confidence: high

### [LOW] The flat PEM root bundle drops NSS "distrust-after" constraints and is not the browser store users compare against
- ID: DA-tls-checker-11
- Severity: LOW
- Location: `workers/tls/internal/trust/mozilla-roots.pem`, `update-roots.sh`; ADR 0002 §1 provenance table
- Evidence:
  - The bundle is `require("tls").rootCertificates`: a flat list of PEM roots. NSS expresses partial distrust per root (`CKA_NSS_SERVER_DISTRUST_AFTER`), and a flat PEM list cannot carry it. Go's `x509.VerifyOptions` has no equivalent either, so every root in the file is trusted for every issuance date.
  - The bundle contains roots that browsers have partially distrusted. `openssl storeutl` lists `Chunghwa Telecom ePKI Root Certification Authority` and `NetLock Arany (Class Gold) Főtanúsítvány`, which Chrome stopped trusting for TLS certificates issued after 2025-07-31 (Chrome root program announcement, 2025).
  - The ADR's "Mozilla trust = browser trust" assumption is therefore not exact, in the direction of trusting more than browsers do.
- Impact:
  - For a certificate issued under a partially distrusted root after its cutoff, we report `chainValid: true` (no `cert_untrusted` cap), while Chrome shows an interstitial. That is a **better-than-reality** grade, the "false safe grade" class that is worse than no grade.
  - The affected population is small (a few CAs, mostly TW and HU customers), hence LOW.
  - The bundle also cannot follow distrust events between quarterly reviews (SEC-19).
- Reproduce: `openssl storeutl -noout -text -certs workers/tls/internal/trust/mozilla-roots.pem | grep -E 'Subject:.*(Chunghwa|NetLock)'`. Confidence about the exact current Chrome and Mozilla constraint list is medium: verify against CCADB before acting.
- Fix (defer together with SEC-19, but record it in ADR 0002 now):
  - Derive the bundle from `certdata.txt` / CCADB at a pinned revision, recording each root's server distrust-after date.
  - After `Verify` succeeds, run a policy check (not a crypto primitive): if the chain's root has a distrust-after date and the leaf's `NotBefore` is later, set `chainValid=false`.
  - Alternatively, intersect the Mozilla and Chrome root stores.
  - Until then, the ADR must say that the trust store is "Mozilla roots without partial-distrust constraints".
- Confidence: medium

### [INFO] Brainpool-only and SHA-1-signature-only TLS 1.2 servers get F `no_common_params`; the text is defensible, but the BSI audience will ask
- ID: DA-tls-checker-12
- Severity: INFO
- Location: `checker.go` `curvePreferences` (no Brainpool); `check-copy.ts:38`
- Evidence: `da-poc-output.txt`: brainpoolP256r1 leaf (TLS 1.2 and 1.3) and `-sigalgs RSA+SHA1` give `no_common_params`. The server sent `handshake_failure`, so with DA-9 this stays F, which is correct by the rubric.
- Impact:
  - BSI TR-02102-2 lists the Brainpool curves. A German operator with a Brainpool-only endpoint gets "The server refused every protocol version, cipher suite and key exchange offered" with no hint why.
  - Browsers do not support Brainpool either, so the F reflects real browser behaviour. The copy just does not explain it.
- Fix: optional copy addition, for example "…offered by a standard client (this check, like current browsers, does not support Brainpool curves or SHA-1 handshake signatures)". No handshake change; the no-enumeration rule stands.
- Confidence: high

### [INFO] `QR_ALLOW_NO_PROXY=1` should not be accepted with `NODE_ENV=production` at all
- ID: DA-tls-checker-13
- Severity: INFO
- Location: `apps/web/src/lib/env.ts:39-62`
- Evidence: see RED-10 above. Under the opt-in, one bucket for everyone is the definition of the mode, and no reordering of the ceiling can make it fair.
- Impact: a documented trap. The only production use of the flag is an accident.
- Fix (defer): either document it (required now, SEC-26) or reject the flag in production and keep it for preview/local builds.
- Confidence: high

---

## Proposed fix set for round 3 (round 3 of max 4)

**Must fix (blocks SHIP):**
1. **SEC-15 + DA-10.**
   - Add `!workers/tls/internal/trust/mozilla-roots.pem` to `.gitignore` and run `gitleaks dir` on the file.
   - Add the `git ls-files --error-unmatch` guard to `npm run dod`.
   - Commit the feature on `feat/tls-checker`.
   - Run the Go part of DoD from a clean worktree of HEAD and record the result in the build log.
2. **DA-9** (covers TE-r2-1/RED-11, TE-r2-2, TE-r2-3 and the negative-serial variant). The classification rule is listed above: F only for positively observed non-TLS bytes, the read cap, or an alert 40/70/71 before the certificate. Everything else gets the new ungraded `handshake_aborted`. Write the tests first, using the existing adversarial PoCs.
3. **Docs only:**
   - SEC-20: ADR 0002 §5 lists the `client` field as pseudonymous personal data, with the 14-day retention target and the re-identification role of `RATE_LIMIT_HMAC_KEY`.
   - SEC-26/RED-10: one sentence saying `QR_ALLOW_NO_PROXY=1` lets any single client disable the checker.
   - DA-11: one sentence saying the trust store lacks partial-distrust constraints.

**Cheap, low-risk, recommended in the same round (the judge may defer):**
- SEC-17/RED-12: accept `a.b.c.d:port` and `[v6]:port` in `clientIp`, with two tests.
- TE-r2-9: render the scope note only when there is an observation.
- TE-r2-6: one valid submission as a positive control for the `added`-event assertion.
- RED-13: change "could not be observed" to "could not be fully observed".

**Defer honestly (record in docs/decisions/tls-checker.md):**
- **Pre-launch gate, together with D-1 and D-9:** RED-9/SEC-16, a /48 aggregate plus a per-identity queue share.
- **Later:** RED-10's rolling window and reorder; DA-13; SEC-18/TE-r2-7 (static `SystemCertPool` ban, add it when the Scanner adds a second verifier); SEC-19 + DA-11 (CCADB-derived bundle with a staleness test); SEC-21/TE-r2-5; SEC-22 (D-11); SEC-23; SEC-25; TE-r2-4; TE-r2-8; TE-r2-10; DA-12.

With this set, round 3 has one code change of real substance (DA-9, local to `classifyHandshake` plus one enum
value) and one config line (SEC-15). That leaves round 4 as a buffer, so the 4-round limit is not at risk.

No finding in this round is HIGH or CRITICAL. I found no path to a false A or B other than DA-11's narrow
distrust-after case.
