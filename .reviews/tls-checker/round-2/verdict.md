# tls-checker round 2: judge verdict

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree (nothing committed, as required).
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-1 `verdict.md`, round-2 `build-log.md`, `test-engineer.md` (+ `adversarial/`),
`security-auditor.md`, `red-team.md` (+ `red-team-poc/`), `devils-advocate.md` (+ `devils-advocate-poc/`).

## Decision: FIX-AND-REREVIEW

Reasons:
1. Two accepted MEDIUM findings are open: **SEC-15** (the pinned root bundle is gitignored, so the committable
   tree does not build) and **DA-9** (the handshake classifier falls back to a graded F for failures it cannot identify).
2. DoD 1-2 pass only in the local working tree. They fail for the tree that would be committed (SEC-15). So the
   round-1 HIGH fix (DA-1) is in the code but would not be in the commit.
3. Round-1 fix 2c required "honest text" for `no_common_params`. That holds only for alerts 40/70/71 (DA-9).

## What I verified myself

| Check | Result |
| --- | --- |
| `npm run lint`, `typecheck`, `npm test` | PASS (web 177/177, shared 240/240, coverage gates met) |
| `npm run e2e` (Redis 127.0.0.1:6379) | PASS 11/11 |
| `go:vet`, `go:test` (also re-run uncached with `-count=1 -race`), `go:coverage` 98.1%, `go:e2e-check` | PASS |
| `go:integration` (OpenSSL 4.1.1) | PASS 4/4, "ran without skips" |
| `npm audit --audit-level=high`, `govulncheck ./...` | 0 / none |
| `semgrep` (332 rules, 213 files, `--error`) | 0 findings |
| `gitleaks git` | no leaks (vacuous for this feature: only 2 commits, none containing it, see SEC-24) |
| **SEC-15**, by my own check | `git check-ignore -v` gives `.gitignore:33:*.pem  workers/tls/internal/trust/mozilla-roots.pem`. It is the only ignored build input (`git status --ignored`). I copied `git ls-files -co --exclude-standard` (minus `.reviews/`) to the scratchpad. `go build ./...` fails with `internal/trust/trust.go:26:12: pattern mozilla-roots.pem: no matching files found`. Then I copied in only that one file, and `go vet ./...` plus `go test -race -count=1 ./...` pass in the copy (6/6 packages). `gitleaks dir` on the bundle: no leaks. **Confirmed: the bundle is the only missing input, and un-ignoring it is enough.** |
| **DA-9**, by my own run | `devils-advocate-poc/run-da-poc.sh`: a working OpenSSL server with a negative-serial RSA leaf gives `not_tls` (graded F). TE's overlay tests: alerts 47/49/50/80/112 give `no_common_params` (F, "refused every protocol version, cipher suite and key exchange"). A TLS 1.2 drop after the server flight and a truncated ServerHello give `not_tls` (F). The controls for 40/70/71 give `no_common_params` as intended. `checker.go:234-248`: any remote alert before the certificate gives `no_common_params`, and anything unmatched falls through to `return ErrNotTLS`. |
| Alert representation (for the DA-9 fix design) | go1.27.5 `crypto/tls/conn.go:733,740`: a peer alert is `&net.OpError{Op: "remote error", Err: alert(data[1])}`. `alert` is an *unexported* `uint8` type and is **not** `tls.AlertError`, so `errors.As(err, &tls.AlertError)` never matches a peer alert. `alert.Error()` gives `"tls: handshake failure"`, `"tls: protocol version not supported"` and `"tls: insufficient security level"` for 40/70/71. |
| RED-13 fix vs DA's measurement | `handshake_client.go:720` (`verifyServerCertificate`, which calls `VerifyConnection` at :1245) runs before `processServerKeyExchange` (:740), and only that sets `c.curveID` (:746). **DA is right:** in TLS 1.2, `VerifyConnection` sees `CurveID == 0`, so RED's "grade what was seen" fix would grade an incomplete observation. |
| SEC-17 / RED-12 | `client-ip.ts:17`: `isIP(candidate)` on the raw XFF entry, so `198.51.100.7:51234` gives `null`, and so does `[2001:db8::7]:443`. |
| SEC-20 | ADR 0002 lines 163 and 193 still say logs carry "checkId, host, outcome, duration" only. Handlers now log `client`. The record of processing is false. |
| SEC-18 / TE-r2-7 | Reasoned (no Linux run): the goldens assert `chainValid:true` against a throwaway test CA that is in no system pool. A `Roots: nil` or `SystemCertPool()` mutant therefore fails them on Linux as well. TE says it observed the same mutant killed by 4 tests. |
| Suppressions | `helpers_test.go:58,60` (the decisions doc said `:56,:58`; line refs corrected there). Same rule, test file only, so the ruling stands. |

## Round-1 fix verification (16 items)

| # | Status | Note |
| --- | --- | --- |
| 1 (DA-1, DA-2) | **Verified in code, NOT delivered** | `*trust.Anchors`, `Check`/`NewWorker`/binaries refuse to run without anchors, AIA loopback test passes on darwin, and grep finds no `SystemCertPool`. But the bundle is gitignored (SEC-15), so this fix is missing from the commit. Reopened as fix 1 below. |
| 2a | Verified | RC4 excluded, legacy servers observed, still one ClientHello. |
| 2b | Partly verified | Correct for the zero-byte case. A drop after valid TLS bytes is still graded F `not_tls` (TE-r2-2, now part of DA-9). |
| 2c | **Not met** | The text is honest only for 40/70/71. The `certSeen` condition is untested (TE-r2-3). Both now part of DA-9. |
| 2d, 2e, 2f | Verified | Every code round-trips. TE's mutants for 2b and 2e were killed. |
| 3 | Verified | |
| 4a-f | Verified | Residual copy issues: TE-r2-9 and RED-13 (below). |
| 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 | Verified | Each has a test that fails without the fix (TE table, RED re-runs). The fix-13 CI job has not run yet (no push); the local script is verified. |
| 16 | Partly verified | `npm run dod` exits 0 in the working tree only. |

## Disputes (both arguments, then the ruling)

- **SEC-18 / TE-r2-7 severity.** SEC (LOW): CI is Linux-only, so the AIA test cannot catch a nil-roots regression there. DA/TE (INFO): the test-CA goldens fail on Linux for that same mutant. **Ruling: INFO, deferred.** DA and TE are right about the realistic mutant. A static ban matters once a second verifier exists (Scanner).
- **RED-9 / SEC-16 severity.** RED (MEDIUM): one free /48 holds 65,536 budgets and fills the 500-slot queue, so everyone gets 503. SEC/DA (LOW): an attacker now needs a routed prefix. Residential proxy pools give the same result over IPv4, so per-identity buckets cannot close the class, which needs queue fairness by design. **Ruling: LOW, ACCEPTED-DEFERRED as a pre-launch gate (D-14, next to D-1 and D-9).** The impact is availability of an undeployed free tool, with no data exposure and outbound load bounded at 8. RED's own fix (/48 at 60/min) does not stay below the measured drain rate when targets are tarpits, so it would not close the issue either.
- **RED-10 severity and fix.** RED (MEDIUM): 120 junk requests a minute lock out every unidentified visitor. DA (LOW): with a correctly appending proxy the unidentified path is unreachable (SEC verified this), it is reachable only through the explicit opt-in or the `ip:port` proxy case (fixed now as SEC-17), and moving the ceiling after validation is cosmetic because valid wildcard names cost the same. **Ruling: LOW.** The documentation part is ACCEPTED (merged with SEC-26). The reorder, the rolling window and "forbid the opt-in in production" (DA-13) are DEFERRED as D-15.
- **RED-11 / TE-r2-1 / TE-r2-2 / TE-r2-3 + DA negative serial.** All reviewers agree on MEDIUM. TE suggested HIGH ("a detection false positive"). **Ruling: MEDIUM**, the same as TE-3 in round 1. The letter follows the "handshake failed" row; the false parts are the reason and the explanation. All are merged into **DA-9**, because one classification rule fixes the whole class. **Fix design:** RED and TE proposed sniffing raw alert bytes, and DA proposed reading the alert from the error. Ruling: read the description from the `net.OpError` (it also covers encrypted TLS 1.3 alerts). Sniffing is allowed only for the first-record-header check.
- **RED-13 (client-cert laundering).** RED (LOW): record the TLS 1.2 facts in `VerifyConnection` and grade them. DA (INFO): `CurveID` is 0 at that point, so grading would give B (`unknown`) instead of the true grade, and the operator controls the outcome anyway. **Ruling: INFO. The copy change is ACCEPTED. RED's code fix is REJECTED** (verified at `handshake_client.go:720/740/746`, see above).
- **SEC-17 / RED-12 / TE-r2-11.** LOW (SEC, RED, DA) vs INFO (TE, "the warning fires"). **Ruling: LOW, ACCEPTED.** Behind a common EU proxy it silently recreates the round-1 SEC-1 MEDIUM, and the fix is about 5 lines.
- **DA-10 "commit, then run DoD from a clean worktree of HEAD".** **Ruling: the goal is ACCEPTED, the method is REPLACED.** The workflow commits only after SHIP. Use a non-committing equivalent: build and test from a copy of `git ls-files -co --exclude-standard` in a temp dir, plus a `git check-ignore` guard (fix 1).

## Rulings on every round-2 finding

Severity is the final severity. "Merged" rows follow their canonical row.

| ID | Final severity | Ruling | Reason |
| --- | --- | --- | --- |
| SEC-tls-checker-15 | MEDIUM | ACCEPTED | Reproduced. The committable tree fails `go build`. The bundle is the only missing input. Fix 1. |
| DA-tls-checker-10 | LOW | ACCEPTED (merged into SEC-15) | Same root cause: no gate checks the committable tree. The method is replaced by a non-committing copy check. Fix 1. |
| SEC-tls-checker-24 | INFO | ACCEPTED (merged into SEC-15) | `gitleaks git` is vacuous for uncommitted work. `gitleaks dir` over the committable copy goes into fix 1. |
| DA-tls-checker-9 | MEDIUM | ACCEPTED | Reproduced. Unidentified handshake failures are published as F with false text. Fix 2. |
| TE-tls-checker-r2-1 | MEDIUM | ACCEPTED (merged into DA-9) | Reproduced (47/49/50/80/112 give `no_common_params`). |
| RED-tls-checker-11 | MEDIUM | ACCEPTED (merged into DA-9) | Duplicate of TE-r2-1, plus 22 and 90. |
| TE-tls-checker-r2-2 | MEDIUM | ACCEPTED (merged into DA-9) | Reproduced (a drop after the server flight and a truncated ServerHello give `not_tls`). An existing test pins the defect. |
| TE-tls-checker-r2-3 | LOW | ACCEPTED (merged into DA-9) | Surviving mutant on `!f.certSeen`. The test lands with fix 2. |
| SEC-tls-checker-17 | LOW | ACCEPTED | Confirmed in code. Fix 3. |
| RED-tls-checker-12 | LOW | ACCEPTED (merged into SEC-17) | Duplicate. |
| TE-tls-checker-r2-11 | LOW (was INFO) | ACCEPTED (merged into SEC-17) | Duplicate. |
| SEC-tls-checker-20 | LOW | ACCEPTED (docs) + ACCEPTED-DEFERRED (random per-day log key, D-9 extended) | ADR §5 contradicts the code (confirmed lines 163 and 193). Fix 4a. |
| SEC-tls-checker-26 | INFO | ACCEPTED (docs) | One ADR/README sentence. Fix 4b. |
| RED-tls-checker-10 | LOW (was MEDIUM) | ACCEPTED (docs, merged into SEC-26) + ACCEPTED-DEFERRED (D-15) | See the dispute ruling. |
| DA-tls-checker-13 | INFO | ACCEPTED-DEFERRED (D-15) | Forbid `QR_ALLOW_NO_PROXY` in production. The ADR sentence (fix 4b) is the interim control. |
| DA-tls-checker-11 | LOW | ACCEPTED (one ADR sentence) + ACCEPTED-DEFERRED (D-17) | Flat PEM drops NSS distrust-after, so the grade can be better than reality. The ADR must state it now. Fix 4c. |
| SEC-tls-checker-19 | LOW | ACCEPTED-DEFERRED (D-17) | Hash reproduced by SEC and TE. The integrity of the source Node binary and staleness checks belong with the CCADB-derived bundle. |
| RED-tls-checker-13 | INFO (was LOW) | ACCEPTED (copy) / proposed code fix REJECTED | `CurveID` is 0 at `VerifyConnection` in TLS 1.2 (verified). Fix 5. |
| TE-tls-checker-r2-9 | INFO | ACCEPTED | A false sentence on failure pages, fixed with a one-line condition. Fix 6. |
| RED-tls-checker-9 | LOW (was MEDIUM) | ACCEPTED-DEFERRED (D-14, pre-launch gate) | See the dispute ruling. |
| SEC-tls-checker-16 | LOW | ACCEPTED-DEFERRED (merged into RED-9, D-14) | Duplicate. |
| SEC-tls-checker-18 | INFO (was LOW) | ACCEPTED-DEFERRED (D-16) | See the dispute ruling. |
| TE-tls-checker-r2-7 | INFO | ACCEPTED-DEFERRED (merged into SEC-18, D-16) | Duplicate. |
| SEC-tls-checker-21 | INFO | ACCEPTED-DEFERRED (D-18) | Claim-race 404. The host cap is practically unreachable (12/h cap vs 5-min dedupe). Disclosed in the build log. |
| TE-tls-checker-r2-5 | INFO (was LOW) | ACCEPTED-DEFERRED (merged into SEC-21, D-18) | Duplicate. |
| SEC-tls-checker-22 | INFO | ACCEPTED-DEFERRED (D-11 extended) | The new CI image is tag-pinned, like the Redis image. |
| SEC-tls-checker-23 | INFO | ACCEPTED-DEFERRED (D-19) | The worker serves plaintext. The https requirement fails closed. The TLS terminator belongs to the deploy docs. |
| SEC-tls-checker-25 | INFO | ACCEPTED-DEFERRED (D-20) | NAT64 network-specific prefix. Depends on deployment; no NAT64 deployment exists. |
| TE-tls-checker-r2-4 | LOW | ACCEPTED-DEFERRED (D-21) | Go cannot produce these combinations. Defence in depth for threat T2. |
| TE-tls-checker-r2-6 | INFO (was LOW) | ACCEPTED-DEFERRED (D-22) | The zod 400 comes before any queue call. The happy-path e2e already proves that jobs are enqueued. |
| TE-tls-checker-r2-8 | INFO | ACCEPTED-DEFERRED (D-23) | Ungraded with slightly wrong text. No false grade. |
| TE-tls-checker-r2-10 | INFO | ACCEPTED-DEFERRED (D-24) | Failure codes are unit-tested in copy and schema. |
| DA-tls-checker-12 | INFO | ACCEPTED-DEFERRED (D-25) | Brainpool and SHA-1 sigalg servers correctly get F. Copy hint only. |
| RED-tls-checker-14 | INFO | No action | Inherent: the server can always refuse. Intended design (DA-5). |
| RED-tls-checker-15 | INFO | No action | Controls held. The optional README line goes with D-19. |
| RED-tls-checker-16 | INFO | No action | Controls held; recorded. |

Counts of distinct open ACCEPTED items after merges: CRITICAL 0, HIGH 0, **MEDIUM 2 (SEC-15, DA-9)**, LOW 2 code/copy
(SEC-17, RED-13 copy) + docs (SEC-20, SEC-26/RED-10, DA-11), INFO 1 (TE-r2-9).
No HIGH or CRITICAL finding was raised or rejected this round. RED-9 and RED-10 were re-rated from MEDIUM to LOW. Both re-ratings are recorded with reasons in docs/decisions/tls-checker.md.

## Fix list for the builder (ACCEPTED items only; write the failing test or check first; do NOT commit)

1. **SEC-15 + DA-10 + SEC-24 (MEDIUM): ship the bundle and gate the committable tree.**
   - a. In `.gitignore`, add `!workers/tls/internal/trust/mozilla-roots.pem` directly after the `*.pem` line, with a comment that it holds public CA certificates only. Keep `*.pem` for everything else. Do not rename the file and do not drop the embed.
   - b. Add `scripts/dod-committable.sh` (bash, `set -euo pipefail`). It must not commit, stage, stash or use `git worktree`:
     1. Fail unless `git check-ignore -q workers/tls/internal/trust/mozilla-roots.pem` returns non-zero, i.e. the bundle is not ignored.
     2. Fail unless the file's SHA-256 equals `BundledSHA256` in `trust.go`. Run the existing `trust` test in the copy, or compute it in the script.
     3. Copy every file in `git ls-files -co --exclude-standard -z` into a fresh `mktemp -d` directory, preserving paths, and remove the directory on exit.
     4. In the copy's `workers/tls`, run `go build ./...`, `go vet ./...`, `go vet -tags qr_e2e ./...`, `go test -race -count=1 ./...` and `go test -race -count=1 -tags qr_e2e ./internal/netguard/`.
     5. In the copy's root, symlink the existing `node_modules` directories (root and workspaces) and run `npm run typecheck` and `npm test`.
     6. Run `gitleaks dir --no-banner --redact <copy>`.
   - c. Add it to `package.json` as `dod:committable` and append it to the `dod` chain.
   - d. Prove the guard works, without committing: with the `.gitignore` negation temporarily removed, the script must exit non-zero at step 1 (and at step 4 if step 1 is skipped). Record both runs in `round-3/build-log.md`, then restore.
   - e. Optionally have `npm run secrets` also run `gitleaks dir` over the committable files.
2. **DA-9 (+TE-r2-1, RED-11, TE-r2-2, TE-r2-3) (MEDIUM): F only for positively observed facts.** Work in `workers/tls/internal/checker/checker.go`, `packages/shared`, `apps/web/src/lib/check-copy.ts`, plan §3, ADR 0002 and CHANGELOG.
   - a. `cappedConn` records the first 3 bytes it reads (no other parsing).
   - b. New `classifyHandshake` order:
     1. Read cap exceeded: `not_tls` (F).
     2. Timeout or context done: `timeout`.
     3. `clientCertRequested`: `client_cert_required` (unchanged).
     4. ClientHello written and 0 bytes read: `closed_after_hello` (unchanged).
     5. The first bytes read are not a TLS record header (content type 0x14-0x17 and major version 0x03): `not_tls` (F).
     6. A peer alert (`*net.OpError` with `Op == "remote error"`) **before the certificate**, with description handshake_failure(40), protocol_version(70) or insufficient_security(71): `no_common_params` (F).
        - Read the description from `oe.Err`: reflect `Kind()==Uint8` gives `Uint()`, or compare `oe.Err.Error()` against `"tls: handshake failure"`, `"tls: protocol version not supported"` and `"tls: insufficient security level"`.
        - Do not rely on `errors.As(&tls.AlertError)`. Peer alerts are the unexported `alert` type, verified on go1.27.5.
        - Pin the mapping with tests.
     7. Our client aborted locally because the server selected a version below TLS 1.0 (`"tls: server selected unsupported protocol version"`): `no_common_params` (F). This keeps SSLv3-only servers graded, which today's fallback does by accident.
     8. **Everything else** gets the new **ungraded** code `handshake_aborted`. That covers other alerts, any alert after the certificate, EOF or reset after valid TLS bytes, and local parse or validation aborts such as a negative serial.
   - c. Tests in `round2_test.go`, each with a golden where a Go golden fits:
     - Alerts 40, 70 and 71 give `no_common_params`.
     - Alerts 22, 47, 49, 50, 80, 90 and 112 give `handshake_aborted`.
     - Alert 40 after the certificate gives `handshake_aborted`. This kills TE's `certSeen` mutant: verify by mutation and note it in the build log.
     - A TLS 1.2 drop after the server flight, and a truncated ServerHello, give `handshake_aborted`.
     - A server sending HTTP bytes gives `not_tls` (control).
     - A ServerHello with version 0x0300 gives `no_common_params`.
     - A negative-serial leaf gives `handshake_aborted`. Do it in Go if feasible; otherwise add it to `openssl-crosscheck.sh`, which CI runs.
     - Flip `"partial record then close stays not_tls"` to expect `handshake_aborted`.
     - Reuse TE's `adversarial/go/zz_r2_adversarial_test.go` and RED's `checker_rt2_test.go` helpers.
   - d. Add `handshake_aborted` to Go `ErrorCode`/`allErrorCodes`, `TlsErrorCodeSchema`, `isGradedError` (false) and UI `ERRORS`. Suggested text: "The TLS handshake did not complete: the server aborted it, the connection dropped, or a standard client could not process the server's certificate or messages. No grade was given; please try again later."
   - e. Change `ERRORS.not_tls` to match its narrower meaning ("The server on port 443 did not answer with TLS."). Add the schema round-trip and grading tests.
   - f. Update plan §3 (code table, graded or not), ADR 0002 (classification rule) and CHANGELOG.
   - Still one handshake: no retries, no extra connections, no new primitives.
3. **SEC-17 (+RED-12, TE-r2-11) (LOW): accept port-suffixed XFF entries.**
   - In `clientIp`, strip a port only for these two forms:
     - `^(\d{1,3}(\.\d{1,3}){3}):(\d{1,5})$`, keeping group 1;
     - `^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$`, keeping group 1.
   - The port must be between 1 and 65535. Then apply `isIP` as today. Never strip from a bare IPv6 address.
   - Unit tests:
     - `198.51.100.7:51234` and `198.51.100.7` share one rate-limit key;
     - `[2001:db8::7]:443` gives the /64 identity;
     - `198.51.100.7:99999`, `2001:db8::7:443` (taken as an IPv6 address) and `[2001:db8::7]` (no port) behave as specified;
     - a handler test with hops=1 and port-suffixed entries: 11 requests from one client give one 429, and a different client still gets 202.
   - Add one README line naming the `IP:port` form.
4. **Docs only (LOW/INFO):**
   - a. **SEC-20.** ADR 0002 §5 (lines ~163 and ~193) and the README privacy text must say that logs carry `client`.
     - `client` is the first 16 hex characters of the daily HMAC key.
     - It is **pseudonymous personal data**. Anyone holding `RATE_LIMIT_HMAC_KEY` can reverse it for IPv4 by brute force.
     - Its retention target is 14 days at the sink (D-9).
     - `RATE_LIMIT_HMAC_KEY` must be access-restricted as a re-identification key.
   - b. **SEC-26 / RED-10.** In ADR 0002 "Negative" consequences and in the README `QR_ALLOW_NO_PROXY` text, state that with `QR_ALLOW_NO_PROXY=1` every visitor is unidentified. Any single client can then exhaust the shared ceiling (120/min, 5000/day until 00:00 UTC) for everyone, even with invalid requests.
   - c. **DA-11.** In ADR 0002 §1 (trust store), state that the bundle is Mozilla roots **without** NSS partial-distrust (distrust-after) constraints. Certificates issued under such a root after its cutoff are therefore graded as chain-valid. Link D-17.
5. **RED-13 (copy only).** Change `ERRORS.client_cert_required` so it no longer claims nothing was observed. For example: "The server requires a client certificate (mutual TLS), so the handshake could not be completed. The result was not graded." Update `check-copy.test.ts`.
6. **TE-r2-9.** Render `scopeNote` only when the result has an observation (`r.tls`) or a grade from an observation. Add a test that a `dns_failed` or `connect_failed` result does not show the scope note, and keep the existing e2e assertion for successful checks.
7. **DoD and docs.**
   - Re-run `npm run dod`, which now includes `dod:committable`, and record every step in `.reviews/tls-checker/round-3/build-log.md`.
   - Update CHANGELOG and README.
   - Do not implement any deferred item.

## Deferred and rejected (tracked in docs/decisions/tls-checker.md)

| ID | Ruling | One line |
| --- | --- | --- |
| RED-9 / SEC-16 | DEFERRED, D-14 (pre-launch gate) | /48 rotation fills the global queue. Needs queue-fairness design, not just bigger buckets. |
| RED-10 remainder / DA-13 | DEFERRED, D-15 | Junk counted against the unidentified ceiling, the UTC-day window, and forbidding the opt-in in production. Docs now. |
| SEC-18 / TE-r2-7 | DEFERRED, D-16 | Static `SystemCertPool`/nil-roots ban when a second verifier (Scanner) appears. Goldens already catch the mutant on Linux. |
| SEC-19 / DA-11 (code) | DEFERRED, D-17 | CCADB-derived bundle with distrust-after dates, source-binary integrity and a staleness test. |
| SEC-20 (random log key) | DEFERRED, D-9 extended | A per-day random log-only key. Docs now. |
| SEC-21 / TE-r2-5 | DEFERRED, D-18 | Claim-race dead checkId. Practically unreachable and disclosed. |
| SEC-22 | DEFERRED, D-11 extended | Pin the `golang:1.27.5-trixie` digest. |
| SEC-23 | DEFERRED, D-19 | Document or implement TLS in front of the worker. |
| SEC-25 | DEFERRED, D-20 | NAT64 network-specific prefix via `TLS_WORKER_DENY_CIDRS` (deploy docs). |
| TE-r2-4 | DEFERRED, D-21 | More cross-field schema refinements. |
| TE-r2-6 | DEFERRED, D-22 | Positive control for the `added`-event assertion. |
| TE-r2-8 | DEFERRED, D-23 | `client_cert_required` only on cert-related alerts. |
| TE-r2-10 | DEFERRED, D-24 | e2e for an ungraded failure outcome. |
| DA-12 | DEFERRED, D-25 | Brainpool and SHA-1 sigalg copy hint. |
| RED-13 code fix | REJECTED | In TLS 1.2, `CurveID` is 0 at `VerifyConnection` (verified in go1.27.5 source), so grading would be wrong. Copy fixed instead. |
| RED-14, RED-15, RED-16 | No action | Inherent behaviour, or controls held. |
