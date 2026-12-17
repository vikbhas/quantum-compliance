# tls-checker round 3: build log (builder, fix round after round-2 verdict)

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted. Nothing was committed, staged or stashed,
and no worktree was created (`git stash list` is empty; `git worktree list` shows only the main tree).
Scope: ONLY fix-list items 1-7 of `.reviews/tls-checker/round-2/verdict.md`. No deferred (D-*) or
rejected item was implemented (RED-13 code fix: not done, as ruled).
Environment: macOS arm64, go1.27.5, Node 22.23.5, Redis on 127.0.0.1:6379, OpenSSL 4.1.1 (Homebrew), gitleaks.

## Definition of Done (`npm run dod`, which now ends with `dod:committable`): exit 0

| DoD | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | PASS, 0 problems |
| 1 | `npm run typecheck` | PASS (web + shared) |
| 1 | `npm test` | PASS: web 185/185 (12 files), shared 252/252 (7 files); coverage gates met |
| 1 | `npm run e2e` | PASS 11/11 |
| 2 | `npm run go:vet` | PASS (also `-tags qr_e2e`) |
| 2 | `npm run go:test` | PASS (`-race`, plus `-tags qr_e2e ./internal/netguard/`); 97 top-level Go tests |
| 2 | `npm run go:coverage` | PASS: 98.2% on `internal/` (threshold 90%) |
| 2 | `npm run go:e2e-check` | PASS: production tlsworker has no qr_e2e code |
| 2 | `npm run go:integration` | PASS: OpenSSL cross-check "ran without skips" |
| 3 | `npm run audit` | PASS: found 0 vulnerabilities |
| 3 | `npm run go:vulncheck` | PASS: No vulnerabilities found |
| 4 | `npm run semgrep` | PASS: 332 rules on 225 files, 0 findings |
| - | `npm run secrets` (gitleaks git) | PASS: no leaks found (vacuous for uncommitted work, SEC-24; see dod:committable) |
| 1/2/- | `npm run dod:committable` | PASS: bundle not ignored; SHA-256 `c2929361...c8c64f` = `BundledSHA256`; 285 committable files copied; in the copy: `go build`, `go vet` (+qr_e2e), `go test -race -count=1 ./...` (6/6 packages ok), netguard qr_e2e ok, `npm run typecheck` ok, `npm test` web 185/185 + shared 252/252, `gitleaks dir` no leaks |
| 5 | security-auditor / red-team round 3 | NOT RUN (next workflow step) |
| 6 | Docs | ADR 0002, plan §3 + PCR 15-19, README, CHANGELOG |

Coverage: shared 99.36% stmts / 99.05% branches / 100% funcs / 100% lines; web (`src/lib` + `src/server`)
98.73 / 94.95 / 96.92 / 100; Go `internal/` 98.2%.

## Fix items: change and test

| # | Finding(s) | Change | Regression test(s) |
| --- | --- | --- | --- |
| 1a | SEC-15 | `.gitignore`: `!workers/tls/internal/trust/mozilla-roots.pem` directly after `*.pem`, with a "public CA certificates only" comment. `*.pem` kept; file name and embed unchanged. | `dod:committable` step 1 |
| 1b-c | SEC-15, DA-10, SEC-24 | New `scripts/dod-committable.sh` (bash, `set -euo pipefail`; no commit/stage/stash/worktree): 1 check-ignore guard, 2 SHA-256 vs `BundledSHA256` parsed from `trust.go`, 3 copy `git ls-files -co --exclude-standard -z` into `mktemp -d` (trap removes it), 4 Go build/vet/vet qr_e2e/test -race/netguard qr_e2e, 5 rebuilt `node_modules` of symlinks (third-party from the working tree, `@quantumready/*` pointing into the COPY) then `npm run typecheck` + `npm test`, 6 `gitleaks dir --no-banner --redact` over the copy after removing symlinks and test output. `package.json`: `dod:committable`, appended to `dod`. | runs below |
| 1d | | Proof, run without committing (see "Guard demonstration"). | |
| 1e | | Optional; not done (`dod:committable` already runs `gitleaks dir` on the committable files). | |
| 2 | DA-9, TE-r2-1, RED-11, TE-r2-2, TE-r2-3 | `cappedConn` keeps the first 3 bytes read (`looksLikeTLSRecord`). `classifyHandshake` in the verdict's order: cap -> not_tls; timeout; client_cert_required; closed_after_hello; non-TLS record header -> not_tls; peer alert 40/70/71 before cert -> no_common_params; server version < TLS 1.0 -> no_common_params; else **`handshake_aborted`** (ungraded). `peerAlert` reads the description from `*net.OpError{Op:"remote error"}.Err` by reflect `Uint8` kind (not `errors.As(tls.AlertError)`). New code in Go `ErrorCode`/`allErrorCodes`, `TlsErrorCodeSchema`, `isGradedError` (false), UI `ERRORS`; `ERRORS.not_tls` = "The server on port 443 did not answer with TLS." Plan §3 table, ADR 0002 §1/§2.7, CHANGELOG. | `round2_test.go`: `TestDA9_ParameterAlertsAreNoCommonParams` (40/70/71, goldens `alert-*.json`), `TestDA9_OtherAlertsAreHandshakeAborted` (22/47/49/50/80/90/112, golden `handshake-aborted-alert.json`), `TestTE_r2_3_AlertAfterCertificateIsHandshakeAborted` (golden), `TestTE_r2_2_MidHandshakeDropIsHandshakeAborted` (TLS 1.2 drop after flight, golden; truncated ServerHello), `TestDA9_NonTLSBytesStayNotTLS` (HTTP, SSH, bad type, bad major, one byte), `TestDA9_SSL3ServerHelloIsNoCommonParams` (golden), `TestDA9_NegativeSerialLeafIsHandshakeAborted` (in Go, golden), `TestDA9_PeerAlertDescription`, `TestDA9_PeerAlertDescriptionFromRealCryptoTLS`, `TestDA9_ServerVersionBelowTLS10`, `TestDA9_CappedConnRecordsFirstBytes`, `TestDA9_OversizedHandshakeMessage`; flipped `TestTE3_ClosedAfterHello/partial record then close is handshake_aborted`; every new test asserts one resolve/dial/accept. Shared: `tls-round3.test.ts` (round-trip, ungraded, graded set = {not_tls, no_common_params}). Web: `check-copy.test.ts` round-3 block. |
| 3 | SEC-17, RED-12, TE-r2-11 | `clientIp` strips a port only for `^(\d{1,3}(\.\d{1,3}){3}):(\d{1,5})$` and `^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$`, port 1-65535, then `isIP`. Bare IPv6 never stripped. README line. | `client-ip.test.ts` "SEC-tls-checker-17" (3 tests: same key for `:51234`/bare; `[2001:db8::7]:443` -> /64; `:99999`, `:0`, `:65536`, `2001:db8::7:443` taken as IPv6, `[2001:db8::7]` -> null); `handlers.test.ts` "SEC-tls-checker-17: ... 11 requests from one client give one 429" (hops=1, mixed port/no-port; other client `[2001:db8::7]:443` gets 202; no `no_client_ip` warning). With the fix reverted, all 4 fail; restored. |
| 4a | SEC-20 | ADR §3 (Go worker logs vs web `client`), §5 and README "Privacy" bullet: `client` = first 16 hex chars of the daily HMAC key, pseudonymous personal data, reversible for IPv4 by whoever holds `RATE_LIMIT_HMAC_KEY`, 14-day sink retention (D-9), key must be access-restricted. | docs |
| 4b | SEC-26, RED-10 | ADR "Negative" consequences and README `QR_ALLOW_NO_PROXY` text: every visitor unidentified; one client can exhaust 120/min, 5000/day (until 00:00 UTC) for everyone, even with invalid requests (D-15). | docs |
| 4c | DA-11 | ADR §1 trust store: no NSS distrust-after constraints; such certs graded chain-valid; link D-17. README sentence. | docs |
| 5 | RED-13 (copy) | `ERRORS.client_cert_required` = "The server requires a client certificate (mutual TLS), so the handshake could not be completed. The result was not graded." Go comment updated. | `check-copy.test.ts` "RED-tls-checker-13: ..." |
| 6 | TE-r2-9 | `scopeNoteFor(r)` returns null without `r.tls`; `check-result.tsx` renders the note only when non-null. Existing e2e scope-note assertions for successful checks unchanged and pass. | `check-copy.test.ts` "TE-tls-checker-r2-9: ..." (dns_failed, connect_failed, not_tls, handshake_aborted, not_tls+F -> null) |
| 7 | | DoD re-run (table above), CHANGELOG, README, this log. | |

Test-first: Go tests were written first and failed to compile (`undefined: ErrHandshakeAborted`); shared
round-3 test failed on `TlsErrorCodeSchema.parse("handshake_aborted")`; copy tests failed (5) before the copy
change; client-ip tests failed (3) before `stripPort`; `dod-committable.sh` failed at step 1 before the
`.gitignore` change.

Mutation check (TE-r2-3): with `!f.certSeen &&` removed from `classifyHandshake`,
`TestTE_r2_3_AlertAfterCertificateIsHandshakeAborted` fails (`got ... Error:no_common_params`); restored, passes.

## Guard demonstration (fix 1d; nothing committed)

With the negation line removed from `.gitignore` (backup in the scratchpad):

```
$ scripts/dod-committable.sh                     # exit=1
== dod:committable step 1: bundle is not gitignored
.gitignore:33:*.pem	workers/tls/internal/trust/mozilla-roots.pem
FAIL dod:committable: workers/tls/internal/trust/mozilla-roots.pem is gitignored; the committed tree would not build (add the .gitignore negation)

$ bash <scratch copy of the script with step 1 removed>   # exit=1
ok: copied 284 files to .../qr-dod-committable.CRcFaj
== dod:committable step 4: go build/vet/test in the copy
internal/trust/trust.go:26:12: pattern mozilla-roots.pem: no matching files found
```

Then `.gitignore` was restored byte-identically (`diff` clean) and `git check-ignore -q` returns 1 (not ignored).
The shipped script has no switch to skip step 1.

## Deviations, recorded as plan change requests (docs/plans/tls-checker.md, PCR 15-19)

- PCR 15: a bare `tls.AlertError` (no `OpError{Op:"remote error"}`) is no longer treated as a peer alert;
  the round-2 unit test `TestTE1_IsRemoteAlert` was replaced by `TestDA9_PeerAlertDescription`.
- PCR 16 (asks the judge to ratify): crypto/tls rejects a certificate message > 256 KiB by its length header
  before our equal read cap is reached (`tls: handshake message of length N bytes exceeds maximum of M bytes`).
  Under the literal rule 8 this would have become ungraded `handshake_aborted`, so an F server could launder
  its grade by padding its chain. It is mapped to rule 1 (`not_tls`, F), which keeps the existing
  `TestErrorCases/oversized chain from server` assertion unchanged.
- PCR 17: `handshake_aborted` copy says "could not handle" instead of the suggested "could not process";
  the SEC-scaffold-r2-1 grep test rejects the word in strings (found by `dod:committable`). Control unchanged.
- PCR 18/19: `scopeNoteFor` as a pure tested function; gitleaks in step 6 runs after removing symlinks/test output.

## Reviewer PoCs re-run (evidence only, not part of the build)

- TE `adversarial/go` (helpers renamed in a scratch copy to avoid clashes with the new test helpers) and
  RED `checker_rt2_test.go` via overlay: all pass except `TestRT2_ClientCertRequestLaundersAnFGrade`, whose
  code fix the judge REJECTED (copy fix 5 only). TE's alert/drop/truncation/alert-after-cert tests now pass;
  the ML-DSA leaf on a TLS 1.2-only server reports `handshake_aborted`.
- DA `run-da-poc.sh` (OpenSSL servers): negative serial -> `handshake_aborted`; brainpool and SHA-1-only
  sigalgs -> `no_common_params` (F, deferred copy hint D-25). Test passes (no `not_tls`).
- RED web PoC: the `ip:port` test now fails because its precondition (`clientIp` returns null) no longer
  holds, i.e. SEC-17 is fixed. The other failing web PoCs are the deferred RED-9/RED-10 items (D-14/D-15).
