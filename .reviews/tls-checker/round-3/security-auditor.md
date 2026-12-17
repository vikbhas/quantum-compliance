# tls-checker round 3: security-auditor

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. No application code was modified.
Scope: the tree as it would be committed (`git ls-files -co --exclude-standard`, 286 files), with focus on
the round-3 changes. PoCs ran from the scratchpad through `go test -overlay`; nothing was added to the repo.

## Summary

| Severity | Count | IDs |
| --- | --- | --- |
| CRITICAL | 0 | |
| HIGH | 0 | |
| MEDIUM | 1 | SEC-tls-checker-27 |
| LOW | 0 | |
| INFO | 3 | SEC-tls-checker-28, -29, -30 |

## Tool output

| Tool | Command | Result |
| --- | --- | --- |
| npm audit | `npm audit --audit-level=moderate` | found 0 vulnerabilities |
| govulncheck | `govulncheck ./...` (workers/tls, go1.27.5) | No vulnerabilities found |
| semgrep | `semgrep --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang --metrics=off --error` | exit 0; 0 results, 226 files, 0 errors. Suppressions are unchanged: 2 rule-specific `nosemgrep` in `helpers_test.go:58,60` (ruled in docs/decisions), and `fixtures/` in `.semgrepignore` |
| gitleaks (history) | `gitleaks git --no-banner --redact` | no leaks. This is vacuous: 2 commits, and neither contains this feature |
| gitleaks (committable) | `rsync --files-from` of `git ls-files -co --exclude-standard -z` into the scratchpad, then `gitleaks dir --redact` | no leaks (~1.2 MB) |

## Verified (no finding)

- **The root bundle is committable and builds.** `git check-ignore -v` resolves to `.gitignore:36:!workers/tls/internal/trust/mozilla-roots.pem`, so the file is not ignored.
  - In a copy of exactly the committable files, `go build ./...`, `go vet ./...` and `go test -count=1 ./...` pass (6/6 packages).
  - SHA-256 `c2929361...c8c64f` equals `BundledSHA256`.
  - The file holds 116 `BEGIN CERTIFICATE` blocks and 0 `PRIVATE` markers.
- **The `.gitignore` negation is exact.** These paths are all still ignored: `workers/tls/internal/trust/other.pem`, `fixtures/x.pem`, `workers/tls/internal/trust/sub/mozilla-roots.pem`, a root-level `mozilla-roots.pem` and `mozilla-roots.pem.key`.
  - `.key/.p12/.pfx/.private-key.*` rules come after the negation and are unaffected.
  - No other `.pem/.key/.crt/.p12/.env` file is in the committable set. `git status --ignored` shows only build output and `.DS_Store`.
  - The committable files that contain the string `PRIVATE KEY` are test code that generates keys in memory (`openssl_integration_test.go:102`, `trust_test.go:71,74`), plus prose.
- **`scripts/dod-committable.sh` is safe in practice.**
  - It runs no git mutation: only `rev-parse`, `check-ignore` and `ls-files`.
  - The temp dir comes from `mktemp -d` (mode 0700). An EXIT trap removes it, and I confirmed cleanup on INT, TERM and HUP.
  - The copy loop reads `-z`, quotes every expansion and uses `cp -P`, so symlinks are not followed.
  - I tested hostile filenames (`$(touch PWNED)`, a newline, `;`, a leading space, `-rf`, `d -x/--help`) in a scratch repo. There was no command execution, and a dash-leading name makes the gate fail closed (SEC-28).
  - The `node_modules` symlinks: third-party entries point into the working tree. `@quantumready/*` links are relative (`../../packages/shared`, `../../apps/web`) and so resolve inside the COPY. Workspace `node_modules` dirs contain no `@quantumready` links.
  - Step 6 `find -prune -exec rm -rf {} +` removes the symlinks, not their targets (find does not follow, and there is no trailing slash).
  - `gitleaks dir --redact` prints no secret values. A missing `gitleaks` or `go` exits non-zero (fail closed).
  - No tracked or untracked symlinks exist today.
- **XFF port stripping does not enable spoofing or bucket-splitting.**
  - Stripping applies only to the entry the trusted proxy appended, so client-prepended entries are still ignored. Different ports of one IP collapse to one key (unit + handler tests).
  - The regexes are anchored, and the port is checked as 1-65535.
  - Node `isIP` rejects leftovers such as `1.2.3.4%abc` and `198.051.100.7`.
  - `::ffff:0102:0304` normalises to the same IPv4 identity as `1.2.3.4`, and bare IPv6 is never stripped.
- **SSRF chain unchanged.**
  - `ValidateHost`, then a resolver that talks only to `TLS_WORKER_DNS` with a rooted name.
  - Every answer must be public (`IsGlobalUnicast`, IPv6 only in 2000::/3, denylist including metadata, NAT64 WKP, ::/96 and mapped addresses; zones rejected).
  - The dial is pinned to the first answer on port 443, and `Dialer.Control` re-checks the literal socket address.
  - The test seam is `qr_e2e`-only.
- **Trust anchors unchanged.**
  - The only verifier is `leaf.Verify(x509.VerifyOptions{Roots: roots, ...})`, with `roots` from `*trust.Anchors` (a `NewCertPool`). `Check` and `NewWorker` refuse unusable anchors.
  - Non-test Go contains no `SystemCertPool`, no HTTP client and no OCSP/CRL/AIA fetch (grep).
- **Worker auth and headers unchanged.**
  - Bearer token: SHA-256 digests compared with `subtle.ConstantTimeCompare`, minimum 32 characters.
  - JSON-only, 1 KiB body, `DisallowUnknownFields`, UUID `checkId`, concurrency slots, tight server timeouts.
  - Responses set `nosniff` and `no-store`. Web: nonce CSP, HSTS, XFO DENY, `poweredByHeader:false`, an API CSP of `default-src 'none'`, an exact-Origin check on POST, and zod at the boundary.
- **Handshake classification, other paths.**
  - A failed ClientHello write with 0 bytes read gives `looksLikeTLSRecord()==true`, so it falls through to the ungraded `handshake_aborted`, not F.
  - An oversized chain is still F (PCR 16).
  - `peerAlert` reads only `*net.OpError{Op:"remote error"}` with a uint8 `Err`.
  - Every remaining F path is server-observed. The exception is SEC-27, where an observed weakness is now **un**graded.
- **Docs accuracy.**
  - README "Privacy" and ADR §5 now match `rate-limit.ts`: `client` is `key.slice(0,16)` of `HMAC(HMAC(secret, utc-day), identity)`. It is pseudonymous personal data, reversible for IPv4 by whoever holds the key, with 14-day sink retention and an access-restricted key.
  - The `QR_ALLOW_NO_PROXY` text matches `env.ts:56` and the limiter: 120/min and 5000/day in a shared bucket, counted before parsing, with the day bucket ending at 00:00 UTC.
- **The deferred items in docs/decisions/tls-checker.md are genuinely LOW/INFO.**
  - None exposes data or bypasses SSRF, auth or the trust anchors in the current deployment model.
  - The availability items (D-1, D-14, D-15) and the GDPR items (D-8, D-9) are correctly marked as pre-launch or deploy gates.
  - D-17 (no distrust-after) can over-grade, but it is disclosed in the ADR.
  - D-20 (NAT64 NSP) depends on the deployment; the WKP 64:ff9b::/96 is denied by default.

## Findings

### [MEDIUM] A leaf with an RSA key under 1024 bits is now ungraded ("try again later") instead of F
- ID: SEC-tls-checker-27
- Severity: MEDIUM
- Location: workers/tls/internal/checker/checker.go:261-279 (`classifyHandshake`, rule 8), and :118-122 (`VerifyConnection` records only `certSeen`/`chainValid`/`hostnameMatch`)
- Evidence:
  - A PoC (`go test -overlay`; openssl s_server with `@SECLEVEL=0` on loopback, `fakeNet` + `testAnchors` as in the DA round-2 PoC) gave:
    ```
    rsa512-tls12-ecdhe    -> dials=1 observation=<nil> error="handshake_aborted"
    rsa768-tls12-ecdhe    -> dials=1 observation=<nil> error="handshake_aborted"
    rsa512-tls12-rsakex   -> dials=1 observation=<nil> error="handshake_aborted"
    rsa1024-tls12-control -> ... KeySizeBits:1024 ... error=""   (graded: weak_key -> F)
    ```
  - A plain crypto/tls client against the 512-bit server shows the cause:
    ```
    VerifyConnection: certs 1
    err=tls: invalid signature by the server certificate: crypto/rsa: 512-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)
    ```
  - With Go's default `rsa1024min=1`, the leaf is parsed and passed to `VerifyConnection` (so `certSeen=true`). The client then aborts locally on the signature check, which matches none of rules 1-7, so the result is `handshake_aborted`.
  - Plan §4 grades "RSA < 2048" as F (`weak_key`). Before round 3 these servers fell through to `not_tls` (F, with wrong text). They are now ungraded with the copy "...could not handle the server's certificate or messages. No grade was given; please try again later."
- Impact: a detection false negative for the most severe weak-key class, in a product whose purpose is to detect weak crypto.
  - The key size was positively observed. It contradicts the ADR's own principle (F "only for positively observed facts", so an observed fact should be graded).
  - The weakest servers (512/768-bit RSA) get "no grade, try again later", while 1024-bit servers get F. Retrying never changes the outcome.
  - No data exposure, and it is not a false "pass". The same pattern applies to any other weakness Go refuses only after `VerifyConnection`, so this is analogous to the laundering the builder closed for oversized chains (PCR 16).
- Reproduce:
  - Run `/private/tmp/claude-501/s/427333239130/scratchpad/sec-poc/run.sh`. It generates RSA 512/768/1024 certs, starts `openssl s_server -tls1_2 -cipher 'ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0'`, and runs `TestSEC3_WeakKeyServers` via overlay. The 512 and 768 cases print `handshake_aborted`.
  - For a repo test: add the same case to `workers/tls/scripts/openssl-crosscheck.sh` (CI runs it). A pure-Go server cannot load a <1024-bit key without `rsa1024min=0`, and that setting would also disable the client check in the same test binary.
- Fix (failing test first):
  - In `VerifyConnection`, also record the leaf's public-key algorithm and `keySizeBits(leaf)` (both already computed for observations; no new primitive).
  - In `classifyHandshake`, after rule 4, when `certSeen` and the recorded leaf is RSA under 1024 bits, return a new **graded** code (for example `cert_key_too_small`, F with reason `weak_key`), with honest copy: "The server's certificate uses an RSA key of N bits, which standard clients refuse." Do not use `handshake_aborted` for this case.
  - Add the code to Go `ErrorCode`/`allErrorCodes`, `TlsErrorCodeSchema`, `isGradedError` (true) and UI `ERRORS`, and add an openssl cross-check case for 512 and 768 bits.
  - Still one handshake.
- Confidence: high

### [INFO] dod-committable.sh passes repo filenames to `cp`/`dirname` without `--`
- ID: SEC-tls-checker-28
- Severity: INFO
- Location: scripts/dod-committable.sh:50-51
- Evidence: a scratch repo with a root file named `-rf` gives `dirname: illegal option -- r` and `usage: cp ...`, then the script exits 64. A file literally named `$(touch PWNED)` is copied as a name only; no command runs.
- Impact: none for security. Any dash-leading committed name breaks the gate, which fails closed. No option combination writes outside `$copy`, because `cp` always needs two operands and one is consumed.
- Reproduce: `/private/tmp/claude-501/s/427333239130/scratchpad/fntest/` (the `loop.sh` copy of lines 46-53 in a repo holding `-rf`).
- Fix: `mkdir -p -- "$copy/$(dirname -- "$f")"` and `cp -P -- "$f" "$copy/$f"`. Optionally prefix `./`.
- Confidence: high

### [INFO] Committed review artifacts contain the developer's local home path (OS username)
- ID: SEC-tls-checker-29
- Severity: INFO
- Location:
  - .reviews/tls-checker/round-1/red-team-poc/web/web-poc-output.txt
  - .reviews/tls-checker/round-2/red-team-poc/web/{round1-rerun-output.txt,web-poc-output.txt}
  - .reviews/tls-checker/round-3/red-team-poc/web/{round1-rerun-output.txt,round2-rerun-output.txt}
  - .reviews/scaffold/round-{1,2}/verdict.md
- Evidence: `git ls-files -co --exclude-standard -z | xargs -0 grep -c "/Users/"` reports 7 lines across these files. `.reviews/` is intentionally tracked (`.gitignore:30`).
- Impact: a minor personal identifier (local account name and directory layout) goes into a repository that may be shared. This sits against CLAUDE.md's "minimal personal data" rule. No credential is involved.
- Reproduce: the grep above.
- Fix: redact absolute paths to `<repo>/...` in PoC outputs before committing. Optionally add a `dod:committable` check that fails on `/Users/` or `/home/` in committable files.
- Confidence: high

### [INFO] dod-committable validates working-tree content, not the index
- ID: SEC-tls-checker-30
- Severity: INFO
- Location: scripts/dod-committable.sh:47-53
- Evidence: `cp -P "$f"` copies the working-tree bytes. `git ls-files -c` lists the path but not the staged blob.
- Impact: with partial staging (`git add -p`, or a file edited after `git add`), a later `git commit` without `-a` commits index content that the gate never built, scanned or gitleaks-checked. This is a process gap only. CI on the pushed commit still runs build, tests and `gitleaks git`, so there is no direct security impact.
- Reproduce: stage a broken version of a file, restore the working copy, and run the script. It passes, while the commit would contain the staged version.
- Fix: either document that the gate assumes `git add -A`, or fail when `git diff --quiet` (worktree vs index) is non-zero for any committable path. The second option is read-only.
- Confidence: high
