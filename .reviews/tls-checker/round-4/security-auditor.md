# tls-checker round 4: security-auditor

Date: 2026-12-17. Branch `feat/tls-checker`, uncommitted working tree, nothing staged (`git diff --cached --quiet`
exit 0 before and after this review). Scope: the committable set (`git ls-files -co --exclude-standard`, 317 files),
focused on the round-4 changes. Paths are repo-relative (D-30). No application code was modified.

## Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 2 |

The round-3 MEDIUM (SEC-tls-checker-27) is fixed as the judge ruled, and the three LOW items (TE-r3-2, DA-15, RED-18) are
fixed too. I found no new issue rated MEDIUM or higher. All deferred items are still LOW or INFO (see the last section).

## Tool output (run by me on this tree)

| Tool | Result |
| --- | --- |
| `npm audit --audit-level=high` | `found 0 vulnerabilities`, exit 0 (also `--audit-level=moderate`: 0) |
| `govulncheck ./...` (workers/tls) | `No vulnerabilities found.`, exit 0 |
| `semgrep --metrics=off --error --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang` on a copy of the committable set | `Ran 332 rules on 256 files: 0 findings.`, exit 0 |
| same with `--disable-nosem` | 2 findings, both in `workers/tls/internal/checker/helpers_test.go` (the two ruled FP suppressions for `use-of-weak-rsa-key`, test-only). No new suppression. |
| `gitleaks dir --no-banner --redact` on the committable copy (317 files) | `no leaks found`, exit 0 |
| `go test -race -count=1 ./...` (workers/tls) | all 6 packages ok |
| `go test -run 'SEC27\|TE_r3_2\|ErrorCases' ./internal/checker/` | all PASS |
| vitest: `tls-round4`, `tls-golden` (shared), `check-copy`, `consumer`, `dod-committable` (web) | 73 + 36 + 6 passed |

`.semgrepignore` excludes only dependencies, build output and `fixtures/` (JSON inputs). There is no `.gitleaks.toml` or
`.gitleaksignore`.

## Round-4 changes verified

### SEC-27: `cert_key_too_small` (rule 2a) and `leafRSABits`
- `grep -rnE 'go:debug|GODEBUG|rsa1024min' workers/ scripts/ apps/web/src packages/shared/src .github` finds nothing.
  Option (b) was not used.
- `leafRSABits` (`workers/tls/internal/checker/checker.go`) only reads `PeerCertificates[0].PublicKey.(*rsa.PublicKey).N.BitLen()`,
  and is nil-safe for the leaf, the key and `N`. It does no computation with the key and adds no primitive.
- Chain verification is unchanged:
  - `verify()` still calls `leaf.Verify(x509.VerifyOptions{Roots: roots, ...})` with the explicit `trust.Anchors` pool.
  - `Check` returns `ErrInternal` before any network access when `!opts.Roots.Usable()`.
  - No `SystemCertPool`, `SetFallbackRoots` or nil `Roots` appears in non-test Go.
  - Every `Roots:` call site (tlscheck, tlse2e, server, tests) passes an explicit pool.
  - `InsecureSkipVerify` is still only the documented, ruled flag with `VerifyConnection`.
- No AIA, OCSP or CRL fetch: no HTTP client in the checker, no system roots, and the config is still per call with no session cache.
- Rule order in `classifyHandshake`: rule 1 (read cap or 262144-byte cert message), then rule 2 (timeout or ctx), then
  2a, then 3. This matches the ruling. The rule is keyed on the recorded fact, not on error text.
  `TestSEC27_ClassifyOrder` pins the 1023/1024 boundary and the order.
- The facts come only from the single handshake: `rsaBits` is a closure variable written once by `VerifyConnection`.
  There is still one resolve, one dial and one accept (`r4AssertOneHandshake`).
- Sub-1024 RSA test keys are built by hand in `round4_test.go` (`r4SyntheticRSAPub`) and in `t.TempDir()` via
  `openssl genrsa` in `openssl_integration_test.go`. Both are test-only. Non-test Go generates only ECDSA P-256
  (`cmd/tlse2e`, e2e build tag).
- Abuse check: to make a third-party domain show F with this code, an attacker must control that server or the path to
  it. Anyone in that position can already refuse the handshake. No new oracle and no new outbound traffic.
- Grader (`packages/shared/src/tls-grade.ts`): `cert_key_too_small` maps to F, `["weak_key"]`, and one static
  `tls.cert.weak-key` finding.
  - No attacker-controlled string enters the finding: the host is the validated job host, the evidence is a constant.
  - `check-result.tsx` renders through React with no `dangerouslySetInnerHTML` in `apps/web/src` or `packages/shared/src`.
- Consumer: a `failed` result with one finding is stored as ruled (D-21 extended). The log line is unchanged
  (`checkId`, `host`, `outcome`, `grade`, `durationMs`), so the new code adds no personal data.

### TE-r3-2 / DA-15: narrowed oversized-message classification
- `isOversizedHandshakeMessage` requires both the prefix `tls: handshake message of length ` and the suffix
  ` exceeds maximum of 262144 bytes`. A 65536-byte message now falls through to `handshake_aborted`, which is ungraded.
- This is a conservative change: it can only turn a graded F into an ungraded outcome. Rule 1's read cap (`cappedConn`,
  256 KiB) is unchanged, so the memory bound on a hostile server stays in place.
- `ERRORS.not_tls` copy is updated and pinned.

### RED-18: partial-staging guard and `dod-committable.test.ts`
- Script step 2b runs `git diff --cached --quiet || git diff --quiet || die ...`, exactly as ruled. It never stages,
  commits, stashes or creates a worktree.
- `dod-committable.test.ts` isolation, checked by running it under a hostile environment:
  - Before the run I recorded the HEAD hash, the hash of `.git/index`, `git stash list` and `git worktree list`.
  - I ran the test with `GIT_DIR=<real .git>` and `GIT_INDEX_FILE=<real index>` exported (6/6 passed).
  - After the run: HEAD is the same, the `.git/index` SHA-1 is byte-identical, `git diff --cached --quiet` exits 0,
    the stash count is still 0, and there is still only one worktree.
  - The `unset` loop runs in the same `bash -c` shell that later runs the script, so the script inherits the cleaned
    environment.
  - Every scenario runs in `fs.mkdtempSync(os.tmpdir()/qr-red18-*)`, and `afterEach` removes it.
  - `git init .` in that directory stops git's repository discovery there. Inside the scratch repo,
    `git rev-parse --show-toplevel` is the temp directory, so the script's `cd "$root"`, copy and `trap rm -rf` stay
    in temp directories.
  - A run that passes the guard stops at step 4 because the scratch tree has no `go.mod`. Even if it got further,
    steps 5 and 6 use `$root` (the scratch repo) and `$copy` (`mktemp -d`).
- Env leak check:
  - The child inherits `process.env` minus `GIT_*`.
  - The script prints no environment values: it prints only step banners, file counts, a SHA-256 of the scratch
    placeholder and gitleaks output with `--redact`.
  - The scratch repo uses a fixed `test@localhost` identity and turns gpgsign off. It does not use the developer's identity.

### Docs accuracy
- Plan §3 and §4, ADR 0002 (rule list and §7), README, CHANGELOG and the fixture README all describe
  `cert_key_too_small` (rule 2a, F `weak_key`, one finding) and the narrowed 262144-byte rule 1.
- These match `checker.go` and `tls-grade.ts`. I found no contradiction.

## Re-confirmed (files unchanged since round 2/3, mtimes Dec 14/15; spot-checked)
- **SSRF:** `workers/tls/internal/netguard/netguard.go` blocks the following before connecting:
  - the IPv4 private, CGNAT, loopback, link-local/metadata (169.254/16) and 0/8 ranges;
  - IPv6 `::1`, `::/96`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `2001::/23`;
  - any IPv6 address outside `2000::/3`.

  Addresses are unmapped before the check. The resolved address is pinned and port 443 is forced. `Dialer.Control`
  re-checks the real socket address, which covers DNS rebinding.
- **Worker auth:** the bearer token is compared as a SHA-256 with `subtle.ConstantTimeCompare`. The worker also uses
  `MaxBytesReader` and `ReadHeaderTimeout`. The web side calls the worker with `redirect: "error"`, a timeout and a
  response size cap.
- **Rate limiting:** per-client, per-host (after the `claimHost` winner) and queue depth, all unchanged.
- **Headers and CSP:** CSP uses a per-request nonce with `'strict-dynamic'`, has no `'unsafe-inline'` for scripts, and
  sets `frame-ancestors 'none'`. API routes get `default-src 'none'`. Other headers: HSTS with preload, `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy` and `Permissions-Policy`.
- **GDPR and logging:** logs carry a pseudonymous `client` and no raw IP (D-9 covers retention and key rotation). The
  only absolute home paths in committable files are in review artefacts and in the `/Users/` grep note in
  docs/decisions. That is D-30, already tracked.

## Findings

### [INFO] Partial-staging guard does not see index entries flagged skip-worktree or assume-unchanged
- ID: SEC-tls-checker-31
- Severity: INFO
- Location: scripts/dod-committable.sh step 2b (`git diff --cached --quiet || git diff --quiet || die ...`)
- Evidence: in a scratch repo (all `GIT_*` unset):
  ```
  echo 'v=<AWS-KEY-SHAPED-TEST-VALUE>' > c.ini && git add c.ini
  git update-index --skip-worktree c.ini && echo 'v=redacted' > c.ini
  git diff --cached --quiet || git diff --quiet; echo guard_exit=$?   -> guard_exit=0
  git show :c.ini -> v=<AWS-KEY-SHAPED-TEST-VALUE> ; cat c.ini -> v=redacted
  ```
  Note: the two `v=` literals above were redacted by the judge in round 4 (DA-tls-checker-19); the original was an AWS-access-key-shaped test string that tripped semgrep p/secrets and gitleaks.
  The same result occurs with `--assume-unchanged`: `guard_exit_assume=0`. Step 3 copies the redacted working file,
  and step 6 scans that copy, so gitleaks never sees the staged content.
- Impact: a committer can get past the RED-18 guard only by deliberately running index plumbing. Someone doing that can
  also simply skip the local gate. CI `gitleaks git --exit-code 1` scans the full history of the pushed commit, so the
  secret is still caught before merge. The accidental partial-staging case that RED-18 targeted is closed.
- Reproduce: run the commands above in an empty temp repo.
- Fix (optional, could be added to D-29): fail when any index entry has these flags, for example
  `git ls-files -v | grep -qE '^[a-zS] ' && die "skip-worktree/assume-unchanged entries present"`. Add a scenario for it
  to `dod-committable.test.ts`.
- Confidence: high

### [INFO] `dod-committable.test.ts` interpolates the checkout path into `bash -c` source
- ID: SEC-tls-checker-32
- Severity: INFO
- Location: apps/web/src/lib/dod-committable.test.ts `runScenario`: `` `SCRIPT=${JSON.stringify(script)}\n${body}` ``
- Evidence: `JSON.stringify` produces a double-quoted string, and bash still expands `$(...)`, `` `...` `` and `$VAR`
  inside double quotes. If the checkout path contained `$(cmd)`, the test would run `cmd`.
- Impact: none in practice. The path is the developer's or CI's own checkout directory, not attacker input, and the test
  executes the repo's code anyway (D-29 note). This is hygiene only.
- Reproduce: clone into a directory named `x$(touch pwned)y` and run the test. `pwned` appears.
- Fix: pass the path through the environment instead:
  `spawnSync("bash", ["-c", body], { cwd: dir, env: { ...process.env, SCRIPT: script } })`.
- Confidence: high

## Deferred items (docs/decisions/tls-checker.md): none hides an open HIGH/CRITICAL

I reviewed each D-item against the current code:
- **D-1, D-14, D-15 (abuse/fairness):** these are availability issues of an undeployed free tool. Outbound load is
  bounded by concurrency 8 and one handshake per check, and the SSRF guard holds regardless. D-1, D-9 and D-14 are
  marked as pre-launch gates. LOW.
- **D-3, D-17 (chain incomplete, distrust-after):**
  - Both are grading-accuracy issues. D-17 can rate a certificate from a distrusted-after CA as `chainValid`.
  - No data exposure and no attacker leverage against QuantumReady.
  - D-17 is marked "before public launch". LOW.
- **D-8, D-9 (resolver processor, log retention, pseudonym key):** GDPR process and deploy items. No raw IP is logged
  today. Before launch, a random per-day log key is required (D-9). LOW.
- **D-16 (static guard against system roots):** the property holds today. I grepped every `Roots:` and
  `SystemCertPool` occurrence (see above). LOW.
- **D-19 (worker transport TLS):**
  - Without a TLS terminator, the bearer token would cross the internal network in plaintext.
  - Holding the token only lets someone run SSRF-guarded checks.
  - This is a deploy item. LOW.
- **D-20 (NAT64 network-specific prefix):**
  - This is real only where the operator runs on NAT64 with an NSP and leaves `TLS_WORKER_DENY_CIDRS` unconfigured.
  - The well-known and local-use prefixes are blocked.
  - It is documented in the README and ADR as a deploy precondition. LOW, provided the deploy checklist enforces it.
- **D-4, D-5, D-7, D-10 to D-13, D-18, D-21 to D-31:** test gaps, copy, CI pinning, script hygiene and design follow-ups.
  None of them affects authN, authZ, SSRF, trust anchors, secrets or personal data. LOW or INFO.

Conclusion: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 2. From the security side, nothing open blocks SHIP.
