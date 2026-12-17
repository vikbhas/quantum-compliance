# tls-checker round 3: red-team

Date: 2026-12-15. Branch `feat/tls-checker` (uncommitted working tree). Agent: red-team.
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-2 `verdict.md` and `red-team.md`, round-3 `build-log.md`.

Scope and hygiene:
- Only our own code, loopback servers, a local DNS stub (round-2 `dns_stub.py`, answers only `*.poc-attacker.eu`)
  and throwaway git repos in a temp dir. No traffic went to third-party hosts.
- OpenSSL 4.1.1 was used only as a local `s_server` on 127.0.0.1.
- No application code was changed. Go PoCs are compiled in with `go test -overlay`; nothing was copied into `workers/`.
- Every process I started was stopped (`pgrep` for tlsworker / next start / dns_stub / worker:tls: none). Redis DB 13 is empty (`dbsize` 0).

Convention: every PoC asserts the **secure** behaviour, so a **failing test means the attack worked**.

## PoC layout

| Path | What | Run |
| --- | --- | --- |
| `red-team-poc/go/checker_rt3_test.go` | RSA-512/768 leaf via OpenSSL `s_server` (RT3-C1). Weak server launders F with one alert after its certificate (RT3-C2). Large mTLS CA list (RT3-C3, control). | `red-team-poc/go/run-go-poc.sh` |
| `red-team-poc/go/netguard_rt3_test.go` | Metadata / special-purpose IPv4 and IPv6 forms not in earlier PoCs; Dial refusal for pinned internal targets and non-443 ports (controls). | same |
| `red-team-poc/web/redteam-r3.test.ts` | XFF port stripping: split one client into many buckets, merge many clients into one, hops=1/2 spoofing, malformed bracket forms, `[::]:443` crash check. UI copy and raw-HTML sinks. | `red-team-poc/web/run-web-poc.sh` |
| `red-team-poc/script/run-dod-committable-poc.sh` | Runs the **unmodified** `scripts/dod-committable.sh` in throwaway repos: index/working-tree split (P1), committable `.gitleaks.toml` (P2), `-`-prefixed filename (P3), symlinked parent directory (P4). | run directly |

Captured output:
- `go/go-poc-output.txt`
- `go/round2-rerun-output.txt`
- `web/web-poc-output.txt`
- `web/round1-rerun-output.txt`
- `web/round2-rerun-output.txt`
- `live/round2-live-rerun-output.txt`
- `script/poc-output.txt`

Results:
- Go: 4 of 11 subtests fail: RT3-C1 x3 (RED-17) and RT3-C2 (RED-20, design-level).
- Netguard and the large-CA-list control pass.
- Web: 8 of 8 pass, so the controls held.
- Script: P1 and P2 worked (RED-18, RED-19). P3 and P4 are fail-closed (RED-21).

### Re-run of earlier PoCs (unchanged files)

| Item | Result |
| --- | --- |
| Round-2 Go (`round-2/red-team-poc/go/run-go-poc.sh`, includes round-1 netguard PoCs) | 18 of 19 pass. The only failure is `TestRT2_ClientCertRequestLaundersAnFGrade` (RED-13). Its code fix was REJECTED; only the copy changed, as ruled. |
| RED-11 (non-parameter alerts as `no_common_params`) | **Fixed.** `TestRT2_NonParameterAlertsMislabelledNoCommonParams` passes: 22/47/49/50/80/90/112 give `handshake_aborted`. |
| AIA/OCSP/CRL fetch with production anchors on darwin; chain bomb vs the 116 bundled roots; trickle; production worker SSRF end to end; IPv6 forms through the real resolver; rebinding | All pass (no fetch, 0.05 s chain bomb, released at the 5 s deadline, 18 internal targets refused). |
| Round-2 web | 4 fail, as before: RT2-W1 (RED-9, D-14) and RT2-W2a/b (RED-10, D-15) are deferred. RT2-W2c (`ip:port` gives unidentified) now fails because its precondition no longer holds, i.e. **SEC-17/RED-12 is fixed**. Controls W3/W4 pass. |
| Round-1 web | RT-14 (D-1), RT-15 (documented) and RT-16 garbage entries (RED-10 class, D-15) reproduce as deferred. RT-12, RT-13 and RT-17 pass. |
| Round-2 live (production tlsworker + consumer + 3x `next start`, DNS stub) | L1 (RED-10) and L2 (RED-9) still work; both are deferred. L3: SSRF held for all 14 internal answer sets. L4: host-cap lock held. Start-up refusals held (relative/`/etc/ssl/cert.pem`/`/dev/null`/missing CA bundle; no `TRUSTED_PROXY_HOPS` gives HTTP 500). |

---

### [LOW] An honest server with an RSA-512 or RSA-768 certificate is no longer graded: the weakest keys become `handshake_aborted` ("please try again later")
- ID: RED-tls-checker-17
- Severity: LOW
- Location:
  - workers/tls/internal/checker/checker.go:278 (rule 8 fallthrough `return ErrHandshakeAborted`)
  - workers/tls/internal/checker/checker.go:118-122 (`VerifyConnection` sees the leaf, but records only `certSeen`/`chainValid`/`hostnameMatch`)
  - packages/shared/src/tls-grade.ts:100-101 (`weak_key` rule: RSA < 2048 gives F)
  - apps/web/src/lib/check-copy.ts (`ERRORS.handshake_aborted`)
- Evidence: `TestRT3_SubKiloBitRSALeafEscapesF`. An OpenSSL `s_server` on loopback (`-cipher ALL:@SECLEVEL=0`) serves a leaf for `pq.example.com`, signed by a test root that is passed as the anchors (so the chain is valid). The only weakness is the key size:
  ```
  RSA-512 -tls1_2: error="handshake_aborted" graded=false   <- ATTACK WORKED
  RSA-768 -tls1_2: error="handshake_aborted" graded=false   <- ATTACK WORKED
  RSA-768 -tls1_3: error="handshake_aborted" graded=false   <- ATTACK WORKED
  RSA-512 -tls1_3: error="no_common_params" graded=true     (F, but the text "refused every protocol version..." is false)
  RSA-1024 -tls1_2: observed key=RSA/1024 chainValid=true -> graded F (control)
  RSA-1024 -tls1_3: observed key=RSA/1024 chainValid=true -> graded F (control)
  ```
  Cause:
  - Since Go 1.24, `crypto/rsa` refuses keys below 1024 bits (`rsa1024min`). The TLS 1.2 RSA encryption, or the TLS 1.3 CertificateVerify check, therefore fails locally *after* the certificate was received and parsed.
  - go1.27.5 `handshake_client.go`: `verifyServerCertificate` rejects only RSA keys **larger** than 8192 bits before it calls `VerifyConnection`. So our callback does see the 512-bit leaf, and its weakness is a positively observed fact.
  - Rule 8 still maps the failure to the ungraded `handshake_aborted`.
  - In round 2 the same server fell through to `not_tls`, which is F (verdict line 29). Fix 2 therefore turned an accidental F into "no grade".
- Impact:
  - `tls.cert.weak-key` cannot fire for exactly the keys it exists for. Plan §4 says `weak_key` caps the grade at F. TE-13 (round 1) inferred this but never tested it. It is now reproduced, and it is worse than when TE inferred it.
  - Who is affected: a legacy appliance or embedded admin endpoint with an RSA-512 or RSA-768 key. These are breakable on commodity hardware today, not only by a quantum computer.
  - What they see instead of an F: "No grade was given; please try again later". Retrying can never change the result.
  - A malicious operator gets the same outcome for free by choosing such a key. Rated LOW, not MEDIUM, for two reasons:
    - no false *good* grade is shown;
    - modern browsers also refuse these servers, so the owner sees breakage elsewhere.
- Reproduce: `.reviews/tls-checker/round-3/red-team-poc/go/run-go-poc.sh` (`TestRT3_SubKiloBitRSALeafEscapesF`).
- Fix:
  1. Turn the PoC table into a failing Go test first. Generate the keys with the openssl CLI in `openssl_integration_test.go`, or pre-generate DER test inputs at test time. Never commit them.
  2. In `VerifyConnection`, record the leaf's `PublicKeyAlgorithm` and `keySizeBits(leaf)`. This is only metadata; no new primitive.
  3. Add a classifier rule after rule 3: `certSeen && RSA && bits < 1024` gives a graded outcome. Options:
     - a new graded code, e.g. `cert_key_too_small` with reason `weak_key`;
     - or return a partial Observation with the cert facts.
     Either way the result is F with honest text ("The certificate's RSA key is smaller than 1024 bits; standard clients refuse it").
  4. Add a sub-1024 positive to `fixtures/tls.cert.weak-key`, with a golden from a real handshake (TE-13).
- Confidence: high

### [LOW] `dod:committable` scans and builds the working tree, not the index: a staged secret passes the gate and is committed
- ID: RED-tls-checker-18
- Severity: LOW
- Location: scripts/dod-committable.sh:46-53 (`git ls-files -co` lists index paths, but `cp -P "$f"` copies the **working-tree** bytes); :98 (`gitleaks dir` over that copy)
- Evidence: `script/poc-output.txt` P1 runs the unmodified script in a throwaway repo:
  ```
  printf 'aws_access_key_id = AKIA<random>' > config.ini; git add config.ini
  printf 'aws_access_key_id = REDACTED'     > config.ini      # cleaned in the working tree only
  OK: dod:committable passed for 9 committable files
  dod:committable exit=0; index (what 'git commit' records) still holds the key: 1 line(s)
  ATTACK WORKED P1: gate passes, commit would contain the secret
  ```
  The same mismatch applies to build inputs: a staged broken file with a fixed working copy passes steps 4-5.
- Impact:
  - The script's header says it "builds and tests exactly the files git would commit". That holds only if the commit is made with `git add -A` after the gate.
  - A developer who stages first, then redacts or fixes in the working tree, then runs `npm run dod` and `git commit` will commit the staged content. The only secret check that sees committable content (fix 1b-6) passes it.
  - `npm run secrets` (`gitleaks git`) is vacuous for uncommitted work (SEC-24), and CI gitleaks runs only after the push.
- Reproduce: `.reviews/tls-checker/round-3/red-team-poc/script/run-dod-committable-poc.sh` (P1).
- Fix:
  1. Make the gate fail when the index and the working tree differ for any committable path: `git diff --quiet` (tracked) must exit 0, with a message to stage or stash first. That is cheap and keeps "no staging" true.
  2. Alternatively, materialise the copy from the index (`git checkout-index -a --prefix="$copy/"`) plus the untracked-not-ignored files.
  3. Also run `gitleaks git --staged` (or `gitleaks protect --staged`) as a pre-commit check.
  4. Turn P1 into a test of the script first.
- Confidence: high

### [INFO] A committable `.gitleaks.toml` in the tree silently turns the step-6 secret scan into a no-op
- ID: RED-tls-checker-19
- Severity: INFO
- Location: scripts/dod-committable.sh:98 (`gitleaks dir --no-banner --redact "$copy"`, no `--config`); .github/workflows/ci.yml:162 (`gitleaks git ... .`, also no `--config`)
- Evidence: P2. gitleaks 8.30.1 loads `<source>/.gitleaks.toml` when no `--config` is given:
  ```
  control (no .gitleaks.toml): exit=1 leaks found: 1
  with a committable .gitleaks.toml ([extend] useDefault=true; [allowlist] paths=['.*']): exit=0; OK: dod:committable passed
  ```
  The repo has no `.gitleaks.toml` today, so any branch can add one.
- Impact: a contributor, or a well-meant "silence a false positive" change, can disable both the local committable scan and the CI history scan with one file. The file is visible in review, so this is INFO. Inline `gitleaks:allow` comments are the same class.
- Reproduce: `run-dod-committable-poc.sh` (P2).
- Fix:
  - Pass an explicit `--config` from outside the scanned tree, or add a committed `.gitleaks.toml` that `[extend]`s the defaults and has no path allowlist, protected by CODEOWNERS.
  - Fail the gate if `.gitleaks.toml` or `.gitleaksignore` changed without a docs/decisions entry.
- Confidence: high

### [INFO] A weak server still escapes F with one alert after its certificate (all weaknesses observed, result ungraded)
- ID: RED-tls-checker-20
- Severity: INFO
- Location: workers/tls/internal/checker/checker.go:266-278 (rule 6 requires `!certSeen`; anything after the certificate is rule 8)
- Evidence: `TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate`. A server with TLS 1.0, `TLS_RSA_WITH_AES_128_CBC_SHA`, RSA-1024 and a certificate that expired two days ago (five independent F reasons):
  ```
  control: tls=1.0 suite=TLS_RSA_WITH_AES_128_CBC_SHA kex=none key=1024 (graded F)
  with internal_error after the certificate: error="handshake_aborted"
  ```
- Impact:
  - This is the ruled DA-9 design (rule 8: "any alert after the certificate"). An operator who fingerprints our ClientHello can always present something else, so the escape is inherent (RED-14).
  - The cost is now one byte, and the facts the checker already holds are discarded:
    - TLS version from ServerHello;
    - leaf key and size;
    - expiry and chain validity, which `VerifyConnection` computed.
  - Recorded so the judge can decide whether facts known in `VerifyConnection` should survive an abort.
  - The RED-13 rejection concerned only `CurveID == 0`, which does not affect version or certificate facts.
- Reproduce: `go/run-go-poc.sh`.
- Fix (optional, judge's call): if `certSeen`, return the cert/version facts with an explicit "handshake incomplete" marker. Grade only the certificate-derived and version-derived reasons, and never the key-exchange ones.
- Confidence: high

### [INFO] `dod-committable.sh` on attacker-controlled filenames: fail-closed, but it writes through a symlinked parent, and on an untrusted tree it is code execution anyway
- ID: RED-tls-checker-21
- Severity: INFO
- Location: scripts/dod-committable.sh:50-53 (`mkdir -p "$copy/$(dirname "$f")"`, `cp -P "$f" "$copy/$f"`, no `--`)
- Evidence:
  - P3: a top-level file named `-R` gives `dirname: illegal option -- R` and exit 64. The gate fails closed: it is denied service, not bypassed.
  - P4: a tracked `a/b` whose parent `a` is replaced by a symlink to a directory outside the repo:
    - `git ls-files -co` lists `a` (the symlink, copied first with `-P`) and then `a/b`;
    - `cp` then writes `a/b` **through** `$copy/a` into the outside directory;
    - here it stopped only because source and destination were the same file: `cp: .../qr-dod-committable.X/a/b and a/b are identical (not copied)`.
    - With a relative link and a pre-existing target directory, the write lands outside `$copy`, and the `trap` does not remove it.
- Impact: low.
  - Steps 4-5 run `go test` and `npm test` on the tree, which is arbitrary code execution by design. So the script must never run on an untrusted branch outside a sandbox.
  - CI does not run it today (`ci.yml` has no `dod:committable`).
  - The filename tricks add nothing beyond that, except that they break the gate.
- Fix:
  - Use `--` in `dirname`/`cp`/`mkdir`.
  - Refuse paths whose parent in the copy is a symlink (`[ -L "$copy/$(dirname -- "$f")" ]`), or materialise from the index (see RED-18).
  - State in the script header that it executes the tree's code.
- Confidence: high

---

## Attacks that failed (controls held)

| Attack | Result |
| --- | --- |
| XFF port stripping, **split** one client into many buckets: source ports 1..65535, `[v4]:port`, `[::ffff:v4]:port`, hex-mapped, IPv6 case/expansion, hops=1 and hops=2 with client-prepended `ip:port` entries | Held. One identity per client, and prepended entries are never selected (RT3-W1, 3/3). |
| XFF port stripping, **merge** distinct clients: neighbour IPs, `:0`, `:65536`, IPv4-compatible `[::v4]`, zoned `[fe80::1%eth0]:443`, `[v6]` without a port, `[[::1]]:1`, `1.2.3.4:80:80` | Held. There is no collision, and malformed forms are unidentified (RT3-W2, 3/3). `[::]:443` does not throw. |
| Remaining SSRF: GCP `fd20:ce::254`, AWS `fd00:ec2::254`, Alibaba `100.100.100.200`, Oracle `192.0.0.192`, mapped/NAT64/local-NAT64 IMDS, IPv4-compatible loopback, 6to4/Teredo of 127.0.0.1, ORCHID, benchmarking, zoned link-local, multicast; Dial of pinned internal addresses and of `8.8.8.8:80` | Held (netguard RT3, 2/2; no traffic sent: the Dial refusal happens before connect). Live L3 with the production worker: 14 of 14 answer sets give `no_public_address`. |
| Certificate-driven fetch on this macOS host (AIA/OCSP/CRL) with the production anchors | Held (RT2-C3 re-run: 0 fetches). `trust.Anchors` builds only `x509.NewCertPool()` pools. go1.27.5 `verifyServerCertificate` calls `VerifyConnection` only after its own checks, and nothing calls the platform verifier. |
| Make a good server look bad through rule 1 (oversized handshake message gives F) with a legal but large mTLS CA list (1 862 CA names, about 60 KiB) | Held. TLS 1.2 gives `client_cert_required` (ungraded). TLS 1.3 completes and is observed. Go's 64 KiB cap is reachable only within about 24 bytes of the uint16 protocol maximum. |
| Make a good competitor look bad by other means | No path found. Rules 1 and 5-7 need bytes from the target itself. Wildcard names that point at a competitor's IP get the result under the attacker's name, not the competitor's. Dedupe and the host cap are unchanged (RED-4 / D-1). |
| Version tricks: ServerHello 0x0305 or other unknown versions | By code reading only, not run: `serverVersionBelowTLS10` gives F only for parsed versions below 0x0301, so higher unknown versions give `handshake_aborted` and there is no false F. A weak server choosing SSL 3.0 stays F (builder test `TestDA9_SSL3ServerHelloIsNoCommonParams`). |
| UI injection through the new copy (`handshake_aborted`, `not_tls`, `client_cert_required`, scope note) | Held. All copy is static plain text with no markup or URLs. `check-result.tsx` has no raw-HTML sink. The host is LDH-only and React-escaped (RT3-W3, 2/2). |

## Counts (new this round)

CRITICAL 0, HIGH 0, MEDIUM 0, LOW 2 (RED-17, RED-18), INFO 3 (RED-19, RED-20, RED-21).
Re-run: deferred items RED-3/RED-4/RED-9/RED-10 still reproduce as expected (D-1, D-14, D-15). RED-11 and RED-12 are fixed.

| ID | Severity | Reproduced |
| --- | --- | --- |
| RED-tls-checker-17 | LOW | yes |
| RED-tls-checker-18 | LOW | yes |
| RED-tls-checker-19 | INFO | yes |
| RED-tls-checker-20 | INFO | yes |
| RED-tls-checker-21 | INFO | yes (fail-closed) |
