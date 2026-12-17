# tls-checker round 4: red-team

Date: 2026-12-17. Branch `feat/tls-checker` (uncommitted working tree). Agent: red-team. Final round (4 of 4).
Inputs: CLAUDE.md, docs/FINDINGS_FORMAT.md, docs/plans/tls-checker.md, docs/adr/0002-tls-checker.md,
docs/decisions/tls-checker.md, round-3 `verdict.md` and `red-team.md`, round-4 `build-log.md`.
Paths are repo-relative (D-30); captured transcripts have `$HOME` replaced by `~`.

Scope and hygiene:
- Only our own code, loopback servers, and throwaway git repos in a temp dir. No traffic went to third-party hosts.
  The local DNS stub was not needed this round (no resolver/netguard change in round 4).
- OpenSSL 4.1.1 was used only as a local `s_server` on 127.0.0.1 and as a key/cert generator into `t.TempDir()`.
- No application code was changed. Go PoCs are compiled in with `go test -overlay`; nothing was copied into `workers/`.
- Nothing was staged (`git diff --cached --quiet` exit 0 after the run).
- Every process I started was stopped. One `openssl s_server` on 127.0.0.1:47211 started on Tuesday from another
  agent's scratch dir (`.../scratchpad/sec-poc/...`) is still running; I did not start it and did not stop it.

Convention: every PoC asserts the **secure** behaviour, so a **failing test means the attack worked**.

## PoC layout

| Path | What | Run |
| --- | --- | --- |
| `round-4/red-team-poc/go/checker_rt4_test.go` | RT4-C1 TLS 1.2 escape before `VerifyConnection`; RT4-C2 TLS 1.3 stall (timeout precedence); RT4-C3 exact 1023/1024/1025-bit boundary; RT4-C4 chain-order tricks; RT4-C5 weak key in an RSASSA-PSS SPKI and RSA-16384; RT4-C6 honest OpenSSL RSA-PSS-768 server; RT4-C7 no AIA/OCSP/CRL fetch on the new paths with production anchors (darwin). | `round-4/red-team-poc/go/run-go-poc.sh` |
| `round-4/red-team-poc/script/run-dod-committable-poc.sh` | Runs the **unmodified** `scripts/dod-committable.sh` in throwaway repos: Q0 (round-3 P1 re-run), Q1 assume-unchanged, Q2 skip-worktree, Q3 clean filter, Q4 control. | run directly |

Captured output: `go/go-poc-output.txt`, `go/round3-rerun-output.txt`, `go/round2-rerun-output.txt`,
`web/round3-rerun-output.txt`, `web/round2-rerun-output.txt`, `script/poc-output.txt`, `script/round3-rerun-output.txt`.

### Results of new attacks

| ID | Attack | Result |
| --- | --- | --- |
| RT4-C1 | TLS 1.2, RSA-512/768 leaf, then {ServerHelloDone, alert 80, alert 40, FIN, stall} | Control (ServerHelloDone) = `cert_key_too_small`. alert 80 / FIN = `handshake_aborted`, stall = `timeout`, alert 40 = `no_common_params`. **Escape works (8 of 10 fail)**: RED-22. |
| RT4-C2 | TLS 1.3, RSA-768 leaf, drop CertificateVerify/Finished and {close, stall} | close = `cert_key_too_small` (holds). stall = `timeout`. **Escape works**: RED-23. |
| RT4-C3 | Synthetic modulus of exactly 1023 / 1024 / 1025 bits | 1023 = `cert_key_too_small`; 1024 and 1025 not reported as too small. **Boundary correct.** |
| RT4-C4 | [RSA-2048 leaf, RSA-512 extra cert] and [RSA-512 first, RSA-2048 second] | Good leaf observed (RSA/2048, chain valid): **no false F.** Weak cert first = `cert_key_too_small`: **correct.** |
| RT4-C5 | RSA-PSS SPKI 768-bit leaf from a malicious raw server; RSA-16384 leaf | RSA-PSS: Go parses it as `PublicKeyAlgorithm=0, PublicKey=nil`, so the result is `handshake_aborted`. **Escape works, malicious server only**: RED-24. RSA-16384 = `handshake_aborted`, not "too small" (recorded only). |
| RT4-C6 | Honest `openssl s_server` with an RSA-PSS-768 cert, TLS 1.2 and 1.3 | `no_common_params` (F) in both: an honest server of this kind is still graded. **Control holds.** |
| RT4-C7 | RSA-512 leaf and RSA-1024-signed intermediate, both with loopback AIA/OCSP/CRL URLs, verified against the embedded bundle and `/etc/ssl/cert.pem` on darwin | 0 fetches. **SSRF held.** |
| Q0 | Round-3 P1 (staged secret, redacted working tree) | `exit=1`, "partially staged changes". **Fix 3 holds.** |
| Q1-Q3 | Same, but hide the difference from `git diff` with assume-unchanged, skip-worktree or a clean filter | `exit=0`, index still holds the key. **Bypass works**: RED-25. |
| Q4 | Fully staged secret (`git add -A`) | `exit=1`, gitleaks "leaks found: 1". **Control holds.** |

Rate limiting and UI copy: no web/worker-server code changed in round 4 except `ERRORS` copy. RT3-W3 iterates every
`ERRORS` entry (now including `cert_key_too_small` and the new `not_tls` string) and checks for markup, URLs and raw-HTML
sinks in `check-result.tsx`: **pass**. The `cert_key_too_small` finding title/evidence/remediation are static strings
and the component renders them as React text. No new injection surface found.

### Re-run of earlier PoCs (unchanged files)

| Item | Result |
| --- | --- |
| Round-3 Go `TestRT3_SubKiloBitRSALeafEscapesF` | Reports "ATTACK WORKED" in 3 subtests **only** because its own `graded :=` set predates the ruled code: the values are `cert_key_too_small` for RSA-512/768 on TLS 1.2 and RSA-768 on TLS 1.3. Judged on intent: **fixed (SEC-27 holds).** RSA-512 on TLS 1.3 = `no_common_params` (server refuses before the cert, D-25). RSA-1024 controls observed. |
| Round-3 Go `TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate` | Still `handshake_aborted`: RED-20, ACCEPTED-DEFERRED (D-26). |
| Round-3 Go `TestRT3_LargeCertificateRequestCAListStaysUngraded`, netguard RT3 | Pass. |
| Round-2 Go (incl. round-1 netguard): SSRF, rebinding, IPv6 forms, production worker SSRF end to end, chain bomb, trickle, AIA fetch on darwin | 19 of 20 pass. Only `TestRT2_ClientCertRequestLaundersAnFGrade` (RED-13) fails, as ruled (code fix REJECTED, copy only). |
| Round-3 web (XFF port stripping, UI copy) | 8 of 8 pass. |
| Round-2 web | 4 fail as before: RT2-W1 (RED-9, D-14) and RT2-W2a/b/c (RED-10, D-15), all deferred. Controls W3/W4 pass. |
| Round-3 script | P1 now exit 1 (**fixed**). P2 still works (RED-19, D-11 extended). P3/P4 fail closed (D-29). |
| Round-2 live (tlsworker + consumer + `next start` + DNS stub) | **Not re-run**: no code on that path changed in round 4 (only `ERRORS` strings, checker classification and the script). The production-worker SSRF end-to-end Go test above covers the worker. |

---

### [INFO] TLS 1.2: a server with an RSA leaf under 1024 bits escapes `cert_key_too_small` by sending an alert, FIN or nothing right after its Certificate
- ID: RED-tls-checker-22
- Severity: INFO
- Location:
  - workers/tls/internal/checker/checker.go:120-124 (`certSeen`/`rsaBits` are set only inside `VerifyConnection`)
  - workers/tls/internal/checker/checker.go:295-296 (rule 2a depends on those facts)
  - Go 1.27.5 `crypto/tls/handshake_client.go:680-720` (`doFullHandshake` reads the message **after** Certificate, to look for CertificateStatus, **before** it calls `verifyServerCertificate` and so `VerifyConnection`)
- Evidence: `TestRT4_SubKiloBitLeafEscapesCertKeyTooSmallInTLS12`. A raw loopback server sends ServerHello (ECDHE-RSA-AES128-GCM) and Certificate (leaf with an RSA-512 or RSA-768 key, chain valid), then:
  ```
  RSA-512 leaf, then server_hello_done -> error="cert_key_too_small" graded=true   (control)
  RSA-512 leaf, then alert80           -> error="handshake_aborted" graded=false   <- ATTACK WORKED
  RSA-512 leaf, then alert40           -> error="no_common_params" graded=true    <- F, but wrong copy and no weak-key finding
  RSA-512 leaf, then close             -> error="handshake_aborted" graded=false   <- ATTACK WORKED
  RSA-512 leaf, then stall             -> error="timeout" graded=false             <- ATTACK WORKED
  (RSA-768: identical)
  ```
  The round-3 verdict and the round-4 build log say `VerifyConnection` "sees the sub-1024 leaf in TLS 1.2". That is true only if the server sends one more handshake message after Certificate.
- Impact:
  - This is a malicious-operator escape only. An honest TLS 1.2 server always sends ServerKeyExchange or ServerHelloDone, so the SEC-27 fix holds for every real RSA<1024 server (control row; RT3 and the builder's tests).
  - An operator who wants to avoid the F for an RSA-512/768 key can do it with 7 bytes: the result is "No grade was given; please try again later" (`handshake_aborted`) or "did not answer in time" (`timeout`).
  - With alert 40 the result is F, but with `handshake_failed` copy ("refused every protocol version, cipher suite and key exchange offered") and no `tls.cert.weak-key` finding, although the server chose a suite and sent its certificate. This happens because rule 6's `!certSeen` guard is also unknowable at that point in TLS 1.2.
  - No false *good* grade is possible. Same class as RED-20 (D-26) and RED-14 (an operator who fingerprints us can always present something else), so INFO.
- Reproduce: `.reviews/tls-checker/round-4/red-team-poc/go/run-go-poc.sh` (`TestRT4_SubKiloBitLeafEscapesCertKeyTooSmallInTLS12`).
- Fix (for D-26, not this round):
  1. Do not try to read the leaf earlier through a GODEBUG or a fork of crypto/tls. Option (b) stays rejected.
  2. Record this TLS 1.2 ordering in the ADR next to rule 2a, so that "certSeen" is not read as "the server sent a certificate".
  3. When D-26 is designed, note that a partial-facts outcome cannot cover this case either: the certificate is never handed to us.
- Confidence: high

### [INFO] TLS 1.3: an RSA<1024 leaf that is seen in `VerifyConnection` becomes the ungraded `timeout` if the server then stalls
- ID: RED-tls-checker-23
- Severity: INFO
- Location: workers/tls/internal/checker/checker.go:293-296 (rule 2 `isTimeout(err) || ctx.Err() != nil` is above rule 2a)
- Evidence: `TestRT4_SubKiloBitLeafEscapesViaTimeoutInTLS13`. A crypto/tls TLS 1.3 server with an RSA-768 leaf; a wrapper forwards EncryptedExtensions and Certificate, then drops CertificateVerify and Finished:
  ```
  TLS 1.3 RSA-768 leaf, close after Certificate -> error="cert_key_too_small" graded=true   (rule 2a fires)
  TLS 1.3 RSA-768 leaf, stall after Certificate -> error="timeout" graded=false             <- ATTACK WORKED
  ```
  In TLS 1.3 `VerifyConnection` runs right after Certificate (`handshake_client_tls13.go:633`), so `leafRSABits=768` **was** recorded. Rule 2 still wins.
- Impact:
  - A malicious operator only. A stall is server-chosen, and the fact was positively observed, so ranking `timeout` above it discards evidence. The judge ordered rule 2a "after rule 2" to keep timeouts honest. Nothing in the ruling needs rule 2 to win when the leaf fact is already known.
  - Ungraded result; no false good grade. INFO.
- Reproduce: `round-4/red-team-poc/go/run-go-poc.sh` (`TestRT4_SubKiloBitLeafEscapesViaTimeoutInTLS13`).
- Fix (optional; D-26 scope):
  - Move rule 2a above rule 2. The condition is a recorded fact and cannot be produced by a timeout. The budget is unchanged: still one dial, still bounded by the 5 s deadline.
  - Test first with this PoC's stall wrapper.
- Confidence: high

### [INFO] A weak RSA key carried in an RSASSA-PSS SubjectPublicKeyInfo (or any key type crypto/tls refuses before `VerifyConnection`) is ungraded
- ID: RED-tls-checker-24
- Severity: INFO
- Location:
  - workers/tls/internal/checker/checker.go:225-233 (`leafRSABits` only sees `*rsa.PublicKey`)
  - Go 1.27.5 `handshake_client.go:1227-1233` (`unsupported type of public key` is returned before `VerifyConnection`)
- Evidence: `TestRT4_UnparsedWeakKeyTypesEscape` and `TestRT4_OpenSSLRSAPSSLeaf`:
  ```
  Go x509 parse of RSA-PSS-768 leaf: err=<nil> alg=0 pub=<nil>
  RSA-PSS SPKI 768-bit leaf (malicious raw server) -> error="handshake_aborted" graded=false   <- ATTACK WORKED
  OpenSSL RSA-PSS-768 leaf -tls1_2 -> error="no_common_params" graded=true                     (honest server: control)
  OpenSSL RSA-PSS-768 leaf -tls1_3 -> error="no_common_params" graded=true                     (honest server: control)
  RSA-16384 leaf -> error="handshake_aborted" (strong key above crypto/tls's 8192-bit cap; recorded, not a weakness)
  ```
- Impact:
  - Honest servers with such keys refuse our ClientHello before sending a certificate and still get F. Only a hand-crafted server that sends a certificate our client cannot use escapes.
  - Same class as RED-22. A DSA leaf could not be tested: OpenSSL 4.1.1 here rejects `dsa_paramgen_bits`. By source it takes the same `unsupported type` path.
  - INFO; belongs with D-25 and D-26.
- Reproduce: `round-4/red-team-poc/go/run-go-poc.sh` (`TestRT4_UnparsedWeakKeyTypesEscape`, `TestRT4_OpenSSLRSAPSSLeaf`).
- Fix: none required now. If D-26 adds partial facts, include "certificate key type not supported by standard clients" as an honest ungraded reason. Do not parse PSS SPKIs ourselves (no new primitive/parser).
- Confidence: high

### [LOW] `dod:committable` step 2b is bypassed when `git diff` is blind to the index/working-tree difference (assume-unchanged, skip-worktree, clean filter)
- ID: RED-tls-checker-25
- Severity: LOW
- Location: scripts/dod-committable.sh:48 (step 2b `git diff --cached --quiet || git diff --quiet`), :56-62 (copy reads working-tree bytes), :107 (`gitleaks dir` over the copy)
- Evidence: `round-4/red-team-poc/script/poc-output.txt`. The unmodified script runs in throwaway repos; the secret is random and generated at run time:
  ```
  Q0 (round-3 P1): exit=1 'FAIL dod:committable: partially staged changes ...'           (fix 3 holds)
  Q1 assume-unchanged: git diff --cached --quiet -> 1; git diff --quiet -> 0
      exit=0 'OK: dod:committable passed for 9 committable files'; index holds the key: 1 line(s)   <- ATTACK WORKED
  Q2 skip-worktree:    same, exit=0, index holds the key                                            <- ATTACK WORKED
  Q3 clean filter (filter.poc.clean in .git/config + committable `.gitattributes`), fully staged with `git add -A`:
      exit=0, index holds the key; the working tree never contains it                              <- ATTACK WORKED
  Q4 control, fully staged secret: exit=1 'leaks found: 1'
  ```
- Impact:
  - The ruled guard assumes that `git diff --quiet` exit 0 means "the index equals the working tree". It does not:
    - `git diff` skips assume-unchanged and skip-worktree entries;
    - it compares the working tree after the clean filter.
  - The gate then scans and builds the working-tree bytes, while `git commit` records the index. The RED-18 outcome (a staged secret passes the only pre-push committable scan) comes back.
  - Q3 also breaks the header's `git add -A` claim: with a clean filter, even a fully staged commit differs from the gated tree.
  - All three need a deliberate local git setting. skip-worktree is also set by `git sparse-checkout`, and clean filters come from tools such as git-lfs or git-crypt. CI `gitleaks git` still scans the pushed commit.
  - Rated LOW, the same as RED-18, of which this is a bypass.
- Reproduce: `.reviews/tls-checker/round-4/red-team-poc/script/run-dod-committable-poc.sh` (Q1-Q3).
- Fix (failing test first: add Q1-Q3 to `apps/web/src/lib/dod-committable.test.ts`):
  1. Scan what the commit records, not only the working tree. Add `gitleaks git --staged --no-banner --redact` (pre-commit mode) next to step 6. That catches Q1-Q3 because the secret is in the index.
  2. And/or refuse index flags: fail if `git ls-files -v` shows any lowercase tag (assume-unchanged) or an `S` tag (skip-worktree).
  3. And/or refuse when `git check-attr filter -- <committable files>` reports any filter.
  4. Keep "never stage/commit/stash/worktree".
- Confidence: high

---

## Summary

| Severity | Count | IDs |
| --- | --- | --- |
| CRITICAL | 0 | |
| HIGH | 0 | |
| MEDIUM | 0 | |
| LOW | 1 | RED-tls-checker-25 |
| INFO | 3 | RED-tls-checker-22, RED-tls-checker-23, RED-tls-checker-24 |

Round-3 fixes verified from the attacker side:
- SEC-27: every honest RSA<1024 server tested gets `cert_key_too_small`, F, `weak_key`. The 1023/1024 boundary is exact. Chain-order tricks neither escape nor create a false F.
- TE-r3-2/DA-15: not re-attacked beyond the RT3 large-CA-list control, which still passes.
- RED-18: P1/Q0 now fail closed.
- No SSRF path found: 0 certificate-driven fetches on darwin on the new code paths; all earlier SSRF, rebinding and IPv6 PoCs pass.
- No new rate-limit bypass beyond the deferred D-14/D-15.
- No UI injection.
