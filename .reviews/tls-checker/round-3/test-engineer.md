# tls-checker round 3: test-engineer findings

Date: 2026-12-15. Branch `feat/tls-checker`, uncommitted working tree. No application file was modified.
New tests live in `.reviews/tls-checker/round-3/adversarial/`:

| Path | What | How to run |
| --- | --- | --- |
| `adversarial/go/zz_r3_adversarial_test.go` | Classification attacks (weak leaf keys, real OpenSSL servers, alert samples, local-abort, oversized messages, order) | `adversarial/go/run-go.sh` (`go test -race -overlay`, package `internal/checker`) |
| `adversarial/mutation/mutate.py` | 19 mutants of `classifyHandshake` / `looksLikeTLSRecord` against the builder's tests | `python3 adversarial/mutation/mutate.py` |
| `adversarial/ts/r3.test.ts` | XFF port stripping, scope note, failure copy, graded set, response schema | `node_modules/.bin/vitest run --config .reviews/tls-checker/round-3/adversarial/ts/vitest.config.mts` |
| `adversarial/dod/probe.sh` | `dod-committable.sh`: git-state diff on the real repo + ignore scenarios in a scratch repo copy | `probe.sh real`, `probe.sh <scenario>` |

## Baseline (my own runs)

| Check | Result |
| --- | --- |
| `go test -race -count=1 ./...` (workers/tls) | PASS, 6/6 packages |
| `npm test` | PASS: web 185/185, shared 252/252; coverage gates met (shared 99.36/99.05/100/100, web 98.73/94.95/96.92/100) |
| Go coverage `internal/` | 98.2 %; `classifyHandshake`, `peerAlert`, `serverVersionBelowTLS10`, `isOversizedHandshakeMessage`, `looksLikeTLSRecord` all 100 % |
| Fixtures | 8 rule folders, each has positive (2-4), negative (1-4) and `golden.json`; golden test passes |
| `scripts/dod-committable.sh` on the real repo | exit 0; git state (index hash, HEAD, refs, logs, packed-refs, worktrees, info/exclude, .gitignore, object count) **unchanged**; no leftover temp copy |
| e2e | Not re-run (needs Redis + the qr_e2e worker); builder reports 11/11 |

Acceptance criteria without a test: none new. The ones that cannot be unit-tested (`npm run dod`, egress firewall)
are as in round 2.

## Results of the new tests

| Test | Result |
| --- | --- |
| `TestR3_SubRSA1024LeafMustNotBeUngraded` (RSA-512/768 leaf; TLS 1.2 ECDHE-RSA, TLS 1.2 RSA-kex, TLS 1.3) | **FAIL 6/6**: `handshake_aborted` (ungraded) |
| `TestR3_OpenSSLUnusualLeafKeys` (real `openssl s_server`) | **FAIL** rsa768 TLS 1.2 + 1.3 (`handshake_aborted`); rsa1024 control: observed (F weak_key); ec-P-224: `no_common_params` (F); ed448: `no_common_params` (F); ec-P-256 control: observed |
| `TestR3_LargeCertificateRequestIsNotGradedNotTLS` (TLS 1.2, CA list 65,530 B) | **FAIL**: `not_tls` (F) while `openssl s_client` reports `CONNECTION ESTABLISHED` |
| `TestR3_ClassificationSamples` (17 samples) | PASS: alert 40/70 with SSL3/TLS1.0 record versions and split over TCP segments -> `no_common_params`; warning-level alert, close_notify, fatal close_notify, 42, 116, oversized record header, `0x16`-then-close, server picks unoffered RC4 (our local alert) and draft version 7f1c -> `handshake_aborted`; SSLv2 hello, SMTP banner, PROXY v2 signature -> `not_tls`; SSL 3.0 via `supported_versions` -> `no_common_params`. One connection per check in every case. |
| `TestR3_AlertAfterServerHelloBeforeCert` | `no_common_params` (see INFO-5) |
| `TestR3_NonTLSThenStallOrder` | `not_tls`: a 9-byte non-TLS prefix is enough for crypto/tls to fail before the deadline |
| `r3.test.ts` (34) | 33 PASS, 1 FAIL (INFO-4) |
| Mutation (19 mutants) | 16 KILLED. Survivors: `ctx.Err()` removed from rule 2 (LOW-3), `written > 0` removed from rule 4 (both outcomes ungraded, equivalent for grading), `v < TLS10` -> `<=` (equivalent: 0x0301 is never "unsupported"). Builder's `!f.certSeen` mutant is killed, confirmed. |
| `dod-committable` scenarios (scratch repo copy) | Bundle ignored -> step 1 FAIL; bundle tampered -> step 2 FAIL; Go source ignored -> step 4 FAIL; Go golden ignored -> step 4 FAIL; TS fixture golden ignored -> step 5 FAIL; `apps/web/e2e/constants.ts` ignored -> step 5 FAIL (typecheck). **Passes (exit 0)** with all of `cmd/tlse2e/*.go` ignored, with `openssl-crosscheck.sh` ignored, and with `eslint.config.mjs` ignored (LOW-2). |

XFF (SEC-17) held: `:1`, `:65535`, `:00443`, `[v6]:1`, `[::ffff:a.b.c.d]:443` and upper-case hex are stripped. `:0`, `:65536`,
`:123456`, `:`, `:-1`, `:+80`, `: 80`, `[v6]` without a port, `[v6]:`, `[fe80::1%en0]:443`, `[[v6]]:443`, `[v6]:443:443`,
`999.1.1.1:80` and `a.b.c.d:80:80` all give `null`. Bare IPv6 is never stripped (`2001:db8::7:443`, `::1:80`, an
8-group address ending in `443` stay as they are). Non-Latin-1 digits cannot reach `clientIp`, because the Headers API throws on them.
All port variants of one client map to one identity, and IPv6 variants map to one /64. A client-controlled prefix entry cannot steer the identity.
Scope note: `null` for every error code without an observation. `client_cert_required` copy: says "not graded" and
no longer claims that nothing was observed. Graded set = {`not_tls`, `no_common_params`}, and `gradeTls` agrees for every code.

---

### [HIGH] RSA keys under 1024 bits escape their F: an observed weak-key leaf is reported as ungraded `handshake_aborted`
- ID: TE-tls-checker-r3-1
- Severity: HIGH (a false negative of detection rule `tls.cert.weak-key`. Under my brief, a detection FN is HIGH. See the note on precedent below.)
- Location: `workers/tls/internal/checker/checker.go:274-292` (`classifyHandshake`, rule 8 default), together with Go's `rsa1024min` default (go.mod `go 1.26`)
- Evidence: crypto/tls (Go >= 1.24) refuses to use an RSA public key under 1024 bits. It does so **after** the Certificate message was parsed and `VerifyConnection` ran (`certSeen == true`). Raw errors seen with the checker's own client config:
  `tls: invalid signature by the server certificate: crypto/rsa: 768-bit keys are insecure` (TLS 1.2 ECDHE-RSA),
  `crypto/rsa: 768-bit keys are insecure` (TLS 1.2 RSA key transport), `tls: certificate used with invalid signature algorithm` (TLS 1.3 with RSA-512).
  `Check` returns `{Observation:<nil> Error:handshake_aborted}` in all 6 in-process cases, and also against a real
  `openssl s_server` with an RSA-768 key (TLS 1.2 and TLS 1.3). Controls in the same test: an RSA-1024 leaf is observed (graded F
  `weak_key`) and an EC P-224 leaf gives `no_common_params` (F). Under the rubric (§4), RSA < 2048 is F. In round 2 the same
  servers got F (by the old fallthrough to `not_tls`), so round 3 is a regression: the weakest keys are now the only weak keys that get **no**
  grade. The UI then says "please try again later", which can never help for a deterministic certificate property.
- Impact: a public server with a 512/768-bit RSA certificate gets no grade and no `tls.cert.weak-key` finding, while a
  1024-bit one gets F. Customers and Reports see "no grade" for the most broken certificates (legacy appliances, embedded admin UIs).
  It is not exploitable by a third party, but the grade inverts the rubric's ordering.
- Reproduce: `.reviews/tls-checker/round-3/adversarial/go/run-go.sh -run 'TestR3_(SubRSA1024|OpenSSLUnusual)'`
- Fix (failing test first: the two tests above). Pick one of these:
  (a) Record in `VerifyConnection` whether the leaf is RSA with `N.BitLen() < 1024` (it already has `cs.PeerCertificates[0]`), and in
  `classifyHandshake` return a graded outcome when that flag is set. This can be a new graded code such as `weak_key_rejected`
  (F, reason `weak_key`, copy "The certificate key is too small for standard clients"), or it can reuse `no_common_params` with honest copy. The order must put this before rule 8 and after rule 2.
  (b) Set `//go:debug rsa1024min=0` in `cmd/tlsworker` (an observation-only client, so no data is sent) so that the handshake completes and the
  existing `weak_key` row grades it. This needs an ADR note because it changes a crypto/tls default (it is configuration, not a primitive).
  (a) keeps the current Go default and is the smaller change. Either way, add a Go golden.
- Note on precedent: the judge rated the DA-9 class MEDIUM because the letter was right and only the text was wrong. Here the **letter is lost**
  (F becomes no grade), which is why I keep HIGH.
- Confidence: high

### [LOW] PCR-16's string match grades a crypto/tls client limit as F "did not answer with TLS"
- ID: TE-tls-checker-r3-2
- Severity: LOW (a false positive, but only for a ~25-byte window of CertificateRequest sizes, so in practice it is very rare)
- Location: `workers/tls/internal/checker/checker.go:294-305` (`isOversizedHandshakeMessage`) and rule 1 at `:276`
- Evidence: `isOversizedHandshakeMessage` matches **any** "handshake message of length N exceeds maximum of M". For every
  message except Certificate, Go's limit is 65,536 bytes, while OpenSSL and BoringSSL accept up to 100 KiB. A healthy TLS 1.2 server with
  optional client auth and a valid certificate_authorities list of 65,530 bytes (the list has a 16-bit length, so it is legal) sends a 65,557-byte
  CertificateRequest. Results: raw `tls: handshake message of length 65557 bytes exceeds maximum of 65536 bytes`, checker
  `{Error:not_tls}` (F, "The server on port 443 did not answer with TLS."), `openssl s_client` `CONNECTION ESTABLISHED, TLSv1.2`.
  The server's certificate was already seen (in TLS 1.2 the Certificate message comes before CertificateRequest). PCR-16's rationale ("an F-grade server could launder its
  grade by padding its chain") also covers less than it claims: a server can launder just as easily with an alert after the certificate (RED-14,
  inherent).
- Impact: a working server can be published as F with false copy. Its operator cannot see why.
- Reproduce: `run-go.sh -run TestR3_LargeCertificateRequestIsNotGradedNotTLS`
- Fix: match only the certificate-message limit (`exceeds maximum of 262144 bytes`, i.e. `maxHandshakeCertificateMsg`, which equals
  our read cap and is the cert-chain-bomb case PCR-16 is about). Let any other oversized message fall to `handshake_aborted`. Pin both with a test. The judge should ratify PCR-16 only in that narrowed form.
- Confidence: high (behaviour); low (real-world frequency)

### [LOW] `dod-committable.sh` does not cover lint, e2e or the OpenSSL cross-check, so some ignored inputs still pass
- ID: TE-tls-checker-r3-3
- Severity: LOW
- Location: `scripts/dod-committable.sh` steps 4-5
- Evidence: in a scratch copy of the repo (`adversarial/dod/probe.sh`), adding these entries to `.git/info/exclude` makes the script **exit 0**:
  all of `workers/tls/cmd/tlse2e/*.go` (the package disappears from `./...`, so `go vet -tags qr_e2e ./...` has nothing to check);
  `workers/tls/openssl-crosscheck.sh` (used by `npm run go:integration` and the CI `openssl-crosscheck` job); and
  `eslint.config.mjs` (`npm run lint`). The guard does catch ignored Go sources and goldens, TS fixtures and e2e TS files (step 5 typecheck),
  a missing bundle negation and a tampered bundle.
- Impact: DoD items 1 (lint, e2e) and 2 (integration) can still pass only in the working tree, which is the same class as SEC-15. It is limited to
  files that no build or unit test reads.
- Reproduce: `SCRATCH=<dir> .reviews/tls-checker/round-3/adversarial/dod/probe.sh exclude-qr-e2e-go` (likewise `exclude-crosscheck`, `exclude-eslint`). Baseline `probe.sh none` exits 0.
- Fix: in the copy, also run `go build -tags qr_e2e ./cmd/tlse2e` (this fails when the package is missing), `npm run lint`, and a check that every
  script that `package.json` and `.github/workflows/*.yml` invoke exists in the copy. Alternatively, fail if `git ls-files -oi --exclude-standard` lists anything outside
  a small allowlist (node_modules, coverage, .next, .env*).
- Confidence: high

### [LOW] Rule 2's `ctx.Err() != nil` arm is untested (surviving mutant)
- ID: TE-tls-checker-r3-4
- Severity: LOW
- Location: `workers/tls/internal/checker/checker.go:278`
- Evidence: `mutate.py` reports "SURVIVED drop ctx.Err in timeout": with `|| ctx.Err() != nil` removed, every checker test passes. The arm
  matters when the parent job context is **cancelled** (worker shutdown, client gone). crypto/tls then returns `context.Canceled`, which
  `isTimeout` does not match, so the result depends on whatever bytes were read.
- Impact: a regression here could turn a cancelled check into `handshake_aborted` or, with non-TLS bytes already read, a graded `not_tls`.
- Reproduce: `python3 .reviews/tls-checker/round-3/adversarial/mutation/mutate.py "drop ctx.Err in timeout"`
- Fix: add a test that cancels the parent context while a raw server has sent valid TLS bytes and stalls, and assert `timeout` (or, if a
  cancelled job should be `internal`, decide that and assert it).
- Confidence: high

### [INFO] The response schema accepts `status: "failed"` + `error` + `tls` together
- ID: TE-tls-checker-r3-5
- Severity: INFO
- Location: `packages/shared/src/tls-check.ts:303-308` (`TlsCheckResponseSchema`), consumer of `scopeNoteFor` in `check-result.tsx`
- Evidence: `r3.test.ts` "rejects status failed + error + tls": `safeParse(...)` succeeds (`expected true to be false`). `scopeNoteFor`
  keys only on `r.tls`, so such a record would show the scope note on a failed check. Only `store.ts` writes results, and it is consistent today.
- Impact: none today. Defence in depth for T2 (D-21 territory).
- Reproduce: run the TS suite above.
- Fix: add a `superRefine` to the schema: `error` excludes `tls`, and `status: "failed"` requires `error`. Can go with D-21.
- Confidence: high

### [INFO] Alert 40 after an agreed ServerHello (before the certificate) is `no_common_params` with "refused every ... offered"
- ID: TE-tls-checker-r3-6
- Severity: INFO
- Location: `checker.go:286` (rule 6)
- Evidence: `TestR3_AlertAfterServerHelloBeforeCert`: a ServerHello that selects `ECDHE-ECDSA-AES128-GCM` followed by a fatal alert 40 gives
  `no_common_params`. The parameters were in fact agreed, so the copy is inaccurate, but the server is broken either way (F per the verdict's rule 6).
- Fix: optional: set a flag when a ServerHello was processed (e.g. `GetClientCertificate`/`VerifyConnection` are too late. `cappedConn` could note
  that a second record arrived), or reword the copy to "refused the connection parameters". No action needed for SHIP.
- Confidence: high

### [INFO] Servers that only offer what Go cannot negotiate get F (`no_common_params`)
- ID: TE-tls-checker-r3-7
- Severity: INFO
- Evidence: OpenSSL server with an Ed448-only leaf: `no_common_params` on TLS 1.2 and 1.3. The same class as DA-12 (brainpool), plus DHE-only,
  CCM-only and FFDHE-only servers, which our client never offers. Browsers cannot reach these servers either, so F is consistent with "a standard client".
- Fix: none. Optionally extend D-25's copy hint ("uses only algorithms that standard browsers do not support").
- Confidence: medium

## Counts

CRITICAL 0, HIGH 1 (TE-r3-1), MEDIUM 0, LOW 3 (TE-r3-2, TE-r3-3, TE-r3-4), INFO 3 (TE-r3-5, TE-r3-6, TE-r3-7).
