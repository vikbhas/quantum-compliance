# tls-checker round 1: devils-advocate

Date: 2026-12-14. Branch `feat/tls-checker`, uncommitted working tree. No application code was changed.
Inputs: plan, ADR 0002, build log, `test-engineer.md` (+ `adversarial/`), `security-auditor.md`,
`red-team.md` (+ `red-team-poc/`), and the code under `workers/tls`, `packages/shared`, `apps/web/src`.

## What I ran (my own reproductions)

PoCs are in `.reviews/tls-checker/round-1/devils-advocate-poc/` (see its README). Output: `go-poc-output.txt`.

| Check | Result |
| --- | --- |
| go1.27.5 client, default suites vs a TLS 1.2 RSA-kex-only server | `remote error: tls: handshake failure` (confirms TE-1) |
| Same, with `CipherSuites = tls.CipherSuites() + tls.InsecureCipherSuites()` | OK, `TLS_RSA_WITH_AES_128_GCM_SHA256`, curve 0. No GODEBUG needed |
| Same explicit list vs a 3DES-only server | OK, `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA` |
| Same explicit list vs a server that lists `TLS_RSA_WITH_AES_128_CBC_SHA` first and also ECDHE-GCM | ECDHE-GCM is chosen. Go orders insecure suites last, so the wider list does not cause a downgrade |
| Server with TLS 1.0 to 1.3 enabled | negotiated `0x0304` with X25519MLKEM768, so the grade is **A** (DA-tls-checker-4) |
| Size of the checker's ClientHello | **1500 bytes**, which is more than one 1460-byte MSS (DA-tls-checker-5) |
| Leaf-only chain (intermediate omitted, AIA present) | `x509: certificate signed by unknown authority` (DA-tls-checker-3) |
| Empty root pool | same error for every certificate (DA-tls-checker-2) |
| **macOS: `leaf.Verify` with `Roots: nil` (as in production `checker.go:156`)** | **`AIA fetch received: GET /inter.cer` on a 127.0.0.1 listener named in the cert** (DA-tls-checker-1) |
| macOS: same with `Roots: x509.SystemCertPool()` | same fetch (the system pool also uses the platform verifier) |
| `x509.PublicKeyAlgorithm(5).String()` on go1.27.5 | `"ML-DSA"` (plan change request 8 holds) |
| Web: 13 concurrent POSTs for one host, then the dedupe key expires | 12x202, 1x429, **1 job**. A third, legitimate visitor gets `429 retryAfterSeconds:3590` (DA-tls-checker-6) |

---

## Part A: rulings on every finding

Stance key: AGREE, DISPUTE, SEVERITY-CHANGE (old -> new), MERGE (duplicate -> canonical ID).

### Duplicate clusters (one finding each for the judge)

| Canonical | Duplicates | Final severity | Note |
| --- | --- | --- | --- |
| SEC-tls-checker-1 | RED-tls-checker-1 | MEDIUM | `TRUSTED_PROXY_HOPS` default 0 makes one shared bucket |
| SEC-tls-checker-2 | TE-tls-checker-5, RED-tls-checker-2 | MEDIUM | IPv6 /128 keying |
| SEC-tls-checker-3 | RED-tls-checker-3 (+ DA-tls-checker-6 is related, not a duplicate) | LOW | per-name, not per-address, target cap |
| SEC-tls-checker-4 | TE-tls-checker-11, RED-tls-checker-5 | LOW | IPv6 special-purpose gaps. One fix: the `2000::/3` allowlist |
| SEC-tls-checker-7 | RED-tls-checker-4 | INFO | dedupe shares the checkId |
| TE-tls-checker-12 | SEC-tls-checker-13 | LOW | OpenSSL cross-check skips in CI |

### test-engineer

- **TE-1 (legacy servers unobservable): SEVERITY-CHANGE HIGH -> MEDIUM. Fix it in this round.**
  The evidence is real and I reproduced it (table above). The **grade** is correct, though: F. The defects are
  the wrong message ("did not complete a TLS handshake" for a server that speaks TLS) and the missing findings.
  Nobody receives a falsely *safe* grade, so this is not HIGH. It still undermines trust in a sales funnel, and
  the fix is small.
  *Does widening the cipher list conflict with the rules?* No, with one limit:
  - "One normal TLS handshake" (CLAUDE.md, plan §1) forbids enumeration and extra connections. It does not
    restrict the contents of the single ClientHello. OpenSSL's `DEFAULT` list still offers `TLS_RSA_*`
    AES suites, so offering RSA-kex is "normal" client behaviour. 3DES is less normal, but it is still one handshake.
  - "Standard library only / never implement primitives": `tls.InsecureCipherSuites()` is stdlib. This is
    client configuration, not a primitive. No conflict.
  - Grade side effect: none for servers that honour client order, because Go sorts insecure suites last
    (reproduced). A server that uses its own order and *prefers* 3DES or RSA-kex will now be graded on that
    choice. That is a true statement about the server.
  - **The wider list alone is not enough.** Go has never implemented finite-field DHE, and it has no SSLv3, RC4-only
    or export support worth offering. Some servers will always fail. So adopt both:
    (a) offer `tls.CipherSuites()` plus RSA-kex AES suites (plus 3DES if the judge accepts it; I would leave RC4 out); and
    (b) add a graded **legacy-only outcome**. When the handshake fails with a TLS alert from the server
    (`errors.As(err, &tls.AlertError)`, codes 40 `handshake_failure`, 70 `protocol_version`, 71
    `insufficient_security`), return a distinct code, for example `no_common_params`. Grade it F with a finding
    such as "server refused every parameter set a modern client offers". Keep `not_tls` for non-TLS bytes. This
    is still one handshake and contains no enumeration.
  - The judge must decide TE-9 in the same round, because (a) makes it reachable.
- **TE-2 (pure MLKEM1024): SEVERITY-CHANGE HIGH -> LOW.** The behaviour is real, but the harm is mostly unreachable.
  Browsers do not offer pure ML-KEM, so a public site that supports *only* pure MLKEM1024 cannot be reached by any
  browser, and F "handshake failed" describes it accurately. A server that supports MLKEM1024 *and* a hybrid
  already negotiates the hybrid with us and gets A. The only mis-grade is MLKEM1024 plus classical with no hybrid
  (B instead of A), and I know of no such public deployment. "The EU audience is most likely to deploy it" is
  backwards: BSI TR-02102 and ANSSI recommend *hybrid* KEMs, and CNSA 2.0 is a US profile. The fix is cheap
  (offer 514, add it to the enum), so do it, but it does not block SHIP.
- **TE-3 (immediate close graded F): AGREE MEDIUM. DISPUTE the proposed fix.** Reclassifying "EOF before any
  server byte" as `connect_failed` (no grade) would hide the most PQ-relevant failure: a middlebox or server that
  resets on our 1500-byte PQ ClientHello. See DA-tls-checker-5. Use a distinct code with honest text instead.
- **TE-4 (mTLS: TLS 1.2 F vs TLS 1.3 observed): SEVERITY-CHANGE MEDIUM -> LOW.** This is real, but mTLS-required on
  443 of a domain a visitor types into a free web checker is rare, and it gives a too-harsh grade, not a
  falsely safe one. It shares its fix with TE-1(b): capture the facts in `VerifyConnection`, which already runs.
- **TE-5: MERGE -> SEC-2.**
- **TE-6 (SSRF e2e only covers zod): SEVERITY-CHANGE MEDIUM -> LOW. DISPUTE part of the impact.** The claim "a
  regression in `server.NewWorker` wiring passes every test" is wrong. `TestNewWorker`
  (`internal/server/server_test.go:301-311`) builds the production worker with a resolver that answers
  `169.254.169.254` and asserts `{"error":"no_public_address"}` end to end through the HTTP handler. What remains
  valid: the Playwright SSRF test asserts on dedupe keys instead of the BullMQ job count, and no e2e test reaches
  netguard. That is a test-quality gap, so LOW.
- **TE-7 (unknown group marked vulnerable): SEVERITY-CHANGE LOW -> INFO.** This is unreachable, not just unlikely.
  crypto/tls aborts the handshake ("server selected unsupported group/curve") when the server picks a group the
  client did not offer, so `kexGroup:"unknown"` can never come out of a successful Go handshake. Keep the cheap fix.
- **TE-8 (NaN dates fail open): AGREE LOW.**
- **TE-9 (RSA-kex AEAD graded C): AGREE LOW, now coupled to TE-1.** Recommendation for the judge: add reason
  `no_forward_secrecy`, capped at **E**. With RSA key transport, any later compromise of the certificate key,
  classical or quantum, decrypts every recorded session. That makes it a worse harvest-now-decrypt-later
  exposure than ECDHE. The finding text should say so.
- **TE-10 (schema accepts impossible combinations): AGREE LOW.**
- **TE-11: MERGE -> SEC-4.**
- **TE-12: AGREE LOW (canonical; SEC-13 merged).** Go-vs-Go tests already pin X25519MLKEM768 detection, so a
  regression *in our code* is caught. The OpenSSL step adds interop evidence only, which keeps this at LOW.
- **TE-13 (fixtures prove the grader, not the pipeline): AGREE INFO.** One addition: Go rejects RSA keys under
  1024 bits during the handshake, so `tls.cert.weak-key` can only fire for RSA 1024-2047 in production.
- **TE-14 (polling gives up at 20 s): AGREE INFO.**

### security-auditor

- **SEC-1: AGREE MEDIUM (canonical; RED-1 merged, see below).** Fix (a), required in production with an explicit
  value, plus RED-1's fix (b), a separate higher ceiling for the "unknown" bucket. With both, a misconfiguration
  costs protection but cannot cause a lockout.
- **SEC-2: AGREE MEDIUM (canonical for TE-5 and RED-2).** Add RED-2's point to the impact: the real damage is filling
  the global 500-job queue, which gives everyone `503 busy`, because the queue has no per-client fairness.
- **SEC-3: AGREE LOW (canonical for RED-3).** Additional evidence: the 12/hour per-host cap is redundant with the
  5-minute dedupe (at most 12 dedupe windows per hour), so it adds no anti-amplification beyond the dedupe. Its
  only new effect is DA-tls-checker-6.
- **SEC-4: AGREE LOW (canonical for TE-11 and RED-5).** Prefer the single rule "IPv6 must be inside `2000::/3`" plus
  `3fff::/20` over listing more prefixes.
- **SEC-5 (cleartext worker token / Redis): AGREE LOW.**
- **SEC-6 (R1 traceability not implemented): AGREE LOW.** This is plan-vs-code drift: the threat model claims a
  control that does not exist. Either implement it or remove R1 from the plan.
- **SEC-7: AGREE INFO (canonical; RED-4 merged).** Recommend the cheap resolution: change plan §6 and threat I2
  to "the checkId is the capability for one host and 5-minute window". Do not add aliasing machinery for a
  result made of public TLS facts.
- **SEC-8 (Quad9): AGREE INFO.** For an "EU data residency" product, default to an EU-operated resolver (or
  require the operator to set `TLS_WORKER_DNS` explicitly) and record it as a processor.
- **SEC-9: AGREE INFO.**
- **SEC-10 (InsecureSkipVerify ruling): DISPUTE the scope of the ruling.** "No data is ever sent" is true for the
  TLS connection, but **not for the host OS**. On macOS (and Windows), `leaf.Verify` with nil or system roots
  uses the platform verifier, which makes an HTTP GET to the AIA URL that the attacker put in the
  certificate. See DA-tls-checker-1. The ruling holds only for Linux builds.
- **SEC-11 (semgrep suppressions): AGREE.** See the builder items below.
- **SEC-12 (qr_e2e seam): AGREE INFO.**
- **SEC-13: MERGE -> TE-12 (LOW).**
- **SEC-14 (Redis tag pin): AGREE INFO.**

### red-team

- **RED-1: MERGE -> SEC-1, SEVERITY-CHANGE HIGH -> MEDIUM.** The PoC is valid and the attack is cheap. Against
  HIGH: availability of a free lead-generation tool only, no data exposure, no deployment exists yet, and a
  one-line env requirement fixes it. It must still be fixed before SHIP, because the ADR presents the dangerous
  default as intended ("fails limited").
- **RED-2: MERGE -> SEC-2.**
- **RED-3: MERGE -> SEC-3.**
- **RED-4: MERGE -> SEC-7, SEVERITY-CHANGE LOW -> INFO.** "Someone checked public host X in the last 5 minutes" is a
  negligible oracle for a tool whose input is a public hostname.
- **RED-5: MERGE -> SEC-4.**
- **RED-6 (spoofed XFF when the app is reachable directly): AGREE LOW.** Deployment documentation.
- **RED-7 (no server-side slot deadline): AGREE INFO.**
- **RED-8 (controls that held): AGREE INFO.** I repeated none of these; the evidence is good.

---

## Builder items for the judge

1. **Semgrep suppressions** (`workers/tls/internal/checker/helpers_test.go:56,58`,
   `go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key`): **AGREE, false positive.** Both are in
   `_test.go`, generate detection *inputs* in memory, and name the exact rule. SEC confirmed both are needed
   (the rule also fires on 2048). Record the ruling in `docs/decisions/`. One condition: no `nosemgrep` with
   this rule ID may appear in a non-test file.
2. **Scaffold deferrals SEC-scaffold-3, -9, -r2-1, -r2-2: AGREE closed.** SEC verified each control. I checked
   `csp.ts`/`proxy.ts`: nonce plus `'strict-dynamic'`, no `'unsafe-inline'` script in production, and the matcher
   skips prefetch requests as Next.js recommends. I also checked the `env.ts` https rule.
3. **Plan change requests:**
   - PCR-1 (token on every address): ACCEPT. Stricter.
   - PCR-2 (`::/96` deny): ACCEPT. Extend with the `2000::/3` rule (SEC-4).
   - PCR-3 (WHATWG host parser): ACCEPT. The Go `ValidateHost` is authoritative. Any difference between browser
     URL parsers only changes which error the user sees.
   - PCR-4 (`tsx` as a runtime dependency): ACCEPT AS TEMPORARY. It adds a transpiler and esbuild's native binary to
     the production dependency tree. Track "bundle the consumer" as a follow-up in `docs/decisions/`.
   - PCR-5 (all body errors return `invalid_host`): ACCEPT. Note that these junk requests are the cheapest way to
     drain the shared bucket in SEC-1, and they are not logged with a client key (SEC-6).
   - PCR-6 (scaffold deferrals closed here): ACCEPT (item 2).
   - PCR-7 (separate `cmd/tlse2e` binary): ACCEPT.
   - PCR-8 (ML-DSA matched by name): ACCEPT. I verified `String()=="ML-DSA"` on go1.27.5. Add a unit test that pins
     this string, so a future rename fails loudly instead of quietly mapping to `"unknown"`.
   - PCR-9 (wiring excluded from the coverage gate): ACCEPT. `deps.ts` and `main.ts` contain only construction
     code. The logic (`consumer.ts`, `workerClient`, handlers) stays inside the gate.

---

## Part B: what everyone missed

### [MEDIUM] On macOS/Windows the checker sends HTTP to an attacker-chosen URL during certificate verification
- ID: DA-tls-checker-1
- Severity: MEDIUM (HIGH if any deployment target is not Linux)
- Location: workers/tls/internal/checker/checker.go:156 (`leaf.Verify(x509.VerifyOptions{Roots: roots, ...})`, with `roots == nil` in production, `server.go:174,192`)
- Evidence: `devils-advocate-poc/go_aia_rootsnil_poc_test.go.txt` on macOS arm64, go1.27.5. A leaf whose
  `IssuingCertificateURL` is `http://127.0.0.1:<port>/inter.cer`, verified with `Roots: nil`:
  `AIA fetch received: GET /inter.cer` ... `AIA/OCSP fetches to loopback=1`. The result is the same with
  `Roots: x509.SystemCertPool()` (`go_aia_systempool_poc_test.go.txt`). On darwin, Go delegates to
  Security.framework, which follows AIA. The OS makes the request, outside `netguard` and outside `Dialer.Control`.
- Impact: Anyone who can get a domain checked serves a certificate whose AIA URL points at loopback, the LAN
  or metadata. The machine running the worker then makes a blind HTTP GET there. This breaks the plan's
  invariants "No HTTP requests of any kind" (§1, §5.5) and "all outbound traffic goes through netguard". Production
  on Linux is not affected: Go's own verifier never fetches. But the builder, the CI-less local e2e runs and the
  `cmd/tlscheck` CLI all run on macOS developer machines, which have no egress firewall and are on LANs.
  SEC-10's ruling rests on the opposite assumption.
- Reproduce: copy the PoC into an empty module with go1.27.5 on macOS and run `go test -v -run DarwinPlatform`.
- Fix: never verify with nil or system roots. Load an explicit root bundle into a fresh `x509.NewCertPool()`
  (a pinned Mozilla/CCADB PEM shipped with the worker, or a PEM path from env). A pool you build yourself
  always uses Go's pure verifier, on every OS. Add a darwin-runnable test that asserts zero hits on a
  loopback AIA listener. Optionally, refuse to start `tlsworker` when `GOOS != linux` unless an explicit bundle
  is configured. **Do not "fix" incomplete chains by fetching AIA in Go** (see DA-3): that would be the same SSRF.
- Confidence: high (reproduced)

### [MEDIUM] Chain trust depends on whatever root store the host has; an empty store grades every site F
- ID: DA-tls-checker-2
- Severity: MEDIUM
- Location: workers/tls/internal/checker/checker.go:147-158; workers/tls/cmd/tlsworker/main.go (no root check at startup); no Dockerfile yet
- Evidence: an empty pool gives `x509: certificate signed by unknown authority` for every chain (PoC). On Linux,
  `crypto/x509` `root_unix.go` ignores `IsNotExist` errors, so a slim or distroless image without
  `ca-certificates` yields an *empty pool with no error*. Every check then records `chainValid:false`, so
  `cert_untrusted` gives grade F with "The certificate chain is not trusted." Developers on macOS see different
  results (Keychain, platform verifier, AIA chasing), so dev and prod disagree on the same host.
- Impact: One packaging mistake gives every domain, google.com included, a public F with no alert. It also
  makes grades non-reproducible across environments. For a product sold on audit-ready evidence, that is
  worse than an outage.
- Reproduce: PoC `TestIncompleteChain` (third line of output). Code reading of `root_unix.go`.
- Fix: same as DA-1. Use a pinned, versioned root bundle (its version can be recorded in the result for audit
  reproducibility). Add a startup self-test that refuses to start if the pool is empty, plus a `/healthz` check.
  Add a unit test: an empty bundle causes a startup error.
- Confidence: high

### [MEDIUM] A missing intermediate gets F "chain not trusted" although browsers load the site
- ID: DA-tls-checker-3
- Severity: MEDIUM
- Location: workers/tls/internal/checker/checker.go:152-157; packages/shared/src/tls-grade.ts:99 (`cert_untrusted` -> F)
- Evidence: PoC `TestIncompleteChain`. Server sends leaf only: `unknown authority`. Full chain: `<nil>`. Go does
  not fetch AIA intermediates, while Chrome, Edge and Safari do, and Firefox ships preloaded intermediates.
  SSL Labs reports this as "Chain issues: Incomplete" and caps at B, not F.
- Impact: A recurring real-world misconfiguration gets the worst grade and a statement ("not trusted") that the
  visitor can disprove in their own browser. That is the kind of false claim that destroys a free tool's credibility
  with a CISO. It is not a false *safe* grade, so it is MEDIUM.
- Reproduce: PoC above, or any public host that omits its intermediate.
- Fix: When `Verify` fails with `UnknownAuthorityError`, retry it *offline* with an intermediate pool built from a
  pinned CCADB intermediate bundle (data, not network). If that succeeds, record `chainComplete:false,
  chainValid:true` and add reason `cert_chain_incomplete` (cap C or B, judge's choice) with its own finding text.
  No AIA fetch (DA-1). Add a golden case.
- Confidence: high

### [MEDIUM] The A-F letter grades one negotiated handshake but reads like a server-configuration grade
- ID: DA-tls-checker-4
- Severity: MEDIUM (product risk: a "clean" grade that an auditor can contradict)
- Location: apps/web/src/components/check-result.tsx:82-86; apps/web/src/app/page.tsx:10-11; plan §4 rows F (`legacy_tls`) and E (`non_aead_cipher`)
- Evidence: a server with TLS 1.0-1.3 enabled negotiates `0x0304` / X25519MLKEM768 (PoC `TestHidesTLS10`), and
  `gradeTls` returns **A** with no reasons. The rubric's `legacy_tls` and `non_aead_cipher` caps can only fire when
  the server's *best* option is legacy. The UI shows a 6xl "A" with no statement of scope, and the letter scale
  imitates SSL Labs, which does enumerate protocols and suites.
- Impact: A CISO screenshots "A" into a NIS2/DORA evidence pack, and the auditor's own scanner then finds TLS 1.0
  and CBC suites enabled. A misleading clean grade is worse than no grade, and the plan's no-enumeration rule
  (correct for unowned targets) makes this structural. Separately, an A sits next to a "Certificate key is
  breakable by a quantum computer" finding. A reader may take "A" to mean "quantum-ready" when it only covers key exchange.
- Reproduce: PoC `TestHidesTLS10`, then `gradeTls({observation: <that obs>})` gives `A`.
- Fix (UI and copy, no extra handshakes): label it "Grade for a modern client's connection (key exchange,
  protocol, certificate)". Under the grade, always show: "This free check makes one connection. It does not test
  whether older TLS versions or weak ciphers are *also* enabled. A verified-domain deep scan does." Rename the PQ
  line to "Post-quantum key exchange". Add an e2e assertion that the scope text is present. Record in ADR 0002
  that the letter is a negotiated-connection grade, so Reports never reuse it as a configuration grade.
- Confidence: high

### [LOW] PQ-intolerant servers and middleboxes are reported as "not TLS"
- ID: DA-tls-checker-5
- Severity: LOW
- Location: workers/tls/internal/checker/checker.go:192-199; check-result.tsx:28
- Evidence: the checker's ClientHello is **1500 bytes** (PoC `TestClientHelloSize`) because of the X25519MLKEM768
  key share, so it spans two TCP segments. The known 2024 interop failure (servers and middleboxes that cannot
  read a split ClientHello) shows up as a reset or EOF after our hello, which becomes `not_tls`, grade F and "did
  not complete a TLS handshake".
- Impact: For a quantum-readiness product, "your edge breaks when offered ML-KEM" is the most valuable fact it
  could report, and it is currently mislabelled as "not TLS". TE-3's fix would make it worse by hiding it as
  `connect_failed` with no grade. Prevalence is lower now that Chrome has shipped ML-KEM for two years, so LOW.
- Reproduce: a test server that closes after reading the first 1460 bytes returns `not_tls` (same path as TE-3's
  `TestAdvServerDropsMidHandshake`).
- Fix: track bytes read and written in `cappedConn`. If the hello was written and the peer reset or closed before
  sending any byte, return a distinct code (e.g. `reset_after_hello`), with no letter grade and with text that
  names the possible PQ intolerance. A diagnostic second handshake with classical groups would conflict with "one
  handshake per check". The architect may propose it as an ADR change; do not add it silently.
- Confidence: medium

### [LOW] The per-host counter increments before the dedupe claim; 13 parallel requests block checks of a host for up to an hour
- ID: DA-tls-checker-6
- Severity: LOW
- Location: apps/web/src/server/tls-check/handlers.ts:89-108 (`findRecent` -> `checkHost` INCR -> `claimHost`)
- Evidence: `devils-advocate-poc/host-cap-lockout.test.ts` (fails, which means the attack worked):
  `burst statuses 202 x12, 429 ... jobs 1` and then
  `legit visitor after dedupe expiry: 429 {"error":"rate_limited","retryAfterSeconds":3590}`. Every request that
  races past `findRecent` increments the hour bucket, even though only one wins `claimHost` and only one job runs.
- Impact: With 13 parallel requests from two client keys (well inside 10/min each, or one IPv6 /64), anyone can
  stop *everyone* from checking a given domain (a competitor's or a prospect's) for up to 59 minutes, repeatable
  every hour. The cap gives no amplification protection that the dedupe does not already give (SEC-3).
- Reproduce: from `apps/web`: `npx vitest run --config ../../.reviews/tls-checker/round-1/devils-advocate-poc/vitest.config.mts`.
- Fix: increment the host counter only after `claimHost` succeeds, that is, count jobs, not requests. Or drop
  it and replace it with the per-resolved-address cap from SEC-3. Turn the PoC into a unit test.
- Confidence: high

### [LOW] "X25519MLKEM768: no" is shown next to grade A
- ID: DA-tls-checker-7
- Severity: LOW
- Location: apps/web/src/components/check-result.tsx:94-96
- Evidence: the line prints only `tls.x25519mlkem768`. With `kexGroup:"SecP256r1MLKEM768"` or `"SecP384r1MLKEM1024"`,
  `gradeTls` returns A (both are in `PQ_HYBRID_GROUPS`), and the page says "X25519MLKEM768: no".
- Impact: The page contradicts itself on its headline fact. A CISO cannot tell whether the domain is post-quantum
  protected or not.
- Reproduce: render `CheckResult` with the `SecP384r1MLKEM1024` golden observation.
- Fix: show "Post-quantum key exchange: yes (SecP384r1MLKEM1024)" based on `isPqHybridGroup(kexGroup)`, and keep
  the raw group in the details list. Update e2e selector `pq-status`.
- Confidence: high

### [INFO] The result describes one address seen from Quad9's vantage point, but does not say so
- ID: DA-tls-checker-8
- Severity: INFO
- Location: workers/tls/internal/netguard/netguard.go (pins `answers[0]`); check-result.tsx (does not render `resolvedFamily`)
- Evidence: `Resolve` returns `answers[0]` and the observation carries `resolvedFamily`, which the UI never shows.
  GeoDNS/CDN hosts and dual-stack hosts with different edges (PQ on IPv6, classical on IPv4, or the reverse) are
  graded on one edge chosen by the resolver's location and RFC 6724 order. The 5-minute dedupe then serves that
  result to everyone.
- Impact: Two visitors, or the same visitor and their auditor, can get different grades for the same domain
  with no explanation.
- Fix: render "Checked one IPv4 address of this domain", and add a sentence to the scope text in DA-4. Do not add more handshakes.
- Confidence: medium

## Counts (new findings only)
CRITICAL 0, HIGH 0, MEDIUM 4 (DA-1 to DA-4), LOW 3 (DA-5 to DA-7), INFO 1 (DA-8).

## Bottom line for the judge
No reviewer finding stays HIGH after re-rating: TE-1 and TE-2 drop, and RED-1 merges into SEC-1 at MEDIUM. Before SHIP I
would still require: SEC-1 (+ RED-1 fix b), SEC-2, TE-1 (wider suites + legacy-only outcome) together with TE-9,
DA-1/DA-2 (one fix: a pinned root bundle and startup check, which also corrects SEC-10's ruling), and DA-4 (scope text).
The rest can be scheduled.
