# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added (checker-ui)
- Landing page (`/`): check form, what we check / do not do, FAQ, link to the new `/privacy` notice (draft, pending
  legal review).
- Opt-in **share links**: `POST /api/v1/shares`, public snapshot page `/g/{token}` and a 1200x630 OG image rendered
  offline with a bundled OFL font. 128-bit tokens stored only as SHA-256, 30-day expiry, 3 links per result,
  `noindex`/`no-store`/`no-referrer`, 120 views/min/client.
- **Email-gated PDF report** with double opt-in: `POST /api/v1/report-requests`, `/report/confirm#t=…` (GET never
  confirms; a click POSTs the token), `POST /api/v1/report-requests/confirm` (PDF, at most 5 downloads),
  PDF rendered with `pdf-lib` (text only, EN/DE, no links/actions/JS, <= 200 KiB).
- `Mailer` interface with `disabled` (production default), `outbox` and `memory` transports; fixed-text EN/DE
  confirmation email whose only variable is the APP_ORIGIN confirm link.
- First Postgres tables (`db/migrations/0001_checker_ui.sql`), `db/roles.sql` (least-privilege `qr_web` /
  `qr_maintenance`, RLS, nothing for `anon`/`authenticated`), migration runner (`npm run db:migrate`) and the
  `retention-sweep` BullMQ job (`npm run worker:maintenance`). Every table except `schema_migrations` has `expires_at` and a
  retention header.
- Limits: shares 20/h, report requests 5/day per client, P-RCPT per recipient (silent), 300 emails/day
  globally, confirm 30/h.
- Env: `DATABASE_URL` (required in production; `sslmode=verify-full` off-loopback in every environment), `EMAIL_HMAC_KEY`, `MAIL_TRANSPORT`,
  `MAIL_OUTBOX_DIR`, `MAIL_FROM`.
- Tests: `npm run test:int` (Postgres integration, in `npm run dod` and CI), new Playwright specs `landing`, `share`,
  `report-gate`; CI gets a Postgres 17 service pinned by digest.
- ADR 0003.

### Security (checker-ui, gate G-15)
- The queries of the stores and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`; the startup
  role guard pins its `search_path` instead. Before, another login with CREATE on the database could create look-alike tables: the app stored its rows
  there, and the sweep logged `ok` while expired rows stayed.
- If the server ends a connection during a transaction, `db:migrate` logs `failed` and exits 1 instead of stopping with an unhandled error. The
  web app answers 503 as before, without an uncaught exception. A connection whose ROLLBACK failed no longer goes to the next caller.
- `failed` does not always mean that nothing was applied: if the connection ends during the final COMMIT, or no answer to it arrives, everything may
  be applied. Run `db:migrate` again.
- README: when not to change the migration owner, how to end the old login's sessions completely, and what to do about a lock that does not
  end. The SQL of the erasure and takedown runbooks names the tables with `public`.
- Limit: with a login that is not a member of `qr_maintenance`, or does not inherit its rights, but was given DELETE by hand, the sweep logs
  `ok` with 0 rows.
- A database query without an answer is given up after 7 s (`db:migrate`: 60 s), so a database connection that dies silently no longer blocks the web
  app, the sweep or `db:migrate` without limit. The maintenance worker also replaces a Redis connection that is silent for 30 s.
- The limit of 3 share links also holds if the database has a higher default isolation level.
- `worker:maintenance` ends after SIGTERM or SIGINT, after a running sweep, also if PostgreSQL or Redis does not answer. `worker:tls` ends too, after its
  running checks, but may wait without a limit if Redis does not answer. Several signals within 2 s count as one; after that, another signal ends the
  worker at once.
- If a connection is lost during a transaction, the server ends the session and frees its locks after 30 s, instead of after up to two hours.
- The erasure and takedown runbooks pin `search_path`, read the value from a file, so that it cannot run as SQL or as a command, and say which login
  they need and what `DELETE 0` means.
- The integration tests' own pools wait 20 s for a new connection. Tests of the app's pool and of the real programs still need one within 2 s.

### Security (checker-ui, gate G-14)
- `npm run db:migrate` no longer runs a lock function, a `schema_migrations` relation, a trigger on it or a schema that another login
  planted: it pins `search_path`, qualifies the advisory-lock call, and checks `public.schema_migrations` before and after locking it. If the
  check fails, it changes nothing and logs `refused` with a reason: `role_switched` (a role is set on the login or the database),
  `schema_migrations_not_a_table`, `schema_migrations_foreign_owner` or `schema_migrations_trigger`.
- **Changed for operators:** `db:migrate` must run as the role that owns `public.schema_migrations`; any other role is refused, a superuser too.
  A refusal that the operator did not cause means: replace the database, do not repair it by hand. So does a `failed` run if the server log says
  that an object already exists. The README has these steps, and those for changing the migration owner.
- Limits: other objects planted in `public` are not checked, and the owner of schema `public` (by default the database owner) can still swap
  the schema while `db:migrate` runs, and so run code as the migration owner (gate G-13). INSERT or UPDATE on `schema_migrations` is not
  refused by the role guard yet (gate G-13).
- The startup role guard also refuses CREATE on the database (`database_create`), judges the table privileges and CREATE rights of
  `qr_web` for a NOINHERIT login too, and pins `search_path`, so leftover objects or the login's own setting cannot blind it.

### Changed (checker-ui, round 3 follow-up fixes)
- **J-1:** the startup role guard judges the login (`session_user`) with a membership allowlist: the app login may be a
  member of `qr_web` only. New refusal reasons `schema_owner` and `extra_membership`; superuser and BYPASSRLS are checked
  on every role the login can switch to. Local PostgreSQL should be 17.11, like CI.
- **J-2:** new `db/default-privileges.sql`, applied by `npm run db:migrate` before any migration, so tables, views and
  functions of later migrations are closed on a fresh database too (it used to run after the last migration).
- **J-3:** the email, the notice (EN/DE) and `/privacy` say that the pseudonymous code is kept up to **8** days (24 h to
  confirm plus 7 days), not 7. Notice version `2026-12-v3`. Retention itself is unchanged.
- **J-4:** `npm run test:int` checks the migrated database catalog (RLS, `expires_at`, column names, views, foreign tables,
  `search_path`) instead of relying on the text lint alone.
- **J-5:** the landing page FAQ mentions share links and the PDF only when they are enabled.
- **J-6:** `PRIVACY_CONTACT_EMAIL` also refuses subdomains of `example.com/.net/.org` and the `.alt` TLD.
- **J-7:** ADR 0003 documents the scope of the function revoke and adds gates G-11 (first public deployment, owned by the
  user) and G-12 (ML-DSA certificate line, before share links or mail).
- **FU-1 / FU-2:** the role guard also refuses a login with REPLICATION (`replication`), CREATEROLE (`createrole`) or CREATE on
  schema `public` (`schema_create`). A database upgraded from PostgreSQL 14 or earlier needs one-time steps
  before the next `db:migrate` (`REVOKE`, and a `GRANT` for a non-superuser migration owner), see README.
  The SQL files call `pg_catalog.format`, so a planted `public.format` no longer runs as the migration owner.
- **FU-3:** corrected the documented scope of the function revoke: functions of a trusted extension created by a non-superuser
  stay executable by `PUBLIC`. New gate G-13 (before migration 0002).
- **Docs (B-1 / B-2):** the README states which roles each role-guard check covers; corrected upgrade steps
  for PostgreSQL 14 or earlier. New gate G-14 (before the first production deployment); G-13 extended. README, ADR 0003 and SQL
  comments also corrected on logins in no role, the answers after a refusal, `schema_migrations`, CREATEROLE and other grants.

### Changed (checker-ui, review round 2 fixes)
- **F-1:** share links are gated in code by `SHARE_LINKS` (`enabled`|`disabled`; **default `disabled` in
  production**): no share button, `POST /api/v1/shares` 503 `share_disabled`, `/g/*` and the OG image 404. New
  required production variable `PRIVACY_CONTACT_EMAIL` (shown on `/privacy`; reserved domains refused). ADR 0003
  lists the preconditions for enabling share links in production (G-7, G-9, G-10).
- **F-2:** the startup role guard refuses members of a table owner with or without INHERIT and roles holding
  DELETE/TRUNCATE/REFERENCES/TRIGGER on a checker-ui table (`excess_privilege`); `qr_web` RLS policies are now one
  per command (SELECT/INSERT/UPDATE, none for DELETE).
- **F-3:** the confirmation email (EN/DE) no longer says the address is deleted after 48 hours or that we will not
  email again; it states that the address is not stored and that a pseudonymous code is kept up to 7 days.
- **F-4:** the PDF says "Nothing on this connection lowered the grade." instead of "No issues were found".
- **F-5:** the migration lint counts every `CREATE TABLE` form and fails on anything it cannot parse, and on
  `SECURITY DEFINER` without `SET search_path`.
- **F-6:** new functions are not executable by `PUBLIC`; default privileges on functions and sequences are revoked
  from `anon`/`authenticated`.
- **F-7:** a failed startup role check closes its connection pool.
- **F-8:** the OG image cache renders each snapshot once under concurrent requests.
- **F-9:** an unknown or unobserved certificate key shows "Certificate: quantum safety not determined" (EN/DE) on the
  OG image, share page and PDF; only ML-DSA suppresses the certificate caveat.
- **F-10/F-11/F-12:** docs drift fixed (global email key lives 1 day; Redis >= 7.0, single shard), CI Redis image
  pinned by digest, `.gitleaks.toml` allowlist shape test.
- ADR 0003 §7: new mail launch gate G-8; G-1, G-3 and G-4 amended.

### Changed (checker-ui, review round 1 fixes)
- **M-1:** removed marketing consent, `email_leads`, `POST /api/v1/leads/unsubscribe`, `/unsubscribe` and
  `X-QR-Unsubscribe-Url`. The email address is no longer stored: `report_requests` keeps only `recipient_key` (HMAC).
  A request body with `marketingConsent` is 400. Notice version `2026-12-v2`. `qr_web` is granted DELETE on no table.
- **M-2:** recipient policy P-RCPT: canonical recipient key (`+tag` cut), sliding 7-day window, at most 2 unconfirmed
  and 6 total sends per recipient, confirmed sends leave the strict cap; global ceiling checked first (503); atomic
  Lua reservation released on any failure; row insert and send in one transaction (no orphan rows).
- **M-3:** `DATABASE_URL` validated with `pg-connection-string` in every `NODE_ENV` (web, `db:migrate`,
  `worker:maintenance`): allowlisted parameters only, no duplicates, `sslmode=verify-full` off loopback (`require` is
  now refused).
- **M-4:** share page, OG image and PDF (EN/DE) show "Certificate: not quantum-safe (<alg>)" for RSA/ECDSA/Ed25519
  certificates (`SharedGrade.certQuantumVulnerable`); the OG image always says "Not a quantum-safety rating".
- **L-1:** PDF hard-breaks over-long words; the OG host shrinks/breaks by length. **L-3:** OG font read once, PNGs
  cached (LRU 100, never past snapshot expiry). **L-4:** domain-owner takedown runbook, contact placeholder on
  `/privacy`. **L-5:** production refuses to serve checker-ui as a superuser/BYPASSRLS/table-owner role.
  **L-6:** `npm run semgrep` scans untracked committable files too. **L-7:** `db:migrate` and `worker:maintenance`
  need only `DATABASE_URL` and `REDIS_URL`. **L-8:** default privileges revoked from `anon`/`authenticated`.
- **L-2:** adversarial tests moved into the normal suites (layout, app roles, non-ASCII email e2e, JS confirm page e2e,
  D-7 non-vacuous e2e, flow 1 from `/`). **D-1/D-2:** ADR 0003 updated (P-RCPT, pdf-lib risk, 7-day confirmed
  validity, `/g` status, launch gates for enabling mail in production).
- `.gitleaks.toml`: default rules plus one anchored allowlist for the public TLS group name `X25519MLKEM768`
  (false positive of `generic-api-key` on the new grade-A PDF golden text).

### Changed (checker-ui)
- D-7: result polling uses exponential backoff (0.5, 1, 2, 4 s; 30 s in total) instead of 20 x 1 s.
- D-18 (UI side): a 404 on the result is retried 3 times over 3 s before "not found".
- D-24: an ungraded failure shows "No grade" (new e2e).
- D-25: compatibility hint for servers that offer only algorithms standard clients do not support.
- D-31: `handshake_aborted` copy no longer promises that a retry helps.
- The JSON logger drops `email`, `token`, `ip` and URL-bearing keys (`redactFields`).

### Fixed (ci-maintenance)
- CI on `main` was red: Dependabot's TypeScript 7.0.2 bump made `npm ci` fail (eslint-config-next and
  typescript-eslint only support TypeScript < 6.1). Pinned TypeScript back to 6.0.3 and set Dependabot
  to ignore TypeScript major updates until the ESLint tooling supports TS 7.

### Fixed (tls-checker review round 3 fixes)
- SEC-tls-checker-27 / TE-tls-checker-r3-1 / RED-tls-checker-17 / DA-tls-checker-14 (MEDIUM): a
  server whose leaf certificate has an RSA key under 1024 bits was reported as the ungraded
  `handshake_aborted` ("please try again later"). The checker now records the leaf's RSA size in
  `VerifyConnection` and returns the new graded code `cert_key_too_small` (rule 2a, after the
  timeout rule and before `client_cert_required`, keyed on the recorded fact). The grader maps it to
  F, reason `weak_key`, and one `tls.cert.weak-key` finding (`publicKeyAlgorithm=RSA
  keySizeBits<1024`, no `keySizeBits`). No GODEBUG, no new primitive, still one handshake. New
  fixture `fixtures/tls.cert.weak-key/positive/rsa-below-1024.error.json` (the golden harness grades
  `*.error.json` through the error path), Go golden `rsa-768-leaf.json`, and an OpenSSL RSA-768
  cross-check (TLS 1.2 and 1.3) in `npm run go:integration`.
- TE-tls-checker-r3-2 (LOW): only crypto/tls's 262144-byte certificate-message limit counts as the
  cert-chain bomb (`not_tls`, F). A larger non-certificate message, e.g. a CertificateRequest with a
  65,530-byte CA list from a working server, is now `handshake_aborted` (no grade). PCR-16 narrowed.
- DA-tls-checker-15 (LOW): `not_tls` copy now reads "The server on port 443 did not answer with TLS,
  or sent far more handshake data than a TLS client accepts (over 256 KiB)."
- RED-tls-checker-18 / SEC-tls-checker-30 / DA-tls-checker-16 (LOW): `dod:committable` refuses a
  partially staged tree (`git diff --cached --quiet || git diff --quiet`), because `git commit`
  records the index, not the copied working tree. It still never stages, commits, stashes or uses a
  worktree.

### Security (tls-checker review round 2 fixes)
- SEC-tls-checker-15 / DA-tls-checker-10 / SEC-tls-checker-24 (MEDIUM): the embedded Mozilla root
  bundle `workers/tls/internal/trust/mozilla-roots.pem` (public certificates only) is no longer
  gitignored, so the committed tree builds. New `npm run dod:committable`
  (`scripts/dod-committable.sh`, part of `npm run dod`): fails if the bundle is ignored or its
  SHA-256 differs from `BundledSHA256`, then builds and tests a copy of exactly the committable files
  (`go build/vet/test -race`, `npm run typecheck`, `npm test`) and runs `gitleaks dir` on it. It
  never commits, stages, stashes or creates a worktree.
- SEC-tls-checker-17 / RED-tls-checker-12 / TE-tls-checker-r2-11: `X-Forwarded-For` entries of the
  form `a.b.c.d:port` and `[v6]:port` (port 1-65535) identify their IP, so proxies that append a
  port no longer make every visitor "unidentified". A bare IPv6 address is never port-stripped.

### Changed (tls-checker review round 2 fixes)
- DA-tls-checker-9 / TE-tls-checker-r2-1/r2-2/r2-3 / RED-tls-checker-11 (MEDIUM): a failed handshake
  is graded F only for observed facts. `not_tls` now means the first bytes were not a TLS record
  header (or the read cap / crypto/tls handshake-size cap was hit); `no_common_params` only for
  handshake_failure/protocol_version/insufficient_security alerts before the certificate, or a
  server that selects SSL 3.0. New **ungraded** code `handshake_aborted` for every other failure
  (other alerts, alerts after the certificate, mid-handshake drops, certificates a standard client
  cannot parse such as a negative serial). The alert description is read from the peer's
  `net.OpError`. Still one handshake. New Go goldens for each case.
- Copy: `not_tls` reads "did not answer with TLS"; `client_cert_required` no longer claims nothing
  was observed (RED-tls-checker-13); the scope note is shown only for an observed connection
  (TE-tls-checker-r2-9).
- Docs (SEC-tls-checker-20, -26, RED-tls-checker-10, DA-tls-checker-11): ADR 0002 and README state
  that web-app logs carry the pseudonymous `client` key (personal data; protect
  `RATE_LIMIT_HMAC_KEY`; 14-day sink retention), that `QR_ALLOW_NO_PROXY=1` lets one client exhaust
  the shared ceiling for everyone, and that the root bundle has no distrust-after constraints (D-17).

### Security (tls-checker review round 1 fixes)
- DA-tls-checker-1/2 (HIGH): certificates are verified only against an explicit, pinned root
  bundle (Mozilla store, embedded, SHA-256 pinned; new `internal/trust` package). Never nil or
  system roots, which on macOS/Windows fetch attacker AIA URLs outside the SSRF guard. The worker,
  CLI and `checker.Check` refuse to run without usable anchors. Optional `TLS_WORKER_CA_BUNDLE` /
  `-ca-bundle` override. Regression test with a loopback AIA/OCSP/CRL listener (0 requests).
- SEC-tls-checker-1 / RED-tls-checker-1: production requires `TRUSTED_PROXY_HOPS` >= 1 (or
  `QR_ALLOW_NO_PROXY=1`); clients without a derivable IP share a separate 120/min, 5000/day ceiling
  instead of one per-client bucket; rate-limited `tls_check_client_ip_missing` warning.
- SEC-tls-checker-2: client identity normalised before the HMAC (IPv6 /64, mapped IPv4 unmapped).
- DA-tls-checker-6: the per-host cap counts jobs (dedupe winners), not requests; an over-cap winner
  releases its claim.
- SEC-tls-checker-4: IPv6 must be inside `2000::/3`; `3fff::/20` denied.
- SEC-tls-checker-5: production refuses `http://` worker and `redis://` URLs to non-loopback hosts.
- SEC-tls-checker-6: client 429 logged (`client_rate_limited`); queued, deduped and rejected
  events carry a truncated daily-rotating client key, never an IP.
- JUDGE-tls-checker-1: `.reviews/**` excluded from ESLint so `npm run lint` passes.

### Changed (tls-checker review round 1 fixes)
- TE-tls-checker-1: the single ClientHello also offers RSA key transport and 3DES suites (never
  RC4), so legacy servers are observed and graded instead of reported as "not TLS".
- New outcome codes: `closed_after_hello` (ungraded; temporary failure or a server/middlebox that
  cannot handle a large PQ ClientHello), `no_common_params` (F), `client_cert_required` (ungraded).
- TE-tls-checker-9: new grade reason `no_forward_secrecy` (cap E) for RSA key transport.
- TE-tls-checker-2: pure ML-KEM-1024 is offered and counts as a post-quantum key exchange (A).
- TE-tls-checker-7/8/10: unknown groups get `quantumRisk: unknown`; unparsable certificate dates
  fail closed (`cert_expired`); observation schema rejects impossible version/suite/group combinations.
- DA-tls-checker-4/7/8/3: the result page labels the letter as a grade of the negotiated
  connection, always shows a scope note, shows "Post-quantum key exchange: yes/no (group)", and
  the untrusted-chain text no longer overclaims.
- TE-tls-checker-6: the SSRF e2e test asserts on BullMQ job counts and the queue event stream.
- TE-tls-checker-12 / SEC-tls-checker-13: the OpenSSL >= 3.5 cross-check runs in CI (Debian 13 Go
  container) and in `npm run go:integration`, and fails instead of skipping (`QR_REQUIRE_OPENSSL=1`).
- Docs: ADR 0002 (trust anchors and bundle provenance, cipher list, outcomes, mTLS asymmetry,
  connection-grade scope, checkId capability scope), plan, README deployment (proxy topology).

### Added (tls-checker)
- Free TLS check (module 1): form on `/` and `/check`, result page `/check/{checkId}`,
  `POST /api/v1/tls-check` and `GET /api/v1/tls-check/{checkId}`.
- `packages/shared`: `HostSchema`, TLS observation/response schemas and `gradeTls` (A-F rubric,
  8 rules `tls.kex.classical-only`, `tls.version.legacy`, `tls.cipher.non-aead`,
  `tls.cert.quantum-vulnerable-key`, `tls.cert.weak-key`, `tls.cert.weak-signature`,
  `tls.cert.invalid`, `tls.cert.expiring`) with positive/negative fixtures and golden results.
- Go worker: `netguard` SSRF guard (validate, resolve once via a configured public resolver,
  public-only answers, IP pinning, `Dialer.Control` re-check, port 443, operator deny CIDRs),
  `checker` (one stdlib `crypto/tls` handshake offering X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024 first; 256 KiB read cap; per-phase timeouts), `POST /v1/check` with bearer auth.
- BullMQ `tls-check` queue and consumer (`npm run worker:tls`), Redis rate limits (10/min, 50/day
  per HMAC'd client, 12/hour per target, 5-min dedupe, queue cap 500), 24 h result TTL.
- OpenSSL 3.5+ integration cross-check, `qr_e2e`-only e2e backend (`cmd/tlse2e`) and a CI check
  that the production worker binary contains no test seam. CI e2e job now runs Redis and Go.
- ADR 0002; README deployment egress rules.

### Security (tls-checker)
- SEC-scaffold-3: per-request CSP nonce with `'strict-dynamic'` (`src/proxy.ts`); no
  `'unsafe-inline'` scripts in production; e2e assertion.
- SEC-scaffold-9: worker refuses to start without a >= 32-char token on any address; constant-time check.
- SEC-scaffold-r2-1: env ban extended (`no-restricted-globals`, `globalThis[...]`, dynamic
  import/require of `process`/`module`), inline `eslint-disable` comments disabled
  (`noInlineConfig`), and a lint-independent grep test.
- SEC-scaffold-r2-2: `NEXT_PUBLIC_APP_URL` must be an origin (no userinfo/path); production is
  https-only unless `QR_E2E_ALLOW_HTTP_LOOPBACK=1` with a loopback host.

### Added
- Monorepo scaffold: `apps/web` (Next.js, TypeScript strict, Tailwind, zod, Vitest, Playwright),
  `packages/shared` (Finding, ScanResult, Grade schemas; CycloneDX 1.6 CBOM types),
  `workers/tls` (Go tlscheck CLI and tlsworker HTTP skeleton), `fixtures/` layout.
- CI: lint, typecheck, unit, e2e, Go race tests and coverage gate, npm audit, govulncheck,
  semgrep (OWASP Top 10 + secrets), gitleaks. Actions pinned to commit SHAs.
- Security headers (CSP, HSTS, frame denial) and zod-validated environment.
- ADR 0001: architecture.

### Security (scaffold review round 1)
- Semgrep runs in CI from a digest-pinned official image via the shared `scripts/semgrep.sh` (SEC-scaffold-1, -5).
- ESLint ban on reading `process.env` outside `env.ts` now covers imports, `globalThis`, computed and
  destructured access; config-file exemption narrowed to named files; regression tests (SEC-scaffold-2).
- `NEXT_PUBLIC_APP_URL` must be http(s), is required and https-only in production, and env is validated
  at server start via `instrumentation.ts` (SEC-scaffold-4).
- gitleaks pre-commit hook (SEC-scaffold-6); Go toolchain pinned in `go.mod` and used by CI (SEC-scaffold-8);
  private key and certificate files gitignored (SEC-scaffold-10).
