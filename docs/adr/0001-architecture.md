# ADR 0001: QuantumReady system architecture

- Status: Accepted
- Date: 2026-12-10

## Context

QuantumReady finds quantum-vulnerable cryptography for EU mid-sized companies and turns findings
into an audit-ready migration plan. It has three modules: (1) a free, public single-domain TLS
checker, (2) a scanner (read-only GitHub App + verified-domain scans producing findings and a
CycloneDX 1.6 CBOM), (3) reports (readiness score, prioritised roadmap, NIS2/DORA pack, DE/EN).
The product connects outbound to hosts and repos chosen by untrusted users, so SSRF, scanning of
unowned targets and handling of customer code are the core risks. Customers are regulated EU
companies, so data residency, GDPR and auditability matter as much as features.

## Decision

### 1. Components and module mapping

| Component | Role | Modules |
| --- | --- | --- |
| `apps/web` (Next.js, TS strict) | UI, API routes, auth, zod validation, job enqueue, report rendering, Stripe webhooks | 1, 2, 3 |
| `packages/shared` | zod schemas + types shared by web and report code: `Finding`, `ScanResult`, `Grade`, CBOM types | 1, 2, 3 |
| `workers/tls` (Go, stdlib `crypto/tls`) | `tlscheck` CLI + `tlsworker` HTTP worker; one handshake per target; OpenSSL 3.5 used only as a test cross-check | 1, 2 |
| `workers/code` (future, ADR needed for language) | Clones repo into a short-lived sandbox, runs Semgrep rules + OSV dependency lookup, emits `Finding[]` | 2 |
| Postgres (Supabase, EU region) | Orgs, users, scans, findings, reports, billing events, audit log; row-level security per org | all |
| Redis + BullMQ (EU region) | Job queues `tls-check`, `repo-scan`, `report-render`; rate-limit counters | all |
| Stripe | Plans and entitlements; server-side limits enforced from our DB, not the client | 2, 3 |

Workers never talk to the internet-facing edge and never hold DB admin credentials; they consume a
job, produce validated findings, and the web/queue side persists them.

### 2. Data flows

```
 Browser ──HTTPS──> apps/web (zod, auth, rate limit, entitlement check)
                      │  enqueue job (IDs only, no secrets)
                      v
                 Redis/BullMQ ──> consumer ──loopback/private net──> workers/tls ──1 handshake──> target:443
                      │                     └──> sandbox: workers/code ──clone (scoped token)──> GitHub
                      │                                       └──> OSV API
                      v
                 Postgres (EU) <── validated Finding[] / ScanResult (packages/shared schemas)
                      │
                      └──> report-render job ──> HTML/PDF (escaped templates) ──> signed short-lived URL
```

- **Free TLS check:** user submits a hostname -> zod (hostname only, no scheme/port/path/IP
  literals) -> per-IP and global rate limit -> enqueue `tls-check` -> worker resolves DNS once,
  rejects non-public addresses, connects to that pinned IP, performs one normal TLS handshake
  (no cipher enumeration) -> `ScanResult` with grade A-F -> stored, result page shown. The PDF
  version is gated behind an email (lead) with explicit consent.
- **GitHub App repo scan:** org installs the read-only App (`contents:read`, `metadata:read`) ->
  web stores installation ID only -> user picks repos -> enqueue `repo-scan` -> consumer mints an
  installation token scoped to that repo, valid <= 1 h, passed to the sandbox via env/stdin, never
  logged or persisted -> shallow clone with size/file/time caps -> Semgrep + OSV -> `Finding[]`
  (redacted evidence <= 500 chars) -> sandbox destroyed -> only findings and CBOM stored.
- **Deep domain scan:** like the free check but multiple endpoints/ports; only allowed for
  domains whose DNS TXT verification record is current, re-checked at job start.
- **Report generation:** user requests report -> entitlement check -> `report-render` job reads
  the org's findings -> computes score + roadmap -> renders DE/EN template with auto-escaping ->
  PDF in a renderer with JS disabled and no network -> stored per org, served via signed URL.

### 3. Trust boundaries and STRIDE

| Boundary | Main STRIDE threats | Controls |
| --- | --- | --- |
| B1 Internet -> apps/web | S: forged sessions; T: tampered input; R: denied actions; I: data leak via errors/headers; D: checker flooding; E: IDOR/admin routes | Supabase Auth, SameSite cookies + CSRF on mutations; zod at every boundary; audit log; generic errors, security headers; rate limits + queue caps; org-scoped queries + RLS |
| B2 apps/web -> Redis/workers | S: rogue job producer; T: crafted job payload; I: secrets in job data; D: queue flooding; E: worker reached from internet | Redis auth/TLS on private network; workers re-validate payloads with zod/Go structs; jobs carry IDs, never tokens; per-org concurrency caps; worker binds loopback by default |
| B3 workers -> internet targets / GitHub / OSV | S: DNS rebinding; T: malicious repo content; I: token leak; D: slowloris targets, clone bombs; E: sandbox escape | resolve-once + IP pinning + private-range denylist; read-only parse, never execute repo code; short-lived scoped tokens; timeouts and size caps; rootless, no-network-except-allowlist sandbox |
| B4 app/workers -> Postgres | T/I: SQL injection, cross-tenant reads; R: unlogged changes; E: over-privileged role | parameterised queries only; RLS by `org_id`; least-privilege DB roles per service; append-only audit log |
| B5 Stripe -> webhooks | S: forged events; T: replay; E: plan escalation | signature verification on raw body, timestamp tolerance, idempotency by event ID; entitlements derived only from verified events |

### 4. Scanner abuse cases

| Abuse case | Control |
| --- | --- |
| SSRF / DNS rebinding via user host | Hostname-only input; resolve once, pin IP, deny private/loopback/link-local/CGNAT/metadata ranges (v4+v6, incl. mapped v6); dial pinned IP with SNI; no redirects followed; egress firewall on workers as second layer |
| Scanning targets you do not own | Free checker = one normal handshake on 443 (what any browser does). Deep scans only after DNS TXT verification, re-checked per job; per-target rate limits |
| Repo token leakage | Installation tokens minted per job, repo-scoped, <= 1 h, never in job payload, logs, findings or errors; redaction in logger; gitleaks in CI |
| Zip / clone bombs | Shallow clone, max repo size, max file count/size, wall-clock and CPU/memory limits, no LFS/submodules, ephemeral disk quota |
| Report HTML/PDF injection | Findings are untrusted text: auto-escaped templates, no `dangerouslySetInnerHTML`, PDF renderer with JS off and no network, CSV formula-injection escaping |
| Tenant isolation / IDOR | Every query filtered by session `org_id` + RLS; opaque UUIDs; e2e tests that org A cannot read org B's scans/reports |
| Billing bypass | Limits enforced server-side at enqueue from DB entitlements; client plan claims ignored; webhook signature + idempotency |

### 5. Rules baked into the scaffold

- **Detect, never implement crypto.** No crypto primitives are written; Go uses stdlib TLS only to
  observe a handshake. `Finding` documents "detect only".
- **Read-only scanners.** GitHub App requests read permissions only; workers never write to repos
  or targets; only findings are stored.
- **DNS TXT verification** gates deep scans (feature `domain-verification`).
- **Validation and queries:** zod at every external boundary (`packages/shared` schemas); all DB
  access parameterised.
- **Secrets only via validated env:** `apps/web/src/lib/env.ts` parses env with zod and reports
  variable names, never values; ESLint `no-restricted-properties` bans `process.env` elsewhere
  (config files excepted). `.env*` is gitignored.
- **Headers:** `next.config.ts` sets CSP, HSTS, nosniff, `X-Frame-Options: DENY`,
  Referrer-Policy, Permissions-Policy, COOP; `poweredByHeader` off. The CSP still allows
  `'unsafe-inline'` scripts; move to a nonce-based CSP in middleware once needed (tracked gap).
- **Go worker:** binds `127.0.0.1:8081` by default (`TLS_WORKER_ADDR` to override for a private
  network); tight read/write/idle timeouts, 16 KiB headers, 1 MiB body limit.

### 6. Data residency and GDPR

All storage and processing (Supabase, Redis, workers, PDF rendering) runs in the EU. We store
minimal personal data: email and name for users, email for leads, no IP addresses beyond
short-lived rate-limit keys (hashed). Repo contents are never stored. Every table must declare a
retention period in its migration; deletion runs as a scheduled job. Defaults:

| Table | Default retention |
| --- | --- |
| `scans` (incl. free checks) | Free checks 30 days; paid scans 24 months or until org deletion |
| `findings` | Same as parent scan |
| `reports` (metadata + PDF) | 24 months or until org deletion |
| `orgs`, `users` | Account lifetime + 30 days after deletion request |
| `email_leads` (PDF gate) | 12 months from last consent, or immediately on unsubscribe |
| `billing_events` | 10 years (German/EU tax retention), minimal fields only |
| `audit_log` | 13 months, append-only |
| Rate-limit keys (Redis) | <= 24 hours |

### 7. Testing and CI strategy

| CI job | Guards |
| --- | --- |
| `web` | ESLint (zero warnings, env ban), `tsc` strict, Vitest with coverage thresholds (>= 90% on `packages/shared`) |
| `e2e` | Playwright against a production build: user flows, security headers, tenant isolation |
| `go` | gofmt, `go vet`, `go test -race`, coverage gate >= 90% on `workers/tls/internal`, govulncheck |
| `npm-audit` | No high/critical npm advisories |
| `semgrep` | OWASP Top 10, secrets, TypeScript, Go rulesets; fails on findings |
| `gitleaks` | No secrets anywhere in git history (checksum-verified binary) |

CI uses `permissions: contents: read`, SHA-pinned actions, `persist-credentials: false`,
`npm ci --ignore-scripts`; Dependabot updates npm, gomod and actions weekly with a 7-day cooldown.
Every detection rule has `fixtures/<rule-id>/{positive,negative,golden.json}`; golden tests
compare rule output to `golden.json` (negative must be `[]`). Fixtures are data only and excluded
from Semgrep and lint but not from gitleaks. Workers' TLS logic is tested against local test
servers (no internet in unit tests); OpenSSL 3.5 is a cross-check in integration tests.

### 8. Known gaps / deferred to feature plans

- Nonce-based CSP in middleware; current CSP allows inline scripts.
- Sandbox technology for `workers/code` (gVisor/Firecracker/rootless container) and its language: own ADR.
- Worker-to-queue authentication (mTLS or signed jobs) when workers leave loopback.
- Exact SSRF denylist and egress firewall: `tls-checker` plan.
- DB schema, RLS policies and migrations with retention: first feature that adds tables.
- PDF renderer choice and sandboxing: `readiness-report` plan.
- Auth provider details (Supabase Auth, SSO for Business plan) and session hardening.
- Coverage gates for `workers/code` and `apps/web` scanner logic once they exist.
- Retention values above need legal review before launch.

## Consequences

- Positive: risky outbound work is isolated in workers behind a queue; shared zod schemas make the
  web/worker contract explicit and testable; most rules are enforced by tooling (ESLint, CI,
  coverage gates) rather than convention.
- Negative: two languages (TS, Go) and a queue add operational cost; strict sandboxing and
  retention jobs add build effort before the scanner ships; GitHub-only at launch.
- Any change to stack, sandbox model or data residency requires a new ADR.

## Alternatives considered

- **TLS checks in Node (`tls` module) inside Next.js:** rejected; mixes untrusted outbound
  connections with the web tier and gives less control over handshake inspection than Go stdlib.
- **OpenSSL as the primary TLS engine:** rejected as primary (C dependency, harder to sandbox);
  kept as cross-check for ML-KEM hybrid groups.
- **Synchronous scans in API routes:** rejected; timeouts, no back-pressure, larger DoS surface.
- **Storing cloned repos for faster rescans:** rejected; conflicts with read-only/findings-only rule and GDPR minimisation.
- **Non-EU managed services (US-region DB/queue):** rejected for data residency.
- **Free checker on arbitrary ports/IPs:** rejected; enables port scanning and SSRF.
