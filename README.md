# QuantumReady

QuantumReady helps EU mid-sized companies find quantum-vulnerable cryptography and turn the
findings into an audit-ready migration plan. See [CLAUDE.md](CLAUDE.md) for product scope,
rules and the Definition of Done, and [docs/adr/0001-architecture.md](docs/adr/0001-architecture.md)
for the architecture.

## Repository layout

```
apps/web/          Next.js (App Router) + TypeScript strict, Tailwind, zod, Vitest, Playwright
packages/shared/   Shared zod schemas/types: Finding, ScanResult, Grade; CycloneDX 1.6 CBOM types
workers/tls/       Go module: tlscheck CLI, tlsworker HTTP worker, netguard (SSRF guard), checker (one handshake)
fixtures/          Detection-rule fixtures (positive / negative / golden.json per rule)
docs/              ADRs, feature plans, judge decisions, blockers, findings format
.reviews/          Review findings and verdicts per feature and round (tracked in git)
.claude/           Claude Code subagents and the /build-feature and /security-sweep commands
.github/           CI and Dependabot
.githooks/         gitleaks pre-commit hook
scripts/           Shared scripts (semgrep gate)
```

## Prerequisites

Node 20.9+ (22 recommended, see `.nvmrc`), Go 1.26+, Redis 7+, OpenSSL 3.5+ (integration
cross-check), semgrep, govulncheck, gitleaks, Playwright browsers (`npx playwright install chromium`).

## Getting started

```bash
npm ci                       # also enables the gitleaks pre-commit hook (.githooks/)
cp .env.example .env.local   # fill in; never commit .env*
npm run dev -w @quantumready/web
```

## Free TLS check (module 1)

A visitor enters one domain on `/` or `/check` and gets the negotiated TLS version, cipher suite,
key exchange group (and whether it is post-quantum: an ML-KEM hybrid such as **X25519MLKEM768**,
or pure ML-KEM-1024), the leaf certificate's key, signature and expiry, an A-F grade with reasons,
and findings. The letter grades the **one connection the checker negotiated** with one address of
the domain; it does not test whether older TLS versions or weaker ciphers are also enabled, and it
is not a configuration grade (ADR 0002 §1). A failed check is graded F only for an observed fact
(the server did not answer with TLS, refused every version, cipher suite and key exchange, or
`cert_key_too_small`: its certificate has an RSA key under 1024 bits, which standard clients refuse);
other failures, such as `handshake_aborted` (the server aborted or dropped mid-handshake), get no
grade (ADR 0002 §1). Design: [ADR 0002](docs/adr/0002-tls-checker.md),
plan: [docs/plans/tls-checker.md](docs/plans/tls-checker.md).

Three processes:

```bash
# 1. Go worker (loopback; refuses to start without a token)
cd workers/tls && TLS_WORKER_TOKEN=<same token> go run ./cmd/tlsworker
# 2. Queue consumer (BullMQ -> worker -> grading -> Redis)
npm run worker:tls -w @quantumready/web
# 3. Web app
npm run dev -w @quantumready/web
```

`go run ./cmd/tlscheck -host example.com` prints one observation as JSON (same SSRF guard and the
same trust anchors).

Certificates are verified only against an explicit, pinned root bundle: the Mozilla root store
embedded in the worker (`workers/tls/internal/trust/mozilla-roots.pem`, provenance and update
process in ADR 0002 §1). Never the OS trust store: on macOS and Windows the platform verifier
fetches URLs from the peer's certificate, outside the SSRF guard. `TLS_WORKER_CA_BUNDLE`
(worker) or `-ca-bundle` (CLI) can point at another absolute PEM path; both refuse to start if
the bundle is missing, empty or unparsable. The bundle has no NSS distrust-after constraints, so a
certificate issued under a partially distrusted root after its cutoff is graded as chain-valid
(ADR 0002 §1, D-17). It holds public certificates only and is the one `*.pem` file that is
committed; `npm run dod:committable` fails if it is ever gitignored.

API: `POST /api/v1/tls-check {"host": "example.com"}` (same-origin only) -> `202 {checkId}`;
`GET /api/v1/tls-check/{checkId}` -> result. Results live in Redis for 24 h and are never indexed.

### Deployment: worker egress rules (required)

The worker's application-level SSRF guard (hostname validation, resolve once, public-only
answers, IP pinning, `Dialer.Control` re-check, port 443 only) is the first layer. The deploy
network is the second layer and must enforce:

| Direction | Allow | Deny |
| --- | --- | --- |
| Worker -> internet | tcp/443 to public addresses | every other port and protocol |
| Worker -> DNS | udp+tcp/53 to the resolver in `TLS_WORKER_DNS` only | cluster/VPC DNS |
| Worker -> private ranges | nothing | RFC 1918, 100.64/10, 169.254/16 (cloud metadata), fd00:ec2::254, ULA, link-local |
| Inbound to worker | consumer only, on `TLS_WORKER_ADDR` (loopback by default) | everything else |

Also set `TLS_WORKER_DENY_CIDRS` to your VPC/cluster ranges and give the worker a strong
`TLS_WORKER_TOKEN`. In production `TLS_WORKER_URL` must be `https://` and `REDIS_URL` must be
`rediss://` unless the host is loopback (`localhost`, `127.0.0.1`, `[::1]`).

### Deployment: client IPs and rate limits (required)

Per-client limits (10/min, 50/day) need the real client IP, which the app reads only from
`X-Forwarded-For`, counting `TRUSTED_PROXY_HOPS` entries from the right.

- Production refuses to start unless `TRUSTED_PROXY_HOPS` is set to 1..10. Set it to the exact
  number of reverse proxies in front of the app. `QR_ALLOW_NO_PROXY=1` is the only way to run with
  0 hops; then every visitor is "unidentified" (see below), so **any single client can exhaust the
  shared ceiling (120/min, 5000/day until 00:00 UTC) for everyone, even with invalid requests**.
  Use it only behind another rate limit.
- The app port must be reachable **only through those proxies**. If clients can reach the app
  directly, they can write their own `X-Forwarded-For` and pick any rate-limit identity.
- Each trusted proxy must **append** the peer address to `X-Forwarded-For` (for example nginx
  `$proxy_add_x_forwarded_for`), never forward the client's header unchanged or replace it with a
  client-supplied value.
- Requests without a derivable client IP do not share one per-client bucket. They share one
  separate global ceiling (120/min, 5000/day, `LIMITS.unidentified*`), and the app logs a
  rate-limited `tls_check_client_ip_missing` warning when proxies are trusted but no IP was found.
- An `IP:port` entry (`198.51.100.7:51234`, or `[2001:db8::7]:443` for IPv6, port 1-65535), as
  some proxies append it (for example Azure Front Door and Application Gateway), counts as its IP. A bare
  IPv6 address is never port-stripped.
- The client identity is normalised before hashing: IPv4 per address, IPv4-mapped IPv6 as IPv4,
  other IPv6 per /64.
- **Privacy:** no raw IP is stored or logged. Web-app log events carry `client`, the first 16 hex
  characters of the daily HMAC client key. That is **pseudonymous personal data**: whoever holds
  `RATE_LIMIT_HMAC_KEY` can reverse it for IPv4 by brute force. Keep `RATE_LIMIT_HMAC_KEY` in an
  access-restricted secret store (treat it as a re-identification key) and set the log sink's
  retention to 14 days (ADR 0002 §5).

## Definition of Done checks

| Script | What it runs |
| --- | --- |
| `npm run lint` | ESLint (Next + typescript-eslint), zero warnings |
| `npm run typecheck` | `tsc --noEmit` in every workspace |
| `npm test` | Vitest with coverage thresholds |
| `npm run e2e` | Playwright against a production build, the consumer and the `qr_e2e` Go worker (needs Redis on 127.0.0.1:6379; uses DB 15) |
| `npm run go:vet` / `go:test` / `go:coverage` | `go vet` (also with `-tags qr_e2e`), `go test ./... -race`, coverage gate (>= 90% on `internal/`) |
| `npm run go:e2e-check` | production `tlsworker` contains no `qr_e2e` test seam |
| `npm run go:integration` | `workers/tls/openssl-crosscheck.sh`: OpenSSL 3.5+ cross-check for X25519MLKEM768. Fails (never skips) when OpenSSL 3.5+ is missing (`QR_REQUIRE_OPENSSL=1`); CI runs it in a Debian 13 Go container |
| `npm run audit` | `npm audit --audit-level=high` |
| `npm run go:vulncheck` | `govulncheck ./...` |
| `npm run semgrep` | `scripts/semgrep.sh`: OWASP Top 10 + secrets + typescript + golang, `--error` (same script as CI) |
| `npm run secrets` | gitleaks over git history |
| `npm run dod:committable` | `scripts/dod-committable.sh`: fails if the embedded root bundle is gitignored or its SHA-256 differs from `trust.BundledSHA256`, or if the tree is partially staged (the gate checks what `git add -A` would commit); copies exactly the committable files (`git ls-files -co --exclude-standard`) to a temp dir and runs `go build/vet/test -race`, `npm run typecheck`, `npm test` and `gitleaks dir` there. Never commits, stages, stashes or creates a worktree |
| `npm run dod` | all of the above, in order |

A pre-commit hook (`.githooks/pre-commit`) runs gitleaks on staged changes and blocks the commit
on a hit; it requires gitleaks to be installed.

CI (`.github/workflows/ci.yml`) runs the same checks and fails on any high or critical finding.

## How features are built

Use `/build-feature <name> <description>` in Claude Code. The order and prompts are in
[docs/KICKOFF_PROMPT.md](docs/KICKOFF_PROMPT.md).
