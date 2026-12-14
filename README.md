# QuantumReady

QuantumReady helps EU mid-sized companies find quantum-vulnerable cryptography and turn the
findings into an audit-ready migration plan. See [CLAUDE.md](CLAUDE.md) for product scope,
rules and the Definition of Done, and [docs/adr/0001-architecture.md](docs/adr/0001-architecture.md)
for the architecture.

## Repository layout

```
apps/web/          Next.js (App Router) + TypeScript strict, Tailwind, zod, Vitest, Playwright
packages/shared/   Shared zod schemas/types: Finding, ScanResult, Grade; CycloneDX 1.6 CBOM types
workers/tls/       Go module: tlscheck CLI + tlsworker HTTP worker (Go standard library TLS)
fixtures/          Detection-rule fixtures (positive / negative / golden.json per rule)
docs/              ADRs, feature plans, judge decisions, blockers, findings format
.reviews/          Review findings and verdicts per feature and round (tracked in git)
.claude/           Claude Code subagents and the /build-feature and /security-sweep commands
.github/           CI and Dependabot
.githooks/         gitleaks pre-commit hook
scripts/           Shared scripts (semgrep gate)
```

## Prerequisites

Node 20.9+ (22 recommended, see `.nvmrc`), Go 1.26+, OpenSSL 3.5+, semgrep, govulncheck,
gitleaks, Playwright browsers (`npx playwright install chromium`).

## Getting started

```bash
npm ci                       # also enables the gitleaks pre-commit hook (.githooks/)
cp .env.example .env.local   # fill in; never commit .env*
npm run dev -w @quantumready/web
```

## Definition of Done checks

| Script | What it runs |
| --- | --- |
| `npm run lint` | ESLint (Next + typescript-eslint), zero warnings |
| `npm run typecheck` | `tsc --noEmit` in every workspace |
| `npm test` | Vitest with coverage thresholds |
| `npm run e2e` | Playwright against a production build |
| `npm run go:vet` / `go:test` / `go:coverage` | `go vet`, `go test ./... -race`, coverage gate (>= 90% on `internal/`) |
| `npm run audit` | `npm audit --audit-level=high` |
| `npm run go:vulncheck` | `govulncheck ./...` |
| `npm run semgrep` | `scripts/semgrep.sh`: OWASP Top 10 + secrets + typescript + golang, `--error` (same script as CI) |
| `npm run secrets` | gitleaks over git history |
| `npm run dod` | all of the above, in order |

A pre-commit hook (`.githooks/pre-commit`) runs gitleaks on staged changes and blocks the commit
on a hit; it requires gitleaks to be installed.

CI (`.github/workflows/ci.yml`) runs the same checks and fails on any high or critical finding.

## How features are built

Use `/build-feature <name> <description>` in Claude Code. The order and prompts are in
[docs/KICKOFF_PROMPT.md](docs/KICKOFF_PROMPT.md).
