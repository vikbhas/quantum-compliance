# QuantumReady — project rules for Claude Code

QuantumReady helps EU mid-sized companies find quantum-vulnerable cryptography and turn
the findings into an audit-ready migration plan. Three modules:
1. Free checker: public TLS grade for one domain (key exchange, cert algorithm, TLS version).
2. Scanner: read-only GitHub App + verified-domain scans -> findings + CycloneDX CBOM.
3. Reports: readiness score, prioritised roadmap, NIS2/DORA-style report pack (DE/EN).

## Stack (do not change without an ADR in docs/adr/)
- Next.js + TypeScript (strict), Postgres (Supabase, EU region), Redis + BullMQ
- Scan workers in Go (TLS) using the standard library TLS stack; OpenSSL 3.5 as cross-check
- Code scanning via Semgrep rules + OSV dependency data
- Stripe for billing, Playwright for e2e, Vitest for unit tests

## Non-negotiable rules
- NEVER implement, modify or "improve" cryptographic primitives. We DETECT crypto, we do not ship it.
- Scanners are read-only. Repos are cloned into short-lived sandboxes; only findings are stored.
- Deep scans only on domains verified by DNS TXT. The free checker does one normal TLS handshake.
- No secrets in code, logs, test fixtures or commits. Use env vars; .env* is gitignored.
- Every external input is validated (zod) at the boundary. Every DB query is parameterised.
- Every feature ships with unit tests + at least one e2e test. Coverage on scanner logic >= 90%.
- Every detection rule has a positive and a negative fixture in /fixtures and a golden result.
- EU data residency, GDPR: log minimal personal data, define retention for every table.

## Definition of done (a task is not done until ALL are true)
1. `npm run lint && npm run typecheck && npm test && npm run e2e` pass
2. `go test ./... -race` passes for workers
3. `npm audit --audit-level=high` and `govulncheck ./...` report nothing high or critical
4. `semgrep --config p/owasp-top-ten --config p/secrets --error` is clean
5. The security-auditor and red-team agents found no open HIGH/CRITICAL issue,
   or the judge recorded why a finding is a false positive (docs/decisions/)
6. Docs updated: README, docs/adr/ for design changes, CHANGELOG

## How work flows (see .claude/commands/)
plan (architect) -> build (builder) -> test (test-engineer)
-> attack in parallel (security-auditor, red-team, devils-advocate)
-> judge rules on every disputed finding -> builder fixes -> repeat until the judge says SHIP.
Max 4 rounds per feature; if still not clean, stop and write docs/blockers/<feature>.md for the human.

## Conventions
- Small PR-sized commits, conventional commit messages, one feature branch per feature.
- Findings use the format in docs/FINDINGS_FORMAT.md.
