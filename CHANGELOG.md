# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
