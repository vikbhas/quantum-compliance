# Kickoff prompts for Claude Code

## 1. First session: scaffold the project (paste into Claude Code in the empty repo)

```
Read CLAUDE.md and everything in .claude/ and docs/. Then scaffold the QuantumReady monorepo:

- apps/web: Next.js + TypeScript strict, Tailwind, zod, Vitest, Playwright
- workers/tls: Go module with a TLS checker CLI + HTTP worker (standard library TLS stack)
- packages/shared: shared types (Finding, ScanResult, Grade), CycloneDX CBOM types
- fixtures/: folders for detection-rule fixtures with golden results
- CI (GitHub Actions): lint, typecheck, unit, e2e, go test -race, npm audit, govulncheck,
  semgrep (owasp-top-ten + secrets), gitleaks. CI must fail on any high/critical.
- npm scripts matching the Definition of Done in CLAUDE.md
- .gitignore with .env*, .reviews/ kept in git

Do not build any features yet. Use the architect subagent to write docs/adr/0001-architecture.md,
then the security-auditor subagent to review the scaffold and CI config, then the judge.
Fix accepted findings. Show me the final tree and the verdict.
```

## 2. Then one feature at a time, in this order

```
/build-feature tls-checker Public single-domain TLS grade: TLS version, key exchange (X25519MLKEM768 yes/no), cert algorithm and key size, expiry, A-F grade, SSRF-safe
/build-feature checker-ui Landing page + result page + shareable grade + email gate for the PDF
/build-feature github-scanner Read-only GitHub App; Semgrep + OSV detection of RSA/ECDSA/DH and outdated crypto libs; sandboxed, findings only
/build-feature cbom-export CycloneDX 1.6 CBOM export of scan findings
/build-feature readiness-report Readiness score + prioritised roadmap + NIS2/DORA report pack, DE/EN, PDF, injection-safe
/build-feature domain-verification DNS TXT verification gating deep scans
/build-feature billing Stripe plans Starter/Pro/Business, verified webhooks, server-side limits
/security-sweep
```

## 3. Optional: run features side by side

Use git worktrees so parallel sessions never touch the same files:

```
git worktree add ../qr-checker-ui feat/checker-ui
git worktree add ../qr-github-scanner feat/github-scanner
```

Open a separate Claude Code session in each folder and run its /build-feature command.
Only run features in parallel when they do not share files; merge one at a time and
re-run CI after each merge.
