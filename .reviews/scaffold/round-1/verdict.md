# Verdict: scaffold, round 1

Judge. Date: 2026-12-10. Reviewers this round: security-auditor only
(`.reviews/scaffold/round-1/security-auditor.md`). No plan file; acceptance criteria are the
scaffold request (apps/web, workers/tls, packages/shared, fixtures/, CI, DoD npm scripts,
.gitignore, docs). No reviewer disagreements to settle (single reviewer).

## Evidence checked by the judge

| Finding | Judge's own check | Result |
| --- | --- | --- |
| SEC-1 | `.github/workflows/ci.yml:101` `python3 -m pip install --user "semgrep==${SEMGREP_VERSION}"`, no hashes, no setup-python; `:104-106` unversioned `p/*` packs | Confirmed |
| SEC-2 | `eslint --stdin --stdin-filename apps/web/src/lib/probe.ts --max-warnings=0`: `process.env.X` exit 1; `import { env } from "node:process"` exit 0; `globalThis.process.env.X` exit 0; `import p from "node:process"; p.env.X` exit 0; `process.env.X` in `apps/web/src/foo.config.ts` exit 0 | Confirmed (3 bypasses + broad exemption) |
| SEC-3 | `apps/web/next.config.ts:9` `script-src 'self' 'unsafe-inline'`; `e2e/smoke.spec.ts:12` only asserts no `unsafe-eval` | Confirmed |
| SEC-4 | `grep parseEnv` -> only `env.ts` and `env.test.ts`; `.env.example:2` claims startup validation; `z.url().safeParse` true for `javascript:alert(1)`, `file:///etc/passwd`, `data:text/html,x`; default `http://localhost:3000` | Confirmed |
| SEC-5 | `package.json` `semgrep` script has only `p/owasp-top-ten p/secrets`; CI adds `p/typescript p/golang` | Confirmed |
| SEC-6 | `git log` -> no commits; DoD `gitleaks git` -> `0 commits scanned`; no pre-commit hook | Confirmed |
| SEC-7 | `.gitignore:9` `.next/`; CI uploads only `apps/web/playwright-report` | Confirmed, latent only |
| SEC-8 | `workers/tls/go.mod` `go 1.26`, no `toolchain`; CI `GO_VERSION: "1.27.x"`; dependabot covers npm/gomod/actions only | Confirmed |
| SEC-9 | `cmd/tlsworker/main.go:30-35` `addrFromEnv` accepts any address; only `/healthz` exists | Confirmed, no impact today |
| SEC-10 | `git check-ignore -v app.private-key.pem` -> exit 1 (not ignored) | Confirmed |

## Rulings

| ID | Severity | Ruling | Reason |
| --- | --- | --- | --- |
| SEC-scaffold-1 | LOW | ACCEPTED | Verified. Cheap, concrete CI fix: run semgrep from the official image pinned by digest (or `actions/setup-python` + committed `requirements-ci.txt` with `--require-hashes`) and log the rule-pack versions. Extra reason: `pip install --user` into system Python on `ubuntu-latest` (24.04) may be refused under PEP 668 (judge could not verify offline), which would make the semgrep gate fail every run. Vendoring/snapshotting rule packs may be deferred; the pinned install may not. |
| SEC-scaffold-2 | LOW | ACCEPTED | Verified all 3 bypasses and the over-broad `**/*.config.*` exemption. ADR 0001 relies on this guardrail. Fix: `no-restricted-imports` for `process`/`node:process`, `no-restricted-syntax` for `globalThis.process.env`, narrow exemption to the named config files; add a regression test per variant. |
| SEC-scaffold-3 | LOW | DEFERRED -> `tls-checker` | Verified, but Next.js needs inline scripts until nonce-based CSP in middleware exists, and no page renders untrusted data yet. Becomes a ship blocker for `tls-checker` (first feature rendering attacker-influenced strings): nonce + `'strict-dynamic'`, no `'unsafe-inline'` in prod `script-src`, e2e assertion. |
| SEC-scaffold-4 | LOW | ACCEPTED | Verified. Cheap: restrict to `http(s)`, require https and no default in production, actually call `parseEnv` at server start (e.g. `instrumentation.ts`) or correct `.env.example:2`; unit tests for rejected schemes and prod-without-value. |
| SEC-scaffold-5 | LOW | ACCEPTED | Verified. One-line fix: single source of truth between `npm run semgrep` and CI (CI calls `npm run semgrep`, or script uses the same 4 packs). DoD item 4 remains satisfied as a subset. |
| SEC-scaffold-6 | INFO | ACCEPTED | Verified: the DoD `secrets` step is vacuous until the first commit. Cheap: committed hooks dir (`.githooks/pre-commit` running `gitleaks git --pre-commit --staged --redact`) + README setup line (`git config core.hooksPath .githooks`). |
| SEC-scaffold-7 | INFO | DEFERRED -> `deploy` (first deployment/container feature) | Verified, but `.next/` is gitignored and never uploaded; no deployment artefact exists yet. At deploy: `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` from secret manager validated in env.ts, `.dockerignore` for `.next/cache`. |
| SEC-scaffold-8 | INFO | ACCEPTED (toolchain part) / scanner-version tracking DEFERRED -> `ci-maintenance` | Verified. Cheap now: `toolchain go1.27.x` in go.mod or `go-version-file: workers/tls/go.mod` in setup-go so govulncheck evaluates the shipped toolchain. Renovate/regex tracking of SEMGREP/GITLEAKS/GOVULNCHECK versions can wait; document the bump procedure in README when done. |
| SEC-scaffold-9 | INFO | DEFERRED -> `tls-checker` | Verified, no impact while only `/healthz` exists. Must be fixed in `tls-checker` before any check endpoint: auth (mTLS or signed job tokens) and refuse non-loopback bind without it, with a test. |
| SEC-scaffold-10 | INFO | ACCEPTED | Verified (`*.pem` not ignored). Trivial: add `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.private-key.*` to `.gitignore`. |

Open accepted CRITICAL/HIGH/MEDIUM: 0. Open accepted LOW: 4 (SEC-1, -2, -4, -5). Open accepted
INFO: 3 (SEC-6, -8 toolchain part, -10). Deferred: SEC-3, SEC-9 (`tls-checker`), SEC-7 (`deploy`),
SEC-8 version tracking (`ci-maintenance`). No HIGH/CRITICAL rejected, so no
`docs/decisions/scaffold.md` entry is required.

## Definition of Done re-run

`cd /Users/viky/Desktop/QuantumReady && PATH="$HOME/go/bin:$PATH" npm run dod` -> exit 0.

| DoD item | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | pass (0 warnings) |
| 1 | `npm run typecheck` | pass (web, shared) |
| 1 | `npm test` | pass: web 2/2, shared 7/7 |
| 1 | `npm run e2e` | pass: 3/3 Playwright |
| 2 | `go vet ./...`, `go test ./... -race`, coverage gate | pass; coverage 100.0% (threshold 90%) |
| 3 | `npm audit --audit-level=high` | 0 vulnerabilities |
| 3 | `govulncheck ./...` | No vulnerabilities found |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error` | 179 rules, 63 files, 0 findings |
| - | `gitleaks git` | 0 commits scanned, no leaks (vacuous, see SEC-6) |
| 5 | Reviewer findings | no HIGH/CRITICAL open |
| 6 | Docs | README, CHANGELOG, ADR 0001 present and describe the scaffold |

## Acceptance criteria

All structural criteria are present (apps/web with Tailwind/zod/Vitest/Playwright; workers/tls with
`tlscheck` + `tlsworker`; packages/shared Finding/ScanResult/Grade/CBOM; `fixtures/_template` with
positive/negative/golden.json; CI with all 9 gates; DoD npm scripts; `.gitignore` with `.env*` and
`.reviews/` tracked; README/CHANGELOG/ADR). Gaps noted by the judge: the CI workflow has never
run (no commits), so "CI must fail on high/critical" is asserted by reading, not by a run; SEC-1's
possible PEP 668 failure is the main risk there. The builder should confirm the first CI run is
green (and that each gate fails closed) after the fixes.

## Decision

**FIX-AND-REREVIEW.**

Severity-wise the SHIP bar (0 accepted CRITICAL/HIGH/MEDIUM, DoD green) is met, but ACCEPTED means
must fix, and the seven accepted items are all cheap scaffold-level changes that are easier now than
after features land. Round 2 scope: builder fixes SEC-1, -2, -4, -5, -6, -8 (toolchain), -10 with
tests where stated; security-auditor re-checks only those items; judge re-runs `npm run dod`.
Deferred items SEC-3 and SEC-9 are ship blockers for `tls-checker` and must be listed in its plan.
