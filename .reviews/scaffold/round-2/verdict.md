# Verdict: scaffold, round 2

Judge. Date: 2026-12-14. Round 2 of max 4. Reviewer this round: security-auditor
(`.reviews/scaffold/round-2/security-auditor.md`). The acceptance criteria are the ones listed in
`.reviews/scaffold/round-1/verdict.md`. No plan file exists.

## Round-1 ACCEPTED findings: fix verification (judge's own checks)

| ID | Judge's check | Status |
| --- | --- | --- |
| SEC-scaffold-1 | `ci.yml` semgrep job uses `container: image: semgrep/semgrep@sha256:6b9720fe...`. The pip install is gone, so the PEP 668 risk is gone. The job runs `./scripts/semgrep.sh`. The auditor confirmed the digest against the registry. I did not repeat that check (offline), but the claim is specific and consistent. | FIXED. Exception: the "log the rule-pack versions" sub-item was not done. It is carried by SEC-scaffold-r2-3. |
| SEC-scaffold-2 | ESLint stdin probes on `apps/web/src/lib/probe.ts` returned exit 1 for `process.env.X`, `import { env } from "node:process"` and `globalThis.process.env.X`. `process.env.X` in `apps/web/src/foo.config.ts` also returned exit 1. The exemption is now three named files (`eslint.config.mjs:53`). The regression tests in `eslint-env-ban.test.ts` pass. | FIXED for all reported variants. Residual bypasses are tracked as r2-1. |
| SEC-scaffold-4 | `env.ts:11`: `z.url({ protocol: /^https?$/ })`. With the same zod, `javascript:alert(1)` is rejected. Production without a URL throws (`env.test.ts:27`). `src/instrumentation.ts` calls `loadEnv()`. `.env.example:2` now states the startup validation, which is true. | FIXED in substance. There is a deliberate loopback carve-out (`env.ts:26`, tested at `env.test.ts:38`), so "https in production" is not absolute. Tracked as r2-2. |
| SEC-scaffold-5 | `package.json` `"semgrep": "./scripts/semgrep.sh"`, and CI runs the same script. It uses 4 packs with `--error` and `exec`. | FIXED |
| SEC-scaffold-6 | `.githooks/pre-commit` runs `gitleaks git --pre-commit --staged --redact` and fails closed when gitleaks is missing. `git config core.hooksPath` returns `.githooks`. The auditor's throwaway-repo test showed that a first commit containing a secret was blocked. | FIXED |
| SEC-scaffold-8 (toolchain) | `workers/tls/go.mod` has `toolchain go1.27.5`. `ci.yml` setup-go uses `go-version-file: workers/tls/go.mod`. | FIXED |
| SEC-scaffold-10 | `.gitignore:33-37` now lists `*.pem`, `*.key`, `*.p12`, `*.pfx` and `*.private-key.*`. | FIXED |

## Rulings on new findings

| ID | Severity | Ruling | Reason |
| --- | --- | --- | --- |
| SEC-scaffold-r2-1 | LOW | DEFERRED -> `tls-checker` (close before that feature adds any new env var) | Verified. Each of these exits 0: `global.process.env.X`, `globalThis["process"].env.X`, `await import("node:process")`, and `// eslint-disable-next-line` + `process.env.X`. The bypass is real. The control is lint hygiene backed by code review, not a security boundary, and no inline disable comment and no lint rule stops a deliberate insider. The only `process` read outside tests is `env.ts:51`, so nothing escapes the guardrail today. Required in `tls-checker`: `no-restricted-globals` for `process`/`global`, selectors for `globalThis["process"]` and `ImportExpression` of `(node:)process`, `node:module` in `no-restricted-imports`, a lint-independent check that cannot be suppressed by comments (a semgrep rule or a Vitest grep that fails on `\bprocess\b` outside `env.ts` and the named config files), and regression tests for each variant. |
| SEC-scaffold-r2-2 | LOW | DEFERRED -> `tls-checker` (SHIP BLOCKER there, or for whichever feature first consumes `NEXT_PUBLIC_APP_URL`, if earlier) | Verified from the code and tests. Production accepts `http://localhost:3000`, which is the `.env.example` value, by design (`env.ts:26`, test at `env.test.ts:38`). It also accepts `https://user:pw@app.example/` (judge probe: `safeParse` true, `username` = `user`). `.env.example:3` says "must be https", which overstates the check. Nothing reads the URL today: no OAuth callback, no Stripe redirect, no origin check. So the impact is latent, and a production deployment pointing at localhost would be visibly broken. Must be closed before any code uses the URL for redirects, links or CSRF origin checks: https-only in production behind an explicit, validated test-only opt-in for loopback; reject userinfo; origin-only; fix the `.env.example` wording; add a test first for each case. |
| SEC-scaffold-r2-3 | INFO | DEFERRED -> `ci-maintenance` | Verified. `scripts/semgrep.sh` uses live `p/*` packs and logs no version. Pack drift can be seen locally: round 1 ran 179 rules, today's DoD ran 185 rules on 70 files. This is the unfinished logging sub-item of SEC-1. It is INFO, has no exploit, and the gate still fails closed. `ci-maintenance` must snapshot the packs or log their hash, and must also print the rule count and version in CI. |
| SEC-scaffold-r2-4 | INFO | DEFERRED -> `ci-maintenance` | Verified: `package.json` `"prepare": "git config core.hooksPath .githooks \|\| true"`. It silently overrides a developer's global hooksPath and hides failures. The impact is low because CI's gitleaks job (full history) is the authoritative gate. Fix in `ci-maintenance`: a hook installer that warns rather than overwriting a different existing value, and a DoD warning when the hook is not installed. |

### Disputed points (proportionality)

- r2-1. Auditor: ADR 0001 relies on the ban, and `global.process.env` or a casual disable comment could let a future secret read skip validation. Counter (caller): this is a hygiene control backed by review, with no secret read anywhere yet. Ruling: real but LOW and latent. It is deferred, with a hard deadline before the first new env var.
- r2-2. Auditor: SEC-4 asked for https and no default in production, and loopback plus credentials still pass. Counter: the loopback carve-out exists for the production-mode e2e build, and nothing consumes the URL. Ruling: this is a deviation from the SEC-4 wording, but it is not exploitable while there is no consumer. It is deferred as a ship blocker for the first consumer.

No HIGH/CRITICAL finding was rejected, so no `docs/decisions/scaffold.md` entry is required.

**Bookkeeping required before the scaffold commit.** The judge was instructed to write only this
file. The orchestrator or builder must add rows for r2-1 and r2-2 (target `tls-checker`; r2-2 is a
SHIP BLOCKER) and for r2-3 and r2-4 (target `ci-maintenance`) to `docs/decisions/scaffold-deferred.md`.
This is a documentation step, not a code fix, and does not reopen review.

## Definition of Done re-run

`cd /Users/viky/Desktop/QuantumReady && PATH="$HOME/go/bin:$PATH" npm run dod` -> **exit 0**.

| DoD item | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | pass (0 warnings) |
| 1 | `npm run typecheck` | pass |
| 1 | `npm test` | pass: web 18/18, shared 7/7 |
| 1 | `npm run e2e` | pass: 3/3 Playwright |
| 2 | `go vet`, `go test ./... -race`, coverage gate | pass; coverage 100.0% (threshold 90%) |
| 3 | `npm audit --audit-level=high` | 0 vulnerabilities |
| 3 | `govulncheck ./...` | No vulnerabilities found |
| 4 | `scripts/semgrep.sh` (owasp-top-ten, secrets, typescript, golang, `--error`) | 185 rules, 70 files, 0 findings |
| - | `gitleaks git` | 0 commits scanned, no leaks (no commits yet; the pre-commit hook now covers the first commit) |
| 5 | Reviewer findings | 0 open HIGH/CRITICAL |
| 6 | Docs | README (hook setup), CHANGELOG and ADR 0001 present |

## Acceptance criteria

All criteria from the round-1 verdict have evidence:
- Unit tests: env validation, the ESLint ban, and shared types.
- e2e: 3 Playwright smoke tests.
- Go: `tlscheck` and `tlsworker` tests with race detection at 100% coverage.
- Fixtures: the template has positive, negative and golden files.
- DoD scripts: run green.

The one criterion that cannot be proven locally is that "CI runs all gates and fails closed",
because the repo has no commits and the workflow has never run on GitHub. The judge does not block
on this forever. The first push is the only way to produce that evidence, and every gate is written
to fail closed:
- `set -eu` plus `exec ... --error` for semgrep.
- `--audit-level=high` for npm audit.
- govulncheck's non-zero exit on findings.

The main residual risk is that `actions/checkout` (a JS action) fails inside the Alpine semgrep
container. That would be fail-closed (a red job), not fail-open.

## Decision

**SHIP**, with two conditions:

1. Before committing, add the deferred-register rows listed above to `docs/decisions/scaffold-deferred.md`.
2. The first push must produce a green CI run for every job. If any job fails, fix it on a
   `ci-maintenance` branch before any feature branch merges. A red semgrep, gitleaks, govulncheck or
   npm-audit job means the gate works and the finding must be triaged; it does not mean the gate can
   be relaxed.

Basis:
- 0 accepted CRITICAL/HIGH/MEDIUM are open.
- All 7 round-1 ACCEPTED items are fixed and verified. The SEC-1 logging sub-item is carried as
  r2-3 (INFO, deferred).
- The new findings are LOW/INFO and deferred to named features with deadlines.
- DoD exits 0.
- Every acceptance criterion has passing tests, except the CI-run criterion, which is handled by condition 2.
