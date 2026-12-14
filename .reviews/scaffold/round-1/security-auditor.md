# Security audit: scaffold, round 1

Reviewer: security-auditor. Date: 2026-12-10. Scope: monorepo scaffold and CI config. No product
features exist yet. No application code, config or other files were changed by this review.

## Commands run and results

| Command (cwd = repo root unless noted) | Result |
| --- | --- |
| `semgrep --version` / `gitleaks version` / `go version` / `node --version` | 1.188.0 / 8.30.1 / go1.27.5 darwin/arm64 / v22.23.5 |
| `semgrep scan --metrics=off --error --config p/owasp-top-ten --config p/secrets --config p/typescript --config p/golang --json .` | exit 0. 185 rules on 62 files, **0 findings, 0 errors**. 4 files skipped by `.semgrepignore` (fixtures/). |
| `npm audit --audit-level=moderate` | `found 0 vulnerabilities`, exit 0 |
| `cd workers/tls && govulncheck ./...` (govulncheck v1.11.0, DB updated 2026-12-04) | `No vulnerabilities found.`, exit 0 |
| `gitleaks dir --no-banner --redact .` | exit 1, **8 hits, all `generic-api-key` in `apps/web/.next/`** (gitignored Next.js build output: `prerender-manifest.json:94-95`, `server/preview-props.json:3-4`, `server/server-reference-manifest.json:4`, `cache/.rscinfo:1`, `cache/.previewinfo:1`). `git check-ignore -v apps/web/.next/x` -> `.gitignore:9:.next/`. No hits outside `.next/`. See SEC-scaffold-7. |
| `gitleaks git --no-banner --redact .` | `0 commits scanned`, no leaks (repo has no commits yet; see SEC-scaffold-6) |
| `npx eslint --stdin --stdin-filename apps/web/src/lib/probe.ts` with 6 `process.env` access variants | 3 of 6 variants NOT flagged (see SEC-scaffold-2) |
| `node -e` with `zod` `z.url().safeParse(...)` | `javascript:`, `file:`, `data:` URLs accepted (see SEC-scaffold-4) |
| `apps/web/.next/routes-manifest.json` inspection | Production CSP: `script-src 'self' 'unsafe-inline'` (no `unsafe-eval`); built `index.html` contains inline `<script>self.__next_f.push(...)` (see SEC-scaffold-3) |
| Lockfile check (python over `package-lock.json`) | lockfileVersion 3; 489 remote packages, all `registry.npmjs.org`, all with `integrity`; only install script is `fsevents` (CI uses `--ignore-scripts`) |
| `grep` over `.github/workflows/ci.yml` | all 6 `uses:` pinned to 40-hex SHAs; 6/6 checkouts have `persist-credentials: false`; no `${{ }}` inside `run:`; no `pull_request_target`, no `secrets.` |

Not verified (no network beyond scanner rule/advisory fetches, per instructions): that the action
SHAs correspond to the commented tags, and that `GITLEAKS_SHA256` matches the upstream release
checksum file. Recommend a one-off check by a human or Dependabot's first actions PR.

## Confirmed controls (no finding)

- `ci.yml:9-10` top-level `permissions: contents: read`; no job widens it; trigger is `pull_request`, not `pull_request_target`.
- `ci.yml:31,45,67,89,100,114` `persist-credentials: false` on every checkout.
- `ci.yml:34,48` `npm ci --ignore-scripts`; gitleaks binary checksum-checked (`ci.yml:119`); govulncheck installed via `go install @v1.11.0` (Go sumdb verified).
- Every gate fails closed: `npm audit --audit-level=high` (exit non-zero on high/critical), `govulncheck` (exit 3 on any reachable vuln), `semgrep --error` (non-zero on any finding or rule-fetch failure), `gitleaks ... --exit-code 1`, `coverage-gate.sh` uses `set -euo pipefail` and an empty/garbled total evaluates to 0 and fails.
- CI covers DoD items 1-4 (CI's semgrep is a superset of DoD item 4). Items 5-6 are process gates, not CI.
- `next.config.ts`: `poweredByHeader: false`, HSTS, nosniff, XFO DENY, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, COOP; e2e asserts several of these (`apps/web/e2e/smoke.spec.ts:8-17`).
- `/api/health` returns only `{status:"ok"}` with `no-store`; Go worker binds `127.0.0.1:8081` by default with tight timeouts, 16 KiB headers, 1 MiB body cap.
- `env.ts:18-19` reports variable names only, never values; covered by `env.test.ts:9-17`.

## Findings

### [LOW] Semgrep installed in CI via pip without hash-pinned dependencies; rulesets unpinned
- ID: SEC-scaffold-1
- Severity: LOW
- Location: .github/workflows/ci.yml:101 and :104-106
- Evidence: `- run: python3 -m pip install --user "semgrep==${SEMGREP_VERSION}"` pins only the top-level package; semgrep's ~30 transitive Python deps resolve to whatever PyPI serves at run time, with no `--require-hashes`. Rules come from `--config p/owasp-top-ten ... p/golang` (live registry, unversioned). Python itself is the runner image's system python (no `actions/setup-python`).
- Impact: a compromised or typo-squatted transitive PyPI release executes code in the CI job (read-only token, no secrets today, so blast radius is limited to tampering with this job's result, e.g. a semgrep that always exits 0). Unversioned rulesets mean the gate can change (or be weakened) without a repo change, making results non-reproducible for audit evidence. Secondary: on Ubuntu 24.04 images a `--user` pip install into system Python may be refused under PEP 668 (fails closed, but breaks CI) – low confidence.
- Reproduce: inspect ci.yml:101; `pip install semgrep==1.188.0 --dry-run --report -` shows dependency versions are not constrained by the workflow.
- Fix: run semgrep from the official container image pinned by digest (`container: semgrep/semgrep@sha256:...`) or install from a committed `requirements-ci.txt` with `--require-hashes`; vendor or snapshot the rule packs (or record the rule-pack version/hash in the job log) so a scan is reproducible.
- Confidence: high (supply-chain gap); low (PEP 668 breakage)

### [LOW] ESLint `process.env` ban is bypassable; config-file exemption is broad
- ID: SEC-scaffold-2
- Severity: LOW
- Location: eslint.config.mjs:27-30 and :35
- Evidence: probing with `npx eslint --stdin --stdin-filename apps/web/src/lib/probe.ts`:
  - `process.env.X`, `process["env"].X`, `const { env } = process` -> `error no-restricted-properties` (blocked)
  - `import { env } from "node:process"; env.X` -> no error
  - `globalThis.process.env.X` -> no error
  - `import p from "node:process"; p.env.X` -> no error

  The exemption glob `**/*.config.{ts,mjs,js}` also exempts any file anywhere (e.g. `apps/web/src/foo.config.ts`) from the ban.
- Impact: ADR 0001 section 5 relies on this rule to force all env/secret reads through the zod-validated module. Code can read unvalidated env (including secrets) without lint failing, defeating the guardrail; not directly exploitable.
- Reproduce: commands above; each bypass variant exits 0 with `--max-warnings=0`.
- Fix: add `no-restricted-imports` for `process` / `node:process` (paths with `importNames: ["env"]` and default import), add `no-restricted-syntax` for `MemberExpression[object.property.name='process'][property.name='env']`; narrow the exemption to the concrete files (`apps/web/next.config.ts`, `apps/web/playwright.config.ts`, `apps/web/vitest.config.ts`, ...). Add a lint regression test (eslint `RuleTester` or a fixture file run with `--stdin`) for each variant.
- Confidence: high

### [LOW] Production CSP allows inline scripts (tracked gap, must close before untrusted data is rendered)
- ID: SEC-scaffold-3
- Severity: LOW
- Location: apps/web/next.config.ts:9; apps/web/e2e/smoke.spec.ts:12
- Evidence: built `.next/routes-manifest.json` header for `/:path*`: `script-src 'self' 'unsafe-inline'`. The production page requires it today: `.next/server/app/index.html` contains `<script>self.__next_f.push([1,"..."])`. The e2e test only asserts `not.toContain("unsafe-eval")`, so nothing prevents the gap from persisting.
- Impact: CSP provides no XSS mitigation. Currently there is no sink rendering untrusted data, so no exploitable XSS exists; it becomes material as soon as checker results, findings (attacker-controlled repo/host strings) or report previews are rendered. ADR 0001 sections 5 and 8 already document this as a known gap.
- Reproduce: `npm run build -w @quantumready/web` then read `routes-manifest.json` headers, or `curl -sI http://127.0.0.1:3100/` against `npm run start`.
- Fix: before the `tls-checker` result page ships, move CSP to middleware/proxy with a per-request nonce + `'strict-dynamic'` (Next.js supports nonce propagation), drop `'unsafe-inline'` from `script-src`, and add an e2e assertion that `script-src` does not contain `'unsafe-inline'` in production. Consider `require-trusted-types-for 'script'` later.
- Confidence: high

### [LOW] Env validation is never executed and `NEXT_PUBLIC_APP_URL` accepts any URL scheme
- ID: SEC-scaffold-4
- Severity: LOW
- Location: apps/web/src/lib/env.ts:9 and :14; .env.example:2
- Evidence: `grep -rn "parseEnv\|process.env" apps/web/src packages/shared/src` -> `parseEnv` is only referenced by `env.test.ts`; nothing parses `process.env` at startup, although `.env.example:2` states "All variables are validated at startup". `NEXT_PUBLIC_APP_URL: z.url().default("http://localhost:3000")`; zod probe: `z.url().safeParse("javascript:alert(1)").success === true`, same for `file:///etc/passwd` and `data:text/html,x`. A production deployment with the variable unset silently gets `http://localhost:3000`.
- Impact: operator-controlled, so not remotely exploitable now. Once this URL is used for OAuth/GitHub App callbacks, Stripe `success_url`, email links or CSRF origin checks, a mis-set or missing value fails open (wrong origin, non-https, `javascript:` link) instead of failing at boot.
- Reproduce: `node -e 'const {z}=require("zod");console.log(z.url().safeParse("javascript:alert(1)").success)'` in apps/web -> `true`.
- Fix: export a single `env = parseEnv(process.env)` evaluated at server start (e.g. imported from `instrumentation.ts`), restrict to `z.url({ protocol: /^https?$/ })`, require `https` and no default when `NODE_ENV === "production"`. Add unit tests for the rejected schemes and the production-without-value case.
- Confidence: high

### [LOW] Local DoD semgrep script is weaker than CI and the security-auditor role
- ID: SEC-scaffold-5
- Severity: LOW
- Location: package.json:20 vs .github/workflows/ci.yml:104-106
- Evidence: `"semgrep": "semgrep scan --metrics=off --error --config p/owasp-top-ten --config p/secrets"` omits `p/typescript` and `p/golang`, which CI and `.claude/agents/security-auditor.md` run. `npm run dod` (package.json:22) is what agents use to claim "done".
- Impact: an agent can pass the local DoD while CI fails on TS/Go rules; inconsistency in the gate used as audit evidence. No direct exploit.
- Reproduce: compare the two command lines; today both report 0 findings, so the gap is latent.
- Fix: make `npm run semgrep` identical to the CI invocation (or have CI call `npm run semgrep`) so there is a single source of truth.
- Confidence: high

### [INFO] Secret scanning only covers committed history; local `secrets` step is currently vacuous
- ID: SEC-scaffold-6
- Severity: INFO
- Location: package.json:21; .github/workflows/ci.yml:121
- Evidence: `gitleaks git --no-banner --redact .` -> `0 commits scanned ... no leaks found`, while `gitleaks dir` over the same tree reports 8 hits (in ignored `.next/`). There is no pre-commit hook (`.git/hooks` has only samples).
- Impact: a secret is only caught after it is committed and pushed (CI then fails, but the secret is already in history and must be rotated). Not a bypass of the CI gate.
- Reproduce: commands above.
- Fix: add a pre-commit hook (`gitleaks git --pre-commit --staged --redact`) via a committed hooks dir or lefthook/husky (with `--ignore-scripts` compatible setup), and document it in README.
- Confidence: high

### [INFO] Next.js build output contains server-action and preview-mode keys
- ID: SEC-scaffold-7
- Severity: INFO
- Location: apps/web/.next/server/server-reference-manifest.json:4, apps/web/.next/server/preview-props.json:3-4, apps/web/.next/prerender-manifest.json:94-95, apps/web/.next/cache/.rscinfo:1
- Evidence: `gitleaks dir --no-banner --redact .` -> 8 `generic-api-key` hits, e.g. `encryptionKey": "REDACTED"`, `previewModeSigningKey": "REDACTED"`. Directory is gitignored (`.gitignore:9`), and CI uploads only `apps/web/playwright-report` (ci.yml:55), so nothing leaks today.
- Impact: if `.next/` is ever published (container image layer, build artifact, CDN sync of the whole folder), the server-actions encryption key and preview-mode keys leak, allowing forged preview-mode cookies and decryption of closure-bound server action args. With multiple instances, build-generated keys also differ per build.
- Reproduce: `npm run build -w @quantumready/web && gitleaks dir --no-banner --redact apps/web/.next`.
- Fix: when deployment is added, set `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` from the secret manager (validated in env.ts), never ship `.next/cache` or the raw `.next/` folder publicly, add `.next` to `.dockerignore`, and keep CI artifact uploads limited to test reports.
- Confidence: high

### [INFO] Tool and toolchain versions in CI are not tracked by Dependabot; Go toolchain not pinned in go.mod
- ID: SEC-scaffold-8
- Severity: INFO
- Location: .github/workflows/ci.yml:17-22; .github/dependabot.yml:3-16; workers/tls/go.mod:3
- Evidence: `SEMGREP_VERSION: "1.188.0"`, `GOVULNCHECK_VERSION: "v1.11.0"`, `GITLEAKS_VERSION: "8.30.1"` + `GITLEAKS_SHA256` are plain env strings that Dependabot (npm, gomod, github-actions only) never updates. `go.mod` declares `go 1.26` with no `toolchain` line while CI uses `GO_VERSION: "1.27.x"`, so the toolchain govulncheck evaluates (stdlib vulns) is not the one pinned for production builds.
- Impact: scanners silently age (older rules/detectors); stdlib-vuln results in CI may not reflect the toolchain used to build the shipped worker.
- Reproduce: read the cited lines.
- Fix: add a `toolchain go1.27.x` directive (or set `go-version-file: workers/tls/go.mod` in setup-go), and track scanner versions via Renovate regex managers or a scheduled reminder; document the bump procedure (including re-verifying the gitleaks SHA) in README.
- Confidence: medium

### [INFO] Go worker HTTP endpoint is unauthenticated; `TLS_WORKER_ADDR` can expose it without any guard
- ID: SEC-scaffold-9
- Severity: INFO
- Location: workers/tls/cmd/tlsworker/main.go:30-35; workers/tls/internal/server/server.go:20-29
- Evidence: `addrFromEnv` returns any non-empty `TLS_WORKER_ADDR` (e.g. `0.0.0.0:8081`) and the mux has no authentication. Only `/healthz` exists today. ADR 0001 section 8 lists worker-to-queue auth as deferred.
- Impact: none today. Once a check endpoint is added, a non-loopback bind would let anyone on the network use the worker as an outbound scanner (SSRF / scanning unowned targets), bypassing web-tier rate limits and DNS-TXT verification.
- Reproduce: `TLS_WORKER_ADDR=0.0.0.0:8081 go run ./cmd/tlsworker` then `curl http://<lan-ip>:8081/healthz`.
- Fix: in the `tls-checker` feature, require an auth mechanism (mTLS or signed job tokens) before any non-loopback bind is allowed (refuse to start otherwise), with a test.
- Confidence: high

### [INFO] .gitignore has no patterns for private-key files
- ID: SEC-scaffold-10
- Severity: INFO
- Location: .gitignore:4-6
- Evidence: only `.env*` is ignored for secrets; no `*.pem`, `*.key`, `*.p12`, `*.pfx`. `.env.example:12` anticipates `GITHUB_APP_PRIVATE_KEY`, which GitHub delivers as a downloaded `.pem` file that developers commonly drop into the repo.
- Impact: accidental `git add .` of a GitHub App private key; gitleaks in CI would catch a PEM block, but only after it is pushed.
- Reproduce: `touch app.private-key.pem && git status --short` shows it as untracked (not ignored).
- Fix: add `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.private-key.*` to `.gitignore` (with explicit `!fixtures/**` exceptions only if fake test certs are ever needed).
- Confidence: high

## Summary

No HIGH or CRITICAL issues. Scanners are clean (semgrep 0, npm audit 0, govulncheck 0, gitleaks 0
outside gitignored build output). CI hardening (permissions, SHA pinning, credential persistence,
`--ignore-scripts`, fail-closed gates) is in place. Five LOW and five INFO findings; SEC-scaffold-3
(inline-script CSP) should be treated as a blocker for the first feature that renders untrusted data.
