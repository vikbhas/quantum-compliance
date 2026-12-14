# Security audit: scaffold, round 2

Reviewer: security-auditor (fresh reviewer). Date: 2026-12-14. Scope: re-verify the round-1 findings
the judge ACCEPTED (SEC-scaffold-1, -2, -4, -5, -6, -8 toolchain part, -10) and check whether the
fixes introduced new issues. DEFERRED items (SEC-3, -7, -9, -8 version tracking) were not re-raised;
none of them got worse. No file other than this report was modified (probe files and the throwaway
git repo used for the hook test live in the session scratchpad).

## Commands run and results

| Command (cwd = repo root unless noted) | Result |
| --- | --- |
| `semgrep --version` / `gitleaks version` / `go version` | 1.188.0 / 8.30.1 / go1.27.5 darwin/arm64 |
| `./scripts/semgrep.sh --json -q .` (host) | exit 0, **0 findings, 0 errors, 69 files scanned** |
| `docker run ... semgrep/semgrep@sha256:6b9720fe...` with repo mounted read-only at `/__w/QuantumReady/QuantumReady`, `GITHUB_WORKSPACE` and `CI` set, running `./scripts/semgrep.sh --json -q` | exit 0, **0 findings, 0 errors, 69 files scanned** (same as host) |
| Same container run **without** `GITHUB_WORKSPACE` | exit 2, `Detected Docker environment without a code volume` (semgrep's `adjust_for_docker()` only skips the `/src` check when `GITHUB_WORKSPACE` is set; Actions always sets it, so CI is unaffected) |
| Docker Hub registry `HEAD /v2/semgrep/semgrep/manifests/1.188.0` | `docker-content-digest: sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8`, which **matches** `ci.yml:98` (multi-arch OCI index) |
| `docker image inspect` / `docker run --entrypoint /bin/sh` on the pinned image | Alpine 3.23 (musl), runs as uid 0, `WORKDIR /src`, `/bin/sh` and `/usr/bin/git` present, no node (the Actions runner injects its own node for JS actions in container jobs) |
| `npm audit --audit-level=moderate` | `found 0 vulnerabilities`, exit 0 |
| `cd workers/tls && govulncheck ./...` | `No vulnerabilities found.`, exit 0; `go env GOVERSION` = `go1.27.5` |
| `gitleaks dir --no-banner --redact .` | 8 `generic-api-key` hits, **all in gitignored `apps/web/.next/`** (unchanged from round 1, SEC-7 deferred) |
| `gitleaks git --no-banner --redact .` | `0 commits scanned`, no leaks (repo still has no commits) |
| `npx eslint . --max-warnings=0` | exit 0 |
| `cd apps/web && npx vitest run --coverage.enabled=false` | 2 files, **18/18 tests pass** (incl. `env.test.ts` and `eslint-env-ban.test.ts`) |
| ESLint probes: `npx eslint --max-warnings=0 --stdin --stdin-filename apps/web/src/lib/probe.ts` x 37 variants | all 3 round-1 bypasses now blocked; **11 other variants still pass** (SEC-scaffold-r2-1) |
| `git check-ignore` on key/cert filenames | `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.private-key.*` all ignored |
| Throwaway repo with `core.hooksPath=<repo>/.githooks` | secret blocked on the first commit (no HEAD) and on a later commit; a clean commit passes; with gitleaks off PATH the hook exits 1 |
| Static read of `node_modules/next/dist/server/...` | a throwing `register()` aborts `next start` (see SEC-4 below); registration is skipped during `next build` |
| `node envprobe.mjs` importing `apps/web/src/lib/env.ts` (`parseEnv`) | production accepts `http://localhost:3000`, `http://[::1]:3000` and `https://user:pw@app.example/` (SEC-scaffold-r2-2) |

Not verified: an actual GitHub Actions run (repo has no commits, no remote run). I tried to start
`next start` with bad env to prove fail-fast at runtime, but the sandbox denied that step, so the
instrumentation result comes from reading Next's source, not from a run.

## Fix verification

| ID | Status | Evidence |
| --- | --- | --- |
| SEC-scaffold-1 | **FIXED** (mandatory part). Rule-pack logging was not done, see SEC-scaffold-r2-3 | `ci.yml:97-102`: the job runs in `container: image: semgrep/semgrep@sha256:6b9720fe...`, and the pip install is gone. The registry confirms the digest is the `1.188.0` tag. The script runs green inside that exact image with Actions-like env (69 files, 0 findings, 0 errors). The image has `/bin/sh` and git. It runs as root, so it can write to the runner-owned workspace, and `actions/checkout` sets `safe.directory`. PEP 668 risk removed. |
| SEC-scaffold-2 | **FIXED** for every reported variant and the exemption. **The ban can still be bypassed in other ways**: SEC-scaffold-r2-1 | Probes: `import { env } from "node:process"` -> `no-restricted-imports`; `import p from "node:process"` -> `no-restricted-imports`; `globalThis.process.env.X` -> `no-restricted-syntax`; `process.env.X` in `apps/web/src/foo.config.ts` -> `no-restricted-properties`. The exemption at `eslint.config.mjs:54` is now three named files. Regression tests exist in `eslint-env-ban.test.ts` and pass. |
| SEC-scaffold-4 | **FIXED**. Remaining weakness in prod validation: SEC-scaffold-r2-2 | `env.ts:11` `z.url({ protocol: /^https?$/ })`. `javascript:`, `file:`, `data:` and `ftp:` are rejected (tests at `env.test.ts:20-25`). An unset URL in production is rejected (`env.ts:20-22`). `instrumentation.ts` calls `loadEnv()`. In Next 16.5.1, `register()` errors are rethrown (`instrumentation-globals.external.js` catch -> `throw err`) and `render-server.js:124` awaits `server.prepare()`. `start-server.js:483-487` then calls `process.exit(1)`, so a bad env stops `next start`. Registration is skipped when `NEXT_PHASE === 'phase-production-build'`, so **instrumentation.ts cannot break `next build`**. `.env.example:2` now matches the real behaviour. |
| SEC-scaffold-5 | **FIXED** | `package.json:20` `"semgrep": "./scripts/semgrep.sh"`. `ci.yml:102` runs the same script. The script runs all 4 packs with `--error` and uses `exec`, so semgrep's exit code is passed through. |
| SEC-scaffold-6 | **FIXED** | `.githooks/pre-commit` runs `gitleaks git --pre-commit --staged --no-banner --redact` and is executable. `git config --local core.hooksPath` = `.githooks`. In the throwaway repo, the first commit (no HEAD) with a fake `ghp_` token was blocked (`leaks found: 1`, `git log` -> `does not have any commits yet`). A clean commit went through, a second commit with the secret was blocked, and with gitleaks off PATH the hook printed its message and the commit was refused. README:31,51-52 documents it. |
| SEC-scaffold-8 (toolchain) | **FIXED** (confidence medium on setup-go behaviour) | `workers/tls/go.mod:5` `toolchain go1.27.5`. `ci.yml:66-69` `go-version-file: workers/tls/go.mod`. Locally `go env GOVERSION` = `go1.27.5`. Even if setup-go installed only the `go 1.26` line, Go's default `GOTOOLCHAIN=auto` would switch to go1.27.5 (sumdb-verified). A `go version` step in CI would make this visible in the log. |
| SEC-scaffold-10 | **FIXED** | `.gitignore:33-37`. `git check-ignore` confirms `app.private-key.pem`, `myapp.2026-12-10.private-key.pem`, `server.key`, `cert.p12`, `x.pfx`, `sub/dir/foo.pem` are ignored. Out of the original scope but worth knowing: `id_rsa`, `id_ed25519` and `service-account.json` are not ignored. The new pre-commit hook covers these through gitleaks' private-key rules. |

## Checks for regressions introduced by the fixes (no finding unless listed below)

- **Semgrep inside the container**: works (see table). The `/src` requirement only applies outside
  Actions. Running the script inside the image locally needs `-e GITHUB_WORKSPACE=...` or a `/src`
  mount. That is a developer-ergonomics note, not a security issue.
- **Checkout in a container job**: the image has git, so `actions/checkout` will use git, not the REST
  fallback. Credentials are not persisted (`ci.yml:101`). The image is Alpine and has no node of its
  own. JS actions in Alpine container jobs depend on the runner shipping a musl node build for
  checkout's node version. I could not verify that offline. If it is missing, the job fails, which
  is fail-closed. The judge's request still stands: confirm the first real CI run is green.
- **Fail-closed**: the script uses `set -eu` + `exec semgrep ... --error`, so any finding or
  rule-fetch failure gives a non-zero exit. Inside Actions semgrep scans the checkout (cwd), not `/src`,
  so the scan cannot silently cover an empty directory.
- **instrumentation.ts**: it does not run during `next build`. During `next start` it fails fast (static
  evidence above). On serverless or lazy-prepare hosts, registration runs on the first request
  (`route-module.js:452`), so a bad env turns into request errors rather than boot errors. That still
  fails closed. There is no middleware or edge runtime yet, so the edge path is not relevant.
- **prepare script**: CI uses `npm ci --ignore-scripts`, so it never runs in CI. The command is fixed,
  with no interpolation. Minor side effects are in SEC-scaffold-r2-4.
- **Playwright config**: it passes `NEXT_PUBLIC_APP_URL=http://127.0.0.1:3100` only to the test web
  server, and `reuseExistingServer` is still off in CI. No issue, but this is the reason for the
  loopback exception in SEC-scaffold-r2-2.

## New findings

### [LOW] ESLint `process.env` ban still bypassable by eleven other access forms and by inline disable comments
- ID: SEC-scaffold-r2-1
- Severity: LOW
- Location: eslint.config.mjs:30-48; apps/web/src/lib/eslint-env-ban.test.ts:15-22
- Evidence: each of these exits 0 with `npx eslint --max-warnings=0 --stdin --stdin-filename apps/web/src/lib/probe.ts`:
  - `globalThis["process"].env.X` (the selector matches `property.name`, not a string-literal `property.value`)
  - `global.process.env.X`
  - `const p = process; p.env.X`
  - `(0, process).env.X`
  - `process!.env.X`, `(process as NodeJS.Process).env.X`, `(process satisfies NodeJS.Process).env.X`
  - `export function f(p = process) { return p.env.X; }`
  - `Reflect.get(process, "env")`
  - `const { process: p } = globalThis; p.env.X`
  - `const { env } = await import("node:process")` (`no-restricted-imports` does not cover `ImportExpression`)
  - `createRequire(import.meta.url)("process").env.X`
  - `// eslint-disable-next-line no-restricted-properties` followed by `process.env.X`

  Adding `--rule '{"no-restricted-globals":["error","process","global"]}'` closes 8 of these
  (`global.process`, alias, sequence, `!`, `as`, param default, `Reflect.get`, and `satisfies` by the
  same mechanism). It does not close `globalThis["process"]`, the `globalThis` destructure, dynamic
  `import()` or `createRequire`. The only non-test `process` reference in `apps/web/src` and
  `packages/shared/src` is `env.ts:51`, so a global ban has no collateral.
- Impact: same as SEC-scaffold-2. ADR 0001 relies on this guardrail to send every env and secret read
  through the zod-validated module. The remaining forms are less likely by accident than the round-1
  ones, but `global.process.env`, dynamic `import("node:process")` and a casual `eslint-disable` are
  realistic ways for unvalidated env reads, including future secrets, to slip past lint.
- Reproduce: write each snippet above to a file and run `npx eslint --max-warnings=0 --stdin --stdin-filename apps/web/src/lib/probe.ts < file`. Each exits 0.
- Fix: (1) add `no-restricted-globals: ["error", "process", "global"]` with `env.ts` and the named
  config files exempt. (2) Add `no-restricted-syntax` selectors for
  `MemberExpression[object.name='globalThis'][property.value='process']`,
  `VariableDeclarator[init.name='globalThis'] > ObjectPattern`,
  `ImportExpression[source.value=/^(node:)?process$/]`, and add `node:module`/`module` to
  `no-restricted-imports`. (3) Add a lint-independent check that comments cannot suppress: a Vitest
  test or a custom semgrep rule in `scripts/semgrep.sh` that fails on any `\bprocess\b` token under
  `apps/web/src` and `packages/*/src` outside `env.ts`. (4) Add these variants to
  `eslint-env-ban.test.ts`.
- Confidence: high

### [LOW] Production env validation accepts plain-http loopback URLs (the `.env.example` value) and credentials in the URL
- ID: SEC-scaffold-r2-2
- Severity: LOW
- Location: apps/web/src/lib/env.ts:9, :24-28; .env.example:6
- Evidence: `parseEnv` called directly, with results:
  - `{NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"http://localhost:3000"}` -> ACCEPT. This is the exact value in `.env.example:6`.
  - `{NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"http://[::1]:3000"}` -> ACCEPT
  - `{NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"https://user:pw@app.example/"}` -> ACCEPT
  - `{NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"https://app.example/path?x=1#f"}` -> ACCEPT

  The loopback exception (`LOCAL_HOSTS`) exists only so the Playwright production build passes
  (`playwright.config.ts:16-17`). Separately, all production checks depend on the runtime `NODE_ENV`.
  `next start` keeps an operator-supplied `NODE_ENV=development` (`node_modules/next/dist/bin/next:68-87`
  only warns). In that case the whole production branch is skipped and the silent
  `http://localhost:3000` default returns.
- Impact: SEC-scaffold-4 asked for https and no default in production. A deployment that copies
  `.env.example` values, or sets `NODE_ENV` wrongly, still boots with a non-https localhost origin.
  Nothing consumes the URL today. Once it drives OAuth/GitHub App callbacks, Stripe `success_url`,
  email links or CSRF origin checks, those break or fail open. A URL with credentials would put them
  in every generated link, and the variable is `NEXT_PUBLIC_`, so it reaches the client bundle.
- Reproduce: in apps/web, import `src/lib/env.ts` from a Node script and call `parseEnv` with the
  inputs above. Or add a Vitest case expecting
  `parseEnv({NODE_ENV:"production", NEXT_PUBLIC_APP_URL:"http://localhost:3000"})` to throw. It
  currently does not.
- Fix: require `https:` in production with no hostname exception. Let the e2e server opt in through
  an explicit test-only flag that the schema validates and that is set only in `playwright.config.ts`
  `webServer.env`, for example `ALLOW_INSECURE_APP_URL=1`, rejected when combined with a non-loopback
  host. Reject URLs with `username`/`password`, and require origin-only (`url.pathname === "/"`, no
  search or hash). Add failing tests first for each case.
- Confidence: high (behaviour), medium (future impact)

### [INFO] Semgrep rule packs still unversioned and their versions are not logged
- ID: SEC-scaffold-r2-3
- Severity: INFO
- Location: scripts/semgrep.sh:5-7; docs/decisions/scaffold-deferred.md:11
- Evidence: the script still uses live `--config p/owasp-top-ten ... p/golang` and does nothing to
  record which rule versions ran. The judge's SEC-1 ruling asked to "log the rule-pack versions", and
  only allowed vendoring or snapshotting to be deferred. `scaffold-deferred.md` tracks the image
  digest, gitleaks and govulncheck versions, but not rule-pack logging or snapshotting.
- Impact: two CI runs on the same commit can apply different rules. The gate's audit evidence (DoD
  item 4) cannot show what was checked. No direct exploit.
- Reproduce: `grep -n config scripts/semgrep.sh`. Run it twice with `--json` and compare: nothing
  identifies the rule-pack version.
- Fix: in `scripts/semgrep.sh`, emit the rule IDs and count (`--json` -> `jq '[.results, .paths]'` is
  not enough; use `semgrep --dump-config` or `--json` `.rules`/`.version` where available, or save
  the fetched rule YAML and print its sha256). Alternatively, add a row to `scaffold-deferred.md` so
  `ci-maintenance` owns snapshotting the packs into the repo.
- Confidence: high

### [INFO] `prepare` script silently overrides an existing hooksPath and hides install failure
- ID: SEC-scaffold-r2-4
- Severity: INFO
- Location: package.json:24
- Evidence: `"prepare": "git config core.hooksPath .githooks || true"`. It writes the repo-local
  setting, which takes precedence over a developer's global `core.hooksPath`. `|| true` hides any
  failure, for example git missing, or running outside a work tree. Anyone who installs with
  `--ignore-scripts` (as CI does, and as security-minded developers often do) never gets the hook.
  Nothing reports that.
- Impact: a developer's global hooks (for example an organisation-wide secret scanner) stop running in
  this repo without notice, or the gitleaks hook is silently absent. Either way, secret scanning falls
  back to CI only, after the push. Low likelihood, low impact.
- Reproduce: `git config --global core.hooksPath ~/.hooks && npm install`, then
  `git config core.hooksPath` -> `.githooks` (the global hooks no longer run here). Or run
  `npm ci --ignore-scripts`: the hook is not installed and no message is printed.
- Fix: in the hook script or a small `scripts/install-hooks.sh`, warn instead of silently overwriting
  a different existing value, and print a one-line warning when setup fails. Add a check to
  `npm run dod`, such as `test "$(git config core.hooksPath)" = .githooks || echo WARN`, so agents
  notice a missing hook.
- Confidence: medium

## Summary

All seven accepted round-1 findings are fixed as the judge specified. The semgrep gate is
digest-pinned, the digest is verified against the registry, and the script runs green inside the
pinned image. One gate is shared between CI and local runs. Env validation now restricts schemes,
runs at startup and fails fast. The gitleaks pre-commit hook works, including on the first commit,
and fails closed. The Go toolchain is pinned. Private-key files are ignored. Scanners are clean:
semgrep 0, npm audit 0, govulncheck 0, gitleaks 0 outside ignored `.next/`.

There are 2 new LOW findings and 2 new INFO findings, and no HIGH or CRITICAL. SEC-scaffold-r2-1:
the lint ban can still be bypassed through less common access forms. SEC-scaffold-r2-2: production
accepts `http://localhost` and URLs with credentials. Neither is exploitable today, because there is
no env consumer beyond the URL default and no secret is read anywhere.
