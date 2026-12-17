# Deferred findings from the scaffold review

Ruled DEFERRED by the judge in `.reviews/scaffold/round-1/verdict.md`. Each must be picked up by
the named feature's architect plan; items marked SHIP BLOCKER must be closed before that feature ships.

| ID | Severity | Target feature | What must happen |
| --- | --- | --- | --- |
| SEC-scaffold-3 | LOW | tls-checker (SHIP BLOCKER) | Replace `'unsafe-inline'` in the production CSP with a nonce + `'strict-dynamic'` (middleware), and add an e2e assertion that the production CSP has no `unsafe-inline` in `script-src`. |
| SEC-scaffold-9 | INFO | tls-checker (SHIP BLOCKER) | Before any check endpoint is added to the Go worker: authenticate callers, and refuse a non-loopback `TLS_WORKER_ADDR` unless auth is configured. |
| SEC-scaffold-7 | INFO | deploy | Never ship `.next/` build output from a dev machine; set `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` from the secret store. |
| SEC-scaffold-8 (part) | INFO | ci-maintenance | Track the semgrep image digest, gitleaks and govulncheck versions pinned in `ci.yml` (Dependabot does not see them). |
| SEC-scaffold-r2-1 | LOW | tls-checker (close before adding any env var) | Extend the `process.env` lint ban: `no-restricted-globals`, selectors for `global.process`, `globalThis["process"]`, aliasing, non-null `process!.env`, dynamic `import("node:process")`; a check that `eslint-disable` comments cannot suppress it; regression tests. |
| SEC-scaffold-r2-2 | LOW | tls-checker (SHIP BLOCKER, or earlier if any feature reads `NEXT_PUBLIC_APP_URL` first) | Production URL: https only, loopback http only behind an explicit test-only flag, reject userinfo (`user:pw@`), origin only; fix the `.env.example` wording. |
| SEC-scaffold-r2-3 | INFO | ci-maintenance | Pin or log Semgrep rule-pack versions (rule count drifts between runs). |
| SEC-scaffold-r2-4 | INFO | ci-maintenance | `prepare` script: don't override an existing `core.hooksPath`, don't hide failures with `|| true`, and tell developers when the hook is not installed. |

Source of the r2 rows: `.reviews/scaffold/round-2/verdict.md`.

## Status update from tls-checker round 1 (builder; verified by judge, see .reviews/tls-checker/round-1/verdict.md)

| ID | Status | Where |
| --- | --- | --- |
| SEC-scaffold-3 | Implemented | `apps/web/src/proxy.ts`, `src/lib/csp.ts` (+ `csp.test.ts`), e2e `SEC-scaffold-3` test in `e2e/tls-check.spec.ts` |
| SEC-scaffold-9 | Implemented | `workers/tls/internal/server` (bearer auth), `cmd/tlsworker` refuses to start without a token on any address |
| SEC-scaffold-r2-1 | Implemented | `eslint.config.mjs`, `src/lib/eslint-env-ban.test.ts`, `src/lib/process-grep.test.ts` |
| SEC-scaffold-r2-2 | Implemented | `apps/web/src/lib/env.ts`, `src/lib/env.test.ts`, `.env.example` |
