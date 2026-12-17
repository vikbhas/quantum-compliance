# tls-checker round 1: build log (builder)

Date: 2026-12-14. Branch `feat/tls-checker`, uncommitted (the orchestrator commits after SHIP).
Environment: macOS arm64, Node 22.23.5, go1.27.5 (pinned toolchain), Redis 7 on 127.0.0.1:6379,
OpenSSL 4.1.1, semgrep 1.x (185 rules), govulncheck, gitleaks.

## Definition of Done results

| DoD | Command | Result |
| --- | --- | --- |
| 1 | `npm run lint` | PASS (0 errors, 0 warnings) |
| 1 | `npm run typecheck` | PASS (web + shared) |
| 1 | `npm test` | PASS: web 123/123 (11 files), shared 193/193 (5 files); coverage thresholds 90% met |
| 1 | `npm run e2e` | PASS: 11/11 (3 smoke + 8 tls-check) against production build + consumer + `qr_e2e` worker + Redis |
| 2 | `npm run go:vet` | PASS (`go vet ./...` and `-tags qr_e2e`) |
| 2 | `npm run go:test` | PASS (`go test ./... -race`, plus `-tags qr_e2e ./internal/netguard/`) |
| 2 | `npm run go:coverage` | PASS: 98.0% on `internal/` (checker 97.7%, netguard 96.9%, server 100%) |
| 2 | `npm run go:e2e-check` | PASS: production tlsworker has no `qr_e2e` marker or `netguard.e2e*` symbol (positive control passes) |
| 2 | `npm run go:integration` | PASS: 3/3 OpenSSL cross-checks (s_server X25519MLKEM768, s_server X25519, s_client agrees with Go) |
| 3 | `npm run audit` | PASS: found 0 vulnerabilities |
| 3 | `npm run go:vulncheck` | PASS: No vulnerabilities found |
| 4 | `npm run semgrep` | PASS: 185 rules on 138 files, 0 findings |
| - | `npm run secrets` (gitleaks git) | PASS: no leaks (history only; new files are uncommitted) |
| - | `gitleaks dir .` (working tree) | PASS: no leaks found |
| 5 | security-auditor / red-team | NOT RUN (next step of the workflow) |
| 6 | Docs | README, ADR 0002, CHANGELOG, .env.example, plan header fixed + "Plan change requests" |

Fuzzing (not part of DoD): `FuzzValidateHost` 20 s and `FuzzIsPublic` 20 s, no failures.

## Coverage on scanner and grading logic

- `packages/shared`: 99.32% statements / 98.91% branches overall; `tls-grade.ts` 100%, `tls-check.ts` 98.4%.
- `apps/web` (`src/lib` + `src/server`): 98.28% statements / 93.15% branches / 100% lines.
  Wiring-only files excluded from the unit gate and covered by e2e: `server/tls-check/deps.ts`,
  `main.ts`, `testing.ts`, `lib/runtime.ts`.
- Go `internal/`: 98.0% (checker 97.7%, netguard 96.9%, server 100%).

## Items for the reviewers and judge

1. **Semgrep suppression, needs a ruling.** Two line-level suppressions in
   `workers/tls/internal/checker/helpers_test.go` for
   `go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key`: the test helper
   deliberately generates RSA-1024 and RSA-2048 keys in memory as inputs for the
   `tls.cert.weak-key` / `tls.cert.quantum-vulnerable-key` detection tests. No other suppression
   was added. `InsecureSkipVerify` in `checker.go` is not flagged by any rule and carries no suppression.
2. **Deviations from the plan** are listed in `docs/plans/tls-checker.md` -> "Plan change requests" (9 items).
3. **Scaffold deferrals closed in this feature:** SEC-scaffold-3, -9, -r2-1, -r2-2
   (`docs/decisions/scaffold-deferred.md`, status table at the end).
4. **CI Redis image** is pinned by tag (`redis:7.4-alpine`), not digest. Marked TODO(ci-maintenance).
5. **Golden observations** in `workers/tls/internal/checker/testdata/golden` assume AES-capable
   hardware (TLS 1.3 suite `TLS_AES_128_GCM_SHA256`); true for GitHub runners and Apple silicon.
6. CI was not run (no push). The workflow YAML parses; the e2e job now needs Go and a Redis service.
