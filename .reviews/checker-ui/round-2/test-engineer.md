# checker-ui, review round 2: test-engineer

Branch `feat/checker-ui`, uncommitted working tree, 2026-12-17. Inputs: plan (CR 1-11), ADR 0003,
docs/decisions/checker-ui.md, round-1 verdict, round-2 build log, and the code.
New proof tests are in `apps/web/tests/adversarial/round-2/`. No application code was changed.

## Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 3 |
| INFO | 5 |

Every accepted round-1 fix (M-1..M-4, L-1..L-8, D-1, D-2) is implemented, and its tests in the DoD suites are
non-vacuous (details below). I tried hard to break the Lua ledger, the DATABASE_URL validator, the PDF wrapping and the
OG layout, and could not. The remaining findings are latent or defence-in-depth gaps. None of them blocks SHIP.

## What I ran

| Command | Result |
| --- | --- |
| `npm test` | exit 0. web 34 files / 488 tests (98.14 / 95.01 / 96.47 / 98.77); shared 9 / 308 |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run test:int` | exit 0. 6 files / 44 tests; 97.93 / 93.1 / 93.75 / 100 |
| `npm run e2e` | exit 0. 26 passed (incl. M-4 share caveat, flow 4/5, non-vacuous D-7, JS confirm page, flow 1 from `/`) |
| `npm run typecheck`, `eslint apps/web/tests/adversarial/round-2` | exit 0 |
| `npx vitest run --config tests/adversarial/vitest.config.ts` | 10 of 73 round-2 tests fail (proofs below). The 11 pre-existing failures (TE-6 punycode, TE-11 denylist) are deferred by design |
| `npx vitest run --config tests/adversarial/round-2/vitest.int.config.ts` (PG 17.1, Redis 7.2) | 4 fail / 6 pass (proofs below) |

I did not re-run go tests, govulncheck, npm audit, semgrep or gitleaks. The judge re-runs them.

## Verification of the accepted fixes

| Fix | Verdict | Evidence / what I added |
| --- | --- | --- |
| M-1 | done | No marketing, lead or unsubscribe code is left (grep). `.strict()` returns 400 for `marketingConsent` (unit + e2e flow 4). The int test and e2e `dumpAllTables` find no address in any table. The template has no marketing wording |
| M-2 | done, robust | Lua reserve/release is atomic. Redis contract: 20 parallel → 2. My Redis attacks all pass: 40 parallel requests for different mailboxes at 295/300 → exactly 5 reserved; 60 interleaved reserve/release/confirm on one key never go over 2/6, and the global count equals the live members; a release with the wrong keys, of an unknown member or after the 7-day trim never drains the global count. Concurrent first confirmations (8 parallel, real PG) → exactly 5 downloads and exactly 1 `firstConfirmation` |
| M-3 | done, robust | 49-URL fuzz (`database-url-fuzz.test.ts`) checked against node-postgres' own `Client#connectionParameters`: encoded or duplicate keys, `host=`/`hostaddr=`, `%2E`/`%00`/percent-encoded `localhost`, `#@`, `\@`, embedded TAB/LF, multi-host, socket paths, `ssl=`, `uselibpqcompat`, `sslnegotiation`, `options`. Every accepted URL is loopback or has verified TLS. No reason string echoes the URL. Line 54 (`rejectUnauthorized === false` once `verify-full` is enforced) cannot be reached today and is harmless defence in depth |
| M-4 | done | `QUANTUM_VULNERABLE_KEYS` is imported, not copied. A schema refine keeps the flag consistent. OG/page/PDF EN+DE are tested positive and negative. e2e passes |
| L-1 | done, robust | I added a 253-char host made of the widest glyphs (`m`/`w`), with all 12 reasons, the caveat, EN+DE: every PDF line stays above the 56 pt bottom margin, and no OG ink lands in the right or bottom 72 px padding (`pdf-page-fit.test.ts`, `og-wide-host.test.tsx`, all pass). Note: the "253-char" hosts in `pdf-layout.test.ts`/`og-layout.test.tsx` are 252 chars; mine are 253 |
| L-2 | done | The tests are now in `e2e/`, and `app-roles.int.test.ts` is in `src/`. The D-7 e2e asserts exactly 10 requests |
| L-3 | done | Font read once, LRU, expiry honoured (I added extra expiry tests, which pass). Residual: TE-r2-3 |
| L-4 | done | README runbook, `/privacy` contact (e2e) |
| L-5 | done, with gaps | `checkSessionRole` is tested on both branches in the int suite. The refusal wiring in `deps.ts` is excluded from coverage and had no test. My `deps-refusal.test.ts` drives it: refusal returns 503 on every request, the check runs once, the pool is closed and one log line is written; a DB-down check is retried; non-production skips the guard. All pass except the pool leak (TE-r2-5). Blind spots: TE-r2-4 |
| L-6 | done | `scripts/semgrep.sh` scans tracked and untracked files |
| L-7 | done | `loadMaintenanceEnv` is used by `migrate-main.ts` and `retention/main.ts`, and needs no web secrets |
| L-8 | done | The default-privilege revoke is tested against a simulated Supabase default grant (not vacuous). Lint gap: TE-r2-2 |
| D-1/D-2 | done, minor drift | See TE-r2-6 |

Acceptance criteria with no covering test in the DoD suites: none found. (The L-5 refusal path is covered only by my
adversarial test; see TE-r2-5's Fix.)

---

### [LOW] Email send inside the DB transaction holds a pooled connection; a slow or hung send starves the pool
- ID: TE-checker-ui-r2-1
- Severity: LOW
- Location: apps/web/src/server/checker-ui/report-request.ts:54-63, apps/web/src/server/checker-ui/handlers.ts:164-178, apps/web/src/server/mail/mailer.ts:15
- Evidence: `create()` runs `await send()` between `BEGIN` and `COMMIT` (`db.transaction`). `Mailer.send` has no timeout, and the pool has no `idle_in_transaction_session_timeout` (pool.ts sets only `statement_timeout`). With `max` connections each inside a send, any other query fails: `Error: timeout exceeded when trying to connect` (2 s).
- Impact: Once a real provider is enabled, slow provider responses or a provider outage take every pooled connection (10). The share page, OG image, confirm/PDF download and share creation then all answer 503. A send that hangs holds its connection, and an open transaction, forever. A failed send releases its reservation, so the global ceiling does not limit retries during an outage. Not reachable today: production allows only `MAIL_TRANSPORT=disabled`, and the outbox and memory transports are instant.
- Reproduce: `DATABASE_URL=postgres://localhost:5432/postgres npx vitest run --config tests/adversarial/round-2/vitest.int.config.ts report-store` → "PROOF: with every pooled connection inside an in-flight send..." fails with the connect timeout.
- Fix: Add it to the `MAIL_TRANSPORT` preconditions (ADR 0003 §7) as a new gate: (a) a hard timeout on `Mailer.send`, (b) `idle_in_transaction_session_timeout` on the pool, (c) preferably a separate small pool for report creation, or insert-then-send with a `sending` status that the sweep cleans up, so no transaction stays open across a network call. Keep the proof test as the regression test.
- Confidence: high

### [LOW] Migration lint silently skips CREATE TABLE written in common alternative forms
- ID: TE-checker-ui-r2-2
- Severity: LOW
- Location: apps/web/src/server/db/migrations.test.ts:12 (`/CREATE TABLE\s+([a-z_]+)\s*\(([\s\S]*?)\n\);/g`)
- Evidence: The regex finds none of these: `CREATE TABLE IF NOT EXISTS x (`, `CREATE TABLE public.x (`, `create table x (`, `CREATE TABLE "x" (`, `CREATE TABLE scan2_x (`, a closing `  );` that is indented, `) WITH (...);`, `CREATE UNLOGGED TABLE`. Such a table is invisible to every lint that relies on it: retention header + `expires_at` (plan §3), RLS enabled + revoke lists (L-8) and "no email column" (M-1(e)). The `count >= 3` guard does not catch a new table that is skipped.
- Impact: A future migration (Scanner tables are next) can add a table without RLS, without retention or with an `email` column while the lint stays green. That defeats the purpose of the L-8 and M-1(e) lints. The int tests still deny `anon` through default privileges, but the retention and email rules have no other guard.
- Reproduce: `npx vitest run --config tests/adversarial/vitest.config.ts round-2/migration-lint` → 8 failures. The control test (today's migrations: every `CREATE TABLE` seen) passes.
- Fix: In the lint, count `/\bCREATE\s+(?:UNLOGGED\s+)?TABLE\b/gi` in comment-stripped SQL and assert that it equals the number of parsed tables, so an unrecognised form fails the lint. Or widen the regex (`(?:IF NOT EXISTS\s+)?(?:public\.)?"?([a-z0-9_]+)"?`, `\n\s*\)[^;]*;`, case-insensitive).
- Confidence: high

### [LOW] OG PNG cache has no in-flight de-duplication; concurrent misses each render
- ID: TE-checker-ui-r2-3
- Severity: LOW
- Location: apps/web/src/server/og/share-image.tsx:117-131
- Evidence: 20 concurrent `cache.get("hot", ...)` calls on a cold cache cause 20 renders. The L-3 unit test checks only a sequential second render. Separately, cycling through 101 snapshots (maxEntries + 1) makes every request a miss: 303 requests, 303 renders.
- Impact: A share link posted in a busy channel is unfurled by many crawlers within milliseconds, and each one pays for a full Satori/resvg render. That is the CPU cost DA-8 wanted the cache to remove. The per-client view limit (120/min) still applies, and G-7 covers the aggregate bucket, so this reduces the benefit of L-3 rather than opening new exposure.
- Reproduce: `npx vitest run --config tests/adversarial/vitest.config.ts round-2/og-cache` → "concurrent misses ... each render" fails (expected 1, got 20).
- Fix: Store the render promise in the map (or a separate `inflight` map keyed by snapshot id) and delete it on rejection. Add the concurrent test to `share-image.test.tsx`.
- Confidence: high

### [INFO] Role guard judges two misconfigured login roles as safe
- ID: TE-checker-ui-r2-4
- Severity: INFO
- Location: apps/web/src/server/db/role-guard.ts:28-33; db/roles.sql:53-57
- Evidence: (1) a login role granted the table owner `WITH INHERIT FALSE` gets `{safe:true}`, because `pg_has_role(..., 'USAGE')` ignores SET-only membership, and `SET LOCAL ROLE <owner>` then succeeds. (2) a `qr_web` member that also holds `pg_write_all_data` gets `{safe:true}`, and `DELETE FROM share_links` is permitted because the `qr_web_all` policies have no `FOR` clause (that is, FOR ALL), so RLS allows the DELETE.
- Impact: Neither case skips RLS silently on the app's own (parameterised) queries. Both need an operator misconfiguration plus a query-injection bug before they can be exploited. The guard exists to catch misconfiguration, though, and the M-1(b) claim "qr_web has DELETE on no table" rests on grants alone.
- Reproduce: `... vitest.int.config.ts round-2/role-guard` → 2 failures.
- Fix: Use `pg_has_role(current_user, c.relowner, 'MEMBER')` (or also check `'SET'` on PG16+), and refuse membership in `pg_write_all_data`/`pg_read_all_data`. Optionally scope the `qr_web_all` policies `FOR SELECT`/`FOR INSERT`/`FOR UPDATE` explicitly.
- Confidence: high

### [INFO] getCheckerUiDeps() leaks the pool it built when the startup role check throws
- ID: TE-checker-ui-r2-5
- Severity: INFO
- Location: apps/web/src/server/checker-ui/deps.ts:34-43, 68-73
- Evidence: `build()` calls `createDb()` and then `await checkSessionRole(db)`. If the check throws (DB slow or down), `db.end()` is never called, `ready` is reset, and the next request creates a new pool. In my mocked test, 3 failed attempts give 0 `end()` calls (expected 3). The refusal path itself works (503 on every request, checked once, pool closed, one log line).
- Impact: While Postgres is reachable but slow (for example, the statement times out at 5 s), each retry leaves one connection idling for up to 30 s. This causes small connection churn during an incident. It is not a security issue.
- Reproduce: `npx vitest run --config tests/adversarial/vitest.config.ts round-2/deps-refusal` → "does not leak the pool" fails.
- Fix: `try { verdict = await checkSessionRole(db) } catch (e) { await db.end().catch(() => {}); throw e; }`. Move `deps-refusal.test.ts` into `src/` so the L-5 wiring has a test in the DoD suite (deps.ts is excluded from coverage).
- Confidence: high

### [INFO] Documentation drift after round 2
- ID: TE-checker-ui-r2-6
- Severity: INFO
- Location: docs/adr/0003-checker-ui.md §4 table; apps/web/src/server/db/pool.ts:6
- Evidence: (a) The ADR says `report:global:{utc-day}` lives "2 days". The script sets `EXPIRE 86400 NX` (1 day): `TTL` = 86400 in the Redis test. 1 day is functionally fine (the key is only used on its own UTC day). (b) The ADR row "Confirm and unsubscribe 30/h/client": unsubscribe was removed by M-1. (c) The pool.ts comment says TLS is enforced as "sslmode=verify-full|require in production". After M-3, `require` is rejected and the rule applies in every NODE_ENV.
- Impact: Readers get a wrong picture of retention and the TLS rule. The ADR is the audit document for retention.
- Reproduce: `... vitest.int.config.ts round-2/ledger-redis` → "ADR ... lives 2 days" fails. Read the cited lines.
- Fix: Change the ADR to "1 day (EXPIRE NX at the first send of the day)", delete "and unsubscribe", and update the pool.ts comment.
- Confidence: high

### [INFO] A local part that starts with "+" canonicalises to an empty local part
- ID: TE-checker-ui-r2-7
- Severity: INFO
- Location: apps/web/src/server/checker-ui/rate-limit.ts:41-47
- Evidence: `EmailSchema` accepts `+x@example.com`, and `canonicalEmail` turns it into `@example.com`. Every `+anything@example.com` therefore shares one P-RCPT budget, and so do distinct mailboxes such as `+sales@`/`+support@` on domains without sub-addressing.
- Impact: Negligible. These addresses are rare, and the effect is a smaller budget (stricter), not a bypass.
- Reproduce: `canonicalEmail("+x@example.com") === "@example.com"`.
- Fix: Cut at the first `+` only when it is not at index 0 (`plus > 0`), and add a unit case.
- Confidence: high

### [INFO] Ledger script relies on Redis >= 7 (EXPIRE NX), and Lua does not roll back on error
- ID: TE-checker-ui-r2-8
- Severity: INFO
- Location: apps/web/src/server/checker-ui/recipient-ledger.ts:59-64
- Evidence: `ZADD`, `PEXPIRE` and `INCR` run before `EXPIRE ... NX`. On Redis < 7.0, `NX` is a syntax error. Redis does not roll back the earlier writes of a script that raises an error, so every request would consume a recipient slot and a global count (with no TTL on the global key) and answer 503. The keys also span hash slots, so Redis Cluster would reject the script with CROSSSLOT. CI and local use 7.4/7.2, and tls-check already uses `EXPIRE NX` in MULTI. No README or ADR line states the minimum Redis version or "no cluster".
- Impact: Only on an unsupported managed Redis. It would fail closed for availability and also lock recipients out for 7 days.
- Reproduce: Reasoning from the Redis scripting semantics. Not reproduced: the local server is 7.2.
- Fix: Document "Redis >= 7.0, single shard" in ADR 0003 / README. Optionally move `EXPIRE NX` before the writes, or check `INFO server` at startup.
- Confidence: medium

## New test files

- `apps/web/tests/adversarial/round-2/pdf-page-fit.test.ts`: 4 pass (L-1 worst case)
- `apps/web/tests/adversarial/round-2/og-wide-host.test.tsx`: 3 pass (L-1 worst case)
- `apps/web/tests/adversarial/round-2/database-url-fuzz.test.ts`: 49 pass (M-3)
- `apps/web/tests/adversarial/round-2/og-cache.test.ts`: 3 pass, 1 PROOF (TE-r2-3)
- `apps/web/tests/adversarial/round-2/migration-lint.test.ts`: 1 control passes, 8 PROOF (TE-r2-2)
- `apps/web/tests/adversarial/round-2/deps-refusal.test.ts`: 3 pass, 1 PROOF (TE-r2-5)
- `apps/web/tests/adversarial/round-2/ledger-redis.int.test.ts`: 5 pass (M-2 attacks), 1 PROOF (TE-r2-6a)
- `apps/web/tests/adversarial/round-2/report-store.int.test.ts`: 1 pass (confirm race), 1 PROOF (TE-r2-1)
- `apps/web/tests/adversarial/round-2/role-guard.int.test.ts`: 2 PROOF (TE-r2-4)
- `apps/web/tests/adversarial/round-2/vitest.int.config.ts`: runner for the `*.int.test.ts` above
