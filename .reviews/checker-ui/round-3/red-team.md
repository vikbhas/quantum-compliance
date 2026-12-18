# Red team: checker-ui, round 3

Branch `feat/checker-ui`, uncommitted tree (round-3 fixes F-0 to F-12). Agent: red-team. Date: 2026-12-18.
Scope: this repository and throwaway loopback servers only. No application code was changed.

## Summary

| Severity | New this round |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 1 (RED-checker-ui-r3-1) |
| INFO | 4 (RED-checker-ui-r3-2 to r3-5) |

- **F-1 holds.** No share surface was reachable with production defaults, even with a live token and a cached PNG.
- **F-2 is incomplete.** It closes the three round-2 cases, but the same SET ROLE weakness remains for roles other than the table owner.
- Already-ruled residuals that still reproduce: RT-3 (accepted), RT-5 (G-2), global-ceiling oracle RT2-2 / L14 (G-3), ambiguous send RT2-3 (G-8).

## Proof of concept (`.reviews/checker-ui/round-3/red-team-poc/`)

Each test asserts the secure behaviour, so a failing test means the attack worked.

| Suite | Command | Result |
| --- | --- | --- |
| Unit: round-2 suite re-run, plus `redteam-r3.test.ts` | `web/run-web-poc.sh` | 11 failed / 176 passed. 4 failures are the residuals above, 7 are r3-3, r3-4 and r3-5 |
| Postgres 17 role guard | `int/run-int-poc.sh` | 8 failed / 8 passed. 3 failures are r3-1, 5 are r3-2 |
| Live: three `next start` servers of the existing build | `live/run-live.sh` | 0 round-3 attacks worked. Round-2 suite: only L14 (deferred, G-3) worked |

The live run used a build made at 09:49 on 2026-12-18 while the reviewers ran in parallel; no app, shared or SQL source is newer than it.
Output is saved next to each suite (`*-output.txt`). The round-2 unit suite needed one change: the new `shareLinks` dependency.
The round-2 integration suite was not re-run as a whole: its three role-guard cases are ported as RT3-5 controls, but its
Redis ledger race cases (RT2-9, RT2-10) were not repeated.

## Attacks that failed (control held)

| Target | What was tried | Result |
| --- | --- | --- |
| `POST /api/v1/shares`, SHARE_LINKS unset | 30 header/path variants (Origin, Host, method override, `x-middleware-subrequest`, query, double slash, case) | Only 503, 308, 404. Plain request: 503 `share_disabled`. Share rows 3 before, 3 after |
| `/g/*` and the OG image, SHARE_LINKS unset | A live token from an enabled server on the same database, PNG already cached there. 13 paths x 7 header sets x GET/HEAD (182 requests), incl. RSC, prefetch, `/_next/image` | No host name and no image returned. The ten 200s are all `/g/T.rsc`, without the shared host |
| Token oracle while disabled | Live token against a random token, page and OG | Same status, type, caching and normalised length |
| Share UI and build output | `/check/{id}` props, prerendered `/g` files | `shareEnabled` false, no files |
| `SHARE_LINKS` / `NODE_ENV` parsing | 9 near-miss and 4 near-miss values | Never `enabled`; no fallback to the dev default |
| `PRIVACY_CONTACT_EMAIL` | 24 values: missing, reserved TLDs, case, spaces, trailing dot, IP, Unicode, lists, CRLF, markup | All refused (gap: r3-3) |
| OG in-flight cache | Shared failed render, synchronous throw, 40 interleaved renders, expiry; live: 40 concurrent requests for 4 snapshots | Nothing poisoned; 1 image per token, 4 distinct |
| OG past expiry / after takedown | Round-2 L10 | 404 |
| Caveat flag | Forged `certQuantumVulnerable: false`, near-miss algorithm names | Refused, or not `safe` (gap: r3-4) |
| CSRF, Host and X-Forwarded-Host poisoning | Round-2 L3, L4, L11; new: `/privacy` and the disabled response | 0 of 27 CSRF requests got 2xx; no attacker host reflected; no CORS header |
| Role guard, round-2 cases | `pg_write_all_data`, inheriting `qr_maintenance`, NOINHERIT owner; new: nested NOINHERIT chain, `ALTER ROLE ... SET role` on a superuser | All refused |
| `options=-c role=...` in DATABASE_URL | Role switch in the URL | Refused |
| Sequences | Looked for any in `public` | None exist |
| Recipient cap, header injection, tokens, PDF | Round-2 L1, L2, L5, L6, L9, L13, L15 | Held |

The L8 timing residual (G-3) did not fully separate in either run (medians 2.8 ms against 6.2 ms in the last). It is not fixed.

## Findings

### [LOW] Role guard still accepts logins that can SET ROLE to a deleting, BYPASSRLS or superuser role
- ID: RED-checker-ui-r3-1
- Severity: LOW
- Location: `apps/web/src/server/db/role-guard.ts`, `sessionRoleFacts`
- Evidence: `int/int-poc-output.txt`, RT3-6. Three `qr_web` members got `{ safe: true }`. Before each verdict, the test showed
  the login doing the following after `SET ROLE` (rolled back):
  - NOINHERIT member of `qr_maintenance`: deleted `check_snapshots` rows.
  - NOINHERIT member of a BYPASSRLS role with table grants: deleted `check_snapshots` rows.
  - NOINHERIT member of a superuser role: read `pg_authid`.

  F-2 moved only the owner check to `'MEMBER'`. `has_table_privilege` counts inherited privileges only, and `rolsuper` /
  `rolbypassrls` are read only for `current_user`, although those attributes are never inherited and are reached by SET ROLE.
- Impact: the startup check passes a login that is not least-privilege. The second case has the shape of Supabase's
  `authenticator` / `service_role` pair. Using it needs an operator misconfiguration plus a second bug that runs SQL, as in
  round 2 (R2-ROLE, ruled LOW).
- Reproduce: `red-team-poc/int/run-int-poc.sh`, describe block RT3-6
- Fix: evaluate every role `r` for which `pg_has_role(current_user, r.oid, 'MEMBER')` is true. Refuse if any has `rolsuper` or
  `rolbypassrls`, or holds an excess privilege via `has_table_privilege(r.oid, ...)`. Move the three cases into
  `app-roles.int.test.ts` first.
- Confidence: high

### [INFO] Role guard ignores predefined server roles, column grants and writes to `schema_migrations`
- ID: RED-checker-ui-r3-2
- Severity: INFO
- Location: `apps/web/src/server/db/role-guard.ts`, `EXCESS_PRIVILEGES` and `sessionRoleFacts`
- Evidence: `int/int-poc-output.txt`, RT3-7. The guard returned safe for a `qr_web` member that also had each of:
  `pg_execute_server_program`, `pg_write_server_files`, `pg_read_server_files`, `REFERENCES (id)` on `check_snapshots`
  (column grant), and INSERT/UPDATE on `schema_migrations`. The PoC shows the verdicts only; it did not run a server program
  or access server files.
- Impact: PostgreSQL documents the first two roles as a route to superuser-level access, so with a SQL injection this would
  reach the database host. Writing `schema_migrations` could make a later migration be skipped. All need an unusual explicit
  grant; managed Postgres normally does not offer the server roles.
- Reproduce: `red-team-poc/int/run-int-poc.sh`, describe block RT3-7
- Fix: with r3-1, refuse membership in the three `pg_*_server_*` roles, use `has_any_column_privilege` for REFERENCES, and
  treat INSERT/UPDATE on `schema_migrations` as excess.
- Confidence: high on the verdicts, medium on relevance

### [INFO] PRIVACY_CONTACT_EMAIL accepts subdomains of example.com/.net/.org and the reserved `.alt` TLD
- ID: RED-checker-ui-r3-3
- Severity: INFO
- Location: `apps/web/src/lib/env.ts`, `isPlaceholderMailDomain`
- Evidence: `web/web-poc-output.txt`, RT3-2. `parseEnv` accepts `privacy@mail.example.com`, `privacy@www.example.org` and
  `privacy@x.alt` with NODE_ENV=production. The code matches the verdict's wording ("is `example.com/.net/.org`").
- Impact: a copied placeholder can pass the launch check, leaving `/privacy` with a contact that receives no requests. Only the
  operator can cause this. A mistyped real domain passes too, so the check cannot prove delivery.
- Reproduce: `red-team-poc/web/run-web-poc.sh`, describe block RT3-2
- Fix: match the three example domains with "is or ends in", and add `alt`. Add "send a test message to the contact" to the
  launch preconditions in ADR 0003 section 6.
- Confidence: high

### [INFO] An ML-DSA key in a certificate signed with ECDSA or RSA shows no certificate caveat
- ID: RED-checker-ui-r3-4
- Severity: INFO
- Location: `packages/shared/src/checker-ui.ts`, `certQuantumStatus` (looks at the key algorithm only)
- Evidence: `web/web-poc-output.txt`, RT3-3. With `publicKeyAlgorithm: "ML-DSA"` and signature `ECDSA-SHA256` or
  `SHA256-RSA`, the OG image has no caveat line. The PDF (tested with ECDSA) has none either. `/g` uses the same function.
- Impact: a quantum attacker who can forge the issuer's signature can issue a replacement certificate, so "safe" overstates
  the certificate. Synthetic input only: the repository's own remediation text says no publicly trusted PQ certificates exist
  yet. The OG image still says "Not a quantum-safety rating".
- Reproduce: `red-team-poc/web/run-web-poc.sh`, describe block RT3-3
- Fix: return `safe` only if the signature algorithm is also ML-DSA, otherwise `undetermined`. `SharedGrade` does not carry the
  signature algorithm, so it must be added there.
- Confidence: high on behaviour, low on reachability today

### [INFO] The live result page gives no warning for an unknown certificate key
- ID: RED-checker-ui-r3-5
- Severity: INFO
- Location: `apps/web/src/components/check-result.tsx`; `packages/shared/src/tls-grade.ts`, `gradeTls`
- Evidence: `web/web-poc-output.txt`, RT3-3b. For the fixture `grade-a-cert-unknown.json`, `gradeTls` returns grade A with no
  certificate finding or reason. `check-result.tsx` never calls `certQuantumStatus`, so it shows only "Certificate key: unknown".
  The page was read, not rendered, for this case.
- Impact: F-9 made the share page, OG image and PDF fail closed, but `/check/{id}`, which every user sees first, shows an A
  without that warning. How often a real server yields `unknown` was not tested.
- Reproduce: `red-team-poc/web/run-web-poc.sh`, describe block RT3-3b
- Fix: show `CERT_UNDETERMINED_EN` in `check-result.tsx` when the status is `undetermined`, with a component test.
- Confidence: high on the missing warning, low on reachability

## Cleanup

Servers on ports 3331 to 3333 are stopped. Databases `qr_rt3_int` and `qr_rt3_live` and all `rt3_*` roles are dropped. Redis DB 11
was empty before the run and is empty again. Databases, roles and Redis DBs that existed before this review were left alone.
