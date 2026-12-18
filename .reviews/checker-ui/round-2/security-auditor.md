# Security audit: checker-ui, round 2 (security-auditor, 2026-12-17)

Branch `feat/checker-ui`, uncommitted working tree. A fresh defensive review of the whole feature as it stands after the
round-2 fixes. Inputs: `docs/plans/checker-ui.md` (incl. change requests 1-11), `docs/adr/0003-checker-ui.md`,
`docs/decisions/checker-ui.md`, `round-1/verdict.md`, `round-2/build-log.md`, and the code. No application code was changed.
The only temporary artefacts (a throwaway Postgres database and a scratch gitleaks corpus) were created outside the repo and
removed.

## Summary

| Severity | Count |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 3 |
| INFO | 5 |

No HIGH or CRITICAL issue. All six round-1 MEDIUM root causes are fixed in code, and I checked each fix (see "Round-1
fixes verified"). The three LOW findings are latent while production runs `MAIL_TRANSPORT=disabled` (LOW-2), are about
future migrations (LOW-3), or are transparency wording (LOW-1).

## Tool output

| Tool | Command | Result |
| --- | --- | --- |
| Semgrep | `bash scripts/semgrep.sh` (p/owasp-top-ten, p/secrets, p/typescript, p/golang, `--error`, tracked + untracked) | `Ran 332 rules on 391 files: 0 findings.` exit 0 |
| npm audit | `npm audit --audit-level=moderate` | `found 0 vulnerabilities` |
| Dependencies | `npm ls pg pg-connection-string pdf-lib` | `pg@8.23.1`, `pg-connection-string@2.14.1` (deduped with pg's own copy), `pdf-lib@1.17.1` (`pako@1.0.11`, `@pdf-lib/standard-fonts@1.0.0`, `@pdf-lib/upng@1.0.1`). All pinned exactly in `apps/web/package.json`. pg and pg-connection-string are the latest published versions. |
| govulncheck | `cd workers/tls && govulncheck ./...` | `No vulnerabilities found.` |
| gitleaks (history) | `gitleaks detect --no-banner` | `4 commits scanned ... no leaks found` |
| gitleaks (working dir) | `gitleaks dir --no-banner .` | 9 hits, all `generic-api-key` in `apps/web/.next/**` (Next.js preview/encryption keys in build output). `.next/` is gitignored (`.gitignore:9`) and excluded from `dod:committable`. They are not in the repo. |
| Unit tests (spot check) | `npx vitest run src/server/checker-ui src/lib/database-url.test.ts src/server/tls-check/log.test.ts src/server/mail` | 11 files, 207 tests passed |

## Assessment of the new `.gitleaks.toml` allowlist (asked for explicitly)

```toml
[extend]
useDefault = true
[[allowlists]]
regexTarget = "secret"
regexes = ['''^X25519MLKEM768$''']
```

**Verdict: narrow enough, and it is a real false positive. It cannot hide a real secret.** Evidence (gitleaks 8.30.1, scratch
corpus outside the repo, repo config compared with a plain `useDefault = true` config):

| Line in corpus | Default config | Repo config |
| --- | --- | --- |
| `Key exchange: X25519MLKEM768` | reported (`X25519MLKEM768`) | suppressed |
| `key: X25519MLKEM768` | reported | suppressed |
| `api_key = "<32 random alphanumerics>"` | reported | **reported** |
| `Key exchange: X25519MLKEM768 token = "<random alphanumeric token>"` (same line) | 2 hits | **real token still reported** |
| `secret_key = "X25519MLKEM768<18 random alphanumerics>"` (prefix match) | reported | **reported** (anchor holds) |
| `password = "<the group name in lower case>"` (case variant) | reported | **reported** (case-sensitive) |

- The allowlist matches only a captured secret that is exactly the public IANA codepoint name `X25519MLKEM768`. That string
  is in `packages/shared/src/tls-check.ts:130` and in RFC/IANA registries. A credential that equals it is public anyway.
- It is global (all rules), not scoped to `generic-api-key`. Because the match is on the whole secret value, that makes no
  practical difference.
- `apps/web/test-fixtures/checker-ui/pdf-golden-a.en.txt:6` is the only hit it suppresses today (default config: 1 hit,
  repo config: 0).
- The CI `gitleaks` job (`ci.yml:197`, `gitleaks git ... .`) and `dod-committable.sh:107` (`gitleaks dir`) both load
  `.gitleaks.toml` from the scan root, so local runs and CI behave the same.
- Residual note (INFO-5): other PQ group names that the product prints (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) will
  probably trigger the same rule once they appear in goldens. Add one anchored entry per value. Never broaden to a pattern
  such as `MLKEM`.

## Round-1 fixes verified (no new finding)

- **M-1 / no stored address:** `db/migrations/0001_checker_ui.sql` has no `email`/`marketing` column. `report_requests.recipient_key`
  has `CHECK (recipient_key ~ '^[0-9a-f]{64}$')`. `ReportRequestSchema` is `.strict()` without `marketingConsent`. The leads and
  unsubscribe routes are gone (`ls apps/web/src/app/api/v1` shows only `report-requests shares tls-check`).
- **M-2 / P-RCPT:** `recipient-ledger.ts:50-66` checks the global ceiling first, then trims both sorted sets and checks both caps,
  and only then reserves, all in one Lua script (atomic). `handlers.ts:159-185` releases the reservation if the send fails.
  `report-request.ts:54-64` runs the insert and the send in one transaction. Recipient key = `createHmac("sha256", EMAIL_HMAC_KEY)`
  of the canonical address (`rate-limit.ts:41-56`). The Redis keys hold only hex HMACs and request UUIDs.
- **M-3 / DATABASE_URL:** I tested `databaseUrlProblem()` against `pg-connection-string.parse()` with 17 extra URLs. Each one
  was either rejected, or accepted with the same host and TLS settings that `pg` itself uses:
  `u:p@127.0.0.1@evil.example` (pg host `evil.example`) is rejected; `localhost,evil.example` and `evil.example,localhost`
  are rejected; `?SSLMODE=disable` and `?host=evil` are rejected (allowlist); `ssl%6dode=disable` is rejected as a duplicate;
  `LOCALHOST`, `localhost.` and `0x7f000001` need verify-full (fail closed); `%6cocalhost` is accepted and pg also resolves it
  to `localhost` (consistent); `sslrootcert=system` is rejected. Remote `verify-full` gives pg `ssl: {}`
  (rejectUnauthorized defaults to true). The check runs in every NODE_ENV and in `loadMaintenanceEnv`.
- **L-5 / role guard:** `role-guard.ts:26-39` refuses superuser, BYPASSRLS, and any role that owns or inherits the owner of a
  table (`pg_has_role(current_user, relowner, 'USAGE')`). It fails closed: `deps.ts:35-42` keeps `refused` for the life of
  the process.
- **L-8 / RLS + default privileges:** I applied `0001_checker_ui.sql` + `roles.sql` to a throwaway database. RLS is on for all
  three data tables, and a table created later is **not** granted to `qr_web` (`has_table_privilege('qr_web','later_tbl','SELECT') = f`).
- **CSRF:** every POST (`handlers.ts:100,133,197`) requires `Origin === APP_ORIGIN` exactly (a missing Origin gives 403), `application/json`
  and a body of at most 2 KiB. The app uses no cookies or ambient auth.
- **Tokens:** `randomBytes(16|32)` as base64url, only SHA-256 stored (`tokens.ts`). Confirm tokens travel in the fragment
  (`urls.ts:22-24`, `fragment-token.ts:20`). `/g/*` and `/report/*` set `Referrer-Policy: no-referrer`, `no-store` and `noindex`
  (`next.config.ts:33-40`; the later header entry overrides the global `strict-origin-when-cross-origin`). Every token failure gives one 404.
- **Email gate / header injection:** `EmailSchema` rejects anything outside 0x21-0x7E before `z.email()`. `buildEmail`
  re-validates the recipient and pins `confirmUrl` to `^<origin>/report/confirm#t=[A-Za-z0-9_-]{43}$`. The template has no user text.
  Production env accepts only `MAIL_TRANSPORT=disabled` (`env.ts:102-104`).
- **Output encoding / report injection:** there is no `dangerouslySetInnerHTML` or `innerHTML` in `apps/web/src`. The share page, OG image
  and PDF render enum-mapped values plus the LDH `HostSchema` host as text. The PDF uses only pdf-lib drawing calls,
  `useObjectStreams: false`, removes `/Annots` and has a size cap (`render.ts:82-127`).
- **SQL:** every statement in `snapshot-store.ts`, `share.ts`, `report-request.ts`, `sweep.ts` and `role-guard.ts` is constant text with `$n`
  parameters. The share cap is serialised with `FOR UPDATE`, and confirm is a single atomic `UPDATE ... RETURNING`.
- **CSP:** a per-request nonce with `'strict-dynamic'` and no `unsafe-inline` script (`csp.ts:15-29`) on every page including `/g`
  and `/report/confirm`. API responses get `default-src 'none'`. HSTS, nosniff, `X-Frame-Options DENY` and `frame-ancestors 'none'` are unchanged.
- **PII in logs:** every checker-ui `deps.log` call passes only `checkId`, `client` (truncated daily HMAC), `rcptRef`, `outcome`
  and `reason`. `redactFields` drops `email/to/from/token/ip/url` and `*token*|*email*|*ip|*url|password|secret` keys.
  Env errors print variable names only. The pool's `error` handler logs nothing.

---

### [LOW] The confirmation email says the address is stored and deleted after 48 hours, which contradicts the v2 notice and the privacy page
- ID: SEC-checker-ui-r2-1
- Severity: LOW
- Location: apps/web/src/server/mail/templates.ts:44-45 (EN), :60-61 (DE)
- Evidence: the template still says
  `"We delete your address after 48 hours if it is not confirmed, and we will not email you again."` /
  `"Ohne Bestätigung löschen wir Ihre Adresse nach 48 Stunden ..."`. Since M-1(e) the address is never stored
  (`0001_checker_ui.sql` has no email column). What is kept is a pseudonymous HMAC (`report_requests.recipient_key`, up to 7 days
  after confirmation) and the Redis P-RCPT sets (7 days after the last send). The notice shown at the gate says so correctly
  (`consent-copy.ts:22-23`: "do not store it ... pseudonymous code ... up to 7 days"), and so does `/privacy`. The verdict (M-1(c)) kept
  the template "unchanged" for its marketing sentence, but M-1(e) made its retention sentence wrong.
- Impact: the only text the mailbox owner receives (who may be a third party who never saw the gate notice) describes the
  processing wrongly. The 48 h claim implies the address is stored, and the email does not mention the 7-day pseudonymous code.
  This is an Art. 12/13 transparency defect and inconsistent DOI evidence. It is not exploitable, and it is not reachable in
  production today (mail disabled).
- Reproduce: `grep -n "48 hours\|48 Stunden" apps/web/src/server/mail/templates.ts apps/web/src/lib/consent-copy.ts` shows the
  claim only in the email. Compare it with `consent-copy.ts:22-23` and `privacy/page.tsx` ("Used only to send one email; not stored").
- Fix: first add a test in `templates.test.ts` that fails when the template mentions deleting or storing the address after
  48 h, or asserts that it carries the same retention statement as `CONSENT_COPY` v2. Then reword both locales, for example: "We
  do not store your address. To limit repeat emails we keep a pseudonymous code derived from it for up to 7 days." Keep
  "we will not email you again".
- Confidence: high

### [LOW] A DB transaction (and a pool connection) is held open across `mailer.send`; once a network transport exists, slow sends can exhaust the pool and take down share, confirm and `/g`
- ID: SEC-checker-ui-r2-2
- Severity: LOW
- Location: apps/web/src/server/checker-ui/report-request.ts:54-64; apps/web/src/server/db/pool.ts:36-49, 54-62
- Evidence: `create()` runs `this.db.transaction(async (tx) => { INSERT ...; await send(); })`. `pgDb.transaction` holds one
  `pool.connect()` client from `BEGIN` to `COMMIT`. The pool is `max: 10`, `connectionTimeoutMillis: 2_000`, and only
  `statement_timeout: 5_000` is set. That timeout does not apply while the session is idle in a transaction waiting on
  `send()`. No `idle_in_transaction_session_timeout` is set, and the `Mailer` interface has no send timeout.
- Impact: with a real provider (the `email-provider` feature), 10 report requests whose SMTP/HTTP send is slow or hangs take
  every connection in the process. After that, every `POST /api/v1/shares`, every confirm/PDF download and every `/g/{token}`
  lookup waits 2 s and answers 503 `busy`. A hung provider ties up connections with no upper bound. The per-client limit
  (5/day, or 100/day for the shared `unidentified` bucket) does not prevent this, because it needs only 10 concurrent requests,
  for example from 2 clients or from the unidentified bucket. Not reachable today: production accepts only
  `MAIL_TRANSPORT=disabled`, and the outbox writes a local file.
- Reproduce: unit test with a `Db` fake of pool size 2 (or `createDb(url, {max: 2})` in an int test) and a mailer whose
  `send` awaits a never-resolving promise. Start 2 `handleReportRequest` calls, then call `handleCreateShare` and observe 503
  after `connectionTimeoutMillis`.
- Fix: add launch gate **G-8** (or fold it into G-3, which already proposes enqueueing the send). Do not hold a DB transaction
  across network I/O. Either (a) commit the pending row first, then send, and on failure mark it unusable or let the sweep
  remove it (the sweep role already has DELETE), or (b) enqueue the send (BullMQ) after commit. In both cases also give the
  transport a hard timeout and set `idle_in_transaction_session_timeout` (for example 10 s) on the `qr_web` role or pool.
- Confidence: high (mechanism); low exploitability until mail is enabled

### [LOW] `roles.sql` closes default privileges for TABLES only; functions created by later migrations are EXECUTE-able by PUBLIC (on Supabase also by `anon`/`authenticated`)
- ID: SEC-checker-ui-r2-3
- Severity: LOW
- Location: db/roles.sql:32-44
- Evidence: the loop runs only `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %I`. Nothing touches
  `FUNCTIONS`/`SEQUENCES`, and nothing revokes the built-in `EXECUTE ... TO PUBLIC` for functions. Throwaway database (local
  Postgres, `0001_checker_ui.sql` + `roles.sql` applied, then `CREATE FUNCTION later_fn() ...`):
  `has_function_privilege('qr_web','later_fn()','EXECUTE') = t` (through PUBLIC), while `has_table_privilege('qr_web','later_tbl','SELECT') = f`.
  `pg_default_acl` is empty, so for functions the PostgreSQL default (PUBLIC EXECUTE) applies. Supabase also ships
  `ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public GRANT ALL ON FUNCTIONS/SEQUENCES TO anon, authenticated`.
  Also, `ALTER DEFAULT PRIVILEGES` without `FOR ROLE` only affects objects created by the role that runs `db:migrate`. If a
  later migration is run by another role (for example the Supabase dashboard user), it is not covered.
- Impact: latent. checker-ui creates no function today. A future Scanner/Reports migration that adds a function, for example a
  `SECURITY DEFINER` helper for the Art. 17 runbook or a scoring RPC, would be callable through PostgREST `/rest/v1/rpc/<fn>`
  with the public anon key, which bypasses the RLS-and-revoke posture this feature set up. The same class of gap as
  SEC-checker-ui-9, for a different object type.
- Reproduce: the throwaway-database script above. Or, in `roles.int.test.ts`, after `roles.sql` create a function and assert
  `has_function_privilege('qr_web'|'anon', ..., 'EXECUTE')` is false (it fails today).
- Fix: in `roles.sql`, add `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` plus the same
  for `anon`/`authenticated` on `FUNCTIONS` and `SEQUENCES` (guarded by role existence). Extend the migration lint so any
  `CREATE FUNCTION` must be followed by an explicit `REVOKE EXECUTE ... FROM PUBLIC` and must not be `SECURITY DEFINER` without
  `SET search_path`. Document in the README that migrations must run as the same role that ran `roles.sql`.
- Confidence: medium (the PUBLIC default is verified locally; Supabase's anon default grant is their documented setup, not tested here)

### [INFO] Logs link a pseudonymous recipient to the checked domain for 14 days, and the privacy notice does not mention it
- ID: SEC-checker-ui-r2-4
- Severity: INFO
- Location: apps/web/src/server/checker-ui/handlers.ts:155, 186; apps/web/src/server/tls-check/handlers.ts:111,122; apps/web/src/app/privacy/page.tsx (retention row "Server logs")
- Evidence: `report_request_sent` logs `{ checkId, client, rcptRef: rcpt.slice(0,16) }`. tls-check logs `{ checkId, host }`.
  Joined on `checkId`, the logs show which recipient pseudonym asked for a report on which domain. `rcptRef` is a 64-bit prefix of
  the same HMAC stored in `report_requests.recipient_key`. Anyone who holds `EMAIL_HMAC_KEY` can confirm a guessed address. The privacy
  table says "Server logs (no IP address, no email address, no tokens)", which is true, but it does not say that a pseudonymous
  recipient code is logged.
- Impact: low. This is pseudonymous personal data, kept 14 days, and it serves the R1 (repudiation) purpose in the threat model.
  It is a transparency and data-minimisation point for the legal review, not a leak.
- Reproduce: read the two log calls; run the e2e and grep the server log for `rcptRef` and `checkId`.
- Fix: either mention "a pseudonymous recipient code (kept 14 days in logs)" in `/privacy`, or drop `checkId` from the
  `report_request_*` log lines (keep `rcptRef` and `outcome`). Feed this into launch gate G-4 (allowlist logger).
- Confidence: high

### [INFO] Role guard does not check membership in other privileged app roles (for example `qr_maintenance`)
- ID: SEC-checker-ui-r2-5a
- Severity: INFO
- Location: apps/web/src/server/db/role-guard.ts:19-39
- Evidence: `judgeSessionRole` refuses superuser, BYPASSRLS and table owner only. A web login granted both `qr_web` and
  `qr_maintenance` (so it has DELETE on all three tables), or granted the predefined `pg_write_all_data`, passes the guard and serves.
  ADR 0003 §1 states "`qr_web` has DELETE on no table" as a design property.
- Impact: defence in depth only. Exploiting it needs both an operator mistake and SQL injection, and every statement is constant and parameterised.
- Fix (optional): also refuse when `has_table_privilege(current_user, t, 'DELETE')` is true for any checker-ui table, and when
  the role is a member of `qr_maintenance`. Add an int test.
- Confidence: medium

### [INFO] Config and doc drift after the round-2 removals
- ID: SEC-checker-ui-r2-6
- Severity: INFO
- Location: apps/web/next.config.ts:33 (`"/unsubscribe"` header rule for a removed route); apps/web/src/lib/env.ts:42 (comment
  "share links, report requests, leads"); apps/web/src/server/db/pool.ts:6 (comment "sslmode=verify-full|require in production";
  `require` is now refused in every NODE_ENV); README.md:170 and ADR 0003 §4 table say `report:global:{utc-day}` lives **2 days**, while
  `recipient-ledger.ts:29` sets `GLOBAL_TTL_SECONDS = DAY_MS / 1000` (1 day, `EXPIRE ... NX`).
- Impact: none at runtime. Misleading comments in security-relevant code and an inaccurate retention table (here it overstates retention).
- Fix: remove the `/unsubscribe` rule and update the three comments. Either set the TTL to 2 days or correct the README and ADR to 24 h.
- Confidence: high

### [INFO] New CI Redis service image is not pinned by digest
- ID: SEC-checker-ui-r2-7
- Severity: INFO
- Location: .github/workflows/ci.yml:39 (new, `web` job) and :65 (existing, `e2e` job)
- Evidence: `image: redis:7.4-alpine`, next to `postgres:17.11-alpine@sha256:266d3c...` and `semgrep/semgrep@sha256:...` in the
  same file.
- Impact: CI supply-chain hygiene. A re-tagged image runs in a job with repository read access (`permissions: contents: read`,
  `persist-credentials: false`). Low impact.
- Fix: pin `redis:7.4-alpine@sha256:<digest>` in both jobs.
- Confidence: high

### [INFO] gitleaks allowlist: keep it one exact value per entry, and protect the file
- ID: SEC-checker-ui-r2-5
- Severity: INFO
- Location: .gitleaks.toml
- Evidence: see the assessment section above. The allowlist is anchored, case-sensitive and value-only, and it was verified not to suppress
  adjacent, prefixed or case-variant secrets. Its only current effect is the `pdf-golden-a.en.txt:6` false positive. I agree
  with the builder: this is a FALSE POSITIVE for the judge to record in `docs/decisions/checker-ui.md`.
- Impact: none today. The risk is future broadening, for example `regexes = ['''MLKEM''']` when `SecP256r1MLKEM768` triggers
  next. A contributor can also edit the in-repo config in the same PR that adds a secret.
- Fix: (1) a small test (for example in `dod-docs.test.ts`) that every `regexes` entry in `.gitleaks.toml` is of the form
  `^<literal>$` and that the literal is in `PQ_KEX_GROUPS` / the IANA list; (2) a CODEOWNERS entry for `.gitleaks.toml`,
  `.semgrepignore` and `scripts/semgrep.sh`.
- Confidence: high

---

Counts by ID: LOW = r2-1, r2-2, r2-3. INFO = r2-4, r2-5, r2-5a, r2-6, r2-7.
