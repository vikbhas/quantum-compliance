# Red team: checker-ui, round 2

Branch `feat/checker-ui`, uncommitted tree (round-2 fixes M-1..M-4, L-1..L-8, D-1, D-2). Agent: red-team.
Scope: this repository and throwaway loopback servers only. No request left 127.0.0.1. No application code was changed.

## Summary

| Severity | New this round | Residuals the judge already ruled on, still reproducing |
| --- | --- | --- |
| CRITICAL | 0 | 0 |
| HIGH | 0 | 0 |
| MEDIUM | 0 | 0 |
| LOW | 2 (RED-checker-ui-r2-1, RED-checker-ui-r2-2) | RT-3 / RED-5 (accepted residual), RT-5 / RED-3 (DEFERRED G-2) |
| INFO | 1 (RED-checker-ui-r2-3) | L8 timing / RED-6 (DEFERRED G-3) |

No HIGH or CRITICAL finding. Every round-1 red-team attack that the verdict said to fix (RT-1, RT-2, RT-4, RT-6, RT-7)
now fails against the round-2 code, both in unit tests and against the live server.

## Proof of concept (all under `.reviews/checker-ui/round-2/red-team-poc/`)

| Suite | Command | Result | Meaning |
| --- | --- | --- | --- |
| `web/redteam.test.ts` (unit level: real handlers, memory stores and ledger) | `web/run-web-poc.sh` | 4 failed / 128 passed (`web/web-poc-output.txt`) | Failures: RT-3 [residual], RT-5 [residual G-2], RT2-2 (r2-2), RT2-3 flaky mailer (r2-3) |
| `int/redteam.int.test.ts` (real Postgres 17 + Redis 7.2 on loopback) | `int/run-int-poc.sh` | 3 failed / 6 passed (`int/int-poc-output.txt`) | Failures: RT2-8 role-guard bypass x3 (r2-1) |
| `live/live-poc.mjs` (two `next start` servers of the current build on 127.0.0.1:3321/3322, outbox mail) | `live/run-live.sh` | 1 new attack worked (L14 = r2-2), 1 residual (L8 timing) (`live/live-poc-output.txt`) | Every other live control held |

Convention, as in round 1: each test asserts the secure behaviour, so a failing test means the attack worked. Tests named
`[residual ...]` show findings the judge already accepted or deferred.

Round-1 PoC files (`round-1/red-team-poc/`) were left untouched. They no longer run as written: `CheckerUiLimiter` now
needs a ledger argument, and `handleUnsubscribe` and `deps.leads` were removed. So every RT-n was ported into
`web/redteam.test.ts` (Part A) with the same attack and the same assertion.

Cleanup is verified after every run: the servers on :3321/:3322 are stopped, databases `qr_rt2_int`/`qr_rt2_live` are dropped,
roles `rt2_*` are dropped, Redis DBs 10/11/12 are empty, and temporary CA files are removed. The app log in the live run had 0 lines with an
address or a token.

## Round-1 attacks re-run against the round-2 code

| Round-1 id | Attack | Round 2 (unit) | Round 2 (live) |
| --- | --- | --- | --- |
| RT-1 / L1 | `+tag` sub-addressing beats the recipient cap | Held: 2 emails from 15 requests | Held: 2 emails from 10 `+tag`/upper-case requests |
| RT-2 | Calendar-bucket boundary gives 4 emails in 2 min | Held (sliding window) | n/a |
| RT-3 | Stranger spends the cap, owner is silently dropped | Still reproduces: **accepted residual RED-5**. The control test shows the owner can recover by confirming a stranger's link | n/a |
| RT-4 / L2 | Forged marketing consent | Held: `marketingConsent` gets 400 | Held: 400; `2026-12-v1` gets 400; no email/lead column in any table; `/api/v1/leads/unsubscribe` gets 404 |
| RT-5 | One IPv6 /56 drains the 300/day global ceiling | Still reproduces: **DEFERRED G-2** | (drain used inside L14) |
| RT-6 | 202 vs 503 under a spent global cap | Held (global check comes first in Lua) | see the new finding r2-2 for the remaining counting oracle |
| RT-7 | Unsubscribe shares the confirm bucket | N/A (route removed) | 404 |
| RT-8 / L5 | Header injection in the address | Held (15 payloads gave 400) | Held (9 payloads gave 400, 0 outbox files) |
| RT-9 / L4 | CSRF / Origin variants, simple content types | Held (10 origins x 3 endpoints, 5 content types) | Held (27 requests, 0 2xx) |
| RT-10 / L3 | Host / X-Forwarded-Host / Forwarded link poisoning | Held | Held with a real `Host:` header over raw HTTP: share URL, email link, `og:image` and the trailing-slash `Location` all use APP_ORIGIN or a relative path |
| RT-11 | XSS/PDF/OG injection via the host | Held | n/a |
| RT-12 / L6 | Share-token enumeration | Held (120/min, uniform 404) | Held (120 x 404, then rate-limited; OG 429) |
| RT-13 | Confirm-token guessing/replay | Held (uniform 404; 5 downloads max) | L15 held |
| L8 | Timing oracle on the silent cap | n/a | Still reproduces in the second run (1.8 ms vs 3.9 ms, distributions fully separated): **DEFERRED G-3** |
| L9 | PDF active content / Content-Disposition | Held | Held (DE PDF, no active-content keys) |

## New findings

### [LOW] Role guard (L-5) checks three role attributes, not effective privileges: a web role that can DELETE rows, or can SET ROLE to the table owner, is accepted as "safe"
- ID: RED-checker-ui-r2-1
- Severity: LOW
- Location: `apps/web/src/server/db/role-guard.ts:19-39` (`judgeSessionRole`, `sessionRoleFacts`); used by `apps/web/src/server/checker-ui/deps.ts:35-43`
- Evidence: `sessionRoleFacts` reads only `rolsuper`, `rolbypassrls` and `pg_has_role(current_user, c.relowner, 'USAGE')`.
  `USAGE` is false for a membership granted `WITH INHERIT FALSE` (or for a NOINHERIT role), and none of the three facts
  cover `pg_write_all_data` or `qr_maintenance` membership. Real Postgres 17 (`int/int-poc-output.txt`):
  ```
  GRANT qr_web TO rt2_app_writeall; GRANT pg_write_all_data TO rt2_app_writeall;
  checkSessionRole -> { safe: true };  as rt2_app_writeall: DELETE FROM report_requests -> rowCount 1
  GRANT qr_web, qr_maintenance TO rt2_app_maint;
  checkSessionRole -> { safe: true };  DELETE FROM report_requests -> rowCount 1
  GRANT qr_web TO rt2_app_noinherit; GRANT rt2_owner TO rt2_app_noinherit WITH INHERIT FALSE;
  checkSessionRole -> { safe: true };  SET ROLE rt2_owner; ALTER TABLE report_requests DISABLE ROW LEVEL SECURITY -> ok
  ```
  The control holds: a login that inherits the owner role is refused (`table_owner`). Live, the owner-role server answers 503 and logs `checker_ui_refused`.
  The DELETE succeeds through RLS because policy `qr_web_all` is `FOR ALL ... TO qr_web USING (true)`, so it also allows DELETE
  once some other grant provides the privilege.
- Impact: The guard exists so that the RLS policies and grants in `db/roles.sql` are actually in force ("qr_web has DELETE on
  no table", README/ADR 0003). An operator who reuses the maintenance login for the web app, gives the app role the
  convenience role `pg_write_all_data`, or maps a pooler user that is a non-inheriting member of the migration owner gets
  a "safe" verdict, and the protection the guard promises is gone. The guard raises no error in that case. Exploitation still needs a second bug
  (SQL injection or code execution in the web app; none found). Then the attacker can delete every snapshot, share
  and report request, or turn RLS off. LOW, because it needs operator misconfiguration plus a second bug.
- Reproduce: `.reviews/checker-ui/round-2/red-team-poc/int/run-int-poc.sh`. Tests "RT2-8 ... pg_write_all_data",
  "... qr_maintenance member" and "... NOINHERIT membership" fail.
- Fix: decide the verdict on effective rights, not on a denylist of attributes. For each checker-ui table, require
  `has_table_privilege(current_user, t, 'DELETE')`, `'TRUNCATE'`, `'REFERENCES'` and `'TRIGGER'` to be false. Use
  `pg_has_role(current_user, c.relowner, 'MEMBER')` instead of `'USAGE'`, which also catches SET ROLE reachability. Also refuse
  membership (`MEMBER`) in `qr_maintenance`, `pg_write_all_data` and `pg_read_all_data`. Move the three PoC cases into `app-roles.int.test.ts` first and watch
  them fail.
- Confidence: high

### [LOW] Global-ceiling counting oracle: the number of sends left before 503 reveals whether a mailbox is recipient-capped (residual of RT-6)
- ID: RED-checker-ui-r2-2
- Severity: LOW
- Location: `apps/web/src/server/checker-ui/recipient-ledger.ts:50-66` (`RESERVE_SCRIPT`: `recipient_capped` returns before `INCR KEYS[1]`); `apps/web/src/server/checker-ui/handlers.ts:148-157`
- Evidence: the round-2 reorder fixed the status-code half of RT-6: once the cap is spent, capped and fresh both get 503 (RT-6 re-run passes).
  But a capped recipient does not consume a global unit and a fresh one does. The global key is per UTC day and starts
  at 0. So an attacker who sends one probe for the target right after 00:00 UTC, then counts how many of their own
  fresh-address requests succeed before the first 503, learns the target's cap state. Live, against `next start` on 127.0.0.1:3321
  (`live/live-poc-output.txt`, L14; the midnight reset is simulated by deleting `report:global:<day>`):
  ```
  probe status capped 202 / fresh 202; attacker 202s before first 503: capped target 300, fresh target 299
  ```
  The unit-level proof (`web/redteam.test.ts` RT2-2) gives the same 300 vs 299.
- Impact: The plan and ADR 0003 promise "no oracle" for the silent recipient cap (D1). With about 60 IPv6 /64s and about 300
  requests, once per UTC day, an attacker learns whether someone requested at least 2 unconfirmed reports, or 6 in total, to a
  named mailbox in the last 7 days (for example `ciso@target`). The signal is small, the probe is noisy (a fresh target gets an
  email), and other users' traffic during the run adds noise. The same run also switches the gate off for the rest
  of the day (RT-5, G-2). It cannot be reached in production today (`MAIL_TRANSPORT=disabled`).
- Reproduce: `web/run-web-poc.sh` (RT2-2 fails: `expected 300 to be 299`) or `live/run-live.sh` (L14 "ATTACK WORKED").
- Fix: make the global counter independent of the recipient decision. In `RESERVE_SCRIPT`, `INCR` the global key (with its
  TTL) before the recipient check whenever the call is not `global_full`, and on `recipient_capped` keep the increment (a
  capped drop costs one global unit, as a send does). Alternatively, fold it into G-2 (aggregate /48 and /24 buckets plus alerting), so
  one actor cannot run the global counter down at all. Add a ledger-contract case: the global count after a capped
  request equals the count after a fresh one. The judge may merge this into R1-GLOBAL / G-2. It is filed separately
  because the RT-6 fix was presented as closing the "no oracle" property, and it does not fully close it.
- Confidence: high (reproduced live and in unit tests); practical exploitability: medium

### [INFO] A send the provider accepted but reported as failed is released from the ledger, so it does not count toward the cap
- ID: RED-checker-ui-r2-3
- Severity: INFO
- Location: `apps/web/src/server/checker-ui/handlers.ts:159-185` (`mailed` is set only after `mailer.send` resolves; any throw releases)
- Evidence: `web/redteam.test.ts` RT2-3 "[INFO, by spec]". A mailer that delivers and then throws ("provider timeout after
  accept") gives 10 requests, 10 emails to one mailbox (the cap is 2), and each request answers 503.
- Impact: none today: the only transports are `disabled`, `outbox` and `memory`, and none of them fails after delivery. With
  an HTTP email API (the `email-provider` feature), timeouts after the provider accepted the message are common. A recipient
  could then get more than the P-RCPT cap. The behaviour matches the round-1 verdict's M-2 step 4 ("any failure after the
  insert ... leaves both counters as they were"), so this is a design note, not a defect.
- Reproduce: `web/run-web-poc.sh`, test "RT2-3 ... delivered but then reported as failed".
- Fix: add to ADR 0003 §7 launch gates. With a real provider, release only on definite pre-send failures (snapshot or
  insert error, or a provider error that says the message was not accepted). Treat timeouts and ambiguous errors as sent (keep the
  reservation).
- Confidence: high (behaviour); impact deferred to the provider choice

## Attacked and held (new round-2 surface)

- **Recipient-key canonicalisation** (RT2-1, live L1/L5). Upper case, mixed case, ASCII-space padding, `+`, `++a+b` and empty `+tag` all
  map to the victim's key, and all accepted spellings together deliver at most 2 emails. These are all rejected at the zod boundary,
  before `canonicalEmail` runs: quoted local parts (`"victim"@`, `"victim+x"@`), a trailing root dot, domain literals, U+0131/U+0130/K (KELVIN
  SIGN), a zero-width space, full-width letters, U-label IDN domains, `\+`, RFC 5322 comments, `%` and `!` routing,
  TAB and CR. `EmailSchema` refuses non-ASCII before it lowercases, so Unicode case folding never reaches the key.
  Provider rules (Gmail dots, `-` tags, Fastmail subdomain addressing) remain deferred as G-1.
- **Sliding-window and concurrency races** (RT2-9/RT2-10, real Redis 7.2 and Postgres 17):
  - 50 concurrent reserves for one key give exactly 2.
  - 50 recipients at global 297 give exactly 3, and global stops at 300.
  - A triple release decrements the global count once.
  - When the owner confirms everything within the same window, the total stays at 6.
  - 20 parallel handler requests (`Victim+i@Corp-Fixture.eu`, 20 clients) on pg stores plus the Redis ledger send 2 emails.
  - 8 concurrent confirms of one token give exactly 5 downloads.
- **Confirm flow freeing slots** (RT2-3 controls, live L13). Confirming your own request frees nothing for another mailbox.
  Downloads 2 to 5 do not free anything more. A confirm after 24 h is 404 and frees nothing. An owner who confirms every email gets 6 emails in 10 requests (backstop).
- **DATABASE_URL validation** (RT2-4). 38 URLs are checked against pg 8.23.1's own `ConnectionParameters`, with a hostile `PGHOST`/`PGSSLMODE=no-verify` env.
  The set includes duplicate or encoded `sslmode`, `host=`/`hostaddr=`, `uselibpqcompat`, `ssl=no-verify`, `sslnegotiation`, `options`, fragment
  tricks, percent-encoded hosts, userinfo `@` confusion, multi-host, `port=`, empty host, Unix sockets, IPv4 shorthand/decimal/hex, `::ffff:` and
  `localhost.`. Every URL the validator accepts makes pg connect to loopback or verify the certificate. The `pg` and `pg-connection-string` versions
  match (2.14.1), so the validator and the driver cannot disagree. The validator never echoes the URL.
- **Cert-caveat injection** (RT2-5). `certKeyAlgorithm` is a closed enum, so `RSA) Tj ...`, `\n/URI`, HTML, RLO and the lowercase `rsa` are
  rejected by `SharedGradeSchema` before any renderer. The `.refine` stops a forged snapshot from suppressing the caveat
  (`certQuantumVulnerable:false` with RSA). The EN/DE PDF and the OG text carry the line. The PDF has no active-content keys.
- **OG cache** (RT2-6, live L10/L11). The cache never serves at or after `expires_at`, a caller cannot extend an entry, render failures are not cached,
  and LRU flooding stays at 100 entries. Live: after the share expires, the OG image and the page are 404. After the README takedown `DELETE FROM
  check_snapshots WHERE host=$1`, the OG image and the page are 404, even with a warm cache, because the lookup runs before the cache.
  Seven header variants (`Host`, `X-Forwarded-Host`, `Accept-Language`, a crawler UA, `rsc`, prefetch) all answer `no-store`. The only
  other body is a same-origin relative 307 for `rsc: 1` (Next.js internals, not poisonable).
- **Share and confirm tokens** (RT2-7, live L15). There is no case folding, padding or prefix match. Confirm and share tokens cannot be swapped.
  The 31st confirm per hour is 429 even with a valid token. A GET of `/report/confirm#t=` or `?t=` leaves the row pending with 0
  downloads, the token is never echoed in the HTML, and `Referrer-Policy: no-referrer` is set. Wrong tokens get one uniform 404 body.
- **Role guard, live** (L12). The server running as table owner `qr_e2e` answers 503 on share and report, `/g` shows the unavailable page,
  and `checker_ui_refused` is logged. The server running as `qr_e2e_web` (qr_web member) works.
- **Note, not a finding:** `RESERVE_SCRIPT` writes (ZADD/INCR) before `EXPIRE ... NX`, which needs Redis 7.0 or later. On Redis 6 the
  script would fail after those writes (a Redis Lua error does not roll back; checked on the local 7.2 with a forced EXPIRE
  error), and `reserveSend` never releases on that path. README and CI pin Redis 7+, so this needs no action beyond keeping that
  requirement.
