# ADR 0003: Checker UI, share links and the email-gated PDF report (module 1)

- Status: Proposed. Review round 3 verdict: SHIP for merging (`.reviews/checker-ui/round-3/verdict.md`); this revision adds
  the follow-up fixes J-1 to J-7 and FU-1 to FU-3 (`.reviews/checker-ui/follow-up/verdict.md`), gate G-14 (closed,
  `.reviews/checker-ui/g-14/verdict-pass4.md`) and gate G-15 (closed,
  `.reviews/checker-ui/g-15/verdict-pass7.md`). Public deployment, share links, mail and migration 0002 have their own gates
  (§6, §7, §8, §9).
- Date: 2026-12-23 (gates G-14 and G-15)
- Plan: [docs/plans/checker-ui.md](../plans/checker-ui.md)
- Builds on [ADR 0002](0002-tls-checker.md). First feature with Postgres tables (closes the ADR 0001 §8 gap
  "DB schema, RLS policies and migrations with retention").

## Context

The free TLS check (ADR 0002) shows a grade to the visitor who ran it. To be useful for lead generation it needs a
landing page, an opt-in way to share a grade, and a PDF report sent by email. That adds the first persistent data
(snapshots, share links, a pseudonymous recipient key), the first outbound email, and the first PDF and image rendering. All of
them handle values that an anonymous visitor controls (host, email, tokens).

## Decision

### 1. Postgres access

- Driver `pg` (node-postgres), pooled (`apps/web/src/server/db/pool.ts`), 2 s connect timeout, 5 s statement timeout, 7 s limit for an answer
  (`db:migrate`: 60 s, because one migration file is one query and the server counts its 5 s per statement). Every transaction runs at READ COMMITTED,
  whatever the default is: the limit of 3 share links needs it. A single query runs at the default level; at a higher one, concurrent requests for the
  same row can get an error. SQL text is always a constant; every value is a `$n` parameter. Only the integration tests interpolate
  identifiers: random names of throwaway databases and roles, and the constants `anon` and `authenticated`.
- **Names in queries (G-15):** the queries of the stores and of the retention sweep name every table with `public` and every operator and function
  with `pg_catalog`; the role guard pins its `search_path` instead. The default `search_path` begins with `"$user"`: a login with CREATE on the
  database could create a schema named like the app or the maintenance login, with tables of the same names. The app then stored its rows there, and
  the sweep logged `ok` with 0 rows while expired rows stayed in `public`. Table names alone are not enough: if a `search_path` names another schema
  before `pg_catalog`, an operator `<` planted in that schema had the same effect on the sweep. The pool does not set a `search_path` itself, because
  behind a transaction pooler such a setting can be lost or reach another client.
- **Lost connections (G-15):** if the server ends a connection, the running call rejects, the client is closed and does not go back into the pool, and
  the next call gets a new connection. The pool gives a client in use no `error` listener, and an `error` event without a listener ends a Node
  process, so `pgDb()` adds one. If the connection is lost during COMMIT, the call rejects although the server may have stored the changes: a share
  link then counts towards the limit of 3, but the visitor never saw it. A COMMIT that PostgreSQL answers with ROLLBACK is an error too. If a
  connection dies silently, the server's timeout cannot reach the app: the call rejects after 7 s without an answer (a transaction after at most 14 s,
  because ROLLBACK waits too; `db:migrate` after 60 s and 120 s), and the client is closed, unless the answer still arrives while ROLLBACK waits. The
  server may still have stored the change, or keep the open transaction and its locks until 30 s after its last statement. That limit
  (`idle_in_transaction_session_timeout`) is set in every transaction with `SET LOCAL`, so it needs no session setting that a pooler could lose or
  refuse (no pooler was tested). It also replaces a limit of the login or the database, even a stricter one; a stricter limit must be set in `pool.ts`
  (p8-5). Without it the locks stayed until the server noticed the loss, on Linux by default after two hours: `db:migrate` failed until then, and so
  did every sweep that needed a locked row. So a transaction must never wait 30 s for something else, for example a mail server. The operating system
  probes an idle connection after 10 s (TCP keepalive). `end()` does not wait until the server confirms the end of a connection, so a silent one does
  not keep a process alive.
- **End of the maintenance worker (G-15):** After SIGTERM or SIGINT, the worker takes no new job, finishes a running sweep and ends with exit code 0,
  also if PostgreSQL or Redis does not answer. The limits above end the sweep, and Redis gets 5 s to record it: normally the worker ends at once if it
  is idle, and at the latest after about 35 s. If Redis does not record a sweep, or the worker is killed, BullMQ gives that job to a running worker
  again, normally within about a minute, also after repeated losses; this is harmless, because a sweep only deletes what has expired. Several signals
  within 2 s count as one: Ctrl-C and some supervisors signal the whole process group, and npm passes the signal on. After 2 s, another signal ends
  the worker at once, so that a person can always stop it; if npm itself is stalled for more than 2 s, the signal that it passes on late has the same
  effect. The npm scripts of both workers start `node --import tsx`, not the `tsx` command: that command kills its program if a signal is not
  confirmed within about 60 ms (p7-1). A signal before the first contact with Redis ends the worker at once, with the signal's default effect. The
  worker replaces a Redis connection that owes an answer for 30 s; without this, it stopped sweeping without a log line.
- **Connect timeout:** the 2 s protect visitors: without a database, the API answers 503 instead of waiting. It includes the name lookup. The
  integration tests' own pools wait 20 s and look up `localhost` only once, because on a development Mac that lookup sometimes took 5 s (p5-4).
- Migrations: forward-only `db/migrations/NNNN_name.sql`, applied by a small runner
  (`src/server/db/migrate.ts`, `npm run db:migrate`) in one transaction under `pg_advisory_xact_lock`, recorded in
  `schema_migrations`. Order (J-2, G-14): isolation level, `search_path`, lock, `db/default-privileges.sql`, `schema_migrations`, the migrations,
  `db/roles.sql` (grants, roles, RLS policies). Both SQL files are idempotent and re-applied on every run.
  `migrate()` always applies `default-privileges.sql`; it is not an option a caller can leave out.
- **Objects planted by another login (G-14):** a login that has, or once had, CREATE on schema `public` or on the database can plant
  objects that an unqualified name in the migration could resolve to. Therefore `migrate()`:
  - runs at READ COMMITTED, whatever the default isolation level is: at a higher level the second check below would not see a new
    trigger (p2b-2);
  - sets `SET LOCAL search_path = public, pg_temp`. The default path begins with `"$user"`, so a schema named like the
    migration owner would be searched first;
  - calls `pg_catalog.pg_advisory_xact_lock($1::bigint)`: unqualified, a planted overload for `text` is preferred;
  - reads and writes `public.schema_migrations` only after a check in the catalog. `CREATE TABLE IF NOT EXISTS` accepts any existing
    relation, and a view or a trigger would run as the migration owner. The check runs, then
    `LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE`, then the check again: the lock keeps a login with the TRIGGER
    privilege from adding a trigger before the table is used. Without the first check, a role that may not lock the table would
    get a database error instead of a reason.

  If the check fails, the transaction is rolled back, and `db:migrate` exits 1 and logs `refused` with the first reason that applies.
  Database errors are logged only as `failed`, also if the server ends the connection during the run (p3-6, gate G-15, §8). Then nothing is
  applied, unless the connection ends during the final COMMIT: then everything may be applied, although the log says `failed`. The same
  holds if the answer to that COMMIT does not arrive in time. The next run applies only what is missing.

  | Reason of `db:migrate` | Refused when |
  | --- | --- |
  | `role_switched` | `session_user` is not `current_user` (g14-1). A database owner can set a role for every new session with `ALTER DATABASE ... SET role`; its own table then passes the owner check, and its trigger can switch back to the superuser who logged in |
  | `schema_migrations_not_a_table` | the relation is not an ordinary table |
  | `schema_migrations_foreign_owner` | another role owns the table. A role without CREATE on `public` fails before this check, logged as `failed` |
  | `schema_migrations_trigger` | the table has a trigger (g14-2): creating one needs the TRIGGER privilege, or REFERENCES for a foreign key to the table (PostgreSQL adds internal triggers), not ownership. Read from `pg_trigger`, because `pg_class.relhastriggers` stays true after `DROP TRIGGER` until a VACUUM |

  **Consequences:** `db:migrate` must run as the role that owns `public.schema_migrations`; any other role is refused, a superuser too.
  A migration login with `ALTER ROLE ... SET role` is refused as well. The app login must not own the database. A refusal that
  the operator did not cause means that another login could change the database. It is then replaced, not repaired by hand: every manual repair
  that was reviewed had an unsafe or incomplete step, for example `\d`, which can run a planted operator (p2b-1). The same holds for a `failed` run if an object already exists or the error cannot be
  explained (p3-2). A new database on the same server is created from `template0`, because `template1` may hold planted objects too (p3-1). The steps are in the
  [README](../../README.md#checker-ui-share-links-and-the-pdf-report-module-1), also for changing the migration owner.

  **Limits:**
  - `public` stays in the `search_path`, because the SQL files use unqualified names, and other objects planted in it are
    not checked. None is known to run during migration 0001, but one with the name of a new table or index makes it fail, logged as `failed`
    (p3-2). Whether `migrate()` gets a general preflight is decided in gate G-13 (§9).
  - The table lock does not lock the schema: the owner of schema `public` (by default the database owner) can still rename it and so swap the
    table while `migrate()` runs, and run code as the migration owner (g14-6, gate G-13).
  - The check looks at the table's kind, owner and triggers, not at column defaults, generated columns, constraints, index expressions or
    rules. Creating those needs ownership, so an unknown table must never be given to the migration owner.
  - The retention sweep does not notice a wrong login: with a login that is not a member of `qr_maintenance`, or does not inherit its rights, but was given DELETE by hand, RLS hides every row, and the sweep logs `ok` with 0 rows.
- **TLS (round 2, M-3):** `databaseUrlProblem()` (`src/lib/database-url.ts`) validates `DATABASE_URL` on what `pg`
  actually uses (`pg-connection-string.parse`, not `URL`), **in every `NODE_ENV`**, in the web app, `db:migrate` and
  `worker:maintenance` (L-7: the two maintenance entry points use a narrower schema, `loadMaintenanceEnv`, that needs
  only `DATABASE_URL` and `REDIS_URL`). Rules: no query parameter twice; only `sslmode`, `sslrootcert` (absolute path),
  `application_name`, `connect_timeout`; a non-loopback parsed host needs `sslmode=verify-full` exactly (`require`
  is refused because its meaning changes in pg 9 and `uselibpqcompat` downgrades it) and a parsed `ssl` object without
  `rejectUnauthorized: false`. Supabase: `?sslmode=verify-full&sslrootcert=<absolute path to the Supabase CA>`.
- **Roles (least privilege):** `qr_web` (web app) is granted SELECT/INSERT/UPDATE on the three tables and **DELETE on no
  table** (round 2, M-1: the lead table is gone; a failed send rolls its insert back inside a transaction instead of
  deleting it). `qr_maintenance` (retention sweep) has SELECT/DELETE only. Both are created NOLOGIN; the operator
  enables login outside the repository. `db/roles.sql` revokes everything on the existing tables, by name, from
  `PUBLIC`, `anon` and `authenticated`. It does not remove other grants to the two roles, such as a DELETE granted by hand.
  A migration owner that is not a superuser needs CREATEROLE as long as the two roles do not exist in the cluster.
- **Later objects (L-8, F-6; order fixed in J-2):** Supabase grants every new object in `public` to `anon` and
  `authenticated` by default privileges. `db/default-privileges.sql` revokes that for tables (views included), functions and
  sequences (guarded by role existence), and revokes `PUBLIC`'s built-in EXECUTE on new functions. PostgreSQL applies
  default privileges only to objects created afterwards, so the file runs **before** any migration; until J-2 it ran after
  the last one, which on a fresh database left the objects of migrations 0002+ open. Tested on a fresh database (0001 and
  0002 in one run) and incrementally, with a table, a view, a function and a sequence. Default privileges bind the role
  that set them: migrations must run as the role that ran `default-privileges.sql`.
  The revokes for `anon`/`authenticated` are per schema, so they do not undo a **global** default grant to those roles
  (`ALTER DEFAULT PRIVILEGES GRANT ...` without `IN SCHEMA`). Nothing in this repository sets one; see gate G-13 (§9).
- **Scope of the function revoke (J-7, corrected in FU-3):** `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM
  PUBLIC` has to be the global form (plan change request 12). It covers the functions **owned by** the role that ran it, in
  every schema: `qr_web` cannot execute them (error 42501). One that the app needs gets an explicit
  `GRANT EXECUTE ON FUNCTION name(args) TO qr_web` in the migration that creates it. Giving the default back to `PUBLIC` is
  not a fix: the next `db:migrate` revokes it again.
- **Extensions (FU-3):** the revoke covers extension functions only if that role owns them. A trusted extension created by a
  non-superuser (for example `pgcrypto`) has functions owned by the bootstrap superuser. They stay executable by `PUBLIC`,
  `anon` and `qr_web` included. A migration that creates an extension must revoke and grant EXECUTE on them explicitly,
  or the extension must be created by a role that can: a `REVOKE` by a role that does not own them only prints a warning.
  Both cases are tested in `roles.int.test.ts`.
- **Supabase is unverified** (its own roles own some schemas and extensions). Check once in staging, before the first production
  migration: `SELECT * FROM pg_default_acl`, and the owner of each extension's functions.
- **Functions called by the SQL files (FU-2):** the `DO` blocks call `pg_catalog.format(...)`. It is variadic, so PostgreSQL
  prefers a `public.format(text, text)` planted by anyone with CREATE on schema `public`, and would run it as the migration owner.
- **Policies per command (round 3, F-2):** `qr_web` has one policy each `FOR SELECT`, `FOR INSERT` and `FOR UPDATE`
  (matching its grants) and none for DELETE, so "qr_web deletes nothing" also holds at the policy layer: a `qr_web`
  member that gets DELETE through another route (`pg_write_all_data`, a stray grant) still deletes no row.
- **Schema checks (F-5, J-4):** the text lint (`migration-lint.ts`) checks the `-- retention:` header and catches obvious
  mistakes early, but it cannot see every SQL spelling. `catalog-lint.ts` therefore checks the **migrated database** in
  `npm run test:int`, in every non-system schema: RLS on and `expires_at timestamptz NOT NULL` on every table (only
  exception: `schema_migrations`), no foreign tables or materialized views, `security_invoker` on every view, no column name
  that suggests an address or consent, and a pinned `search_path` on every SECURITY DEFINER routine. Objects that
  belong to an extension are ignored.
- **Startup role guard (L-5, F-2; rewritten in J-1):** in production, `getCheckerUiDeps()` judges the **login**
  (`session_user`) once, because a login can `SET ROLE` to every role it is a member of, with or without INHERIT, and can
  always `RESET ROLE`. The app login may be a member of `qr_web` and nothing else. Reasons, in this order:

  | Reason | Refused when |
  | --- | --- |
  | `superuser`, `bypassrls` | the login or any role it is a member of (`qr_web` included) has that attribute |
  | `table_owner` | the login or the current role is a member of the owner of a checker-ui table |
  | `excess_privilege` | the login, the current role or a reachable `qr_web` holds DELETE, TRUNCATE, REFERENCES or TRIGGER on a checker-ui table |
  | `schema_owner` | the login is a member of the owner of schema `public` (the database owner is, if `pg_database_owner` owns the schema, the default since PostgreSQL 15; otherwise it is refused as `extra_membership`) |
  | `extra_membership` | the login is a member of any role besides itself and `qr_web` (e.g. a NOINHERIT `qr_maintenance`, `pg_execute_server_program`) |
  | `replication` | the login or any role it is a member of has REPLICATION (FU-1): with `wal_level=logical`, a replication slot returns rows past RLS and grants |
  | `createrole` | the login or any role it is a member of has CREATEROLE (FU-2) |
  | `schema_create` | the login, the current role or a reachable `qr_web` has CREATE on schema `public`, also through `PUBLIC` (FU-2): it could plant an object that a later migration runs as the migration owner |
  | `database_create` | the login, the current role or a reachable `qr_web` has CREATE on the database (G-14): it could create schemas. `GRANT ALL PRIVILEGES ON DATABASE` includes it |

  "Reachable" means that the login is a member of `qr_web`, with or without INHERIT. The other roles a login can reach are not judged for
  these rights, because membership in them is refused anyway. The check runs in a transaction with
  `SET LOCAL search_path = pg_catalog, pg_temp` (G-14): otherwise an object left in `public`, for example `unnest(text[])`, or a
  `search_path` that the login set for itself could hide a right from the check.

  **Limit:** INSERT or UPDATE on `schema_migrations` is not refused yet (g14-3, gate G-13). A login that has it, for example through
  `GRANT ... ON ALL TABLES IN SCHEMA public`, can record a version that never ran, and `db:migrate` then skips that migration without an error.

  **Database upgraded from PostgreSQL 14 or earlier:** `PUBLIC` usually keeps CREATE on schema `public`, so the app refuses with
  `schema_create`. This is intended. **Before** the next `db:migrate`, in this order (exact steps and the query for step 4:
  [README](../../README.md#checker-ui-share-links-and-the-pdf-report-module-1)):
  1. The owner of schema `public` or a superuser runs `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` and revokes direct grants of
     CREATE on `public` and on the database from every role that is not trusted.
  2. If the migration owner is not a superuser and does not own the schema: `GRANT CREATE ON SCHEMA public TO <migration owner>;`.
     Otherwise `db:migrate` fails with `permission denied for schema public`, logged only as `failed`.
  3. Check with `\dn+ public` and `\l+` that only trusted roles have `C`. A `REVOKE` by the wrong role changes nothing and
     only prints a warning.
  4. List the objects in `public` with their owners, because the revoke does not remove them. If there is an unknown one, replace the database.

  Then restart the app: a refusal lasts for the life of the process.

  A harmless `ALTER ROLE ... SET role = 'qr_web'` on a plain member stays accepted. A login in no role is not refused
  either: it has no access, and its queries fail with `permission denied`. After a refusal the checker-ui API and the OG image answer 503,
  the `/g/{token}` page answers 200 "temporarily unavailable" (§6), and `checker_ui_refused` is logged with the reason. While share links
  are disabled, the share routes answer as in §6. A failed check (DB down) is retried on the next
  request; the pool created for a failed check is closed (F-7). The e2e app logs in as `qr_e2e_web`, a plain member of
  `qr_web`. **Version note:** use PostgreSQL 17.11 locally, the version of the CI image. 17.1 does not apply
  `ALTER ROLE ... SET role` at login, so it hides the case of a superuser with a default role.
- **Migration 0001 edited in place (round 2):** 0001 was never deployed, so the `email_leads` table and the `email`
  and `marketing_consent` columns were removed from it directly instead of by a new migration. Any database that ran
  the round-1 0001 (dev, e2e) must be recreated.
- **RLS** is enabled on every table except `schema_migrations`, on which no app role has a grant. Policies exist only `TO qr_web` and `TO qr_maintenance` (see plan change request 1):
  `anon`/`authenticated` have no policy and no grant, so PostgREST exposes nothing. Integration-tested with `SET ROLE`.
- Every table except `schema_migrations` has `expires_at` and a `-- retention:` header (catalog and lint tests). The BullMQ repeatable job `retention-sweep`
  (`npm run worker:maintenance`, every 15 min) deletes `WHERE expires_at < now` per table.

| Table | Retention |
| --- | --- |
| `check_snapshots` | 30 days (ADR 0001 "free checks 30 days") |
| `share_links` | Same as the snapshot; FK cascade |
| `report_requests` (no address; `recipient_key` = 64-hex HMAC) | Pending: 48 h after creation (link valid 24 h). Confirmed: 7 days after confirmation |
| Email address | Not stored anywhere (used only for the one send) |
| `schema_migrations` | Permanent (no personal data) |

### 2. Capability tokens

Share tokens are 128-bit, confirm tokens 256-bit, from `crypto.randomBytes`, base64url. Only
`SHA-256(token)` is stored (standard library; no primitive is implemented). Confirm tokens travel in
the URL **fragment** (`/report/confirm#t=…`), which browsers never send to a server or in a Referer. A GET never
changes state; the page POSTs the token after a click (mail scanners prefetch links). Every failure of a token
lookup gives one answer (404 `not_found`).

**Confirmed-download validity (D-1, SEC-checker-ui-10):** a confirm link is valid 24 h before its first confirmation.
After it, the same link keeps working for **7 days** (the row's retention) for at most 5 downloads in total. The plan's
threat-model entry S2 said 24 h for both; it is aligned to this behaviour.

### 3. Mailer interface and double opt-in

- `Mailer.send({to, template: "report_confirm", locale, confirmUrl})`. The template is a constant (EN/DE); the only
  variable is the confirm URL, which `buildEmail` re-validates as `APP_ORIGIN + /report/confirm#t=<43 chars>`. The
  recipient is passed through `EmailSchema` (printable ASCII only, so no CR/LF/NUL; public-DNS domain part).
- Transports: `disabled` (production default; the gate is hidden and the API answers 503 `email_disabled`),
  `outbox` (JSON files, mode 0600, gitignored directory), `memory` (unit tests). `env.ts` rejects `memory` in
  production, and `outbox` in production unless the origin is loopback **and** `QR_E2E_ALLOW_HTTP_LOOPBACK=1`
  (the existing e2e opt-in). A real provider is the follow-up feature `email-provider`.
- **Double opt-in:** the only email an unconfirmed address receives has fixed text with no host or user text. The
  PDF is delivered only after the human POST from the confirm page (Art. 6(1)(b)).
- **No marketing consent, no stored address (round 2, M-1; plan change request 9).** The round-1 optional marketing
  checkbox, `email_leads`, the unsubscribe API/page and `X-QR-Unsubscribe-Url` are removed: plan §1 excludes marketing
  email, so the addresses would have been kept 12 months for no processing (Art. 5(1)(b)/(c)). `ReportRequestSchema`
  is `.strict()`, so a body that still carries `marketingConsent` is 400. `report_requests` has no `email` column: the
  address is used for the one send and then dropped; only `recipient_key` (see §4) is kept. Notice version
  `2026-12-v3` (J-3: the code is kept up to 8 days, i.e. 24 h to confirm plus 7 days after confirmation; v2 said 7). The conditions for bringing marketing back are in `docs/decisions/checker-ui.md`.
- **Row and send in one transaction:** `reports.create(row, now, send)` inserts the pending row and calls
  `mailer.send` inside one DB transaction. A failed send rolls the insert back, so no orphan row exists and `qr_web`
  needs no DELETE.

### 4. Rate limits and recipient policy P-RCPT

| Limit | Key | TTL |
| --- | --- | --- |
| Shares 20/h/client | `share:client:{clientKey}:{bucket}` | 1 h |
| Report requests 5/day/client (UTC-day bucket) | `report:client:{clientKey}:{bucket}` | 24 h |
| **P-RCPT: 2 unconfirmed sends per recipient, sliding 7 days** (silent: still 202) | `report:rcpt:u:{recipientKey}` (sorted set) | **7 days** after the last send |
| **P-RCPT backstop: 6 sends in total per recipient, sliding 7 days** (silent) | `report:rcpt:a:{recipientKey}` (sorted set) | **7 days** after the last send |
| 300 emails per UTC day globally (then 503 `busy`) | `report:global:{utc-day}` | 1 day |
| Confirm 30/h/client | `confirm:client:{clientKey}:{bucket}` | 1 h |
| `/g/*` and the OG image 120/min/client | `share:view:{clientKey}:{bucket}` | 1 min |

All limits run on Redis >= 7.0, single shard (no cluster): the P-RCPT Lua script touches the global key and both
recipient keys in one call, which a cluster would refuse across slots (a startup version/topology check is part of
mail launch gate G-8).

`clientKey` is ADR 0002's daily-rotating HMAC (never an IP). Clients without a derivable IP share one bucket per
action with a 20x higher ceiling. **The per-client report limit stays a UTC-day bucket** (R1-WINDOW): it matches the
daily rotation of `clientKey`, so a sliding window adds nothing there; around midnight UTC one client can send up to
2x5 requests in a short span, which is a constant factor, not a bypass (and P-RCPT caps what reaches any one mailbox).

**Recipient policy P-RCPT (round 2, M-2).**
1. `recipientKey = HMAC-SHA-256(EMAIL_HMAC_KEY, canonical(email))` (Node `crypto.createHmac`; no primitive is
   implemented). `canonical` lowercases the address and cuts the local part at the first `+`, so `a+1@x` and `A@x`
   share one budget. The email is sent to the address as entered. No provider-specific heuristics (Gmail dots,
   `-` tags): launch gate G-1.
2. Sliding 7-day window: one Redis sorted set per key and kind (members = report request id, score = send time),
   entries older than 7 days are trimmed, the key's TTL is 7 days. No epoch buckets, so there is no boundary to straddle.
3. Strict cap: at most **2 unconfirmed** sends per key in any 7 days. A request's **first** confirmation removes its
   member from the unconfirmed set, so a recipient who confirms can keep requesting. Backstop: at most **6 sends in
   total** (confirmed or not) per key in any 7 days. The row stores `recipient_key` (hex, never the address) so the
   key is known at confirm time; it is deleted with the row.
4. Order in `handleReportRequest`: client limit, body, graded check, then one atomic Lua script that checks the global
   ceiling **first** (503 before any recipient state is touched), then the backstop and the strict cap, and reserves
   one slot in the global counter and both sets. Then the row insert and `mailer.send` (one transaction). **Any failure
   after the reservation releases it** (both members removed, global count decremented), so the counters end as if
   the request never happened. This reservation is the concurrency-safe form of "commit only after a successful send":
   two parallel requests cannot both pass a check-then-commit gap (concurrency test: 10 parallel requests, 2 sends).
5. A capped recipient gets the same 202 `confirmation_sent`, with no row and no email. The "sent" copy says that no new
   email is sent if one was sent recently and asks the user to check the earlier email (EN/DE).
6. Logs carry `rcptRef` (the first 16 hex characters of the recipient key), never the address.

**Exception to ADR 0001 §6 ("rate-limit keys <= 24 hours"):** the two P-RCPT sets live up to 7 days after the last
send. A shorter window would let one address be mailed every day by anyone (D1). The key is a keyed HMAC of the
canonical address, holds only request ids and times, and cannot be reversed without `EMAIL_HMAC_KEY` (kept in the
secret store like `RATE_LIMIT_HMAC_KEY`). Rotating `EMAIL_HMAC_KEY` resets all recipient budgets and orphans the
`recipient_key` of rows younger than 8 days (they still expire normally).

### 5. PDF: `pdf-lib`

`pdf-lib` 1.17.1 (pure TypeScript, MIT, no native code, no network). The report is drawn with the drawing API in
standard Helvetica (WinAnsi; covers German umlauts): enum-mapped copy plus the LDH host. No HTML, template engine or
headless browser; no links, annotations, actions, attachments, forms or JavaScript. `useObjectStreams: false` keeps
every dictionary in plain text, and a test scans the bytes and inflated streams for `/JavaScript /JS /URI /Launch
/OpenAction /AA /EmbeddedFile /Annots /AcroForm`. Metadata is fixed and dated from the snapshot. Size cap 200 KiB.
Rendered on every confirm POST (at most 5 per request). Golden text files (EN/DE) pin the content.

Rejected: a headless browser (SSRF and template-injection surface, heavy), `pdfkit` (larger dependency tree, same
capability), React-PDF (more dependencies, renders through a layout engine we do not need).

**Maintenance risk (D-1, SEC-checker-ui-8):** `pdf-lib` 1.17.1 has had no release since 2021. We use it write-only,
with fixed inputs (enum copy and an LDH host), and never parse a PDF, so its parser history does not apply. If an
advisory appears, or the package is flagged by `npm audit`, replace it (candidates: a maintained fork, or `pdfkit`).
Long words are hard-broken after `.` or `-` first so text never leaves the page (L-1).

**Certificate caveat (round 2, M-4):** an A grade describes the negotiated key exchange; the certificate signature can
still be quantum-vulnerable. `SharedGrade.certQuantumVulnerable` is derived from the existing
`QUANTUM_VULNERABLE_KEYS` set in `tls-grade.ts` (exported, not copied; detection metadata, not crypto) and a schema
refinement keeps it consistent with `certKeyAlgorithm`. The PDF (EN/DE), the share page and the OG image show a fixed
"Certificate: not quantum-safe (<alg>)" line; the PDF and share page add the existing remediation text.
**Round 3:** the caveat fails closed (F-9): only a known PQ certificate algorithm (`PQ_CERT_KEYS` = ML-DSA) suppresses
it; `unknown` or a certificate that was not observed shows "Certificate: quantum safety not determined" (DE
"Zertifikat: Quantensicherheit nicht bestimmt") on the OG image, the share page and the PDF (`certQuantumStatus` in
`packages/shared`). The PDF line for a grade without reasons is "Nothing on this connection lowered the grade." (F-4),
never "No issues were found", because the certificate caveat may still apply.

### 6. Share page and OG image

`/g/{token}` shows host, grade, PQ yes/no, TLS version, key-exchange group, certificate key algorithm, reasons, the
checked-at date and the DA-4 scope note. `noindex`, `no-store`, `Referrer-Policy: no-referrer`. The OG image
(`next/og`) uses a bundled OFL font (`public/fonts/Geist-Regular.ttf`, licence beside it) passed explicitly, ASCII
text only; a test fails on any non-`data:` fetch. `metadataBase` is `APP_ORIGIN`, so `og:image` never comes from a
request header. Snapshots are parsed with `TlsCheckResponseSchema` on write and read; `SharedGrade` is enums only.
The OG image always carries "Not a quantum-safety rating" and, when it applies, the certificate caveat (M-4). Hosts
are drawn smaller by length and break anywhere, so a 253-character host stays inside the image (L-1).

**OG cost (round 2, L-3):** the font is read once per process (a failed read is retried). Rendered PNGs are cached in
process in an LRU of 100 entries keyed by snapshot id (a snapshot never changes), and an entry is never served after
the snapshot's `expires_at`. Concurrent misses for one snapshot share one render (F-8); a failed render is not
cached. A coarser `/g` rate-limit bucket is launch gate G-7 (deferred).

**Preconditions for `SHARE_LINKS=enabled` in production (round 3, F-1):** share links are gated in code by
`SHARE_LINKS` (`enabled`|`disabled`, zod enum), **default `disabled` when `NODE_ENV=production`** (`enabled` outside
it). While disabled, the share button is not rendered, `POST /api/v1/shares` answers 503 `{error:"share_disabled"}`,
and `/g/*` and its OG image answer the normal 404 (checked before any DB or Redis work). `/privacy` shows
`PRIVACY_CONTACT_EMAIL`, validated with `EmailSchema`, required in production, and refused (every `NODE_ENV`) if its
domain is or ends in `.invalid`, `.example`, `.test`, `.localhost`, `.alt` or `example.com/.net/.org` (J-6: subdomains
included). The landing page FAQ mentions share links and the PDF only while the matching flag is on (J-5). The operator must
not set `SHARE_LINKS=enabled` in production until **all** of these are closed (`docs/decisions/checker-ui.md`):

| Gate | From | Required before enabling share links in production |
| --- | --- | --- |
| G-7 | DA-checker-ui-8 (round 1) | A coarser (/48) bucket for `/g/*` and OG views, or an edge rate limit. |
| G-9 | DA-checker-ui-r2-2 (LOW) | A durable per-host takedown opt-out (table with `-- retention:`), checked by share creation and by the `/g` and OG lookups; the takedown runbook inserts the row. |
| G-10 | DA-checker-ui-r2-1 | Legal review of `/privacy`; the "Draft" banner is removed by that review, not by a builder. |
| G-12 | TE-checker-ui-r3-5, RED-checker-ui-r3-4 (INFO) | An ML-DSA leaf key no longer removes the certificate line from the OG image, `/g` or PDF. The line shows the key and says that the issuer chain was not assessed (EN/DE), unless the whole chain is reported. Tests: an ML-DSA key with a classical signature, and with an ML-DSA signature. Owner: builder. |

Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".

Waiving any of them is a product decision for the owner, recorded in `docs/decisions/checker-ui.md` in the owner's
name with the reason. No waiver has been recorded.

**`/g/{token}` status codes (TE-checker-ui-7, INFO, deferred):** when the view limit is hit or the store is
unavailable, the share page answers **200** with a "Too many requests" / "unavailable" body, because App Router pages
cannot set 429/503 without an extra route layer. Enumeration is still throttled, the page is `noindex`/`no-store`, and
the OG image route does answer 429/503. Revisit when monitoring for `/g` is added.

### 7. Preconditions for enabling MAIL_TRANSPORT in production (D-2)

Production accepts only `MAIL_TRANSPORT=disabled` (env.ts; the gate is hidden and the API answers 503). The
`email-provider` feature must not enable a sending transport in production until **all** of these launch gates from
`docs/decisions/checker-ui.md` are closed, and its plan must link to this section:

| Gate | From | Required before sending |
| --- | --- | --- |
| G-1 | TE-2/RED-2/SEC-2 (residual); amended round 2 (TE-checker-ui-r2-7) | A per-recipient-**domain** cap, and a decision on provider-specific canonicalisation (Gmail dots, `-tag` delimiters); the decision also covers a local part that starts with `+`. |
| G-2 | SEC-4/RED-3 | Aggregate daily report-request buckets per IPv6 /48 and IPv4 /24; an operator alert at 50% of the global ceiling; a decision on CAPTCHA or proof-of-work. |
| G-3 | RED-6 (timing half); amended round 2 (RED-checker-ui-r2-2) | The capped and uncapped 202 paths do the same work (for example both enqueue a job, and the job drops capped recipients). Global-ceiling consumption must not depend on the recipient's cap state (ledger-contract test: the global count after a capped request equals the count after a fresh one); whether the unit means "emails" or "requests" is decided with the provider quota. |
| G-4 | TE-11; amended round 2 (SEC-checker-ui-r2-4) | The logger uses an allowlist of keys before any provider, bounce or webhook logging is added. Before any `report_request_*` line is written in production, `/privacy` names the logged pseudonymous recipient code (14 days), or `checkId` is dropped from those lines. |
| G-5 | DA-7 (second half) | The retention sweep publishes a "last successful sweep" heartbeat that monitoring alerts on. |
| G-6 | TE-6 | `EmailSchema` accepts punycode TLDs that `HostSchema` accepts. |
| G-8 | TE-checker-ui-r2-1, SEC-checker-ui-r2-2 (LOW); RED-checker-ui-r2-3, DA-checker-ui-r2-5 (INFO) | No DB transaction or pooled connection is held across network I/O to the provider (commit the row first or enqueue after commit; this reopens round-1 TE-3 "no orphan row" and §3, decide both together). The transport has a hard timeout. `idle_in_transaction_session_timeout`: every transaction of the app already sets 30 s (`pool.ts`, p7-6). A setting on the role `qr_web` has no effect: PostgreSQL does not apply it to the members of a role, and `SET LOCAL` replaces it. As long as a transaction waits for the transport, the hard timeout must be well below 30 s; otherwise the server ends the transaction and the row of a sent email is lost. A send counts as sent unless the provider definitively rejected it: ambiguous failures (timeout after accept) keep the reservation, and every delivered email has a row its link can confirm. A commit failure after a send must not leave an unfreeable slot. Startup check: Redis >= 7.0, single shard (TE-checker-ui-r2-8). The proof `apps/web/tests/adversarial/round-2/report-store.int.test.ts` becomes the regression test. |
| G-12 | TE-checker-ui-r3-5, RED-checker-ui-r3-4 (INFO) | The ML-DSA certificate line, as in §6: the PDF is affected too. Owner: builder. |

Also before launch: SPF/DKIM/DMARC, bounce handling and an EU DPA with the provider; legal review of `/privacy`.
Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".

### 8. Preconditions for the first public deployment (J-7)

These gates apply to **any** public deployment, including the free checker alone with share links and mail disabled:

| Gate | From | Owner | Required before the first public deployment |
| --- | --- | --- | --- |
| G-11 | DA-checker-ui-r3-2 (LOW) | **user** | `/privacy` names the controller and its contact details, states the legal basis for the free check and covers data-subject rights including complaint to a supervisory authority, and has had legal review. A test message to `PRIVACY_CONTACT_EMAIL` arrives. |
| G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) | builder | Before the first production deployment, meaning the first `db:migrate` against a production database. Original condition: `migrate.ts` and `role-guard.ts` pin `search_path`; the advisory-lock call is schema-qualified; `schema_migrations` must be an ordinary table owned by the migration owner; the guard refuses CREATE on the database and also judges the rights of `qr_web` if the login can reach it. These parts are closed by `.reviews/checker-ui/g-14/verdict.md`. SEC-checker-ui-g14-1 (`migrate()` refuses a session whose role was switched) is closed by `.reviews/checker-ui/g-14/verdict-pass2.md`. SEC-checker-ui-p2b-1 (safe steps after a refusal) and p2b-2 (fixed isolation level) are closed by `.reviews/checker-ui/g-14/verdict-pass3.md`. SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (a planted table gives `failed`) and p3-3 (every form of a default role) are closed by `.reviews/checker-ui/g-14/verdict-pass4.md`. **Closed.** |
| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. Also: SEC-checker-ui-p8-1 (INFO), p8-2 to p8-4 (LOW), p8-5 to p8-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass3.md`. Also: SEC-checker-ui-p9-1, p10-1 (LOW), p10-2, p10-3, p11-2, p11-7 and p11-8 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass4.md` to `verdict-pass6.md`. All these parts are closed; the last verdict is `.reviews/checker-ui/g-15/verdict-pass7.md`. **Closed.** |

Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".

No builder or reviewer writes the legal text for G-11; until the user supplies it, `/privacy` keeps its "Draft" banner. No waiver has
been recorded.

### 9. Preconditions for migration 0002

| Gate | From | Owner | Condition |
| --- | --- | --- | --- |
| G-13 | SEC-checker-ui-fu-4, SEC-checker-ui-fu-3 case 2 (INFO); SEC-checker-ui-g14-2, g14-3 (LOW), g14-6 (INFO) | builder | Before migration 0002 merges: `catalog-lint.ts` also reports (a) any table or column privilege held by PUBLIC, `anon` or `authenticated` on a non-extension relation, (b) any policy that applies to one of them, (c) a SECURITY DEFINER `search_path` that contains `"$user"`. Decide whether the default-privilege revokes for `anon`/`authenticated` are also issued without `IN SCHEMA`. Also (p2-7, p2-2, p2-5): (d) `catalog-lint.ts` pins `search_path`; (e) decide on a preflight in `migrate()` that refuses while an untrusted role can create objects in `public` or in the database, or owns an object in `public` (check the list of trusted roles on Supabase staging first). The decision in (e) also covers an untrusted owner of schema `public` or of the database, who can rename the schema during `migrate()` (g14-6). Also: (f) g14-2: `migrate()` refuses a trigger on `schema_migrations`, with the table lock (closed by `.reviews/checker-ui/g-14/verdict-pass2.md`, except p2b-2, see G-14); (g) g14-3: the role guard refuses write access to `schema_migrations`. Tests: the fu-3 case 2 and fu-4 probes, and an extension as a control. |

Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".

## Consequences

- The web app now needs Postgres (`DATABASE_URL`, required in production) and a maintenance worker.
- `npm run test:int` (PostgreSQL 17.11 in CI, superuser, throwaway databases; Redis for the P-RCPT script and the maintenance worker) is part of
  `npm run dod` and CI.
- The production app login must be a member of `qr_web` and of nothing else: checker-ui refuses a login with more rights, and one
  in no role has no access.
- The e2e stack runs a second `next start` with `MAIL_TRANSPORT=disabled`.
- Production cannot send email until the `email-provider` feature (SPF/DKIM/DMARC, bounces, EU DPA) lands.
- Legal review is required before launch for `/privacy`, the consent wording and the retention values (gate G-11).

## Alternatives considered

- **Single opt-in:** rejected. The gate would mail arbitrary third parties.
- **Keeping marketing consent and fixing it** (second template, confirm-page control, token and consent-history tables):
  rejected in round 2; no marketing mailing exists to use the data (judge ruling, M-1).
- **A plain (non-canonical) recipient key, or a stricter cap that also counts confirmed sends:** rejected; P-RCPT
  combines a canonical key (no `+tag` bypass) with confirmed sends leaving the strict cap (no griefing of the owner).
- **Storing share snapshots in Redis:** rejected. 30-day retention, FK cascade and an Art. 17 delete-by-host need a
  database, and ADR 0001 already chose Postgres.
- **An ORM / migration framework:** rejected for now; four tables and constant SQL do not justify the dependency.
