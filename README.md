# QuantumReady

QuantumReady helps EU mid-sized companies find quantum-vulnerable cryptography and turn the
findings into an audit-ready migration plan. See [CLAUDE.md](CLAUDE.md) for product scope,
rules and the Definition of Done, and [docs/adr/0001-architecture.md](docs/adr/0001-architecture.md)
for the architecture.

## Repository layout

```
apps/web/          Next.js (App Router) + TypeScript strict, Tailwind, zod, Vitest, Playwright
packages/shared/   Shared zod schemas/types: Finding, ScanResult, Grade; CycloneDX 1.6 CBOM types
workers/tls/       Go module: tlscheck CLI, tlsworker HTTP worker, netguard (SSRF guard), checker (one handshake)
fixtures/          Detection-rule fixtures (positive / negative / golden.json per rule)
docs/              ADRs, feature plans, judge decisions, blockers, findings format
.reviews/          Review findings and verdicts per feature and round (tracked in git)
.claude/           Claude Code subagents and the /build-feature and /security-sweep commands
.github/           CI and Dependabot
.githooks/         gitleaks pre-commit hook
scripts/           Shared scripts (semgrep gate)
```

## Prerequisites

Node 20.9+ (22 recommended, see `.nvmrc`), Go 1.26+, Redis >= 7.0, single shard (no cluster), PostgreSQL 17.11 (the
version of the CI image; 17.1 behaves differently for `ALTER ROLE ... SET role` at login), OpenSSL 3.5+ (integration
cross-check), semgrep, govulncheck, gitleaks, Playwright browsers (`npx playwright install chromium`).

## Getting started

```bash
npm ci                       # also enables the gitleaks pre-commit hook (.githooks/)
cp .env.example .env.local   # fill in; never commit .env*
npm run dev -w @quantumready/web
```

## Free TLS check (module 1)

A visitor enters one domain on `/` or `/check` and gets the negotiated TLS version, cipher suite,
key exchange group (and whether it is post-quantum: an ML-KEM hybrid such as **X25519MLKEM768**,
or pure ML-KEM-1024), the leaf certificate's key, signature and expiry, an A-F grade with reasons,
and findings. The letter grades the **one connection the checker negotiated** with one address of
the domain; it does not test whether older TLS versions or weaker ciphers are also enabled, and it
is not a configuration grade (ADR 0002 §1). A failed check is graded F only for an observed fact
(the server did not answer with TLS, refused every version, cipher suite and key exchange, or
`cert_key_too_small`: its certificate has an RSA key under 1024 bits, which standard clients refuse);
other failures, such as `handshake_aborted` (the server aborted or dropped mid-handshake), get no
grade (ADR 0002 §1). Design: [ADR 0002](docs/adr/0002-tls-checker.md),
plan: [docs/plans/tls-checker.md](docs/plans/tls-checker.md).

Three processes:

```bash
# 1. Go worker (loopback; refuses to start without a token)
cd workers/tls && TLS_WORKER_TOKEN=<same token> go run ./cmd/tlsworker
# 2. Queue consumer (BullMQ -> worker -> grading -> Redis)
npm run worker:tls -w @quantumready/web
# 3. Web app
npm run dev -w @quantumready/web
```

`go run ./cmd/tlscheck -host example.com` prints one observation as JSON (same SSRF guard and the
same trust anchors).

Certificates are verified only against an explicit, pinned root bundle: the Mozilla root store
embedded in the worker (`workers/tls/internal/trust/mozilla-roots.pem`, provenance and update
process in ADR 0002 §1). Never the OS trust store: on macOS and Windows the platform verifier
fetches URLs from the peer's certificate, outside the SSRF guard. `TLS_WORKER_CA_BUNDLE`
(worker) or `-ca-bundle` (CLI) can point at another absolute PEM path; both refuse to start if
the bundle is missing, empty or unparsable. The bundle has no NSS distrust-after constraints, so a
certificate issued under a partially distrusted root after its cutoff is graded as chain-valid
(ADR 0002 §1, D-17). It holds public certificates only and is the one `*.pem` file that is
committed; `npm run dod:committable` fails if it is ever gitignored.

API: `POST /api/v1/tls-check {"host": "example.com"}` (same-origin only) -> `202 {checkId}`;
`GET /api/v1/tls-check/{checkId}` -> result. Results live in Redis for 24 h and are never indexed.

### Deployment: worker egress rules (required)

The worker's application-level SSRF guard (hostname validation, resolve once, public-only
answers, IP pinning, `Dialer.Control` re-check, port 443 only) is the first layer. The deploy
network is the second layer and must enforce:

| Direction | Allow | Deny |
| --- | --- | --- |
| Worker -> internet | tcp/443 to public addresses | every other port and protocol |
| Worker -> DNS | udp+tcp/53 to the resolver in `TLS_WORKER_DNS` only | cluster/VPC DNS |
| Worker -> private ranges | nothing | RFC 1918, 100.64/10, 169.254/16 (cloud metadata), fd00:ec2::254, ULA, link-local |
| Inbound to worker | consumer only, on `TLS_WORKER_ADDR` (loopback by default) | everything else |

Also set `TLS_WORKER_DENY_CIDRS` to your VPC/cluster ranges and give the worker a strong
`TLS_WORKER_TOKEN`. In production `TLS_WORKER_URL` must be `https://` and `REDIS_URL` must be
`rediss://` unless the host is loopback (`localhost`, `127.0.0.1`, `[::1]`).

### Deployment: client IPs and rate limits (required)

Per-client limits (10/min, 50/day) need the real client IP, which the app reads only from
`X-Forwarded-For`, counting `TRUSTED_PROXY_HOPS` entries from the right.

- Production refuses to start unless `TRUSTED_PROXY_HOPS` is set to 1..10. Set it to the exact
  number of reverse proxies in front of the app. `QR_ALLOW_NO_PROXY=1` is the only way to run with
  0 hops; then every visitor is "unidentified" (see below), so **any single client can exhaust the
  shared ceiling (120/min, 5000/day until 00:00 UTC) for everyone, even with invalid requests**.
  Use it only behind another rate limit.
- The app port must be reachable **only through those proxies**. If clients can reach the app
  directly, they can write their own `X-Forwarded-For` and pick any rate-limit identity.
- Each trusted proxy must **append** the peer address to `X-Forwarded-For` (for example nginx
  `$proxy_add_x_forwarded_for`), never forward the client's header unchanged or replace it with a
  client-supplied value.
- Requests without a derivable client IP do not share one per-client bucket. They share one
  separate global ceiling (120/min, 5000/day, `LIMITS.unidentified*`), and the app logs a
  rate-limited `tls_check_client_ip_missing` warning when proxies are trusted but no IP was found.
- An `IP:port` entry (`198.51.100.7:51234`, or `[2001:db8::7]:443` for IPv6, port 1-65535), as
  some proxies append it (for example Azure Front Door and Application Gateway), counts as its IP. A bare
  IPv6 address is never port-stripped.
- The client identity is normalised before hashing: IPv4 per address, IPv4-mapped IPv6 as IPv4,
  other IPv6 per /64.
- **Privacy:** no raw IP is stored or logged. Web-app log events carry `client`, the first 16 hex
  characters of the daily HMAC client key. That is **pseudonymous personal data**: whoever holds
  `RATE_LIMIT_HMAC_KEY` can reverse it for IPv4 by brute force. Keep `RATE_LIMIT_HMAC_KEY` in an
  access-restricted secret store (treat it as a re-identification key) and set the log sink's
  retention to 14 days (ADR 0002 §5).

## Checker UI: share links and the PDF report (module 1)

Design: [ADR 0003](docs/adr/0003-checker-ui.md), plan: [docs/plans/checker-ui.md](docs/plans/checker-ui.md).

- `/` landing page with the check form; `/check/{id}` polls with backoff (0.5, 1, 2, 4 s, 30 s in total).
- **Share link** (opt-in): `POST /api/v1/shares {checkId}` -> `201 {shareUrl}`; `/g/{token}` shows a snapshot of the
  grade (host, grade, PQ yes/no, TLS facts, checked-at date) with an OG image. 128-bit token, only its SHA-256 is
  stored, 30 days, at most 3 per result, `noindex`, `no-store`, `no-referrer`.
- **PDF report** (double opt-in): `POST /api/v1/report-requests` sends one fixed-text email with a link
  `/report/confirm#t=<token>`. Opening it changes nothing; the "Download PDF" button POSTs the token and gets
  `application/pdf` (at most 5 downloads; link valid 24 h before confirmation and 7 days after it). There is no
  marketing consent and the address is never stored: the request row holds only a 64-hex `recipient_key`
  (HMAC-SHA-256 of the canonical address, lowercase with any `+tag` cut). Recipient policy **P-RCPT** (ADR 0003 §4):
  at most 2 unconfirmed emails and 6 in total per recipient in a sliding 7-day window (excess requests get the same
  202, silently), 300 emails per UTC day globally (503 `busy`, checked first); a failed send releases its slot.
- Email is behind the `Mailer` interface. **Production runs `MAIL_TRANSPORT=disabled`** (gate hidden, API 503
  `email_disabled`) until the `email-provider` feature. For local development use `MAIL_TRANSPORT=outbox` with an
  absolute `MAIL_OUTBOX_DIR` (gitignored `.mail-outbox/`).
- **Share links are off in production by default** (`SHARE_LINKS` unset = `disabled`): no share button,
  `POST /api/v1/shares` answers 503 `share_disabled`, `/g/*` and its OG image answer 404. Do not set
  `SHARE_LINKS=enabled` in production before the preconditions in ADR 0003 "Preconditions for `SHARE_LINKS=enabled`
  in production" (G-7, G-9, G-10, G-12 and the open items named there) are met; that is a product decision for the owner, recorded in
  `docs/decisions/checker-ui.md`.
- `/privacy` shows `PRIVACY_CONTACT_EMAIL` (privacy questions, Art. 17 and takedown requests). Production refuses to
  start without it, or with a reserved/placeholder domain (`.invalid`, `.example`, `.test`, `.localhost`, `.alt`,
  `example.com/.net/.org`, subdomains included).
- **Before the first public deployment** (also for the free checker alone) gate **G-11** in ADR 0003 §8 must be closed by
  the owner: controller, legal basis and data-subject rights on `/privacy`, legal review, and a test message to the contact.

Checker-ui environment variables (all validated in `apps/web/src/lib/env.ts`; see `.env.example`):

| Variable | Production | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | required | Postgres; non-loopback hosts need `sslmode=verify-full` (every `NODE_ENV`) |
| `MAIL_TRANSPORT` | only `disabled` | `disabled` \| `outbox` (dev/e2e files) \| `memory` (tests) |
| `MAIL_OUTBOX_DIR` | not used | absolute path, required for `outbox` |
| `MAIL_FROM` | optional | plain sender address |
| `EMAIL_HMAC_KEY` | required when mail is enabled | >= 32 chars, P-RCPT recipient key |
| `SHARE_LINKS` | default `disabled` | `enabled` \| `disabled`; outside production the default is `enabled` |
| `PRIVACY_CONTACT_EMAIL` | required | deliverable contact shown on `/privacy`; reserved domains refused |

Processes and setup (Postgres 17, EU region in production):

```bash
DATABASE_URL=postgres://localhost:5432/quantumready npm run db:migrate -w @quantumready/web   # default privileges, migrations, roles
npm run worker:maintenance -w @quantumready/web   # retention sweep every 15 min (qr_maintenance role)
```

`npm run db:migrate` runs, in one transaction: `db/default-privileges.sql`, the migrations, `db/roles.sql`.

- `db/roles.sql` creates `qr_web` (granted SELECT/INSERT/UPDATE, DELETE on no table) and `qr_maintenance` (SELECT/DELETE) as
  NOLOGIN roles, enables RLS policies for those two roles only (`qr_web` has one policy each for SELECT, INSERT and
  UPDATE and none for DELETE), and revokes everything on the existing tables from `PUBLIC`, `anon` and `authenticated`.
  It does not remove other grants to these roles, such as a DELETE granted by hand (with no DELETE policy, `qr_web` still
  deletes no row).
- A migration owner that is not a superuser needs CREATEROLE as long as these two roles do not exist in the cluster. Without it,
  `db:migrate` fails and logs only `failed`.
- `db:migrate` must run as the role that owns `public.schema_migrations`; any other role is refused, a superuser too (G-14). It pins
  its `search_path`, and uses that table only if the session runs as the login itself and the table is an ordinary table, owned by
  that login, without a trigger. Otherwise it changes nothing, exits 1 and logs `outcome: "refused"` with a reason; see "`db:migrate`
  is refused" below. Database errors are logged only as `failed`, also if the server ends the connection during the run. Then nothing is
  applied, unless the connection ends during the final COMMIT: then everything may be applied, although the log says `failed`. The same holds if no
  answer to the final COMMIT arrives within 60 s. Run `db:migrate` again: it applies only what is missing. If it fails again, continue as for "`db:migrate` fails" below.
- `public` stays in the `search_path` of the migration, and other objects that another role planted there are not checked. The
  owner of schema `public` (by default the database owner) could also swap the schema while `db:migrate` runs, and so run
  code as the migration owner; this is not prevented (gate G-13).
  So keep CREATE on `public` and on the database for trusted roles only. The app login must not own the database.
- `db/default-privileges.sql` does the same for objects created later: new tables, views, functions and sequences in
  `public` are not granted to `anon`/`authenticated`, and new functions are not executable by `PUBLIC`. It runs before the
  migrations, so it also holds on a fresh database. Default privileges apply only to objects created by the role that set
  them, so **migrations must run as the role that ran `db/default-privileges.sql`** (the migration owner).
- The function revoke covers functions **owned by** the migration owner, in every schema. If the app needs one, its
  migration must say so: `GRANT EXECUTE ON FUNCTION name(args) TO qr_web`. Do not give the default back to `PUBLIC`; the
  next `db:migrate` revokes it again.
- It covers extension functions only if the migration owner owns them. A trusted extension created by a non-superuser has
  functions owned by the bootstrap superuser, and they **stay executable** by `PUBLIC`, `anon` and `qr_web` included. A
  migration that creates an extension must revoke and grant EXECUTE on them explicitly, or a role that can do so must
  create the extension (a `REVOKE` by a role that does not own the functions only prints a warning).
- The revokes for `anon`/`authenticated` are per schema. They do not undo a **global** default grant to those roles.
- The behaviour on Supabase is unverified. Check it once in staging: `SELECT * FROM pg_default_acl`, and the owner of each
  extension's functions.

Grant login (or map your pooler user) outside the repository. **Give the app a login that is a member of `qr_web` and of
nothing else.** The production app refuses a login that has more rights and logs `checker_ui_refused` with the reason (listed in
ADR 0003 §1). The checker-ui API and the OG image answer 503, and the `/g/{token}` page says "temporarily unavailable" with
status 200 (while share links are disabled, the share routes answer as described above). A login in no role is not refused: it has no
access, and its queries fail with `permission denied`. The guard checks:

- for **the login (`session_user`) and every role it could switch to**, with or without INHERIT: superuser, BYPASSRLS, ownership
  of a checker-ui table or of schema `public`, REPLICATION (`replication`), CREATEROLE (`createrole`), and any membership
  besides `qr_web`;
- for **the login, the current role and `qr_web`** (if the login can reach it, with or without INHERIT): excess table privileges
  (DELETE, TRUNCATE, REFERENCES, TRIGGER), CREATE on schema `public` (`schema_create`) and CREATE on the database
  (`database_create`; `GRANT ALL PRIVILEGES ON DATABASE` includes it).

The check pins its `search_path`, so objects left in `public`, or a `search_path` set on the login, cannot change its result.

Known limits:

- INSERT or UPDATE on `schema_migrations` is not refused yet (gate G-13). A login that has it can make `db:migrate` skip a later migration
  without an error. So never run `GRANT ... ON ALL TABLES IN SCHEMA public` for the app login.
- The retention sweep needs a login that is a member of `qr_maintenance`. With a login that is not a member of `qr_maintenance`, or does not
  inherit its rights, but was given DELETE by hand, RLS hides every row: the sweep logs `ok` with 0 rows, and expired rows stay. Before the
  first start, run this as the maintenance login; it must return `t`: `SELECT pg_catalog.pg_has_role(current_user, 'qr_maintenance', 'USAGE');`.

The queries of the stores and of the sweep name every table with `public` and every operator and function with `pg_catalog`; the role guard pins
its `search_path` instead. So a schema of another login, for example one named like the app login, or a changed `search_path` cannot replace them (gate G-15).

A database query without an answer is given up after 7 s (`db:migrate`: 60 s), and the API then answers 503. After SIGTERM or SIGINT, the maintenance
worker takes no new job, finishes a running sweep and ends with exit code 0, also if PostgreSQL or Redis does not answer: normally at once if it is
idle, and at the latest after about 35 s. One exception: until the worker has reached Redis for the first time, a signal ends it at once, in a shell
with exit code 130 (Ctrl-C) or 143 (SIGTERM); no sweep is running then. So let a supervisor wait at least 40 s before it kills the worker. Several
signals within 2 s count as one, because Ctrl-C reaches both npm and the worker. After that, another signal, for example a second Ctrl-C, ends the
worker at once, without finishing the sweep; the next sweep deletes what is left. `npm run worker:tls` ends in the same way after its running checks,
normally within about 15 s. But if Redis does not answer, or has never answered, it may not end by itself: send the second signal. A signal while its
program is still loading, right after the start, ends it at once, with the same exit codes as above.

Start every `psql` in this README with the option `-X`. Without it, a setting in `~/.psqlrc` such as `AUTOCOMMIT off` can undo your changes when you
leave `psql`, although it has shown `DELETE 1`.

**Database upgraded from PostgreSQL 14 or earlier:** there `PUBLIC` usually still has CREATE on schema `public`, so the app
refuses with reason `schema_create`. Do these steps in one `psql` session, in this order, **before** the next `db:migrate`. Begin the session with
`SET search_path = pg_catalog, pg_temp;`: without it, a command could call a planted object. Paste that line: before it has run, even
completing a name with the Tab key can call one.

1. As the owner of schema `public` or a superuser, take CREATE away from everyone who is not trusted:

   ```sql
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
   ```

   Also revoke direct grants from every role that is not trusted: `REVOKE CREATE ON SCHEMA public FROM <role>;` and
   `REVOKE CREATE ON DATABASE <database> FROM <role>;`.
2. If the migration owner is not a superuser and does not own the schema, it may have had CREATE only through `PUBLIC`. Grant it
   directly, as the same role as in step 1: `GRANT CREATE ON SCHEMA public TO <migration owner>;`. Otherwise `db:migrate`
   fails with `permission denied for schema public`, and its log says only `failed`.
3. Check the result with `\dn+ public` and `\l+`: only trusted roles may have `C` (an entry that starts with `=` is
   `PUBLIC`). A `REVOKE` by the wrong role changes nothing and only prints a warning.
4. List the objects in `public` with their owners. Apart from `schema_migrations`, `db:migrate` does not look for them and can still log
   `ok` (gate G-13). The revoke does not remove them, and a migration that uses an unqualified name could run them as the migration owner.
   If there is one that you do not know, do not drop it by hand: replace the database, as described under "`db:migrate` is refused".

   ```sql
   SET search_path = pg_catalog, pg_temp;
   SELECT pg_describe_object(d.classid, d.objid, 0) AS object,
          coalesce(pg_get_userbyid(o.refobjid)::text, '(bootstrap superuser)') AS owner
     FROM pg_depend d
     LEFT JOIN pg_shdepend o ON o.classid = d.classid AND o.objid = d.objid AND o.deptype = 'o'
          AND o.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
    WHERE d.refclassid = 'pg_namespace'::regclass AND d.refobjid = 'public'::regnamespace
      AND NOT EXISTS (SELECT 1 FROM pg_depend e
                       WHERE e.classid = d.classid AND e.objid = d.objid AND e.deptype = 'e')
    ORDER BY 2, 1;
   ```

Then restart the app: a refusal lasts for the life of the process.

**`db:migrate` is refused** (`outcome: "refused"`): it changed nothing. The log names the first reason that applies; ADR 0003 §1 explains
all four.

**`db:migrate` fails** (`outcome: "failed"`): this is a database error; the log of the PostgreSQL server shows it. If that log shows nothing,
`db:migrate` probably did not reach the server: check `DATABASE_URL` and the network. Or one migration file needed more than 60 s in total: then split
it. If you set a default role for the migration login yourself, undo it first, as in the table below. A timeout usually means that another session,
such as a backup, holds a lock: run `db:migrate` again when it has ended. If the server log says that the connection was terminated, for example
because the server was restarted, run `db:migrate` again. Do the same if it says `unexpected EOF on client connection`, `could not receive data from
client` or `terminating connection due to idle-in-transaction timeout`: then the connection was lost on the way. Wait a minute first: the lost
session can keep its locks until 30 s after its last statement, then the server ends it. If `unexpected EOF` comes back in every run, a migration
file may need more than 120 s: split it.
A missing right you can grant: open `psql` and paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it even the Tab key
can run planted code. But if the server log says that an object already exists, or shows an error that you cannot explain, someone else may have
planted an object: treat it like a refusal that you did not cause, and replace the database as described below. If a lock does not end, open `psql` in this
database, paste `SET search_path = pg_catalog, pg_temp;` as the first line, and list the sessions:
`SELECT pid, usename, application_name, backend_start FROM pg_stat_activity WHERE datname = current_database();`. If there is a login that you do
not know, stop and find out who uses it. If the list shows no other session, a session in another database can hold the lock, because
roles belong to the whole server: `SELECT pid, datname, usename, application_name, backend_start FROM pg_stat_activity WHERE datname IS NOT NULL;`.

Only these causes of a refusal are harmless, and only if you made the change yourself:

| Reason | Your own change | What to do |
| --- | --- | --- |
| `role_switched` | You set a default role for the migration login, for this database, for all logins or in `PGOPTIONS`. | Undo every form that you used. As an administrator, connected to **another** database: first paste `SET search_path = pg_catalog, pg_temp;`, because without it even the Tab key can run planted code. Then `ALTER ROLE <migration login> RESET role;`, `ALTER ROLE <migration login> IN DATABASE <name> RESET role;` or `ALTER DATABASE <name> RESET role;`. For all logins: start `psql` with `PGOPTIONS='-c role=none'` and use `ALTER ROLE ALL RESET role;`, after the same first line. In `PGOPTIONS`: remove it. Then run `db:migrate` again. |
| `schema_migrations_foreign_owner` | You ran `db:migrate` with another login than before. | Run it with the login that you used before. To change the login for good, see "Changing the migration owner". |

**In every other case, stop: someone else could change this database.** That includes every `schema_migrations_not_a_table`, every
`schema_migrations_trigger`, a refusal that remains after the step in the table, and a failed run as described above. Do not repair the database by hand. Do not open it as the
migration owner or a superuser, not even to look: a `psql` command such as `\d` can run planted code. Replace it:

- On a development machine, as an administrator, with the host and port from `DATABASE_URL` (these commands do not read it):

  ```bash
  dropdb -i -h <host> -p <port> <name> && createdb -T template0 -O <migration login> -h <host> -p <port> <name>
  ```

  Then run `db:migrate`. Neither command connects to the refused database. Keep `-T template0`: without it, `createdb` copies `template1`,
  where the same login may have planted objects too, above all on a server upgraded from PostgreSQL 14 or earlier.
- Anywhere else, treat it as a security incident:
  1. Stop the web app and the maintenance worker.
  2. Create an empty database on a **new** server (on Supabase: a new project), with new logins and passwords. Take nothing over from the
     old server: no roles, no dump and no backup, because they may contain what was planted.
  3. Set the new `DATABASE_URL` everywhere and run `db:migrate`. It must log `ok`. Then start the app and the worker.
  4. Delete the old server and its backups. If other applications use that server, delete only this database, its logins and its
     backups there, and tell the owners of the other databases about the incident. The retention sweep no longer runs there, but the deadlines under "Retention" still apply; the shortest is 48
     hours. Whether it may be kept longer as evidence is a decision for the person responsible for data protection.

  Stored grades, share links and report requests are lost. There is no tested way to carry them over; they expire after at most 30 days anyway.

**Changing the migration owner** (only for a database that is not refused):

1. Continue only if you trust the owner of the database and the owner of schema `public`: they can replace a table between these steps
   (gate G-13). If you do not trust the old login, do not change the owner: replace the database, as described under "`db:migrate` is refused".
   Run `db:migrate` as the present owner. Continue only if it logs `ok`: the checks above have then passed.
2. In `psql`, as a superuser, in this database. Keep the first line:

   ```sql
   SET search_path = pg_catalog, pg_temp;
   GRANT CREATE ON SCHEMA public TO <new>;
   ALTER TABLE public.schema_migrations OWNER TO <new>;
   ALTER TABLE public.check_snapshots OWNER TO <new>;
   ALTER TABLE public.share_links OWNER TO <new>;
   ALTER TABLE public.report_requests OWNER TO <new>;
   ```

   Moving only `schema_migrations` is not enough: `db:migrate` then fails.
3. Run `db:migrate` as the new role. It must log `ok`; from now on the old role can no longer run it.
4. If you retire the old role, start `psql` again with the first line of step 2. If the old role owns the database or schema `public`, it
   keeps its power over `public` until you change that owner too: `ALTER DATABASE <name> OWNER TO <new>;` or
   `ALTER SCHEMA public OWNER TO <new>;`. Then: `REVOKE CREATE ON SCHEMA public FROM <old>;`.
   If the old role created `qr_web` and `qr_maintenance`, it can still give itself their rights and read or delete all rows. If nothing else
   uses it, end its login: `ALTER ROLE <old> NOLOGIN;`. That does not end sessions that are already open, so end them next:
   `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '<old>';`. Write the name exactly as
   `SELECT rolname FROM pg_roles;` shows it, and run the query again until it returns no rows. Never do this to `postgres` or another
   administrator login that you need. These steps do not take back rights that the old role gave to other logins.

`DATABASE_URL` is validated in every `NODE_ENV` (web, migrations, maintenance worker): only `sslmode`, `sslrootcert`
(absolute path), `application_name` and `connect_timeout` are allowed, each once; any non-loopback host needs
`sslmode=verify-full`. For Supabase use `...?sslmode=verify-full&sslrootcert=/abs/path/to/supabase-ca.crt`.

### Retention (every table except `schema_migrations` has `expires_at`; `retention-sweep` deletes expired rows)

| Data | Retention |
| --- | --- |
| `check_snapshots` | 30 days |
| `share_links` | Same as the snapshot (FK cascade) |
| `report_requests` (recipient_key, locale, notice version; no address) | Pending: 48 h after creation; confirmed: 7 days after confirmation |
| Email address | Not stored (used only to send one email) |
| `schema_migrations` | Permanent (no personal data) |
| Redis `report:rcpt:u:{key}` / `report:rcpt:a:{key}` (P-RCPT ledgers) | 7 days after the last email (ADR 0003 exception to the 24 h rule) |
| Redis `report:global:{utc-day}` | 1 day |
| Other checker-ui Redis keys | <= 24 h |

No IP address, user agent, cookie or referrer is stored. Logs drop `email`, `token`, `ip` and URL keys
(`redactFields` in `log.ts`) and carry `rcptRef`, the first 16 hex characters of the recipient key, instead.

### Before a runbook: a value from a request

The two runbooks below need a value that somebody else wrote. Never type or paste it into `psql` or a shell, not even between quotes: a quote or
a line break in it can delete other rows or run a command. Take it from a file instead, one value at a time.

For the next value, and after a mistake or an interruption, also if you notice it only after a `DELETE`, leave `psql`, delete the directory as in
step 5 and start again at step 1. Do not correct or reuse the old files: an old `key.txt` gives no error, and the runbook can then delete the rows of
another person, or none.

1. In a terminal, create an empty directory that only your account can read, and show its name:

   ```bash
   dir="$(mktemp -d)" && cd "$dir" && pwd
   ```

   If it prints an error or no directory, stop. Otherwise save the value in the new directory as `request.txt`: plain text, one line, without quotes.
   Use an editor with its own window, because in an editor that runs in the terminal, control characters in a pasted text can act as commands. A host
   must be in lowercase A-label form, as the checker shows it, without a dot at the end.
2. Only for an email address: compute its key, and use `key.txt` instead of `request.txt` in step 4. In `apps/web`, first run this and paste the
   `EMAIL_HMAC_KEY` of the web app that uses this database, without quotes that a settings file has around it; it is not shown and does not get into
   the shell history. A wrong key of 32 or more characters gives no error: `ok` in step 4 is `t` all the same, and the runbook deletes nothing. If the
   key was changed, requests stored before that need the old key: repeat the runbook from step 1 with it, even if the new key has
   deleted a row.

   ```bash
   read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY
   ```

   Then run this, also in `apps/web`, with the directory from step 1 between the quotes. If it prints an error, stop, and do not use `key.txt`.
   Usual causes: the command does not run in `apps/web`, the directory is mistyped, `request.txt` is missing or does not hold exactly one valid
   address, or `EMAIL_HMAC_KEY` is shorter than 32 characters.

   ```bash
   node --import tsx -e 'const { EmailSchema } = require("@quantumready/shared"); const { recipientKey } = require("./src/server/checker-ui/rate-limit.ts"); const key = process.env.EMAIL_HMAC_KEY ?? ""; if (key.length < 32) throw new Error("EMAIL_HMAC_KEY is missing or too short"); const address = EmailSchema.safeParse(require("node:fs").readFileSync(process.argv[1], "utf8").replace(/\r?\n$/, "")); if (address.error) throw new Error("not one valid address"); process.stdout.write(recipientKey(address.data, key));' "<directory>/request.txt" > "<directory>/key.txt"
   ```

3. Start `psql -X` in the directory from step 1, connected to the database of the web app that the request is about, as a login that is a member of
   `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE granted by hand is not enough. Paste
   `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run.
4. Paste these two lines. `psql` takes the content of the file as data, whatever it contains:

   ```sql
   \set value `cat request.txt`
   SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;
   ```

   Continue only if `ok` is `t` and the value is the right one. Then it is also safe in the names of Redis keys. A computed key does not show whose
   address it is, so check the address in `request.txt` instead; this helps only if the file has not changed since step 2. Otherwise stop and start
   again at step 1, as described above.
5. When you have finished, delete the directory that step 1 printed with `rm -r "<directory>"`, because it holds personal data. Also delete copies
   that your editor keeps elsewhere, for example in its local history. Then close the terminal, which after step 2 still has `EMAIL_HMAC_KEY`. The
   database server's log can hold everything that step 4 read from a file, also by mistake: for example a host, a computed key or, from
   `request.txt`, an address.

### Runbook: Art. 17 erasure requests

Do the steps in "Before a runbook" first. Then, for everything about a host (share links and report requests are deleted with the snapshots):

```sql
DELETE FROM public.check_snapshots WHERE host = :'value';
```

This deletes only this exact host. If the request is about the whole domain, do the same for every other host of it, such as the one with `www.`. If
the value is the domain itself, this shows them:

```sql
SELECT DISTINCT host FROM public.check_snapshots WHERE host LIKE '%.' || :'value';
```

For everything about an email address, with its key from step 2:

```sql
DELETE FROM public.report_requests WHERE recipient_key = :'value';
```

`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the command, the value, for an address also `EMAIL_HMAC_KEY`,
the database and the login before you record success. If one of them was wrong, start again at step 1 of "Before a runbook".

Then delete the 24 h Redis result keys of that host if a check is still live (`tlscheck:result:*`, `tlscheck:host:{host}`),
and for an address the ledgers `report:rcpt:u:{key}` and `report:rcpt:a:{key}`. Record the request (date, scope,
operator) outside the product database.

### Runbook: domain-owner takedown of a shared grade (L-4)

A domain owner may ask us to remove public share pages of their domain (contact: `PRIVACY_CONTACT_EMAIL`, shown on
`/privacy`). Verify
the request comes from the domain (an email from an address at the domain, or a DNS TXT record).
Do the steps in "Before a runbook" first. Then (share links are deleted with the snapshots):

```sql
DELETE FROM public.check_snapshots WHERE host = :'value';
```

This deletes only this exact host. If the request is about the whole domain, do the same for every other host of it; the runbook above shows how to
find them.

`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, the database and the login before you record success. If
one of them was wrong, start again at step 1 of "Before a runbook".

`/g/{token}` then answers 404 at once; the per-instance OG image cache (100 entries) only serves snapshots that still
resolve, so no restart is needed. Record the takedown outside the product database.

## Definition of Done checks

| Script | What it runs |
| --- | --- |
| `npm run lint` | ESLint (Next + typescript-eslint), zero warnings |
| `npm run typecheck` | `tsc --noEmit` in every workspace |
| `npm test` | Vitest with coverage thresholds |
| `npm run test:int` | Postgres + Redis integration tests (`*.int.test.ts`): migrations from empty and with objects planted by another login, SQL stores (also as `qr_web` with RLS on, and with look-alike tables of another login), connections that the server ends or that go silent (pool, `db:migrate`, maintenance worker; ended ones also in the web handlers), the end of both workers after a signal, roles/RLS (`anon` denied, also on objects of later migrations), the catalog check of the migrated schema, the startup role guard, retention sweep, the P-RCPT Lua ledger, 90% coverage on that code. Needs `DATABASE_URL` of a superuser on a PostgreSQL 17.11 server (as in CI) and Redis at `REDIS_URL` (default 127.0.0.1:6379; keys `qr_int:*`, `bull:maintenance:*` in database 13, and `bull:tls-check:*` and `tlscheck:*` in database 14). Creates throwaway databases and roles, and `anon` and `authenticated` for the run if they do not exist (if a run is killed, they stay: drop them if nothing else uses them). Takes about 3 minutes, because the tests wait for the real limits; a lost answer alone takes `db:migrate` 2 minutes |
| `npm run e2e` | Playwright against a production build (two servers: outbox mail and `SHARE_LINKS=enabled` on :3100; the production defaults, mail disabled and `SHARE_LINKS` unset, on :3101), the consumer and the `qr_e2e` Go worker. Needs Redis on 127.0.0.1:6379 (uses DB 15) and Postgres on 127.0.0.1:5432 with a trust-auth role and database `qr_e2e` (CI service; locally `CREATE ROLE qr_e2e LOGIN CREATEROLE; CREATE DATABASE qr_e2e OWNER qr_e2e;`). The app under test logs in as `qr_e2e_web`, a member of `qr_web` (global-setup creates it; locally, as a superuser, `CREATE ROLE qr_e2e_web LOGIN; GRANT qr_web TO qr_e2e_web;` once) |
| `npm run go:vet` / `go:test` / `go:coverage` | `go vet` (also with `-tags qr_e2e`), `go test ./... -race`, coverage gate (>= 90% on `internal/`) |
| `npm run go:e2e-check` | production `tlsworker` contains no `qr_e2e` test seam |
| `npm run go:integration` | `workers/tls/openssl-crosscheck.sh`: OpenSSL 3.5+ cross-check for X25519MLKEM768. Fails (never skips) when OpenSSL 3.5+ is missing (`QR_REQUIRE_OPENSSL=1`); CI runs it in a Debian 13 Go container |
| `npm run audit` | `npm audit --audit-level=high` |
| `npm run go:vulncheck` | `govulncheck ./...` |
| `npm run semgrep` | `scripts/semgrep.sh`: OWASP Top 10 + secrets + typescript + golang, `--error` (same script as CI), on every committable file (tracked + untracked, not ignored) |
| `npm run secrets` | gitleaks over git history |
| `npm run dod:committable` | `scripts/dod-committable.sh`: fails if the embedded root bundle is gitignored or its SHA-256 differs from `trust.BundledSHA256`, or if the tree is partially staged (the gate checks what `git add -A` would commit); copies exactly the committable files (`git ls-files -co --exclude-standard`) to a temp dir and runs `go build/vet/test -race`, `npm run typecheck`, `npm test` and `gitleaks dir` there. Never commits, stages, stashes or creates a worktree |
| `npm run dod` | all of the above, in order |

A pre-commit hook (`.githooks/pre-commit`) runs gitleaks on staged changes and blocks the commit
on a hit; it requires gitleaks to be installed.

CI (`.github/workflows/ci.yml`) runs the same checks and fails on any high or critical finding.

## How features are built

Use `/build-feature <name> <description>` in Claude Code. The order and prompts are in
[docs/KICKOFF_PROMPT.md](docs/KICKOFF_PROMPT.md).
