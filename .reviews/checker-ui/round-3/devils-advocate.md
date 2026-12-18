# Devil's advocate: checker-ui, round 3 (2026-12-18)

No application code was changed. No HIGH, CRITICAL or MEDIUM finding survives or is added. Every behaviour the three
reviewers describe is real, with two exceptions: the live "unknown certificate key" case cannot occur with the current
worker, and one red-team "control held" result is false on the PostgreSQL version CI uses.

## What was re-run

| Check | Result |
| --- | --- |
| `tests/adversarial/round-3` (unit) | 16 failed / 25 passed, as TE reported |
| `tests/adversarial/round-3/vitest.int.config.ts` (PG 17.1) | 3 failed / 1 passed, as TE reported |
| Own probe on the CI image `postgres:17.11-alpine` (throwaway container, removed), calling the repo's `migrate()` and `checkSessionRole()` | Results under A-1, A-2 and N-1 |
| Own Go 1.27.5 probe: server with a certificate key of unknown algorithm, TLS 1.2 and 1.3 | Client rejects it before `VerifyConnection` (A-6) |

Not re-run: the red-team int, web and live suites (int output read only), e2e, `npm run dod`. The 8-day maximum (A-3) is
calculated from the code, not measured.

## Part A: rulings per finding

| # | Finding(s) | Ruling | Proposed severity | Scope |
| --- | --- | --- | --- | --- |
| A-1 | TE-r3-1 (a), SEC-r3-2, RED-r3-1, RED-r3-2 (server roles) | AGREE, one root cause; TE-r3-1 (b), (c) related but not closed by the SEC/RED fix | LOW | Fix now, with a different fix |
| A-2 | SEC-r3-1 | AGREE; table evidence overstated, but a view is a worse case | LOW | Fix now |
| A-3 | SEC-r3-3 | AGREE; one of its two fixes is harmful | LOW | Fix now (copy) |
| A-4 | TE-r3-2 | SEVERITY-CHANGE | INFO | Fix now, catalog check only |
| A-5 | TE-r3-5 = RED-r3-4 | SEVERITY-CHANGE (TE said LOW); proposed fix incomplete | INFO | Fix now or gate on `SHARE_LINKS`/mail |
| A-6 | TE-r3-6 = RED-r3-5 | DISPUTE on reachability | INFO | Optional |
| A-7 | TE-r3-4 | SEVERITY-CHANGE | INFO | Fix now |
| A-8 | TE-r3-3 = SEC-r3-5 = RED-r3-3 | AGREE | INFO | Fix now |
| A-9 | SEC-r3-4 | AGREE; the documented undo would not last | INFO | Docs |
| A-10 | RED-r3-2 (column REFERENCES, `schema_migrations`) | AGREE on behaviour, DISPUTE the need | INFO | Do not fix |

### A-1 Role guard
The duplicate list is only partly right. TE (a), SEC-r3-2 and RED-r3-1 are the same defect. TE (b) and (c) are not: the
SEC/RED fix ("check every role `current_user` is a MEMBER of" for superuser, BYPASSRLS and excess privileges) still passes them.
Verdicts on 17.11, each login also a `qr_web` member:

| Login | Guard today | SEC/RED fix refuses | Membership allowlist refuses |
| --- | --- | --- | --- |
| plain (control) | safe | no | no |
| plain, `ALTER ROLE ... SET role = 'qr_web'` (harmless) | safe | no | no |
| NOINHERIT `qr_maintenance` | safe | yes | yes |
| `pg_execute_server_program` | safe | no | yes |
| owner of the database (so of schema `public`) | safe | no | yes (`pg_database_owner`) |
| superuser with `SET role = 'qr_web'` | safe | no | yes |
| direct owner of schema `public` | safe | no | no |

TE's `session_user <> current_user` rule would also refuse the harmless second row.

Recommended fix, all evaluated for **`session_user`**:
1. Refuse if any role it is a MEMBER of (itself and `qr_web` included) has `rolsuper` or `rolbypassrls`. `qr_web` must be
   included: after `ALTER ROLE qr_web BYPASSRLS`, the guard returned safe for a member.
2. Refuse if it is a MEMBER of any role other than itself and `qr_web`.
3. Refuse if it is a MEMBER of the owner of schema `public`.
4. Keep the current table-owner and excess-privilege checks, for `session_user` as well as `current_user`.

Severity stays LOW: every case needs an operator mistake plus a second bug that runs SQL. The guard has now been extended case by
case in three rounds; an allowlist ends that.

### A-2 Default privileges on a fresh database
Reproduced. The table half of SEC's table cannot ship as shown: `migrations.test.ts` ("E1 / L-8") requires every migration table
to be named in the PUBLIC and the anon/authenticated revokes of `roles.sql`. Functions and **views** have no such test. A view
is worse than SEC's example, because it runs with its owner's rights and skips RLS. With a probe migration 0002
(`CREATE VIEW report_overview AS SELECT id, recipient_key, status FROM report_requests`) and Supabase-style default grants:

| Path | `anon` reading the view |
| --- | --- |
| fresh (0001 + 0002, then `roles.sql`) | 1 row returned |
| the same database after a second `db:migrate` | 1 row returned (it does not heal) |
| incremental | 42501 denied |
| fresh, default privileges revoked first (SEC's fix) | 42501 denied |

Nothing is exposed today, so LOW holds. SEC's fix works. The int test should use a view and a function, not only a table.

### A-3 "Up to 7 days" is 8
Confirmed from the code: confirm is allowed until 24 h after creation and sets `expires_at = now + 7 days`. The builder followed the
round-2 verdict (F-3 dictated "up to 7 days"), so this is an error in the ruling. **Reject SEC's alternative fix**
(`created_at + 7 days`): the sweep would delete a late-confirmed row after 6 days, while ADR 0003 §2 (D-1) and the `/privacy` table
promise 7 days after confirmation. Change the copy to "up to 8 days" in the EN/DE email, the EN/DE notice and the `/privacy`
paragraph, and bump `CONSENT_TEXT_VERSION`. G-4 still owns the 14-day log copy of the code.

### A-4 Migration lint
All 11 proofs reproduce, but no migration contains such SQL, and most forms would stand out in review. The realistic one is
`ADD COLUMN email_address`. Do not extend the regexes again; check the migrated database in the int suite, as TE prefers.
TE's rule as written ("every relation in `public`" has RLS and `expires_at`) **fails on the current schema**:
`schema_migrations` has neither. It needs one named exception. The catalog check should also refuse views without
`security_invoker` (A-2). Correct the header comment that says a spelling "can never hide a table".

### A-5 ML-DSA key signed by a classical CA
Real but synthetic: no publicly trusted ML-DSA certificate exists, and an untrusted chain grades F. INFO, as RED rated it. Problems with
the proposed fix:
- It reads only the leaf's signature. An ML-DSA leaf signed by an ML-DSA intermediate that chains to an RSA root would
  still show no caveat. The worker does not report the rest of the chain.
- RED's wording "also ML-DSA" must not become a string comparison with `ML-DSA`: the signature values are `ML-DSA-44/65/87`.

Simpler and correct for both cases: never drop the line. For an ML-DSA key show, for example, "Certificate key: ML-DSA; issuer
chain not assessed". That needs no new field. If a field is added, derive it on read: snapshots store the full
`TlsCheckResponse`, so no migration is needed.

### A-6 Unknown certificate key on `/check`
The worker cannot currently produce this result. Go's TLS client rejects any leaf key that is not RSA, ECDSA, Ed25519 or ML-DSA
(`crypto/tls/handshake_client.go:1223-1233`), even with `InsecureSkipVerify` and before `VerifyConnection`. My probe got "unsupported type
of public key", `VerifyConnection called=false`, on TLS 1.2 and 1.3. Such a server fails the handshake instead of getting an A.
RED's impact is also wrong that the page shows no such warning: `scopeNoteFor` prints "The grade does not mean the certificate is
quantum-safe" for every observed result, as TE notes.

Both proofs assert on `gradeTls` output, while both proposed fixes change only `check-result.tsx`, so **the proofs would still fail after the fix**.
Do not add a finding to `gradeTls` to satisfy them; that changes module 1 grading output. If fixed, use a component test.

### A-7 Landing page FAQ
Confirmed. INFO: the sentence is conditional, no data is affected, and the result page shows neither action. The page is already
dynamic (`layout.tsx` awaits `connection()`), so TE's "make the page dynamic" step is unnecessary. The two features have separate
flags, so the sentence needs two parts.

### A-8 Contact subdomains
Same defect in all three. Match `.example.com` with the leading dot, so that a real domain such as `myexample.com` is not refused.
`.alt` is optional. RED's "send a test message" launch step is the only check that proves delivery; add it.

### A-9 Global function revoke
Agree. SEC's documented undo (`GRANT EXECUTE ... TO PUBLIC`) is reversed by the next `npm run db:migrate`, because `roles.sql` is
re-applied on every run. Document explicit per-function grants in the migration instead.

### A-10 Other privileges
A column-level REFERENCES grant gives no data access, and write access to `schema_migrations` needs an explicit grant that no file in the repository makes. Not
worth more guard code.

## Part B: new findings

### [LOW] A superuser login with a default role passes the guard on PostgreSQL 17.11; the red-team control is wrong there
- ID: DA-checker-ui-r3-1
- Severity: LOW (merge with A-1)
- Location: `apps/web/src/server/db/role-guard.ts` (`current_user`); `round-3/red-team-poc/int/redteam-r3.int.test.ts` (RT3-5/6 controls)
- Evidence: on the CI image 17.11, after `ALTER ROLE p2 SET role = 'qr_web'` on a SUPERUSER login, a new connection has
  `current_user = qr_web`, `session_user = p2`, and the guard returns `{ safe: true }`. `SET ROLE NONE` then gives `is_superuser = on`.
  RED lists this case as "refused" and TE could not test the operator route; both used local 17.1, which does not apply the setting at login.
- Impact: TE-r3-1 (b) is confirmed through a normal connection, and local test results for this case do not predict CI or production. Needs
  operator misconfiguration plus a second bug that runs SQL.
- Reproduce: run those statements on `postgres:17.11-alpine`, connect as the role, call `checkSessionRole()`.
- Fix: evaluate `session_user` (A-1). Add the case to `app-roles.int.test.ts`; on 17.1 it passes without the fix, so confirm that it
  fails first on 17.11. State the minimum local PostgreSQL version in the README.
- Confidence: high

### [LOW] The public `/privacy` page does not name the controller, and no gate covers that for the free checker
- ID: DA-checker-ui-r3-2
- Severity: LOW
- Location: `apps/web/src/app/privacy/page.tsx`; `docs/adr/0003-checker-ui.md` §6, §7 and Consequences
- Evidence: the page refers to "the operator" and shows only an email address. It has no company name or address, no legal basis for the
  free check itself, and no mention of the right to complain to a supervisory authority. It still says "Draft: this notice is pending legal review".
  Legal review is a listed precondition for enabling share links (G-10) and, in prose, for mail. For a deployment with both disabled,
  the only statement is one line under Consequences ("required before launch").
- Impact: the free checker can go live with the production defaults. It processes client IP addresses (as keyed hashes), so Art. 13 GDPR information
  is likely required from the first visitor. A compliance product with an incomplete notice also loses credibility with a CISO.
- Reproduce: open `/privacy` with production defaults.
- Fix: do not let a builder write legal text. Add a gate "before the first public deployment: controller identity and legal review of
  `/privacy`" to ADR 0003 and `docs/decisions/checker-ui.md`, owned by the human. It need not block the merge.
- Confidence: high on the page content, medium on the legal assessment (not legal advice)

## Suggested outcome

No finding blocks on severity. Worth fixing now: A-1 with DA-checker-ui-r3-1, A-2, A-3, and the small items A-4, A-7, A-8, A-9.
Record DA-checker-ui-r3-2 as a human-owned gate. A-5 can be a gate, since every affected surface is off in production.
Close A-6 as not reachable and A-10 as accepted. `F-0` to `F-12` were not re-audited one by one here; TE's mutation results cover most.
