# Decisions: checker-ui (judge rulings for human audit)

Source: `.reviews/checker-ui/round-1/verdict.md` (judge, 2026-12-17). CLAUDE.md DoD 5 requires that every finding
ruled a false positive, and every HIGH/CRITICAL finding that was not accepted at its original severity, is recorded
here with the reason. Round 1 had **no HIGH or CRITICAL finding** and **no finding rejected as a false positive**.
This file also records the scope decision, severity changes and deferrals, so a human can audit them.

## Scope decision: marketing consent and leads are removed from checker-ui

- Findings: SEC-checker-ui-1, RED-checker-ui-1 (MEDIUM, accepted). Closed by the removal: SEC-checker-ui-6,
  DA-checker-ui-3, DA-checker-ui-4, DA-checker-ui-5 (partly), DA-checker-ui-10, DA-checker-ui-11, RED-checker-ui-7.
- Ruling: remove the marketing checkbox, `email_leads`, the unsubscribe API and page from this feature. Do not
  fix them in place.
- Why:
  - Anyone can set `marketingConsent: true` for someone else's address. The confirmation email and the confirm page
    never mention marketing. The stored "DOI proof" therefore shows a PDF download, not consent by the mailbox owner
    (Art. 7(1) GDPR; BGH I ZR 164/09 requires that the confirmation relates to the consent). Reproduced (RT-4, live L2).
  - Plan §1 puts sending marketing email out of scope. Collecting consent now means storing addresses for
    12 months with no processing that uses them (Art. 5(1)(b)/(c)).
  - The current schema cannot keep earlier unsubscribe links working (one token hash per lead) or keep the consent
    history (the upsert overwrites it), and the withdrawal UI is English only.
- Conditions before marketing consent may return (follow-up feature `marketing-consent`):
  1. A separate fixed-text marketing DOI email, or a confirm step that shows the versioned marketing wording. The lead
     is created only by an explicit, unticked "subscribe" act by the mailbox owner (RED-1 fix (a)+(b)).
  2. Consent events are appended (version, consented_at, confirmed_at, text shown). They are never overwritten (DA-4).
  3. An unsubscribe token per email stays valid for the lead's life: a child token table or a stateless HMAC token (DA-3).
  4. Unsubscribe has its own rate-limit bucket with a high ceiling (RED-7).
  5. Withdrawal and consent UI are in the consent language (DA-10). The lead is never committed before the user receives a
     working response with the withdrawal link (DA-11).
  6. Lead retention, the purpose and the legal basis are in `/privacy` and ADR, with legal review.

## Severity changes (not rejections)

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| TE-checker-ui-1 | MEDIUM | LOW | A constant factor of 2 around a public boundary, not a bypass. Fixed anyway by policy P-RCPT. |
| TE-checker-ui-3 | MEDIUM | LOW | Needs the global ceiling or a transport failure, and neither can happen in a deployable config today. Fixed anyway (reorder). |
| SEC-checker-ui-2 (`+tag` half) | LOW | MEDIUM (merged with TE-2/RED-2) | Most providers deliver `+tag` to the base mailbox, so the stated per-recipient bound did not exist. |
| SEC-checker-ui-3 | LOW | MEDIUM (merged with TE-4) | pg's own deprecation warning tells operators to use `uselibpqcompat=true&sslmode=require`, which disables certificate checks and passed env.ts. The judge confirmed the warning text. |
| RED-checker-ui-3 | MEDIUM | LOW, deferred | No deployable config can send mail: env.ts allows only `MAIL_TRANSPORT=disabled` on an https production origin, and the handler returns 503 before any limiter. The control depends on the provider. Hard launch gate G-2. |
| RED-checker-ui-6 | LOW | INFO | The status-code oracle needs the global ceiling spent first, and the reorder in P-RCPT removes it. The timing half was measured on loopback only. |
| TE-checker-ui-6 | LOW | INFO, deferred | The gate is hidden in production. Launch gate G-6. |
| TE-checker-ui-7 | LOW | INFO, deferred | Throttling works, `noindex`/`no-store` are set, and the OG route returns 429/503. Only the page status code differs. Documented in ADR 0003. |

## Rejected fix proposals

- RED-checker-ui-3 fix (b) ("clients with no confirmed request get 503 once unconfirmed sends pass a threshold"):
  rejected. `clientKey()` rotates daily, so "has confirmed before" cannot be remembered without a stable client identifier,
  which ADR 0001 forbids.
- SEC-checker-ui-5 "consider `FORCE ROW LEVEL SECURITY`": rejected. The owner has no policy, so the owner-run Art. 17 runbook
  and any owner maintenance would delete 0 rows without any error. The runtime role check (fix L-5) is used instead.

## Recipient-cap policy P-RCPT (decided here, not per finding)

TE-2/RED-2/SEC-2a want a stricter key. RED-5/DA-2 need a looser cap for real owners. The policy does both: a canonical key
(lowercase, local part cut at the first `+`); a sliding 7-day window; at most 2 **unconfirmed** sends per key; a
confirmed request stops counting; a backstop of 6 sends in total per key per 7 days; the global ceiling is checked before any
recipient state; counters are committed only after a successful send.
Residual risk accepted (RED-checker-ui-5, LOW): a stranger who spends the 2 unconfirmed slots delays the owner's own
request. The owner received those 2 emails, and confirming either one frees a slot. The `sent` copy tells users to check an
earlier email. Revisit if support sees complaints once mail is live.

## Launch gates: preconditions for enabling `MAIL_TRANSPORT` in production (feature `email-provider`)

ADR 0003 must carry this list. The `email-provider` feature may not set any transport other than `disabled` in production until
each item is done, or a judge has ruled on it again.

| Gate | Source | Condition |
| --- | --- | --- |
| G-1 | TE-2/RED-2/SEC-2 (residual) | A per-recipient-**domain** cap, and a decision on provider-specific canonicalisation (Gmail dots, `-tag` delimiters). |
| G-2 | SEC-4/RED-3 | Aggregate daily report-request buckets per IPv6 /48 and IPv4 /24; an operator alert at 50% of the global ceiling; a decision on CAPTCHA or proof-of-work. |
| G-3 | RED-6 (timing half) | The capped and uncapped 202 paths do the same work (for example both enqueue a BullMQ job, and the job drops capped recipients). |
| G-4 | TE-11 | The logger uses an allowlist of keys before any provider, bounce or webhook logging is added. |
| G-5 | DA-7 (second half) | The retention sweep publishes a "last successful sweep" heartbeat that monitoring alerts on. |
| G-6 | TE-6 | `EmailSchema` accepts punycode TLDs that `HostSchema` accepts. |

## Other deferrals

- G-7 (DA-checker-ui-8, second half, LOW): add a coarser (/48) bucket for `/g/*` and OG views, or an edge rate limit. Deferred to
  the follow-up `edge-rate-limits`. Condition: it must be done before the public launch of share links. The in-process
  font load and PNG cache (fix L-3) are required in this feature.
- Per-client report bucket stays a UTC-day bucket (part of R1-WINDOW, LOW), because `clientKey()` rotates at the same boundary.
  Documented in ADR 0003. No follow-up is needed unless the client key changes.

## Round 2 (judge, 2026-12-17; source `.reviews/checker-ui/round-2/verdict.md`)

Round 2 had **no HIGH or CRITICAL finding**, so no HIGH/CRITICAL finding was rejected. Decision: FIX-AND-REREVIEW
(`dod:committable` fails, and DA-checker-ui-r2-1 MEDIUM is open).

### False positives (recorded for audit)

| Finding | Ruling | Reason |
| --- | --- | --- |
| gitleaks `generic-api-key` on `apps/web/test-fixtures/checker-ui/pdf-golden-a.en.txt:6` (value `X25519MLKEM768`), SEC-checker-ui-r2-5 | FALSE POSITIVE. The `.gitleaks.toml` allowlist entry `regexTarget = "secret"`, `regexes = ['''^X25519MLKEM768$''']` is accepted as is | `X25519MLKEM768` is the public IANA TLS supported-groups name for the hybrid ML-KEM key exchange, not a credential. The judge verified with gitleaks 8.30.1 on a scratch corpus: the bare value is suppressed, but a token on the same line, a secret that starts with `X25519MLKEM768`, and `SecP256r1MLKEM768` are still reported. Condition: one anchored exact value per entry; never a pattern such as `MLKEM`. A shape test is required (fix F-12). |
| gitleaks `generic-api-key` x3 on `.reviews/checker-ui/round-2/security-auditor.md:52,54,55` (JUDGE-r2-1) | FALSE POSITIVE in substance, but **not** allowlisted: the literals must be replaced (fix F-0) | They are synthetic strings the security auditor typed to test the allowlist. The `dod:committable` gate must pass on the committable tree, and allowlisting review artefacts would hide a real leak pasted into a future report. |

### Severity changes (not rejections)

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| TE-checker-ui-r2-4, SEC-checker-ui-r2-5a | INFO | LOW (merged with RED-checker-ui-r2-1) | The NOINHERIT owner membership (SET ROLE to the owner) defeats the guard's own stated purpose. Exploitation needs a second bug, so not MEDIUM. |
| TE-checker-ui-r2-3 | LOW | INFO | About 16 ms per render; unfurlers cache. Fixed anyway (F-8). |
| SEC-checker-ui-r2-3 | LOW | INFO | An INVOKER function called by `anon` reaches nothing; only a future SECURITY DEFINER function is dangerous. Fixed anyway (F-6). |

### Correction of a round-1 statement

Round-1 M-1(c) said the confirmation email sentence "we will not email you again" was "true again once leads are gone".
It was not: P-RCPT allows a second unconfirmed email, and M-1(e) made "we delete your address after 48 hours" false.
Accepted as SEC-checker-ui-r2-1 / DA-checker-ui-r2-3 (fix F-3).

### Share links: launch gate enforced in code (DA-checker-ui-r2-1, MEDIUM, accepted)

The round-1 condition on G-7 ("before the public launch of share links") was enforced in prose only, and the `/privacy`
contact was the undeliverable placeholder `privacy@quantumready.invalid`. Fix F-1: `SHARE_LINKS` (default `disabled` in
production) and a required, validated `PRIVACY_CONTACT_EMAIL`. Preconditions for `SHARE_LINKS=enabled` in production:

| Gate | Source | Condition |
| --- | --- | --- |
| G-7 | DA-checker-ui-8 (round 1) | A coarser (/48) bucket for `/g/*` and OG views, or an edge rate limit. |
| G-9 | DA-checker-ui-r2-2 (LOW, deferred here) | A durable per-host takedown opt-out (table with `-- retention:`), checked by share creation and by `/g` + OG lookups; runbook inserts the row. |
| G-10 | DA-checker-ui-r2-1 | Legal review of `/privacy` (the "Draft" banner is removed by that review, not by a builder). |

The judge did not waive G-7. Waiving it, or launching share links before G-7/G-9/G-10, is a product decision for the user.
If the user makes it, it is recorded here in the user's name with the reason.

### Mail launch gates: additions and amendments (preconditions for `MAIL_TRANSPORT` other than `disabled`)

| Gate | Source | Condition |
| --- | --- | --- |
| G-8 (new) | TE-checker-ui-r2-1, SEC-checker-ui-r2-2 (LOW); RED-checker-ui-r2-3, DA-checker-ui-r2-5 (INFO) | No DB transaction or pooled connection is held across network I/O to the provider (commit the row first or enqueue after commit; this reopens round-1 TE-3 "no orphan row" and ADR §3, decide both together). The transport has a hard timeout. `idle_in_transaction_session_timeout` is set for `qr_web`. A send counts as sent unless the provider definitively rejected it: ambiguous failures (timeout after accept) keep the reservation, and every delivered email has a row its link can confirm. A commit failure after a send must not leave an unfreeable slot. Startup check: Redis >= 7.0, single shard (TE-checker-ui-r2-8). The TE proof `tests/adversarial/round-2/report-store.int.test.ts` becomes the regression test. |
| G-1 (amended) | TE-checker-ui-r2-7 (INFO) | The canonicalisation decision also covers a local part that starts with `+`. |
| G-3 (amended) | RED-checker-ui-r2-2 (LOW) | Global-ceiling consumption must not depend on the recipient's cap state (ledger-contract test: global count after a capped request equals the count after a fresh one). Whether that unit means "emails" or "requests" is decided with the provider quota. |
| G-4 (amended) | SEC-checker-ui-r2-4 (INFO) | Before any `report_request_*` line is written in production: `/privacy` names the logged pseudonymous recipient code (14 days), or `checkId` is dropped from those lines. |

### Other

- SEC-checker-ui-r2-5 CODEOWNERS for `.gitleaks.toml`, `.semgrepignore`, `scripts/semgrep.sh`: DEFERRED to the repository owner
  (governance, not this feature).

## Round 3 (judge, 2026-12-18; source `.reviews/checker-ui/round-3/verdict.md`)

Decision: **SHIP** for merging the reviewed tree. No HIGH, CRITICAL or MEDIUM finding was raised, so none was rejected. SHIP does not approve a public
deployment, `SHARE_LINKS=enabled` or mail. Seven fixes were accepted as non-blocking (J-1 to J-7 in the verdict), each with a deadline.

### Rejected

| Finding | Ruling | Reason |
| --- | --- | --- |
| TE-checker-ui-r3-6, RED-checker-ui-r3-5 (INFO): `/check` has no "not determined" line for an unknown certificate key | REJECTED | Not reachable with the current worker. Go 1.27.5 refuses a leaf with an unknown key algorithm on TLS 1.2 and 1.3 before `VerifyConnection` runs (judge probe). Revisit if the worker's TLS stack or Go version starts to accept other key types. |
| RED-checker-ui-r3-2, part (INFO): column-level REFERENCES, and INSERT/UPDATE on `schema_migrations`, pass the role guard | REJECTED as a required fix | The behaviour is real. The first gives no data access. The second needs an explicit grant that nothing in the repository makes. |

### Rejected fix proposals

- SEC-checker-ui-r3-3, second option (expire confirmed requests at `created_at + 7 days`): breaks the documented "7 days after confirmation". The copy changes instead.
- SEC-checker-ui-r3-2 / RED-checker-ui-r3-1 fix (check each reachable role only for superuser, BYPASSRLS and excess privileges): still accepts server-program
  membership, the database owner and a superuser with a default role. A membership allowlist on `session_user` is used (J-1).
- SEC-checker-ui-r3-4 undo (`GRANT EXECUTE ... TO PUBLIC` as a default): the next `db:migrate` reverses it. Grant per function instead.

### Severity changes

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| TE-checker-ui-r3-2 | LOW | INFO | No migration contains SQL that the lint misses. Due before migration 0002. |
| TE-checker-ui-r3-4 | LOW | INFO | Conditional wording; no data effect. |
| TE-checker-ui-r3-5 | LOW | INFO | Synthetic input only; the affected surfaces are off in production. |

### Plan change request 12: confirmed

The global `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` is correct. The per-schema form in the round-2 verdict has no effect (checked on PostgreSQL 17.11).

### Correction of a round-2 statement

Fix F-3 told the builder to write "up to 7 days". The real maximum is 8 days: 24 h to confirm plus 7 days after confirmation (judge measured 191.98 h). Corrected by J-3.

### New gates

| Gate | Source | Owner | Condition |
| --- | --- | --- | --- |
| G-11 | DA-checker-ui-r3-2 (LOW, deferred) | user | Before the first public deployment, including the free checker alone: `/privacy` names the controller and its contact details, states the legal basis for the free check and covers data-subject rights including complaint to a supervisory authority, and has had legal review. A test message to `PRIVACY_CONTACT_EMAIL` arrives. No builder or judge writes this text. |
| G-12 | TE-checker-ui-r3-5, RED-checker-ui-r3-4 (INFO, deferred) | builder | Before `SHARE_LINKS=enabled` or any mail transport in production: an ML-DSA leaf key no longer removes the certificate line from the OG image, `/g` or PDF; the line says that the issuer chain was not assessed, unless the whole chain is reported. |

No waiver has been recorded for any gate.

## Round 3 follow-up (judge, 2026-12-18; source `.reviews/checker-ui/follow-up/verdict.md`)

Decision: **FIX-AND-REREVIEW**. J-1 to J-6 are closed. J-7 is open because of one false statement in the documentation. No HIGH, CRITICAL or MEDIUM finding
was raised, so none was rejected.

### Rejected

| Finding | Ruling | Reason |
| --- | --- | --- |
| SEC-checker-ui-fu-2, part (INFO): the role guard accepts ADMIN OPTION on `qr_web` (and CREATEDB) | REJECTED as a required fix | The behaviour is real, but it gives the login no data or privilege it does not already have. |
| SEC-checker-ui-fu-4, part (INFO): a table added to an extension with `ALTER EXTENSION ... ADD TABLE` is not checked | REJECTED | Needs a migration author who deliberately hides a table. The catalog check guards against mistakes; review guards against its author. |

### Deferred

| Gate | Source | Owner | Condition |
| --- | --- | --- | --- |
| G-13 | SEC-checker-ui-fu-4, SEC-checker-ui-fu-3 case 2 (INFO) | builder | Before migration 0002 merges: the catalog check also reports table or column privileges held by PUBLIC, `anon` or `authenticated`, policies that apply to them, and a SECURITY DEFINER `search_path` that contains `"$user"`. Decide whether the default-privilege revokes are also issued without `IN SCHEMA`. |

### Severity change

| ID | Original | Final | Reason |
| --- | --- | --- | --- |
| SEC-checker-ui-fu-2 (CREATE on schema `public`) | INFO | LOW, accepted | The report found no escalation. The judge reproduced one on 17.11: a planted `public.format(text, text)` is run by the next `db:migrate` as the migration owner, and the login got BYPASSRLS. Due with SEC-checker-ui-fu-1 (LOW, accepted) before the first production deployment. |

### Correction of a round-3 statement

J-7 told the builder to write that the global function revoke covers "every schema and extension for the role that ran it". This is wrong for a trusted extension
created by a non-superuser: its functions belong to the bootstrap superuser and stay executable by `PUBLIC` (reproduced with `pgcrypto`). The documents are
corrected under SEC-checker-ui-fu-3.

No waiver has been recorded for any gate.

## Round 3 follow-up, pass 2 (judge, 2026-12-18; source `.reviews/checker-ui/follow-up/verdict-pass2.md`)

Decision: **FIX-AND-REREVIEW**, for two documentation errors. J-7 / SEC-checker-ui-fu-3, fu-1 and fu-2 are closed. No HIGH, CRITICAL or MEDIUM finding was raised,
so none was rejected.

### Rulings

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-p2-5: the PostgreSQL 14 upgrade steps can break `db:migrate` and give no way to check the result | LOW | ACCEPTED | Before the follow-up commit |
| SEC-checker-ui-p2-6, README: the guard does not check every reachable role for excess table privileges | LOW | ACCEPTED | Before the follow-up commit |
| SEC-checker-ui-p2-1, p2-2, p2-3, p2-4: planted objects run as the migration owner or blind the role guard | LOW | ACCEPTED | G-14 |
| SEC-checker-ui-p2-6, code: rights of `qr_web` are not seen for a NOINHERIT login | INFO | ACCEPTED | G-14 |
| SEC-checker-ui-p2-7: a planted operator can mislead the catalog check | INFO | DEFERRED | G-13 |

p2-1 to p2-4 are LOW because each needs an operator mistake (CREATE for an untrusted login) and a login that runs hostile SQL. The judge reproduced them on 17.11.

### Rejected fix proposal

- SEC-checker-ui-p2-6 (judge privileges over every reachable role): changes the reason for a NOINHERIT `qr_maintenance` member from `extra_membership` to
  `excess_privilege` and fails an existing test. Only `qr_web` is added, if the login can reach it.

### Gates

| Gate | Source | Owner | Condition |
| --- | --- | --- | --- |
| G-14 (new) | SEC-checker-ui-p2-1 to p2-4, p2-6 | builder | Before the first production deployment: `migrate.ts` and `role-guard.ts` pin `search_path`; the lock call is qualified; `schema_migrations` must be an ordinary table owned by the migration owner; the guard refuses CREATE on the database and judges the rights of `qr_web`. |
| G-13 (extended) | SEC-checker-ui-p2-7, p2-2, p2-5 | builder | Before migration 0002 merges, also: `catalog-lint.ts` pins `search_path`; decide on a preflight in `migrate()` that refuses while an untrusted role can create objects in `public` or the database, or owns an object in `public`. Check the trusted roles on Supabase staging first. |

No waiver has been recorded for any gate.

## Round 3 follow-up, pass 3 (judge, 2026-12-18; source `.reviews/checker-ui/follow-up/verdict-pass3.md`)

Decision: **SHIP** for committing the follow-up. B-1 (SEC-checker-ui-p2-6, README) and B-2 (SEC-checker-ui-p2-5) are closed, and six further statements are
corrected. No HIGH, CRITICAL or MEDIUM finding is open or was rejected. SHIP does not approve a public or production deployment, share links or mail.

### Rulings on two code comments

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| JUDGE-checker-ui-p3-1: the `ownsPublicSchema` comment in `role-guard.ts` says "e.g. the database owner" without the condition | INFO | ACCEPTED, not blocking. True where `pg_database_owner` owns `public` (default since PostgreSQL 15). Otherwise the database owner is refused as `extra_membership` | With the G-14 commit |
| JUDGE-checker-ui-p3-2: the comment in `checker-ui/deps.ts` says that after a refusal "every request answers 503 busy; one log line" | INFO | ACCEPTED, not blocking. False: `/g/{token}` answers 200, and one process logged two lines. README and ADR 0003 are correct | With the G-14 commit |

Neither changes behaviour or weakens a check. DoD 6 covers README, ADR and CHANGELOG; these are comments in application code, which this pass was not allowed to change.

G-1 to G-14 stay open with the conditions recorded above and in ADR 0003. No waiver has been recorded for any gate.

## Gate G-14, pass 1 (judge, 2026-12-21; source `.reviews/checker-ui/g-14/verdict.md`)

Decision: **FIX-AND-REREVIEW**, for documentation only (g14-4). SEC-checker-ui-p2-1 to p2-4, p2-6 and JUDGE-checker-ui-p3-1 and p3-2 are closed. No HIGH, CRITICAL or MEDIUM
finding was raised, so none was rejected. The judge reproduced all six audit findings on PostgreSQL 17.11.

### Rulings

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-g14-1: a database owner uses `ALTER DATABASE ... SET role` to pass the ownership check | LOW | ACCEPTED | G-14, before the first production `db:migrate` |
| SEC-checker-ui-g14-2: a trigger that another login put on the migration owner's own `schema_migrations` runs | LOW | ACCEPTED | G-13, before migration 0002 merges |
| SEC-checker-ui-g14-3: the guard accepts a login that can write `schema_migrations` and suppress a migration | LOW | ACCEPTED | G-13, before migration 0002 merges |
| SEC-checker-ui-g14-4: ADR and CHANGELOG state a false rule on the migration owner; unsafe order of the recovery steps | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-g14-5: the app and the retention sweep search a schema named like their login first | LOW | ACCEPTED | G-15 |
| SEC-checker-ui-g14-6: the owner of `public` can swap `schema_migrations` between check and use | INFO | DEFERRED | G-13 (e) |
| JUDGE-g14-1: the CI e2e and Semgrep jobs fail on `main`, for reasons older than this change | LOW | ACCEPTED. The user chose not to fix it now | Before the first production deployment |

Confirmed: `db:migrate` refuses a changed migration owner, superusers included, and logs a constant refusal reason (plan change request 19).

### Correction of a round-3 ruling

Round 3 rejected as a required fix that INSERT and UPDATE on `schema_migrations` pass the role guard (RED-checker-ui-r3-2, part). The new evidence in g14-3 (one common
`GRANT ... ON ALL TABLES`, and a later migration is silently skipped) replaces that ruling. The other part, column-level REFERENCES, stays rejected.

### Rejected fix proposals

- g14-2, `pg_class.relhastriggers`: stays true after `DROP TRIGGER` until a VACUUM, so a repaired table is still refused. `pg_trigger` is used instead.
- g14-6, `LOCK TABLE` between two checks: does not stop the owner of `public` from renaming the schema (reproduced). The lock is still required for g14-2.
- g14-4, `REASSIGN OWNED` as the only way: fails for objects of the bootstrap superuser. The documents must also give the `ALTER TABLE ... OWNER TO` steps.

### Gates

| Gate | Owner | Condition |
| --- | --- | --- |
| G-14 (stays open) | builder | Before the first production `db:migrate`: g14-1, with its test. The original parts are closed. |
| G-13 (extended) | builder | Before migration 0002 merges, also: g14-2 with the lock; g14-3; the preflight decision covers an untrusted owner of schema `public` or of the database (g14-6). |
| G-15 (new) | builder | Before the web app or the maintenance worker first runs in production: the stores and the sweep qualify every table name with `public` (g14-5), with tests. |

No waiver has been recorded for any gate.

## Gate G-14, pass 2 (judge, 2026-12-21; source `.reviews/checker-ui/g-14/verdict-pass2.md`)

Decision: **FIX-AND-REREVIEW**. SEC-checker-ui-g14-1 and g14-4 are closed. g14-2 is closed at READ COMMITTED; the rest is p2b-2. No HIGH or CRITICAL finding was raised, so none was
rejected. The judge reproduced all five findings.

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-p2b-1: the README's repair step `\d` runs a planted operator as the superuser | MEDIUM | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p2b-2: at a higher default isolation level the second check misses a new trigger | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p2b-3: a foreign key to `schema_migrations` blocks `db:migrate`, and the documented repair fails | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p2b-4: repair steps fail with dependent objects and passed-on grants | INFO | ACCEPTED | With p2b-1 |
| SEC-checker-ui-p2b-5: README and CHANGELOG do not say what a schema swap leads to | INFO | ACCEPTED | With p2b-1 |

**Decision on recovery:** a refusal that the operator did not cause is not repaired by hand; the database is replaced. This supersedes the repair steps and `REASSIGN OWNED` that the pass-1 verdict
required. Reason: no list of commands can prove that such a database is clean, every reviewed repair had an unsafe or incomplete step, and the data expires after at most 30 days.
The builder's six deviations (plan change request 20) are accepted.

G-14 stays open for p2b-1 to p2b-3. G-13 and G-15 are unchanged, except that G-13 (f) now depends only on p2b-2. No waiver has been recorded for any gate.

## Gate G-14, pass 3 (judge, 2026-12-21; source `.reviews/checker-ui/g-14/verdict-pass3.md`)

Decision: **FIX-AND-REREVIEW**, for documentation only. SEC-checker-ui-p2b-1 to p2b-5 are closed. No HIGH, CRITICAL or MEDIUM finding was raised, so none was rejected. The judge reproduced
all six findings on PostgreSQL 17.11.

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-p3-1: `createdb` copies planted objects from `template1` into the new database | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p3-2: a planted table makes migration 0001 fail; the log says `failed` and no text says stop | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p3-3: the README does not undo every form of the operator's own default role | LOW | ACCEPTED | Before the G-14 commit |
| SEC-checker-ui-p3-4: after an owner change, an old owner who owns the database or `public` keeps its power | INFO | ACCEPTED | With p3-1; an untrusted owner stays in G-13 (e) |
| SEC-checker-ui-p3-5: the commands that delete data do not name their target | INFO | ACCEPTED | With p3-1 |
| SEC-checker-ui-p3-6: a connection ended by the server during a transaction is an unhandled error | INFO | ACCEPTED | The false sentence with p3-1; the code in G-15 |

The builder's two edits beyond the pass-3 patch are accepted.

**Correction of a pass-2 ruling:** pass 2 required a new audit only if the text differed from the judge's patch. The judge does not review their own text alone: pass 4 needs an independent audit in any case.

G-14 stays open for p3-1 to p3-3. G-15 also covers p3-6 (code). G-13 is unchanged. No waiver has been recorded for any gate.

## Gate G-14, pass 4 (judge, 2026-12-21; source `.reviews/checker-ui/g-14/verdict-pass4.md`)

Decision: **SHIP. Gate G-14 is closed.** SEC-checker-ui-p3-1 to p3-5 and the sentence of p3-6 are closed; the code of p3-6 stays in G-15. The builder's six corrections to the judge's patch are accepted.
No HIGH, CRITICAL or MEDIUM finding was raised, so none was rejected. The judge reproduced all four findings on PostgreSQL 17.11.

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-p4-1: the `role_switched` steps do not ask for the `search_path` pin; Tab can run a planted operator | LOW | ACCEPTED | **Closed** on 2026-12-21, see the next section (was: with G-15) |
| SEC-checker-ui-p4-2: a retired migration owner that created the data roles can give itself their rights | INFO | ACCEPTED | **Closed** on 2026-12-21, see the next section (was: with G-15) |
| SEC-checker-ui-p4-3: a lock timeout gives `failed`, and the text can lead to a needless replacement | INFO | ACCEPTED | **Closed** on 2026-12-21, see the next section (was: with G-15) |
| SEC-checker-ui-p4-4: the upgrade steps do not say that `ok` does not prove a clean database | INFO | ACCEPTED | **Closed** on 2026-12-21, see the next section (was: with G-15) |

"With G-15" means before the web app or the maintenance worker first runs in production. On a server that was upgraded from PostgreSQL 14 or earlier, or that other people's logins share, p4-1 is due before the first production `db:migrate`.
The exact text and test are in section 4 of the verdict; the security-auditor must check them when they are applied.

**Difference from the audit (p4-1):** the auditor recommends the fix before the first production `db:migrate` in every case. The judge does not require it, because the commands as written are safe, and on a new 17.11 server the
hostile login could not create objects in the other database. The README now has this line before those commands (p4-1 is closed).

Still required before the first production `db:migrate`: JUDGE-g14-1 (CI) and the Supabase staging check. G-13 and G-15 keep their conditions. No waiver has been recorded for any gate.

## Documentation follow-up to G-14 (judge, 2026-12-21; source `.reviews/checker-ui/g-14-docs/verdict.md`)

Decision: **SHIP**. SEC-checker-ui-p4-1 to p4-4 are closed. G-14 stays closed. No HIGH, CRITICAL or MEDIUM finding was raised, so none was rejected.

**Correction of two pass-4 texts of the judge:** `NOLOGIN` alone does not end sessions that are already open, and `db:migrate` does check a planted `schema_migrations`. The builder's wording is accepted for both.

| Finding | Severity | Ruling | Due |
| --- | --- | --- | --- |
| SEC-checker-ui-p5-1: after an owner change, rights that the old owner gave to other logins survive (role membership, table grants, policies) | LOW (auditor: INFO) | ACCEPTED | G-15; in any case before the migration owner of a production database is changed |
| SEC-checker-ui-p5-2: the query that ends the old sessions matches nothing if the name is misspelt, without a warning | INFO | ACCEPTED | The same |
| SEC-checker-ui-p5-3: no advice for a lock that does not end | INFO | ACCEPTED | G-15 |
| JUDGE-checker-ui-p5-4: an integration test fails if the server accepts connections more than 2 s late (1 of 32 runs) | LOW | ACCEPTED | G-15 |
| JUDGE-checker-ui-p5-5: 6 of 24 removed or changed statements are not noticed by the documentation tests | INFO | ACCEPTED | G-15 |

**Severity change (p5-1):** raised to LOW, because another login could still delete all rows after every documented step, and step 1 does not ask whether the old migration owner is trusted.

**Rejected fix proposals:**

- p5-1, a query on `pg_auth_members`: it does not show table grants and policies, so it would suggest that nothing is left (reproduced). Instead: if the old login is not trusted, replace the database.
- p5-3, `pg_blocking_pids`: shows the other session only during the 5 seconds in which `db:migrate` waits. Instead: list the sessions of the database.

**Gate G-15 (extended):** G-15 is closed only when p5-1 to p5-5 are done too; text and test are in section 5 of the verdict. The G-15 row in ADR 0003 does not list them yet; the builder adds them with the same change.
G-13 (e) does not cover p5-1. G-13 is unchanged.

**Until p5-1 is fixed:** if the old migration login is not trusted, do not change the owner; replace the database.

Still required before the first production `db:migrate`: JUDGE-g14-1 (CI) and the Supabase staging check. No waiver has been recorded for any gate.
