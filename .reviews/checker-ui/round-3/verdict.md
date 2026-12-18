# Verdict: checker-ui, round 3 (judge, 2026-12-18)

Branch `feat/checker-ui`, uncommitted working tree. Inputs: the four round-3 reports and their proofs, the round-3 build log, the
round-2 verdict, the plan (§8 and change requests 12-13), ADR 0003, `docs/decisions/checker-ui.md`, and the code.

## Decision: SHIP

All three conditions hold for the tree as reviewed:
1. Open accepted CRITICAL 0, HIGH 0, MEDIUM 0. No reviewer raised one.
2. Every Definition of Done gate passes, run by the judge with all four review files present.
3. Every acceptance criterion in plan §8 has a passing test or gate.

**What SHIP covers:** merging this tree. It is not approval to deploy publicly, enable `SHARE_LINKS`, or enable mail. Those
have their own gates (G-1 to G-12 and the tls-checker pre-launch items).

**Seven accepted fixes remain open: J-1 to J-3 are LOW, J-4 to J-7 are INFO.** None blocks SHIP; each has a deadline. Doing them in one
follow-up commit before the merge is recommended. This verdict does not cover later changes: that commit needs its proving
tests, a full `npm run dod`, and a security-auditor check of the role-guard and SQL changes.

## Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** (recorded from the command itself) |
| 1 | lint, typecheck | pass |
| 1 | `npm test` | web 43 files / 614 tests (98.52 / 95.23 / 96.75 / 98.94); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int` | 8 files / 62 tests (98 / 93.93 / 93.75 / 100) |
| 1 | `npm run e2e` | 27 passed |
| 2 | Go race tests | cached in `go:test`, then uncached (`-race -count=1`) in `dod:committable`: all packages ok. Coverage 98.2%; vet, e2e-seam check and OpenSSL cross-check ok |
| 3 | `npm audit`, `govulncheck` | 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 445 files, 0 findings |
| 4 | `semgrep --config p/owasp-top-ten --config p/secrets --error` (untracked included; dependencies, build output, `.reviews` excluded) | exit 0, 0 findings |
| secrets | gitleaks history; `dod:committable` | no leaks; OK for 506 committable files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR 0003, CHANGELOG | updated; small inaccuracies are in J-2, J-3 and J-7 |

`dod:committable` was run again after this file and the decision record were written; the result is in the judge's hand-off report.

### Proofs re-run

| Suite | Result |
| --- | --- |
| TE round-3 unit / int (PG 17.1) | 16 failed, 25 passed / 3 failed, 1 passed. As reported |
| RED round-3 int / web | 8 failed, 8 passed / 11 failed, 176 passed. As reported |
| RED live (three `next start` servers) | 0 round-3 attacks worked. Round-2 suite: L14 and L8 worked, both already under G-3 |
| Judge, PG 17.11 (CI image, throwaway container) | default privileges, role guard, change request 12: see rulings |
| Judge, Go 1.27.5, TLS 1.2 and 1.3 | a leaf with an unknown key algorithm is refused; `VerifyConnection` is not called |
| Judge, real store, confirm at 23 h 59 min | row kept 191.98 h after creation |

## Rulings (one row per root cause)

| ID | Merged | Severity | Ruling | Reason |
| --- | --- | --- | --- | --- |
| J-1 role guard | TE-r3-1, SEC-r3-2, RED-r3-1, RED-r3-2 (server roles), DA-r3-1 | LOW | **ACCEPTED**, not blocking | Reproduced on 17.11: the guard returned safe for 7 unsafe logins. Needs an operator mistake plus a second bug that runs SQL; none was found. |
| J-2 privilege order on a fresh database | SEC-r3-1, DA A-2 | LOW | **ACCEPTED**, not blocking | Reproduced: with a probe migration 0002, `anon` could read a view and delete from a table, and execute a function; a second `db:migrate` did not heal it. Nothing is exposed today: only 0001 exists and its tables are revoked by name. |
| J-3 retention copy | SEC-r3-3, DA A-3 | LOW | **ACCEPTED**, not blocking | Measured 191.98 h. "Up to 7 days" is false. The text came from the round-2 verdict (F-3), so this is the judge's error. |
| J-4 migration lint | TE-r3-2 | INFO (from LOW) | **ACCEPTED**, not blocking | All 11 proofs reproduce, but no migration contains such SQL. Fix with a catalog check, not more regexes. |
| J-5 landing FAQ | TE-r3-4 | INFO (from LOW) | **ACCEPTED**, not blocking | Confirmed. Conditional wording and no data effect, but it names two features production does not offer. |
| J-6 contact subdomains | TE-r3-3, SEC-r3-5, RED-r3-3 | INFO | **ACCEPTED**, not blocking | Confirmed. The round-2 wording ("is example.com") was too narrow. |
| J-7 global revoke, documentation | SEC-r3-4, DA A-9 | INFO | **ACCEPTED** (docs), not blocking | Confirmed: `qr_web` cannot execute later extension functions or functions in other schemas. It fails closed. |
| Plan change request 12 | | n/a | **CONFIRMED** | On 17.11 the per-schema form left `qr_web` able to execute a later function; the global form did not. The round-2 instruction was wrong and the builder's deviation is right. |
| ML-DSA key, classical signature | TE-r3-5, RED-r3-4 | INFO (TE said LOW) | **DEFERRED** to new gate **G-12** | Reproduced with synthetic input. The affected surfaces (OG, `/g`, PDF) are all off in production. `/check` shows the signature algorithm and the scope note. |
| Missing controller and legal basis on `/privacy` | DA-r3-2 | LOW | **DEFERRED** to new gate **G-11**, owned by the user | Confirmed on the page. Legal text must not be invented by a builder or a judge. |
| Unknown certificate key on `/check` | TE-r3-6, RED-r3-5 | INFO | **REJECTED** | Not reachable: Go's client refuses such a leaf before any observation exists. The page would still show "Certificate key: unknown" and the scope note. "Page" in F-9 meant `/g`. Both proofs assert on `gradeTls`, whose grading output must not change for this. |
| Column REFERENCES; writes to `schema_migrations` | RED-r3-2 (rest) | INFO | **REJECTED** as a required fix | The behaviour is real. REFERENCES on a column gives no data access; the other needs an explicit grant that nothing in the repository makes. |
| L8, L14, RT-3, RT-5, RT2-2, RT2-3 | earlier rounds | LOW / INFO | unchanged | Reproduce as already ruled (accepted residual, G-2, G-3, G-8). |

No HIGH or CRITICAL finding existed, so none was rejected.

## Disputes

- **Role-guard fix.** SEC/RED: check every role the login is a member of for superuser, BYPASSRLS and excess privileges. DA: use a membership allowlist on `session_user`. **Ruling: DA.** The SEC/RED rule still passes server-program membership, the database owner and a superuser with a default role. The judge's prototype of DA's rule refused all 7 and kept both harmless logins.
- **TE's `session_user <> current_user` rule.** TE: refuse on any difference. DA: that also refuses a harmless `ALTER ROLE ... SET role`. **Ruling: DA.** Confirmed on 17.11.
- **RED's "superuser with default role is refused" control.** RED: held. DA: false on 17.11. **Ruling: DA.** On 17.11 `current_user` was `qr_web` and the guard said safe; local 17.1 behaves differently.
- **7 or 8 days.** SEC: change the copy, or expire at `created_at + 7 days`. DA: the second option breaks "7 days after confirmation". **Ruling: change the copy only.**
- **Migration lint severity.** TE: LOW, Scanner migrations will rely on it. DA: INFO, nothing violates it. **Ruling: INFO**, but due before migration 0002.
- **ML-DSA severity.** TE: LOW, a false quantum-safe signal. RED/DA: INFO, synthetic only. **Ruling: INFO**, and gated because the product rule on false signals still applies before those surfaces go live.
- **DA-r3-2 compared with the round-2 MEDIUM on launch gating.** Round 2 fixed an undeliverable contact and a share gate that existed only in prose. Here the contact is real, the page says it is a draft pending legal review, and ADR 0003 already requires that review before launch. What is missing is an explicit gate and its content. **Ruling: LOW, deferred to G-11.**

## Accepted fixes: instructions

Write each proving test first and see it fail. Delete the matching `tests/adversarial/round-3` proof once it is moved or replaced.

### J-1 Role guard (LOW). Due before the first production deployment
In `role-guard.ts`, evaluate `session_user`:
1. Refuse if any role it is a MEMBER of, itself and `qr_web` included, has `rolsuper` or `rolbypassrls`.
2. Refuse if it is a MEMBER of the owner of schema `public` (new reason `schema_owner`).
3. Refuse if it is a MEMBER of any role other than itself and `qr_web` (new reason `extra_membership`).
4. Keep the table-owner and excess-privilege checks, for both `session_user` and `current_user`.

Judge the new reasons after the existing ones, so current reason assertions stay valid.
- Tests in `app-roles.int.test.ts`, each with a real login: NOINHERIT `qr_maintenance`; NOINHERIT BYPASSRLS role; NOINHERIT superuser role;
  `pg_execute_server_program`; database owner; direct owner of `public`; superuser with default role `qr_web`; `qr_web` itself given BYPASSRLS
  (restore it in `finally`; roles are cluster-wide). Controls that stay safe: plain member; plain member with default role `qr_web`.
- The default-role case must be seen failing on 17.11, or simulated with an explicit `SET ROLE` as TE does, because 17.1 hides it.
- The existing test "qr_web is safe" runs through a superuser session with `SET ROLE`. Change it to a real login; do not weaken the guard.
- Update ADR 0003 §1 and the README, and state 17.11 as the local PostgreSQL version that matches CI.

### J-2 Default privileges before migrations (LOW). Due before migration 0002 merges
Move the `ALTER DEFAULT PRIVILEGES` statements (guarded per-schema ones and the global function one) to `db/default-privileges.sql`. `migrate()`
applies it inside the same transaction, after the lock and before `schema_migrations` and any migration. Grants, revokes by name and
policies stay in `roles.sql`.
- Test in `roles.int.test.ts`: on a fresh database with Supabase-style default grants, run the real 0001 plus a temporary 0002 in **one** `migrate()`
  call. The 0002 creates a table, a view and a function. `anon` and `authenticated` get nothing on any of them; `qr_web` cannot execute the function.
- Move the matching string assertion in `migrations.test.ts`. Correct the ADR and README sentences about later objects.

### J-3 Retention copy (LOW). Due before the first public deployment (`/privacy`), and before mail is enabled (the rest)
Say "up to 8 days" / "bis zu 8 Tage" in the EN/DE email, the EN/DE notice and the `/privacy` paragraph. Bump `CONSENT_TEXT_VERSION`. Keep the
retention table and `RETENTION` unchanged.
- Test: derive the maximum from `RETENTION.confirmLinkValidMs + RETENTION.confirmedRequestMs` and compare it with all five texts.

### J-4 Catalog check (INFO). Due before migration 0002 merges
Add an int test that inspects the migrated database, in all non-system schemas, ignoring extension-owned objects:
- tables: RLS on and `expires_at timestamptz NOT NULL`, with `schema_migrations` as the only named exception;
- no foreign tables or materialized views; views need `security_invoker`;
- no column name matching the M-1(e) pattern, case-insensitively;
- every `prosecdef` function has `search_path` in `proconfig`.

The judge's prototype returned nothing on the current schema, caught all 11 TE cases and a plain view, and passed three controls (an invoker view, a pinned
function, an extension). Run those cases in rolled-back transactions as the tests. Keep the text lint for `-- retention:` headers, do not extend
its regexes, and correct its header comment ("can never hide a table").

### J-5 Landing FAQ (INFO). Due before the first public deployment
Build the answer from two independent parts, one per flag (`SHARE_LINKS`, `MAIL_TRANSPORT`). With both off it says only that results are kept 24 hours.
- Test: all four combinations, plus an e2e assertion on the production-defaults server.

### J-6 Contact domain (INFO). Due before the first public deployment
Also refuse domains ending in `.example.com`, `.example.net`, `.example.org`, and the `.alt` TLD. Match with the leading dot.
- Test: the two TE and three RED cases refused; `privacy@myexample.com` accepted.

### J-7 Documentation (INFO). Due with J-2
State in the ADR and README that the global revoke covers every schema and extension for the role that ran it, and that later functions need an explicit
`GRANT EXECUTE` in their migration. Do not document `GRANT ... TO PUBLIC` as the undo: the next `db:migrate` reverses it. Note that behaviour on
Supabase is unverified and must be checked once in staging. Add G-11 and G-12 to ADR 0003 and refresh its status line, which still says round 2.

## Gates added

| Gate | Owner | Condition |
| --- | --- | --- |
| G-11 | **user** | Before the first public deployment, including the free checker alone: `/privacy` names the controller and its contact details, states the legal basis for the free check and covers data-subject rights including complaint to a supervisory authority, and has had legal review. Send a test message to `PRIVACY_CONTACT_EMAIL` and confirm that it arrives. |
| G-12 | builder | Before `SHARE_LINKS=enabled` or mail in production: an ML-DSA leaf key no longer removes the certificate line from the OG image, `/g` or PDF. Show the key and say that the issuer chain was not assessed (EN/DE), unless the whole chain is reported. Test: ML-DSA key with a classical signature, and with an ML-DSA signature. |

## Acceptance criteria (plan §8)

| Criterion | Evidence |
| --- | --- |
| `npm run dod` passes; server logic at least 90% | exit 0; coverage above |
| `expires_at`, retention header, sweep per table | lint and `sweep.int.test.ts` pass; J-4 hardens it for later migrations |
| Token size, CSPRNG, hash only | pass |
| Fixed-text email; silent recipient cap | pass; one retention figure in the text is wrong (J-3) |
| CRLF / non-ASCII 400, empty outbox | e2e passes |
| GET never confirms; fragment token; POST with Origin | e2e passes |
| No active PDF content; no network calls | pass |
| URLs only from `APP_ORIGIN`; no redirects | pass |
| No raw HTML; no PII in logs; outbox refused in production | pass; live run logged 0 addresses or tokens |
| No marketing consent; no stored address | int and e2e pass |
| RLS, `anon` denied, parameterised SQL | int passes for every existing table; J-2 covers later objects |
| One e2e per flow; D-7, D-18, D-24, D-25, D-31 | 27 e2e pass |
| ADR, README, `/privacy`, CHANGELOG updated | done; corrections in J-2, J-3, J-7 |
