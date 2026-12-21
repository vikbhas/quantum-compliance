# Security audit: checker-ui, documentation follow-up to G-14 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `c430171`. Server and `psql`: PostgreSQL 17.11 (CI image by digest, own container, data in memory, removed). Every role had its own login (trust authentication);
`db:migrate` was the real command. The hostile login `h` planted 1,352 operators each in `template1` and `postgres`. They log each call and make `h` a superuser if a superuser runs them.

**Count: 0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW, 3 INFO. None blocks this commit. p4-1 to p4-4 are closed.**

## Findings

### [INFO] Rights that the old owner gave to other logins survive the retirement, and the README does not say so
- ID: SEC-checker-ui-p5-1
- Severity: INFO
- Location: README.md:327-330, "Changing the migration owner", step 4
- Evidence: two ways, both after `NOLOGIN` and `pg_terminate_backend`:

  | Before the retirement | Afterwards |
  | --- | --- |
  | `mig_old` was granted to the login `friend`, which had a session open under its own name | session not ended; `GRANT qr_maintenance TO friend WITH SET TRUE; SET ROLE qr_maintenance; DELETE FROM public.check_snapshots`: `DELETE 1`, 0 rows left |
  | The open session of `mig_old` ran, after `NOLOGIN`: `CREATE ROLE spare LOGIN; GRANT qr_maintenance TO spare` | `spare` logged in and read the table |

- Impact: someone who retires the login because it is no longer trusted can believe that its access has ended. Nobody gains a right that the old owner could not already give. Step 1 allows the
  procedure only if the owner of the database and of schema `public` is trusted, so a normal change of owner is not affected; the grant to the app login must even stay.
- Reproduce: as in the evidence.
- Fix: add to step 4: "Rights that the old role gave to other logins stay. List them, and revoke those that you do not know:
  `SELECT roleid::regrole, member::regrole, grantor::regrole FROM pg_auth_members WHERE roleid IN ('qr_web'::regrole, 'qr_maintenance'::regrole, '<old>'::regrole);`". The query ran on 17.11 after the pin.
- Confidence: high
- Harmed, misled or polish: mildly misled, only if the old login is not trusted. **Block: no.**
- **The builder's note is true, but its reference is not enough.** It is only in the build log, which says that an untrusted owner "stays in G-13 (e)". G-13 (e) (ADR 0003 §9) covers objects in `public`
  and an owner who swaps the schema, not membership in the data roles. If the README is not changed, the judge should record this item somewhere.

### [INFO] The query that ends the sessions can match nothing without a warning
- ID: SEC-checker-ui-p5-2
- Severity: INFO
- Location: README.md:329, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '<old>';`
- Evidence: role `mig_old`, two sessions open:

  | Input | Result |
  | --- | --- |
  | `ALTER ROLE MIG_OLD NOLOGIN;` | `ALTER ROLE` (SQL folds the name to lower case) |
  | the query with `'MIG_OLD'`, or with `'"mig_old"'` | 0 rows, no error, both sessions still open |
  | the query with `"mig_old"` in double quotes only | error |
  | the query with `'mig_old'` | `t`, `t`; both sessions ended |
  | A connection in progress: it waited for a lock on the database entry, which I held as superuser | not in `pg_stat_activity`, 0 rows; it then connected, although `NOLOGIN` was set. A second run of the query ended it |

- Impact: an open session of the old login can stay. The last row needs an unusual lock at that moment; the spelling mistake is more likely.
- Reproduce: as in the evidence.
- Fix: "Write the name exactly as `\du` shows it, and run the query again until it returns no rows." To be sure of the spelling: `SELECT rolcanlogin FROM pg_roles WHERE rolname = '<old>';` must return one row with `f`.
- Confidence: high
- Harmed, misled or polish: polish; the reader who copies the exact name is safe. **Block: no.**

### [INFO] The timeout advice does not say what to do if the lock never ends
- ID: SEC-checker-ui-p5-3
- Severity: INFO
- Location: README.md:272, "A timeout usually means that another session, such as a backup, holds a lock"
- Evidence: `h`, with no rights except the default CONNECT, ran `SELECT pg_advisory_lock(727001);`. `db:migrate`: `failed`; server log: `canceling statement due to statement timeout`, in
  `SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)`. It logged `ok` after that session ended.
- Impact: any login that can connect can block `db:migrate` for as long as it wants, and the text only says to wait. No data or rights are lost. **The advice does not hide an attack**, because the run after the lock ends still stops:

  | Hostile session | First run | Run after the lock ended |
  | --- | --- | --- |
  | table `check_snapshots` created, not committed, then committed | `failed`, timeout | `failed`, server log "already exists": the README says stop |
  | table `schema_migrations`, the same | `failed`, timeout | `refused`, `schema_migrations_foreign_owner` |

- Reproduce: as in the evidence.
- Fix: "If it does not end, look for the session with `pg_blocking_pids`; if you do not know its login, stop." (Not tested by me.)
- Confidence: high
- Harmed, misled or polish: polish. **Block: no.**

## 1. Scope

Only CHANGELOG, README, ADR 0003, the plan, `dod-docs.test.ts` and this directory changed. No application code, SQL, worker or CI file.

## 2. Status of p4-1 to p4-4

| ID | Status | Evidence on 17.11 |
| --- | --- | --- |
| p4-1 | **CLOSED** | Control without the pin: `ALTER ROLE mi`, `ALTER DATABASE ap`, and `ALTER ROLE A` with `PGOPTIONS`, each + Tab: `h` superuser. Documented order, for login, login in database, database, all logins: `role_switched`, then 0 planted calls with Tab at one or two places, then `ok`. `PGOPTIONS` removed: `ok` |
| p4-2 | **CLOSED** | Complete steps 1 to 4. After `NOLOGIN` alone, the open session still deleted the row (`DELETE 1`), so the builder's change was needed. The query then ended both sessions. New owner: `ok` |
| p4-3 | **CLOSED** | Lock like that of a backup: `failed`, timeout; `ok` afterwards. Hostile sessions: p5-3 |
| p4-4 | **CLOSED** | `ok` with all planted operators still in `public`; the query of step 4 listed 1,522 objects of `h` with 0 planted calls. "Apart from `schema_migrations`" is right: a planted view was refused (`schema_migrations_not_a_table`) |

## 3. The step that ends the old login

| Question | Result |
| --- | --- |
| Order | Right: `NOLOGIN` first, so that an ended client cannot connect again (`role "mig_old" is not permitted to log in`) |
| Open transaction | An uncommitted `DELETE` was rolled back |
| Can the old session undo `NOLOGIN`? | No: `permission denied to alter role` |
| Who else is disconnected? | Every session of that login, in every database of the server; no other login. "If nothing else uses it" and the warning about `postgres` cover this |
| What does the old role keep? | Other databases and objects that it owns, its memberships, ADMIN on both data roles. Without a login it cannot use them itself; others can: p5-1 |

## 4. Do the documents agree?

**Yes, and "G-14 closed" is true.** `verdict-pass4.md` says SHIP and closes the gate. The four references in ADR and plan match the verdicts: passes 1 to 3 said FIX-AND-REREVIEW, but each lists as closed the parts that ADR 0003
assigns to it. README, CHANGELOG, ADR and plan contain no "pending review" for G-14. Plan item 23 describes both differences correctly.
`docs/decisions/checker-ui.md` still says "With G-15" for p4-1 to p4-4. That is a deadline, not a false statement; the judge can add that they were closed earlier.

Closing G-14 does not allow the first production `db:migrate` by itself: JUDGE-g14-1 (CI) and the Supabase staging check remain, as `verdict-pass4.md` section 5 says.

## Tools

| Command | Result |
| --- | --- |
| `dod-docs.test.ts` | 51 passed |
| `npm run semgrep` | 332 rules, 466 files, 0 findings |
| gitleaks: history, changed files, this directory (before this file) | no leaks |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

Supabase (including `NOLOGIN` and `pg_terminate_backend` without a superuser) and poolers; a real upgrade from PostgreSQL 14 (simulated with grants); a real `pg_dump` (I used the same lock); an old owner of schema `public` that is not
the database owner; the replacement steps, which did not change; servers other than 17.11; the full `npm run dod`, `test:int` and e2e; CI. The builder's tests were not checked by removing the new text.
