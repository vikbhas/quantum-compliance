# Security audit: checker-ui gate G-14, pass 4 (security-auditor, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Server: PostgreSQL 17.11 (CI image by digest, own container, data in memory, removed). Every role had its own login; `db:migrate` was the real command.
The hostile login `h` planted 6,625 operators in `template1` and in the database `postgres`. They log each call and make `h` a superuser if a superuser runs them.
Control: `createdb` without `-T template0`, then `\d` without the pin, made `h` superuser.

**Count: 0 CRITICAL, 0 HIGH, 0 MEDIUM, 1 LOW, 3 INFO. In my view none blocks the commit.** p4-1 should be fixed before the first production `db:migrate`; it is one sentence.

## Findings

### [LOW] The `role_switched` steps do not ask for the `search_path` pin
- ID: SEC-checker-ui-p4-1
- Severity: LOW
- Location: README.md:280, table row `role_switched` ("connected to **another** database", and `PGOPTIONS='-c role=none'`)
- Evidence: `h` had planted in the database `postgres`, where `PUBLIC` had CREATE. As the superuser in that database:

  | Input | Result |
  | --- | --- |
  | the README command, complete, no Tab | 0 planted calls |
  | `ALTER ROLE mi` + Tab | `h` is superuser |
  | `PGOPTIONS='-c role=none'`, then `ALTER ROLE A` + Tab | `h` is superuser |
  | `ALTER DATABASE ct` + Tab | `h` is superuser |
  | pin first, then Tab at eight places in the documented commands; also with `PGOPTIONS` | 0 planted calls |

- Impact: superuser rights for `h`. Preconditions: `h` could create in the other database (not the default on 17; likely in `postgres` on a server upgraded from 14, not tested on a real one), the operator had set a default role,
  and uses Tab. The README warns about Tab in the upgrade and `failed` sections, but not here, so a reader can take "another database" to be safe.
- Reproduce: `GRANT CREATE ON SCHEMA public TO PUBLIC` in `postgres`; as `h`, plant `public.~~(name, name)` and similar operators; as superuser, type `ALTER ROLE mi` and press Tab.
- Fix: in the row: "In `psql`, paste `SET search_path = pg_catalog, pg_temp;` first." Extend the p3-3 test in `dod-docs.test.ts`.
- Confidence: high
- Harmed, misled or polish: harmed, but only with Tab. **Block: no.** The commands as written are safe, unlike p3-1, where the written command itself caused the harm. The argument for blocking is
  consistency: the builder corrected the same gap in the `failed` section in this pass.

### [INFO] A retired migration owner can still give itself the data roles
- ID: SEC-checker-ui-p4-2
- Severity: INFO
- Location: README.md, "Changing the migration owner", step 4
- Evidence: the old owner had created `qr_web` and `qr_maintenance` (the documented CREATEROLE case), so PostgreSQL gave it ADMIN on both. After step 4 it had no CREATE. It then ran
  `GRANT qr_maintenance TO mig WITH SET TRUE; SET ROLE qr_maintenance; DELETE FROM public.check_snapshots`: `DELETE 1`, no rows left.
- Impact: whoever still has the old login can read and delete all rows. It had these rights before, so nothing is gained; the step only does not end them.
- Reproduce: as in the evidence, with roles that do not exist before the first run.
- Fix: step 4: if nothing else uses the old login, `ALTER ROLE <old> NOLOGIN;`.
- Confidence: high
- Harmed, misled or polish: mildly misled, because the step speaks only of `public`. **Block: no.**

### [INFO] A lock timeout gives `failed`, and the text offers only "replace" for an error that is not understood
- ID: SEC-checker-ui-p4-3
- Severity: INFO
- Location: README.md, "`db:migrate` fails"
- Evidence: another session held ACCESS SHARE on `check_snapshots`, as `pg_dump` does. `db:migrate` logged `failed`; server log: `canceling statement due to statement timeout`, in
  `DROP POLICY IF EXISTS qr_web_select ON check_snapshots`. A run after that session ended logged `ok`.
- Impact: an operator who does not understand this message is told to replace the database, and loses the data for no reason. The message does name its cause, and security is not affected.
- Reproduce: `BEGIN; LOCK TABLE public.check_snapshots IN ACCESS SHARE MODE; SELECT pg_sleep(8);` during `db:migrate`.
- Fix: "A timeout usually means that another session, such as a backup, holds a lock: run it again when that has ended."
- Confidence: high for the behaviour; low that someone would replace the database for it
- Harmed, misled or polish: possible needless data loss. **Block: no.**

### [INFO] The upgrade section does not say that `ok` does not prove a clean database
- ID: SEC-checker-ui-p4-4
- Severity: INFO
- Location: README.md, step 4 of the PostgreSQL 14 upgrade, and the bullet on `public` in the `search_path`
- Evidence: after all steps, `db:migrate` logged `ok` with all 6,625 planted operators still in `public`. The text says that such objects "are not checked", that "the revoke does not remove them", and
  that an unknown object means replacement. It never says that the log can still be `ok`; the build log does.
- Impact: only an operator who skips step 4 and trusts `ok` is misled. Someone who follows step 4 sees the objects: the query listed all of them, with 0 planted calls.
- Reproduce: run the section on a database copied from the planted `template1`, then `db:migrate`.
- Fix: in step 4: "`db:migrate` does not look for them and can still log `ok` (gate G-13)."
- Confidence: high
- Harmed, misled or polish: polish. **Block: no.**

## 1. Patch and scope

`CHANGELOG.md` equals the patch. README, ADR, plan and `dod-docs.test.ts` differ from it only by the six corrections, their record in plan item 22 and two new tests. No application code changed:
every changed file under `apps/web/src` except `dod-docs.test.ts` was last modified at 13:32 or earlier, before the pass-3 audit (13:43), and `pool.ts` equals `HEAD`. `docs/decisions/checker-ui.md` has the time of `verdict-pass3.md` (13:50) and
contains the judge's entry.

## 2. Recovery sections on 17.11

| State | Case | Result |
| --- | --- | --- |
| `ok` | Upgrade section, one session | 0 planted calls, no CREATE for `h`; p4-4 |
| `ok` | Replacement | 0 planted operators, `\d` as superuser harmless. `dropdb` and `createdb` also ran no planted code when `postgres` was planted. Answer `n`: nothing dropped |
| `refused` | view named `schema_migrations` | expected reason; `ok` after replacement |
| `refused` | default role: login, login in database, database, all logins, `PGOPTIONS` | `ok` after the matching step; p4-1 |
| `failed` | planted table, index, type, view | "already exists" for index, type and view (for the table the log lines were cut off); the replacement after the table gave `ok` |
| `failed` | no CREATE; no CREATEROLE; own default role without CREATE | the server log names the right (first two); `ok` after the grant or `RESET` |
| no log line | see below | exit 1, unhandled `error` event |
| Owner change | old role owns the database, or schema `public` | new owner `ok`, old one refused (checked in the first case); no CREATE afterwards; p4-2 |

**The builder's six corrections are true:**

| # | Check |
| --- | --- |
| 1, COMMIT | Ended by the server in `SyncRep`, and dropped by a TCP proxy after COMMIT was sent (FIN and RST): exit 1, no log line, **0001 applied**; the next run logged `ok`, `none`. Dropped before COMMIT, in the middle, or during a lock wait: nothing applied; the next run applied 0001. The sentence also holds for a network failure, which the builder had not tested |
| 1, "stops like this again" | With `transaction_timeout` it stopped twice; the server log named the reason |
| 2 and 3, pasting the pin | After the pin, Tab ran no planted code |
| 4, no server log | Not repeated for a closed port. Three runs against a database that did not exist logged `failed` |
| 5, own default role first | Confirmed |
| 6, `PGOPTIONS='-c role=none'` | Plain `ALTER ROLE ALL RESET role` failed (`permission denied to alter setting`); with the option it worked, and `db:migrate` logged `ok` |

Observation, no finding: if another administrator set a default role on the login itself, it survives a replacement on the same server, and `db:migrate` is refused again. `h` could not set it.

## 3. Findings of pass 3

| ID | Status |
| --- | --- |
| p3-1 | **Closed** |
| p3-2 | **Closed**: the text says stop; ADR limit corrected. No planted operator ran during 0001 |
| p3-3 | **Closed**: every form tested leads to `ok`. p4-1 is a new gap in the same row |
| p3-4 | **Closed** for the text; an untrusted owner stays in G-13 (e) |
| p3-5 | **Closed**: the commands name the server and ask first; the shared server is covered |
| p3-6 | Sentence **closed**; code correctly recorded in **G-15** |

**G-15 is testable.** Today a connection ended during `transaction()` crashes the process. With an `error` listener on the client (scratch script, no change in the repository) the call rejected, the next
query worked and `db:migrate` logged `failed`. After a lost COMMIT it then logs `failed` although 0001 is applied. So the code change must also update the "One exception" sentence, which `dod-docs.test.ts` now requires.

## 4. Remaining limit

It is stated in README, CHANGELOG and ADR, and gate G-13 owns it. It is clear for someone who does step 4, and less clear for someone who trusts `ok`: p4-4.

## Tools

| Command | Result |
| --- | --- |
| `npm run test:int`, 17.11, fresh container, before planting | 9 files / 137 tests passed (99.27 / 97.95 / 97.29 / 100) |
| `dod-docs.test.ts` | 48 passed |
| `npm run semgrep` | 332 rules, 463 files, 0 findings |
| gitleaks: history, changed files, this directory | no leaks |
| `npm audit --audit-level=moderate`, `govulncheck ./...` | 0 vulnerabilities; none found |

## Not verified

A real upgrade from PostgreSQL 14 (simulated with grants); Supabase and poolers; the steps for a new server as a whole; `dropdb` of a database named `postgres`; a planted foreign table and trigger outside `test:int`; servers other
than 17.11; the web app after a lost connection; the full `npm run dod`; CI.
