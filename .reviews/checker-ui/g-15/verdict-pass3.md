# Verdict: checker-ui, gate G-15, pass 3 of at most 4 (judge, 2026-12-22)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict-pass2.md`, `build-log.md` ("Pass 3"), `security-auditor-pass3.md`, the diff, ADR 0003, `docs/decisions/checker-ui.md`.

## Decision: FIX-AND-REREVIEW

- No CRITICAL, HIGH or MEDIUM finding was raised or is open. All DoD commands pass on the tree as it stands. The code of this change is accepted; no product code has to change.
- **DoD 6 (documents) is not met.** README and ADR 0002 promise exit code 0 after a signal, which is false while a worker starts (p8-1). An operator who follows the email runbook completely can record an erasure that did not happen (p8-3).
- **G-15 is not closed.** All its code conditions are met; it closes when p8-1 and p8-3 are fixed and pass 4 says SHIP.
- Section 3 has a complete patch. With it, `npm run dod` ended with exit 0 in a scratch copy.

## 1. Status of p7-1 to p7-8 and p6-9

Mutations: one change in a scratch copy, 17.11, own Redis. Control without a mutation: 18 of 18 `p7-1` tests passed.

| Item | Status | Judge's evidence |
| --- | --- | --- |
| p7-1 | **CLOSED** | `process.once`: 16 tests fail. The `tsx` command in the npm scripts: 5 fail. Listeners never removed: 3 fail. What the documents say about the start: p8-1 |
| p7-2 | **CLOSED** for the unsafe value | Address not checked: 6 tests fail. Key length not checked: 2 fail. Hostile values in a terminal: accepted on the evidence of builder and auditor. New points: p8-2 to p8-4, p8-6 |
| p7-3 | **CLOSED** | By reading: README ends no session for a lost connection any more |
| p7-4 | **CLOSED** | By reading, and the auditor's runs (1.5 s and 2.6 s with a limit of 1 s) |
| p7-5 | **CLOSED** | By reading. After the judge's complete runs, `anon` and `authenticated` were gone |
| p7-6 | **CLOSED** | Without the limit: 5 tests fail. `SET` instead of `SET LOCAL`: 1 fails |
| p7-7 | **CLOSED** | `socketTimeoutMs` removed: the test fails (1 of 1 run; builder 2 of 2) |
| p7-8 | **CLOSED** | Redis connections left open: 5 of 6 tests fail |
| p6-9 | **CLOSED** | Follows from p7-1 |

**The builder's differences 1 to 7 from the pass 2 patch: all ACCEPTED.** Difference 1 corrects a defect in the judge's own patch: that command produced a key for an empty file or a missing `EMAIL_HMAC_KEY`. Differences 3 and 4 correct sentences of the judge that were not always true.

## 2. Rulings

"Production" means the first production run of the web app or the worker. "Next pass" means pass 4.

| ID | Severity | Ruling | Blocks this commit? | Blocks production? | Deadline, gate |
| --- | --- | --- | --- | --- | --- |
| SEC-checker-ui-p8-1: exit code 0 is promised also for a signal during the start | INFO | **ACCEPTED** | **Yes** | No | Next pass, G-15 |
| SEC-checker-ui-p8-2: if `mktemp` fails, the runbook names the operator's current directory for `rm -r` | **LOW** (auditor: INFO) | **ACCEPTED** | Not alone | No | Next pass, G-15 |
| SEC-checker-ui-p8-3: a wrong `EMAIL_HMAC_KEY` passes every check of the runbook and deletes nothing | **LOW** (auditor: INFO) | **ACCEPTED** | **Yes** | No, mail is off there | Next pass, G-15; in any case before any mail transport in production |
| SEC-checker-ui-p8-4: with `AUTOCOMMIT off`, `DELETE 1` is shown and nothing is deleted | **LOW** (auditor: INFO) | **ACCEPTED** | Not alone | No | Next pass, G-15 |
| SEC-checker-ui-p8-5, builder's point 2: `SET LOCAL` replaces a stricter limit | INFO | **ACCEPTED** (text) | No | No | Next pass |
| SEC-checker-ui-p8-6: an editor can keep a copy of the address | INFO | **ACCEPTED** (text) | No | No | Next pass |
| SEC-checker-ui-p8-7: the import check misses some forms | INFO | **ACCEPTED** (test) | No | No | Next pass |
| JUDGE-checker-ui-p8-8: G-8 asks for a setting that has no effect, and does not name the 30 s | INFO | **ACCEPTED** (gate text) | No | No | Next pass; in any case before any mail transport in production |
| Builder's point 1: a stalled npm turns one signal into two | none | **REJECTED** (not a defect) | No | No | none |
| Builder's point 3: `test:int` takes about 160 s | none | **REJECTED** (not a defect) | No | No | none |

### p8-1

- **Reproduced** with the npm commands and a signal to the group. Maintenance worker: Redis silent or stopped since the start, signal after 3 s: ended by the signal (130 or 143 in a shell). Redis working, signal after 0.05 and 0.2 s: the same; from 0.4 s on: 0.
- **Wider than reported:** `worker:tls` does the same up to 0.4 s after its start, and ADR 0002 §7 has no exception either. One root cause, one ruling.
- **Why it blocks:** DoD 6. `docs/decisions/checker-ui.md` records the rule: "a false statement in the documents is corrected before the commit, whatever its severity". p6-5 (INFO) and p7-1 were blocked by it. That ADR 0003 is right does not make the README true;
  the operator reads the README. The number of passes and the size of the fix played no part.
- Severity stays INFO: no sweep can be running then.

### p8-2

- **Reproduced** in bash 3.2 and zsh: with a `mktemp` that fails, the line prints the current directory and returns 0. With the new line it prints nothing and returns 1.
- **LOW, not INFO:** the possible loss is the operator's own files, or the repository.
- **Not blocking alone,** by the reasoning for p4-1: it needs a failing `mktemp`, an overlooked error message and a familiar path that nobody notices.

### p8-3

- **Reproduced** with the README command: key with quotes around it, and key of another environment. Both: exit code 0, 64 characters, `ok` = `t`, `DELETE 0`, row still there.
- **Why it blocks:** the runbook lists what to check before "you record success": value, database, login. All three are right here, and the row still exists. p6-3 blocked the commit for the same effect. The auditor would not block; the judge sees no difference to p6-3.
- **LOW:** the row disappears by itself after at most 8 days.
- The same happens after a change of the key, so the text names that too. A check for quotes in the command is **rejected**: some tools pass the quotes on, and then they belong to the app's key.

### p8-4

- **Reproduced:** `DELETE 1`, row still there; with `psql -X`, the row is gone.
- **Not blocking alone:** it needs the operator's own unusual setting (p4-1).
- **Same kind, found by the judge:** it applies to every `psql` step in the README, for example `ALTER ROLE <old> NOLOGIN`. So one sentence covers all of them.

### p8-5, p8-8 and the mail transport limit

- **p8-5 reproduced:** login setting `3s`, in the app's transaction `30s`, afterwards `3s`. Accepted as it is; one sentence in ADR 0003. Keeping the smaller value would cost a query per transaction.
- **Where the limit belongs: gate G-8 (ADR 0003 §7).** The auditor says that no gate row has it. That is only partly right: G-8 already asks for "a hard timeout" and for no transaction during network I/O. It does not name the 30 s, and it does not know the limit that
  now exists.
- **p8-8, reproduced:** G-8 asks to set `idle_in_transaction_session_timeout` "for `qr_web`". After `ALTER ROLE qr_web SET ... = '7s'`, a login that is a member of `qr_web` still shows `0`. And `SET LOCAL` would replace it anyway. Somebody could mark that part as done without any effect.
- Pass 2 listed the mail limit under "G-1 to G-6". That was imprecise; it is G-8.

### p8-6, p8-7

p8-6: accepted by the auditor's documentation; the runbook promises to remove personal data, so it should name the copies. p8-7: no product file imports a helper today; the wider expression costs nothing.

### Stalled npm

Reproduced: npm stopped for 1.2 s: sweep finished, exit code 0. For 3 s: sweep cut off, job stays active and runs again. Accepted as documented in ADR 0003. A longer window would only delay the way for a person to end a worker that hangs.
The README sentence stays true: it speaks of signals that arrive within 2 s.

### Where the views differ

| Topic | Auditor | Judge | Ruling |
| --- | --- | --- | --- |
| p8-1 | Safe behaviour, ADR 0003 is right: do not block | README and ADR 0002 are false in a case that occurs with every start | Blocks |
| p8-3 | Unlikely, the row expires: do not block | Every listed check passes, and the erasure did not happen (p6-3) | Blocks |
| Mail limit | In no gate row | G-8 has half of it, and one part without effect | Correct G-8 |

## 3. What the last builder pass must do

| # | Item | Do | Proving test |
| --- | --- | --- | --- |
| 1 | p8-1 | README, ADR 0002 | `dod-docs.test.ts`; `retention/main.int.test.ts`: SIGTERM besides SIGINT before the first contact with Redis (this one passes before too; it proves the sentence) |
| 2 | p8-2 | README, step 1 | `runbook-key.test.ts`: runs the line from the README with a `mktemp` that fails, in `bash` and `sh` |
| 3 | p8-3, p8-4, p8-6 | README | `dod-docs.test.ts` |
| 4 | p8-5, p8-8 | ADR 0003, "Lost connections" and row G-8; row G-15 names p8-1 to p8-7 | `dod-docs.test.ts` |
| 5 | p8-7 | `int-roles.test.ts` | the three new strings |
| 6 | Plan | Item 27 in `docs/plans/checker-ui.md`, with the words "implemented, pending review": what changed, and every difference from this verdict | none |

**Tried in a scratch copy:** `npm run dod` exit 0: web 48 files / 705 tests (98.32 / 96.04 / 96.12 / 98.69), shared 9 / 309, `test:int` 14 / 227 (99.32 / 98.18 / 100 / 100), e2e 28 passed, semgrep 0 findings, `dod:committable` OK.
New tests with the old README: 4 fail; with the old ADR 0002, the old ADR 0003 and the old expression: at least 1 each. 9 mutations of the new README text: all found.

Rewrap long lines (the tests ignore line breaks). The patch applies to the present tree with `git apply`.

~~~~diff
--- a/README.md
+++ b/README.md
@@ -233,7 +233,11 @@
 worker takes no new job, finishes a running sweep and ends with exit code 0, also if PostgreSQL or Redis does not answer: normally at once if it is
-idle, and at the latest after about 35 s. So let a supervisor wait at least 40 s before it kills the worker. Several signals within 2 s count as one,
+idle, and at the latest after about 35 s. One exception: until the worker has reached Redis for the first time, a signal ends it at once, in a shell
+with exit code 130 (Ctrl-C) or 143 (SIGTERM); no sweep is running then. So let a supervisor wait at least 40 s before it kills the worker. Several signals within 2 s count as one,
 because Ctrl-C reaches both npm and the worker. After that, another signal, for example a second Ctrl-C, ends the worker at once, without finishing
 the sweep; the next sweep deletes what is left. `npm run worker:tls` ends in the same way after its running checks, normally within about 15 s. But if
-Redis does not answer, it may not end by itself: send the second signal.
+Redis does not answer, it may not end by itself: send the second signal. A signal while it is still starting ends it at once, as above.
 
+Start every `psql` in this README with the option `-X`. Without it, a setting in `~/.psqlrc` such as `AUTOCOMMIT off` can undo your changes when you
+leave `psql`, although it has shown `DELETE 1`.
+
 **Database upgraded from PostgreSQL 14 or earlier:** there `PUBLIC` usually still has CREATE on schema `public`, so the app
@@ -379,9 +383,11 @@
    ```bash
-   cd "$(mktemp -d)" && pwd
+   dir="$(mktemp -d)" && cd "$dir" && pwd
    ```
 
-   Save the value in it as `request.txt`: plain text, one line, without quotes. Use an editor with its own window, because in an editor that runs in
-   the terminal, control characters in a pasted text can act as commands. A host must be in lowercase A-label form, as the checker shows it.
+   If it prints an error, stop. Otherwise save the value in the new directory as `request.txt`: plain text, one line, without quotes. Use an editor
+   with its own window, because in an editor that runs in the terminal, control characters in a pasted text can act as commands. A host must be in lowercase A-label form, as the checker shows it.
 2. Only for an email address: compute its key, and use `key.txt` instead of `request.txt` in step 4. In `apps/web`, first run this and paste the
-   server's `EMAIL_HMAC_KEY`; it is not shown and does not get into the shell history:
+   `EMAIL_HMAC_KEY` of the web app that uses this database, without quotes that a settings file has around it; it is not shown and does not get into
+   the shell history. A wrong key gives no error: `ok` in step 4 is `t` all the same, and the runbook deletes nothing. Requests stored before a change
+   of the key need the old key.
 
@@ -398,3 +404,3 @@
 
-3. Start `psql` in the directory from step 1, as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE
+3. Start `psql -X` in the directory from step 1, as a login that is a member of `qr_maintenance` and inherits its rights (check: "Known limits"); DELETE
    granted by hand is not enough. Paste `SET search_path = pg_catalog, pg_temp;` as the first line, because without it a planted operator can run.
@@ -409,3 +415,4 @@
    repeat this step.
-5. When you have finished, delete the directory with `rm -r <directory>`, because it holds personal data, and close the terminal, which still has
+5. When you have finished, delete the directory from step 1 with `rm -r <directory>`, because it holds personal data. Also delete copies that your
+   editor keeps elsewhere, for example in its local history. Then close the terminal, which still has
    `EMAIL_HMAC_KEY`. The address itself does not get to `psql` or the database server. A host or a computed key does, and the server's log can hold it.
@@ -426,3 +433,4 @@
 
-`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, the database and the login before you record success.
+`DELETE 0` means that no row matched, or that this login cannot see the rows. Check the value, for an address also `EMAIL_HMAC_KEY`, the database and
+the login before you record success.
 
--- a/docs/adr/0002-tls-checker.md
+++ b/docs/adr/0002-tls-checker.md
@@ -266,3 +266,4 @@
 Redis does not answer, it may wait without a limit; another signal after 2 s ends it (ADR 0003 §1,
-"End of the maintenance worker"). `tsx` is a runtime dependency of `apps/web`. A bundled build can
+"End of the maintenance worker"). A signal while it is still starting ends it at once, with the
+signal's default effect. `tsx` is a runtime dependency of `apps/web`. A bundled build can
 replace it later without changing behaviour.
--- a/docs/adr/0003-checker-ui.md
+++ b/docs/adr/0003-checker-ui.md
@@ -40,3 +40,4 @@
   server may still have stored the change, or keep the open transaction and its locks until 30 s after its last statement. That limit
-  (`idle_in_transaction_session_timeout`) is set in every transaction with `SET LOCAL`, so it needs no session setting that a pooler could lose or refuse (no pooler was tested). Without it
+  (`idle_in_transaction_session_timeout`) is set in every transaction with `SET LOCAL`, so it needs no session setting that a pooler could lose or refuse (no pooler was tested). It also
+  replaces a limit of the login or the database, even a stricter one; a stricter limit must be set in `pool.ts` (p8-5). Without it
   the locks stayed until the server noticed the loss, on Linux by default after two hours: `db:migrate` failed until then, and so did every sweep that
@@ -368,3 +369,3 @@
 | G-6 | TE-6 | `EmailSchema` accepts punycode TLDs that `HostSchema` accepts. |
-| G-8 | TE-checker-ui-r2-1, SEC-checker-ui-r2-2 (LOW); RED-checker-ui-r2-3, DA-checker-ui-r2-5 (INFO) | No DB transaction or pooled connection is held across network I/O to the provider (commit the row first or enqueue after commit; this reopens round-1 TE-3 "no orphan row" and §3, decide both together). The transport has a hard timeout. `idle_in_transaction_session_timeout` is set for `qr_web`. A send counts as sent unless the provider definitively rejected it: ambiguous failures (timeout after accept) keep the reservation, and every delivered email has a row its link can confirm. A commit failure after a send must not leave an unfreeable slot. Startup check: Redis >= 7.0, single shard (TE-checker-ui-r2-8). The proof `apps/web/tests/adversarial/round-2/report-store.int.test.ts` becomes the regression test. |
+| G-8 | TE-checker-ui-r2-1, SEC-checker-ui-r2-2 (LOW); RED-checker-ui-r2-3, DA-checker-ui-r2-5 (INFO) | No DB transaction or pooled connection is held across network I/O to the provider (commit the row first or enqueue after commit; this reopens round-1 TE-3 "no orphan row" and §3, decide both together). The transport has a hard timeout. `idle_in_transaction_session_timeout`: every transaction of the app already sets 30 s (`pool.ts`, p7-6). A setting on the role `qr_web` has no effect: PostgreSQL does not apply it to the members of a role, and `SET LOCAL` replaces it. As long as a transaction waits for the transport, the hard timeout must be well below 30 s; otherwise the server ends the transaction and the row of a sent email is lost. A send counts as sent unless the provider definitively rejected it: ambiguous failures (timeout after accept) keep the reservation, and every delivered email has a row its link can confirm. A commit failure after a send must not leave an unfreeable slot. Startup check: Redis >= 7.0, single shard (TE-checker-ui-r2-8). The proof `apps/web/tests/adversarial/round-2/report-store.int.test.ts` becomes the regression test. |
 | G-12 | TE-checker-ui-r3-5, RED-checker-ui-r3-4 (INFO) | The ML-DSA certificate line, as in §6: the PDF is affected too. Owner: builder. |
@@ -381,3 +382,3 @@
 | G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) | builder | Before the first production deployment, meaning the first `db:migrate` against a production database. Original condition: `migrate.ts` and `role-guard.ts` pin `search_path`; the advisory-lock call is schema-qualified; `schema_migrations` must be an ordinary table owned by the migration owner; the guard refuses CREATE on the database and also judges the rights of `qr_web` if the login can reach it. These parts are closed by `.reviews/checker-ui/g-14/verdict.md`. SEC-checker-ui-g14-1 (`migrate()` refuses a session whose role was switched) is closed by `.reviews/checker-ui/g-14/verdict-pass2.md`. SEC-checker-ui-p2b-1 (safe steps after a refusal) and p2b-2 (fixed isolation level) are closed by `.reviews/checker-ui/g-14/verdict-pass3.md`. SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (a planted table gives `failed`) and p3-3 (every form of a default role) are closed by `.reviews/checker-ui/g-14/verdict-pass4.md`. **Closed.** |
-| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. **Implemented, pending review.** |
+| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. Also: SEC-checker-ui-p8-1 (INFO), p8-2 to p8-4 (LOW), p8-5 to p8-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass3.md`. **Implemented, pending review.** |
 
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -432,3 +432,3 @@
     const before = part("### Before a runbook", "### Runbook: Art. 17");
-    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'cd "$(mktemp -d)" && pwd', "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "If it prints an error, stop", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`", "Otherwise stop", "delete the directory with `rm -r <directory>`, because it holds personal data"]);
+    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'dir="$(mktemp -d)" && cd "$dir" && pwd', "If it prints an error, stop. Otherwise save the value", "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "If it prints an error, stop: the file is missing", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`", "Otherwise stop", "delete the directory from step 1 with `rm -r <directory>`, because it holds personal data"]);
     for (const [from, to] of [["### Runbook: Art. 17", "Then delete the 24 h Redis"], ["### Runbook: domain-owner takedown", "then answers 404 at once"]] as const) {
@@ -471,2 +471,16 @@
     for (const id of ["SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW)", "SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO)"]) expect(gate("Preconditions for the first public deployment", "G-15"), id).toContain(id);
+  });
+
+  it("SEC-checker-ui-p8-1 to p8-6: a signal during the start, the runbooks' directory, key, psql settings and copies, and the limit of 30 s", () => {
+    // Reproduced with the npm commands: 130 or 143 before the first contact with Redis, or while worker:tls is still loading.
+    inOrder(readme, ["ends with exit code 0, also if PostgreSQL or Redis does not answer", "One exception: until the worker has reached Redis for the first time, a signal ends it at once, in a shell with exit code 130 (Ctrl-C) or 143 (SIGTERM)", "A signal while it is still starting ends it at once, as above", "Start every `psql` in this README with the option `-X`", "**Database upgraded from PostgreSQL 14"]);
+    expect(oneLine(read("docs/adr/0002-tls-checker.md"))).toContain("A signal while it is still starting ends it at once, with the signal's default effect.");
+    expect(adr).toContain("A signal before the first contact with Redis ends the worker at once, with the signal's default effect.");
+    const before = part("### Before a runbook", "### Runbook: Art. 17");
+    inOrder(before, ["of the web app that uses this database, without quotes", "A wrong key gives no error", "need the old key", "Start `psql -X` in the directory from step 1", "delete the directory from step 1 with", "delete copies that your editor keeps elsewhere"]);
+    expect(part("### Runbook: Art. 17", "Then delete the 24 h Redis")).toContain("Check the value, for an address also `EMAIL_HMAC_KEY`, the database and the login before you record success");
+    expect(adr).toContain("replaces a limit of the login or the database, even a stricter one");
+    const mail = gate("Preconditions for enabling MAIL_TRANSPORT", "G-8");
+    inOrder(mail, ["The transport has a hard timeout", "A setting on the role `qr_web` has no effect", "the hard timeout must be well below 30 s"]);
+    expect(gate("Preconditions for the first public deployment", "G-15")).toContain("SEC-checker-ui-p8-1 (INFO), p8-2 to p8-4 (LOW), p8-5 to p8-7 (INFO)");
   });
--- a/apps/web/src/server/checker-ui/runbook-key.test.ts
+++ b/apps/web/src/server/checker-ui/runbook-key.test.ts
@@ -30,2 +30,20 @@
 
+it.each(["bash", "sh"])("SEC-checker-ui-p8-2: the README command for the directory, in %s: if mktemp fails, it stops and names no directory", (shell) => {
+  const create = /^ *(\S.*mktemp -d.*)$/m.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))![1]!;
+  const bin = path.join(dir, "bin");
+  fs.mkdirSync(bin, { recursive: true });
+  fs.writeFileSync(path.join(bin, "mktemp"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
+  vi.stubEnv("PATH", `${bin}:/usr/bin:/bin`);
+  const failed = spawnSync(shell, ["-c", create], { cwd: dir, encoding: "utf8" });
+  vi.stubEnv("PATH", "/usr/bin:/bin");
+  const worked = spawnSync(shell, ["-c", create], { cwd: dir, encoding: "utf8" });
+  vi.unstubAllEnvs();
+  expect(failed.stdout).toBe("");
+  expect(failed.status).not.toBe(0);
+  const made = worked.stdout.trim();
+  expect(fs.readdirSync(made)).toEqual([]);
+  expect(fs.statSync(made).mode & 0o777).toBe(0o700);
+  fs.rmdirSync(made);
+});
+
 describe("SEC-checker-ui-p7-2: the README command for the key of an email address", { timeout: 30_000 }, () => {
--- a/apps/web/src/server/db/int-roles.test.ts
+++ b/apps/web/src/server/db/int-roles.test.ts
@@ -47,3 +47,3 @@
 it("no product file imports int-global-setup.ts, migrate-run.ts or worker-run.ts", () => {
-  const importsHelper = (text: string) => /["'][^"']*\/(int-global-setup|migrate-run|worker-run)["']/.test(text);
+  const importsHelper = (text: string) => /["'`][^"'`]*\/(int-global-setup|migrate-run|worker-run)(\.[cm]?[jt]sx?)?["'`]/.test(text);
   const others = fs.readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f));
@@ -52,2 +52,4 @@
   expect(importsHelper(fs.readFileSync(path.join(src, "server/db/migrate-main.int.test.ts"), "utf8"))).toBe(true);
+  // SEC-checker-ui-p8-7
+  for (const text of ['from "./worker-run.js"', 'from "../worker-run.ts"', "import(`../db/migrate-run`)"]) expect(importsHelper(text), text).toBe(true);
 });
--- a/apps/web/src/server/retention/main.int.test.ts
+++ b/apps/web/src/server/retention/main.int.test.ts
@@ -362,3 +362,3 @@
 
-  it("SEC-checker-ui-p7-1: npm run, SIGINT to the group before the first contact with Redis: ends at once", async () => {
+  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p7-1, p8-1: npm run, SIG%s to the group before the first contact with Redis: ends at once, not with 0", async (signal) => {
     const proxy = await redisProxy();
@@ -367,4 +367,4 @@
     await sleep(2_500);
-    w.signalGroup("INT");
-    expect(await w.ended(1_500), w.output()).toBe("SIGINT");
+    w.signalGroup(signal);
+    expect(await w.ended(1_500), w.output()).toBe(`SIG${signal}`);
   });
~~~~

**The independent reviewer must check** (the judge wrote this patch):

1. Every changed sentence in README, ADR 0002 and ADR 0003, against the running programs: signals during the start of both workers, and after it.
2. "Before a runbook" and both runbooks word for word in a terminal, with `psql -X`, a failing `mktemp`, the right key, a key with quotes and a key of another environment.
3. That `psql -X` fits the other `psql` steps of the README, including the one with `PGOPTIONS`.
4. The new text of G-8 against `pool.ts` and `report-request.ts`; that no other gate row changed, and G-15 only by its new part.
5. That the new tests fail without their fix, and that no file outside this table changed.

**After pass 4 says SHIP** (labels only, before the commit, in the same commit; no further review pass). Tried in a second scratch copy: the 57 tests of `dod-docs.test.ts` pass.

- ADR 0003, status line: `gate G-15 (implemented, pending review)` becomes ``gate G-15 (closed, `.reviews/checker-ui/g-15/verdict-pass4.md`)``.
- ADR 0003, end of row G-15: `**Implemented, pending review.**` becomes ``All parts are closed by `.reviews/checker-ui/g-15/verdict-pass4.md`. **Closed.**``
- CHANGELOG: `### Security (checker-ui, gate G-15, pending review)` becomes `### Security (checker-ui, gate G-15)`.
- Plan, items 24 to 27: `implemented, pending review` becomes ``implemented; closed by `.reviews/checker-ui/g-15/verdict-pass4.md` ``.
- `dod-docs.test.ts`: the test "G-15 is implemented and pending review, not closed" is replaced:

~~~~ts
  it("G-15 is closed by its verdict, and no document calls it pending", () => {
    const row = gate("Preconditions for the first public deployment", "G-15");
    expect(row).toMatch(/All parts are closed by `\.reviews\/checker-ui\/g-15\/verdict-pass4\.md`\. \*\*Closed\.\*\* \|$/);
    expect(adr).toMatch(/gate G-15 \(closed, `\.reviews\/checker-ui\/g-15\/verdict-pass4\.md`\)/);
    expect(changelog).toContain("### Security (checker-ui, gate G-15) ");
    const plan = oneLine(read("docs/plans/checker-ui.md"));
    for (const text of [adr, changelog, plan.slice(plan.indexOf("## Plan change requests (builder, gate G-15)"))]) expect(text).not.toMatch(/pending review/);
  });
~~~~

Then `npm run dod` runs once more before the commit.

## 4. Gates run by the judge

On the tree as it stands, with `caffeinate -i`:

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, one complete run | **exit 0** |
| 1 | Lint, typecheck, `npm test` | pass; web 48 files / 702 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `test:int`, local server | 14 files / 226 tests (99.32 / 98.18 / 100 / 100) |
| 1 | `test:int`, 17.11 (CI image by digest, fresh container, data in memory, own Redis) | **exit 0**, 14 / 226, same coverage |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go vet, tests, coverage (98.2%), OpenSSL cross-check; `npm audit`; `govulncheck` | pass; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules, 485 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 546 files |
| 5 | Open HIGH or CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **not met**: p8-1, p8-3 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. No command was refused.

**Failed or invalid runs of the judge, all in the scratch copy:** the first DoD run with the patch ended with exit 1, because an old test still expected the old wording of step 5 (corrected in the patch, then exit 0). Two smaller runs of the new tests failed for the
same reason. One call started no test (shell error). The first test with a stalled npm showed no result and was repeated.

**Acceptance criteria (plan §8):** the documentation criterion is not met. The suites that cover the others pass.

**Not tested:** Linux, systemd, Docker as supervisor; Supabase, poolers, TLS to PostgreSQL; CI; a real network failure; a really full disk; an editor with its own window.

## 5. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| Section 3 | builder, then an independent reviewer, then the judge | Before the commit; pass 4 is the last one |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before the worker first runs in production; not a gate |
| A silent Redis connection of the web app and `worker:tls` | builder | Before the first public deployment |
| Mail transport: timeout well below 30 s, or send outside the transaction | builder | G-8, before any mail transport in production |
| JUDGE-g14-1 (CI e2e and Semgrep jobs); Supabase staging check | builder, when the user decides; operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6, p6-4 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## Only the user can decide

- What happens if pass 4 does not end with SHIP: CLAUDE.md then asks for `docs/blockers/checker-ui.md` and a decision by the user.
- When to fix CI, and whether to merge while it is red.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
