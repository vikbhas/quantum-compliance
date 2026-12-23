# Verdict: checker-ui, gate G-15, pass 7 (judge, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict-pass6.md`, `build-log.md` ("Pass 7"), `security-auditor-pass7.md`, README, ADR 0002 and 0003, `/privacy`, `docs/decisions/checker-ui.md`, `docs/blockers/checker-ui.md`, the diff.

## Decision: SHIP. Gate G-15 is closed.

- No CRITICAL, HIGH, MEDIUM or LOW finding was raised in this pass. p11-2, p11-7 and p11-8 are closed.
- Every DoD command passes on this tree (section 4), and the acceptance criteria that failed in pass 6 (documents) are met with the closing edits.
- **Before the commit, somebody other than the judge applies the closing edits in section 5, and `npm run dod` passes again.** Without them the documents still call G-15 open, which would be false.
- SHIP is for the commit only. It does not approve a public or production deployment, share links or mail.

## 1. Rulings

| ID | Severity | Ruling | Reason |
| --- | --- | --- | --- |
| SEC-checker-ui-p11-2: false sentence in README step 5 | INFO | **CLOSED** | The new sentence was true in every case tried, see below |
| SEC-checker-ui-p11-8: three changes not found by the tests | INFO | **CLOSED** | The assertions are in the test file and each is tied to its own runbook. The auditor's mutations are accepted as evidence; the judge read the assertions and did not repeat the mutations |
| SEC-checker-ui-p11-7: blocker file out of date | INFO | **CLOSED** | The present text is true for the state before this verdict; section 5 sets it to closed |
| "Not stored" sentences and "Server logs" (the builder's doubt) | none | **Not false**, not blocking | Section 2 |
| SEC-checker-ui-p12-1: no retention period for the database server's log | INFO | **ACCEPTED**, not blocking | Section 3 |
| JUDGE-checker-ui-p12-2: ADR 0002 says "pending review round 2", but `.reviews/tls-checker/round-4/verdict.md` says SHIP; a heading in `docs/decisions/tls-checker.md` says "pending checker-ui review", but round 3 of checker-ui ended with SHIP | INFO | **ACCEPTED**, corrected by the closing edits | Older than this work. ADR 0002 is part of this commit, and the rule on false statements has no exception for old ones. Two labels |

### p11-2

The judge took the commands from the README and ran them against an own PostgreSQL 17.1 cluster (socket only), as a member of `qr_maintenance`, `psql` with standard input. A is the right address.

| Case | Shown | In the server's log |
| --- | --- | --- |
| Host | `t`, `DELETE 1` | host |
| Address, `key.txt` | `t`, `DELETE 1`, only A gone | key; not the address |
| Address, `request.txt` by mistake, new start | `f`, then `t`, `DELETE 1`, only A gone | **address**, key |
| Takedown with an address instead of the host, new start | `f`, then `t`, `DELETE 1`, right host gone | **address**, host |
| Whole message, read by mistake, new start | `f`, then `t`, `DELETE 1`, only A gone | **address, name, street**, key |
| `log_statement = none` | `f` | nothing |
| The same with `log_min_duration_statement = 0` | `f` | address |

- "Can hold" is right, because it depends on the server's settings.
- **"for example" is accepted.** The pass 6 judge's list read as complete, and the fifth case shows that it was not.
- Recorded rule (b): this change touches no command, order or check, and in every case above the new start removed the right row and no other. p11-1 keeps its ruling of pass 6 (a missing check, not a wrong instruction).

## 2. "Not stored" and "Server logs"

**What the code does** (read, not run): in `handleReportRequest` the address goes only to `recipientKey` (HMAC) and to `mailer.send`. The INSERT gets the key. The log lines get at most its first 16 characters, and `redactFields` drops `email`. So the address of a PDF request never reaches a query, and the database server cannot log it.

| Side | Argument |
| --- | --- |
| False | "Server logs (no IP address, no email address, no tokens)" has no limit in its wording. After the mistake in step 4, with statement logging on, a log of our server holds an address |
| Not false | All five places describe the data of the app's features. An erasure request reaches us by another way; its address is in our mailbox and in `request.txt` **also without any mistake**. Read broadly, the sentences would be false in the normal case too, and no correction of the runbook could help |

**Ruling: not false.** The rule of pass 6 does not give another result. There, step 5 was a statement about the runbook, and the runbook itself brought the operator to it after the mistake. These sentences say nothing about the runbook, and it leads to none of them.

- The first four places limit themselves in their own words ("used only to send one email", "for a PDF request").
- The "Server logs" row is weaker: it is the only one without such words. That is unclear wording, not a false statement about what the app writes. The page is a draft, and G-11 stops every public deployment before its legal review.
- **Added to G-11's review:** whether "Server logs" includes the logs of the database server and of a reverse proxy, and how requests that people send us are described. Owner: user. Deadline: first public deployment.
- The development transport `outbox` writes the address to a file. README describes it, and production refuses it (except the e2e setting on a loopback origin). It stands for the sent email. Not a finding.

## 3. p12-1

**ACCEPTED, INFO, not blocking.**

- Confirmed: README, ADRs, plans and `.env.example` name a period only for the app's log (14 days). Step 5 says what the database server's log can hold, but not what to do.
- "Define retention for every table" does not decide it, because a log is not a table. "Log minimal personal data" does apply, so the finding is not rejected.
- No sentence is false, and no erasure of rows is recorded wrongly, so neither recorded rule blocks.
- Owner: operator (the setting), builder (the text). Deadline: before `SHARE_LINKS=enabled` or any mail transport in production, whichever is first. Until then the app stores no snapshot and no report request, so there is nothing to erase from the tables.

## 4. Gates run by the judge

| Run | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres caffeinate -i npm run dod`, this tree, run once (4 min 21 s) | **exit 0** |
| Its last step, `dod:committable` | OK for 555 files. Run again after this file was written; result in the hand-off report |

| DoD | This tree |
| --- | --- |
| 1 | Lint, typecheck: pass. Web 48 files / 709 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed |
| 2, 3 | Go vet, tests, coverage (98.2%), OpenSSL cross-check: pass. 0 vulnerabilities; `govulncheck`: none |
| 4 | 332 rules, 494 files, 0 findings; no leaks |
| 5 | No open HIGH or CRITICAL |
| 6 | Met with section 5 |

Coverage order: statements / branches / functions / lines. No DoD run failed. The committable files were the same before and after the run, nothing is staged, and HEAD is `4dde31b`. By change time, only README, the plan, the blocker file, `dod-docs.test.ts` and review files are newer than `verdict-pass6.md`.

One command of the judge was refused by the permission system: a combined command that also stopped the judge's own test cluster. It was not repeated; the hand-off report names the process.

**Acceptance criteria (plan §8):** the suites that cover them pass in this run; the documentation criterion is met with section 5.

**Never tested for G-15:** Linux as the production system (systemd, Docker as supervisor), `dash`, bash 5; Supabase, poolers and TLS to PostgreSQL; CI for this work; a real network failure; the log settings of a real production server; an editor with its own window; the Redis part of the runbooks.
**Not tested in this pass:** PostgreSQL 17.11 (last run in pass 4; no product or integration test file has changed since the pass 6 verdict); the steps typed into an interactive shell (done by the auditor in bash 3.2 and zsh).

## 5. Closing edits

One patch for ten files. The closing edits in `verdict-pass3.md` must not be used.

| File | Edit |
| --- | --- |
| ADR 0003 | Status line, date, end of row G-15 (now also names p9-1 to p11-8); one sentence in each of §6 to §9 that points to the open items |
| ADR 0002, `docs/decisions/tls-checker.md` | One label each (p12-2) |
| CHANGELOG | Heading |
| Plan | Items 24 to 30 |
| README, `.env.example` | The list of preconditions for share links also names the open items |
| `dod-docs.test.ts` | The test "pending review, not closed" is replaced |
| `docs/decisions/checker-ui.md` | Section for this pass, with "Open items after G-15" |
| `docs/blockers/checker-ui.md` | Stays as a short record with the status **closed** |

The references in §6 to §9 are there because p11-1, p12-1, p6-4 and the silent Redis connection had their deadlines only in the decisions file, so somebody who followed the gate tables would have missed them.

**Tried in a scratch copy:** the patch applies to the present tree (`git apply --check`); lint, typecheck, Semgrep and `dod:committable` with all unit tests: exit 0. The new test fails if any one of ADR 0003, ADR 0002, CHANGELOG, the plan, the blocker file or `docs/decisions/checker-ui.md` is left as it was. `test:int`, e2e and Go were not run there; the patch changes none of their files.

**Apply:** save the text between the fences as a file outside the repository, then `git apply <file>`.

**After applying:**

1. Read the changed sentences once; the judge wrote them. Report anything false instead of committing.
2. `npm run dod` with exit 0, then no more changes. If a file changes after it, run `dod:committable` again.
3. `git add -A`, check the file list, commit.

~~~~diff
--- a/.env.example
+++ b/.env.example
@@ -70,3 +70,3 @@
 # docs/adr/0003-checker-ui.md "Preconditions for SHARE_LINKS=enabled in production" (G-7, G-9,
-# G-10, G-12) are met; that is the product owner's decision (F-1).
+# G-10, G-12 and the open items named there) are met; that is the product owner's decision (F-1).
 # SHARE_LINKS=disabled
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -29,3 +29,3 @@
 
-### Security (checker-ui, gate G-15, pending review)
+### Security (checker-ui, gate G-15)
 - The queries of the stores and of the retention sweep name every table with `public` and every operator and function with `pg_catalog`; the startup
--- a/README.md
+++ b/README.md
@@ -144,3 +144,3 @@
   `SHARE_LINKS=enabled` in production before the preconditions in ADR 0003 "Preconditions for `SHARE_LINKS=enabled`
-  in production" (G-7, G-9, G-10, G-12) are met; that is a product decision for the owner, recorded in
+  in production" (G-7, G-9, G-10, G-12 and the open items named there) are met; that is a product decision for the owner, recorded in
   `docs/decisions/checker-ui.md`.
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -512,9 +512,20 @@
 
-  it("G-15 is implemented and pending review, not closed", () => {
+  it("G-15 is closed by its verdict, no document calls it pending, and its open items are named next to the launches they block", () => {
     const row = gate("Preconditions for the first public deployment", "G-15");
-    expect(row).toMatch(/\*\*Implemented, pending review\.\*\* \|$/);
-    expect(row).not.toMatch(/Closed/);
-    expect(adr).toMatch(/gate G-15 \(implemented, pending review\)/);
-    expect(changelog).toContain("### Security (checker-ui, gate G-15, pending review) ");
-    expect(oneLine(read("docs/plans/checker-ui.md"))).toMatch(/24\. \*\*G-15 \([^)]*pending review\)/);
+    expect(row).toMatch(/All these parts are closed; the last verdict is `\.reviews\/checker-ui\/g-15\/verdict-pass7\.md`\. \*\*Closed\.\*\* \|$/);
+    expect(adr).toMatch(/gate G-15 \(closed, `\.reviews\/checker-ui\/g-15\/verdict-pass7\.md`\)/);
+    expect(changelog).toContain("### Security (checker-ui, gate G-15) ");
+    const plan = oneLine(read("docs/plans/checker-ui.md"));
+    const section = plan.slice(plan.indexOf("## Plan change requests (builder, gate G-15)"));
+    expect(section.match(/G-15 is closed by `\.reviews\/checker-ui\/g-15\/verdict-pass7\.md`/g)).toHaveLength(7);
+    for (const text of [adr, oneLine(read("docs/adr/0002-tls-checker.md")), changelog, section]) expect(text).not.toMatch(/pending review/);
+    expect(read("docs/decisions/tls-checker.md")).not.toContain("pending checker-ui review");
+    expect(oneLine(read("docs/blockers/checker-ui.md"))).toContain("Status: **closed**");
+    // SEC-checker-ui-p11-1, p11-3 to p11-6, p12-1, p6-4 and the silent Redis connection
+    for (const n of ["6", "7", "8", "9"]) {
+      const text = rawAdr.split(/^### /m).find((s) => s.startsWith(`${n}. `)) ?? "";
+      expect(oneLine(text), n).toContain('Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".');
+    }
+    expect(adr.match(/"Open items after G-15"/g)).toHaveLength(4);
+    expect(read("docs/decisions/checker-ui.md")).toContain("### Open items after G-15\n");
   });
--- a/docs/adr/0002-tls-checker.md
+++ b/docs/adr/0002-tls-checker.md
@@ -2,3 +2,3 @@
 
-- Status: Accepted (round 2 fixes applied; pending review round 2)
+- Status: Accepted. Review round 4 verdict: SHIP (`.reviews/tls-checker/round-4/verdict.md`)
 - Date: 2026-12-14
--- a/docs/adr/0003-checker-ui.md
+++ b/docs/adr/0003-checker-ui.md
@@ -4,5 +4,6 @@
   the follow-up fixes J-1 to J-7 and FU-1 to FU-3 (`.reviews/checker-ui/follow-up/verdict.md`), gate G-14 (closed,
-  `.reviews/checker-ui/g-14/verdict-pass4.md`) and gate G-15 (implemented, pending review). Public deployment, share links, mail and migration 0002 have their own gates
+  `.reviews/checker-ui/g-14/verdict-pass4.md`) and gate G-15 (closed,
+  `.reviews/checker-ui/g-15/verdict-pass7.md`). Public deployment, share links, mail and migration 0002 have their own gates
   (§6, §7, §8, §9).
-- Date: 2026-12-22 (gates G-14 and G-15)
+- Date: 2026-12-23 (gates G-14 and G-15)
 - Plan: [docs/plans/checker-ui.md](../plans/checker-ui.md)
@@ -347,2 +348,4 @@
 | G-12 | TE-checker-ui-r3-5, RED-checker-ui-r3-4 (INFO) | An ML-DSA leaf key no longer removes the certificate line from the OG image, `/g` or PDF. The line shows the key and says that the issuer chain was not assessed (EN/DE), unless the whole chain is reported. Tests: an ML-DSA key with a classical signature, and with an ML-DSA signature. Owner: builder. |
+
+Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".
 
@@ -374,2 +377,3 @@
 Also before launch: SPF/DKIM/DMARC, bounce handling and an EU DPA with the provider; legal review of `/privacy`.
+Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".
 
@@ -383,4 +387,6 @@
 | G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) | builder | Before the first production deployment, meaning the first `db:migrate` against a production database. Original condition: `migrate.ts` and `role-guard.ts` pin `search_path`; the advisory-lock call is schema-qualified; `schema_migrations` must be an ordinary table owned by the migration owner; the guard refuses CREATE on the database and also judges the rights of `qr_web` if the login can reach it. These parts are closed by `.reviews/checker-ui/g-14/verdict.md`. SEC-checker-ui-g14-1 (`migrate()` refuses a session whose role was switched) is closed by `.reviews/checker-ui/g-14/verdict-pass2.md`. SEC-checker-ui-p2b-1 (safe steps after a refusal) and p2b-2 (fixed isolation level) are closed by `.reviews/checker-ui/g-14/verdict-pass3.md`. SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (a planted table gives `failed`) and p3-3 (every form of a default role) are closed by `.reviews/checker-ui/g-14/verdict-pass4.md`. **Closed.** |
-| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. Also: SEC-checker-ui-p8-1 (INFO), p8-2 to p8-4 (LOW), p8-5 to p8-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass3.md`. **Implemented, pending review.** |
+| G-15 | SEC-checker-ui-g14-5 (LOW), SEC-checker-ui-p3-6 (INFO) | builder | Before the web app or the maintenance worker first runs in production: the stores (`share.ts`, `report-request.ts`, `snapshot-store.ts`) and `sweep.ts` qualify every table name with `public`. Tests: another login creates schemas named like the app login and the maintenance login, with tables of the same names; the sweep still deletes an expired row from `public.check_snapshots`, and the stores read and write `public`. Also (p3-6): `transaction()` in `pool.ts` handles an `error` event of a client that is in use. Test: the server ends the connection during a transaction; the call rejects, no `error` event is unhandled, the next query works, and `db:migrate` logs `failed`. Also: SEC-checker-ui-p5-1 (LOW), p5-2, p5-3 (INFO), JUDGE-checker-ui-p5-4 (LOW) and p5-5 (INFO), as in `.reviews/checker-ui/g-14-docs/verdict.md` section 5; p5-1 and p5-2 in any case before the migration owner of a production database is changed. Also: SEC-checker-ui-p6-1 to p6-3, p6-6 (LOW), p6-5, p6-7, p6-8 (INFO) and JUDGE-checker-ui-p6-9 (LOW), as in `.reviews/checker-ui/g-15/verdict.md`. Also: SEC-checker-ui-p7-1, p7-2, JUDGE-checker-ui-p7-6, p7-8 (LOW), SEC-checker-ui-p7-3 to p7-5 and JUDGE-checker-ui-p7-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass2.md`. Also: SEC-checker-ui-p8-1 (INFO), p8-2 to p8-4 (LOW), p8-5 to p8-7 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass3.md`. Also: SEC-checker-ui-p9-1, p10-1 (LOW), p10-2, p10-3, p11-2, p11-7 and p11-8 (INFO), as in `.reviews/checker-ui/g-15/verdict-pass4.md` to `verdict-pass6.md`. All these parts are closed; the last verdict is `.reviews/checker-ui/g-15/verdict-pass7.md`. **Closed.** |
 
+Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".
+
 No builder or reviewer writes the legal text for G-11; until the user supplies it, `/privacy` keeps its "Draft" banner. No waiver has
@@ -394,2 +400,4 @@
 
+Also required: the items with this or an earlier deadline in `docs/decisions/checker-ui.md`, "Open items after G-15".
+
 ## Consequences
--- a/docs/blockers/checker-ui.md
+++ b/docs/blockers/checker-ui.md
@@ -2,41 +2,20 @@
 
-Status: **open** (2026-12-23). Pass 4, the last of the 4 rounds in CLAUDE.md, ended with NOT SHIP. The user allowed a fifth pass (for
-SEC-checker-ui-p9-1) and a sixth pass (for SEC-checker-ui-p10-1) on 2026-12-23. Both points are closed, but pass 6 also ended with NOT SHIP,
-because of SEC-checker-ui-p11-2. The user then allowed a seventh pass, only for this point (option A below). Its fix is in the working tree and
-**under review**; no judge has ruled on it yet. The sections below describe the state after pass 6. At the time of this status nothing of G-15 was
-committed; the work was in the working tree of `feat/checker-ui`, on top of `4dde31b`.
+Status: **closed** on 2026-12-23 by `.reviews/checker-ui/g-15/verdict-pass7.md` (SHIP). Nothing is blocked by this file any more.
 
-Full rulings: `verdict-pass4.md`, `verdict-pass5.md` and `verdict-pass6.md` in `.reviews/checker-ui/g-15/`.
+## What it was
 
-## What is open
+Pass 4, the last of the 4 rounds in CLAUDE.md, ended with NOT SHIP. The user then allowed three more passes on 2026-12-23. Each was for one point
+in the README runbooks; no CRITICAL, HIGH or MEDIUM finding was open.
 
-One point, SEC-checker-ui-p11-2 (INFO): Definition of Done 6 (documents) is not met.
+| Pass | Point | Result |
+| --- | --- | --- |
+| 5 | SEC-checker-ui-p9-1: false text about an error of the key command | closed; p10-1 was new |
+| 6 | SEC-checker-ui-p10-1: a corrected address could delete the row of another person | closed; p11-2 was new |
+| 7 | SEC-checker-ui-p11-2: a false sentence about what the database server's log can hold | closed |
 
-README, "Before a runbook", step 5, said in pass 6: "The address itself does not get to `psql` or the database server." If the operator pastes the
-lines of step 4 as printed, with `request.txt`, although the value is an address, the address does get there. He sees `f`, starts again as the
-text says, finishes, and then reads this sentence, although the server's log can hold the address.
+No waiver was given.
 
-## Why it blocks
+## What stays open
 
-The recorded rule in `docs/decisions/checker-ui.md` (G-15, pass 1): a false statement in the documents is corrected before the commit, whatever
-its severity. SEC-checker-ui-p9-1 was blocked by it in the same way.
-
-## What is not open
-
-- No CRITICAL, HIGH or MEDIUM finding was open after pass 6. p8-1 to p8-8, p9-1, p10-1 and p10-3 are closed.
-- No erasure is recorded wrongly because of p11-2, and no product code has to change.
-- `npm run dod` passed on the tree of pass 6 (exit 0).
-
-## The proposed fix
-
-Section 3 of `verdict-pass6.md`: one sentence in step 5 of README, and `dod-docs.test.ts`. The judge wrote it, so somebody else must check it.
-
-## Options for the user
-
-- **A (recommended by the judge).** Allow a seventh pass, only for this fix: builder, independent reviewer, judge.
-- **B.** Commit without the fix, with a waiver of Definition of Done 6 for p11-2 in the user's own words. G-15 stays open, so the web app
-  and the maintenance worker must still not run in production.
-- **C.** Change the rule on false statements, record the change, then let a judge rule again.
-- **D.** Leave the change uncommitted. The G-15 fixes are then not on the branch.
-
-No waiver is recorded.
+Items with owner and deadline: `docs/decisions/checker-ui.md`, "Open items after G-15". The other gates in ADR 0003 §6 to §9 still apply. Closing G-15 does
+not approve a public or production deployment, share links or mail.
--- a/docs/decisions/checker-ui.md
+++ b/docs/decisions/checker-ui.md
@@ -544 +544,37 @@
 **Gate G-15:** closed only when p11-2 and p11-7 are fixed, somebody other than the judge has checked the fix, and a judge says SHIP. A further pass needs the user's decision. No waiver has been recorded for any gate.
+
+## Gate G-15, pass 7 (judge, 2026-12-23; source `.reviews/checker-ui/g-15/verdict-pass7.md`)
+
+Decision: **SHIP. Gate G-15 is closed.** SEC-checker-ui-p11-2, p11-7 and p11-8 are closed. The builder's difference from the pass 6 patch ("for example") is accepted: with the whole message in `request.txt`, the server's log
+also held a name and a street. No HIGH, CRITICAL or MEDIUM finding was raised, so none was rejected. The user allowed this pass; no waiver was given.
+
+| Finding | Severity | Ruling | Due |
+| --- | --- | --- | --- |
+| SEC-checker-ui-p12-1: no document says how long the database server's log is kept, or what to do with it after an erasure | INFO | ACCEPTED, not blocking | See "Open items after G-15" |
+| JUDGE-checker-ui-p12-2: ADR 0002 still had the status "pending review round 2", although round 4 ended with SHIP; a heading in `docs/decisions/tls-checker.md` still said "pending checker-ui review" | INFO | ACCEPTED | **Closed** with the G-15 commit |
+
+**Decisions:**
+
+- The sentences that the email address is not stored (README "PDF report" and retention table, ADR 0003 §1) and the row "Server logs (no IP address, no email address, no tokens)" on `/privacy` are **not false** because of the mistake in step 4 of the runbook. They say what the
+  app does with the address of a PDF request, and the code does that: the address goes only to the HMAC and to the mailer, never into a query or a log line. An erasure request is another source: its address is in our mailbox and in `request.txt` also without a mistake.
+- The rule of pass 6 (a sentence must be true in every situation in which the text itself brings the operator to it) does not lead to another result: step 5 was a statement about the runbook, read at its end; these are not.
+- "Server logs" on `/privacy` has no limit in its wording. What it covers is decided with the legal review for G-11; until then the page keeps its "Draft" banner.
+- p12-1 does not block: no sentence is false, and no erasure of rows is recorded wrongly. CLAUDE.md asks for a retention period for every table; a log is not a table, but it can hold personal data.
+
+### Open items after G-15
+
+ADR 0003 §6 to §9 refer to this list. The other gates there still apply.
+
+| Item | Owner | Deadline |
+| --- | --- | --- |
+| SEC-checker-ui-p11-1, p11-3 to p11-6: missing checks and advice in the runbooks (text) | builder | Before `SHARE_LINKS=enabled` or any mail transport in production, whichever is first |
+| SEC-checker-ui-p12-1: set a retention period for the database server's log; document it, and say in step 5 what to do if the log holds the value | operator (setting), builder (text) | The same |
+| `/privacy`: decide whether "Server logs" includes the logs of the database server and of a reverse proxy, and describe how requests that people send us are processed | **user**, with the legal review for G-11 | Before the first public deployment |
+| A silent Redis connection of the web app and `worker:tls` is not replaced | builder | Before the first public deployment |
+| The query for the rights of the maintenance login returns `t` (README, "Known limits") | operator | Before the maintenance worker first runs in production |
+| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before that; not a gate |
+| JUDGE-g14-1: the CI e2e and Semgrep jobs | builder, when the user decides | Before the first production `db:migrate` |
+| Supabase staging check | operator | Before the first production `db:migrate` |
+| SEC-checker-ui-p6-4: the source check misses most ways to forget a schema | builder | With G-13, before migration 0002 merges |
+
+No waiver has been recorded for any gate.
--- a/docs/decisions/tls-checker.md
+++ b/docs/decisions/tls-checker.md
@@ -228,3 +228,3 @@
 
-## Closed by checker-ui (builder, 2026-12-17; pending checker-ui review)
+## Closed by checker-ui (builder, 2026-12-17; the checker-ui review ended with SHIP in round 3)
 
--- a/docs/plans/checker-ui.md
+++ b/docs/plans/checker-ui.md
@@ -303,3 +303,4 @@
 
-24. **G-15 (from `docs/decisions/checker-ui.md`; implemented, pending review).** Points that differ from the gate text or from the verdicts:
+24. **G-15 (from `docs/decisions/checker-ui.md`; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Points that differ from the gate text or from the verdicts:
     - g14-5: the gate asks for table names with `public`. On 17.11 that was not enough: with a `search_path` that names another schema before
@@ -313,3 +314,4 @@
     - Not changed, for the judge: the sweep does not notice a login that is not a member of `qr_maintenance` (README, "Known limits").
-25. **G-15 pass 2 (from `.reviews/checker-ui/g-15/verdict.md` section 3; implemented, pending review).** Limits for an answer (p6-1), READ COMMITTED (p6-2),
+25. **G-15 pass 2 (from `.reviews/checker-ui/g-15/verdict.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Limits for an answer (p6-1), READ COMMITTED (p6-2),
     the runbooks and other text (p6-3, p6-5, p6-7, p6-8), roles for the whole test run (p6-6), the end of the worker (p6-9). Differences from the verdict's patch,
@@ -331,3 +333,4 @@
       Redis connections give up a command after 2 s, but a silent one is not replaced; `worker:tls` has no limit for a silent Redis connection.
-26. **G-15 pass 3 (from `.reviews/checker-ui/g-15/verdict-pass2.md` section 3; implemented, pending review).** Both workers start with `node --import tsx` and end after repeated
+26. **G-15 pass 3 (from `.reviews/checker-ui/g-15/verdict-pass2.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Both workers start with `node --import tsx` and end after repeated
     and group signals (p7-1, p7-8); the runbooks read the value from a file (p7-2); every transaction has a limit of 30 s for idle time (p7-6); a longer silence in one
@@ -344,3 +347,4 @@
     - Not changed, for the judge: if npm itself is stalled for more than 2 s, the signal that it passes on late counts as the second one and ends a running sweep.
-27. **G-15 pass 4 (from `.reviews/checker-ui/g-15/verdict-pass3.md` section 3; implemented, pending review).** Text and tests only, no product code: what a signal
+27. **G-15 pass 4 (from `.reviews/checker-ui/g-15/verdict-pass3.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** Text and tests only, no product code: what a signal
     does while a worker starts (p8-1), the directory, the key, `psql -X` and the editor's copies in the runbooks (p8-2 to p8-4, p8-6), the stricter limit of
@@ -358,3 +362,4 @@
       `retention/main.ts` say so now (a comment only; the program is unchanged).
-28. **G-15 pass 5 (from `.reviews/checker-ui/g-15/verdict-pass4.md` section 3; implemented, pending review).** The user allowed this pass on 2026-12-23, only for
+28. **G-15 pass 5 (from `.reviews/checker-ui/g-15/verdict-pass4.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
     p9-1. README "Before a runbook" and its tests only, no product code: quotes around both paths of the key command, and what an error of it means.
@@ -365,3 +370,4 @@
       is not set. It now says "which after step 2 still has".
-29. **G-15 pass 6 (from `.reviews/checker-ui/g-15/verdict-pass5.md` section 3; implemented, pending review).** The user allowed this pass on 2026-12-23, only for
+29. **G-15 pass 6 (from `.reviews/checker-ui/g-15/verdict-pass5.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
     p10-1, with the test change p10-3. README "Before a runbook", both runbooks and `dod-docs.test.ts` only, no product code. Differences from the verdict's
@@ -375,3 +381,4 @@
     - Step 1: a host with a dot at the end passes the check and matches no row.
-30. **G-15 pass 7 (from `.reviews/checker-ui/g-15/verdict-pass6.md` section 3; implemented, pending review).** The user allowed this pass on 2026-12-23, only for
+30. **G-15 pass 7 (from `.reviews/checker-ui/g-15/verdict-pass6.md` section 3; implemented; G-15 is closed by
+    `.reviews/checker-ui/g-15/verdict-pass7.md`).** The user allowed this pass on 2026-12-23, only for
     p11-2, with the test change p11-8. README "Before a runbook" step 5 and `dod-docs.test.ts` only, no product code. Difference from the verdict's patch,
~~~~

## 6. Commit message

```text
fix(checker-ui): protect stores, sweep and workers from planted tables and lost connections

Close gate G-15:

- The stores and the retention sweep name every table with public and
  every operator and function with pg_catalog, so look-alike objects of
  another login are not used.
- A connection that ends or goes silent makes the call fail instead of
  crashing the process or blocking it without limit. Transactions run at
  READ COMMITTED, and the server ends a lost one after 30 s.
- Both workers start with node --import tsx and end after SIGTERM or
  SIGINT once running work is done. worker:tls may wait without a limit
  if Redis does not answer; a second signal ends it.
- The erasure and takedown runbooks read the value from a file, check it,
  and start again from the first step after any mistake.
- Correct the review status in ADR 0002 and in the tls-checker decisions.

Judge verdict: SHIP (G-15 pass 7). Not tested on Linux, Supabase or a
pooler. The open items and their deadlines are in
docs/decisions/checker-ui.md, "Open items after G-15".

Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>
```

## 7. Open items

For the items without a gate row, the owner was recorded only in the verdicts; the deadlines were also in the decisions file, except for the recommended alert. The closing edits put both into `docs/decisions/checker-ui.md`.

| Item | Owner | Deadline |
| --- | --- | --- |
| p11-1, p11-3 to p11-6 | builder | Before `SHARE_LINKS=enabled` or any mail transport in production, whichever is first |
| p12-1 | operator (setting), builder (text) | The same |
| "Server logs" and requests that people send us, on `/privacy` | **user**, with G-11 | Before the first public deployment |
| A silent Redis connection of the web app and `worker:tls` | builder | Before the first public deployment |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before that; not a gate |
| JUDGE-g14-1 (CI e2e and Semgrep jobs) | builder, when the user decides | Before the first production `db:migrate` |
| Supabase staging check | operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6, p6-4 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

Only the user decides: when to fix CI, and whether to merge while it is red; the legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded, and none is needed for this commit.
