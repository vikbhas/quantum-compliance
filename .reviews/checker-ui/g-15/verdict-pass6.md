# Verdict: checker-ui, gate G-15, pass 6 (judge, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict-pass5.md`, `build-log.md` ("Pass 6"), `security-auditor-pass6.md`, README, both test files, `docs/blockers/checker-ui.md`, `docs/decisions/checker-ui.md`.

## Decision: NOT SHIP (FIX-AND-REREVIEW). Gate G-15 stays open.

- No CRITICAL, HIGH or MEDIUM finding was raised or is open. All DoD commands pass. The code is accepted.
- **p10-1 and p10-3 are closed.** The builder's text is better than the pass 5 judge's text and is accepted with all its changes.
- **One point is open: DoD 6 (documents).** One sentence in README, "Before a runbook", step 5, is false for an operator who made a mistake in step 4 and then did everything that the text says (p11-2). It causes no wrong erasure record. It blocks only because of the recorded rule on false statements.
- The blocker file is out of date (p11-7).
- The fix is one sentence and test lines, in section 3. A further pass needs the user's decision (section 6).

## 1. Status of p10-1 to p10-3

The judge typed the README commands into interactive bash 3.2 and zsh, own PostgreSQL 17.1 cluster, login that is a member of `qr_maintenance`. Same results in both. A is the right address, B another person.

| Case | Result |
| --- | --- |
| Pass 5 judge's recovery: B in step 2, `request.txt` corrected to A, then steps 3 and 4 | `t`, `DELETE 1`: **the row of B is gone**, A stays |
| Present text: B noticed in step 4, start again at step 1 | `t`, `DELETE 1`: only the row of A is gone |
| Address without a mistake | the same; the address is not in the server's log |
| Domain `example.eu` | the query shows `www.example.eu`; the `DELETE` removes only `example.eu` |
| Files with a zero byte, two lines, a quote | no other row deleted |

| Item | Status |
| --- | --- |
| p10-1 | **CLOSED.** "Start again at step 1" is right and complete: no old `key.txt` can be used. It is usable: one rule for every mistake, at the cost of a few repeated commands. The judge's text of pass 5 was wrong |
| p10-2 | **Closed as raised** (the text was put in place); out of date again, see p11-7 |
| p10-3 | **CLOSED**, on the evidence of builder and auditor: all four changes are found |

**Extent of the change: ACCEPTED.** It is larger than the patch, but stays in the same README section, its two runbooks and their test. No product code changed. The user was told. The host changes (exact host, dot at the end, which database, what to do after `DELETE 0`) concern the same defect: a recorded erasure that did not happen.

**The removal in step 5 stays unverified by hand. Accepted:** `runbook-key.test.ts` runs the README's `rm -r` in `bash` and `sh`, also with a space in the name, and passes. If step 1 fails in a deleted directory, the text says to stop. The judge did not try it.

## 2. Rulings

"Rows" means: before `SHARE_LINKS=enabled` or any mail transport in production, whichever is first. Until then the app stores no snapshot and no report request, so the runbooks have nothing to delete.
No item blocks the first production run by itself. G-15 must be closed before that run, and it stays open.

| ID | Severity | Ruling | Blocks this commit? | Deadline |
| --- | --- | --- | --- | --- |
| SEC-checker-ui-p11-1: wrong database: `t`, `DELETE 1`, the right row stays | LOW | **ACCEPTED** (text) | No | Rows |
| SEC-checker-ui-p11-2: "The address itself does not get to `psql` or the database server" | INFO | **ACCEPTED** | **Yes** | Before the G-15 commit |
| SEC-checker-ui-p11-3: `psql` reconnects without the `search_path` | INFO | **ACCEPTED** (text) | No | Rows |
| SEC-checker-ui-p11-4: no advice if `rm -r` fails | INFO | **ACCEPTED** (text) | No | Rows |
| SEC-checker-ui-p11-5: a wrong `DELETE` cannot be undone | INFO | **ACCEPTED** (text) | No | Rows |
| SEC-checker-ui-p11-6: order of step 5 | INFO | **ACCEPTED** (text) | No | Rows |
| SEC-checker-ui-p11-7: the blocker file | INFO | **ACCEPTED** | **Yes**, if committed as it is | Now, section 4 |
| SEC-checker-ui-p11-8: three changes not found by the tests | INFO | **ACCEPTED** (test) | No | With p11-2 |

Builder's list: blocker file = p11-7; step 5 = p11-2; `DELETE` = p11-5; database = p11-1; `rm -r` = p11-4; reconnect = p11-3. A new share link after a takedown is already gate G-9.

### p11-2

**Reproduced in both shells:** the two lines of step 4 pasted as printed, value an address: `f`, `DELETE 0`. Then a new start, as the text says: `t`, `DELETE 1`, the right row. The address is in the server's log (`log_statement = all`).

| Side | Argument |
| --- | --- |
| Not false | Step 2 says to use `key.txt`. A sentence about the result of a step assumes that the step was followed. Otherwise almost every sentence of a runbook would be false |
| False | The text provides for mistakes and brings the operator back to step 5. There the sentence has no condition, and it is wrong |

**Ruling: false.** The first argument is right as a rule: a sentence is not false only because somebody could ignore an instruction. But a sentence must be true in every situation in which the text itself brings the operator to it. Here the operator makes the mistake, does what the text says, finishes, and reads step 5.
The rule recorded for pass 1 then applies: "a false statement in the documents is corrected before the commit, whatever its severity".

- p9-1 was the same: "`key.txt` is then empty" was false after a mistyped directory, which the text also tells the operator to avoid. p2b-2 was false only with an unusual setting. A different ruling now would not be consistent.
- The mistake is likely: step 4 prints `request.txt` and says "Paste these two lines".
- INFO: the screen shows the address, and no erasure is recorded wrongly. The operator only gets a wrong statement on where personal data can be.
- The sentence is older than this pass, and earlier passes missed it. That does not make it true. The number of passes played no part.

### p11-1

**Reproduced in both shells.** Which rule decides: p6-3 and p8-3, "an operator who follows the runbook can record an erasure that did not happen". It is **not** met.

| Case | Did the operator follow the text? |
| --- | --- |
| p8-3 | Yes: the text did not say which key or that quotes do harm, and the list of checks did not name the key |
| p10-1 | Yes, after a mistake: the written instruction for that mistake led to the wrong row |
| p11-1 | **No:** step 3 names the right database, nothing in the text leads to another one, and the database is among the checks |

No sentence is false. So it is a missing check. The reason is not "an unusual condition" (p4-1): a wrong connection is not unusual. That is why it is LOW and has a deadline. The auditor's `\conninfo` is right: it shows database, login, host or socket, and port. The prompt is not enough if both databases have the same name.

### p11-3

- "An interruption" covers a lost connection, also if `psql` reconnects by itself. But `psql` reports success, so the operator may not see it as one. The text should name it.
- Reproduced: after the reconnect the `search_path` is `"$user", public`. In a default database the `DELETE` removes the right row. The case with planted operators is accepted on the auditor's evidence. It needs a changed `search_path` and a hostile login, so it does not block (p4-1).

### p11-4 to p11-6

Accepted by reading and on the auditor's evidence. Nothing is false; advice is missing or the order is unclear. For p11-4 use "the data may still be there", because a removal can fail in part.

### p11-7 and p11-8

- p11-7: CLAUDE.md asks for the file while the gate is open. Section 4 has the text for now. The verdict that closes G-15 must set it to closed in the same commit.
- p11-8 reproduced: 58 of 58 tests pass after each of the three changes. With section 3, one fails each time.

### Where the views differ

| Topic | Auditor | Judge | Ruling |
| --- | --- | --- | --- |
| p11-2 | `f` tells the operator to stop: do not block, but the judge should rule | The operator stops, starts again as told, and then reads a false sentence (p9-1) | Blocks |
| p11-7 | Normal closing work | The gate is not closed, so the file needs a new text now | Blocks if unchanged |

**Other false sentences:** the judge read the section and both runbooks again with the test above and found none.

## 3. The smallest change that closes p11-2 and p11-8

Tried in a scratch copy together with section 4: `npm run dod` **exit 0**, same number of tests and same coverage. With the present README the changed test fails. The three changes of p11-8 are found, and so is the removal of "also by mistake". It applies to the present tree (`git apply --check`).

~~~~diff
--- a/README.md
+++ b/README.md
@@ -425,7 +425,7 @@
    again at step 1, as described above.
 5. When you have finished, delete the directory that step 1 printed with `rm -r "<directory>"`, because it holds personal data. Also delete copies
    that your editor keeps elsewhere, for example in its local history. Then close the terminal, which after step 2 still has `EMAIL_HMAC_KEY`. The
-   address itself does not get to `psql` or the database server. A host or a computed key does, and the server's log can hold it.
+   database server's log can hold everything that step 4 read from a file, also by mistake: a host, a computed key or, from `request.txt`, an address.
 
 ### Runbook: Art. 17 erasure requests
 
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -497,12 +497,17 @@
     const before = part("### Before a runbook", "### Runbook: Art. 17");
     inOrder(before, ["one value at a time", "For the next value, and after a mistake or an interruption, also if you notice it only after a `DELETE`, leave `psql`, delete the directory as in step 5 and start again at step 1", "Do not correct or reuse the old files: an old `key.txt` gives no error, and the runbook can then delete the rows of another person, or none", "1. In a terminal", "without a dot at the end", "connected to the database of the web app that the request is about"]);
     expect(before).not.toMatch(/repeat this step|correct the file/);
+    // SEC-checker-ui-p11-2, reproduced: after `request.txt` in step 4 and a new start, the address is in the server's log.
+    inOrder(before, ["5. When you have finished", "The database server's log can hold everything that step 4 read from a file, also by mistake: a host, a computed key or, from `request.txt`, an address."]);
+    expect(before).not.toContain("does not get to `psql`");
     const runbooks = [part("### Runbook: Art. 17", "Then delete the 24 h Redis"), part("### Runbook: domain-owner takedown", "then answers 404 at once")];
     for (const runbook of runbooks) {
       inOrder(runbook, ["This deletes only this exact host", "`DELETE 0` means", "before you record success. If one of them was wrong, start again at step 1"]);
       expect(runbook).not.toContain("everything about a domain");
     }
-    inOrder(runbooks[0]!, ["If the value is the domain itself, this shows them", "SELECT DISTINCT host FROM public.check_snapshots WHERE host LIKE '%.' || :'value';", "`DELETE 0` means"]);
+    inOrder(runbooks[0]!, ["If the value is the domain itself, this shows them", "SELECT DISTINCT host FROM public.check_snapshots WHERE host LIKE '%.' || :'value';", "DELETE FROM public.report_requests WHERE recipient_key = :'value';", "`DELETE 0` means"]);
+    // SEC-checker-ui-p11-8
+    inOrder(runbooks[1]!, ["do the same for every other host of it; the runbook above shows how to find them", "Check the value, the database and the login before you record success"]);
   });
 
   it("G-15 is implemented and pending review, not closed", () => {
~~~~

- The new sentence is true for a host, a key and an address, with and without a mistake: the server's log of the judge's cluster held all three.
- The judge wrote this text, so somebody else must check it. The pass 5 judge's text was wrong. Therefore this is not a SHIP on condition that the patch is applied.
- The builder also adds plan item 30. p11-1 and p11-3 to p11-6 are not in the patch: each new sentence needs its own check, and they have time. The user may include them.
- **No closing edits are given,** because G-15 is not closed. Do not apply those in `verdict-pass3.md`. The verdict that closes the gate gives them with its own file name, then for plan items 24 to 30.

## 4. `docs/blockers/checker-ui.md`, complete new text

To be put in place now by the coordinator. It says what README said in pass 6, so it stays true when the fix is applied.

~~~~markdown
# Blocker: checker-ui, gate G-15

Status: **open** (2026-12-23). Pass 4, the last of the 4 rounds in CLAUDE.md, ended with NOT SHIP. The user allowed a fifth pass (for
SEC-checker-ui-p9-1) and a sixth pass (for SEC-checker-ui-p10-1) on 2026-12-23. Both points are closed, but pass 6 also ended with NOT SHIP,
because of SEC-checker-ui-p11-2. At the time of this status nothing of G-15 was committed; the work was in the working tree of
`feat/checker-ui`, on top of `4dde31b`.

Full rulings: `verdict-pass4.md`, `verdict-pass5.md` and `verdict-pass6.md` in `.reviews/checker-ui/g-15/`.

## What is open

One point, SEC-checker-ui-p11-2 (INFO): Definition of Done 6 (documents) is not met.

README, "Before a runbook", step 5, said in pass 6: "The address itself does not get to `psql` or the database server." If the operator pastes the
lines of step 4 as printed, with `request.txt`, although the value is an address, the address does get there. He sees `f`, starts again as the
text says, finishes, and then reads this sentence, although the server's log can hold the address.

## Why it blocks

The recorded rule in `docs/decisions/checker-ui.md` (G-15, pass 1): a false statement in the documents is corrected before the commit, whatever
its severity. SEC-checker-ui-p9-1 was blocked by it in the same way.

## What is not open

- No CRITICAL, HIGH or MEDIUM finding was open after pass 6. p8-1 to p8-8, p9-1, p10-1 and p10-3 are closed.
- No erasure is recorded wrongly because of p11-2, and no product code has to change.
- `npm run dod` passed on the tree of pass 6 (exit 0).

## The proposed fix

Section 3 of `verdict-pass6.md`: one sentence in step 5 of README, and `dod-docs.test.ts`. The judge wrote it, so somebody else must check it.

## Options for the user

- **A (recommended by the judge).** Allow a seventh pass, only for this fix: builder, independent reviewer, judge.
- **B.** Commit without the fix, with a waiver of Definition of Done 6 for p11-2 in the user's own words. G-15 stays open, so the web app
  and the maintenance worker must still not run in production.
- **C.** Change the rule on false statements, record the change, then let a judge rule again.
- **D.** Leave the change uncommitted. The G-15 fixes are then not on the branch.

No waiver is recorded.
~~~~

## 5. Gates run by the judge

| Run | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` with `caffeinate -i`, this tree, run once | **exit 0** |
| The same in the scratch copy with sections 3 and 4 | **exit 0** |
| `npm run test:int` on 17.11 | **Not run.** By change time, only README, the plan, the blocker file, the decisions, two unit test files and review files are newer than `verdict-pass4.md`. `test:int` covers none of them, and it passed on 17.11 in pass 4 |

| DoD | This tree |
| --- | --- |
| 1 | Lint, typecheck: pass. Web 48 files / 709 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed |
| 2, 3 | Go vet, tests, coverage (98.2%), OpenSSL cross-check: pass. 0 vulnerabilities; `govulncheck`: none |
| 4 | 332 rules, 492 files, 0 findings; no leaks; `dod:committable` OK for 553 files |
| 5 | No open HIGH or CRITICAL |
| 6 | **Not met**: p11-2, p11-7 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. No command was refused. All committable files were the same before and after the first run.

**Failures of the judge's own scripts, not of the README:** the first cluster setup stopped because `schema_migrations` was missing; the first start of the script used a wrong order of bash options; the next run sent the random test key before the echo was off, so it was on the scripted terminal (not in the output). The address case was then repeated in both shells: the key was not on the screen.

**Acceptance criteria (plan §8):** the suites that cover them pass, but the documentation criterion is not met.

**Not tested:** the removal by hand; an editor with its own window; the Redis part of the runbooks; Linux, `dash`, bash 5; 17.11 in this pass; Supabase; CI. `mktemp` was replaced by a wrapper that puts the directory in the scratch directory, and the directory was renamed instead of deleted.

## 6. Open items and the user's decision

| Item | Owner | Deadline |
| --- | --- | --- |
| p11-2 and p11-8, section 3 | builder, an independent reviewer, the judge; **only after the user has decided** | Before the G-15 commit |
| p11-7, section 4 | coordinator | Now |
| p11-1, p11-3 to p11-6 | builder | Before `SHARE_LINKS=enabled` or any mail transport in production, whichever is first |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before that; not a gate |
| A silent Redis connection of the web app and `worker:tls` | builder | Before the first public deployment |
| JUDGE-g14-1 (CI e2e and Semgrep jobs); Supabase staging check | builder, when the user decides; operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6, p6-4 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

| Option | What it means |
| --- | --- |
| **A. Allow a seventh pass, only for section 3** (the judge recommends this) | The builder applies the patch, an independent reviewer checks it, the judge rules and gives the closing edits |
| B. Commit without the fix | The user records a waiver of DoD 6 for p11-2 in their own words. G-15 stays open, so the app and the worker still must not run in production. Section 4 is needed before the commit |
| C. Change the rule | For example: a false sentence in a runbook blocks only if it can lead to a wrong action or record. p11-2 would then not block. The change must be recorded first, and a judge must then rule again |
| D. Leave the change uncommitted | Nothing gets worse, but the fixes of G-15 are not on the branch |

"Commit it once the judge says SHIP" does not apply to this verdict. Also only the user: when to fix CI, and whether to merge while it is red; legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
