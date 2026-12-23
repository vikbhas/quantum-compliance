# Verdict: checker-ui, gate G-15, pass 5 (judge, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict-pass4.md`, `build-log.md` ("Pass 5"), `security-auditor-pass5.md`, README, both test files, `docs/blockers/checker-ui.md`, `docs/decisions/checker-ui.md`.

## Decision: NOT SHIP (FIX-AND-REREVIEW). Gate G-15 stays open.

- No CRITICAL, HIGH or MEDIUM finding was raised or is open. All DoD commands pass. The code is accepted.
- **SEC-checker-ui-p9-1 is closed.** Both differences of the builder are accepted.
- **One point is open: DoD 6 (documents).** README, "Before a runbook", step 4, gives an instruction for a wrong value that is not enough for an email address. An operator who does what it says can delete the row of another person and record an erasure that did not happen (p10-1).
- The fix is text and one test, in section 3. A further pass needs the user's decision (section 6).

## 1. Status of p9-1

**CLOSED.** The judge typed the README commands into interactive bash 3.2 and zsh, against an own PostgreSQL 17.1 cluster, as a login that is a member of `qr_maintenance`. Same results in both:

| Case | Error of step 2 | `key.txt` |
| --- | --- | --- |
| Normal name; name with a space, next to an own file with the first part of the name | none | right key; own file unchanged; `t`, `DELETE 1`, only the right row |
| Name mistyped | no such file or directory | does not exist |
| In the directory of step 1 | Cannot find package 'tsx' | empty |
| In the repository root | Cannot find module | empty |
| `request.txt` missing | ENOENT, names `request.txt` | empty |

Every error has a named cause, and "do not use `key.txt`" holds in every case. Key and address were not on the screen, and the address was not in the server's log.
Tests: without the quotes on either path 12 fail; without "do not use `key.txt`", without the mistyped directory, and with the old step 5, 1 fails each. Control: 73 of 73.

**Difference 1 (causes in step 2): ACCEPTED.** With a mistyped name the shell's error names `key.txt`, so the judge's "the file is missing" was unclear.

**Difference 2 (step 5, not on the pass 4 list): ACCEPTED.**

- It is right: after a host, `EMAIL_HMAC_KEY` was not set in either shell; after an address it was. The old sentence was false for a host.
- It is within the pass: the user allowed the pass for the README fix of DoD 6 in this section. The change is one clause of the same section, has no code, is disclosed in the build log and the plan, and removes a false statement that would have blocked the commit by itself. It is outside the exact patch, so the user is told here.

## 2. Rulings

| ID | Severity | Ruling | Blocks this commit? | Blocks the first production run? | Deadline, gate |
| --- | --- | --- | --- | --- | --- |
| SEC-checker-ui-p10-1: step 4 does not say that an email address needs step 2 again | **LOW** | **ACCEPTED** | **Yes** | Not by itself: mail is off there, so there are no rows for an address. But G-15 must be closed before that run, and it stays open | Before the G-15 commit; in any case before any mail transport in production |
| SEC-checker-ui-p10-2: `docs/blockers/checker-ui.md` describes the old README | INFO | **ACCEPTED** | **Yes**, if the file is committed as it is | No | Now, with the text in section 4 |
| SEC-checker-ui-p10-3: four changes of the README are not found by the tests | INFO | **ACCEPTED** (test) | No | No | With p10-1 |

### p10-1

**Reproduced in both shells:** address B in `request.txt`, steps 2 to 4; then address A in `request.txt` and only step 4 again: `ok` = `t`, `DELETE 1`, the row of B is gone, the row of A is still there. With step 2 repeated: only the row of A is gone.

| Side | Argument |
| --- | --- |
| Against blocking (p4-1, p8-2) | No sentence is false. In step 4, "the file" can be read as `key.txt`, which only step 2 can correct. A mistake of the operator comes first. So it is a missing warning |
| For blocking (p6-3, p8-3) | The operator does what the text says, sees `t` and `DELETE 1`, and records an erasure that did not happen |

**p8-3 decides.** The rules as recorded:

- *A false statement is corrected before the commit* (pass 1): does **not** apply. Step 4 is an instruction, and its condition is not false. The judge agrees with the auditor and the builder.
- *p6-3 and p8-3: "an operator who follows the runbook can record an erasure that did not happen"*: **applies.** The sentence "Otherwise stop, correct the file and repeat this step" exists for exactly this case, a wrong value. The operator corrects the file that he wrote, `request.txt`, and repeats "this step", which is step 4. That is the literal text.
- *p4-1, p8-2 and p8-4: "each needs an unusual condition on the operator's side"*: does **not** apply. Those were a hostile login with a default role and the Tab key, a failing `mktemp`, and `AUTOCOMMIT off`. A wrong address in the file is not unusual; the text itself provides for it. And p4-1 was called a missing warning because the commands were safe as written. Here the written instruction leads to the wrong deletion.

On the auditor's two arguments:

- *"The text can be read correctly."* Yes, but then it does not say how to correct `key.txt`, and nothing on the screen shows the operator that he read it wrongly. The builder's difference 1 was accepted for the same kind of doubt about "the file".
- *"A mistake of the operator comes first."* That was also so in p8-3: a wrong `EMAIL_HMAC_KEY`. It did not prevent the block.

One difference to p8-3 speaks against blocking: there, every listed check was truly met, and here "the value is the right one" is not. It does not help, because nobody can see that from a computed key.

**LOW, not higher:** the operator must first notice the wrong address and then repeat only step 4. The remaining row expires after at most 8 days. The other person loses a report request, not an account. **Not lower:** the wrong person's row is deleted, and the record is wrong.

The judge did not see this in passes 3 and 4. The number of passes, the size of the fix and the wish to commit played no part.

### p10-2

Confirmed by reading: the section "What is still open" gives a README text that is no longer there. DoD 6 covers this file too. CLAUDE.md asks for the file while the gate is open, so it is not deleted now. Section 4 has its new text. The verdict that closes G-15 must set it to closed, with its own file name, in the same commit.

### p10-3

Reproduced: 73 of 73 tests pass after each of the four changes. The test in section 3 finds all four.

### Where the views differ

| Topic | Auditor | Judge | Ruling |
| --- | --- | --- | --- |
| p10-1, commit | A missing warning (p4-1, p8-2): do not block, but compare with p8-3 | The written instruction leads to the wrong deletion, in the case that it is written for (p6-3, p8-3) | Blocks |

## 3. The smallest change that closes p10-1 and p10-3

Tried in a scratch copy of this tree, together with section 4: `npm run dod` **exit 0**, with the same number of tests and the same coverage. With the present README, the changed test fails. Each of the four changes of p10-3 is found, and so are two more changes of the new step 4. By hand in both shells: B, then A, with steps 2 to 4 repeated: only the row of A is gone; host with capitals, corrected, step 4 only: `f`, then `t`, `DELETE 1`, the right host. It applies to the present tree with `patch -p1` (checked with `--dry-run`).

~~~~diff
--- a/README.md
+++ b/README.md
@@ -417,4 +417,6 @@
 
-   Continue only if `ok` is `t` and the value is the right one. Then it is also safe in the names of Redis keys. Otherwise stop, correct the file and
-   repeat this step.
+   Continue only if `ok` is `t` and the value is the right one. Then it is also safe in the names of Redis keys. A computed key does not show whose
+   address it is, so check the address in `request.txt` instead. Otherwise stop. For a host, correct `request.txt` and repeat this step. For an email
+   address, leave `psql`, correct `request.txt` and repeat steps 2 to 4: without step 2, `key.txt` does not change, and the runbook can delete the
+   rows of another person.
 5. When you have finished, delete the directory that step 1 printed with `rm -r "<directory>"`, because it holds personal data. Also delete copies
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -432,3 +432,5 @@
     const before = part("### Before a runbook", "### Runbook: Art. 17");
-    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'dir="$(mktemp -d)" && cd "$dir" && pwd', "If it prints an error or no directory, stop. Otherwise save the value", "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "with the directory from step 1 between the quotes. If it prints an error, stop, and do not use `key.txt`", "Usual causes: the command does not run in `apps/web`, the directory is mistyped, `request.txt` is missing or does not hold exactly one valid address, or `EMAIL_HMAC_KEY` is shorter than 32 characters", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`", "Otherwise stop", "delete the directory that step 1 printed with `rm -r \"<directory>\"`, because it holds personal data", "Then close the terminal, which after step 2 still has `EMAIL_HMAC_KEY`"]);
+    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'dir="$(mktemp -d)" && cd "$dir" && pwd', "If it prints an error or no directory, stop. Otherwise save the value", "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "Then run this, also in `apps/web`, with the directory from step 1 between the quotes. If it prints an error, stop, and do not use `key.txt`", "Usual causes: the command does not run in `apps/web`, the directory is mistyped, `request.txt` is missing or does not hold exactly one valid address, or `EMAIL_HMAC_KEY` is shorter than 32 characters", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t` and the value is the right one", "A computed key does not show whose address it is, so check the address in `request.txt` instead", "Otherwise stop. For a host, correct `request.txt` and repeat this step. For an email address, leave `psql`, correct `request.txt` and repeat steps 2 to 4: without step 2, `key.txt` does not change", "delete the directory that step 1 printed with `rm -r \"<directory>\"`, because it holds personal data", "Then close the terminal, which after step 2 still has `EMAIL_HMAC_KEY`"]);
+    // SEC-checker-ui-p9-1, p10-3: false if the directory is mistyped.
+    expect(before).not.toContain("is then empty");
     for (const [from, to] of [["### Runbook: Art. 17", "Then delete the 24 h Redis"], ["### Runbook: domain-owner takedown", "then answers 404 at once"]] as const) {
~~~~

- The auditor's proposal was the starting point. Two things are different: it says to leave `psql` and to repeat steps 2 to 4, because after leaving `psql` the `search_path` line of step 3 is needed again; and it says what happens to `key.txt` without step 2.
- The judge wrote this text, so somebody else must check it, as in earlier passes. Therefore this verdict is not a SHIP on condition that the patch is applied.
- To be checked: step 4 in a terminal for a host and for an address, each with a wrong value that is then corrected; and that only these two files, the plan, the build log and the blocker file changed.
- The builder also adds plan item 29.
- **No closing edits are given,** because G-15 is not closed. Do not apply those in `verdict-pass3.md`. The verdict that closes the gate gives them with its own file name, now for plan items 24 to 29.

## 4. `docs/blockers/checker-ui.md`, complete new text

To be put in place now by the coordinator. It says what README said in pass 5, so it stays true when the fix is applied.

~~~~markdown
# Blocker: checker-ui, gate G-15

Status: **open** (2026-12-23). Pass 4, the last of the 4 rounds in CLAUDE.md, ended with NOT SHIP. The user allowed a fifth pass on
2026-12-23, only for SEC-checker-ui-p9-1. That point is closed, but pass 5 also ended with NOT SHIP, because of SEC-checker-ui-p10-1.
At the time of this status nothing of G-15 was committed; the work was in the working tree of `feat/checker-ui`, on top of `4dde31b`.

Full rulings: `.reviews/checker-ui/g-15/verdict-pass4.md` and `.reviews/checker-ui/g-15/verdict-pass5.md`.

## What is open

One point, SEC-checker-ui-p10-1 (LOW): Definition of Done 6 (documents) is not met.

README, "Before a runbook", step 4, said in pass 5: "Otherwise stop, correct the file and repeat this step." For an email address that is not
enough. If `request.txt` held a wrong but valid address, and the operator corrects it and repeats only step 4, `key.txt` still has the key of
the wrong address. `ok` is `t`, `DELETE 1` is shown, the row of another person is gone, and the right row is still there.

## Why it blocks

The recorded rule in `docs/decisions/checker-ui.md` (p6-3, p8-3): the commit is blocked if an operator who follows the runbook can record an
erasure that did not happen. A further pass needs the user's decision.

## What is not open

- No CRITICAL, HIGH or MEDIUM finding was open after pass 5. p8-1 to p8-8 and p9-1 are closed.
- No product code has to change.
- `npm run dod` passed on the tree of pass 5 (exit 0).

## The proposed fix

Section 3 of `verdict-pass5.md`: three sentences in step 4 of README, and `dod-docs.test.ts`. The judge wrote it, so somebody else must check it.

## Options for the user

- **A (recommended by the judge).** Allow a sixth pass, only for this fix: builder, independent reviewer, judge.
- **B.** Commit without the fix, with a waiver of Definition of Done 6 for p10-1 in the user's own words. G-15 stays open, so the web app
  and the maintenance worker must still not run in production.
- **C.** Change the rule on runbooks, record the change, then let a judge rule again.
- **D.** Leave the change uncommitted. The G-15 fixes are then not on the branch.

No waiver is recorded.
~~~~

## 5. Gates run by the judge

| Run | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` with `caffeinate -i`, this tree, run once | **exit 0** |
| The same in the scratch copy with sections 3 and 4 | **exit 0** |
| `npm run test:int` on 17.11 | **Not run.** By content-change time, the only committable files changed since `verdict-pass4.md` are README, the plan, the blocker file, the two unit test files and the review files. `test:int` covers none of them, and it passed on 17.11 in pass 4 |

| DoD | This tree |
| --- | --- |
| 1 | Lint, typecheck: pass. Web 48 files / 708 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed |
| 2, 3 | Go vet, tests, coverage (98.2%), OpenSSL cross-check: pass. 0 vulnerabilities; `govulncheck`: none |
| 4 | 332 rules, 490 files, 0 findings; no leaks; `dod:committable` OK for 551 files |
| 5 | No open HIGH or CRITICAL |
| 6 | **Not met**: p10-1, p10-2 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. No command was refused. All committable files, and the databases and roles of the local server, were the same before and after the first run.

**Mistakes in the judge's own scripts:** the first start used a role that did not exist, because zsh did not split a variable. In the next run the script did not read the terminal while it waited, so the echo was not off yet and the random test key was in the script's memory as shown; corrected, and all cases repeated.

**Acceptance criteria (plan §8):** the suites that cover them pass, but the documentation criterion is not met.

**Not tested:** Linux, `dash`, bash 5; an editor with its own window; Supabase; CI; the Redis part of the runbooks.

## 6. Open items and the user's decision

| Item | Owner | Deadline |
| --- | --- | --- |
| p10-1 and p10-3, section 3 | builder, an independent reviewer, the judge; **only after the user has decided** | Before the G-15 commit |
| p10-2, section 4 | coordinator | Now |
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
| **A. Allow a sixth pass, only for section 3** (the judge recommends this) | The builder applies the patch, an independent reviewer checks it, the judge rules and gives the closing edits |
| B. Commit without the fix | The user records a waiver of DoD 6 for p10-1 in their own words. G-15 stays open, so the app and the worker still must not run in production. Section 4 is needed before the commit |
| C. Change the rule | For example: a runbook blocks only if a sentence is false. The change must be recorded first, and a judge must then rule again |
| D. Leave the change uncommitted | Nothing gets worse, but the fixes of G-15 are not on the branch |

"Commit it once the judge says SHIP" does not apply to this verdict. Also only the user: when to fix CI, and whether to merge while it is red; legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
