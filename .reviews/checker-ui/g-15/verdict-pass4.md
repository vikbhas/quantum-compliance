# Verdict: checker-ui, gate G-15, pass 4, the last one (judge, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Inputs: `verdict-pass3.md`, `build-log.md` ("Pass 4"), `security-auditor-pass4.md`, the diff, ADR 0003, `docs/decisions/checker-ui.md`.

## Decision: NOT SHIP (FIX-AND-REREVIEW). Gate G-15 stays open.

- No CRITICAL, HIGH or MEDIUM finding was raised or is open. All DoD commands pass. The code is accepted.
- p8-1 to p8-8 are closed, and the builder's six differences are accepted.
- **One point is open: DoD 6 (documents).** Two lines in README, "Before a runbook", step 2, are false in some cases (p9-1). The recorded rule has no exception for rare or harmless cases.
- The fix is text and tests only. It is in section 3; `npm run dod` passes with it in a scratch copy.
- This was pass 4 of at most 4. What happens next is the user's decision (section 6).

## 1. Items from pass 3

| Item | Status | Judge's evidence |
| --- | --- | --- |
| p8-1 | **CLOSED** | Real npm commands, signal to the group, both signals. Maintenance worker: 130 / 143 at 0.1 and 0.25 s and with Redis silent or stopped; 0 from 1.5 s. `worker:tls`: the same, but with Redis silent or stopped still running after 4 s, second signal: 130 / 143. Two mutations of the workers: 2 tests fail each |
| p8-2 | **CLOSED** | Old line, `;` instead of `&&`, and `rm -r` without quotes: 3 tests fail each |
| p8-3 | **CLOSED** | README commands on 17.11: key in quotes and key of another environment give `t`, `DELETE 0`; key of 31 characters: error, `f`; changed key: new, then old, `DELETE 1` twice. The text says all of this |
| p8-4 | **CLOSED** | `AUTOCOMMIT off`: without `-X`, `DELETE 1` and the row stays; with `-X` it is gone |
| p8-5 | **CLOSED** | Login with `3s`: `30s` in the transaction, `3s` afterwards |
| p8-6 | **CLOSED** | By reading |
| p8-7 | **CLOSED** | Old expression, and an import in a product file: 1 test fails each |
| p8-8 | **CLOSED** | `7s` set on `qr_web`: a member shows `0`, and `30s` in the transaction |

**Not vacuous:** 21 mutations of documents, commands and the import expression, each found. Control: 75 of 75 passed.

**The builder's differences 1 to 6: all ACCEPTED.** 1 and 4 correct sentences of the pass 3 judge that were false. 5: worker killed twice during the scheduled sweep; the third one ran the job after 60.6 s, logged `ok` and deleted the expired row. 6: by reading, 24 h to confirm plus 7 days.

**`retention/main.ts`, not on the pass 3 list: ACCEPTED.**

- The comment is true. BullMQ 6.7.14 (`moveStalledJobsToWait-9.js`) fails a job over the limit only if `not isRepeatableJob`; see also difference 5. For a job added by hand: the auditor's run.
- "A comment only" cannot be proven by comparison, because the judge has no copy of the pass 3 file. It rests on the build log. The judge read the whole file as it is now, and its integration tests pass, so the ruling does not depend on that.

## 2. Rulings

| ID | Severity | Ruling | Blocks this commit? | Blocks production? | Deadline, gate |
| --- | --- | --- | --- | --- | --- |
| SEC-checker-ui-p9-1: step 2 has the directory without quotes, and says something false about errors | **LOW** (auditor: INFO) | **ACCEPTED** | **Yes**, for the sentence | Not by itself: mail is off there. But G-15 must be closed before the first run, and it stays open | Before the G-15 commit |
| SEC-checker-ui-p9-2: a `mktemp` that reports success and prints nothing | INFO | **REJECTED** (not a defect) | No | No | none |

### p9-1

The README says: "If it prints an error, stop: the file is missing or does not hold exactly one valid address, or `EMAIL_HMAC_KEY` is shorter than 32 characters. `key.txt` is then empty." The judge ran the command as it stands there in bash 3.2, zsh and `sh`; same results in all three:

| Case | Error | One of the named causes? | `key.txt` |
| --- | --- | --- | --- |
| Name with a space | "not one valid address" | **No**: the file is there and right | **Does not exist** |
| The same, and a file with the first part of the name exists | the same | **No** | **Does not exist**; the operator's file is emptied |
| Name mistyped (found by the judge) | "No such file or directory" | Yes, missing | **Does not exist** |
| Terminal still in the directory of step 1 (found by the judge) | "Cannot find package 'tsx'" | **No** | Empty |

- **The rule:** "a false statement in the documents is corrected before the commit, whatever its severity" (`docs/decisions/checker-ui.md`, G-15 pass 1). p6-5 was blocked by it although "nobody is harmed". p2b-2 was blocked although its sentence was false only with an unusual database setting.
  So neither "harmless" nor "rare" is an exception. And the last two cases need no unusual system: step 1 itself moves the terminal out of `apps/web`.
- **Why p4-1, p8-2 and p8-4 are different:** they did not block alone, because there a warning was missing and no sentence was false. The missing quotes alone would not block either, by the same reasoning.
- **p7-4 is different too:** that sentence said "probably". The new text says "Usual causes".
- **LOW, not INFO:** an operator's own file can be lost, as in p8-2. On macOS it did not happen, because `mktemp -d` ignored `TMPDIR` (repeated by the judge).
- **No erasure is recorded wrongly:** the command fails, and `ok` is `f`.
- The sentence was already there in pass 3, and judge and auditor missed it. That does not make it true. The number of passes and the size of the fix played no part.

### p9-2

Reproduced in bash and zsh: the current directory is printed, exit code 0. Rejected, because nobody knows a real `mktemp` that does this, no sentence is false, and every realistic failure stops with exit code 1. `[ -n "$dir" ] &&` may be added, but is not required.

### Where the views differ

| Topic | Auditor | Judge | Ruling |
| --- | --- | --- | --- |
| p9-1, commit | The instruction "stop" is right and nothing is recorded wrongly: do not block | The explanation after it is false, also in ordinary cases, and the rule has no exception | Blocks |
| p9-1, severity | INFO | Loss of an operator's file, as in p8-2 | LOW |

## 3. The smallest change that closes p9-1

Tried in a scratch clone of this tree: `npm run dod` **exit 0** (web 48 files / 708 tests, shared 9 / 309, `test:int` 14 / 231, e2e 28 passed, same coverage, 0 findings, `dod:committable` OK). With the old README, 13 tests fail. By hand in the three shells: a name with a space gives the right key, and the other
file is unchanged. It applies to the present tree with `git apply`.

~~~~diff
--- a/README.md
+++ b/README.md
@@ -399,7 +399,8 @@
 
-   Then run this, with the directory from step 1. If it prints an error, stop: the file is missing or does not hold exactly one valid
-   address, or `EMAIL_HMAC_KEY` is shorter than 32 characters. `key.txt` is then empty.
+   Then run this, also in `apps/web`, with the directory from step 1 between the quotes. If it prints an error, stop, and do not use `key.txt`.
+   Usual causes: the command does not run in `apps/web`, the file is missing or does not hold exactly one valid address, or `EMAIL_HMAC_KEY` is
+   shorter than 32 characters.
 
    ```bash
-   node --import tsx -e 'const { EmailSchema } = require("@quantumready/shared"); const { recipientKey } = require("./src/server/checker-ui/rate-limit.ts"); const key = process.env.EMAIL_HMAC_KEY ?? ""; if (key.length < 32) throw new Error("EMAIL_HMAC_KEY is missing or too short"); const address = EmailSchema.safeParse(require("node:fs").readFileSync(process.argv[1], "utf8").replace(/\r?\n$/, "")); if (address.error) throw new Error("not one valid address"); process.stdout.write(recipientKey(address.data, key));' <directory>/request.txt > <directory>/key.txt
+   node --import tsx -e 'const { EmailSchema } = require("@quantumready/shared"); const { recipientKey } = require("./src/server/checker-ui/rate-limit.ts"); const key = process.env.EMAIL_HMAC_KEY ?? ""; if (key.length < 32) throw new Error("EMAIL_HMAC_KEY is missing or too short"); const address = EmailSchema.safeParse(require("node:fs").readFileSync(process.argv[1], "utf8").replace(/\r?\n$/, "")); if (address.error) throw new Error("not one valid address"); process.stdout.write(recipientKey(address.data, key));' "<directory>/request.txt" > "<directory>/key.txt"
    ```
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -432,3 +432,3 @@
     const before = part("### Before a runbook", "### Runbook: Art. 17");
-    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'dir="$(mktemp -d)" && cd "$dir" && pwd', "If it prints an error or no directory, stop. Otherwise save the value", "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "If it prints an error, stop: the file is missing", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`", "Otherwise stop", "delete the directory that step 1 printed with `rm -r \"<directory>\"`, because it holds personal data"]);
+    inOrder(before, ["Never type or paste it into `psql` or a shell, not even between quotes", 'dir="$(mktemp -d)" && cd "$dir" && pwd', "If it prints an error or no directory, stop. Otherwise save the value", "as `request.txt`: plain text, one line", "Use an editor with its own window", "is not shown and does not get into the shell history", "read -rs EMAIL_HMAC_KEY; export EMAIL_HMAC_KEY", "with the directory from step 1 between the quotes. If it prints an error, stop, and do not use `key.txt`", "Usual causes: the command does not run in `apps/web`, the file is missing", "a member of `qr_maintenance` and inherits its rights", "DELETE granted by hand is not enough", "`SET search_path = pg_catalog, pg_temp;` as the first line", "\\set value `cat request.txt` SELECT :'value' AS value, :'value' ~ '^[a-z0-9.-]+$' AS ok;", "Continue only if `ok` is `t`", "Otherwise stop", "delete the directory that step 1 printed with `rm -r \"<directory>\"`, because it holds personal data"]);
     for (const [from, to] of [["### Runbook: Art. 17", "Then delete the 24 h Redis"], ["### Runbook: domain-owner takedown", "then answers 404 at once"]] as const) {
--- a/apps/web/src/server/checker-ui/runbook-key.test.ts
+++ b/apps/web/src/server/checker-ui/runbook-key.test.ts
@@ -13,3 +13,3 @@
 const webDir = path.resolve(__dirname, "../../..");
-const command = /^ *(node --import tsx -e '.*' <directory>\/request\.txt > <directory>\/key\.txt)$/m.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))?.[1] ?? "";
+const command = /^ *(node --import tsx -e '.*' "<directory>\/request\.txt" > "<directory>\/key\.txt")$/m.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))?.[1] ?? "";
 const secret = randomBytes(32).toString("hex");
@@ -23,7 +23,7 @@
 
-function run(content: string | Buffer, hmacKey = secret) {
-  fs.writeFileSync(path.join(dir, "request.txt"), content);
+function run(content: string | Buffer, hmacKey = secret, at = dir) {
+  fs.writeFileSync(path.join(at, "request.txt"), content);
   vi.stubEnv("EMAIL_HMAC_KEY", hmacKey);
-  const { status, stderr } = spawnSync("sh", ["-c", command.replaceAll("<directory>", dir)], { cwd: webDir, encoding: "utf8" });
-  return { status, stderr, key: fs.readFileSync(path.join(dir, "key.txt"), "utf8") };
+  const { status, stderr } = spawnSync("sh", ["-c", command.replaceAll("<directory>", at)], { cwd: webDir, encoding: "utf8" });
+  return { status, stderr, key: fs.readFileSync(path.join(at, "key.txt"), "utf8") };
 }
@@ -87,2 +87,12 @@
 
+  it("SEC-checker-ui-p9-1: a directory with a space in its name: the same key, and no other file changes", () => {
+    const made = path.join(dir, "my files", "tmp.x");
+    fs.mkdirSync(made, { recursive: true });
+    fs.writeFileSync(path.join(dir, "my"), "own file");
+    expect(run("jane@quantumready.eu", secret, made)).toEqual({ status: 0, stderr: "", key: recipientKey("jane@quantumready.eu", secret) });
+    expect(fs.readFileSync(path.join(dir, "my"), "utf8")).toBe("own file");
+    fs.rmSync(path.join(dir, "my"));
+    fs.rmSync(path.join(dir, "my files"), { recursive: true });
+  });
+
   it.each(["", "short"])("EMAIL_HMAC_KEY %j: an error, no key", (hmacKey) => {
~~~~

- The judge wrote this patch, so somebody else must check it: the two sentences and the command in a terminal, with a normal name, a name with a space, a mistyped name and from the wrong directory; and that no other file changed.
- **Do not apply the closing edits of `verdict-pass3.md`.** They say that `verdict-pass4.md` closes the gate, and that is false. The verdict that closes G-15 gives them again with its own file name.

## 4. Gates run by the judge

| Run | Result |
| --- | --- |
| `DATABASE_URL=postgres://localhost:5432/postgres npm run dod`, first run | **exit 1**: `test:int` 230 of 231, one test over its limit of 90 s (184.7 s). Cause: the lid was closed, and the Mac slept for 158 s during this test (`pmset -g log`, 00:30:20); `caffeinate -i` does not prevent that. Not a defect of the product |
| The same, second run, same tree | **exit 0** |
| `npm run test:int`, 17.11 (CI image by digest, fresh container, data in memory, own Redis 7.2.7) | **exit 0**, 14 files / 231 tests (99.32 / 98.18 / 100 / 100), 158 s |
| `npm run dod` in the scratch clone with section 3 | **exit 0** |

| DoD | Second run |
| --- | --- |
| 1 | Lint, typecheck: pass. Web 48 / 707 (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100); `test:int` 14 / 231 (99.32 / 98.18 / 100 / 100); e2e 28 passed |
| 2, 3 | Go vet, tests, coverage (98.2%), OpenSSL cross-check: pass. 0 vulnerabilities; `govulncheck`: none |
| 4 | 332 rules, 487 files, 0 findings; no leaks; `dod:committable` OK for 548 files |
| 5 | No open HIGH or CRITICAL |
| 6 | **Not met**: p9-1 |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. No command was refused; one was not checked by the permission system because of a temporary fault and was accepted when repeated unchanged.

**Mistakes in the judge's own scripts:** in the first series of signals, SIGTERM ended the shell around npm, not the worker, so its exit codes were invalid; repeated without that shell. In the first run for difference 5, the second worker was killed too early; repeated. The failed DoD run left the test database `qr_int_181cbd5856a1` on the local server; the judge deleted it.

**Acceptance criteria (plan §8):** the documentation criterion is not met. The suites that cover the others pass.

**Not tested:** Linux, systemd, Docker as supervisor; bash 5; Supabase, poolers, TLS to PostgreSQL; CI; a real network failure; an editor with its own window.

## 5. Open items

| Item | Owner | Deadline |
| --- | --- | --- |
| p9-1, section 3 | builder, an independent reviewer, the judge; **only after the user has decided** | Before the G-15 commit |
| `docs/blockers/checker-ui.md` | coordinator, from this verdict | Now (CLAUDE.md) |
| Query for the rights of the maintenance login returns `t` | operator | Before the worker first runs in production |
| Alert if no `retention_sweep` line appears for an hour | operator | Recommended before that; not a gate |
| A silent Redis connection of the web app and `worker:tls` | builder | Before the first public deployment |
| JUDGE-g14-1 (CI e2e and Semgrep jobs); Supabase staging check | builder, when the user decides; operator | Before the first production `db:migrate` |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6, p6-4 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## 6. Only the user can decide

| Option | What it means |
| --- | --- |
| **A. Allow a fifth pass, only for section 3** (the judge recommends this) | The builder applies the patch, an independent reviewer checks it, the judge rules and gives the closing edits. G-15 can then close with nothing left open |
| B. Commit the tree as it is | The user records a waiver of DoD 6 for p9-1 in their own words. G-15 stays open until the sentence is corrected, so the app and the worker still must not run in production |
| C. Change the rule | For example: a false statement blocks only if following it causes harm. The change must be recorded first, and a judge must then rule again under the new rule |
| D. Leave the change uncommitted | Nothing gets worse, but the fixes of G-15 are not on the branch |

Also only the user: when to fix CI, and whether to merge while it is red; legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
