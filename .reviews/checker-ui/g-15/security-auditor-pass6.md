# Security audit: checker-ui, gate G-15, pass 6 (security-auditor, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Own PostgreSQL 17.1 cluster in the scratch directory, macOS, interactive bash 3.2 and zsh, commands taken from the README.

**Counts:** CRITICAL 0, HIGH 0, MEDIUM 0, LOW 1, INFO 7.

**SEC-checker-ui-p10-1: closed.** The builder's reason for another text is right. I found no remaining case in which an operator who follows the text records an erasure that did not happen, or deletes another person's rows.
**p10-3: closed. p10-2:** the judge's text was put in place, but it is out of date again (p11-7).

| ID | Severity | Kind | Blocks this commit | Blocks the first production run |
| --- | --- | --- | --- | --- |
| p11-1: in the wrong database, a host gives `t` and `DELETE 1` | LOW | Possible improvement; nearest to the recorded rule | No | No |
| p11-2: step 5 says without a condition that the address does not get to `psql` | INFO | True if the text is followed, false after one mistake | No, in my view; the judge should rule | No |
| p11-3: `psql` reconnects without the `search_path` of step 3 | INFO | Possible improvement | No | No |
| p11-4: the text does not say what to do if `rm -r` fails | INFO | Possible improvement | No | No |
| p11-5: the text does not say that a wrong `DELETE` cannot be undone | INFO | Possible improvement | No | No |
| p11-6: the runbooks say to do all steps first, but step 5 belongs at the end | INFO | Unclear order, no false record | No | No |
| p11-7: the blocker file describes the replaced fix | INFO | False statement | Yes, if committed as it is; normal closing work | No |
| p11-8: three changes of the runbooks are not found by `dod-docs.test.ts` | INFO | Possible improvement | No | No |

## Findings

### [LOW] In the wrong database, a host gives `t` and `DELETE 1`
- ID: SEC-checker-ui-p11-1
- Severity: LOW
- Location: README.md, "Before a runbook", step 3, and the paragraph "`DELETE 0` means" of both runbooks
- Evidence: two databases `qr` and `qr_staging` with the same host, `psql` connected to `qr_staging`: `ok` = `t`, `DELETE 1`; the row in `qr` stays. Same in both shells.
- Impact: the erasure can be recorded although the row is still in the right database.
- Rule: not a case of it, in my view. Step 3 says which database, so this operator does not follow the text. In p8-3 every listed check was met; here "the database" is on the list and is wrong. But the list stands in the paragraph on `DELETE 0`, so after `DELETE 1` the operator may not read it.
- Reproduce: the same host in two databases; steps 1 to 4 and the `DELETE` in the wrong one
- Fix: in step 3: "Check it with `\conninfo`." It shows database, login, host and port.
- Confidence: high for the effect, medium for how likely it is

### [INFO] Step 5 says without a condition that the address does not get to `psql`
- ID: SEC-checker-ui-p11-2
- Severity: INFO
- Location: README.md, step 5: "The address itself does not get to `psql` or the database server."
- Evidence: address runbook, the two lines of step 4 pasted as printed, with `request.txt`: `ok` = `f`, `DELETE 0`, and the server's log (`log_statement = all`) has `SELECT 'alice@example.eu' AS value, ...`. With `key.txt`, as step 2 says, the address was not in the log.
- Impact: after this mistake the operator does not know that the address can be in the server's log.
- Rule: not a case of it, because `f` tells the operator to stop. If the judge reads the sentence as unconditional, the rule on false statements applies.
- Reproduce: as in the evidence
- Fix: "With `key.txt` in step 4, the address itself does not get to ...; with `request.txt` it does, and the server's log can hold it."
- Confidence: high

### [INFO] `psql` reconnects without the `search_path` of step 3
- ID: SEC-checker-ui-p11-3
- Severity: INFO
- Location: README.md, step 3
- Evidence: session ended by the server after step 4. The next statement shows "The connection to the server was lost. Attempting reset: Succeeded.", and `SHOW search_path` gives `"$user", public`.
  - Default database: the repeated `DELETE` gave `DELETE 1`, the right row.
  - Database with `search_path = h, pg_catalog, public` and planted operators in `h`: the planted function ran, `DELETE 0`, the row stays.
- Impact: only with a changed `search_path` on the database and planted operators, as in p6-3. "After an interruption [...] start again at step 1" covers it, if the operator sees a lost connection as an interruption.
- Reproduce: `pg_terminate_backend` on the session between step 4 and the `DELETE`
- Fix: "an interruption, such as a lost connection"
- Confidence: high

### [INFO] The text does not say what to do if `rm -r` fails
- ID: SEC-checker-ui-p11-4
- Severity: INFO
- Location: README.md, the rule before step 1, and step 5
- Evidence: an old directory was left in place, to stand for a failed removal; the removal itself was not run. Old directory as the input path of step 2: no error, `t`, `DELETE 1`, **the row of the other person**. As the output path: `f`, `DELETE 0`.
- Impact: personal data stays on the disk, and the protection of the new rule is gone. The wrong deletion also needs the wrong path in step 2, against "the directory from step 1", so it is not a case of the rule.
- Reproduce: as in the evidence
- Fix: "If `rm -r` prints an error, the data is still there: correct the name and run it again before you go on."
- Confidence: high

### [INFO] The text does not say that a wrong `DELETE` cannot be undone
- ID: SEC-checker-ui-p11-5
- Severity: INFO
- Location: README.md, "also if you notice it only after a `DELETE`"
- Evidence, same in both shells: after a wrong `DELETE 1` and a new start, the right row is gone too, and the other person's row does not come back. The text says neither this nor that it should be recorded.
- Impact: the wrong deletion may stay unrecorded. The right erasure is still done, so it is not a case of the rule.
- Reproduce: complete the runbook for address B, then start again for address A
- Fix: "This does not bring back rows that were deleted by mistake: record that too."
- Confidence: high

### [INFO] The runbooks say to do all steps first, but step 5 belongs at the end
- ID: SEC-checker-ui-p11-6
- Severity: INFO
- Location: README.md, both runbooks: "Do the steps in "Before a runbook" first. Then"
- Evidence: by reading. Step 5 deletes the directory and closes the terminal. "When you have finished" can mean the four steps or the runbook. In the first reading, `psql` is closed before the `DELETE`.
- Impact: a first-time reader has to start again; nothing is deleted or recorded wrongly.
- Reproduce: read the section in order
- Fix: "Do steps 1 to 4 [...] first", and step 5 "When you have finished the runbook"
- Confidence: medium

### [INFO] The blocker file describes the replaced fix
- ID: SEC-checker-ui-p11-7
- Severity: INFO
- Location: docs/blockers/checker-ui.md, "Why it blocks", "The proposed fix", "Options for the user"
- Evidence: "A further pass needs the user's decision", but the status line says that the user allowed it. "Section 3 of `verdict-pass5.md`: three sentences in step 4 of README", but README has another text.
- Impact: none for operators
- Reproduce: compare the file with README step 4
- Fix: with the closing edits of the verdict that closes G-15
- Confidence: high

### [INFO] Three changes of the runbooks are not found by `dod-docs.test.ts`
- ID: SEC-checker-ui-p11-8
- Severity: INFO
- Location: apps/web/src/lib/dod-docs.test.ts
- Evidence: scratch copy, 58 of 58 tests of this file still pass after each of these: takedown, "do the same for every other host of it" deleted; takedown, "the database" deleted from the checks; address command with `WHERE id =` instead of `WHERE recipient_key =`. Only this file was run on the changed README.
- Impact: today's text is not affected.
- Reproduce: make one of these changes in a copy and run the file
- Fix: add the three texts to the lists
- Confidence: high

## 1. What changed since `verdict-pass5.md` (10:32:46)

README and `dod-docs.test.ts` (15:28:10), plan and blocker file (15:30:07), `build-log.md` (15:35:51), and generated, ignored files (coverage, `.e2e-outbox`, `test-results`, `tsconfig.tsbuildinfo`). `docs/decisions/checker-ui.md` has the same second as the verdict. **No product code.**

## 2. The builder's reason

A is the right address, B another person. Same in both shells:

| Case | Result |
| --- | --- |
| A corrected in `request.txt` between steps 2 and 4: the patch's check of `request.txt` passes | `t`, `DELETE 1`, **row of B gone**, A stays |
| Correction not saved, steps 2 to 4 repeated | the same |
| Correction saved, steps 2 to 4 repeated | only the row of A gone |
| New text: start again at step 1 | only the row of A gone |

In the second case the file on the disk still holds B, so a check of the file, not of the editor window, would show it. The first case is enough to reject the patch's text.

## 3. The new text with ordinary mistakes

31 cases per shell, including those above and in the findings; same results in both.

| Mistake | `ok`, result | What the text says |
| --- | --- | --- |
| Second value saved in the old directory | ENOENT, `f`, `DELETE 0` | stop |
| Two addresses; Enter instead of the key | error, `f`, `DELETE 0` | stop |
| Wrong key | `t`, `DELETE 0` | check the key; after the new start `DELETE 1`, right row |
| Host command for an address, or the reverse | `t`, `DELETE 0` | check the command |
| Capitals, `%`, `_`, a quote, two lines, CRLF, empty | `f`, `DELETE 0` | stop |
| Host with a dot at the end | `t`, `DELETE 0` | step 1; check the value |
| Login with DELETE by hand | `t`, `DELETE 0` | check the login |
| Whole domain, each host from step 1 | every host of the domain gone, the others stay | - |

The random keys were not on the screen.

**`SELECT DISTINCT host`:** for `example.eu` it found every subdomain at any depth, and not `badexample.eu`, `example.eu.evil.org`, `www-example.eu` or `examplexeu`. A planted host with a dot at the end was not found; the app does not store such a host.
Its value handling is as safe as the `DELETE`'s: quotes stay data, and `%`, `_` and `\` give `f` in step 4. If the operator goes on after `f`, `%` and `_` act as wildcards, but it only reads. With the first line of step 3, no planted operator ran; without it, one did.
For the value `www.example.eu` it shows nothing. The text limits it to "the domain itself", so this is correct.

## 4. The builder's list

| Point | False? | Under the recorded rule? |
| --- | --- | --- |
| Step 5, the address | Only after a mistake (p11-2) | No |
| Failed `rm -r` | No, missing (p11-4) | No |
| Wrong `DELETE` | No, missing (p11-5) | No |
| Reconnect | No, missing (p11-3) | No |
| Wrong database | No, step 3 names it (p11-1) | No, but nearest |

I found no other false sentence in the section. The text can be followed without a contradiction, except for the order in p11-6. Plan item 29 is true where I tested it.

## 5. Tests

33 changes of the README in a scratch copy, `dod-docs.test.ts` only: 30 found, 3 not (p11-8). Among those found: all four of p10-3, the old step 4, and the patch's recovery. Control: 58 of 58.

## Gates

| Command | Result |
| --- | --- |
| `npm run lint`; `npm run typecheck` | exit 0 each |
| `npm test` | exit 0; web 48 files / 709 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run semgrep` | exit 0, 332 rules, 491 files, 0 findings |
| `npm audit --audit-level=moderate`; `govulncheck ./...`; `gitleaks detect --no-banner --redact` | exit 0 each; 0 vulnerabilities; none; no leaks |
| `npm run dod:committable` | run after this file was written; result in the hand-off report |

No command was refused.

**Failures of my own scripts, not of the README:** the first setup failed because zsh did not split a variable; the first walk-through did not find the directory name; the next one sent the random test key before the echo was off, so it was on the scripted terminal (not in my output); the one after that waited without reading the terminal and stopped. All cases were then repeated in both shells.

## Not verified

- The removal in step 5 by hand, step 1 in a deleted directory, and an old `psql` in a deleted directory. `runbook-key.test.ts` runs the README's `rm -r` and passed in `npm test`.
- `mktemp` was replaced by a wrapper that puts the directory in my scratch directory.
- An editor with its own window: the script wrote `request.txt`. zsh ran without its line editor.
- The builder's other counterexamples; the Redis part of the runbooks; the 404 and the image cache.
- Linux, `dash`, bash 5; PostgreSQL 17.11; Supabase and its pooler; CI. `test:int`, e2e and the Go tests were not requested and not run.
