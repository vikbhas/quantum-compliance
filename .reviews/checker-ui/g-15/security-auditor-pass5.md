# Security audit: checker-ui, gate G-15, pass 5 (security-auditor, 2026-12-23)

Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Own PostgreSQL 17.1 cluster in the scratch directory, macOS, bash 3.2.57, zsh 5.9, Node 22.23.5.

**Counts:** CRITICAL 0, HIGH 0, MEDIUM 0, LOW 1, INFO 2. **SEC-checker-ui-p9-1: closed.** I found no false sentence in README, "Before a runbook" and the two runbooks.

| ID | Severity | Kind | Blocks this commit | Blocks the first production run |
| --- | --- | --- | --- | --- |
| SEC-checker-ui-p10-1: step 4 does not say that an email address needs step 2 again | LOW | Possible improvement, no false statement | No, in my view; the judge should compare it with p8-3 | No (mail is off there) |
| SEC-checker-ui-p10-2: `docs/blockers/checker-ui.md` describes the old README in the present tense | INFO | False statement | Yes, if the file is committed as it is; normal closing work | No |
| SEC-checker-ui-p10-3: four changes of the README are not found by the tests | INFO | Possible improvement | No | No |

## Findings

### [LOW] Step 4 does not say that an email address needs step 2 again
- ID: SEC-checker-ui-p10-1
- Severity: LOW
- Location: README.md, "Before a runbook", step 4: "Continue only if `ok` is `t` and the value is the right one. [...] Otherwise stop, correct the file and repeat this step."
- Evidence, same in bash and zsh, runbook for an email address:

  | Start | Operator corrects `request.txt` and repeats only step 4 | Result |
  | --- | --- | --- |
  | Two addresses in the file, error of step 2 ignored | `key.txt` is still empty | `f`, `DELETE 0`; again and again, nothing deleted |
  | A wrong but valid address in the file | `key.txt` still has the key of the wrong address | **`t`, `DELETE 1`: the row of the other person is deleted, the right one stays** |
  | Either, with `request.txt` in step 4 instead of `key.txt` | - | `f`, `DELETE 0`, but the address is on the screen and in the server's log |
  | Either, with the command of step 2 repeated first | `key.txt` is new | `t`, `DELETE 1`, the right row |

- Impact: in the second case the operator can record an erasure that did not happen. It needs an operator who notices the wrong address after step 2 and does not compute the key again. Nothing on the screen helps, because nobody can see from a computed key whose address it is.
- Not a false statement: step 2 says to use `key.txt` instead of `request.txt` in step 4, so "the file" there is `key.txt`, and the only way to correct that one is step 2. "The value is the right one" is a condition, not a claim; it can be checked for a host, not for a key.
- For the judge: p8-3 blocked because an operator who follows the whole text can record an erasure that did not happen. Here the text can be read correctly, and a mistake of the operator comes first, so I see it nearer to p4-1 and p8-2 (a missing warning).
- Reproduce: write address B to `request.txt`, steps 2 to 4, write address A to `request.txt`, repeat step 4, then `DELETE`.
- Fix: "Otherwise stop, correct the file and repeat this step; for an email address, correct `request.txt` and repeat step 2 first. A computed key does not show whose address it is, so check `request.txt` before step 2."
- Confidence: high for the effect, medium for how likely it is

### [INFO] `docs/blockers/checker-ui.md` describes the old README in the present tense
- ID: SEC-checker-ui-p10-2
- Severity: INFO
- Location: docs/blockers/checker-ui.md:12-13, "What is still open"
- Evidence: "README, "Before a runbook", step 2, names three causes for an error of the key command and says that `key.txt` is then empty." README now names other causes and does not say that `key.txt` is empty. The paths "have no quotes" (same list) is no longer true either.
  The new status line itself is true. The sections "The proposed fix" and "Options for the user" are also out of date, and "Nothing of G-15 is committed" becomes false with the commit.
- Impact: none for operators; a reader looks for a problem that is gone.
- Reproduce: `grep -n "then empty" README.md docs/blockers/checker-ui.md`
- Fix: with the closing edits: status closed with the verdict's file name and the body in the past tense, or delete the file
- Confidence: high

### [INFO] Four changes of the README are not found by the tests
- ID: SEC-checker-ui-p10-3
- Severity: INFO
- Location: apps/web/src/lib/dod-docs.test.ts, list `before`
- Evidence: scratch copy, 73 of 73 tests still pass after each of these: "also in `apps/web`" deleted (the cause "does not run in `apps/web`" is checked); "`key.txt` is then empty." added again; "and the value is the right one" deleted; "correct the file and repeat this step" deleted.
- Impact: the old false sentence could come back unnoticed. Today's text is not affected.
- Reproduce: make one of these changes in a copy and run the two test files
- Fix: optional: `expect(before).not.toContain("is then empty")`, and the two parts of step 4 in the list
- Confidence: high

## 1. What changed since `verdict-pass4.md` (09:47:13)

By modification and by change time, without `node_modules`, `.git` and `.next`: `README.md`, `dod-docs.test.ts`, `runbook-key.test.ts`, `docs/plans/checker-ui.md`, `docs/blockers/checker-ui.md`, `build-log.md`, and generated, ignored files (coverage, `.e2e-outbox`, `test-results`, `tsconfig.tsbuildinfo`).
**No product code.** The newest product file is `retention/main.ts` (Dec 22, 23:43), from pass 4. The verdict's patch and the present text differ only in the builder's two differences and their tests. There is no copy of the pass 4 files, so what changed inside the README outside this section cannot be compared.

## 2. Steps 1 to 5, typed into interactive shells

Commands taken from the README, 19 cases in each shell, same results in both. "Going on" means that "stop" is ignored.

| Case | Error of step 2 | `key.txt` | Going on: `ok`, shown |
| --- | --- | --- | --- |
| Normal | none | right key | `t`, `DELETE 1`, only the right row |
| Name with a space; also next to an own file with the first part of the name | none | right key; own file unchanged | `t`, `DELETE 1` |
| Name mistyped | No such file or directory, names `key.txt` | does not exist | `f`, `DELETE 0` |
| Name mistyped, old `key.txt` there | the same | the old one | `t`, `DELETE 1`, row of the other person |
| In the directory of step 1 | Cannot find package 'tsx' | empty | `f`, `DELETE 0` |
| In the repository root | Cannot find module './src/server/...' | empty | `f`, `DELETE 0` |
| `request.txt` missing | ENOENT, names `request.txt` | empty | `f`, `DELETE 0` |
| Two addresses | not one valid address | empty | `f`, `DELETE 0` |
| Key of 31 characters; empty; `read` left out | missing or too short | empty | `f`, `DELETE 0` |
| Wrong key of 64 characters | none, as the text says | another key | `t`, `DELETE 0`, as the text says |
| Host: right, also in a directory with a space / capitals / a quote | - | - | `t`, `DELETE 1` / `f` / `f` |

- **Does the operator know to stop?** Yes: every failure of step 2 prints an error, and success prints nothing. Each cause is in the list. The fourth row shows why "do not use `key.txt`" is needed.
- **Other files:** size and times of every file in the repository were the same after each case. `rm -r` of step 5 removed only the directory of step 1.
- **Key and address:** not on the screen, not in the history of the shell or of `psql`. Server log (`log_statement = all`): host and computed key, as step 5 says; no secret; the address only from my own test data and from the third row of p10-1.
- `EMAIL_HMAC_KEY` after the steps: set after step 2, not set after a host.

## 3. The builder's two differences

1. **Causes in step 2: right, better than the patch.** With a mistyped name the shell's error names `key.txt`, so "the file is missing" was unclear.
2. **"which after step 2 still has": right.** For a host the variable was not set in either shell, so the old sentence was false there.

The two sentences of step 4: not false, can be improved (p10-1). Plan item 28 and the status line of the blocker file are true.

## 4. Tests

20 changes of the README in a scratch copy: 16 found, 4 not (p10-3). Found: quotes missing on either path or both, single quotes, `rm -r` without quotes, the limit of 32 in the command, "stop", "do not use `key.txt`", "between the quotes", each cause, "Usual", and step 5. Control: 73 of 73.

## Gates

| Command | Result |
| --- | --- |
| `npm run lint`; `npm run typecheck` | exit 0 each |
| `npm test` | exit 0; web 48 files / 708 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| `npm run semgrep` | exit 0, 332 rules, 489 files, 0 findings |
| `npm run dod:committable` | exit 0, 550 files, before this file was written; the result after that is in the hand-off report |
| `npm audit --audit-level=moderate`; `govulncheck ./...`; `gitleaks detect --no-banner --redact` | exit 0 each; 0 vulnerabilities; none; no leaks |

No command was refused.

**Failures of my own scripts, not of the README:** `db:migrate` was first called without the workspace; the first start of bash had its options in the wrong order; one script did not read the terminal and hung, was stopped by its process id and repeated. The hash of every committable file was the same before and after all runs.

## Not verified

- An editor with its own window: the script wrote `request.txt`. zsh ran without its line editor, so pasting there is not covered.
- Linux, `dash`, bash 5; PostgreSQL 17.11; Supabase; CI. `test:int`, e2e and the Go tests were not requested and not run.
- The Redis part of the runbooks, the 404 and the image cache: not repeated.
