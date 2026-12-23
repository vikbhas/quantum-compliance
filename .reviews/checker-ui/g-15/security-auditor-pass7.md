# Security audit: checker-ui, gate G-15, pass 7 (2026-12-23)

Reviewer: a new security-auditor, not involved in earlier passes. Tree: `feat/checker-ui`, uncommitted on `4dde31b`. Scope: SEC-checker-ui-p11-2 with p11-8.

## Result

- No CRITICAL, HIGH, MEDIUM or LOW finding. One new INFO finding (p12-1), older than this pass; I do not think it blocks the commit.
- **p11-2 is fixed.** The new sentence was true in every case tried. "for example" is needed.
- **p11-8 is fixed.** All mutations of the p11-8 texts are found.
- The other "not stored" sentences are, in my opinion, not false (section 4). The judge has to rule on this.

## 1. Is step 5 true?

Yes. Own PostgreSQL 17.1 cluster (socket only), login that is a member of `qr_maintenance`, `log_statement = all`. All commands were taken from the README by a script and typed into interactive bash 3.2 and zsh 5.9, including `read -rs` and the `rm -r` of step 5. 12 cases per shell, same result in both. A is the right address, B another person.

| Case | `ok` | Final result | In the server's log |
| --- | --- | --- | --- |
| Host (this command is the same in both runbooks) | t | `DELETE 1` | host |
| Address, `key.txt` | t | `DELETE 1`, only A gone | key of A; no address |
| Address, `request.txt` by mistake, new start | f, then t | only A gone | **address**, key |
| Takedown: address saved instead of the host, new start | f, then t | right host gone | **address**, host |
| Whole message in `request.txt`, read by mistake, new start | f, then t | only A gone | **address, name, street**, key |
| Whole message, empty `key.txt`, new start | f, then t | only A gone | key only |
| Key of B, noticed in step 4, new start | t, then t | only A gone, B stays | both keys |
| Host, `key.txt` (missing), new start | f, then t | right host gone | host |
| `psql` started in `apps/web`, new start | f, then t | only A gone | key only |
| Address, `request.txt`, `DELETE` typed although `f` | f | `DELETE 0`, nothing gone | **address** |
| Address with an invalid byte | error | nothing gone | not the address |
| Address, zero byte, more text | f | nothing gone | address; not the text after the zero byte |

- Other settings (zsh only): with `log_statement = none` no value was in the log; with `log_min_duration_statement = 0` the address was. So "can hold" is right.
- With an invalid or zero byte the log holds less than the file. The sentence then says too much, not too little. "Can" covers this, and I do not count it as false.
- The rest of step 5 is true: `rm -r` removed exactly the directory of step 1 each time. `EMAIL_HMAC_KEY` was never on the screen or in the server's log. The history file of `psql` holds the commands, not the values.

## 2. Wrong record, or wrong person's data without noticing?

Not found, apart from the accepted items p11-1 and p11-3 to p11-6. This change makes none of them worse: it changes no command, order or check. After each mistake above, the new start removed the right row and no other. A wrong person's row is deleted only if the operator confirms the wrong address in `request.txt` himself.

## 3. The test

Scratch copy, test file of this pass against that of pass 6. The README of pass 6 makes the new test fail (1 of 58).

| Mutation of the README | New test | Old test |
| --- | --- | --- |
| Sentence removed; "does not hold"; no "also by mistake"; no "for example"; no address; `key.txt` for `request.txt` (6) | 6 found | 0 found |
| The old false sentence added again | found | not found |
| Takedown: advice on other hosts removed; database and login removed from the checks (2) | 2 found | 0 found |
| Art. 17: `DELETE` for an address moved after `DELETE 0`; its condition changed (2) | 2 found | 0 found |
| Art. 17: `DELETE` for an address removed | found | found (by the count of 3) |
| Condition of the host `DELETE` changed, each runbook (2) | 2 found | 2 found |
| A **differently worded** false sentence added after the right one (2) | **not found** | not found |

The last row is the normal limit of a test that compares text. It is not a finding, but a passing test does not prove that the paragraph is true. The p11-8 assertions are sound: each is tied to its own runbook and to the order.

## 4. The builder's doubt: other "not stored" sentences

| Place | Text |
| --- | --- |
| README, "PDF report (double opt-in)" | "There is no marketing consent and the address is never stored: the request row holds only a 64-hex `recipient_key`" |
| README, retention table | "Email address \| Not stored (used only to send one email)" |
| ADR 0003 §1, retention table | "Email address \| Not stored anywhere (used only for the one send)" |
| `/privacy`, retention table | "Your email address for a PDF request" ... "Used only to send one email; not stored" |
| `/privacy`, retention table | "Server logs (no IP address, no email address, no tokens)" ... "14 days" |

**Opinion: none of them is false because of the operator's mistake. They do not block.**

- The first four are about the address that a visitor enters for a PDF request, and say so ("used only to send one email", "for a PDF request"). By reading `handlers.ts`, that is true: the address goes only to `recipientKey` and `mailer.send`; the row and the log lines get the key or its first 16 characters. `log.ts` also drops `email`.
- An erasure request is another source: the person writes to us. That address is in our mailbox and in `request.txt` **also without a mistake**. If these sentences covered it, they would be false in the normal case too, and correcting the runbook could not help. So that is not their meaning.
- The judge's test for p11-2 was: true in every situation in which the text itself brings the operator to it. Step 5 is a statement about the runbook, read at its end. The runbook leads to none of these sentences.

**Strongest argument against:** the "Server logs" row has no such limit. A data subject can read it as covering the database server's log. After the mistake, and with statement logging on, it is then not true for that person. I would still not block: the row describes what the app writes, the page is a draft, and nothing public runs before G-11 (legal review of `/privacy`). I recommend that the review for G-11 looks at two points: the notice does not mention the processing of requests that people send us, and whether "Server logs" includes the database server's log (see p12-1). If the judge reads the row broadly, the smallest correction is "Logs of the web app" instead of "Server logs". That is product code and needs its own check.

## 5. Which files changed

Established by hash, against a list of SHA-1 values of the 28 changed tracked files that was in the scratchpad from pass 6 (15:31):

- 24 of 28 are identical. The others are README, `dod-docs.test.ts`, the plan and the decisions file.
- With this pass's edits taken out, README, `dod-docs.test.ts` and the plan have **exactly** the hashes of pass 6. So nothing else in them changed.
- `docs/decisions/checker-ui.md` has the change time 15:54, during the pass 6 verdict, and got the section of that verdict. It is not from this builder.
- The blocker file differs from the text in section 4 of `verdict-pass6.md` only in the status paragraph.
- Untracked files are not in the list. By change time, none of the product or test files is newer than 09:51 on 2026-12-23. That is weaker evidence.
- Nothing is staged; HEAD is `4dde31b`.

Plan item 30, the status paragraph and the "Pass 7" section of the build log are true where I checked them. I repeated its log table, the `log_statement = none` result, 58 of 58 and 74 of 74, the red run and the count of 554 files. I did not repeat its coverage, lint and typecheck runs.

## 6. Secrets and personal data

None found in the five changed files: gitleaks (no leaks), Semgrep (113 rules, 0 findings on the four files other than the build log), and a search for addresses, long hex values, phone numbers and home directories. `npm audit --audit-level=moderate`: 0 vulnerabilities. `govulncheck`: none.

## Finding

### [INFO] The runbook names the database server's log, but no document says how long it is kept or what to do with it
- ID: SEC-checker-ui-p12-1
- Severity: INFO
- Location: README.md, "Before a runbook", step 5 (lines 427-429); "Runbook: Art. 17 erasure requests"
- Evidence: step 5 says that the log "can hold" a host, a key or an address, and gives no action. A search of README, ADRs, plans, decisions, CHANGELOG and `.env.example` for `log_statement`, database log, log sink and "14 days" finds a period only for the app's log ("set the log sink's retention to 14 days", README lines 121-122), none for the log of PostgreSQL.
- Impact: after an Art. 17 erasure, the host or key, and after a mistake the address, can stay in the database server's log for an undefined time. The operator learns this but not what to do. No erasure of rows is recorded wrongly. It needs statement logging, or a duration limit that the statement exceeds; with `log_statement = none` and no such limit nothing was in the log.
- Reproduce: section 1, third row; then search the server's log for the address.
- Fix: before `SHARE_LINKS=enabled` or any mail transport in production, set and document a retention period for the database server's log, and say in step 5 that the operator records the mistake and checks that log. Consider it together with G-11.
- Confidence: high for the missing text; medium for the impact, because the log settings of the production server are not known.
- Existed before this pass: yes. The old sentence also said that the log can hold a host or a key. The new text only makes it visible. No sentence is false, so the rule on false statements does not apply.

## Not tested

- The full `npm run dod` (left to the judge): `test:int`, e2e, coverage, lint, typecheck, the Semgrep run on all files. I ran only the two README tests (74 of 74).
- PostgreSQL 17.11, Supabase and its log settings, `pgaudit`, `pg_stat_statements`; CI; Linux, bash 5, `dash`.
- An editor with its own window: the script wrote `request.txt`. The Redis part of the runbooks.
- The accepted items p11-1 and p11-3 to p11-6 were not reproduced again.
- The app's handling of the address was read, not run.

**Limits of my own runs:** `mktemp` was a wrapper that puts the directory in the scratch directory. The first zsh run stalled because my script did not recognise the prompt; I stopped it by process id, corrected the script and repeated all zsh cases. In the bash runs my script set its own `PATH`, which left out this environment's protective wrapper for `rm`. I had not intended that. Those runs deleted only the directories that they had created, and the zsh runs used the wrapper. No command was refused. The cluster was stopped and my scratch directory removed.
