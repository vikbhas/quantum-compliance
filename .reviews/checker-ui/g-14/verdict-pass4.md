# Verdict: checker-ui gate G-14, pass 4 (judge, 2026-12-21)

Tree: `feat/checker-ui`, uncommitted on `53b3a81`. Inputs: `verdict-pass3.md`, build log (Pass 4), `security-auditor-pass4.md`, decisions, plan §8 and items 19 to 22, ADR 0003, README, CHANGELOG, the diff.

## Decision: SHIP

- 0 accepted CRITICAL, HIGH or MEDIUM findings are open. All DoD commands pass. No documented statement that the judge or the auditor tested on 17.11 was false.
- The decision is for the tree exactly as it stands, plus this file and the pass-4 entry in `docs/decisions/checker-ui.md`. Nothing needs to change before the commit.
- Four accepted items stay open (1 LOW, 3 INFO), with a deadline: section 4.

**Gate G-14 is closed.** From the G-14 side, a first production `db:migrate` is allowed. Other conditions remain: section 5.

**The ADR gate row is true as it stands.** It calls p3-1 to p3-3 open and "closed when `verdict-pass4.md` says SHIP". This file says so, so the condition is met. The labels "pending review" and "Open" are now out of date;
they describe the review status, not what the software does. Section 4 updates them.

## 1. Findings of pass 3

The judge ran the commands taken from the README on PostgreSQL 17.11, with 1,352 operators planted in `template1` and `postgres`.

| ID | Status | Evidence |
| --- | --- | --- |
| p3-1 `template1` | **CLOSED** | After the documented replacement: `ok`, 0 planted operators, the hostile login could not create, `\d` harmless |
| p3-2 planted table | **CLOSED** | `failed`; server log `relation "check_snapshots" already exists`; the text now says stop and replace |
| p3-3 default role | **CLOSED** | Login, login in database, database, all logins: not `ok` before, `ok` after the matching step |
| p3-4 old owner | **CLOSED** for the text | Steps present and tested; an untrusted owner stays in G-13 (e) |
| p3-5 targets | **CLOSED** | Both commands name the server; the answer `n` dropped nothing |
| p3-6 lost connection | Sentence **CLOSED**; code recorded in **G-15** | See correction 1 |

## 2. The builder's six corrections to the judge's patch

**All six ACCEPTED.** The patch was false, silent or unsafe at these points. Every other added line of the patch is in the tree word for word.

| # | Correction | Judge's check |
| --- | --- | --- |
| 1 | "Nothing is applied, unless the connection ends during the final COMMIT" | Ended in `SyncRep`: exit 1, no log line, 0001 applied, next run `ok` / `none`. Ended during the lock wait: nothing applied, next run applied 0001 |
| 2 | Pin before granting a right | After the pin, Tab ran 0 planted calls (section 3, p4-1) |
| 3 | "Paste that line" | The same mechanism; Tab before the pin runs planted code. Typing the pin itself with Tab was not repeated |
| 4 | Empty server log: check `DATABASE_URL` and the network | Closed port: `failed` |
| 5 | Undo your own default role first | `failed` with `permission denied for schema public`; `ok` after `RESET role` |
| 6 | `PGOPTIONS='-c role=none'` for all logins | Plain `RESET`: `permission denied to alter setting`; with the option it worked, then `ok` |

## 3. Rulings on the audit

The judge reproduced all four. Each has its own root cause. Nothing was rejected or deferred.

| ID | Severity | Ruling | Blocks this commit? | Blocks the first production `db:migrate`? | Deadline |
| --- | --- | --- | --- | --- | --- |
| p4-1 no pin in the `role_switched` row | LOW | **ACCEPTED** | No | No on a new server used only by this app; **yes** on an upgraded or shared one | Before the web app or the maintenance worker first runs in production, together with G-15 |
| p4-2 a retired owner can give itself the data roles | INFO | **ACCEPTED** | No | No: a first run has no old owner | The same |
| p4-3 a lock timeout gives `failed` | INFO | **ACCEPTED** | No | No: the first run has no rows to lose | The same |
| p4-4 `ok` does not prove a clean database | INFO | **ACCEPTED** | No | No: the text already says that such objects are not checked, and step 4 finds them | The same |

Evidence:

- **p4-1:** complete commands: 0 planted calls. `ALTER ROLE mi` + Tab: 21 calls, hostile login superuser. `ALTER DATABASE ct` + Tab: 4 calls, superuser. With `PGOPTIONS`, `ALTER ROLE A` + Tab: 21 calls, superuser. After the pin: 0 calls.
- **p4-2:** with roles that the old owner had created, `GRANT qr_maintenance TO mi WITH SET TRUE; SET ROLE qr_maintenance; DELETE ...` was permitted after step 4. If the roles existed before, it was denied. `NOLOGIN` ended the login; the new owner still got `ok`.
- **p4-3:** `canceling statement due to statement timeout`; `ok` after the other session ended.
- **p4-4:** `ok` with all 1,352 planted operators still in `public`.

### p4-1: the arguments and the reasoning

| Side | Argument |
| --- | --- |
| For blocking | The harm is superuser rights. The builder fixed the same gap in the `failed` section in this pass. The fix is one sentence. The auditor wants it before the first production `db:migrate` |
| Against | The commands as written are safe and no sentence is false. It needs three things together: a hostile login that could create in the **other** database, a default role set by the operator, and the Tab key |

**Ruling on the commit: does not block.** By severity a LOW never blocks. Earlier passes blocked for LOW items under DoD 6 in two cases: a statement was false (g14-4, p2b-2, p3-2, p3-3, p3-6), or a documented command caused harm or failed
when run as written (p2b-1, p2b-3, p3-1). p4-1 is neither: it is a missing warning. The builder's fix of the `failed` section was right, but a correction made voluntarily does not set a new bar.

**Ruling on production: does not block on a new server used only by this app; here the judge differs from the auditor.** g14-1 and p3-2 blocked production because another login alone can cause that state on the first run. p4-1 needs the operator's own setting and Tab. On a new 17.11 server
the hostile login could not create in `postgres` at all (`permission denied for schema public`), and the README grants the app login only after `db:migrate`. g14-2, g14-3 and g14-5 did not block either, although each needs only an operator mistake and a hostile login.

**Limit of this reasoning:** it does not hold for a server that was upgraded from PostgreSQL 14 or earlier, or that other people's logins share. There, make the change in section 4 first. Until then, for everyone: paste
`SET search_path = pg_catalog, pg_temp;` before the commands in the `role_switched` row, or paste each command complete.

## 4. Follow-up for the open items (not part of this commit)

Exact wording and proving test. The judge tried it in a scratch copy: with the p4 test and the old README 1 of 49 tests in `dod-docs.test.ts` failed; with everything below 49 passed, and lint of the test file was clean.
Because the judge wrote it, the security-auditor must check it when it is applied (rule from pass 3). Rewrap lines as needed.

```diff
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -30 +30 @@ All notable changes to this project are documented here. Format: [Keep a Changel
-### Security (checker-ui, gate G-14, pending review)
+### Security (checker-ui, gate G-14)
--- a/README.md
+++ b/README.md
@@ -248 +248 @@ completing a name with the Tab key can call one.
-4. List the objects in `public` with their owners. The revoke does not remove them, and a migration that uses an unqualified name could
+4. List the objects in `public` with their owners. `db:migrate` does not look for them and can still log `ok` (gate G-13). The revoke does not remove them, and a migration that uses an unqualified name could
@@ -272 +272 @@ all four.
-as in the table below. A missing right you can grant: open `psql` and paste `SET search_path = pg_catalog, pg_temp;` as the first line, because
+as in the table below. A timeout usually means that another session, such as a backup, holds a lock: run `db:migrate` again when it has ended. A missing right you can grant: open `psql` and paste `SET search_path = pg_catalog, pg_temp;` as the first line, because
@@ -280 +280 @@ Only these causes of a refusal are harmless, and only if you made the change you
-| `role_switched` | You set a default role for the migration login, for this database, for all logins or in `PGOPTIONS`. | Undo every form that you used. As an administrator, connected to **another** database: `ALTER ROLE <migration login> RESET role;`, `ALTER ROLE <migration login> IN DATABASE <name> RESET role;` or `ALTER DATABASE <name> RESET role;`. For all logins: start `psql` with `PGOPTIONS='-c role=none'` and use `ALTER ROLE ALL RESET role;`. In `PGOPTIONS`: remove it. Then run `db:migrate` again. |
+| `role_switched` | You set a default role for the migration login, for this database, for all logins or in `PGOPTIONS`. | Undo every form that you used. As an administrator, connected to **another** database: first paste `SET search_path = pg_catalog, pg_temp;`, because without it even the Tab key can run planted code. Then `ALTER ROLE <migration login> RESET role;`, `ALTER ROLE <migration login> IN DATABASE <name> RESET role;` or `ALTER DATABASE <name> RESET role;`. For all logins: start `psql` with `PGOPTIONS='-c role=none'` and use `ALTER ROLE ALL RESET role;`, after the same first line. In `PGOPTIONS`: remove it. Then run `db:migrate` again. |
@@ -325,0 +326,2 @@ migration owner or a superuser, not even to look: a `psql` command such as `\d`
+   If the old role created `qr_web` and `qr_maintenance`, it can still give itself their rights and read or delete all rows. If nothing else
+   uses it, end its login: `ALTER ROLE <old> NOLOGIN;`. Never do this to `postgres` or another administrator login that you need.
--- a/apps/web/src/lib/dod-docs.test.ts
+++ b/apps/web/src/lib/dod-docs.test.ts
@@ -298 +298 @@ describe("G-14: the documents describe migrate() and the role guard as they are
-  it("G-14: the parts closed by passes 1 to 3; p3-1 to p3-3 are open until pass 4 says SHIP", () => {
+  it("G-14: every part is closed, each by its verdict", () => {
@@ -303 +303,2 @@ describe("G-14: the documents describe migrate() and the role guard as they are
-    expect(row).toMatch(/\*\*Open: SEC-checker-ui-p3-1[^|]*p3-2[^|]*p3-3[^|]*verdict-pass4\.md` says SHIP/);
+    expect(row).toMatch(/p3-1[^|*]*p3-2[^|*]*p3-3[^|*]*are closed by `\.reviews\/checker-ui\/g-14\/verdict-pass4\.md`\. \*\*Closed\.\*\*/);
+    expect(row).not.toMatch(/Open:|pending review/);
@@ -364,0 +366,11 @@ describe("G-14: the documents describe migrate() and the role guard as they are
+  it("SEC-checker-ui-p4-1 to p4-4: the pin comes first in the table too; old login, timeout and a misleading `ok` are named", () => {
+    const row = /\| `role_switched` \|.*?Then run `db:migrate` again\. \|/.exec(readme)?.[0] ?? "";
+    inOrder(row, ["connected to **another** database", "first paste `SET search_path = pg_catalog, pg_temp;`", "`ALTER ROLE <migration login> RESET role;`", "`ALTER ROLE ALL RESET role;`, after the same first line"]);
+    const owner = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
+    inOrder(owner, ["`REVOKE CREATE ON SCHEMA public FROM <old>;`", "can still give itself their rights", "`ALTER ROLE <old> NOLOGIN;`"]);
+    const failed = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
+    inOrder(failed, ["A timeout usually means that another session", "run `db:migrate` again when it has ended", "shows an error that you cannot explain"]);
+    const upgrade = part("**Database upgraded from PostgreSQL 14 or earlier:**", "**`db:migrate` is refused**");
+    inOrder(upgrade, ["4. List the objects in `public`", "can still log `ok` (gate G-13)", "replace the database"]);
+  });
+
--- a/docs/adr/0003-checker-ui.md
+++ b/docs/adr/0003-checker-ui.md
@@ -4,2 +4,2 @@
-  the follow-up fixes J-1 to J-7 and FU-1 to FU-3 (`.reviews/checker-ui/follow-up/verdict.md`) and gate G-14 (implemented,
-  pending review). Public deployment, share links, mail and migration 0002 have their own gates (§6, §7, §8, §9).
+  the follow-up fixes J-1 to J-7 and FU-1 to FU-3 (`.reviews/checker-ui/follow-up/verdict.md`) and gate G-14 (closed,
+  `.reviews/checker-ui/g-14/verdict-pass4.md`). Public deployment, share links, mail and migration 0002 have their own gates (§6, §7, §8, §9).
@@ -349 +349 @@ These gates apply to **any** public deployment, including the free checker alone
-| G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) ... (only the last sentence changes, see below)
+| G-14 | SEC-checker-ui-p2-1 to p2-4 (LOW), p2-6 (INFO); SEC-checker-ui-g14-1 (LOW); SEC-checker-ui-p2b-1 (MEDIUM), p2b-2 (LOW); SEC-checker-ui-p3-1 to p3-3 (LOW) ... (only the last sentence changes, see below)
```

Last sentence of the G-14 row, old: `**Open: SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (...) and p3-3 (...): implemented, pending review; closed when ... says SHIP.**`
New: ``SEC-checker-ui-p3-1 (new database from `template0`), p3-2 (a planted table gives `failed`) and p3-3 (every form of a default role) are closed by `.reviews/checker-ui/g-14/verdict-pass4.md`. **Closed.**``

## 5. What must happen before the first production `db:migrate`

| Condition | Owner |
| --- | --- |
| G-14 | **Closed** |
| JUDGE-g14-1: the CI e2e and Semgrep jobs pass (ruled in pass 1; the user chose not to fix it now) | builder, when the user decides |
| Supabase staging check: `pg_default_acl`, owners of extension functions, owner of schema `public` | operator |
| Only on an upgraded or shared server: section 4 first | builder |

## 6. All open items

| Item | Owner | Deadline |
| --- | --- | --- |
| JUDGE-g14-1, Supabase staging check | see section 5 | Before the first production `db:migrate` |
| p4-1 (LOW), p4-2 to p4-4 (INFO), status labels: section 4 | builder, then security-auditor | With G-15, before the app or the maintenance worker first runs in production; earlier in the case in section 5 |
| G-15: g14-5 and p3-6 (code). The change to `pool.ts` must also update the "One exception" sentence in README and ADR and its two tests: after a lost COMMIT the log can then say `failed` although 0001 is applied | builder | Before the app or the maintenance worker first runs in production |
| G-11 | **user** | Before the first public deployment |
| G-13 with g14-3, g14-6 | builder | Before migration 0002 merges |
| G-7, G-9, G-10, G-12 | builder; G-10 needs legal review | Before `SHARE_LINKS=enabled` in production |
| G-1 to G-6, G-8, G-12 | builder | Before any mail transport in production |

## 7. Gates run by the judge

| DoD | Command | Result |
| --- | --- | --- |
| 1-4 | `DATABASE_URL=postgres://localhost:5432/postgres npm run dod` | **exit 0** |
| 1 | `npm test` | web 45 files / 673 tests (98.32 / 96.04 / 96.12 / 98.69); shared 9 / 309 (99.49 / 99.28 / 100 / 100) |
| 1 | `npm run test:int`, local 17.1 | 9 files / 137 tests (99.27 / 97.95 / 94.59 / 100) |
| 1 | The same on 17.11, CI image by digest, fresh container | 9 files / 137 tests (99.27 / 97.95 / 94.59 / 100) |
| 1 | `npm run e2e` | 28 passed |
| 2-3 | Go gates; `npm audit --audit-level=high`; `govulncheck` | pass, 98.2%; 0 vulnerabilities; none found |
| 4 | `npm run semgrep` | 332 rules on 464 files, 0 findings |
| secrets | gitleaks; `dod:committable` | no leaks; OK for 525 files |
| 5 | Open HIGH/CRITICAL | none |
| 6 | README, ADR, CHANGELOG | **met** |

Coverage order: statements / branches / functions / lines. `dod:committable` was run again after this file was written; the result is in the hand-off report. CI on `main` is out of scope by the user's choice.

**Acceptance criteria (plan §8):** the test suites pass, and the documentation criterion is met.

**Not tested:** Supabase; a real upgrade from PostgreSQL 14; the steps for a new server as a whole; a shared server; the web app after a lost connection; the CI workflow.

## Only the user can decide

- When to fix CI, and whether to merge while it is red.
- Whether to apply section 4 earlier than required, for example right after this commit.
- Whether losing all stored grades, share links and report requests after an incident is acceptable. If not, a tested export is needed before share links are enabled in production.
- Who decides, for data protection, whether a refused database may be kept as evidence beyond the retention periods.
- Legal content for G-11 and G-10; enabling share links or mail; any waiver. No waiver is recorded.
