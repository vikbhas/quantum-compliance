---
description: Build one feature with the full plan -> build -> attack -> debate -> judge -> fix loop
argument-hint: <feature-name> <one-line description>
---

Feature: $ARGUMENTS

You are the orchestrator. You do not write application code yourself; you delegate to subagents
and keep the loop honest. Create the branch `feat/<feature-name>` first.

1. PLAN: use the `architect` subagent to write docs/plans/<feature-name>.md.
   Show me the plan summary and the threat model, then continue.
2. BUILD: use the `builder` subagent to implement the plan, test first.
3. REVIEW ROUND n (start n = 1):
   a. Run the `test-engineer`, `security-auditor` and `red-team` subagents IN PARALLEL.
      Each writes to .reviews/<feature-name>/round-n/.
   b. Then run the `devils-advocate` subagent on all of their findings.
   c. Then run the `judge` subagent to write verdict.md.
4. If the verdict is FIX-AND-REREVIEW: use the `builder` subagent to fix only the ACCEPTED findings,
   then go back to step 3 with n + 1. Fresh subagents every round, so no reviewer grades
   its own earlier opinion.
5. Stop when the verdict is SHIP, or after round 4. If round 4 is not SHIP, write
   docs/blockers/<feature-name>.md listing what is still open and why, and stop for my decision.
6. When SHIP: commit with a conventional message, and give me a 10-line summary:
   rounds taken, findings by severity, what was rejected and why, test count, coverage.

Never mark anything done that the judge has not marked SHIP. Never skip a review round to save time.
