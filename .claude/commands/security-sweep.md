---
description: Whole-repo security sweep with a debate round, run before every release
---

Run a release-level security sweep of the whole repository (not one feature).

1. In parallel, run: `security-auditor` (whole repo), `red-team` (top 10 attack paths across the
   product, local environment only), and `test-engineer` (focus: tests/security and tests/adversarial).
   Write to .reviews/release-<date>/round-1/.
2. Run `devils-advocate` on all findings, then `judge`.
3. Fix ACCEPTED findings with `builder`, re-review, max 3 rounds.
4. Produce docs/security/release-<date>.md: findings table, rulings, residual risks,
   and a list of what still needs a human or an external penetration test.
