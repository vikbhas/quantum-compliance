# Detection-rule fixtures

Every detection rule (TLS, Semgrep code rule, OSV dependency rule) has one folder here.
CLAUDE.md requires a positive and a negative fixture plus a golden result for each rule.

```
fixtures/<rule-id>/
  positive/   inputs the rule MUST flag (e.g. code that generates an RSA-2048 key)
  negative/   inputs the rule must NOT flag (e.g. ML-KEM usage, comments, test strings)
  golden.json expected findings for positive/ and negative/ (negative must be [])
  README.md   what the rule detects, why, and any known false-positive edge cases
```

Rules
- Rule IDs are dotted and stable, e.g. `code.rsa.keygen`, `tls.kex.classical-only`, `dep.openssl.outdated`.
- Fixtures are data only: they are never imported, built or executed. They are excluded
  from Semgrep (`.semgrepignore`) and lint because they deliberately contain vulnerable crypto.
- Fixtures must never contain real keys, certificates with private keys, tokens or personal
  data. gitleaks still scans this folder. Use obviously fake placeholders.
- `golden.json` uses the `Finding` shape from `packages/shared/src/finding.ts`, without `id`.
- Copy `_template/` to start a new rule.
