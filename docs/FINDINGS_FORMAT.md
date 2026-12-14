# Finding format (every reviewing agent uses this)

```
### [SEVERITY] Short title
- ID: <agent>-<feature>-<n>          e.g. SEC-checker-3
- Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
- Location: path/to/file.ts:42 (or endpoint / config)
- Evidence: the exact code, request or output that proves it (no evidence = not a finding)
- Impact: what an attacker or a user could actually do
- Reproduce: steps or a failing test that demonstrates it
- Fix: concrete change; prefer a failing test first
- Confidence: high | medium | low
```

Rules
- One issue per finding. No style nitpicks above LOW.
- A finding without evidence or a reproduction is automatically INFO.
- Findings go to `.reviews/<feature>/round-<n>/<agent>.md`.
