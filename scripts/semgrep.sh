#!/usr/bin/env bash
# Single source of truth for the Semgrep gate (CI and local `npm run semgrep`).
# CLAUDE.md requires owasp-top-ten + secrets; typescript + golang match the security-auditor role.
#
# SEC-checker-ui-7 (fix L-6): semgrep's default target set is git-TRACKED files only, so an
# uncommitted feature was never scanned. This script scans exactly the files `git add -A` would
# commit (tracked + untracked-but-not-ignored, as scripts/dod-committable.sh does), minus the
# paths in .semgrepignore (explicit targets bypass that file, so it is applied here).
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

list="$(mktemp "${TMPDIR:-/tmp}/qr-semgrep-targets.XXXXXX")"
trap 'rm -f "$list"' EXIT

# .semgrepignore entries are directory names (one per line, comments allowed).
ignore_re="$(grep -v '^[[:space:]]*#' .semgrepignore | sed '/^[[:space:]]*$/d; s#/$##; s#[.]#\\.#g' | paste -sd'|' -)"

git ls-files --cached --others --exclude-standard -z |
  while IFS= read -r -d '' f; do
    [ -f "$f" ] || continue
    if [ -n "$ignore_re" ] && printf '%s\n' "$f" | grep -Eq "(^|/)(${ignore_re})(/|$)"; then continue; fi
    printf '%s\0' "$f"
  done >"$list"

echo "semgrep: $(tr -cd '\0' <"$list" | wc -c | tr -d ' ') committable target files"
xargs -0 semgrep scan --metrics=off --error \
  --config p/owasp-top-ten --config p/secrets \
  --config p/typescript --config p/golang "$@" <"$list"
