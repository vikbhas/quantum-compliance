#!/usr/bin/env bash
# Probes step 2b of scripts/dod-committable.sh (RED-18 fix) in throwaway repos. The guard line
# is extracted verbatim from the script, so this tests the shipped condition. Nothing in the
# real repo is touched; every GIT_* variable is unset. Output: one line per scenario with
# guard=pass|fail and whether the commit content equals the gated (working-tree) content.
set -uo pipefail
for v in $(env | sed -n 's/^\(GIT_[A-Z_]*\)=.*/\1/p'); do unset "$v"; done
here="$(cd "$(dirname "$0")" && pwd)"
script="$(cd "$here/../../../../.." && pwd)/scripts/dod-committable.sh"
guard="$(grep -E '^git diff --cached --quiet \|\| git diff --quiet \|\| die ' "$script")"
[ -n "$guard" ] || { echo "guard line not found in $script"; exit 2; }
guard="${guard%%|| die*}"   # keep the condition only
base="$(mktemp -d)"
trap 'rm -rf "$base"' EXIT

scenario() { # name, setup-commands
  local d="$base/$1"; mkdir -p "$d"; cd "$d"
  git init -q . && git config user.email t@example.invalid && git config user.name t
  printf 'v=1\n' > app.cfg && git add app.cfg && git commit -qm init
  eval "$2"
  if eval "$guard" >/dev/null 2>&1; then g=pass; else g=fail; fi
  staged="$(git show :app.cfg 2>/dev/null || echo '<none>')"
  wt="$(cat app.cfg 2>/dev/null || echo '<none>')"
  same=$([ "$staged" = "$wt" ] && echo yes || echo NO)
  echo "$1: guard=$g commit-content-equals-gated-content=$same"
  cd "$base"
}
scenario clean ':'
scenario unstaged_only 'printf "v=2\n" > app.cfg'
scenario fully_staged 'printf "v=2\n" > app.cfg; git add app.cfg'
scenario partial_red_p1 'printf "TOKEN=staged-secret\n" > app.cfg; git add app.cfg; printf "TOKEN=<redacted>\n" > app.cfg'
scenario partial_skip_worktree 'printf "TOKEN=staged-secret\n" > app.cfg; git add app.cfg; git update-index --skip-worktree app.cfg; printf "TOKEN=<redacted>\n" > app.cfg'
scenario partial_assume_unchanged 'printf "TOKEN=staged-secret\n" > app.cfg; git add app.cfg; git update-index --assume-unchanged app.cfg; printf "TOKEN=<redacted>\n" > app.cfg'
