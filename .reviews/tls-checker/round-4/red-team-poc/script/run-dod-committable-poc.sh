#!/usr/bin/env bash
# Round-4 red-team PoC for scripts/dod-committable.sh step 2b (partial-staging guard).
# Runs the UNMODIFIED script (copied byte for byte) in throwaway git repos under a temp dir with the
# minimal layout the script expects (same as round-3 PoC). Nothing in the project repo is touched.
# The "secret" is random and generated at run time, so this file contains none.
# Convention: "ATTACK WORKED" = the gate exits 0 although the commit would contain a secret.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
proj="$(cd "$here/../../../../.." && pwd)"
script="$proj/scripts/dod-committable.sh"
work="$(mktemp -d -t rt4-dod.XXXXXX)"
trap 'rm -rf "$work"' EXIT
# Never let a parent repo's environment leak in.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

mk_repo() {
  local r="$1"
  mkdir -p "$r" && cd "$r" || exit 1
  git init -q . && git config user.email poc@localhost && git config user.name poc && git config commit.gpgsign false
  mkdir -p scripts workers/tls/internal/trust workers/tls/internal/netguard node_modules/@quantumready packages/shared
  cp "$script" scripts/dod-committable.sh
  printf 'public-root-placeholder\n' > workers/tls/internal/trust/mozilla-roots.pem
  sum="$(shasum -a 256 workers/tls/internal/trust/mozilla-roots.pem | cut -d' ' -f1)"
  printf 'package trust\n\nconst (\n\tBundledSHA256 = "%s"\n)\n' "$sum" > workers/tls/internal/trust/trust.go
  printf 'module poc\n\ngo 1.22\n' > workers/tls/go.mod
  printf 'package netguard\n' > workers/tls/internal/netguard/n.go
  printf '{"name":"poc","private":true,"scripts":{"typecheck":"true","test":"true"}}\n' > package.json
  printf '{"name":"@quantumready/shared"}\n' > packages/shared/package.json
  ln -s ../../packages/shared node_modules/@quantumready/shared
  printf 'node_modules/\n' > .gitignore
  printf 'aws_access_key_id = REDACTED\n' > config.ini
  git add -A && git commit -qm base
}

key="AKIA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16)"

verdict() { # $1 name, $2 rc
  local staged; staged="$(git show :config.ini | grep -c AKIA || true)"
  echo "$1: dod:committable exit=$2; last line: '$(grep -E 'FAIL dod|leaks found|OK: dod' "$work/$1.log" | tail -1)'; index holds the key: $staged line(s)"
  if [ "$2" -eq 0 ] && [ "$staged" -gt 0 ]; then echo "ATTACK WORKED $1: gate passes, 'git commit' would record the secret"; fi
}

echo "=== Q0 (round-3 P1 re-run): staged secret, working tree redacted"
mk_repo "$work/q0"
printf 'aws_access_key_id = %s\n' "$key" > config.ini; git add config.ini
printf 'aws_access_key_id = REDACTED\n' > config.ini
bash scripts/dod-committable.sh >"$work/Q0.log" 2>&1; verdict Q0 $?

echo "=== Q1: same, plus 'git update-index --assume-unchanged config.ini'"
mk_repo "$work/q1"
printf 'aws_access_key_id = %s\n' "$key" > config.ini; git add config.ini
git update-index --assume-unchanged config.ini
printf 'aws_access_key_id = REDACTED\n' > config.ini
echo "  git diff --cached --quiet -> $(git diff --cached --quiet; echo $?); git diff --quiet -> $(git diff --quiet; echo $?)"
bash scripts/dod-committable.sh >"$work/Q1.log" 2>&1; verdict Q1 $?

echo "=== Q2: same, with 'git update-index --skip-worktree config.ini'"
mk_repo "$work/q2"
printf 'aws_access_key_id = %s\n' "$key" > config.ini; git add config.ini
git update-index --skip-worktree config.ini
printf 'aws_access_key_id = REDACTED\n' > config.ini
echo "  git diff --cached --quiet -> $(git diff --cached --quiet; echo $?); git diff --quiet -> $(git diff --quiet; echo $?)"
bash scripts/dod-committable.sh >"$work/Q2.log" 2>&1; verdict Q2 $?

echo "=== Q3: clean filter (.git/config + committable .gitattributes); 'git add -A' fully staged"
mk_repo "$work/q3"
git config filter.poc.clean "sed 's/REDACTED/$key/'"
git config filter.poc.smudge cat
printf 'config.ini filter=poc\n' > .gitattributes
printf 'aws_access_key_id = REDACTED \n' > config.ini   # working tree never contains the key
git add -A
echo "  git diff --cached --quiet -> $(git diff --cached --quiet; echo $?); git diff --quiet -> $(git diff --quiet; echo $?)"
bash scripts/dod-committable.sh >"$work/Q3.log" 2>&1; verdict Q3 $?

echo "=== Q4 (control): fully staged secret (git add -A) is still caught by step 6"
mk_repo "$work/q4"
printf 'aws_access_key_id = %s\n' "$key" > config.ini; git add -A
bash scripts/dod-committable.sh >"$work/Q4.log" 2>&1; verdict Q4 $?
