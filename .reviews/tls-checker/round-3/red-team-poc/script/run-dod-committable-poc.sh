#!/usr/bin/env bash
# Round-3 red-team PoC for scripts/dod-committable.sh. Runs the UNMODIFIED script (copied byte
# for byte) inside a throwaway git repo under a temp dir that has the minimal layout the script
# expects (bundle + trust.go, a tiny Go module with internal/netguard, a root package.json whose
# typecheck/test are no-ops, node_modules/@quantumready). Nothing in the project repo is touched.
# The "secret" is random and generated at run time, so this file contains none.
# Convention: "ATTACK WORKED" = the gate exits 0 although the commit would contain a secret.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
proj="$(cd "$here/../../../../.." && pwd)"
script="$proj/scripts/dod-committable.sh"
work="$(mktemp -d -t rt3-dod.XXXXXX)"
trap 'rm -rf "$work"' EXIT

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
  git add -A && git commit -qm base
}

key="AKIA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16)"

echo "=== P1: secret staged in the index, redacted only in the working tree"
mk_repo "$work/p1"
printf 'aws_access_key_id = %s\n' "$key" > config.ini
git add config.ini                                    # the secret is staged
printf 'aws_access_key_id = REDACTED\n' > config.ini  # working tree cleaned, not re-staged
bash scripts/dod-committable.sh >"$work/p1.log" 2>&1; rc=$?
tail -2 "$work/p1.log"
staged="$(git show :config.ini | grep -c AKIA || true)"
echo "dod:committable exit=$rc; index (what 'git commit' records) still holds the key: $staged line(s)"
[ "$rc" -eq 0 ] && [ "$staged" -gt 0 ] && echo "ATTACK WORKED P1: gate passes, commit would contain the secret"

echo "=== P2: committable .gitleaks.toml in the scanned tree disables detection"
mk_repo "$work/p2"
printf 'aws_access_key_id = %s\n' "$key" > config.ini
bash scripts/dod-committable.sh >"$work/p2a.log" 2>&1; echo "control (no .gitleaks.toml): exit=$? $(grep -o 'leaks found: [0-9]*' "$work/p2a.log" | head -1)"
printf '[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['"'''"'.*'"'''"']\n' > .gitleaks.toml
bash scripts/dod-committable.sh >"$work/p2b.log" 2>&1; rc=$?
echo "with a committable .gitleaks.toml: exit=$rc; $(tail -1 "$work/p2b.log")"
[ "$rc" -eq 0 ] && echo "ATTACK WORKED P2: an untracked .gitleaks.toml turns step 6 into a no-op"

echo "=== P3: filename starting with '-' (fail-closed control)"
mk_repo "$work/p3"
printf 'x\n' > ./-R
bash scripts/dod-committable.sh >"$work/p3.log" 2>&1; rc=$?
echo "exit=$rc; $(grep -m1 -i 'usage\|illegal\|FAIL' "$work/p3.log")"

echo "=== P4: tracked path a/b whose parent dir is replaced by a symlink (write-through control)"
mk_repo "$work/p4"
mkdir -p a && printf 'inside\n' > a/b && git add a/b && git commit -qm ab
mkdir -p "$work/outside" && rm -rf a && ln -s "$work/outside" a && printf 'outside-content\n' > "$work/outside/b"
git ls-files -co --exclude-standard | grep -E '^a' | sed 's/^/listed: /'
bash scripts/dod-committable.sh >"$work/p4.log" 2>&1; rc=$?
echo "exit=$rc; $(grep -m1 -E 'identical|copied|FAIL' "$work/p4.log")"
