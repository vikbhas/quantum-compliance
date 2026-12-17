#!/usr/bin/env bash
# Probes scripts/dod-committable.sh (test-engineer, round 3). Never touches the real repo's
# git state: scenarios run in a scratch COPY of the repo (rsync incl. .git, node_modules
# symlinked). Mode "real" runs the script on the real repo and diffs the git state.
# Usage: probe.sh real | probe.sh <scenario> ; scenarios listed in run_scenario.
set -uo pipefail
repo="$(cd "$(dirname "$0")/../../../../.." && pwd)"
scratch="${SCRATCH:-${TMPDIR:-/tmp}}"

gitstate() { # content-only snapshot of git state (no command here writes the index)
  local g="$1/.git"
  shasum -a 256 "$g/index" | cut -d' ' -f1
  cat "$g/HEAD"
  (cd "$g" && find refs logs -type f -exec shasum -a 256 {} + 2>/dev/null | sort)
  [ -f "$g/packed-refs" ] && shasum -a 256 "$g/packed-refs"
  ls "$g/worktrees" 2>/dev/null
  shasum -a 256 "$g/info/exclude" "$1/.gitignore"
  (cd "$g" && find objects -type f | wc -l)
}

if [ "${1:-}" = real ]; then
  before="$(gitstate "$repo")"
  (cd "$repo" && ./scripts/dod-committable.sh) > "$scratch/dodc-real.log" 2>&1; rc=$?
  after="$(gitstate "$repo")"
  echo "real run exit=$rc (log $scratch/dodc-real.log)"
  if [ "$before" = "$after" ]; then echo "git state UNCHANGED"; else echo "git state CHANGED"; diff <(echo "$before") <(echo "$after"); fi
  leftover="$(ls -d "${TMPDIR:-/tmp}"/qr-dod-committable.* 2>/dev/null | wc -l | tr -d ' ')"
  echo "leftover temp copies: $leftover"
  exit 0
fi

sc="$1"
copy="$(mktemp -d "$scratch/dodprobe.$sc.XXXX")"
rsync -a --exclude /node_modules --exclude .next --exclude coverage --exclude .reviews "$repo/" "$copy/"
mkdir "$copy/node_modules"  # real dir of symlinks (a bare symlink is not matched by `node_modules/`)
for e in "$repo"/node_modules/* "$repo"/node_modules/.bin; do ln -s "$e" "$copy/node_modules/$(basename "$e")"; done
rm "$copy/node_modules/@quantumready"; mkdir "$copy/node_modules/@quantumready"
for l in "$repo"/node_modules/@quantumready/*; do ln -s "$(readlink "$l")" "$copy/node_modules/@quantumready/$(basename "$l")"; done
cd "$copy"
case "$sc" in
  none) : ;;
  exclude-go-source)   echo "workers/tls/internal/checker/observe.go" >> .git/info/exclude ;;
  exclude-go-golden)   echo "workers/tls/internal/checker/testdata/golden/alert-handshake_failure.json" >> .git/info/exclude ;;
  exclude-ts-fixture)  echo "fixtures/tls.cert.weak-key/golden.json" >> .git/info/exclude ;;
  exclude-e2e-file)    echo "apps/web/e2e/constants.ts" >> .git/info/exclude ;;
  exclude-qr-e2e-go)   for f in workers/tls/cmd/tlse2e/*.go; do echo "$f" >> .git/info/exclude; done ;;
  exclude-crosscheck)  echo "workers/tls/openssl-crosscheck.sh" >> .git/info/exclude ;;
  exclude-eslint)      echo "eslint.config.mjs" >> .git/info/exclude ;;
  bundle-info-exclude) sed -i '' '/mozilla-roots.pem/d' .gitignore 2>/dev/null; git checkout -q -- .gitignore 2>/dev/null; echo "workers/tls/internal/trust/mozilla-roots.pem" >> .git/info/exclude ;;
  bundle-tampered)     printf '\n' >> workers/tls/internal/trust/mozilla-roots.pem ;;
  *) echo "unknown scenario"; exit 2 ;;
esac
./scripts/dod-committable.sh > "$copy.log" 2>&1; rc=$?
step="$(grep -o '== dod:committable step [0-9]' "$copy.log" | tail -1)"
echo "scenario=$sc exit=$rc last=${step:-none} :: $(grep -m1 -E 'FAIL|no matching|cannot find|ENOENT|error' "$copy.log" | cut -c1-160)"
[ -n "${KEEPLOG:-}" ] && tail -40 "$copy.log"
rm -rf "$copy"
