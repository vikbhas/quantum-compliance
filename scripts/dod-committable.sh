#!/usr/bin/env bash
# DoD gate for the COMMITTABLE tree (SEC-tls-checker-15, DA-tls-checker-10, SEC-tls-checker-24).
#
# `npm run dod` otherwise runs in the working tree, where gitignored files (for example the
# embedded root bundle) are present even though they would not be committed. This script builds
# and tests exactly the files git would commit when committed with `git add -A`: tracked plus
# untracked-but-not-ignored. A partially staged tree (index differs from HEAD AND the working
# tree differs from the index) is refused, because `git commit` would then record the index,
# not the tree this script copies (RED-tls-checker-18, DA-tls-checker-16).
#
# It NEVER commits, stages, stashes or uses `git worktree`: it only reads the index/working
# tree and copies files into a fresh temporary directory, which is removed on exit.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

bundle="workers/tls/internal/trust/mozilla-roots.pem"
trust_go="workers/tls/internal/trust/trust.go"

step() { printf '\n== dod:committable step %s: %s\n' "$1" "$2"; }
die() { printf 'FAIL dod:committable: %s\n' "$*" >&2; exit 1; }

# 1. The embedded root bundle must not be gitignored, or the committed tree cannot build.
step 1 "bundle is not gitignored"
if git check-ignore -q "$bundle"; then
  git check-ignore -v "$bundle" >&2 || true
  die "$bundle is gitignored; the committed tree would not build (add the .gitignore negation)"
fi
echo "ok: $bundle is not ignored"

# 2. The bundle's bytes must match the pinned BundledSHA256 in trust.go.
step 2 "bundle SHA-256 matches BundledSHA256"
[ -f "$bundle" ] || die "$bundle is missing"
want="$(sed -n 's/^[[:space:]]*BundledSHA256 = "\([0-9a-f]\{64\}\)"$/\1/p' "$trust_go")"
[ -n "$want" ] || die "BundledSHA256 not found in $trust_go"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$bundle" | cut -d' ' -f1)"
else
  got="$(shasum -a 256 "$bundle" | cut -d' ' -f1)"
fi
[ "$got" = "$want" ] || die "$bundle SHA-256 $got != BundledSHA256 $want"
echo "ok: sha256 $got"

# 2b. Nothing may be staged unless everything is: with a clean index the commit needs
#     `git add -A`, and with a fully staged tree the index equals the working tree.
step 2b "no partially staged changes"
git diff --cached --quiet || git diff --quiet || die "partially staged changes: the commit would differ from the gated tree; stage everything (git add -A) or unstage"
echo "ok: index is either unchanged from HEAD or equal to the working tree"

# 3. Copy every committable file into a fresh temporary directory, preserving paths.
step 3 "copy git ls-files -co --exclude-standard"
copy="$(mktemp -d "${TMPDIR:-/tmp}/qr-dod-committable.XXXXXX")"
trap 'rm -rf "$copy"' EXIT
n=0
while IFS= read -r -d '' f; do
  # A tracked file deleted in the working tree would not be in the commit either.
  [ -e "$f" ] || [ -L "$f" ] || continue
  mkdir -p "$copy/$(dirname "$f")"
  cp -P "$f" "$copy/$f"
  n=$((n + 1))
done < <(git ls-files -co --exclude-standard -z)
echo "ok: copied $n files to $copy"

# 4. Go: build, vet and test the worker from the copy only.
step 4 "go build/vet/test in the copy"
(
  cd "$copy/workers/tls"
  go build ./...
  go vet ./...
  go vet -tags qr_e2e ./...
  go test -race -count=1 ./...
  go test -race -count=1 -tags qr_e2e ./internal/netguard/
)

# 5. Node: typecheck and unit tests in the copy, reusing the installed dependencies. The
#    root node_modules is rebuilt as symlinks so the workspace packages resolve to the COPY
#    (not to the working tree), and only third-party packages come from the working tree.
step 5 "npm typecheck + test in the copy"
mkdir "$copy/node_modules"
for entry in "$root"/node_modules/* "$root"/node_modules/.bin; do
  name="$(basename "$entry")"
  [ "$name" = "@quantumready" ] && continue
  ln -s "$entry" "$copy/node_modules/$name"
done
mkdir "$copy/node_modules/@quantumready"
for link in "$root"/node_modules/@quantumready/*; do
  ln -s "$(readlink "$link")" "$copy/node_modules/@quantumready/$(basename "$link")"
done
for ws in apps/* packages/*; do
  if [ -d "$root/$ws/node_modules" ] && [ -d "$copy/$ws" ]; then
    ln -s "$root/$ws/node_modules" "$copy/$ws/node_modules"
  fi
done
(
  cd "$copy"
  npm run typecheck
  npm test
)

# 6. Secrets: scan exactly the committable files (gitleaks git is vacuous for uncommitted work).
#    Dependency symlinks and test output are removed first so only committable files are scanned.
step 6 "gitleaks dir over the committable copy"
find "$copy" -name node_modules -prune -exec rm -rf {} +
rm -rf "$copy/apps/web/coverage" "$copy/packages/shared/coverage"
find "$copy" -name '*.tsbuildinfo' -delete
gitleaks dir --no-banner --redact "$copy"

echo
echo "OK: dod:committable passed for $n committable files"
