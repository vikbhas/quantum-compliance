#!/usr/bin/env bash
# Round-4 red-team Go PoCs. Nothing is copied into workers/: `go test -overlay` maps the virtual
# *_test.go file into the package dir. Loopback only; OpenSSL is used only as a local server/keygen.
# Convention: a FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
overlay="$(mktemp -t rt4-overlay.XXXXXX).json"
trap 'rm -f "$overlay"' EXIT
cat > "$overlay" <<JSON
{"Replace": {
  "$mod/internal/checker/checker_rt4_test.go": "$here/checker_rt4_test.go"
}}
JSON
cd "$mod"
go test -race -count=1 -overlay "$overlay" -run 'RT4' -v ./internal/checker/
