#!/usr/bin/env bash
# Round-3 red-team Go PoCs. Nothing is copied into workers/: `go test -overlay` maps virtual
# *_test.go files into the package dirs. Loopback only; OpenSSL is used only as a local server.
# Convention: a FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
overlay="$(mktemp -t rt3-overlay.XXXXXX).json"
trap 'rm -f "$overlay"' EXIT
cat > "$overlay" <<JSON
{"Replace": {
  "$mod/internal/checker/checker_rt3_test.go": "$here/checker_rt3_test.go",
  "$mod/internal/netguard/netguard_rt3_test.go": "$here/netguard_rt3_test.go"
}}
JSON
cd "$mod"
go test -race -count=1 -overlay "$overlay" -run 'RT3' -v ./internal/checker/ ./internal/netguard/
