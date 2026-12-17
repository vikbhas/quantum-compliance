#!/usr/bin/env bash
# Round-2 red-team Go PoCs. Nothing is copied into workers/: `go test -overlay` maps virtual
# *_test.go files in the package dirs to the files here (and reuses the round-1 DNS stub).
# Convention: a FAILING test means the attack worked. Loopback only.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
r1="$(cd "$here/../../../round-1/red-team-poc/go" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
overlay="$(mktemp -t rt2-overlay.XXXXXX).json"
trap 'rm -f "$overlay"' EXIT
cat > "$overlay" <<JSON
{"Replace": {
  "$mod/internal/netguard/netguard_redteam_test.go": "$r1/netguard_redteam_test.go",
  "$mod/internal/netguard/netguard_rt2_test.go": "$here/netguard_rt2_test.go",
  "$mod/internal/server/server_rt2_test.go": "$here/server_rt2_test.go",
  "$mod/internal/checker/checker_rt2_test.go": "$here/checker_rt2_test.go"
}}
JSON
cd "$mod"
# Production build (no qr_e2e tag): the seam is absent, as in the deployed worker.
go test -race -count=1 -overlay "$overlay" -run 'RedTeam|RT2' -v ./internal/netguard/ ./internal/server/ ./internal/checker/
