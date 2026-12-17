#!/usr/bin/env bash
# Runs the red-team Go PoCs inside the worker packages WITHOUT touching application code:
# `go test -overlay` maps virtual *_redteam_test.go files in each package dir to the files here.
# Convention: a FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
overlay="$(mktemp -t rt-overlay.XXXXXX).json"
trap 'rm -f "$overlay"' EXIT
cat > "$overlay" <<JSON
{"Replace": {
  "$mod/internal/netguard/netguard_redteam_test.go": "$here/netguard_redteam_test.go",
  "$mod/internal/server/server_redteam_test.go": "$here/server_redteam_test.go",
  "$mod/internal/checker/checker_redteam_test.go": "$here/checker_redteam_test.go"
}}
JSON
cd "$mod"
# Production build (no qr_e2e tag): the seam is absent, as in the deployed worker.
go test -race -count=1 -overlay "$overlay" -run 'RedTeam' -v ./internal/netguard/ ./internal/server/ ./internal/checker/
