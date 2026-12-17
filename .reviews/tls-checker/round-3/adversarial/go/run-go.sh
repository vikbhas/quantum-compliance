#!/usr/bin/env bash
# Runs the round-3 adversarial Go tests inside internal/checker via -overlay (no app file is touched).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
ov="$(mktemp -d)/overlay.json"
printf '{"Replace":{"%s/internal/checker/zz_r3_adversarial_test.go":"%s/zz_r3_adversarial_test.go"}}' "$mod" "$here" > "$ov"
cd "$mod"
go test -race -count=1 -overlay "$ov" -run 'TestR3_' -v ./internal/checker/ "$@"
