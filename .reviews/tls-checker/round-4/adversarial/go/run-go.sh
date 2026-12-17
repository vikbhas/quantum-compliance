#!/usr/bin/env bash
# Runs the round-4 test-engineer adversarial Go tests inside internal/checker via -overlay
# (no application file is touched). Extra args are passed to go test.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
ov="$(mktemp -d)/overlay.json"
printf '{"Replace":{"%s/internal/checker/zz_r4_te_test.go":"%s/zz_r4_te_test.go"}}' "$mod" "$here" > "$ov"
cd "$mod"
go test -race -count=1 -overlay "$ov" -run "${RUN:-TestTE4_(Legacy|BitLength|SmallRSA|SmallIntermediate|UntrustedSubKiloBit|NonRSA|SubKiloBit|ChainBomb|HugeRSA|OpenSSL)}" -v ./internal/checker/ "$@"
