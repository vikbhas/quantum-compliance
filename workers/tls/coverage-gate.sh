#!/usr/bin/env bash
# Fails if Go statement coverage of ./internal/... (scanner logic) is below the threshold (CLAUDE.md: scanner logic >= 90%).
set -euo pipefail
THRESHOLD="${1:-90}"
go test ./internal/... -race -coverprofile=coverage.out -covermode=atomic >/dev/null
TOTAL=$(go tool cover -func=coverage.out | awk '/^total:/ {sub("%","",$3); print $3}')
echo "Go coverage: ${TOTAL}% (threshold ${THRESHOLD}%)"
awk -v t="$TOTAL" -v min="$THRESHOLD" 'BEGIN { exit (t+0 >= min+0) ? 0 : 1 }'
