#!/usr/bin/env bash
# TE-tls-checker-12: runs the OpenSSL >= 3.5 cross-check and FAILS (never skips) when OpenSSL
# is missing or too old. Used by `npm run go:integration` (DoD) and the CI openssl job.
set -euo pipefail
cd "$(dirname "$0")"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
openssl version
QR_REQUIRE_OPENSSL=1 go test -race -count=1 -tags integration -run OpenSSL -v ./internal/checker/ 2>&1 | tee "$log"
if grep -q -- '--- SKIP' "$log"; then
  echo "FAIL: OpenSSL cross-check was skipped" >&2
  exit 1
fi
echo "OK: OpenSSL cross-check ran without skips"
