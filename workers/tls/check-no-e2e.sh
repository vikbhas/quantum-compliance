#!/usr/bin/env bash
# E2 (plan §5.9): the qr_e2e test seam must never ship. Builds the production tlsworker and
# fails if it contains the e2e marker string or any netguard e2e symbol. A positive control
# build with -tags qr_e2e must contain the marker, proving the check can detect it.
set -euo pipefail
cd "$(dirname "$0")"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
go build -trimpath -o "$out/prod" ./cmd/tlsworker
go build -trimpath -tags qr_e2e -o "$out/e2e" ./cmd/tlse2e
grep -q 'qr_e2e' "$out/e2e" || { echo "positive control failed: marker missing from qr_e2e build" >&2; exit 1; }
if grep -q 'qr_e2e' "$out/prod"; then echo "FAIL: production tlsworker contains qr_e2e" >&2; exit 1; fi
go tool nm "$out/prod" > "$out/prod.nm"
go tool nm "$out/e2e" > "$out/e2e.nm"
grep -Eq 'netguard\.(e2e|E2E)' "$out/e2e.nm" || { echo "positive control failed: e2e symbols missing" >&2; exit 1; }
if grep -Eq 'netguard\.(e2e|E2E)' "$out/prod.nm"; then
  echo "FAIL: production tlsworker contains netguard e2e symbols" >&2; exit 1
fi
echo "OK: production tlsworker has no qr_e2e code"
