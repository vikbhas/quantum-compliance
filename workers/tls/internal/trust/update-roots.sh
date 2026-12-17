#!/usr/bin/env bash
# Regenerates mozilla-roots.pem from the Mozilla NSS root store built into the local Node.js
# runtime (no network access). Afterwards update BundledSource, BundledSHA256 and BundledCount
# in trust.go and the provenance table in docs/adr/0002-tls-checker.md §1, then run the tests.
set -euo pipefail
cd "$(dirname "$0")"
node -e "process.stdout.write(require('tls').rootCertificates.join('\n') + '\n')" > mozilla-roots.pem
echo "node $(node -p process.versions.node)"
echo "count $(grep -c 'BEGIN CERTIFICATE' mozilla-roots.pem)"
if command -v sha256sum >/dev/null; then sha256sum mozilla-roots.pem; else shasum -a 256 mozilla-roots.pem; fi
