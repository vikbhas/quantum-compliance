#!/bin/sh
# Single source of truth for the Semgrep gate (CI and local `npm run semgrep`).
# CLAUDE.md requires owasp-top-ten + secrets; typescript + golang match the security-auditor role.
set -eu
exec semgrep scan --metrics=off --error \
  --config p/owasp-top-ten --config p/secrets \
  --config p/typescript --config p/golang "$@"
