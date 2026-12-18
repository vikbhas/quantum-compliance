#!/usr/bin/env bash
# Red-team integration PoCs, round 3 (Postgres on 127.0.0.1:5432, trust auth; Redis DB 12 for the round-2 ledger cases).
# Creates and drops database qr_rt3_int and roles rt3_*. A FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../../../../apps/web"
npx vitest run --config "$here/vitest.config.mts" --reporter=verbose
rc=$?
psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS qr_rt3_int WITH (FORCE)" >/dev/null 2>&1
for r in $(psql -h 127.0.0.1 -d postgres -Atc "SELECT rolname FROM pg_roles WHERE rolname LIKE 'rt3\_%'"); do
  psql -h 127.0.0.1 -d postgres -qc "DROP ROLE IF EXISTS $r" >/dev/null 2>&1
done
exit $rc
