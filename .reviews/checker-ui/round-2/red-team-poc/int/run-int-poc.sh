#!/usr/bin/env bash
# Red-team integration PoCs (real Postgres on 127.0.0.1:5432 via trust auth, Redis 127.0.0.1:6379 DB 12).
# Creates and drops database qr_rt2_int and roles rt2_*; flushes Redis DB 12 before and after.
# A FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../../../../apps/web"
npx vitest run --config "$here/vitest.config.mts" --reporter=verbose
rc=$?
# Belt and braces cleanup (the suite's afterAll does the same).
psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS qr_rt2_int WITH (FORCE)" >/dev/null 2>&1
for r in rt2_app_writeall rt2_app_noinherit rt2_app_maint rt2_owner_login rt2_owner; do
  psql -h 127.0.0.1 -d postgres -qc "DROP ROLE IF EXISTS $r" >/dev/null 2>&1
done
redis-cli -n 12 flushdb >/dev/null
exit $rc
