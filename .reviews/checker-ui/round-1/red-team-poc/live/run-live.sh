#!/usr/bin/env bash
# Starts two throwaway Next.js production servers (existing `next build` output) on loopback,
# runs live-poc.mjs, then stops them and drops the scratch database / Redis keys.
# Redis DB 13 and a scratch Postgres database `qr_rt_cui` are used. Secrets are random per run.
# Needs a local Postgres superuser via trust auth (PGUSER defaults to the OS user).
set -uo pipefail
set -m
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../../.." && pwd)"
web="$root/apps/web"
logs="$(mktemp -d -t rt-cui.XXXXXX)"
outbox="$logs/outbox"
P1=3301; P2=3302
REDIS_URL="redis://127.0.0.1:6379/13"
DB="qr_rt_cui"
DATABASE_URL="postgres://qr_e2e@127.0.0.1:5432/$DB"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -- -"$p" 2>/dev/null; done
  sleep 1
  psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
  redis-cli -n 13 flushdb >/dev/null 2>&1
  rm -rf "$logs"
}
trap cleanup EXIT

redis-cli -n 13 flushdb >/dev/null
psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null
psql -h 127.0.0.1 -d postgres -qc "CREATE DATABASE $DB OWNER qr_e2e" >/dev/null
(cd "$web" && NODE_ENV=development DATABASE_URL="$DATABASE_URL" npx tsx --tsconfig tsconfig.json src/server/db/migrate-main.ts) || exit 99

common=(NODE_ENV=production QR_E2E_ALLOW_HTTP_LOOPBACK=1 REDIS_URL="$REDIS_URL"
  TLS_WORKER_URL="http://127.0.0.1:1" TLS_WORKER_TOKEN="$(openssl rand -hex 32)"
  RATE_LIMIT_HMAC_KEY="$(openssl rand -hex 32)" EMAIL_HMAC_KEY="$(openssl rand -hex 32)"
  TRUSTED_PROXY_HOPS=1 MAIL_TRANSPORT=outbox MAIL_OUTBOX_DIR="$outbox")
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" DATABASE_URL="$DATABASE_URL" npx next start -H 127.0.0.1 -p $P1 >"$logs/app1.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P2" DATABASE_URL="postgres://qr_e2e@127.0.0.1:5999/$DB" npx next start -H 127.0.0.1 -p $P2 >"$logs/app2.log" 2>&1) &
pids+=($!)
for u in "http://127.0.0.1:$P1/api/health" "http://127.0.0.1:$P2/api/health"; do
  for _ in $(seq 1 60); do curl -sf "$u" >/dev/null && break; sleep 1; done
done

(cd "$web" && APP="http://127.0.0.1:$P1" APP_NODB="http://127.0.0.1:$P2" OUTBOX="$outbox" REDIS_URL="$REDIS_URL" \
  DATABASE_URL="$DATABASE_URL" FIXTURES="$web/test-fixtures/checker-ui" node "$here/live-poc.mjs")
rc=$?
echo "--- app log lines mentioning email/token (must be none):"
grep -Eic '@corp-fixture|"token"' "$logs/app1.log" || true
exit $rc
