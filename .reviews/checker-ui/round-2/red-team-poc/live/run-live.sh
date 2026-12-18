#!/usr/bin/env bash
# Live red-team PoC, checker-ui round 2. Starts two throwaway `next start` servers of the existing build
# on 127.0.0.1 only, runs live-poc.mjs against them, then stops them and drops the scratch database and
# the scratch Redis DB. Nothing is sent to any non-loopback host.
#   :3321  app as qr_e2e_web (qr_web member, the least-privilege role), MAIL_TRANSPORT=outbox
#   :3322  same build, DATABASE_URL as the table owner qr_e2e (the L-5 role guard must refuse it)
# Scratch: Postgres database qr_rt2_live (owner qr_e2e), Redis DB 11. Secrets are random per run.
set -uo pipefail
set -m
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../../.." && pwd)"
web="$root/apps/web"
logs="$(mktemp -d -t rt2-cui.XXXXXX)"
outbox="$logs/outbox"
P1=3321; P2=3322
REDIS_URL="redis://127.0.0.1:6379/11"
DB="qr_rt2_live"
OWNER_URL="postgres://qr_e2e@127.0.0.1:5432/$DB"
APP_URL="postgres://qr_e2e_web@127.0.0.1:5432/$DB"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -- -"$p" 2>/dev/null; done
  sleep 1
  for p in "${pids[@]}"; do kill -9 -- -"$p" 2>/dev/null; done
  psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
  redis-cli -n 11 flushdb >/dev/null 2>&1
  [ -n "${KEEP_LOGS:-}" ] && cp "$logs"/*.log "$here/" 2>/dev/null
  rm -rf "$logs"
}
trap cleanup EXIT

redis-cli -n 11 flushdb >/dev/null
psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
psql -h 127.0.0.1 -d postgres -qc "CREATE DATABASE $DB OWNER qr_e2e" >/dev/null || exit 99
(cd "$web" && NODE_ENV=development DATABASE_URL="$OWNER_URL" npx tsx --tsconfig tsconfig.json src/server/db/migrate-main.ts) || exit 99

common=(NODE_ENV=production QR_E2E_ALLOW_HTTP_LOOPBACK=1 REDIS_URL="$REDIS_URL"
  TLS_WORKER_URL="http://127.0.0.1:1" TLS_WORKER_TOKEN="$(openssl rand -hex 32)"
  RATE_LIMIT_HMAC_KEY="$(openssl rand -hex 32)" EMAIL_HMAC_KEY="$(openssl rand -hex 32)"
  TRUSTED_PROXY_HOPS=1 MAIL_TRANSPORT=outbox MAIL_OUTBOX_DIR="$outbox")
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" DATABASE_URL="$APP_URL" npx next start -H 127.0.0.1 -p $P1 >"$logs/app1.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P2" DATABASE_URL="$OWNER_URL" npx next start -H 127.0.0.1 -p $P2 >"$logs/app2.log" 2>&1) &
pids+=($!)
for u in "http://127.0.0.1:$P1/api/health" "http://127.0.0.1:$P2/api/health"; do
  for _ in $(seq 1 60); do curl -sf "$u" >/dev/null && break; sleep 1; done
done

(cd "$web" && APP="http://127.0.0.1:$P1" APP_OWNER="http://127.0.0.1:$P2" OUTBOX="$outbox" REDIS_URL="$REDIS_URL" \
  OWNER_URL="$OWNER_URL" FIXTURES="$web/test-fixtures/checker-ui" node "$here/live-poc.mjs")
rc=$?
echo "--- app2 (owner role) log: checker_ui_refused lines:"
grep -c "checker_ui_refused" "$logs/app2.log" || true
echo "--- app log lines mentioning an email address or a token (must be 0):"
grep -Eic '@corp-fixture|@attacker-fixture|"token"|#t=' "$logs/app1.log" || true
exit $rc
