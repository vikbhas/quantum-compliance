#!/usr/bin/env bash
# Live red-team PoC, checker-ui round 3. Three `next start` servers of the existing build, 127.0.0.1 only:
#   :3331 SHARE_LINKS=enabled, outbox mail   :3332 same, DATABASE_URL = table owner (guard must refuse)
#   :3333 production defaults (SHARE_LINKS unset, mail disabled), SAME database and Redis DB as :3331
# Runs the round-2 live suite against :3331/:3332, then live-r3.mjs against :3331/:3333.
# Scratch: database qr_rt3_live, Redis DB 11 (must be empty at start). Secrets are random per run.
set -uo pipefail
set -m
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../../../../.." && pwd)"; web="$root/apps/web"
logs="$(mktemp -d -t rt3-cui.XXXXXX)"; outbox="$logs/outbox"; DB=qr_rt3_live
export REDIS_URL="redis://127.0.0.1:6379/11"
OWNER_URL="postgres://qr_e2e@127.0.0.1:5432/$DB"; APP_URL="postgres://qr_e2e_web@127.0.0.1:5432/$DB"
[ "$(redis-cli -n 11 dbsize)" = 0 ] || { echo "Redis DB 11 is not empty; refusing to flush it"; exit 98; }
for p in 3331 3332 3333; do lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null && { echo "port $p in use"; exit 97; }; done
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -- -"$p" 2>/dev/null; done; sleep 1
  for p in "${pids[@]}"; do kill -9 -- -"$p" 2>/dev/null; done
  psql -h 127.0.0.1 -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
  redis-cli -n 11 flushdb >/dev/null; rm -rf "$logs"
}
trap cleanup EXIT
psql -h 127.0.0.1 -d postgres -qc "CREATE DATABASE $DB OWNER qr_e2e" || exit 99
(cd "$web" && NODE_ENV=development DATABASE_URL="$OWNER_URL" npx tsx --tsconfig tsconfig.json src/server/db/migrate-main.ts) || exit 99
common=(NODE_ENV=production QR_E2E_ALLOW_HTTP_LOOPBACK=1 TLS_WORKER_URL="http://127.0.0.1:1" TLS_WORKER_TOKEN="$(openssl rand -hex 32)"
  RATE_LIMIT_HMAC_KEY="$(openssl rand -hex 32)" EMAIL_HMAC_KEY="$(openssl rand -hex 32)" TRUSTED_PROXY_HOPS=1 PRIVACY_CONTACT_EMAIL=privacy@e2e-fixture.eu)
start() { # port, extra env...
  local p=$1; shift
  (cd "$web" && env -u SHARE_LINKS -u MAIL_TRANSPORT "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$p" "$@" npx next start -H 127.0.0.1 -p "$p" >"$logs/$p.log" 2>&1) &
  pids+=($!)
}
start 3331 DATABASE_URL="$APP_URL" SHARE_LINKS=enabled MAIL_TRANSPORT=outbox MAIL_OUTBOX_DIR="$outbox"
start 3332 DATABASE_URL="$OWNER_URL" SHARE_LINKS=enabled MAIL_TRANSPORT=outbox MAIL_OUTBOX_DIR="$outbox"
start 3333 DATABASE_URL="$APP_URL"
for p in 3331 3332 3333; do
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$p/api/health" >/dev/null && break; sleep 1; done
done
cd "$web"
export APP="http://127.0.0.1:3331" APP_OWNER="http://127.0.0.1:3332" APP_DEFAULT="http://127.0.0.1:3333" OUTBOX="$outbox" OWNER_URL FIXTURES="$web/test-fixtures/checker-ui"
echo "=== round-2 live suite, re-run"; node "$root/.reviews/checker-ui/round-2/red-team-poc/live/live-poc.mjs"; a=$?
echo; echo "=== round-3 live attacks"; node "$here/live-r3.mjs"; b=$?
echo "--- unsafe-role refusals logged by :3332: $(grep -c checker_ui_refused "$logs/3332.log")"
echo "--- app log lines with an address or a token (must be 0): $(cat "$logs"/*.log | grep -Eic '@corp-fixture|@attacker-fixture|"token"|#t=')"
exit $((a + b))
