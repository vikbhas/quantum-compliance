#!/usr/bin/env bash
# Starts a throwaway local stack (qr_e2e worker, consumer, two Next.js production servers on
# the existing `next build` output) on loopback, runs live-poc.mjs, then stops everything.
# Redis DB 14 is used and only tlscheck:* keys there are touched. Secrets are random per run.
set -uo pipefail
set -m  # each background job gets its own process group so cleanup kills grandchildren
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../../.." && pwd)"
web="$root/apps/web"
logs="$(mktemp -d -t rt-live.XXXXXX)"
WPORT=18281; P0=3201; P1=3202
REDIS_URL="redis://127.0.0.1:6379/14"
TOKEN="$(openssl rand -hex 32)"
pids=()
cleanup() { for p in "${pids[@]}"; do kill -- -"$p" 2>/dev/null; done; }
trap cleanup EXIT

redis-cli -n 14 --scan --pattern 'tlscheck:*' | xargs -r redis-cli -n 14 del >/dev/null 2>&1 || true
redis-cli -n 14 --scan --pattern 'bull:tls-check:*' | xargs -r redis-cli -n 14 del >/dev/null 2>&1 || true

(cd "$root/workers/tls" && TLS_WORKER_TOKEN="$TOKEN" TLS_WORKER_ADDR="127.0.0.1:$WPORT" go run -tags qr_e2e ./cmd/tlse2e >"$logs/worker.log" 2>&1) &
pids+=($!)

common=(NODE_ENV=production QR_E2E_ALLOW_HTTP_LOOPBACK=1 REDIS_URL="$REDIS_URL"
  TLS_WORKER_URL="http://127.0.0.1:$WPORT" TLS_WORKER_TOKEN="$TOKEN" RATE_LIMIT_HMAC_KEY="$(openssl rand -hex 32)")
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" npm run worker:tls >"$logs/consumer.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P0" TRUSTED_PROXY_HOPS=0 npx next start -H 127.0.0.1 -p $P0 >"$logs/app0.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" TRUSTED_PROXY_HOPS=1 npx next start -H 127.0.0.1 -p $P1 >"$logs/app1.log" 2>&1) &
pids+=($!)

for u in "http://127.0.0.1:$WPORT/healthz" "http://127.0.0.1:$P0/api/health" "http://127.0.0.1:$P1/api/health"; do
  for _ in $(seq 1 120); do curl -sf "$u" >/dev/null && break; sleep 1; done
done
for _ in $(seq 1 60); do grep -q "consumer ready" "$logs/consumer.log" && break; sleep 1; done

APP_HOPS0="http://127.0.0.1:$P0" APP_HOPS1="http://127.0.0.1:$P1" WORKER_URL="http://127.0.0.1:$WPORT" node "$here/live-poc.mjs"
echo "--- worker log (tail)"; tail -5 "$logs/worker.log"
echo "--- consumer log (tail)"; tail -5 "$logs/consumer.log"
redis-cli -n 14 --scan --pattern 'tlscheck:*' | xargs -r redis-cli -n 14 del >/dev/null 2>&1 || true
