#!/usr/bin/env bash
# Round-2 live stack on loopback: DNS stub, PRODUCTION tlsworker (no qr_e2e tag, embedded
# anchors), the consumer and two `next start` servers on the existing production build.
# Redis DB 13 only (tlscheck:* and bull:tls-check:* keys there are cleared before and after).
# Also checks start-up refusals (env and CA-bundle override). Everything is stopped on exit.
set -uo pipefail
set -m
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../../.." && pwd)"
web="$root/apps/web"
logs="$(mktemp -d -t rt2-live.XXXXXX)"
DNSPORT=15353; WPORT=18381; P0=3211; P1=3212; P2=3213
REDIS_URL="redis://127.0.0.1:6379/13"
TOKEN="$(openssl rand -hex 32)"
pids=()
cleanup() {
  for p in ${pids[@]+"${pids[@]}"}; do kill -- -"$p" 2>/dev/null; done
  redis-cli -n 13 --scan --pattern 'tlscheck:*' | xargs redis-cli -n 13 del >/dev/null 2>&1 || true
  redis-cli -n 13 --scan --pattern 'bull:tls-check:*' | xargs redis-cli -n 13 del >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

python3 -I "$here/dns_stub.py" $DNSPORT "$logs/dns.log" &
pids+=($!)

(cd "$root/workers/tls" && go build -trimpath -o "$logs/tlsworker" ./cmd/tlsworker) || exit 1

echo "--- CA-bundle override refusals (production tlsworker)"
for b in "relative/roots.pem" "/etc/ssl/cert.pem" "/dev/null" "$logs/does-not-exist.pem"; do
  out="$(TLS_WORKER_TOKEN="$TOKEN" TLS_WORKER_ADDR="127.0.0.1:0" TLS_WORKER_CA_BUNDLE="$b" perl -e "alarm 5; exec @ARGV" "$logs/tlsworker" 2>&1 | head -c 400)"
  echo "TLS_WORKER_CA_BUNDLE=$b -> $(echo "$out" | grep -o '"err":"[^"]*"' | head -1)"
done

(TLS_WORKER_TOKEN="$TOKEN" TLS_WORKER_ADDR="127.0.0.1:$WPORT" TLS_WORKER_DNS="127.0.0.1:$DNSPORT" "$logs/tlsworker" >"$logs/worker.log" 2>&1) &
pids+=($!)

common=(NODE_ENV=production QR_E2E_ALLOW_HTTP_LOOPBACK=1 REDIS_URL="$REDIS_URL"
  TLS_WORKER_URL="http://127.0.0.1:$WPORT" TLS_WORKER_TOKEN="$TOKEN" RATE_LIMIT_HMAC_KEY="$(openssl rand -hex 32)")
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" TRUSTED_PROXY_HOPS=1 npm run worker:tls >"$logs/consumer.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P0" TRUSTED_PROXY_HOPS=0 QR_ALLOW_NO_PROXY=1 npx next start -H 127.0.0.1 -p $P0 >"$logs/app0.log" 2>&1) &
pids+=($!)
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P1" TRUSTED_PROXY_HOPS=1 npx next start -H 127.0.0.1 -p $P1 >"$logs/app1.log" 2>&1) &
pids+=($!)
# Negative control: production without TRUSTED_PROXY_HOPS and without the opt-in must not serve.
(cd "$web" && env "${common[@]}" NEXT_PUBLIC_APP_URL="http://127.0.0.1:$P2" npx next start -H 127.0.0.1 -p $P2 >"$logs/app2.log" 2>&1) &
pids+=($!)

for u in "http://127.0.0.1:$WPORT/healthz" "http://127.0.0.1:$P0/api/health" "http://127.0.0.1:$P1/api/health"; do
  for _ in $(seq 1 120); do curl -sf "$u" >/dev/null && break; sleep 1; done
done
for _ in $(seq 1 60); do grep -q "consumer ready" "$logs/consumer.log" && break; sleep 1; done

echo "--- negative control: production start without TRUSTED_PROXY_HOPS / QR_ALLOW_NO_PROXY"
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "origin: http://127.0.0.1:$P2" -H 'content-type: application/json' \
  --data '{"host":"localhost"}' "http://127.0.0.1:$P2/api/v1/tls-check" || true)"
echo "app without hops: POST -> HTTP $code; log: $(grep -o 'Invalid environment variables[^"]*' "$logs/app2.log" | head -1)"

APP_NOPROXY="http://127.0.0.1:$P0" APP_HOPS1="http://127.0.0.1:$P1" node "$here/live-poc.mjs"
echo "--- DNS names the production worker asked the stub for (all must be *.poc-attacker.eu)"
sort "$logs/dns.log" | uniq -c
echo "--- worker log (outcomes)"; grep -o '"host":"[^"]*","outcome":"[^"]*"' "$logs/worker.log" | sort | uniq -c
