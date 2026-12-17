#!/usr/bin/env bash
# DA round-2 PoC: loopback openssl s_server instances with certificates Go's x509 refuses.
# A FAILING test means the false-F outcome reproduced.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../workers/tls" && pwd)"
O="${OPENSSL:-/opt/homebrew/bin/openssl}"
w="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$w"' EXIT
cd "$w"
"$O" ecparam -name brainpoolP256r1 -genkey -noout -out bp.key
"$O" req -x509 -new -key bp.key -out bp.crt -days 30 -subj /CN=da-poc.eu -addext subjectAltName=DNS:da-poc.eu
"$O" genrsa -out rsa.key 2048 2>/dev/null
"$O" req -x509 -new -key rsa.key -out neg.crt -days 30 -subj /CN=da-poc.eu -addext subjectAltName=DNS:da-poc.eu -set_serial -12345
"$O" s_server -quiet -accept 127.0.0.1:47101 -cert bp.crt -key bp.key -tls1_2 -naccept 10 >/dev/null 2>&1 &
"$O" s_server -quiet -accept 127.0.0.1:47102 -cert bp.crt -key bp.key -naccept 10 >/dev/null 2>&1 &
"$O" s_server -quiet -accept 127.0.0.1:47103 -cert neg.crt -key rsa.key -naccept 10 >/dev/null 2>&1 &
"$O" req -x509 -new -key rsa.key -out rsa.crt -days 30 -subj /CN=da-poc.eu -addext subjectAltName=DNS:da-poc.eu
"$O" s_server -quiet -accept 127.0.0.1:47104 -cert rsa.crt -key rsa.key -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -sigalgs RSA+SHA1 -naccept 10 >/dev/null 2>&1 &
sleep 1
ov="$w/ov.json"
printf '{"Replace":{"%s/internal/checker/checker_da2_test.go":"%s/checker_da2_test.go"}}' "$mod" "$here" > "$ov"
cd "$mod"
DA_PORTS="brainpoolP256r1-tls12=47101,brainpoolP256r1-tls13=47102,rsa-negative-serial=47103,tls12-sha1-only-sigalgs=47104" \
  go test -count=1 -overlay "$ov" -run TestDA2 -v ./internal/checker/
