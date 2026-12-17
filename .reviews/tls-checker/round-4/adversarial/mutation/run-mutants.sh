#!/usr/bin/env bash
# Mutation run for the round-4 conditions. Each mutant is a sed edit of a COPY of checker.go,
# injected with go test -overlay. The application file is never modified.
# Kill sets: (repo) the builder's checker tests; (te4) the round-4 TE adversarial tests.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mod="$(cd "$here/../../../../../workers/tls" && pwd)"
src="$mod/internal/checker/checker.go"
adv="$here/../go/zz_r4_te_test.go"
work="$(mktemp -d)"
mutate() { # name, perl substitution
  local name="$1" expr="$2" out="$work/$1.go"
  perl -0pe "$expr" "$src" > "$out"
  if cmp -s "$src" "$out"; then echo "$name: MUTATION DID NOT APPLY"; return; fi
  printf '{"Replace":{"%s":"%s"}}' "$src" "$out" > "$work/$name.repo.json"
  printf '{"Replace":{"%s":"%s","%s/internal/checker/zz_r4_te_test.go":"%s"}}' "$src" "$out" "$mod" "$adv" > "$work/$name.te4.json"
  (cd "$mod" && go test -count=1 -overlay "$work/$name.repo.json" ./internal/checker/ >/dev/null 2>&1); r=$?
  (cd "$mod" && go test -count=1 -overlay "$work/$name.te4.json" -run 'TestTE4_(Legacy|BitLength|SmallRSA|SmallIntermediate|UntrustedSubKiloBit|NonRSA|SubKiloBit|ChainBomb|HugeRSA|OpenSSL)' ./internal/checker/ >/dev/null 2>&1); a=$?
  echo "$name: repo-tests=$([ $r -ne 0 ] && echo KILLED || echo SURVIVED) te4-tests=$([ $a -ne 0 ] && echo KILLED || echo SURVIVED)"
}
mutate M1_drop_bits_gt0      's/f\.certSeen && f\.leafRSABits > 0 && f\.leafRSABits < minRSABits/f.certSeen \&\& f.leafRSABits < minRSABits/'
mutate M2_le_1024            's/f\.leafRSABits < minRSABits/f.leafRSABits <= minRSABits/'
mutate M3_drop_certSeen      's/f\.certSeen && f\.leafRSABits > 0/f.leafRSABits > 0/'
mutate M4_min_2048           's/const minRSABits = 1024/const minRSABits = 2048/'
mutate M5_min_512            's/const minRSABits = 1024/const minRSABits = 512/'
mutate M6_rule_above_rule1   's/(\tcase conn\.exceeded\.Load\(\) \|\| isOversizedHandshakeMessage\(err\):\n\t\treturn ErrNotTLS\n)(\tcase isTimeout\(err\) \|\| ctx\.Err\(\) != nil:\n\t\treturn ErrTimeout\n)(\tcase f\.certSeen && f\.leafRSABits > 0 && f\.leafRSABits < minRSABits:\n\t\treturn ErrCertKeyTooSmall\n)/$3$1$2/'
mutate M7_rule_below_rule5   's/(\tcase f\.certSeen && f\.leafRSABits > 0 && f\.leafRSABits < minRSABits:\n\t\treturn ErrCertKeyTooSmall\n)(.*?)(\tcase !f\.certSeen && isParameterAlert)/$2$1$3/s'
mutate M8_last_cert_not_leaf 's/PeerCertificates\[0\]\.PublicKey\.\(\*rsa\.PublicKey\)/PeerCertificates[len(cs.PeerCertificates)-1].PublicKey.(*rsa.PublicKey)/'
mutate M9_any_cert_small     's/if pub, ok := cs\.PeerCertificates\[0\]\.PublicKey\.\(\*rsa\.PublicKey\); ok && pub != nil && pub\.N != nil \{\n\t\treturn pub\.N\.BitLen\(\)\n\t\}/for _, c := range cs.PeerCertificates { if pub, ok := c.PublicKey.(*rsa.PublicKey); ok \&\& pub != nil \&\& pub.N != nil \&\& pub.N.BitLen() < 1024 { return pub.N.BitLen() } }\n\tif pub, ok := cs.PeerCertificates[0].PublicKey.(*rsa.PublicKey); ok \&\& pub != nil \&\& pub.N != nil {\n\t\treturn pub.N.BitLen()\n\t}/'
mutate M10_oversize_any_limit 's/strings\.HasSuffix\(m, oversizedCertificateMessage\)/strings.Contains(m, " exceeds maximum of ")/'
mutate M11_oversize_suffix_only 's/strings\.HasPrefix\(m, "tls: handshake message of length "\) && //'
mutate M12_record_only_if_verified 's/rsaBits = leafRSABits\(cs\)\n(\t+)chainValid, hostnameMatch = verify\(cs, h, roots, opts\.Now\(\)\)/chainValid, hostnameMatch = verify(cs, h, roots, opts.Now())\n$1if chainValid { rsaBits = leafRSABits(cs) }/'
rm -rf "$work"
