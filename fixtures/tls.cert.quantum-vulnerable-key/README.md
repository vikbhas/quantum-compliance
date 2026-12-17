# tls.cert.quantum-vulnerable-key

Flags a leaf certificate with an RSA, ECDSA or Ed25519 key (all broken by Shor).
Informational for planning: no publicly trusted PQ (ML-DSA) certificates exist yet, so
this finding never lowers the grade.

- Positive: RSA-2048, ECDSA P-256, Ed25519.
- Negative: ML-DSA-65.
