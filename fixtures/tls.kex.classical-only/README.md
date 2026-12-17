# tls.kex.classical-only

Flags a handshake whose negotiated key exchange group is not post-quantum. Post-quantum
groups are the ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
and pure `MLKEM1024`. Classical ECDHE/RSA key exchange is breakable by Shor's algorithm, so
recorded traffic can be decrypted later ("harvest now, decrypt later"). Grade cap: B (TLS 1.3),
lower caps apply for TLS 1.2.

- Positive: TLS 1.3 + X25519, TLS 1.2 + P-256, TLS 1.2 RSA key transport (`kexGroup: none`),
  an unknown group ID.
- Negative: each of the three ML-KEM hybrid groups and pure ML-KEM-1024 (round 2, TE-tls-checker-2).
- Edge cases:
  - `none` (RSA key transport, TLS <= 1.2) is reported as `RSA key transport` with the title
    "RSA key transport, no forward secrecy" and also caps the grade at E (`no_forward_secrecy`,
    TE-tls-checker-9).
  - An unknown group is still capped at B (fail closed) but the finding says
    `quantumRisk: unknown` with its own title, because it might be a PQ group we do not know yet
    (TE-tls-checker-7).
