# tls.cert.weak-key

Flags a leaf certificate key below today's classical minimum: RSA < 2048 bits or ECDSA < 256 bits.
Grade cap: F.

- Positive: RSA-1024, ECDSA-224, and `rsa-below-1024.error.json`.
- `rsa-below-1024.error.json` is not an observation but the worker error `{"error":"cert_key_too_small"}`:
  the leaf was seen with an RSA key under 1024 bits, which standard clients refuse, so the handshake
  cannot complete (SEC-tls-checker-27). The golden harness parses `*.error.json` files with
  `{ error: TlsErrorCodeSchema }` and grades them through the error path. The finding has no
  `keySizeBits` (only the bound is known): evidence `publicKeyAlgorithm=RSA keySizeBits<1024`.
- Negative: RSA-2048 (boundary), ECDSA P-256 (boundary), Ed25519 (fixed size, not checked).
