# tls.cipher.non-aead

Flags a negotiated cipher suite that is not AEAD (CBC or RC4). Grade cap: E.
All TLS 1.3 suites are AEAD.

- Positive: ECDHE-RSA-AES128-CBC-SHA, ECDHE-RSA-RC4-SHA (TLS 1.2).
- Negative: AES-GCM and ChaCha20-Poly1305 in TLS 1.2 and 1.3.
