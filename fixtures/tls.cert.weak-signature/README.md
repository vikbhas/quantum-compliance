# tls.cert.weak-signature

Flags a leaf certificate signed with SHA-1 or MD5 (collision attacks). Grade cap: F.

- Positive: SHA1-RSA, ECDSA-SHA1, MD5-RSA.
- Negative: SHA256-RSA, SHA384-RSAPSS.
