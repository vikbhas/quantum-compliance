# tls.cert.invalid

Flags a leaf certificate that a browser would reject: untrusted chain, hostname mismatch,
expired or not yet valid. Evidence lists the reason codes only (no subject/issuer text).
Grade cap: F.

- Positive: self-signed (untrusted), wrong hostname, expired, not yet valid.
  Expired certificates also fail chain verification, so both reasons are listed.
- Negative: a valid, trusted certificate.
