# tls.cert.expiring

Flags a certificate that is still valid but expires within 7 days of the check
(`finishedAt`). Grade cap: D.

- Positive: 3 days left, exactly 7 days left (boundary).
- Negative: 30 days left; an already expired certificate (that is `tls.cert.invalid`, not expiring).
