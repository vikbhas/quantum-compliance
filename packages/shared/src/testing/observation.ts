import type { TlsObservation } from "../tls-check";

/** A grade-A observation used as the base for unit tests. Test-only; excluded from coverage. */
export const baseObservation: TlsObservation = {
  tlsVersion: "1.3",
  cipherSuite: "TLS_AES_128_GCM_SHA256",
  kexGroup: "X25519MLKEM768",
  kexGroupId: 4588,
  x25519mlkem768: true,
  cert: {
    publicKeyAlgorithm: "ECDSA",
    keySizeBits: 256,
    signatureAlgorithm: "ECDSA-SHA256",
    notBefore: "2026-11-01T00:00:00Z",
    notAfter: "2027-02-01T00:00:00Z",
    chainValid: true,
    hostnameMatch: true,
  },
  resolvedFamily: "ipv4",
};
