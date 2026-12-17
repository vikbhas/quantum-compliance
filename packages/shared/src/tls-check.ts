import { z } from "zod";
import { ScanResultSchema } from "./scan-result";

/**
 * Contract for the free public TLS check (docs/plans/tls-checker.md §3).
 * The Go worker (workers/tls) only observes a handshake; every field here is an enum,
 * a number, a boolean or a timestamp, so no attacker-controlled free text (cert subject,
 * issuer, SAN, raw errors, IPs) can reach the UI or a report.
 */

/** Reserved / internal-only TLDs that a public check must never target. */
export const RESERVED_TLDS: ReadonlySet<string> = new Set([
  "localhost",
  "local",
  "internal",
  "test",
  "invalid",
  "example",
  "onion",
  "arpa",
  "lan",
  "home",
  "corp",
  "intranet",
]);

const MAX_HOST_LENGTH = 253;
const LDH_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Characters that must never appear in user input: URL syntax, IPv6 literal brackets,
// userinfo, percent-encoding, backslash and whitespace. Control characters: see hasControlChar.
const FORBIDDEN_CHARS = /[:/@[\]\\?#%\s]/u;

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

/**
 * Normalises a user-supplied hostname to its lowercase A-label form, or returns null if it
 * is not an acceptable public DNS name. Uses the WHATWG URL host parser (same IDNA/UTS-46
 * algorithm as node:url domainToASCII) so it runs in the browser and on the server.
 * The Go worker re-checks the same rules (netguard.ValidateHost).
 */
export function normalizeHost(input: string): string | null {
  let host = input.trim().toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.length === 0 || host.length > MAX_HOST_LENGTH) return null;
  if (FORBIDDEN_CHARS.test(host) || hasControlChar(host)) return null;

  let ascii: string;
  try {
    ascii = new URL(`http://${host}/`).hostname;
  } catch {
    return null;
  }
  // The URL parser rewrites IPv4-ish input (127.1, 0x7f.1, 2130706433) to dotted quads;
  // the numeric-TLD rule below rejects those. A changed label count means the parser
  // reinterpreted the input, so reject rather than check something the user did not type.
  if (ascii.split(".").length !== host.split(".").length) return null;
  if (ascii.length === 0 || ascii.length > MAX_HOST_LENGTH) return null;

  const labels = ascii.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => LDH_LABEL.test(l))) return null;
  const tld = labels[labels.length - 1] as string;
  if (/^[0-9]+$/.test(tld)) return null;
  if (RESERVED_TLDS.has(tld)) return null;
  return ascii;
}

/** A public DNS hostname, normalised to its lowercase A-label (punycode) form. */
export const HostSchema = z
  .string()
  .max(1024)
  .transform((value, ctx) => {
    const host = normalizeHost(value);
    if (host === null) {
      ctx.addIssue({ code: "custom", message: "invalid_host" });
      return z.NEVER;
    }
    return host;
  });

export const TlsCheckRequestSchema = z.object({ host: HostSchema }).strict();
export type TlsCheckRequest = z.infer<typeof TlsCheckRequestSchema>;

/** Payload of a BullMQ `tls-check` job and of the worker's POST /v1/check. */
export const TlsCheckJobSchema = z.object({ checkId: z.uuid(), host: HostSchema }).strict();
export type TlsCheckJob = z.infer<typeof TlsCheckJobSchema>;

export const TlsVersionSchema = z.enum(["1.0", "1.1", "1.2", "1.3"]);
export type TlsVersion = z.infer<typeof TlsVersionSchema>;

/** Every cipher suite name Go's crypto/tls can negotiate, plus "unknown". Mirrored in workers/tls/internal/checker. */
export const CIPHER_SUITES = [
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_RSA_WITH_RC4_128_SHA",
  "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
  "TLS_RSA_WITH_AES_128_CBC_SHA",
  "TLS_RSA_WITH_AES_256_CBC_SHA",
  "TLS_RSA_WITH_AES_128_CBC_SHA256",
  "TLS_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
  "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
  "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
  "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
  "unknown",
] as const;
export const CipherSuiteSchema = z.enum(CIPHER_SUITES);
export type CipherSuite = z.infer<typeof CipherSuiteSchema>;

export const KEX_GROUPS = [
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "MLKEM1024",
  "X25519",
  "P-256",
  "P-384",
  "P-521",
  "none",
  "unknown",
] as const;
export const KexGroupSchema = z.enum(KEX_GROUPS);
export type KexGroup = z.infer<typeof KexGroupSchema>;

/** Post-quantum key exchange groups: the ML-KEM hybrids and pure ML-KEM-1024 (TE-tls-checker-2). */
export const PQ_KEX_GROUPS: ReadonlySet<KexGroup> = new Set([
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "MLKEM1024",
]);

/** True if the negotiated group is a post-quantum key exchange (ML-KEM hybrid or pure ML-KEM). */
export function isPqKexGroup(group: KexGroup): boolean {
  return PQ_KEX_GROUPS.has(group);
}

/** The three TLS 1.3 suites; only they are valid at TLS 1.3, and never below it. */
const TLS13_SUITES: ReadonlySet<CipherSuite> = new Set([
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
]);

/** True for AEAD cipher suites (GCM, ChaCha20-Poly1305; all TLS 1.3 suites). */
export function isAeadSuite(suite: CipherSuite): boolean {
  return suite.includes("_GCM_") || suite.includes("CHACHA20_POLY1305");
}

export const CertPublicKeyAlgorithmSchema = z.enum(["RSA", "ECDSA", "Ed25519", "ML-DSA", "unknown"]);
export type CertPublicKeyAlgorithm = z.infer<typeof CertPublicKeyAlgorithmSchema>;

export const SIGNATURE_ALGORITHMS = [
  "MD2-RSA",
  "MD5-RSA",
  "SHA1-RSA",
  "SHA256-RSA",
  "SHA384-RSA",
  "SHA512-RSA",
  "DSA-SHA1",
  "DSA-SHA256",
  "ECDSA-SHA1",
  "ECDSA-SHA256",
  "ECDSA-SHA384",
  "ECDSA-SHA512",
  "SHA256-RSAPSS",
  "SHA384-RSAPSS",
  "SHA512-RSAPSS",
  "Ed25519",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "unknown",
] as const;
export const SignatureAlgorithmSchema = z.enum(SIGNATURE_ALGORITHMS);
export type SignatureAlgorithm = z.infer<typeof SignatureAlgorithmSchema>;

export const TlsCertSchema = z
  .object({
    publicKeyAlgorithm: CertPublicKeyAlgorithmSchema,
    keySizeBits: z.number().int().min(0).max(65536),
    signatureAlgorithm: SignatureAlgorithmSchema,
    notBefore: z.iso.datetime(),
    notAfter: z.iso.datetime(),
    chainValid: z.boolean(),
    hostnameMatch: z.boolean(),
  })
  .strict();

/** Facts observed in one TLS handshake. No grading; that happens in tls-grade.ts. */
export const TlsObservationSchema = z
  .object({
    tlsVersion: TlsVersionSchema,
    cipherSuite: CipherSuiteSchema,
    kexGroup: KexGroupSchema,
    kexGroupId: z.number().int().min(0).max(65535),
    x25519mlkem768: z.boolean(),
    cert: TlsCertSchema,
    resolvedFamily: z.enum(["ipv4", "ipv6"]),
  })
  .strict()
  .refine((o) => o.x25519mlkem768 === (o.kexGroup === "X25519MLKEM768"), {
    message: "x25519mlkem768 must match kexGroup",
    path: ["x25519mlkem768"],
  })
  // TE-tls-checker-10 (threat T2): reject observations no real handshake can produce.
  .refine((o) => (o.tlsVersion === "1.3") === TLS13_SUITES.has(o.cipherSuite), {
    message: "TLS 1.3 requires a TLS 1.3 cipher suite, and TLS <= 1.2 forbids one",
    path: ["cipherSuite"],
  })
  .refine((o) => !isPqKexGroup(o.kexGroup) || o.tlsVersion === "1.3", {
    message: "post-quantum groups require TLS 1.3",
    path: ["kexGroup"],
  })
  .refine((o) => o.kexGroup !== "none" || o.tlsVersion !== "1.3", {
    message: "kexGroup none (RSA key transport) requires TLS <= 1.2",
    path: ["kexGroup"],
  });
export type TlsObservation = z.infer<typeof TlsObservationSchema>;

/**
 * Machine-readable failure codes. `forbidden_address` is deliberately folded into
 * `no_public_address` so responses are not an oracle for internal DNS (threat I1).
 * Graded F: `not_tls`, `no_common_params` (reason `handshake_failed`) and `cert_key_too_small`
 * (reason `weak_key` plus a `tls.cert.weak-key` finding). All others are ungraded.
 * - `closed_after_hello`: the peer closed or reset after our ClientHello without sending a
 *   byte (temporary failure, or a server/middlebox that cannot handle a large post-quantum
 *   ClientHello).
 * - `not_tls`: the server answered with bytes that are not a TLS record, or sent a
 *   certificate chain above the read cap / Go's 262144-byte certificate-message limit (graded F).
 * - `no_common_params`: the server answered with a handshake_failure, protocol_version or
 *   insufficient_security alert before its certificate, or selected a version below TLS 1.0
 *   (it refused every version, cipher suite and key exchange offered; graded F).
 * - `cert_key_too_small`: the server's leaf certificate was received and has an RSA key under
 *   1024 bits, which standard clients refuse, so the handshake could not complete (graded F,
 *   `weak_key`; SEC-tls-checker-27).
 * - `client_cert_required`: the server requires a client certificate (mutual TLS).
 * - `handshake_aborted`: the server answered with TLS but the handshake did not complete for
 *   any other reason (another alert, an alert after the certificate, a drop after valid TLS
 *   bytes, a certificate or message a standard client could not process). Ungraded:
 *   nothing was positively observed (DA-tls-checker-9).
 */
export const TlsErrorCodeSchema = z.enum([
  "dns_failed",
  "no_public_address",
  "connect_failed",
  "timeout",
  "not_tls",
  "internal",
  "closed_after_hello",
  "no_common_params",
  "client_cert_required",
  "handshake_aborted",
  "cert_key_too_small",
]);
export type TlsErrorCode = z.infer<typeof TlsErrorCodeSchema>;

const GRADED_ERRORS: ReadonlySet<TlsErrorCode> = new Set(["not_tls", "no_common_params", "cert_key_too_small"]);

/** True if a failed check still gets a grade (F): the server answered, but not with usable TLS. */
export function isGradedError(code: TlsErrorCode): boolean {
  return GRADED_ERRORS.has(code);
}

/** Response body of the Go worker's POST /v1/check: exactly one of observation or error. */
export const WorkerResponseSchema = z.union([
  z.object({ observation: TlsObservationSchema }).strict(),
  z.object({ error: TlsErrorCodeSchema }).strict(),
]);
export type WorkerResponse = z.infer<typeof WorkerResponseSchema>;

export const GradeReasonSchema = z.enum([
  "handshake_failed",
  "legacy_tls",
  "cert_untrusted",
  "cert_hostname",
  "cert_expired",
  "weak_key",
  "weak_signature",
  "non_aead_cipher",
  "no_forward_secrecy",
  "cert_expiring",
  "no_tls13",
  "classical_kex",
]);
export type GradeReason = z.infer<typeof GradeReasonSchema>;

/** GET /api/v1/tls-check/{checkId} response. */
export const TlsCheckResponseSchema = ScanResultSchema.extend({
  kind: z.literal("tls-public"),
  error: TlsErrorCodeSchema.optional(),
  tls: TlsObservationSchema.optional(),
  gradeReasons: z.array(GradeReasonSchema).max(GradeReasonSchema.options.length),
}).strict();
export type TlsCheckResponse = z.infer<typeof TlsCheckResponseSchema>;
