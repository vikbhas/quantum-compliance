import {
  isPqKexGroup,
  type GradeReason,
  type TlsCheckResponse,
  type TlsErrorCode,
  type TlsObservation,
} from "@quantumready/shared";

/**
 * User-facing copy for the TLS check result page. Kept pure so it is unit-tested; the
 * component only renders these strings (React-escaped, no raw HTML).
 *
 * The A-F letter grades the ONE connection the checker negotiated (key exchange, protocol,
 * certificate). It is not a grade of the server's whole configuration (DA-tls-checker-4).
 */

export const GRADE_LABEL = "Grade of the connection we negotiated";

/** D-24: shown instead of a letter when a check failed without an observed, gradable fact. */
export const NO_GRADE = "No grade";

/**
 * D-25 (with TE-tls-checker-r3-7, RED-17, TE-r4-4): servers that offer only algorithms a
 * standard client does not support fail the handshake; say so instead of implying an outage.
 */
export const COMPAT_HINT =
  "Like browsers, this check uses a standard TLS client. A server that offers only algorithms standard clients do not support " +
  "(for example Brainpool curves, SHA-1 handshake signatures, Ed448 or P-224 certificates, DHE-only or CCM-only cipher suites, " +
  "RSA-512 on TLS 1.3, or RSA-PSS-only certificates) cannot complete the handshake.";

/** The compatibility hint for failures that standard-client limits can cause, else null. */
export function compatHintFor(r: { error?: TlsErrorCode | undefined }): string | null {
  return r.error === "no_common_params" || r.error === "handshake_aborted" ? COMPAT_HINT : null;
}

export const REASONS: Record<GradeReason, string> = {
  handshake_failed: "The server did not complete a TLS handshake.",
  legacy_tls: "Deprecated TLS 1.0 or 1.1 was negotiated.",
  cert_untrusted:
    "A standard TLS client could not verify the certificate chain to a trusted root (this includes a missing intermediate certificate).",
  cert_hostname: "The certificate does not match the domain.",
  cert_expired: "The certificate is expired or not yet valid.",
  weak_key: "The certificate key is too small.",
  weak_signature: "The certificate uses a SHA-1 or MD5 signature.",
  non_aead_cipher: "A non-AEAD (CBC) cipher suite was negotiated.",
  no_forward_secrecy: "RSA key transport was negotiated: there is no forward secrecy.",
  cert_expiring: "The certificate expires within 7 days.",
  no_tls13: "TLS 1.3 was not negotiated.",
  classical_kex: "The key exchange is not quantum-safe (no ML-KEM).",
};

export const ERRORS: Record<TlsErrorCode, string> = {
  dns_failed: "The domain could not be resolved.",
  no_public_address: "The domain does not resolve only to public internet addresses, so it was not checked.",
  connect_failed: "Could not connect to port 443.",
  timeout: "The server did not answer in time.",
  not_tls:
    "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS client accepts (over 256 KiB).",
  internal: "The check could not be completed. Please try again later.",
  closed_after_hello:
    "The server closed the connection without answering. This can be a temporary failure, or a server or middlebox that cannot handle a large (post-quantum) TLS ClientHello. No grade was given; please try again later.",
  no_common_params: "The server refused every protocol version, cipher suite and key exchange offered.",
  client_cert_required:
    "The server requires a client certificate (mutual TLS), so the handshake could not be completed. The result was not graded.",
  handshake_aborted:
    "The TLS handshake did not complete: the server aborted it, the connection dropped, or a standard client could not handle the server's certificate or messages. No grade was given. If this happens again, the server's TLS setup is likely incompatible with standard clients.",
  cert_key_too_small: "The server's certificate uses an RSA key smaller than 1024 bits, which standard clients refuse.",
};

/** "Post-quantum key exchange: yes/no (<group>)", based on the shared PQ-group set. */
export function pqStatusText(tls: Pick<TlsObservation, "kexGroup" | "kexGroupId">): string {
  if (tls.kexGroup === "unknown") return `Post-quantum key exchange: unknown (group ${tls.kexGroupId})`;
  const name = tls.kexGroup === "none" ? "RSA key transport" : tls.kexGroup;
  return `Post-quantum key exchange: ${isPqKexGroup(tls.kexGroup) ? "yes" : "no"} (${name})`;
}

/** Shown under the grade of an observed connection (DA-tls-checker-4, -8). */
export function scopeNote(family: TlsObservation["resolvedFamily"] | undefined): string {
  const where = family === "ipv6" ? "one IPv6 address" : family === "ipv4" ? "one IPv4 address" : "one address";
  return (
    `This check makes one connection to ${where} of the domain and grades only what was negotiated on it. ` +
    "It does not test whether older TLS versions or weaker cipher suites are also enabled, or other addresses of the domain. " +
    "The grade does not mean the certificate is quantum-safe."
  );
}

/**
 * The scope note for a result, or null when nothing was observed (TE-tls-checker-r2-9): the
 * note describes "what was negotiated", which is false for DNS, connect or handshake failures.
 */
export function scopeNoteFor(r: Pick<TlsCheckResponse, "tls"> & Partial<Pick<TlsCheckResponse, "error" | "grade">>): string | null {
  return r.tls ? scopeNote(r.tls.resolvedFamily) : null;
}
