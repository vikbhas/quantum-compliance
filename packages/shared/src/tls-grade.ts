import type { Finding } from "./finding";
import { worseGrade, type Grade } from "./grade";
import {
  GradeReasonSchema,
  isAeadSuite,
  isGradedError,
  isPqKexGroup,
  type GradeReason,
  type TlsErrorCode,
  type TlsObservation,
} from "./tls-check";

/**
 * Deterministic A-F grading for the free TLS check (docs/plans/tls-checker.md §4).
 * Pure: no I/O, no clock reads (the caller injects `now`, normally the job's finishedAt).
 * The Go worker only observes; every grading decision lives here.
 */

export const GRADE_REASONS: readonly GradeReason[] = GradeReasonSchema.options;

/** Grade cap per reason. Final grade = worst cap, starting at A. */
const CAP: Record<GradeReason, Grade> = {
  handshake_failed: "F",
  legacy_tls: "F",
  cert_untrusted: "F",
  cert_hostname: "F",
  cert_expired: "F",
  weak_key: "F",
  weak_signature: "F",
  non_aead_cipher: "E",
  no_forward_secrecy: "E",
  cert_expiring: "D",
  no_tls13: "C",
  classical_kex: "B",
};

export const TLS_RULE_IDS = [
  "tls.kex.classical-only",
  "tls.version.legacy",
  "tls.cipher.non-aead",
  "tls.cert.quantum-vulnerable-key",
  "tls.cert.weak-key",
  "tls.cert.weak-signature",
  "tls.cert.invalid",
  "tls.cert.expiring",
] as const;
export type TlsRuleId = (typeof TLS_RULE_IDS)[number];

const EXPIRING_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;
const MIN_RSA_BITS = 2048;
const MIN_ECDSA_BITS = 256;
const WEAK_SIGNATURES = new Set(["MD2-RSA", "MD5-RSA", "SHA1-RSA", "DSA-SHA1", "ECDSA-SHA1"]);
/**
 * Certificate key algorithms that a cryptographically relevant quantum computer breaks (detection
 * metadata). Exported so every artefact (share page, OG image, PDF) uses this one set (checker-ui M-4).
 */
export const QUANTUM_VULNERABLE_KEYS: ReadonlySet<string> = new Set(["RSA", "ECDSA", "Ed25519"]);
/** Remediation of the tls.cert.quantum-vulnerable-key finding (also shown on shared artefacts). */
export const CERT_QUANTUM_REMEDIATION =
  "Track PQ certificate support (ML-DSA) in the WebPKI and plan the switch; no publicly trusted PQ certificates exist yet, so this does not lower the grade.";
const PORT = 443;

/** The tls.cert.weak-key finding body, shared by the observation and cert_key_too_small paths. */
function weakKeyFinding(algorithm: string, evidence: string) {
  return {
    ruleId: "tls.cert.weak-key",
    algorithm,
    quantumRisk: "vulnerable",
    severity: "high",
    title: "Certificate key is too small",
    evidence,
    remediation: "Reissue the certificate with RSA >= 3072 or ECDSA P-256 or larger.",
  } as const;
}

export type TlsGradeInput = { host: string; now: Date } & (
  | { observation: TlsObservation; error?: never }
  | { error: TlsErrorCode; observation?: never }
);

export interface TlsGrade {
  grade?: Grade;
  gradeReasons: GradeReason[];
  findings: Finding[];
}

export function gradeTls(input: TlsGradeInput): TlsGrade {
  const nowMs = input.now.getTime();
  if (Number.isNaN(nowMs)) throw new Error("gradeTls: invalid now");

  if (input.observation === undefined) {
    // SEC-tls-checker-27: the leaf certificate was seen and has an RSA key under 1024 bits,
    // which standard clients refuse. The size is known only as a bound, so the finding
    // carries no keySizeBits.
    if (input.error === "cert_key_too_small") {
      return {
        grade: CAP.weak_key,
        gradeReasons: ["weak_key"],
        findings: [
          {
            id: "tls.cert.weak-key",
            source: "tls",
            location: { kind: "endpoint", host: input.host, port: PORT },
            ...weakKeyFinding("RSA", "publicKeyAlgorithm=RSA keySizeBits<1024"),
          },
        ],
      };
    }
    // Only a failed handshake against something that answered is graded (not_tls,
    // no_common_params); DNS, address policy, connect, timeout, closed_after_hello,
    // client_cert_required and handshake_aborted are not evidence about the TLS
    // configuration and get no grade (DA-tls-checker-9).
    return isGradedError(input.error)
      ? { grade: "F", gradeReasons: ["handshake_failed"], findings: [] }
      : { gradeReasons: [], findings: [] };
  }

  const o = input.observation;
  const reasons = new Set<GradeReason>();
  const findings: Finding[] = [];
  const location = { kind: "endpoint" as const, host: input.host, port: PORT };
  const add = (f: Omit<Finding, "id" | "location" | "source">) => {
    findings.push({ id: f.ruleId, source: "tls", location, ...f });
  };

  const pqKex = isPqKexGroup(o.kexGroup);
  const legacy = o.tlsVersion === "1.0" || o.tlsVersion === "1.1";
  const aead = isAeadSuite(o.cipherSuite);
  const notBefore = Date.parse(o.cert.notBefore);
  const notAfter = Date.parse(o.cert.notAfter);
  // TE-tls-checker-8: an unparsable date fails closed (treated as expired), never as valid.
  const expired = Number.isNaN(notBefore) || Number.isNaN(notAfter) || nowMs < notBefore || nowMs > notAfter;
  const msLeft = notAfter - nowMs;
  const expiring = !expired && msLeft <= EXPIRING_DAYS * DAY_MS;
  const { publicKeyAlgorithm: keyAlg, keySizeBits: keyBits, signatureAlgorithm: sigAlg } = o.cert;
  const weakKey =
    (keyAlg === "RSA" && keyBits < MIN_RSA_BITS) || (keyAlg === "ECDSA" && keyBits < MIN_ECDSA_BITS);
  const weakSig = WEAK_SIGNATURES.has(sigAlg);
  const sizeField = keyBits > 0 ? { keySizeBits: keyBits } : {};

  if (legacy) reasons.add("legacy_tls");
  if (!o.cert.chainValid) reasons.add("cert_untrusted");
  if (!o.cert.hostnameMatch) reasons.add("cert_hostname");
  if (expired) reasons.add("cert_expired");
  if (weakKey) reasons.add("weak_key");
  if (weakSig) reasons.add("weak_signature");
  if (!aead) reasons.add("non_aead_cipher");
  if (o.kexGroup === "none") reasons.add("no_forward_secrecy");
  if (expiring) reasons.add("cert_expiring");
  if (o.tlsVersion !== "1.3") reasons.add("no_tls13");
  if (!pqKex) reasons.add("classical_kex");

  if (!pqKex) {
    const algorithm =
      o.kexGroup === "none" ? "RSA key transport" : o.kexGroup === "unknown" ? `unknown (${o.kexGroupId})` : o.kexGroup;
    // TE-tls-checker-7: an unrecognised group may be PQ; do not claim it is vulnerable.
    const title =
      o.kexGroup === "none"
        ? "Key exchange is RSA key transport, no forward secrecy (not quantum-safe)"
        : o.kexGroup === "unknown"
          ? "Key exchange group not recognised; cannot confirm it is quantum-safe"
          : "Key exchange is not quantum-safe (harvest now, decrypt later)";
    add({
      ruleId: "tls.kex.classical-only",
      algorithm,
      quantumRisk: o.kexGroup === "unknown" ? "unknown" : "vulnerable",
      severity: "high",
      title,
      evidence: `tlsVersion=${o.tlsVersion} kexGroup=${o.kexGroup}`,
      remediation:
        "Enable the hybrid X25519MLKEM768 key exchange group (TLS 1.3) on the server or CDN, e.g. OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy with a PQ-capable TLS library.",
    });
  }
  if (legacy) {
    add({
      ruleId: "tls.version.legacy",
      algorithm: `TLS ${o.tlsVersion}`,
      quantumRisk: "unknown",
      severity: "high",
      title: "Deprecated TLS version negotiated",
      evidence: `tlsVersion=${o.tlsVersion}`,
      remediation: "Disable TLS 1.0 and 1.1; offer TLS 1.3 (and TLS 1.2 only where needed).",
    });
  }
  if (!aead) {
    add({
      ruleId: "tls.cipher.non-aead",
      algorithm: o.cipherSuite,
      quantumRisk: "unknown",
      severity: "medium",
      title: "Non-AEAD (CBC or stream) cipher suite negotiated",
      evidence: `cipherSuite=${o.cipherSuite}`,
      remediation: "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) and TLS 1.3.",
    });
  }
  if (QUANTUM_VULNERABLE_KEYS.has(keyAlg)) {
    add({
      ruleId: "tls.cert.quantum-vulnerable-key",
      algorithm: keyAlg,
      ...sizeField,
      quantumRisk: "vulnerable",
      severity: "medium",
      title: "Certificate key is breakable by a quantum computer",
      evidence: `publicKeyAlgorithm=${keyAlg} keySizeBits=${keyBits}`,
      remediation: CERT_QUANTUM_REMEDIATION,
    });
  }
  if (weakKey) {
    const { ruleId, algorithm, ...rest } = weakKeyFinding(keyAlg, `publicKeyAlgorithm=${keyAlg} keySizeBits=${keyBits}`);
    add({ ruleId, algorithm, ...sizeField, ...rest });
  }
  if (weakSig) {
    add({
      ruleId: "tls.cert.weak-signature",
      algorithm: sigAlg,
      quantumRisk: "vulnerable",
      severity: "high",
      title: "Certificate uses a broken signature hash (SHA-1 or MD5)",
      evidence: `signatureAlgorithm=${sigAlg}`,
      remediation: "Reissue the certificate with a SHA-256 or stronger signature.",
    });
  }
  const invalid = (["cert_untrusted", "cert_hostname", "cert_expired"] as const).filter((r) => reasons.has(r));
  if (invalid.length > 0) {
    add({
      ruleId: "tls.cert.invalid",
      algorithm: "X.509",
      quantumRisk: "unknown",
      severity: "high",
      title: "Certificate is not valid for this host",
      evidence: `reasons=${invalid.join(",")}`,
      remediation: "Serve a certificate from a trusted CA that covers this hostname and is within its validity period.",
    });
  }
  if (expiring) {
    add({
      ruleId: "tls.cert.expiring",
      algorithm: "X.509",
      quantumRisk: "unknown",
      severity: "medium",
      title: "Certificate expires within 7 days",
      evidence: `daysLeft=${Math.floor(msLeft / DAY_MS)}`,
      remediation: "Renew the certificate and automate renewal (ACME).",
    });
  }

  const gradeReasons = GRADE_REASONS.filter((r) => reasons.has(r));
  const grade = gradeReasons.reduce<Grade>((g, r) => worseGrade(g, CAP[r]), "A");
  return { grade, gradeReasons, findings };
}
