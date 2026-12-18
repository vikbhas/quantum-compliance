import { z } from "zod";
import { GradeSchema } from "./grade";
import {
  CertPublicKeyAlgorithmSchema,
  GradeReasonSchema,
  HostSchema,
  KexGroupSchema,
  TlsVersionSchema,
  isPqKexGroup,
  normalizeHost,
  type CertPublicKeyAlgorithm,
  type TlsCheckResponse,
} from "./tls-check";
import { QUANTUM_VULNERABLE_KEYS } from "./tls-grade";

/**
 * Contracts for checker-ui (docs/plans/checker-ui.md §4): share links and the email-gated PDF
 * report (double opt-in). Every request schema is `.strict()`. No marketing consent is collected
 * (plan change request 9).
 */

/** Version of the notice shown next to the report gate (plan §3; v2: no marketing, address not stored). */
export const CONSENT_TEXT_VERSION = "2026-12-v3" as const;

/** 16 random bytes, base64url without padding. */
export const ShareTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{22}$/);
/** 32 random bytes, base64url without padding (confirm tokens). */
export const ConfirmTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/);

/** Printable ASCII only: rejects CR, LF, NUL, TAB, DEL and every code point >= U+0080 (T1). */
function isPrintableAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

/** The domain part must be a public DNS name by the same rules as the TLS checker (no [ip], reserved or numeric TLDs). */
function domainPartIsPublicHost(email: string): boolean {
  const at = email.lastIndexOf("@");
  const domain = email.slice(at + 1);
  return normalizeHost(domain) === domain;
}

/**
 * A single mailbox address, normalised to lowercase. Validation order matters: control and
 * non-ASCII characters are rejected before the email pattern, so no header-injection payload
 * can ever reach a Mailer (threat T1).
 */
export const EmailSchema = z
  .string()
  .max(1024)
  // Only ASCII spaces are trimmed: String#trim would silently drop U+2028 and similar.
  .transform((s) => s.replace(/^ +| +$/g, ""))
  .refine((s) => s.length <= 254, { message: "invalid_email" })
  .refine(isPrintableAscii, { message: "invalid_email" })
  .transform((s) => s.toLowerCase())
  .pipe(z.email())
  .refine(domainPartIsPublicHost, { message: "invalid_email" });

export const ShareCreateRequestSchema = z.object({ checkId: z.uuid() }).strict();
export type ShareCreateRequest = z.infer<typeof ShareCreateRequestSchema>;

export const ShareCreateResponseSchema = z.object({ shareUrl: z.url(), expiresAt: z.iso.datetime() }).strict();
export type ShareCreateResponse = z.infer<typeof ShareCreateResponseSchema>;

export const LocaleSchema = z.enum(["en", "de"]);
export type Locale = z.infer<typeof LocaleSchema>;

export const ReportRequestSchema = z
  .object({
    checkId: z.uuid(),
    email: EmailSchema,
    locale: LocaleSchema,
    consentTextVersion: z.literal(CONSENT_TEXT_VERSION),
  })
  .strict();
export type ReportRequest = z.infer<typeof ReportRequestSchema>;

export const ConfirmRequestSchema = z.object({ token: ConfirmTokenSchema }).strict();

/** The public snapshot shown on /g/{token}, in the OG image and in the PDF: enums only (T2/T7). */
export const SharedGradeSchema = z
  .object({
    host: HostSchema,
    grade: GradeSchema,
    pq: z.boolean(),
    tlsVersion: TlsVersionSchema.nullable(),
    kexGroup: KexGroupSchema.nullable(),
    certKeyAlgorithm: CertPublicKeyAlgorithmSchema.nullable(),
    /**
     * DA-1 / M-4: the certificate key is breakable by a quantum computer (an A can have this).
     * Every artefact shows a caveat line when true. Must agree with certKeyAlgorithm.
     */
    certQuantumVulnerable: z.boolean(),
    gradeReasons: z.array(GradeReasonSchema).max(GradeReasonSchema.options.length),
    checkedAt: z.iso.datetime(),
  })
  .strict()
  .refine((g) => g.certQuantumVulnerable === isCertQuantumVulnerable(g.certKeyAlgorithm), {
    message: "certQuantumVulnerable must match certKeyAlgorithm",
  });
export type SharedGrade = z.infer<typeof SharedGradeSchema>;

/** True when the certificate key algorithm is in the grader's quantum-vulnerable set (detection metadata). */
export function isCertQuantumVulnerable(alg: string | null): boolean {
  return alg !== null && QUANTUM_VULNERABLE_KEYS.has(alg);
}

/** F-9: certificate key algorithms known to be quantum-safe (detection metadata). */
export const PQ_CERT_KEYS: ReadonlySet<string> = new Set(["ML-DSA"]);

export type CertQuantumStatus = "vulnerable" | "safe" | "undetermined";

/**
 * F-9 (DA-checker-ui-r2-6): the certificate caveat fails closed. Only a known PQ algorithm is
 * "safe"; the grader's vulnerable set is "vulnerable"; anything else ("unknown", not observed, a
 * value this set does not know) is "undetermined" and shown as such, never as an all-clear.
 */
export const CERT_UNDETERMINED_EN = "Certificate: quantum safety not determined";

export function certQuantumStatus(alg: CertPublicKeyAlgorithm | null): CertQuantumStatus {
  if (alg !== null && QUANTUM_VULNERABLE_KEYS.has(alg)) return "vulnerable";
  if (alg !== null && PQ_CERT_KEYS.has(alg)) return "safe";
  return "undetermined";
}

/** The shareable facts of a finished, graded check, or null if it has no grade (yet). */
export function toSharedGrade(r: TlsCheckResponse): SharedGrade | null {
  if (!r.grade || (r.status !== "completed" && r.status !== "failed")) return null;
  return SharedGradeSchema.parse({
    host: r.target,
    grade: r.grade,
    pq: r.tls ? isPqKexGroup(r.tls.kexGroup) : false,
    tlsVersion: r.tls?.tlsVersion ?? null,
    kexGroup: r.tls?.kexGroup ?? null,
    certKeyAlgorithm: r.tls?.cert.publicKeyAlgorithm ?? null,
    certQuantumVulnerable: isCertQuantumVulnerable(r.tls?.cert.publicKeyAlgorithm ?? null),
    gradeReasons: r.gradeReasons,
    checkedAt: r.finishedAt ?? r.startedAt,
  });
}
