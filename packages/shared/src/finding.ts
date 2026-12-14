import { z } from "zod";

/**
 * A detected use of cryptography. QuantumReady only DETECTS crypto; it never implements it.
 * Findings never contain source code beyond a short, redacted snippet.
 */
export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

/** Whether the detected algorithm is broken by a cryptographically relevant quantum computer. */
export const QuantumRiskSchema = z.enum([
  "vulnerable", // e.g. RSA, ECDSA, ECDH, DH, DSA: broken by Shor
  "weakened", // e.g. AES-128, SHA-256 at reduced margin: Grover
  "safe", // e.g. ML-KEM, ML-DSA, SLH-DSA, AES-256
  "unknown",
]);
export type QuantumRisk = z.infer<typeof QuantumRiskSchema>;

export const FindingSourceSchema = z.enum(["tls", "code", "dependency"]);
export type FindingSource = z.infer<typeof FindingSourceSchema>;

export const LocationSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("endpoint"),
    host: z.string().min(1).max(253),
    port: z.number().int().min(1).max(65535),
  }),
  z.object({
    kind: z.literal("file"),
    repo: z.string().min(1).max(200),
    path: z.string().min(1).max(1024),
    line: z.number().int().min(1).optional(),
  }),
  z.object({
    kind: z.literal("package"),
    ecosystem: z.string().min(1).max(50),
    name: z.string().min(1).max(214),
    version: z.string().min(1).max(100),
  }),
]);
export type Location = z.infer<typeof LocationSchema>;

export const FindingSchema = z.object({
  id: z.string().min(1).max(100),
  ruleId: z.string().min(1).max(100),
  source: FindingSourceSchema,
  algorithm: z.string().min(1).max(100),
  keySizeBits: z.number().int().positive().optional(),
  quantumRisk: QuantumRiskSchema,
  severity: SeveritySchema,
  title: z.string().min(1).max(200),
  location: LocationSchema,
  /** Short, redacted evidence; must never contain secrets. */
  evidence: z.string().max(500).optional(),
  remediation: z.string().max(2000).optional(),
});
export type Finding = z.infer<typeof FindingSchema>;
