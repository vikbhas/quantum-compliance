import { describe, expect, it } from "vitest";
import { FindingSchema } from "./finding";
import { TlsCheckResponseSchema, TlsErrorCodeSchema, WorkerResponseSchema, isGradedError } from "./tls-check";
import { gradeTls } from "./tls-grade";

/** Round-4 regression tests; each name carries the review finding ID it covers. */

const now = new Date("2026-12-14T12:00:00Z");
const host = "example.com";

const REMEDIATION = "Reissue the certificate with RSA >= 3072 or ECDSA P-256 or larger.";

describe("SEC-tls-checker-27: an observed RSA leaf under 1024 bits is graded", () => {
  it("SEC-tls-checker-27: cert_key_too_small round-trips through the worker and API schemas", () => {
    expect(TlsErrorCodeSchema.parse("cert_key_too_small")).toBe("cert_key_too_small");
    expect(WorkerResponseSchema.parse({ error: "cert_key_too_small" })).toEqual({ error: "cert_key_too_small" });
  });

  it("SEC-tls-checker-27: cert_key_too_small is a graded error", () => {
    expect(isGradedError("cert_key_too_small")).toBe(true);
  });

  it("SEC-tls-checker-27: gradeTls gives F weak_key and exactly one tls.cert.weak-key finding", () => {
    const g = gradeTls({ host, now, error: "cert_key_too_small" });
    expect(g.grade).toBe("F");
    expect(g.gradeReasons).toEqual(["weak_key"]);
    expect(g.findings).toEqual([
      {
        id: "tls.cert.weak-key",
        source: "tls",
        location: { kind: "endpoint", host, port: 443 },
        ruleId: "tls.cert.weak-key",
        algorithm: "RSA",
        quantumRisk: "vulnerable",
        severity: "high",
        title: "Certificate key is too small",
        evidence: "publicKeyAlgorithm=RSA keySizeBits<1024",
        remediation: REMEDIATION,
      },
    ]);
    expect(g.findings[0]).not.toHaveProperty("keySizeBits");
    expect(() => FindingSchema.parse(g.findings[0])).not.toThrow();
  });

  it("SEC-tls-checker-27: the finding's remediation is the same as on the observation path", () => {
    const observed = gradeTls({
      host,
      now,
      observation: {
        tlsVersion: "1.3",
        cipherSuite: "TLS_AES_128_GCM_SHA256",
        kexGroup: "X25519MLKEM768",
        kexGroupId: 4588,
        x25519mlkem768: true,
        cert: {
          publicKeyAlgorithm: "RSA",
          keySizeBits: 1024,
          signatureAlgorithm: "SHA256-RSA",
          notBefore: "2026-12-01T00:00:00Z",
          notAfter: "2027-02-01T00:00:00Z",
          chainValid: true,
          hostnameMatch: true,
        },
        resolvedFamily: "ipv4",
      },
    });
    const weak = observed.findings.find((f) => f.ruleId === "tls.cert.weak-key");
    expect(weak?.remediation).toBe(REMEDIATION);
  });

  it("SEC-tls-checker-27: the graded set is exactly not_tls, no_common_params and cert_key_too_small", () => {
    const graded = TlsErrorCodeSchema.options.filter((c) => isGradedError(c)).sort();
    expect(graded).toEqual(["cert_key_too_small", "no_common_params", "not_tls"]);
  });

  it("SEC-tls-checker-27: the other graded errors are unchanged (handshake_failed, no findings)", () => {
    for (const error of ["not_tls", "no_common_params"] as const) {
      expect(gradeTls({ host, now, error })).toEqual({ grade: "F", gradeReasons: ["handshake_failed"], findings: [] });
    }
  });

  it("SEC-tls-checker-27: a failed API result may carry the finding", () => {
    const g = gradeTls({ host, now, error: "cert_key_too_small" });
    const res = {
      scanId: "3f1c2b8e-4a5d-4e6f-8a9b-000000000002",
      kind: "tls-public",
      status: "failed",
      target: host,
      startedAt: now.toISOString(),
      finishedAt: now.toISOString(),
      findings: g.findings,
      error: "cert_key_too_small",
      grade: g.grade,
      gradeReasons: g.gradeReasons,
    };
    expect(TlsCheckResponseSchema.parse(JSON.parse(JSON.stringify(res)))).toEqual(res);
  });
});
