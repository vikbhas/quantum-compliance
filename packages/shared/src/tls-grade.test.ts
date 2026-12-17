import { describe, expect, it } from "vitest";
import { FindingSchema } from "./finding";
import { baseObservation } from "./testing/observation";
import type { TlsObservation } from "./tls-check";
import { GRADE_REASONS, TLS_RULE_IDS, gradeTls } from "./tls-grade";

const now = new Date("2026-12-14T12:00:00Z");
const host = "example.com";

function obs(patch: Omit<Partial<TlsObservation>, "cert"> & { cert?: Partial<TlsObservation["cert"]> } = {}): TlsObservation {
  const { cert, ...rest } = patch;
  return { ...baseObservation, ...rest, cert: { ...baseObservation.cert, ...cert } };
}

const classical13 = { kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false } as const;
const tls12 = { tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ...classical13 } as const;

function grade(o: TlsObservation) {
  return gradeTls({ host, now, observation: o });
}

function ruleIds(o: TlsObservation) {
  return grade(o).findings.map((f) => f.ruleId);
}

describe("gradeTls rubric rows", () => {
  it("A: TLS 1.3 + X25519MLKEM768, no caps", () => {
    const r = grade(obs());
    expect(r.grade).toBe("A");
    expect(r.gradeReasons).toEqual([]);
  });

  it.each(["SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const)("A: other ML-KEM hybrid %s", (g) => {
    const r = grade(obs({ kexGroup: g, kexGroupId: g === "SecP256r1MLKEM768" ? 4587 : 4589, x25519mlkem768: false }));
    expect(r.grade).toBe("A");
    expect(r.findings.map((f) => f.ruleId)).not.toContain("tls.kex.classical-only");
  });

  it("B: TLS 1.3 with a classical group", () => {
    const r = grade(obs(classical13));
    expect(r.grade).toBe("B");
    expect(r.gradeReasons).toEqual(["classical_kex"]);
  });

  it.each([
    ["P-256", 23],
    ["P-384", 24],
    ["P-521", 25],
    ["unknown", 9999],
  ] as const)("B: classical or unknown group %s is not PQ", (g, id) => {
    const r = grade(obs({ kexGroup: g, kexGroupId: id, x25519mlkem768: false }));
    expect(r.grade).toBe("B");
    expect(r.findings.find((f) => f.ruleId === "tls.kex.classical-only")?.algorithm).toBe(
      g === "unknown" ? "unknown (9999)" : g,
    );
  });

  it("C: TLS 1.2 AEAD + ECDHE", () => {
    const r = grade(obs(tls12));
    expect(r.grade).toBe("C");
    expect(r.gradeReasons).toEqual(["no_tls13", "classical_kex"]);
  });

  it("D: valid cert expiring within 7 days", () => {
    const r = grade(obs({ cert: { notAfter: "2026-12-21T12:00:00Z" } }));
    expect(r.grade).toBe("D");
    expect(r.gradeReasons).toEqual(["cert_expiring"]);
    expect(r.findings.find((f) => f.ruleId === "tls.cert.expiring")?.evidence).toBe("daysLeft=7");
  });

  it("D boundary: 7 days + 1 second is not expiring", () => {
    expect(grade(obs({ cert: { notAfter: "2026-12-21T12:00:01Z" } })).grade).toBe("A");
  });

  it("E: TLS 1.2 with a CBC suite", () => {
    const r = grade(obs({ ...tls12, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }));
    expect(r.grade).toBe("E");
    expect(r.gradeReasons).toEqual(["non_aead_cipher", "no_tls13", "classical_kex"]);
  });

  it.each([
    ["legacy TLS 1.0", obs({ ...tls12, tlsVersion: "1.0", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }), "legacy_tls"],
    ["legacy TLS 1.1", obs({ ...tls12, tlsVersion: "1.1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }), "legacy_tls"],
    ["untrusted chain", obs({ cert: { chainValid: false } }), "cert_untrusted"],
    ["hostname mismatch", obs({ cert: { hostnameMatch: false } }), "cert_hostname"],
    ["expired", obs({ cert: { notAfter: "2026-12-14T11:59:59Z" } }), "cert_expired"],
    ["not yet valid", obs({ cert: { notBefore: "2026-12-14T12:00:01Z" } }), "cert_expired"],
    ["RSA 1024", obs({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 1024, signatureAlgorithm: "SHA256-RSA" } }), "weak_key"],
    ["RSA 2047", obs({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2047, signatureAlgorithm: "SHA256-RSA" } }), "weak_key"],
    ["ECDSA 224", obs({ cert: { keySizeBits: 224 } }), "weak_key"],
    ["SHA-1 RSA signature", obs({ cert: { signatureAlgorithm: "SHA1-RSA" } }), "weak_signature"],
    ["SHA-1 ECDSA signature", obs({ cert: { signatureAlgorithm: "ECDSA-SHA1" } }), "weak_signature"],
    ["MD5 signature", obs({ cert: { signatureAlgorithm: "MD5-RSA" } }), "weak_signature"],
  ] as const)("F: %s", (_name, o, reason) => {
    const r = grade(o);
    expect(r.grade).toBe("F");
    expect(r.gradeReasons).toContain(reason);
  });

  it("boundaries: RSA 2048 and ECDSA 256 are not weak; exactly notAfter is still valid", () => {
    expect(grade(obs({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } })).grade).toBe("A");
    expect(grade(obs({ cert: { notAfter: "2026-12-14T12:00:00Z" } })).gradeReasons).toEqual(["cert_expiring"]);
    expect(grade(obs({ cert: { notBefore: "2026-12-14T12:00:00Z" } })).grade).toBe("A");
  });

  it("F: handshake failed / not TLS", () => {
    const r = gradeTls({ host, now, error: "not_tls" });
    expect(r).toEqual({ grade: "F", gradeReasons: ["handshake_failed"], findings: [] });
  });

  it.each(["dns_failed", "no_public_address", "connect_failed", "timeout", "internal"] as const)(
    "no grade for operational error %s",
    (error) => {
      expect(gradeTls({ host, now, error })).toEqual({ gradeReasons: [], findings: [] });
    },
  );
});

describe("gradeTls combinations: worst cap wins", () => {
  it("expired + classical TLS 1.2 CBC -> F with all reasons in rubric order", () => {
    const r = grade(
      obs({
        ...tls12,
        cipherSuite: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        cert: { chainValid: false, notAfter: "2026-01-01T00:00:00Z" },
      }),
    );
    expect(r.grade).toBe("F");
    expect(r.gradeReasons).toEqual(["cert_untrusted", "cert_expired", "non_aead_cipher", "no_tls13", "classical_kex"]);
  });

  it("expiring + classical 1.3 -> D", () => {
    const r = grade(obs({ ...classical13, cert: { notAfter: "2026-12-15T00:00:00Z" } }));
    expect(r.grade).toBe("D");
    expect(r.gradeReasons).toEqual(["cert_expiring", "classical_kex"]);
  });

  it("an expired cert is not also reported as expiring", () => {
    const r = grade(obs({ cert: { notAfter: "2026-12-13T00:00:00Z" } }));
    expect(r.gradeReasons).toEqual(["cert_expired"]);
    expect(r.findings.map((f) => f.ruleId)).not.toContain("tls.cert.expiring");
  });

  it("reasons are always in canonical order and unique", () => {
    const r = grade(
      obs({
        ...tls12,
        tlsVersion: "1.0",
        cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
        kexGroup: "none",
        kexGroupId: 0,
        cert: {
          publicKeyAlgorithm: "RSA",
          keySizeBits: 1024,
          signatureAlgorithm: "SHA1-RSA",
          chainValid: false,
          hostnameMatch: false,
          notAfter: "2020-01-01T00:00:00Z",
        },
      }),
    );
    expect(r.gradeReasons).toEqual(GRADE_REASONS.filter((x) => x !== "handshake_failed" && x !== "cert_expiring"));
  });
});

describe("gradeTls findings", () => {
  it("emits valid Finding objects with endpoint location and no free text", () => {
    const r = grade(
      obs({
        ...tls12,
        tlsVersion: "1.1",
        cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        cert: { publicKeyAlgorithm: "RSA", keySizeBits: 1024, signatureAlgorithm: "SHA1-RSA", chainValid: false },
      }),
    );
    for (const f of r.findings) {
      expect(FindingSchema.parse(f)).toEqual(f);
      expect(f.location).toEqual({ kind: "endpoint", host, port: 443 });
      expect(f.id).toBe(f.ruleId);
    }
    expect(r.findings.map((f) => f.ruleId)).toEqual([
      "tls.kex.classical-only",
      "tls.version.legacy",
      "tls.cipher.non-aead",
      "tls.cert.quantum-vulnerable-key",
      "tls.cert.weak-key",
      "tls.cert.weak-signature",
      "tls.cert.invalid",
    ]);
  });

  it("certificate quantum vulnerability is a finding but never a cap", () => {
    const r = grade(obs({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 4096, signatureAlgorithm: "SHA256-RSA" } }));
    expect(r.grade).toBe("A");
    const f = r.findings.find((x) => x.ruleId === "tls.cert.quantum-vulnerable-key");
    expect(f).toMatchObject({ algorithm: "RSA", keySizeBits: 4096, quantumRisk: "vulnerable" });
  });

  it.each(["ECDSA", "Ed25519", "RSA"] as const)("%s cert key is quantum-vulnerable", (alg) => {
    expect(ruleIds(obs({ cert: { publicKeyAlgorithm: alg, keySizeBits: alg === "RSA" ? 2048 : 256 } }))).toContain(
      "tls.cert.quantum-vulnerable-key",
    );
  });

  it.each(["ML-DSA", "unknown"] as const)("%s cert key is not flagged quantum-vulnerable", (alg) => {
    const r = grade(obs({ cert: { publicKeyAlgorithm: alg, keySizeBits: 0, signatureAlgorithm: "unknown" } }));
    expect(r.findings).toEqual([]);
    expect(r.grade).toBe("A");
  });

  it("an unknown key size is not reported as a size", () => {
    const f = grade(obs({ cert: { keySizeBits: 0, publicKeyAlgorithm: "Ed25519" } })).findings[0];
    expect(f?.keySizeBits).toBeUndefined();
  });

  it("kex 'none' (RSA key transport) is classical", () => {
    const r = grade(obs({ ...tls12, kexGroup: "none", kexGroupId: 0 }));
    expect(r.findings.find((f) => f.ruleId === "tls.kex.classical-only")?.algorithm).toBe("RSA key transport");
  });

  it("tls.cert.invalid evidence lists the reasons", () => {
    const f = grade(obs({ cert: { hostnameMatch: false, chainValid: false } })).findings.find(
      (x) => x.ruleId === "tls.cert.invalid",
    );
    expect(f?.evidence).toBe("reasons=cert_untrusted,cert_hostname");
  });

  it("exports the 8 rule IDs in the plan", () => {
    expect(TLS_RULE_IDS).toEqual([
      "tls.kex.classical-only",
      "tls.version.legacy",
      "tls.cipher.non-aead",
      "tls.cert.quantum-vulnerable-key",
      "tls.cert.weak-key",
      "tls.cert.weak-signature",
      "tls.cert.invalid",
      "tls.cert.expiring",
    ]);
  });

  it("is pure: same input, same output; input not mutated", () => {
    const o = obs(classical13);
    const frozen = JSON.stringify(o);
    expect(grade(o)).toEqual(grade(o));
    expect(JSON.stringify(o)).toBe(frozen);
  });

  it("rejects an invalid clock", () => {
    expect(() => gradeTls({ host, now: new Date("nope"), observation: obs() })).toThrow(/now/);
  });
});
