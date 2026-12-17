import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { baseObservation } from "./testing/observation";
import {
  GradeReasonSchema,
  KEX_GROUPS,
  TlsCheckResponseSchema,
  TlsErrorCodeSchema,
  TlsObservationSchema,
  WorkerResponseSchema,
  isGradedError,
  isPqKexGroup,
  type TlsObservation,
} from "./tls-check";
import { gradeTls } from "./tls-grade";

/** Round-2 regression tests; each name carries the review finding ID it covers. */

const now = new Date("2026-12-14T12:00:00Z");
const host = "example.com";

function obs(patch: Omit<Partial<TlsObservation>, "cert"> & { cert?: Partial<TlsObservation["cert"]> } = {}): TlsObservation {
  const { cert, ...rest } = patch;
  return { ...baseObservation, ...rest, cert: { ...baseObservation.cert, ...cert } };
}

const rsaKex12 = {
  tlsVersion: "1.2",
  cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256",
  kexGroup: "none",
  kexGroupId: 0,
  x25519mlkem768: false,
} as const;

describe("TE-tls-checker-2: pure ML-KEM-1024 is a post-quantum key exchange", () => {
  it("is in the enum and the PQ set", () => {
    expect(KEX_GROUPS).toContain("MLKEM1024");
    expect(isPqKexGroup("MLKEM1024")).toBe(true);
    for (const g of ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const) expect(isPqKexGroup(g)).toBe(true);
    for (const g of ["X25519", "P-256", "P-384", "P-521", "none", "unknown"] as const) expect(isPqKexGroup(g)).toBe(false);
  });

  it("grades A with no classical-kex finding", () => {
    const r = gradeTls({ host, now, observation: obs({ kexGroup: "MLKEM1024", kexGroupId: 514, x25519mlkem768: false }) });
    expect(r.grade).toBe("A");
    expect(r.findings.map((f) => f.ruleId)).not.toContain("tls.kex.classical-only");
  });
});

describe("TE-tls-checker-9: no forward secrecy (RSA key transport)", () => {
  it("TLS 1.2 RSA-kex AEAD caps at E with no_forward_secrecy", () => {
    const r = gradeTls({ host, now, observation: obs(rsaKex12) });
    expect(r.grade).toBe("E");
    expect(r.gradeReasons).toEqual(["no_forward_secrecy", "no_tls13", "classical_kex"]);
    const f = r.findings.find((x) => x.ruleId === "tls.kex.classical-only");
    expect(f?.title).toContain("RSA key transport, no forward secrecy");
    expect(f?.algorithm).toBe("RSA key transport");
  });

  it("TLS 1.2 ECDHE AEAD has forward secrecy (C, not E)", () => {
    const r = gradeTls({
      host,
      now,
      observation: obs({ ...rsaKex12, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "X25519", kexGroupId: 29 }),
    });
    expect(r.grade).toBe("C");
    expect(r.gradeReasons).not.toContain("no_forward_secrecy");
    expect(r.findings.find((x) => x.ruleId === "tls.kex.classical-only")?.title).not.toContain("forward secrecy");
  });

  it("is a known grade reason", () => {
    expect(GradeReasonSchema.options).toContain("no_forward_secrecy");
  });
});

describe("TE-tls-checker-7: an unknown group is not claimed quantum-vulnerable", () => {
  it("quantumRisk unknown, own title, still capped at B", () => {
    const r = gradeTls({ host, now, observation: obs({ kexGroup: "unknown", kexGroupId: 65000, x25519mlkem768: false }) });
    expect(r.grade).toBe("B");
    expect(r.gradeReasons).toEqual(["classical_kex"]);
    const f = r.findings.find((x) => x.ruleId === "tls.kex.classical-only");
    expect(f?.quantumRisk).toBe("unknown");
    expect(f?.title).toBe("Key exchange group not recognised; cannot confirm it is quantum-safe");
    expect(f?.algorithm).toBe("unknown (65000)");
  });
});

describe("TE-tls-checker-8: unparsable certificate dates fail closed", () => {
  it.each([
    ["notAfter", { notAfter: "garbage" }],
    ["notBefore", { notBefore: "garbage" }],
    ["both", { notBefore: "", notAfter: "" }],
  ] as const)("%s unparsable -> cert_expired (F)", (_n, cert) => {
    const r = gradeTls({ host, now, observation: obs({ cert }) });
    expect(r.grade).toBe("F");
    expect(r.gradeReasons).toContain("cert_expired");
    expect(r.gradeReasons).not.toContain("cert_expiring");
    expect(r.findings.find((f) => f.ruleId === "tls.cert.invalid")?.evidence).toContain("cert_expired");
    expect(r.findings.find((f) => f.ruleId === "tls.cert.expiring")).toBeUndefined();
  });
});

describe("TE-tls-checker-10: cross-field consistency of observations", () => {
  const ok = (o: unknown) => TlsObservationSchema.safeParse(o).success;

  it("TLS 1.3 requires a TLS 1.3 suite", () => {
    expect(ok(obs({ cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" }))).toBe(false);
    expect(ok(obs({ cipherSuite: "unknown" }))).toBe(false);
    for (const s of ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"] as const) {
      expect(ok(obs({ cipherSuite: s }))).toBe(true);
    }
  });

  it.each(["1.0", "1.1", "1.2"] as const)("TLS %s forbids TLS 1.3 suites", (v) => {
    const classical = { tlsVersion: v, kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false } as const;
    expect(ok(obs({ ...classical, cipherSuite: "TLS_AES_128_GCM_SHA256" }))).toBe(false);
    expect(ok(obs({ ...classical, cipherSuite: "TLS_CHACHA20_POLY1305_SHA256" }))).toBe(false);
    expect(ok(obs({ ...classical, cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" }))).toBe(true);
  });

  it("PQ groups require TLS 1.3", () => {
    const tls12 = { tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" } as const;
    expect(ok(obs({ ...tls12 }))).toBe(false); // X25519MLKEM768 at TLS 1.2
    expect(ok(obs({ ...tls12, kexGroup: "MLKEM1024", kexGroupId: 514, x25519mlkem768: false }))).toBe(false);
    expect(ok(obs({ ...tls12, kexGroup: "SecP256r1MLKEM768", kexGroupId: 4587, x25519mlkem768: false }))).toBe(false);
  });

  it("kexGroup none requires TLS <= 1.2", () => {
    expect(ok(obs({ kexGroup: "none", kexGroupId: 0, x25519mlkem768: false }))).toBe(false);
    expect(ok(obs(rsaKex12))).toBe(true);
    expect(ok(obs({ ...rsaKex12, tlsVersion: "1.0", cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA" }))).toBe(true);
  });
});

describe("TE-tls-checker-1/3/4: new outcome codes (fix 2f)", () => {
  const graded = { closed_after_hello: false, no_common_params: true, client_cert_required: false } as const;

  it.each(Object.entries(graded))("%s round-trips through the schemas (graded: %s)", (code, isGraded) => {
    expect(TlsErrorCodeSchema.parse(code)).toBe(code);
    expect(WorkerResponseSchema.parse({ error: code })).toEqual({ error: code });
    const res = {
      scanId: "3f1c2b8e-4a5d-4e6f-8a9b-000000000001",
      kind: "tls-public",
      status: "failed",
      target: host,
      startedAt: now.toISOString(),
      finishedAt: now.toISOString(),
      findings: [],
      error: code,
      gradeReasons: isGraded ? ["handshake_failed"] : [],
      ...(isGraded ? { grade: "F" } : {}),
    };
    expect(TlsCheckResponseSchema.parse(JSON.parse(JSON.stringify(res)))).toEqual(res);
    expect(isGradedError(code as never)).toBe(isGraded);
  });

  it("no_common_params and not_tls are F handshake_failed; the others are ungraded", () => {
    for (const error of ["not_tls", "no_common_params"] as const) {
      expect(gradeTls({ host, now, error })).toEqual({ grade: "F", gradeReasons: ["handshake_failed"], findings: [] });
    }
    for (const error of ["closed_after_hello", "client_cert_required"] as const) {
      expect(gradeTls({ host, now, error })).toEqual({ gradeReasons: [], findings: [] });
    }
  });

  it("every error code is classified", () => {
    const gradedCodes = TlsErrorCodeSchema.options.filter((c) => isGradedError(c));
    expect(gradedCodes.sort()).toEqual(["cert_key_too_small", "no_common_params", "not_tls"]); // SEC-tls-checker-27
  });
});

/**
 * Pipeline drift (TE round 1): every observation the real Go checker produced in its
 * golden tests must parse with the zod schema the consumer uses, so Go can never emit a
 * value the web app rejects as "internal".
 */
describe("Go golden observations parse with WorkerResponseSchema", () => {
  const dir = path.resolve(__dirname, "../../../workers/tls/internal/checker/testdata/golden");
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));

  it("has goldens", () => {
    expect(files.length).toBeGreaterThan(20);
  });

  it.each(files)("%s", (file) => {
    const raw = fs
      .readFileSync(path.join(dir, file), "utf8")
      .replaceAll('"NORMALISED"', '"2026-12-01T00:00:00Z"');
    const parsed = WorkerResponseSchema.safeParse(JSON.parse(raw));
    expect(parsed.success, parsed.success ? "" : JSON.stringify(parsed.error.issues)).toBe(true);
  });
});
