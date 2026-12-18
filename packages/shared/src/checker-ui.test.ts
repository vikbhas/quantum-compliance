import { describe, expect, it } from "vitest";
import {
  CONSENT_TEXT_VERSION,
  ConfirmRequestSchema,
  ConfirmTokenSchema,
  EmailSchema,
  ReportRequestSchema,
  ShareCreateRequestSchema,
  ShareCreateResponseSchema,
  SharedGradeSchema,
  ShareTokenSchema,
  certQuantumStatus,
  toSharedGrade,
} from "./checker-ui";
import { QUANTUM_VULNERABLE_KEYS } from "./tls-grade";
import type { TlsCheckResponse } from "./tls-check";
import { baseObservation } from "./testing/observation";

const CHECK_ID = "3f1c2b8e-4a5d-4e6f-8a9b-000000000001";

const graded: TlsCheckResponse = {
  scanId: CHECK_ID,
  kind: "tls-public",
  status: "completed",
  target: "example.com",
  startedAt: "2026-12-14T12:00:00.000Z",
  finishedAt: "2026-12-14T12:00:02.000Z",
  grade: "A",
  findings: [],
  gradeReasons: [],
  tls: baseObservation,
};

describe("EmailSchema (T1: header injection corpus)", () => {
  it.each([
    "alice@example.com",
    "a.b+tag@sub.example.co.uk",
    "  Alice@Example.COM ",
    "x@e2e-fixture.eu",
  ])("accepts %j and lowercases it", (input) => {
    const r = EmailSchema.safeParse(input);
    expect(r.success).toBe(true);
    expect(r.data).toBe(input.trim().toLowerCase());
  });

  it.each([
    ["CRLF Bcc", "a@example.com\r\nBcc: victim@example.org"],
    ["LF", "a@example.com\nBcc: v@example.org"],
    ["CR only", "a@example.com\rX"],
    ["NUL", "a@exa\0mple.com"],
    ["percent-encoded CRLF", "a@example.com%0d%0aBcc:v@example.org"],
    ["tab", "a\t@example.com"],
    ["DEL", "a\u007f@example.com"],
    ["non-ASCII local part", "jürgen@example.com"],
    ["non-ASCII domain", "a@exämple.com"],
    ["U+2028", "a@example.com "],
    ["IP literal", "a@[127.0.0.1]"],
    ["IPv6 literal", "a@[IPv6:::1]"],
    ["dotted quad domain", "a@127.0.0.1"],
    ["numeric TLD", "a@example.123"],
    ["reserved TLD .local", "a@printer.local"],
    ["reserved TLD .internal", "a@host.internal"],
    ["localhost", "a@localhost"],
    ["no TLD", "a@intranet"],
    ["two @", "a@b@example.com"],
    ["empty", ""],
    ["display name", "Alice <a@example.com>"],
    ["comma list", "a@example.com,b@example.com"],
    ["too long", `${"a".repeat(64)}@${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(63)}.com`],
  ])("rejects %s", (_name, input) => {
    expect(EmailSchema.safeParse(input).success).toBe(false);
  });

  it("rejects non-strings", () => {
    for (const v of [null, 1, {}, ["a@example.com"]]) expect(EmailSchema.safeParse(v).success).toBe(false);
  });
});

describe("tokens", () => {
  it("share tokens are 22 base64url chars (16 bytes)", () => {
    expect(ShareTokenSchema.safeParse("A".repeat(22)).success).toBe(true);
    expect(ShareTokenSchema.safeParse("aZ09-_aZ09-_aZ09-_aZ09").success).toBe(true);
    for (const bad of ["A".repeat(21), "A".repeat(23), `${"A".repeat(21)}=`, `${"A".repeat(21)}/`, `${"A".repeat(21)}+`, ""]) {
      expect(ShareTokenSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it("confirm tokens are 43 base64url chars (32 bytes)", () => {
    expect(ConfirmTokenSchema.safeParse("b".repeat(43)).success).toBe(true);
    for (const bad of ["b".repeat(42), "b".repeat(44), `${"b".repeat(42)}.`, "b".repeat(22)]) {
      expect(ConfirmTokenSchema.safeParse(bad).success, bad).toBe(false);
    }
  });
});

describe("request schemas are strict", () => {
  const report = {
    checkId: CHECK_ID,
    email: "a@example.com",
    locale: "en",
    consentTextVersion: CONSENT_TEXT_VERSION,
  };

  it("accepts a valid report request", () => {
    expect(ReportRequestSchema.parse(report)).toEqual(report);
    expect(ReportRequestSchema.parse({ ...report, locale: "de" }).locale).toBe("de");
  });

  it("M-1 (plan change request 9): the consent version is v3 (J-3) and marketing consent is not part of the contract", () => {
    expect(CONSENT_TEXT_VERSION).toBe("2026-12-v3");
    for (const marketingConsent of [false, true]) {
      expect(ReportRequestSchema.safeParse({ ...report, marketingConsent }).success).toBe(false);
    }
    for (const old of ["2026-12-v1", "2026-12-v2"]) {
      expect(ReportRequestSchema.safeParse({ ...report, consentTextVersion: old }).success).toBe(false);
    }
  });

  it.each([
    ["extra key", { ...report, host: "evil.example" }],
    ["bad locale", { ...report, locale: "fr" }],
    ["old consent version", { ...report, consentTextVersion: "2025-01-v0" }],
    ["marketing consent field", { ...report, marketingConsent: false }],
    ["missing consent version", { ...report, consentTextVersion: undefined }],
    ["bad checkId", { ...report, checkId: "x" }],
    ["bad email", { ...report, email: "a@example.com\r\nBcc: b@example.org" }],
  ])("rejects %s", (_n, body) => {
    expect(ReportRequestSchema.safeParse(body).success).toBe(false);
  });

  it("share/confirm requests", () => {
    expect(ShareCreateRequestSchema.safeParse({ checkId: CHECK_ID }).success).toBe(true);
    expect(ShareCreateRequestSchema.safeParse({ checkId: CHECK_ID, x: 1 }).success).toBe(false);
    expect(ConfirmRequestSchema.safeParse({ token: "c".repeat(43) }).success).toBe(true);
    expect(ConfirmRequestSchema.safeParse({ token: "c".repeat(43), next: "/" }).success).toBe(false);
    expect(ConfirmRequestSchema.safeParse({ token: "c".repeat(42) }).success).toBe(false);
    expect(
      ShareCreateResponseSchema.safeParse({ shareUrl: "https://q.example/g/abc", expiresAt: "2027-01-13T12:00:00.000Z" }).success,
    ).toBe(true);
  });
});

describe("toSharedGrade (T7: snapshot -> enums only)", () => {
  it("derives the public facts of a graded result", () => {
    const shared = toSharedGrade(graded);
    expect(shared).toEqual({
      host: "example.com",
      grade: "A",
      pq: true,
      tlsVersion: "1.3",
      kexGroup: "X25519MLKEM768",
      certKeyAlgorithm: "ECDSA",
      certQuantumVulnerable: true,
      gradeReasons: [],
      checkedAt: "2026-12-14T12:00:02.000Z",
    });
    expect(SharedGradeSchema.parse(shared)).toEqual(shared);
  });

  it("M-4 (DA-1): certQuantumVulnerable follows the grader's QUANTUM_VULNERABLE_KEYS set exactly", () => {
    for (const alg of ["RSA", "ECDSA", "Ed25519", "ML-DSA", "unknown"] as const) {
      const shared = toSharedGrade({ ...graded, tls: { ...baseObservation, cert: { ...baseObservation.cert, publicKeyAlgorithm: alg } } });
      expect(shared?.certQuantumVulnerable, alg).toBe(QUANTUM_VULNERABLE_KEYS.has(alg));
    }
    expect([...QUANTUM_VULNERABLE_KEYS].sort()).toEqual(["ECDSA", "Ed25519", "RSA"]);
  });

  it("F-9 (DA-checker-ui-r2-6): the certificate caveat fails closed; only a known PQ algorithm is 'safe'", () => {
    expect(certQuantumStatus("ML-DSA")).toBe("safe");
    for (const alg of ["RSA", "ECDSA", "Ed25519"] as const) expect(certQuantumStatus(alg), alg).toBe("vulnerable");
    // unknown / not observed: never silently treated as quantum-safe.
    expect(certQuantumStatus("unknown")).toBe("undetermined");
    expect(certQuantumStatus(null)).toBe("undetermined");
    // A future enum value the PQ set does not know is not safe either.
    expect(certQuantumStatus("SLH-DSA" as never)).toBe("undetermined");
  });

  it("M-4: a SharedGrade whose caveat flag disagrees with the certificate algorithm is refused", () => {
    const shared = toSharedGrade(graded)!;
    expect(SharedGradeSchema.safeParse({ ...shared, certQuantumVulnerable: false }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...shared, certKeyAlgorithm: "ML-DSA", certQuantumVulnerable: true }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...shared, certKeyAlgorithm: null, certQuantumVulnerable: true }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...shared, certKeyAlgorithm: null, certQuantumVulnerable: false }).success).toBe(true);
  });

  it("classical kex is pq: false; startedAt is used without finishedAt", () => {
    const rest: TlsCheckResponse = { ...graded };
    delete rest.finishedAt;
    const shared = toSharedGrade({
      ...rest,
      grade: "B",
      gradeReasons: ["classical_kex"],
      tls: { ...baseObservation, kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false },
    });
    expect(shared).toMatchObject({ pq: false, kexGroup: "X25519", checkedAt: graded.startedAt, gradeReasons: ["classical_kex"] });
  });

  it("a graded failure without an observation has null TLS facts", () => {
    const rest: TlsCheckResponse = { ...graded };
    delete rest.tls;
    const shared = toSharedGrade({ ...rest, status: "failed", error: "not_tls", grade: "F", gradeReasons: ["handshake_failed"] });
    expect(shared).toMatchObject({ grade: "F", pq: false, tlsVersion: null, kexGroup: null, certKeyAlgorithm: null, certQuantumVulnerable: false });
  });

  it("returns null for ungraded or unfinished results", () => {
    const ungraded: TlsCheckResponse = { ...graded };
    delete ungraded.grade;
    expect(toSharedGrade({ ...ungraded, status: "failed", error: "handshake_aborted" })).toBeNull();
    expect(toSharedGrade({ ...graded, status: "running" })).toBeNull();
    expect(toSharedGrade({ ...graded, status: "queued" })).toBeNull();
  });

  it("rejects a tampered host or free text in SharedGrade", () => {
    const shared = toSharedGrade(graded)!;
    expect(SharedGradeSchema.safeParse({ ...shared, host: "<script>.example.com" }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...shared, kexGroup: "<b>x</b>" }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...shared, subject: "CN=x" }).success).toBe(false);
  });
});
