import { describe, expect, it } from "vitest";
import { FindingSchema, ScanResultSchema, type Finding } from "./index";

const finding: Finding = {
  id: "f-1",
  ruleId: "tls.kex.classical-only",
  source: "tls",
  algorithm: "X25519",
  quantumRisk: "vulnerable",
  severity: "high",
  title: "Key exchange is not quantum-safe",
  location: { kind: "endpoint", host: "example.com", port: 443 },
};

describe("FindingSchema", () => {
  it("accepts a valid finding", () => {
    expect(FindingSchema.parse(finding)).toEqual(finding);
  });

  it("rejects an invalid port and unknown location kind", () => {
    expect(FindingSchema.safeParse({ ...finding, location: { kind: "endpoint", host: "x", port: 0 } }).success).toBe(false);
    expect(FindingSchema.safeParse({ ...finding, location: { kind: "url", href: "x" } }).success).toBe(false);
  });

  it("rejects oversized evidence", () => {
    expect(FindingSchema.safeParse({ ...finding, evidence: "x".repeat(501) }).success).toBe(false);
  });
});

describe("ScanResultSchema", () => {
  const result = {
    scanId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b",
    kind: "tls-public",
    status: "completed",
    target: "example.com",
    startedAt: "2026-12-10T10:00:00Z",
    finishedAt: "2026-12-10T10:00:02Z",
    grade: "C",
    findings: [finding],
  };

  it("accepts a valid result", () => {
    expect(ScanResultSchema.parse(result).findings).toHaveLength(1);
  });

  it("rejects a non-uuid scanId and a bad timestamp", () => {
    expect(ScanResultSchema.safeParse({ ...result, scanId: "1" }).success).toBe(false);
    expect(ScanResultSchema.safeParse({ ...result, startedAt: "yesterday" }).success).toBe(false);
  });
});
