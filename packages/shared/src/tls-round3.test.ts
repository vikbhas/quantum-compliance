import { describe, expect, it } from "vitest";
import { TlsCheckResponseSchema, TlsErrorCodeSchema, WorkerResponseSchema, isGradedError } from "./tls-check";
import { gradeTls } from "./tls-grade";

/** Round-3 regression tests; each name carries the review finding ID it covers. */

const now = new Date("2026-12-14T12:00:00Z");
const host = "example.com";

describe("DA-tls-checker-9: handshake_aborted is a new ungraded outcome", () => {
  it("DA-tls-checker-9: handshake_aborted round-trips through every schema", () => {
    expect(TlsErrorCodeSchema.parse("handshake_aborted")).toBe("handshake_aborted");
    expect(WorkerResponseSchema.parse({ error: "handshake_aborted" })).toEqual({ error: "handshake_aborted" });
    const res = {
      scanId: "3f1c2b8e-4a5d-4e6f-8a9b-000000000001",
      kind: "tls-public",
      status: "failed",
      target: host,
      startedAt: now.toISOString(),
      finishedAt: now.toISOString(),
      findings: [],
      error: "handshake_aborted",
      gradeReasons: [],
    };
    expect(TlsCheckResponseSchema.parse(JSON.parse(JSON.stringify(res)))).toEqual(res);
  });

  it("DA-tls-checker-9: handshake_aborted is not graded", () => {
    expect(isGradedError("handshake_aborted")).toBe(false);
    expect(gradeTls({ host, now, error: "handshake_aborted" })).toEqual({ gradeReasons: [], findings: [] });
  });

  it("DA-tls-checker-9: only positively observed failures (not_tls, no_common_params, cert_key_too_small) are graded F", () => {
    const graded = TlsErrorCodeSchema.options.filter((c) => isGradedError(c)).sort();
    expect(graded).toEqual(["cert_key_too_small", "no_common_params", "not_tls"]);
    // cert_key_too_small maps to weak_key plus a finding (SEC-tls-checker-27, tls-round4.test.ts).
    for (const error of graded.filter((c) => c !== "cert_key_too_small")) {
      expect(gradeTls({ host, now, error })).toEqual({ grade: "F", gradeReasons: ["handshake_failed"], findings: [] });
    }
  });

  it("DA-tls-checker-9: a graded F cannot be stored for handshake_aborted", () => {
    // isGradedError drives the consumer; the schema itself accepts any code, so pin the
    // consumer-facing helper for every ungraded code.
    for (const error of TlsErrorCodeSchema.options.filter((c) => !isGradedError(c))) {
      expect(gradeTls({ host, now, error }).grade).toBeUndefined();
    }
  });
});
