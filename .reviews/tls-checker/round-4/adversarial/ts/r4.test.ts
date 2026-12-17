// Round-4 adversarial tests (test-engineer): cert_key_too_small grading, error-code parity
// Go <-> TS, copy pins, response schema. A failing test is a finding. Run from the repo root:
//   node_modules/.bin/vitest run --config .reviews/tls-checker/round-4/adversarial/ts/vitest.config.mts
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  FindingSchema,
  TlsCheckResponseSchema,
  TlsErrorCodeSchema,
  WorkerResponseSchema,
  gradeTls,
  isGradedError,
} from "@quantumready/shared";
import { ERRORS, REASONS, scopeNoteFor } from "../../../../../apps/web/src/lib/check-copy";

const ROOT = path.resolve(import.meta.dirname, "../../../../..");
const now = new Date("2026-12-14T12:00:00Z");

describe("cert_key_too_small grading", () => {
  it.each(["example.com", "xn--bcher-kva.example", "a.".repeat(60) + "com", "sub.xn--mnchen-3ya.de"])(
    "host %s: F, weak_key, exactly one valid tls.cert.weak-key finding at that host",
    (host) => {
      const g = gradeTls({ host, now, error: "cert_key_too_small" });
      expect(g.grade).toBe("F");
      expect(g.gradeReasons).toEqual(["weak_key"]);
      expect(g.findings).toHaveLength(1);
      const f = FindingSchema.parse(g.findings[0]);
      expect(f.ruleId).toBe("tls.cert.weak-key");
      expect(f.location).toEqual({ kind: "endpoint", host, port: 443 });
      expect("keySizeBits" in f).toBe(false);
    },
  );

  it("the error path ignores the clock (no expiry side effects) and is deterministic", () => {
    const a = gradeTls({ host: "example.com", now: new Date(0), error: "cert_key_too_small" });
    const b = gradeTls({ host: "example.com", now: new Date(8.64e15), error: "cert_key_too_small" });
    expect(a).toEqual(b);
  });

  it("invalid now still throws on the error path", () => {
    expect(() => gradeTls({ host: "example.com", now: new Date(NaN), error: "cert_key_too_small" })).toThrow();
  });

  it.each(TlsErrorCodeSchema.options.filter((c) => c !== "cert_key_too_small"))(
    "%s never yields a tls.cert.weak-key finding or weak_key reason (negative)",
    (code) => {
      const g = gradeTls({ host: "example.com", now, error: code });
      expect(g.findings).toEqual([]);
      expect(g.gradeReasons).not.toContain("weak_key");
      expect(g.grade).toBe(isGradedError(code) ? "F" : undefined);
    },
  );

  it("a failed API result carrying the finding passes TlsCheckResponseSchema", () => {
    const g = gradeTls({ host: "example.com", now, error: "cert_key_too_small" });
    const body = {
      scanId: "00000000-0000-4000-8000-000000000000",
      kind: "tls-public",
      status: "failed",
      target: "example.com",
      startedAt: now.toISOString(),
      finishedAt: now.toISOString(),
      error: "cert_key_too_small",
      ...g,
    };
    const r = TlsCheckResponseSchema.safeParse(body);
    expect(r.success, JSON.stringify(r.error?.issues)).toBe(true);
    expect(scopeNoteFor({ tls: undefined, error: "cert_key_too_small", grade: "F" })).toBeNull();
  });

  it("worker response {error: cert_key_too_small} is accepted; observation+error is not", () => {
    expect(WorkerResponseSchema.safeParse({ error: "cert_key_too_small" }).success).toBe(true);
    expect(WorkerResponseSchema.safeParse({ error: "cert_key_too_small", extra: 1 }).success).toBe(false);
  });
});

describe("Go <-> TS error-code parity", () => {
  it("every Go ErrorCode string is in TlsErrorCodeSchema and vice versa", () => {
    const src = fs.readFileSync(path.join(ROOT, "workers/tls/internal/checker/observe.go"), "utf8");
    const goCodes = [...src.matchAll(/\bErr[A-Za-z]+\s+ErrorCode\s*=\s*"([a-z_]+)"/g)].map((m) => m[1]).sort();
    expect(goCodes.length).toBeGreaterThan(0);
    expect(goCodes).toEqual([...TlsErrorCodeSchema.options].sort());
  });
});

describe("copy", () => {
  it("not_tls and cert_key_too_small are exactly as ruled (round-3 verdict fixes 1c, 2c)", () => {
    expect(ERRORS.not_tls).toBe(
      "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS client accepts (over 256 KiB).",
    );
    expect(ERRORS.cert_key_too_small).toBe(
      "The server's certificate uses an RSA key smaller than 1024 bits, which standard clients refuse.",
    );
  });

  it("graded outcomes never promise that retrying helps", () => {
    for (const code of TlsErrorCodeSchema.options.filter(isGradedError)) {
      expect(ERRORS[code]).not.toMatch(/try again/i);
    }
  });

  it("the weak_key reason copy does not contradict a bound-only size", () => {
    expect(REASONS.weak_key).not.toMatch(/\d/);
  });
});
