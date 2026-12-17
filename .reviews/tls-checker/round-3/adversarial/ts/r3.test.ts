// Round-3 adversarial tests (test-engineer): XFF port stripping, scope note, failure copy,
// graded-error set. A failing test is a finding. Run from the repo root:
//   node_modules/.bin/vitest run --config .reviews/tls-checker/round-3/adversarial/ts/vitest.config.mts
import { describe, expect, it } from "vitest";
import { TlsCheckResponseSchema, TlsErrorCodeSchema, gradeTls, isGradedError } from "@quantumready/shared";
import { clientIdentity, clientIp } from "../../../../../apps/web/src/server/tls-check/client-ip";
import { ERRORS, scopeNoteFor } from "../../../../../apps/web/src/lib/check-copy";

const xff = (v: string) => new Headers({ "x-forwarded-for": v });
const ip = (v: string, hops = 1) => clientIp(xff(v), hops);

describe("SEC-17 port stripping edge cases", () => {
  it.each([
    ["198.51.100.7:1", "198.51.100.7"],
    ["198.51.100.7:65535", "198.51.100.7"],
    ["198.51.100.7:00443", "198.51.100.7"], // leading zeros: still a port in 1-65535
    ["[2001:db8::7]:1", "2001:db8::7"],
    ["[::ffff:198.51.100.7]:443", "::ffff:198.51.100.7"],
    ["[2001:DB8::7]:443", "2001:DB8::7"],
  ])("%s -> %s", (raw, want) => expect(ip(raw)).toBe(want));

  it.each([
    "198.51.100.7:0",
    "198.51.100.7:65536",
    "198.51.100.7:123456",
    "198.51.100.7:",
    "198.51.100.7:-1",
    "198.51.100.7:+80",
    "198.51.100.7: 80",
    // (non-Latin-1 digits cannot reach clientIp: the Headers API refuses them, see below)
    "[2001:db8::7]",
    "[2001:db8::7]:",
    "[2001:db8::7]:0",
    "[2001:db8::7]:70000",
    "[fe80::1%en0]:443",
    "[[2001:db8::7]]:443",
    "[2001:db8::7]:443:443",
    "999.1.1.1:80",
    "198.51.100.7:80:80",
    "[198.51.100.7]x:80",
    "",
  ])("%j -> null", (raw) => expect(ip(raw)).toBeNull());

  it("non-ASCII digits cannot even be put into a Headers object", () => {
    expect(() => xff("198.51.100.7:\u0668\u0660")).toThrow();
  });

  it("bare IPv6 is never stripped (last group that looks like a port stays)", () => {
    expect(ip("2001:db8::7:443")).toBe("2001:db8::7:443");
    expect(ip("::1:80")).toBe("::1:80");
    expect(ip("2001:db8:1:2:3:4:5:443")).toBe("2001:db8:1:2:3:4:5:443");
  });

  it("an IPv4 with port inside brackets is accepted as IPv4 (documents behaviour)", () => {
    expect(ip("[198.51.100.7]:443")).toBe("198.51.100.7");
  });

  it("the client cannot steer the identity through its own (untrusted) prefix entries", () => {
    expect(ip("6.6.6.6:1, 198.51.100.7:51234")).toBe("198.51.100.7");
    expect(ip("198.51.100.7:51234, 10.0.0.1:443", 2)).toBe("198.51.100.7");
  });

  it("all port variants of one client share one identity; v6 ports share the /64", () => {
    const ids = ["198.51.100.7", "198.51.100.7:1", "198.51.100.7:65535"].map((v) => clientIdentity(ip(v)!));
    expect(new Set(ids).size).toBe(1);
    const v6 = ["[2001:db8:0:1::7]:443", "2001:db8:0:1::9", "[2001:db8:0:1:ffff::1]:1"].map((v) => clientIdentity(ip(v)!));
    expect(new Set(v6).size).toBe(1);
    expect(clientIdentity(ip("[::ffff:198.51.100.7]:9")!)).toBe("198.51.100.7");
  });
});

describe("scope note condition (TE-r2-9)", () => {
  const tls = {
    tlsVersion: "1.3", cipherSuite: "TLS_AES_128_GCM_SHA256", kexGroup: "X25519MLKEM768", kexGroupId: 4588,
    x25519mlkem768: true,
    cert: { publicKeyAlgorithm: "ECDSA", keySizeBits: 256, signatureAlgorithm: "ECDSA-SHA256",
      notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-01-01T00:00:00Z", chainValid: true, hostnameMatch: true },
    resolvedFamily: "ipv6",
  } as const;
  it("is shown only with an observation, for every error code it is null", () => {
    for (const code of TlsErrorCodeSchema.options) {
      expect(scopeNoteFor({ tls: undefined, error: code, grade: isGradedError(code) ? "F" : undefined } as never)).toBeNull();
    }
    expect(scopeNoteFor({ tls } as never)).toContain("one IPv6 address");
  });
});

describe("failure copy", () => {
  it("client_cert_required no longer claims nothing was observed, and says ungraded", () => {
    expect(ERRORS.client_cert_required).toMatch(/not graded/i);
    expect(ERRORS.client_cert_required).not.toMatch(/nothing|no information|could not observe/i);
  });
  it("ungraded codes say so; graded codes do not claim 'try again later'", () => {
    for (const code of TlsErrorCodeSchema.options) {
      if (isGradedError(code)) expect(ERRORS[code]).not.toMatch(/try again/i);
    }
    for (const code of ["closed_after_hello", "handshake_aborted", "client_cert_required"] as const) {
      expect(ERRORS[code]).toMatch(/no grade|not graded/i);
    }
  });
  it("graded set is exactly {not_tls, no_common_params}, and gradeTls agrees", () => {
    const graded = TlsErrorCodeSchema.options.filter(isGradedError).sort();
    expect(graded).toEqual(["no_common_params", "not_tls"]);
    for (const code of TlsErrorCodeSchema.options) {
      const g = gradeTls({ host: "example.com", now: new Date("2026-12-14T12:00:00Z"), error: code });
      expect(g.grade ?? null).toBe(isGradedError(code) ? "F" : null);
    }
  });
});

describe("response schema: observation and failure code together (defence in depth, T2)", () => {
  it("rejects status failed + error + tls (the UI would show a scope note and a grade for a failed check)", () => {
    const now = "2026-12-14T12:00:00.000Z";
    const tls = {
      tlsVersion: "1.3", cipherSuite: "TLS_AES_128_GCM_SHA256", kexGroup: "X25519MLKEM768", kexGroupId: 4588,
      x25519mlkem768: true,
      cert: { publicKeyAlgorithm: "ECDSA", keySizeBits: 256, signatureAlgorithm: "ECDSA-SHA256",
        notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-01-01T00:00:00Z", chainValid: true, hostnameMatch: true },
      resolvedFamily: "ipv4",
    };
    const res = { scanId: "3f1c2b8e-4a5d-4e6f-8a9b-000000000001", kind: "tls-public", status: "failed",
      target: "example.com", startedAt: now, finishedAt: now, findings: [], error: "handshake_aborted", tls, gradeReasons: [] };
    expect(TlsCheckResponseSchema.safeParse(res).success).toBe(false);
  });
});
