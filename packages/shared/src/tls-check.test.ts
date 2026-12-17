import { describe, expect, it } from "vitest";
import {
  CIPHER_SUITES,
  HostSchema,
  KEX_GROUPS,
  RESERVED_TLDS,
  TlsCheckJobSchema,
  TlsCheckRequestSchema,
  TlsCheckResponseSchema,
  TlsObservationSchema,
  WorkerResponseSchema,
  isAeadSuite,
  isPqKexGroup,
  normalizeHost,
} from "./tls-check";
import { baseObservation } from "./testing/observation";


describe("HostSchema accepts", () => {
  it.each([
    ["example.com", "example.com"],
    ["  Example.COM  ", "example.com"],
    ["example.com.", "example.com"],
    ["example.com\n", "example.com"],
    ["sub.domain.example.de", "sub.domain.example.de"],
    ["xn--mnchen-3ya.de", "xn--mnchen-3ya.de"],
    ["münchen.de", "xn--mnchen-3ya.de"],
    ["a-b.co", "a-b.co"],
    ["1password.com", "1password.com"],
    ["pq.e2e-fixture.eu", "pq.e2e-fixture.eu"],
    [`${"a".repeat(63)}.com`, `${"a".repeat(63)}.com`],
  ])("%s -> %s", (input, expected) => {
    expect(HostSchema.parse(input)).toBe(expected);
  });

  it("accepts a 253-character name", () => {
    const host = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    expect(host).toHaveLength(253);
    expect(HostSchema.parse(host)).toBe(host);
  });
});

describe("HostSchema rejects", () => {
  it.each([
    "",
    "   ",
    "localhost",
    "com",
    "127.0.0.1",
    "127.1",
    "0x7f.1",
    "2130706433",
    "0177.0.0.1",
    "169.254.169.254",
    "[::1]",
    "::1",
    "example.com:443",
    "https://example.com",
    "example.com/path",
    "user@example.com",
    "a@b",
    "example..com",
    ".example.com",
    "-example.com",
    "example-.com",
    "exa mple.com",
    "exa_mple.com",
    "exam\nple.com",
    "a<b.com",
    "exa|mple.com",
    "example。com",
    "exam\tple.com",
    "example.com?x",
    "example.com#x",
    "example.com\\x",
    "%65xample.com",
    "example.com..",
    `${"a".repeat(64)}.com`,
    "x.internal",
    "example.internal",
    "printer.local",
    "foo.localhost",
    "a.test",
    "a.invalid",
    "a.example",
    "hidden.onion",
    "1.0.0.127.in-addr.arpa",
    "router.lan",
    "nas.home",
    "intranet.corp",
    "wiki.intranet",
    "evil.com\u0000.de",
  ])("%j", (input) => {
    expect(HostSchema.safeParse(input).success).toBe(false);
  });

  it("rejects 254+ characters", () => {
    const host = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`;
    expect(host).toHaveLength(254);
    expect(HostSchema.safeParse(host).success).toBe(false);
  });

  it("rejects non-strings", () => {
    expect(HostSchema.safeParse(42).success).toBe(false);
    expect(HostSchema.safeParse(null).success).toBe(false);
  });

  it("rejects an IDN whose A-label is too long", () => {
    expect(HostSchema.safeParse(`${"ü".repeat(60)}.de`).success).toBe(false);
  });

  it("normalizeHost returns null for invalid and the A-label for valid", () => {
    expect(normalizeHost("localhost")).toBeNull();
    expect(normalizeHost("Bücher.de.")).toBe("xn--bcher-kva.de");
  });

  it("covers every reserved TLD from the plan", () => {
    expect([...RESERVED_TLDS].sort()).toEqual(
      ["arpa", "corp", "example", "home", "internal", "intranet", "invalid", "lan", "local", "localhost", "onion", "test"].sort(),
    );
    for (const tld of RESERVED_TLDS) expect(HostSchema.safeParse(`foo.${tld}`).success).toBe(false);
  });
});

describe("TlsCheckRequestSchema", () => {
  it("is strict", () => {
    expect(TlsCheckRequestSchema.safeParse({ host: "example.com" }).success).toBe(true);
    expect(TlsCheckRequestSchema.safeParse({ host: "example.com", port: 22 }).success).toBe(false);
    expect(TlsCheckRequestSchema.safeParse({}).success).toBe(false);
  });
});

describe("TlsCheckJobSchema", () => {
  it("requires a uuid and a valid host", () => {
    expect(TlsCheckJobSchema.safeParse({ checkId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", host: "example.com" }).success).toBe(true);
    expect(TlsCheckJobSchema.safeParse({ checkId: "x", host: "example.com" }).success).toBe(false);
    expect(TlsCheckJobSchema.safeParse({ checkId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", host: "localhost" }).success).toBe(false);
  });
});

describe("TlsObservationSchema", () => {
  it("accepts a valid observation", () => {
    expect(TlsObservationSchema.parse(baseObservation)).toEqual(baseObservation);
  });

  it("rejects free text and unknown fields (T2)", () => {
    expect(TlsObservationSchema.safeParse({ ...baseObservation, cipherSuite: "<script>" }).success).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, kexGroup: "Kyber512" }).success).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, subject: "CN=evil" }).success).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, ip: "10.0.0.1" }).success).toBe(false);
    expect(
      TlsObservationSchema.safeParse({ ...baseObservation, cert: { ...baseObservation.cert, issuer: "x" } }).success,
    ).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, tlsVersion: "1.4" }).success).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, kexGroupId: -1 }).success).toBe(false);
    expect(TlsObservationSchema.safeParse({ ...baseObservation, kexGroupId: 70000 }).success).toBe(false);
  });

  it("rejects an x25519mlkem768 flag that contradicts the group", () => {
    expect(TlsObservationSchema.safeParse({ ...baseObservation, x25519mlkem768: false }).success).toBe(false);
    expect(
      TlsObservationSchema.safeParse({ ...baseObservation, kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: true }).success,
    ).toBe(false);
  });
});

describe("WorkerResponseSchema", () => {
  it("accepts exactly one of observation or error", () => {
    expect(WorkerResponseSchema.safeParse({ observation: baseObservation }).success).toBe(true);
    expect(WorkerResponseSchema.safeParse({ error: "timeout" }).success).toBe(true);
    expect(WorkerResponseSchema.safeParse({ error: "forbidden_address" }).success).toBe(false);
    expect(WorkerResponseSchema.safeParse({ error: "dial tcp 10.0.0.1:443: refused" }).success).toBe(false);
    expect(WorkerResponseSchema.safeParse({}).success).toBe(false);
    expect(WorkerResponseSchema.safeParse({ observation: baseObservation, error: "timeout" }).success).toBe(false);
  });
});

describe("TlsCheckResponseSchema", () => {
  it("accepts a completed response and rejects a non tls-public kind", () => {
    const res = {
      scanId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b",
      kind: "tls-public",
      status: "completed",
      target: "example.com",
      startedAt: "2026-12-10T10:00:00Z",
      finishedAt: "2026-12-10T10:00:01Z",
      grade: "A",
      findings: [],
      tls: baseObservation,
      gradeReasons: [],
    };
    expect(TlsCheckResponseSchema.safeParse(res).success).toBe(true);
    expect(TlsCheckResponseSchema.safeParse({ ...res, kind: "repo" }).success).toBe(false);
    expect(TlsCheckResponseSchema.safeParse({ ...res, gradeReasons: ["nope"] }).success).toBe(false);
    expect(TlsCheckResponseSchema.safeParse({ ...res, error: "raw error text" }).success).toBe(false);
  });
});

describe("helpers", () => {
  it("isPqKexGroup", () => {
    expect(isPqKexGroup("X25519MLKEM768")).toBe(true);
    expect(isPqKexGroup("SecP256r1MLKEM768")).toBe(true);
    expect(isPqKexGroup("SecP384r1MLKEM1024")).toBe(true);
    expect(isPqKexGroup("MLKEM1024")).toBe(true);
    expect(isPqKexGroup("X25519")).toBe(false);
    expect(isPqKexGroup("unknown")).toBe(false);
  });

  it("isAeadSuite", () => {
    expect(isAeadSuite("TLS_AES_256_GCM_SHA384")).toBe(true);
    expect(isAeadSuite("TLS_CHACHA20_POLY1305_SHA256")).toBe(true);
    expect(isAeadSuite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")).toBe(true);
    expect(isAeadSuite("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")).toBe(false);
    expect(isAeadSuite("TLS_ECDHE_RSA_WITH_RC4_128_SHA")).toBe(false);
    expect(isAeadSuite("unknown")).toBe(false);
  });

  it("enums contain the documented values", () => {
    expect(KEX_GROUPS).toContain("X25519MLKEM768");
    expect(KEX_GROUPS).toContain("none");
    expect(CIPHER_SUITES).toContain("unknown");
  });
});
