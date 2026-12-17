// Adversarial HostSchema and rate-limit tests (test-engineer, round 1). A failing test is a finding.
import { describe, expect, it } from "vitest";
import { normalizeHost } from "../../../../../packages/shared/src/tls-check";
import { clientKey } from "../../../../../apps/web/src/server/tls-check/rate-limit";

describe("HostSchema: must reject", () => {
  it.each([
    "",
    " ",
    ".",
    "..",
    "a",
    "localhost",
    "LOCALHOST.",
    "foo.localhost",
    "metadata.google.internal",
    "kubernetes.default.svc.cluster.local",
    "x.home.arpa",
    "127.0.0.1",
    "127.1",
    "0x7f.1",
    "0x7f.0.0.1",
    "2130706433",
    "0177.0.0.1",
    "[::1]",
    "::1",
    "::ffff:127.0.0.1",
    "example.com:8443",
    "https://example.com",
    "user@example.com",
    "example.com/path",
    "example.com#x",
    "example.com?x",
    "exa%6dple.com",
    "example.com\u0000",
    // "example.com\n" is trimmed to example.com by design (plan: trimmed) -- not a finding
    "-example.com",
    "example-.com",
    "a..com",
    "example.com..",
    "example．com", // full-width dot
    "example。com", // ideographic full stop
    "a".repeat(64) + ".com",
    "a".repeat(10_000),
    "xn--.com",
  ])("%j", (h) => {
    expect(normalizeHost(h)).toBeNull();
  });
});

describe("HostSchema: must accept and normalise", () => {
  it.each([
    ["Example.COM.", "example.com"],
    ["  example.com  ", "example.com"],
    ["bücher.de", "xn--bcher-kva.de"],
    ["BÜCHER.DE", "xn--bcher-kva.de"],
    ["münchen.de", "xn--mnchen-3ya.de"],
    ["straße.de", "xn--strae-oqa.de"], // UTS-46 non-transitional (browser behaviour)
    ["例え.jp", "xn--r8jz45g.jp"],
    ["a.b.c.d.e.example.co.uk", "a.b.c.d.e.example.co.uk"],
    [`${"a".repeat(63)}.com`, `${"a".repeat(63)}.com`],
  ])("%j -> %j", (input, want) => {
    expect(normalizeHost(input)).toBe(want);
  });

  it("253-char name accepted, 254 rejected", () => {
    const l = "a".repeat(61);
    const n253 = [l, l, l, l, "abcdefgh"].join(".").slice(0, 249) + ".com"; // 253
    expect(n253.length).toBe(253);
    expect(normalizeHost(n253)).toBe(n253);
    expect(normalizeHost("a" + n253)).toBeNull();
  });

  it("Unicode input whose A-label exceeds 253 chars is rejected", () => {
    const label = "ü".repeat(20); // ~ 30+ chars as punycode each
    const h = Array.from({ length: 9 }, () => label).join(".") + ".de";
    const r = normalizeHost(h);
    if (r !== null) expect(r.length).toBeLessThanOrEqual(253);
  });

  it("homograph (Cyrillic 'а' in аpple.com) is converted to an A-label, not shown as apple.com", () => {
    const r = normalizeHost("аpple.com");
    expect(r === null || r.startsWith("xn--")).toBe(true);
  });

  it("zero-width / soft-hyphen tricks do not produce a different host than displayed without notice", () => {
    // Soft hyphen is mapped away by UTS-46: exa­mple.com -> example.com. Document it.
    expect(normalizeHost("exa­mple.com")).toBe("example.com");
    // ZWJ outside a joiner context must be rejected (CheckJoiners).
    expect(normalizeHost("exa‍mple.com")).toBeNull();
  });

  it("names that DNS-resolve to private IPs pass syntax and depend on netguard (no e2e covers this)", () => {
    expect(normalizeHost("127.0.0.1.nip.io")).toBe("127.0.0.1.nip.io");
    expect(normalizeHost("169.254.169.254.sslip.io")).toBe("169.254.169.254.sslip.io");
  });
});

describe("rate-limit client key (plan §5.7 per-client 10/min, 50/day)", () => {
  const secret = "k".repeat(64);
  const t = new Date("2026-12-14T12:00:00Z");
  it("IPv6 clients in one /64 share a bucket (one end-user allocation)", () => {
    expect(clientKey("2001:db8:1:2::1", secret, t)).toBe(clientKey("2001:db8:1:2::ffff", secret, t));
  });
  it("IPv4-mapped IPv6 and plain IPv4 are the same client", () => {
    expect(clientKey("::ffff:198.51.100.7", secret, t)).toBe(clientKey("198.51.100.7", secret, t));
  });
});
