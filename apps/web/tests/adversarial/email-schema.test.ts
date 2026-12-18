import { EmailSchema, ReportRequestSchema } from "@quantumready/shared";
import { describe, expect, it } from "vitest";

/**
 * Adversarial corpus for EmailSchema (plan §4, T1). Rows marked "accept" are real-world-style
 * addresses a mid-sized EU company could use; a rejection is a false negative for the gate.
 */
const ok = (s: string) => EmailSchema.safeParse(s).success;

describe("EmailSchema: header injection, unicode, IP literals (must reject)", () => {
  it.each([
    ["CRLF Bcc", "a@example.com\r\nBcc: v@example.org"],
    ["LF only", "a@example.com\nBcc: v@example.org"],
    ["NUL", "a@example.com\u0000"],
    ["TAB inside", "a\t@example.com"],
    ["U+2028 line separator", "a@example.com Bcc: v@example.org"],
    ["U+0085 NEL", "a@example.com\u0085"],
    ["zero-width space", "a​@example.com"],
    ["RTL override", "a‮@example.com"],
    ["fullwidth at", "a＠example.com"],
    ["unicode IDN domain", "info@bücher.de"],
    ["unicode local part", "jürgen@example.de"],
    ["IPv4 literal", "a@[192.0.2.1]"],
    ["IPv6 literal", "a@[IPv6:2001:db8::1]"],
    ["bare IPv4", "a@192.0.2.1"],
    ["hex IPv4", "a@0x7f.1"],
    ["localhost", "a@localhost"],
    ["single label", "a@intranet"],
    [".local", "a@printer.local"],
    [".internal", "a@db.internal"],
    [".test", "a@example.test"],
    ["display name", "Alice <a@example.com>"],
    ["two addresses", "a@example.com,b@example.com"],
    ["quoted local with space", '"a b"@example.com'],
    ["percent-encoded CRLF", "a@example.com%0d%0aBcc:v@example.org"],
    ["trailing dot domain", "a@example.com."],
    ["leading dot local", ".a@example.com"],
    ["double dot local", "a..b@example.com"],
    ["empty", ""],
    ["only spaces", "     "],
    ["huge (1 MiB)", `${"a".repeat(1 << 20)}@example.com`],
    ["255 chars", `${"a".repeat(255 - "@example.com".length)}@example.com`],
  ])("rejects %s", (_n, email) => {
    expect(ok(email)).toBe(false);
  });
});

describe("EmailSchema: real-world-style addresses (must accept)", () => {
  it.each([
    ["plain", "it-security@mittelstand-gmbh.de"],
    ["subdomain", "ciso@mail.example-bank.eu"],
    ["plus tag", "ciso+tls@example.com"],
    ["apostrophe", "o'brien@example.ie"],
    ["punycode IDN domain", "info@xn--bcher-kva.de"],
    ["uppercase", "CISO@Example.COM"],
    ["surrounding ASCII spaces", "  ciso@example.com  "],
    ["exactly 254 chars", `${"a".repeat(64)}@${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(58)}.eu`],
  ])("accepts %s", (_n, email) => {
    expect(ok(email)).toBe(true);
  });

  it("normalises case and outer spaces (one recipient key per mailbox)", () => {
    expect(EmailSchema.parse("  CISO@Example.COM ")).toBe("ciso@example.com");
  });

  // FINDING TE-checker-ui-6 (LOW): an address under an IDN ccTLD (punycode TLD) is a valid
  // public DNS name (the TLS checker accepts the same host) but the gate refuses it.
  it("PROOF: accepts a punycode TLD that HostSchema accepts (e.g. .xn--p1ai, .xn--fiqs8s)", () => {
    expect(ok("info@example.xn--p1ai")).toBe(true);
    expect(ok("info@example.xn--fiqs8s")).toBe(true);
  });
});

describe("ReportRequestSchema: structural abuse", () => {
  const base = { checkId: "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1", email: "a@example.com", locale: "en", consentTextVersion: "2026-12-v3" };
  it.each([
    ["array email", { ...base, email: ["a@example.com", "b@example.com"] }],
    ["marketingConsent present", { ...base, marketingConsent: false }],
    ["__proto__ key", JSON.parse(`{"checkId":"${base.checkId}","email":"a@example.com","locale":"en","consentTextVersion":"2026-12-v3","__proto__":{"x":1}}`)],
    ["uppercase locale", { ...base, locale: "DE" }],
    ["checkId with braces", { ...base, checkId: `{${base.checkId}}` }],
  ])("rejects %s", (_n, body) => {
    expect(ReportRequestSchema.safeParse(body).success).toBe(false);
  });
});
