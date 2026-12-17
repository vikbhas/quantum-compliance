import { describe, expect, it } from "vitest";
import { clientIdentity, clientIp } from "./client-ip";

const h = (xff?: string) => new Headers(xff === undefined ? {} : { "x-forwarded-for": xff });

describe("clientIp", () => {
  it("ignores X-Forwarded-For entirely when no proxy is trusted", () => {
    expect(clientIp(h("203.0.113.9"), 0)).toBeNull();
  });

  it("takes the entry appended by the outermost trusted proxy", () => {
    expect(clientIp(h("203.0.113.9"), 1)).toBe("203.0.113.9");
    expect(clientIp(h("1.1.1.1, 203.0.113.9"), 1)).toBe("203.0.113.9");
    expect(clientIp(h("6.6.6.6, 203.0.113.9, 10.0.0.2"), 2)).toBe("203.0.113.9");
    expect(clientIp(h(" 2001:db8::1 "), 1)).toBe("2001:db8::1");
  });

  it("cannot be spoofed by prepending entries", () => {
    expect(clientIp(h("9.9.9.9, 8.8.8.8, 203.0.113.9"), 1)).toBe("203.0.113.9");
  });

  it("returns null for missing, short or non-IP values", () => {
    expect(clientIp(h(), 1)).toBeNull();
    expect(clientIp(h(""), 1)).toBeNull();
    expect(clientIp(h("203.0.113.9"), 2)).toBeNull();
    expect(clientIp(h("not-an-ip"), 1)).toBeNull();
    expect(clientIp(h("1.1.1.1, <script>"), 1)).toBeNull();
  });
});

// SEC-tls-checker-2 (+TE-5, RED-2): one IPv6 /64 is one client; mapped IPv4 is IPv4.
describe("clientIdentity", () => {
  it("keeps IPv4 as /32", () => {
    expect(clientIdentity("198.51.100.7")).toBe("198.51.100.7");
    expect(clientIdentity("198.51.100.8")).not.toBe(clientIdentity("198.51.100.7"));
  });

  it("unmaps IPv4-mapped IPv6", () => {
    expect(clientIdentity("::ffff:198.51.100.7")).toBe("198.51.100.7");
    expect(clientIdentity("::FFFF:c633:6407")).toBe("198.51.100.7");
    expect(clientIdentity("0:0:0:0:0:ffff:198.51.100.7")).toBe("198.51.100.7");
  });

  it("masks other IPv6 to its /64", () => {
    expect(clientIdentity("2001:4860:abcd:1234::1")).toBe("2001:4860:abcd:1234::/64");
    expect(clientIdentity("2001:4860:abcd:1234:ffff:ffff:ffff:ffff")).toBe("2001:4860:abcd:1234::/64");
    expect(clientIdentity("2001:4860:ABCD:1234:0:0:0:9")).toBe("2001:4860:abcd:1234::/64");
    expect(clientIdentity("2001:4860:abcd:1235::1")).not.toBe(clientIdentity("2001:4860:abcd:1234::1"));
    expect(clientIdentity("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(clientIdentity("::1")).toBe("0:0:0:0::/64");
    expect(clientIdentity("fe80::1%eth0")).toBe("fe80:0:0:0::/64");
    expect(clientIdentity("64:ff9b::198.51.100.7")).toBe("64:ff9b:0:0::/64");
  });

  it("throws on a non-IP (callers only pass isIP-validated values)", () => {
    expect(() => clientIdentity("not-an-ip")).toThrow();
  });
});

// SEC-tls-checker-17 (+RED-12, TE-r2-11): proxies that append "IP:port" (Azure Front Door,
// Azure Application Gateway, some nginx configs) must still identify the client.
describe("SEC-tls-checker-17: port-suffixed X-Forwarded-For entries", () => {
  it("SEC-tls-checker-17: 198.51.100.7:51234 and 198.51.100.7 share one rate-limit key", () => {
    expect(clientIp(h("198.51.100.7:51234"), 1)).toBe("198.51.100.7");
    expect(clientIdentity(clientIp(h("198.51.100.7:51234"), 1)!)).toBe(clientIdentity(clientIp(h("198.51.100.7"), 1)!));
    expect(clientIp(h("6.6.6.6:1, 198.51.100.7:443"), 1)).toBe("198.51.100.7");
    expect(clientIp(h("198.51.100.7:1"), 1)).toBe("198.51.100.7");
    expect(clientIp(h("198.51.100.7:65535"), 1)).toBe("198.51.100.7");
  });

  it("SEC-tls-checker-17: [2001:db8::7]:443 gives the /64 identity", () => {
    expect(clientIp(h("[2001:db8::7]:443"), 1)).toBe("2001:db8::7");
    expect(clientIdentity(clientIp(h("[2001:db8::7]:443"), 1)!)).toBe("2001:db8:0:0::/64");
    expect(clientIp(h("[::ffff:198.51.100.7]:443"), 1)).toBe("::ffff:198.51.100.7");
  });

  it("SEC-tls-checker-17: out-of-range ports, bracketless IPv6 and portless brackets", () => {
    expect(clientIp(h("198.51.100.7:99999"), 1)).toBeNull();
    expect(clientIp(h("198.51.100.7:0"), 1)).toBeNull();
    expect(clientIp(h("198.51.100.7:65536"), 1)).toBeNull();
    expect(clientIp(h("[2001:db8::7]:0"), 1)).toBeNull();
    expect(clientIp(h("[2001:db8::7]:70000"), 1)).toBeNull();
    // A bare IPv6 address is never port-stripped: this is the address 2001:db8::7:443.
    expect(clientIp(h("2001:db8::7:443"), 1)).toBe("2001:db8::7:443");
    expect(clientIp(h("[2001:db8::7]"), 1)).toBeNull();
    expect(clientIp(h("[198.51.100.7]:443"), 1)).toBe("198.51.100.7");
    expect(clientIp(h("[not-an-ip]:443"), 1)).toBeNull();
    expect(clientIp(h("999.51.100.7:443"), 1)).toBeNull();
    expect(clientIp(h("198.51.100.7:44:3"), 1)).toBeNull();
    expect(clientIp(h("example.com:443"), 1)).toBeNull();
  });
});
