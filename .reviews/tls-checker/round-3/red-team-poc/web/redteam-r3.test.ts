/**
 * Red-team PoC, tls-checker round 3. NOT part of the application suite (imports app code read-only).
 * Convention: each test asserts the SECURE behaviour; a FAILING test = the attack worked. No network.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { TlsErrorCodeSchema } from "@quantumready/shared";
import { clientIp, clientIdentity } from "@/server/tls-check/client-ip";
import { clientKey } from "@/server/tls-check/rate-limit";
import { ERRORS, REASONS } from "@/lib/check-copy";

const K = "k".repeat(64);
const NOW = new Date("2026-12-15T09:00:00Z");
const h = (xff: string) => new Headers({ "x-forwarded-for": xff });
const key = (xff: string, hops: number) => {
  const ip = clientIp(h(xff), hops);
  return ip === null ? null : clientKey(ip, K, NOW);
};

describe("RT3-W1 XFF port stripping: split one client into many buckets", () => {
  it("one IPv4 client with varying source ports and forms stays one bucket (hops=1)", () => {
    const forms = ["198.51.100.7", "198.51.100.7:1", "198.51.100.7:65535", "[198.51.100.7]:443", "[::ffff:198.51.100.7]:80", "::ffff:198.51.100.7", "[::ffff:c633:6407]:9"];
    const keys = new Set(forms.map((f) => key(`evil, ${f}`, 1)));
    expect(keys.has(null)).toBe(false);
    expect(keys.size).toBe(1);
  });
  it("one IPv6 /64 with ports, brackets and case stays one bucket", () => {
    const forms = ["2001:db8:1:2::7", "[2001:db8:1:2::7]:443", "[2001:DB8:1:2:0:0:0:8]:1", "2001:db8:1:2:ffff::1"];
    const keys = new Set(forms.map((f) => key(f, 1)));
    expect(keys.size).toBe(1);
  });
  it("client-prepended entries (with or without ports) never select the identity, hops=1 and hops=2", () => {
    for (let i = 0; i < 50; i++) {
      expect(key(`10.0.0.${i}:${i + 1}, [2001:db8::${i}]:1, 198.51.100.7`, 1)).toBe(key("198.51.100.7", 1));
      expect(key(`10.0.0.${i}:${i + 1}, 198.51.100.7:4444, 203.0.113.1`, 2)).toBe(key("198.51.100.7", 1));
    }
  });
});

describe("RT3-W2 XFF port stripping: merge many clients into one bucket", () => {
  it("distinct clients never collapse onto one identity via port or bracket forms", () => {
    const a = key("198.51.100.7:80", 1);
    for (const other of ["198.51.100.8:80", "[198.51.100.70]:80", "198.51.100.7:0", "198.51.100.7:65536", "[::198.51.100.7]:80"]) {
      expect(key(other, 1)).not.toBe(a);
    }
  });
  it("zoned or malformed bracket forms are unidentified, not a shared identity with a real client", () => {
    for (const bad of ["[fe80::1%eth0]:443", "[2001:db8::7]", "[2001:db8::7]:", "[[::1]]:1", "1.2.3.4:80:80", " :80"]) {
      expect(clientIp(h(bad), 1)).toBeNull();
    }
  });
  it("clientIdentity of [::]:443 does not throw (no 500 on a proxy-written unspecified address)", () => {
    const ip = clientIp(h("[::]:443"), 1);
    expect(() => (ip === null ? null : clientIdentity(ip))).not.toThrow();
  });
});

describe("RT3-W3 UI copy: no markup or attacker-influenced text in new strings", () => {
  it("every error code has plain-text copy without markup or URLs", () => {
    for (const code of TlsErrorCodeSchema.options) {
      const s = ERRORS[code];
      expect(typeof s).toBe("string");
      expect(s).not.toMatch(/[<>]|https?:|javascript:/i);
    }
    for (const s of Object.values(REASONS)) expect(s).not.toMatch(/[<>]|https?:/i);
  });
  it("result component has no raw-HTML sink", () => {
    const src = readFileSync(path.resolve(__dirname, "../../../../../apps/web/src/components/check-result.tsx"), "utf8");
    expect(src).not.toMatch(/dangerouslySetInnerHTML|innerHTML|href=\{/);
  });
});
