import { describe, expect, it } from "vitest";
import { LIMITS, RateLimiter, clientKey, logClientKey } from "./rate-limit";
import { MemoryKv } from "./testing";

const SECRET = "s".repeat(64);
const t0 = new Date("2026-12-14T12:00:10Z");

describe("clientKey", () => {
  it("is an HMAC that never contains the raw IP", () => {
    const k = clientKey("203.0.113.9", SECRET, t0);
    expect(k).toMatch(/^[0-9a-f]{64}$/);
    expect(k).not.toContain("203.0.113.9");
    expect(k).not.toContain("203");
  });

  it("is stable within a UTC day and rotates daily", () => {
    expect(clientKey("203.0.113.9", SECRET, t0)).toBe(clientKey("203.0.113.9", SECRET, new Date("2026-12-14T23:59:59Z")));
    expect(clientKey("203.0.113.9", SECRET, t0)).not.toBe(clientKey("203.0.113.9", SECRET, new Date("2026-12-15T00:00:00Z")));
  });

  it("differs per IP and per secret", () => {
    expect(clientKey("203.0.113.9", SECRET, t0)).not.toBe(clientKey("203.0.113.10", SECRET, t0));
    expect(clientKey("203.0.113.9", SECRET, t0)).not.toBe(clientKey("203.0.113.9", "x".repeat(64), t0));
  });

  // SEC-tls-checker-2: the identity is normalised before the HMAC.
  it("SEC-tls-checker-2: one /64 shares a key, mapped IPv4 equals IPv4, different /64s differ", () => {
    expect(clientKey("2001:4860:abcd:1234::1", SECRET, t0)).toBe(clientKey("2001:4860:abcd:1234::beef", SECRET, t0));
    expect(clientKey("::ffff:198.51.100.7", SECRET, t0)).toBe(clientKey("198.51.100.7", SECRET, t0));
    expect(clientKey("2001:4860:abcd:1234::1", SECRET, t0)).not.toBe(clientKey("2001:4860:abcd:1235::1", SECRET, t0));
  });
});

describe("logClientKey (SEC-tls-checker-6)", () => {
  it("is the first 16 hex characters of the key", () => {
    const k = clientKey("203.0.113.9", SECRET, t0);
    expect(logClientKey(k)).toBe(k.slice(0, 16));
    expect(logClientKey(k)).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe("RateLimiter", () => {
  it("SEC-tls-checker-1: unidentified daily ceiling applies across minutes", async () => {
    const kv = new MemoryKv();
    const rl = new RateLimiter(kv, () => t0);
    kv.data.set(`tlscheck:rl:ud:${Math.floor(t0.getTime() / 86_400_000)}`, String(LIMITS.unidentifiedPerDay));
    const r = await rl.checkUnidentified();
    expect(r.ok).toBe(false);
  });

  // SEC-tls-checker-1 (b): unidentified clients get a separate, much higher global ceiling.
  it("SEC-tls-checker-1: unidentified ceiling is separate and much higher than the per-client limits", async () => {
    expect(LIMITS.unidentifiedPerMinute).toBeGreaterThanOrEqual(10 * LIMITS.clientPerMinute);
    expect(LIMITS.unidentifiedPerDay).toBeGreaterThanOrEqual(10 * LIMITS.clientPerDay);
    const kv = new MemoryKv();
    const rl = new RateLimiter(kv, () => t0);
    for (let i = 0; i < LIMITS.unidentifiedPerMinute; i++) expect((await rl.checkUnidentified()).ok).toBe(true);
    const r = await rl.checkUnidentified();
    expect(r.ok).toBe(false);
    expect([...kv.data.keys()].every((k) => k.startsWith("tlscheck:rl:u"))).toBe(true);
    expect(Math.max(...kv.ttls.values())).toBeLessThanOrEqual(86_400);
  });

  it("allows 10 per minute then returns retryAfter until the minute ends", async () => {
    const kv = new MemoryKv();
    const rl = new RateLimiter(kv, () => t0);
    for (let i = 0; i < LIMITS.clientPerMinute; i++) expect(await rl.checkClient("c1")).toEqual({ ok: true });
    expect(await rl.checkClient("c1")).toEqual({ ok: false, retryAfterSeconds: 50 });
    expect(await rl.checkClient("c2")).toEqual({ ok: true });
  });

  it("allows 50 per day across minutes", async () => {
    const kv = new MemoryKv();
    let now = new Date("2026-12-14T00:00:00Z");
    const rl = new RateLimiter(kv, () => now);
    for (let i = 0; i < LIMITS.clientPerDay; i++) {
      now = new Date(Date.parse("2026-12-14T00:00:00Z") + i * 60_000);
      expect((await rl.checkClient("c1")).ok).toBe(true);
    }
    now = new Date("2026-12-14T23:00:00Z");
    expect(await rl.checkClient("c1")).toEqual({ ok: false, retryAfterSeconds: 3600 });
  });

  it("limits a target host to 12 per hour across all clients", async () => {
    const kv = new MemoryKv();
    const rl = new RateLimiter(kv, () => t0);
    for (let i = 0; i < LIMITS.hostPerHour; i++) expect((await rl.checkHost("example.com")).ok).toBe(true);
    expect(await rl.checkHost("example.com")).toEqual({ ok: false, retryAfterSeconds: 3590 });
    expect((await rl.checkHost("example.org")).ok).toBe(true);
  });

  it("rate-limit keys have TTLs <= 24 h and never contain an IP", async () => {
    const kv = new MemoryKv();
    const rl = new RateLimiter(kv, () => t0);
    await rl.checkClient(clientKey("203.0.113.9", SECRET, t0));
    await rl.checkHost("example.com");
    expect(kv.ttls.size).toBe(3);
    for (const [key, ttl] of kv.ttls) {
      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(86_400);
      expect(key).not.toContain("203.0.113.9");
      expect(key.startsWith("tlscheck:rl:")).toBe(true);
    }
  });
});
