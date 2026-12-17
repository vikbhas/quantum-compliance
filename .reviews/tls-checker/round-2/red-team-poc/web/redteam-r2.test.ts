/**
 * Red-team PoC, tls-checker round 2. NOT part of the application suite.
 * Run: ./run-web-poc.sh (vitest with the app's alias; imports application code read-only).
 * Convention: each test asserts the SECURE behaviour; a FAILING test = the attack worked.
 * No network: an in-memory Kv with a controllable clock and real TTL expiry.
 */
import { describe, expect, it } from "vitest";
import type { TlsCheckJob } from "@quantumready/shared";
import { handleCreate, type TlsCheckDeps } from "@/server/tls-check/handlers";
import { clientIp, clientIdentity } from "@/server/tls-check/client-ip";
import { MAX_QUEUE_DEPTH } from "@/server/tls-check/queue";
import { clientKey, LIMITS, RateLimiter } from "@/server/tls-check/rate-limit";
import { TlsCheckStore, type Kv } from "@/server/tls-check/store";

const ORIGIN = "https://quantumready.example.eu";

/** Kv with a shared mutable clock and real TTL expiry (MemoryKv never expires keys). */
class ClockKv implements Kv {
  data = new Map<string, { v: string; exp: number }>();
  constructor(private readonly clock: { t: number }) {}
  private live(key: string) {
    const e = this.data.get(key);
    if (e && e.exp <= this.clock.t) this.data.delete(key);
    return this.data.get(key);
  }
  async get(key: string) {
    return this.live(key)?.v ?? null;
  }
  async setEx(key: string, v: string, ttl: number) {
    this.data.set(key, { v, exp: this.clock.t + ttl * 1000 });
  }
  async setNxEx(key: string, v: string, ttl: number) {
    if (this.live(key)) return false;
    await this.setEx(key, v, ttl);
    return true;
  }
  async incrEx(key: string, ttl: number) {
    const e = this.live(key);
    const n = Number(e?.v ?? "0") + 1;
    this.data.set(key, { v: String(n), exp: e?.exp ?? this.clock.t + ttl * 1000 });
    return n;
  }
  async del(key: string) {
    this.data.delete(key);
  }
}

function stack(hops: number, start = "2026-12-15T09:00:00Z") {
  const clock = { t: Date.parse(start) };
  const kv = new ClockKv(clock);
  const jobs: TlsCheckJob[] = [];
  const logs: string[] = [];
  let n = 0;
  const deps: TlsCheckDeps = {
    store: new TlsCheckStore(kv),
    limiter: new RateLimiter(kv, () => new Date(clock.t)),
    // queue depth = jobs enqueued and not yet drained by the test
    queue: { depth: async () => jobs.length, enqueue: async (j) => void jobs.push(j) },
    hmacKey: "k".repeat(64),
    trustedProxyHops: hops,
    appOrigin: ORIGIN,
    now: () => new Date(clock.t),
    newId: () => `3f1c2b8e-4a5d-4e6f-8a9b-${String(++n).padStart(12, "0")}`,
    log: (e, f) => logs.push(JSON.stringify({ e, ...f })),
    warn: () => {},
  };
  return { deps, jobs, clock, logs };
}

function post(body: unknown, xff?: string) {
  const headers: Record<string, string> = { origin: ORIGIN, "content-type": "application/json" };
  if (xff !== undefined) headers["x-forwarded-for"] = xff;
  return new Request(`${ORIGIN}/api/v1/tls-check`, { method: "POST", headers, body: JSON.stringify(body) });
}

describe("RT2-W1 per-client identity is the /64: one routed /48 (free tunnel-broker allocation) is 65 536 clients", () => {
  it("one /48 must not get far more than one client's budget per minute", async () => {
    const { deps, jobs } = stack(1);
    let accepted = 0;
    // 600 requests in the same minute, all from 2001:db8:abcd::/48, one per /64, distinct wildcard names.
    for (let i = 0; i < 600; i++) {
      const ip = `2001:db8:abcd:${i.toString(16)}::1`;
      const res = await handleCreate(post({ host: `n${i}.wildcard-attacker.eu` }, ip), deps);
      if (res.status === 202) accepted++;
    }
    console.log(`RT2-W1: accepted ${accepted}/600 from one /48 in one minute; jobs=${jobs.length}; MAX_QUEUE_DEPTH=${MAX_QUEUE_DEPTH}`);
    // After the attack an unrelated visitor is turned away with 503 busy.
    const victim = await handleCreate(post({ host: "victim-company.eu" }, "192.0.2.10"), deps);
    console.log(`RT2-W1: unrelated visitor -> ${victim.status} ${JSON.stringify(await victim.json())}`);
    expect(victim.status, "legitimate visitor after a single /48 filled the queue").toBe(202);
    expect(accepted, "checks accepted from ONE /48 in one minute (one client budget = 10)").toBeLessThanOrEqual(30);
  });
});

describe("RT2-W2 unidentified global ceiling: one client exhausts it with junk and DoSes every unidentified visitor", () => {
  it("TRUSTED_PROXY_HOPS=0 + QR_ALLOW_NO_PROXY=1: 120 invalid requests in a minute lock every visitor out", async () => {
    const { deps, jobs } = stack(0);
    for (let i = 0; i < LIMITS.unidentifiedPerMinute; i++) await handleCreate(post({ host: "localhost" }), deps);
    const victim = await handleCreate(post({ host: "victim-company.eu" }), deps);
    console.log(`RT2-W2a: jobs created by attacker=${jobs.length}; visitor -> ${victim.status} ${JSON.stringify(await victim.json())}`);
    expect(victim.status, "visitor locked out by someone else's junk requests").toBe(202);
  });

  it("5000 junk requests spread over the day lock every visitor out until UTC midnight", async () => {
    const { deps, clock } = stack(0, "2026-12-15T00:00:30Z");
    for (let i = 0; i < LIMITS.unidentifiedPerDay; i++) {
      if (i % 100 === 0) clock.t += 60_000; // 100/min, under the per-minute ceiling
      await handleCreate(post({ host: "localhost" }), deps);
    }
    clock.t = Date.parse("2026-12-15T09:00:00Z");
    const victim = await handleCreate(post({ host: "victim-company.eu" }), deps);
    const body = await victim.json();
    console.log(`RT2-W2b: after 5000 junk requests (00:00-00:51 UTC) visitor at 09:00 -> ${victim.status} ${JSON.stringify(body)}`);
    expect(victim.status, "visitor locked out for the rest of the UTC day").toBe(202);
  });

  it("TRUSTED_PROXY_HOPS=1 behind a proxy that appends ip:port (e.g. Azure Application Gateway) makes everyone unidentified", async () => {
    expect(clientIp(new Headers({ "x-forwarded-for": "198.51.100.7:51234" }), 1)).toBeNull();
    expect(clientIp(new Headers({ "x-forwarded-for": "[2001:db8::7]:51234" }), 1)).toBeNull();
    const { deps } = stack(1);
    for (let i = 0; i < LIMITS.unidentifiedPerMinute; i++) {
      await handleCreate(post({ host: "localhost" }, `198.51.100.66:${40000 + i}`), deps);
    }
    const victim = await handleCreate(post({ host: "victim-company.eu" }, "192.0.2.10:40001"), deps);
    console.log(`RT2-W2c: hops=1, ip:port XFF; visitor -> ${victim.status}`);
    expect(victim.status).toBe(202);
  });
});

describe("RT2-W3 X-Forwarded-For with TRUSTED_PROXY_HOPS (controls)", () => {
  it("hops=2: client-prepended entries never change the identity", () => {
    const real = "203.0.113.50";
    const base = clientIp(new Headers({ "x-forwarded-for": `${real}, 10.0.0.2` }), 2);
    for (const spoof of ["1.1.1.1", "1.1.1.1, 2.2.2.2", "garbage", "::1, , ,", "unknown"]) {
      expect(clientIp(new Headers({ "x-forwarded-for": `${spoof}, ${real}, 10.0.0.2` }), 2)).toBe(base);
    }
  });
  it("two X-Forwarded-For header lines are joined, the proxy's entry still wins", () => {
    const h = new Headers();
    h.append("x-forwarded-for", "6.6.6.6");
    h.append("x-forwarded-for", "203.0.113.50");
    expect(clientIp(h, 1)).toBe("203.0.113.50");
  });
  it("IPv4-mapped/hex/expanded forms of one IPv4 share one key; SIIT/compatible forms cannot mint fresh keys", () => {
    const s = "s".repeat(64);
    const now = new Date("2026-12-15T09:00:00Z");
    const k = clientKey("203.0.113.9", s, now);
    for (const f of ["::ffff:203.0.113.9", "::FFFF:cb00:7109", "0:0:0:0:0:ffff:203.0.113.9", "0::ffff:203.0.113.9"]) {
      expect(clientKey(f, s, now)).toBe(k);
    }
    const siit = new Set(["::ffff:0:1.2.3.4", "::ffff:0:5.6.7.8", "::1.2.3.4", "::9.9.9.9"].map((f) => clientIdentity(f)));
    expect(siit.size).toBe(1);
  });
});

describe("RT2-W4 host-cap claim race: lock a victim domain for other visitors", () => {
  it("an attacker hammering one host for 3 hours (plus bursts of 25 parallel at every dedupe expiry) never gets a visitor a 429", async () => {
    const { deps, jobs, clock } = stack(1, "2026-12-15T09:02:17Z");
    let visitor429 = 0;
    let attackerReqs = 0;
    for (let sec = 0; sec < 3 * 3600; sec += 15) {
      clock.t += 15_000;
      jobs.length = 0; // the consumer drains instantly
      const burst = await Promise.all(
        Array.from({ length: 25 }, (_, i) =>
          handleCreate(post({ host: "Victim-Company.EU." }, `198.51.100.${(attackerReqs + i) % 250}`), deps),
        ),
      );
      attackerReqs += burst.length;
      if (sec % 60 === 0) {
        const v = await handleCreate(post({ host: "victim-company.eu" }, `203.0.113.${(sec / 60) % 250}`), deps);
        if (v.status === 429) visitor429++;
      }
    }
    console.log(`RT2-W4: attacker requests=${attackerReqs}; visitor 429s=${visitor429}`);
    expect(visitor429).toBe(0);
  });
});
