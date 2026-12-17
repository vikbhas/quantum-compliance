import { describe, expect, it } from "vitest";
import type { TlsCheckJob } from "@quantumready/shared";
import { handleCreate, handleGet, type TlsCheckDeps } from "./handlers";
import { RateLimiter } from "./rate-limit";
import { TlsCheckStore } from "./store";
import { throttled } from "./log";
import { LIMITS } from "./rate-limit";
import { MemoryKv } from "./testing";

const ORIGIN = "http://127.0.0.1:3100";
const NOW = new Date("2026-12-14T12:00:10Z");

function setup(opts: { depth?: number; enqueueFails?: boolean; hops?: number } = {}) {
  const kv = new MemoryKv();
  const jobs: TlsCheckJob[] = [];
  const logs: string[] = [];
  let n = 0;
  const deps: TlsCheckDeps = {
    store: new TlsCheckStore(kv),
    limiter: new RateLimiter(kv, () => NOW),
    queue: {
      depth: async () => opts.depth ?? 0,
      enqueue: async (job) => {
        if (opts.enqueueFails) throw new Error("queue down");
        jobs.push(job);
      },
    },
    hmacKey: "h".repeat(64),
    trustedProxyHops: opts.hops ?? 1,
    appOrigin: ORIGIN,
    now: () => NOW,
    newId: () => `3f1c2b8e-4a5d-4e6f-8a9b-${String(++n).padStart(12, "0")}`,
    log: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
    warn: throttled((event, fields) => logs.push(JSON.stringify({ event, ...fields })), 60_000, () => NOW.getTime()),
  };
  return { kv, jobs, logs, deps };
}

function req(body: unknown, headers: Record<string, string> = {}) {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  return new Request(`${ORIGIN}/api/v1/tls-check`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": "203.0.113.9", ...headers },
    body: raw,
  });
}

async function json(res: Response) {
  return (await res.json()) as Record<string, unknown>;
}

describe("POST /api/v1/tls-check", () => {
  it("202: validates, stores a queued result and enqueues one job with the normalised host", async () => {
    const { deps, jobs, kv } = setup();
    const res = await handleCreate(req({ host: " Example.COM. " }), deps);
    expect(res.status).toBe(202);
    const body = await json(res);
    expect(body).toEqual({ checkId: "3f1c2b8e-4a5d-4e6f-8a9b-000000000001", status: "queued" });
    expect(jobs).toEqual([{ checkId: body.checkId, host: "example.com" }]);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const stored = await deps.store.getResult(body.checkId as string);
    expect(stored).toMatchObject({ status: "queued", target: "example.com", kind: "tls-public", startedAt: NOW.toISOString() });
    expect(kv.ttls.get(`tlscheck:result:${body.checkId}`)).toBe(86_400);
  });

  it.each([
    ["missing", {}],
    ["cross-site", { origin: "https://evil.example" }],
    ["null", { origin: "null" }],
    ["scheme mismatch", { origin: "https://127.0.0.1:3100" }],
    ["port mismatch", { origin: "http://127.0.0.1:3101" }],
  ])("403 for %s Origin, nothing enqueued", async (_n, headers) => {
    const { deps, jobs } = setup();
    const r = req({ host: "example.com" }, headers);
    if (!("origin" in headers)) r.headers.delete("origin");
    const res = await handleCreate(r, deps);
    expect(res.status).toBe(403);
    expect(await json(res)).toEqual({ error: "forbidden_origin" });
    expect(jobs).toEqual([]);
  });

  it.each(["localhost", "127.0.0.1", "169.254.169.254", "[::1]", "example.internal", "0x7f.1", "a@b", "x.local"])(
    "400 for SSRF-ish host %s, no job and no dedupe key",
    async (host) => {
      const { deps, jobs, kv } = setup();
      const res = await handleCreate(req({ host }), deps);
      expect(res.status).toBe(400);
      expect(await json(res)).toEqual({ error: "invalid_host" });
      expect(jobs).toEqual([]);
      expect([...kv.data.keys()].filter((k) => k.startsWith("tlscheck:host:") || k.startsWith("tlscheck:result:"))).toEqual([]);
    },
  );

  it.each([
    ["not json", "{", {}],
    ["extra field", { host: "example.com", port: 22 }, {}],
    ["array", [], {}],
    ["wrong content type", { host: "example.com" }, { "content-type": "text/plain" }],
    ["form", "host=example.com", { "content-type": "application/x-www-form-urlencoded" }],
    ["declared too large", { host: "example.com" }, { "content-length": "5000" }],
  ])("400 for %s", async (_n, body, headers) => {
    const { deps, jobs } = setup();
    const res = await handleCreate(req(body, headers as Record<string, string>), deps);
    expect(res.status).toBe(400);
    expect(jobs).toEqual([]);
  });

  it("400 for an oversized streamed body without Content-Length", async () => {
    const { deps, jobs } = setup();
    const big = JSON.stringify({ host: "a".repeat(5000) });
    const stream = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(big));
        c.close();
      },
    });
    const r = new Request(`${ORIGIN}/api/v1/tls-check`, {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      body: stream,
      duplex: "half",
    } as RequestInit);
    const res = await handleCreate(r, deps);
    expect(res.status).toBe(400);
    expect(jobs).toEqual([]);
  });

  it("429 on the 11th request in a minute from one client (invalid requests count too)", async () => {
    const { deps } = setup();
    for (let i = 0; i < 10; i++) expect((await handleCreate(req({ host: "localhost" }), deps)).status).toBe(400);
    const res = await handleCreate(req({ host: "example.com" }), deps);
    expect(res.status).toBe(429);
    expect(await json(res)).toEqual({ error: "rate_limited", retryAfterSeconds: 50 });
    expect(res.headers.get("retry-after")).toBe("50");
    // Another client is unaffected.
    expect((await handleCreate(req({ host: "example.com" }, { "x-forwarded-for": "198.51.100.7" }), deps)).status).toBe(202);
  });

  it("dedupe: the same host within 5 minutes returns the same checkId and enqueues once", async () => {
    const { deps, jobs } = setup();
    const a = await json(await handleCreate(req({ host: "example.com" }), deps));
    const b = await json(await handleCreate(req({ host: "EXAMPLE.com" }, { "x-forwarded-for": "198.51.100.7" }), deps));
    expect(b.checkId).toBe(a.checkId);
    expect(jobs).toHaveLength(1);
  });

  it("429 when a target host was checked 12 times this hour by anyone", async () => {
    const { deps, kv } = setup();
    for (let i = 0; i < 12; i++) {
      const res = await handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": `198.51.100.${i + 1}` }), deps);
      expect(res.status).toBe(202);
      await kv.del("tlscheck:host:victim.example.com"); // simulate dedupe expiry
    }
    const res = await handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": "198.51.100.99" }), deps);
    expect(res.status).toBe(429);
  });

  it("503 when the queue is at capacity, and no dedupe claim is left behind", async () => {
    const { deps, jobs, kv } = setup({ depth: 500 });
    const res = await handleCreate(req({ host: "example.com" }), deps);
    expect(res.status).toBe(503);
    expect(await json(res)).toEqual({ error: "busy" });
    expect(jobs).toEqual([]);
    expect(kv.data.has("tlscheck:host:example.com")).toBe(false);
  });

  it("503 when enqueue fails; claim and queued result are removed", async () => {
    const { deps, kv } = setup({ enqueueFails: true });
    const res = await handleCreate(req({ host: "example.com" }), deps);
    expect(res.status).toBe(503);
    expect([...kv.data.keys()].filter((k) => !k.startsWith("tlscheck:rl:"))).toEqual([]);
  });

  it("503 (not 500, no stack) when Redis is down", async () => {
    const { deps, kv } = setup();
    kv.failing = true;
    const res = await handleCreate(req({ host: "example.com" }), deps);
    expect(res.status).toBe(503);
    expect(await json(res)).toEqual({ error: "busy" });
  });

  it("logs checkId, host and outcome but never the client IP (I3)", async () => {
    const { deps, logs } = setup();
    await handleCreate(req({ host: "example.com" }), deps);
    await handleCreate(req({ host: "localhost" }), deps);
    const all = logs.join("\n");
    expect(all).toContain("example.com");
    expect(all).toContain("queued");
    expect(all).not.toContain("203.0.113.9");
  });
});

describe("round 2 regressions", () => {
  const at = (deps: TlsCheckDeps, d: Date) => {
    deps.now = () => d;
    (deps.limiter as unknown as { now: () => Date }).now = () => d;
  };

  // SEC-tls-checker-1 / RED-tls-checker-1 (RT-12)
  it("SEC-tls-checker-1 (RT-12): 50 junk requests from unidentified clients do not lock out a visitor", async () => {
    const { deps } = setup({ hops: 0 });
    for (let i = 0; i < 50; i++) {
      at(deps, new Date(NOW.getTime() + i * 61_000));
      expect((await handleCreate(req({ host: "localhost" }), deps)).status).toBe(400);
    }
    at(deps, new Date(NOW.getTime() + 60 * 61_000));
    expect((await handleCreate(req({ host: "example.com" }), deps)).status).toBe(202);
  });

  it("SEC-tls-checker-1: unidentified clients share a separate global ceiling, then 429 (logged)", async () => {
    const { deps, logs } = setup({ hops: 0 });
    for (let i = 0; i < LIMITS.unidentifiedPerMinute; i++) {
      expect((await handleCreate(req({ host: "localhost" }), deps)).status).toBe(400);
    }
    const res = await handleCreate(req({ host: "example.com" }), deps);
    expect(res.status).toBe(429);
    expect(logs.at(-1)).toContain('"outcome":"unidentified_rate_limited"');
    expect(logs.at(-1)).toContain('"client":"unidentified"');
  });

  it("SEC-tls-checker-1: warns (rate-limited) when proxies are trusted but no IP can be derived", async () => {
    const { deps, logs } = setup({ hops: 1 });
    for (let i = 0; i < 5; i++) {
      const r = req({ host: "example.com" });
      r.headers.delete("x-forwarded-for");
      await handleCreate(r, deps);
    }
    expect(logs.filter((l) => l.includes("tls_check_client_ip_missing"))).toHaveLength(1);
    // No warning when no proxy is trusted on purpose.
    const quiet = setup({ hops: 0 });
    await handleCreate(req({ host: "example.com" }), quiet.deps);
    expect(quiet.logs.filter((l) => l.includes("tls_check_client_ip_missing"))).toHaveLength(0);
  });

  // SEC-tls-checker-2 (+TE-5, RED-2): RT-13
  it("SEC-tls-checker-2 (RT-13): one IPv6 /64 gets at most the per-client budget", async () => {
    const { deps, jobs } = setup();
    let accepted = 0;
    for (let i = 1; i <= 60; i++) {
      const res = await handleCreate(req({ host: `h${i}.attacker-wildcard.eu` }, { "x-forwarded-for": `2001:4860:abcd:1234::${i.toString(16)}` }), deps);
      if (res.status === 202) accepted++;
    }
    expect(accepted).toBe(LIMITS.clientPerMinute);
    expect(jobs).toHaveLength(accepted);
    // A mapped IPv4 address is the same client as the plain IPv4 address.
    const v4 = setup();
    for (let i = 0; i < 10; i++) await handleCreate(req({ host: `m${i}.example.com` }, { "x-forwarded-for": "::ffff:198.51.100.7" }), v4.deps);
    expect((await handleCreate(req({ host: "x.example.com" }, { "x-forwarded-for": "198.51.100.7" }), v4.deps)).status).toBe(429);
  });

  // DA-tls-checker-6
  it("DA-tls-checker-6: 13 concurrent requests for one host give 1 job and do not lock the host", async () => {
    const { deps, jobs, kv } = setup();
    const results = await Promise.all(
      Array.from({ length: 13 }, (_, i) => handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": `198.51.100.${i + 1}` }), deps)),
    );
    expect(results.map((r) => r.status)).toEqual(Array(13).fill(202));
    expect(new Set(await Promise.all(results.map(async (r) => (await json(r)).checkId))).size).toBe(1);
    expect(jobs).toHaveLength(1);
    const hourBucket = Math.floor(NOW.getTime() / 3_600_000);
    expect(kv.data.get(`tlscheck:rl:h:victim.example.com:${hourBucket}`)).toBe("1");
    await kv.del("tlscheck:host:victim.example.com"); // dedupe expires
    const later = await handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": "198.51.100.200" }), deps);
    expect(later.status).toBe(202);
    expect(jobs).toHaveLength(2);
  });

  it("DA-tls-checker-6: the 13th job in an hour is refused and its dedupe claim released", async () => {
    const { deps, kv, jobs } = setup();
    for (let i = 0; i < 12; i++) {
      expect((await handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": `198.51.100.${i + 1}` }), deps)).status).toBe(202);
      await kv.del("tlscheck:host:victim.example.com");
    }
    const res = await handleCreate(req({ host: "victim.example.com" }, { "x-forwarded-for": "198.51.100.99" }), deps);
    expect(res.status).toBe(429);
    expect(kv.data.has("tlscheck:host:victim.example.com")).toBe(false);
    expect(jobs).toHaveLength(12);
  });

  // SEC-tls-checker-6: threat-model control R1
  it("SEC-tls-checker-6: the client 429 is logged with a truncated client key", async () => {
    const { deps, logs } = setup();
    for (let i = 0; i < 10; i++) await handleCreate(req({ host: "localhost" }), deps);
    expect((await handleCreate(req({ host: "example.com" }), deps)).status).toBe(429);
    const last = JSON.parse(logs.at(-1) as string) as Record<string, string>;
    expect(last).toMatchObject({ event: "tls_check_rejected", outcome: "client_rate_limited" });
    expect(last.client).toMatch(/^[0-9a-f]{16}$/);
  });

  it("SEC-tls-checker-6: queued, deduped and rejected events carry the same truncated key and never a raw IP", async () => {
    const { deps, logs } = setup();
    const v6 = "2001:4860:abcd:1234::77";
    await handleCreate(req({ host: "example.com" }, { "x-forwarded-for": v6 }), deps);
    await handleCreate(req({ host: "example.com" }, { "x-forwarded-for": v6 }), deps);
    await handleCreate(req({ host: "localhost" }, { "x-forwarded-for": v6 }), deps);
    const events = logs.map((l) => JSON.parse(l) as Record<string, string>);
    expect(events.map((e) => e.event)).toEqual(["tls_check_queued", "tls_check_deduped", "tls_check_rejected"]);
    const keys = new Set(events.map((e) => e.client));
    expect(keys.size).toBe(1);
    expect([...keys][0]).toMatch(/^[0-9a-f]{16}$/);
    const all = logs.join("\n");
    for (const bad of [v6, "2001:4860", "abcd:1234", "203.0.113.9"]) expect(all).not.toContain(bad);
  });
});

describe("round 3 regressions", () => {
  it("SEC-tls-checker-17: port-suffixed X-Forwarded-For (hops=1): 11 requests from one client give one 429", async () => {
    const { deps, logs } = setup({ hops: 1 });
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      const xff = i % 2 === 0 ? `198.51.100.7:${51000 + i}` : "198.51.100.7";
      statuses.push((await handleCreate(req({ host: `h${i}.example.com` }, { "x-forwarded-for": xff }), deps)).status);
    }
    expect(statuses.slice(0, 10)).toEqual(Array(10).fill(202));
    expect(statuses[10]).toBe(429);
    // A different client (bracketed IPv6 with port) is unaffected.
    expect((await handleCreate(req({ host: "other.example.com" }, { "x-forwarded-for": "[2001:db8::7]:443" }), deps)).status).toBe(202);
    // The client was identified: no "unidentified client" warning was logged.
    expect(logs.join("\n")).not.toMatch(/no_client_ip|unidentified/);
  });
});

describe("GET /api/v1/tls-check/{checkId}", () => {
  it("404 for a non-uuid or unknown id", async () => {
    const { deps } = setup();
    for (const id of ["x", "../../etc", "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b"]) {
      const res = await handleGet(id, deps);
      expect(res.status).toBe(404);
      expect(await json(res)).toEqual({ error: "not_found" });
      expect(res.headers.get("x-robots-tag")).toBe("noindex");
    }
  });

  it("200 with the stored result, noindex and no-store", async () => {
    const { deps } = setup();
    const { checkId } = await json(await handleCreate(req({ host: "example.com" }), deps));
    const res = await handleGet(checkId as string, deps);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-robots-tag")).toBe("noindex");
    expect(await json(res)).toMatchObject({ scanId: checkId, status: "queued" });
  });

  it("503 when Redis is down", async () => {
    const { deps, kv } = setup();
    kv.failing = true;
    expect((await handleGet("3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", deps)).status).toBe(503);
  });
});
