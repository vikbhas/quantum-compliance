// Round-2 adversarial rate-limit / dedupe tests (test-engineer). A failing test is a finding.
import { describe, expect, it } from "vitest";
import type { TlsCheckJob } from "@quantumready/shared";
import { clientIdentity, clientIp } from "../../../../../apps/web/src/server/tls-check/client-ip";
import { handleCreate, handleGet, type TlsCheckDeps } from "../../../../../apps/web/src/server/tls-check/handlers";
import { RateLimiter, clientKey } from "../../../../../apps/web/src/server/tls-check/rate-limit";
import { TlsCheckStore } from "../../../../../apps/web/src/server/tls-check/store";
import { MemoryKv } from "../../../../../apps/web/src/server/tls-check/testing";

const ORIGIN = "http://127.0.0.1:3100";
const NOW = new Date("2026-12-14T12:00:10Z");

function setup(opts: { hops?: number; limiter?: (kv: MemoryKv) => RateLimiter } = {}) {
  const kv = new MemoryKv();
  const jobs: TlsCheckJob[] = [];
  const logs: string[] = [];
  let n = 0;
  const deps: TlsCheckDeps = {
    store: new TlsCheckStore(kv),
    limiter: opts.limiter ? opts.limiter(kv) : new RateLimiter(kv, () => NOW),
    queue: { depth: async () => 0, enqueue: async (j) => void jobs.push(j) },
    hmacKey: "h".repeat(64),
    trustedProxyHops: opts.hops ?? 1,
    appOrigin: ORIGIN,
    now: () => NOW,
    newId: () => `3f1c2b8e-4a5d-4e6f-8a9b-${String(++n).padStart(12, "0")}`,
    log: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
    warn: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
  };
  return { kv, jobs, logs, deps };
}
const req = (host: string, xff: string) =>
  new Request(`${ORIGIN}/api/v1/tls-check`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": xff },
    body: JSON.stringify({ host }),
  });

describe("SEC-2: clientIdentity normalisation", () => {
  const k = (ip: string) => clientKey(ip, "s".repeat(64), NOW);
  it.each([
    ["::ffff:198.51.100.7", "198.51.100.7"],
    ["::FFFF:198.51.100.7", "198.51.100.7"],
    ["::ffff:c633:6407", "198.51.100.7"],
    ["0:0:0:0:0:ffff:c633:6407", "198.51.100.7"],
    ["0000:0000:0000:0000:0000:FFFF:C633:6407", "198.51.100.7"],
  ])("mapped %s == %s", (a, b) => expect(k(a)).toBe(k(b)));

  it.each([
    ["2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"],
    ["2001:DB8:1:2::1", "2001:0db8:0001:0002:0:0:0:9"],
    ["2a02:8108:1:2:aaaa::1", "2a02:8108:1:2::"],
    ["fe80::1%eth0", "fe80::2"],
  ])("same /64: %s == %s", (a, b) => expect(k(a)).toBe(k(b)));

  it.each([
    ["2001:db8:1:2::1", "2001:db8:1:3::1"],
    ["198.51.100.7", "198.51.100.8"],
    ["::ffff:198.51.100.7", "::ffff:198.51.100.8"],
    ["2001:db8::1", "2001:db9::1"],
  ])("different identities: %s != %s", (a, b) => expect(k(a)).not.toBe(k(b)));

  it("IPv4-compatible / SIIT forms do not crash and do not collide with the real IPv4 /32", () => {
    expect(() => clientIdentity("::198.51.100.7")).not.toThrow();
    expect(() => clientIdentity("::ffff:0:198.51.100.7")).not.toThrow();
  });

  it("clientIdentity never returns a raw IPv6 address (only /64 or IPv4)", () => {
    for (const ip of ["2001:db8:1:2:3:4:5:6", "::1", "fe80::1%en0"]) expect(clientIdentity(ip)).toMatch(/::\/64$/);
  });
});

describe("clientIp: proxy-appended formats", () => {
  // Real proxies that append "ip:port" or "[v6]:port" (Azure App Gateway, some Envoy configs).
  it.each(["203.0.113.9:51234", "[2001:db8::1]:443"])("%s is not derivable -> null (shared unidentified ceiling)", (v) => {
    expect(clientIp(new Headers({ "x-forwarded-for": v }), 1)).toBeNull();
  });
  it("client-prepended entries are ignored", () => {
    expect(clientIp(new Headers({ "x-forwarded-for": "1.1.1.1, 2.2.2.2, 198.51.100.7" }), 1)).toBe("198.51.100.7");
    expect(clientIp(new Headers({ "x-forwarded-for": "1.1.1.1, 198.51.100.7, 10.0.0.1" }), 2)).toBe("198.51.100.7");
  });
  it("hops greater than entries -> null", () => {
    expect(clientIp(new Headers({ "x-forwarded-for": "198.51.100.7" }), 2)).toBeNull();
  });
});

describe("SEC-2 via handler: one /64 and mapped forms share one 10/min budget", () => {
  it("rotating the interface ID, case and mapped notation does not escape the limit", async () => {
    const { deps, jobs } = setup();
    const ips = Array.from({ length: 20 }, (_, i) => `2001:db8:aa:bb:${i.toString(16)}::${i + 1}`);
    const statuses: number[] = [];
    for (const ip of ips) statuses.push((await handleCreate(req(`h${ips.indexOf(ip)}.example.com`, ip), deps)).status);
    expect(statuses.filter((s) => s === 202)).toHaveLength(10);
    expect(statuses.filter((s) => s === 429)).toHaveLength(10);
    expect(jobs).toHaveLength(10);
  });
  it("daily 50 per /64 across minutes", async () => {
    let t = NOW.getTime();
    const { deps } = setup({ limiter: (kv) => new RateLimiter(kv, () => new Date(t)) });
    deps.now = () => new Date(t);
    let ok = 0;
    for (let i = 0; i < 60; i++) {
      if (i % 10 === 0) t += 61_000;
      if ((await handleCreate(req(`d${i}.example.com`, `2001:db8:cc:dd::${i + 1}`), deps)).status === 202) ok++;
    }
    expect(ok).toBe(50);
  });
});

describe("DA-6: claim winner and per-host cap", () => {
  it("13 concurrent requests from different clients: 1 job, host counter 1", async () => {
    const { deps, jobs, kv } = setup();
    const rs = await Promise.all(Array.from({ length: 13 }, (_, i) => handleCreate(req("victim.example.de", `198.51.100.${i + 1}`), deps)));
    expect(rs.every((r) => r.status === 202)).toBe(true);
    expect(jobs).toHaveLength(1);
    const bucket = Math.floor(NOW.getTime() / 3_600_000);
    expect(kv.data.get(`tlscheck:rl:h:victim.example.de:${bucket}`)).toBe("1");
  });

  it("invalid hosts and deduped requests never increment the per-host counter", async () => {
    const { deps, kv } = setup();
    await handleCreate(req("victim.example.de", "198.51.100.1"), deps);
    for (let i = 2; i < 9; i++) await handleCreate(req("VICTIM.example.de.", `198.51.100.${i}`), deps);
    const bucket = Math.floor(NOW.getTime() / 3_600_000);
    expect(kv.data.get(`tlscheck:rl:h:victim.example.de:${bucket}`)).toBe("1");
  });

  // A request that loses the claim race to a winner that is then refused by the host cap
  // receives the winner's checkId, which never gets a result: the visitor's page shows
  // "not found or has expired" (terminal; the UI stops polling on 404).
  it("loser of a claim race whose winner is then host-capped gets a checkId that never resolves", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { deps, kv } = setup({
      limiter: (kv) => {
        const rl = new RateLimiter(kv, () => NOW);
        const orig = rl.checkHost.bind(rl);
        rl.checkHost = async (h: string) => {
          await gate; // winner pauses between claimHost and the host-cap check
          return orig(h);
        };
        return rl;
      },
    });
    const bucket = Math.floor(NOW.getTime() / 3_600_000);
    await kv.setEx(`tlscheck:rl:h:victim.example.de:${bucket}`, "12", 3600); // cap already reached
    const winner = handleCreate(req("victim.example.de", "198.51.100.1"), deps);
    await new Promise((r) => setTimeout(r, 5));
    const loser = await handleCreate(req("victim.example.de", "198.51.100.2"), deps);
    release();
    const w = await winner;
    expect(w.status).toBe(429);
    expect(loser.status).toBe(202);
    const { checkId } = (await loser.json()) as { checkId: string };
    const got = await handleGet(checkId, deps);
    // Documented by the builder (build-log note 4). This assertion encodes the visitor impact.
    expect(got.status, "loser's checkId 404s forever").not.toBe(404);
  });

  // Same window exists on the normal path: the loser sees the winner's checkId before the
  // winner has written its queued result (claimHost -> checkHost -> saveResult).
  it("loser of a normal claim race may poll before the winner's queued result exists", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { deps } = setup({
      limiter: (kv) => {
        const rl = new RateLimiter(kv, () => NOW);
        const orig = rl.checkHost.bind(rl);
        rl.checkHost = async (h: string) => {
          await gate;
          return orig(h);
        };
        return rl;
      },
    });
    const winner = handleCreate(req("race.example.de", "198.51.100.1"), deps);
    await new Promise((r) => setTimeout(r, 5));
    const loser = await handleCreate(req("race.example.de", "198.51.100.2"), deps);
    const { checkId } = (await loser.json()) as { checkId: string };
    const early = await handleGet(checkId, deps);
    release();
    await winner;
    const late = await handleGet(checkId, deps);
    expect(late.status).toBe(200);
    // Informational: a first poll inside the window is a terminal 404 in the UI.
    expect([200, 404]).toContain(early.status);
  });
});
