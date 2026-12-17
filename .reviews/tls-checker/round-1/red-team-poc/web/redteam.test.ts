/**
 * Red-team PoC, tls-checker round 1. NOT part of the application suite.
 * Run: ./run-web-poc.sh  (vitest with the app's alias, imports application code read-only)
 * Convention: each test asserts the SECURE behaviour; a failing test = the attack worked.
 */
import { describe, expect, it } from "vitest";
import { normalizeHost, type TlsCheckJob } from "@quantumready/shared";
import { handleCreate, handleGet, type TlsCheckDeps } from "@/server/tls-check/handlers";
import { clientKey, RateLimiter } from "@/server/tls-check/rate-limit";
import { clientIp } from "@/server/tls-check/client-ip";
import { TlsCheckStore } from "@/server/tls-check/store";
import { MemoryKv } from "@/server/tls-check/testing";

const ORIGIN = "https://quantumready.example.eu";
const NOW = new Date("2026-12-14T12:00:10Z");

function stack(trustedProxyHops: number) {
  const kv = new MemoryKv();
  const jobs: TlsCheckJob[] = [];
  let n = 0;
  const deps: TlsCheckDeps = {
    store: new TlsCheckStore(kv),
    limiter: new RateLimiter(kv, () => NOW),
    queue: { depth: async () => jobs.length, enqueue: async (j) => void jobs.push(j) },
    hmacKey: "k".repeat(64),
    trustedProxyHops,
    appOrigin: ORIGIN,
    now: () => NOW,
    newId: () => `3f1c2b8e-4a5d-4e6f-8a9b-${String(++n).padStart(12, "0")}`,
    log: () => {},
  };
  return { deps, jobs, kv };
}

function post(host: string, xff?: string) {
  const headers: Record<string, string> = { origin: ORIGIN, "content-type": "application/json" };
  if (xff) headers["x-forwarded-for"] = xff;
  return new Request(`${ORIGIN}/api/v1/tls-check`, { method: "POST", headers, body: JSON.stringify({ host }) });
}

describe("RT-12 default TRUSTED_PROXY_HOPS=0: one client locks every user out", () => {
  it("50 junk requests from an attacker must not block a different visitor", async () => {
    const { deps } = stack(0); // the production default (env.ts: .default(0))
    // Attacker sends invalid hosts: no job is ever enqueued, yet every request is counted.
    for (let i = 0; i < 50; i++) {
      // 10/min bucket: spread over the day by faking the clock minute
      const minute = new Date(NOW.getTime() + i * 61_000);
      deps.now = () => minute;
      (deps.limiter as unknown as { now: () => Date }).now = () => minute;
      await handleCreate(post("localhost", "198.51.100.66"), deps);
    }
    const later = new Date(NOW.getTime() + 60 * 61_000);
    deps.now = () => later;
    (deps.limiter as unknown as { now: () => Date }).now = () => later;
    const victim = await handleCreate(post("victim-company.eu", "192.0.2.10"), deps);
    expect(victim.status, "victim visitor was rate limited by someone else's requests").toBe(202);
  });

  it("10 requests in one minute lock out everyone for that minute", async () => {
    const { deps } = stack(0);
    for (let i = 0; i < 10; i++) await handleCreate(post("localhost"), deps);
    const victim = await handleCreate(post("victim-company.eu"), deps);
    expect(victim.status).toBe(202);
  });
});

describe("RT-13 per-client limit keyed on the full IPv6 address", () => {
  it("one /64 must not get more than the per-client budget", async () => {
    const { deps, jobs } = stack(1);
    let accepted = 0;
    for (let i = 1; i <= 60; i++) {
      const ip = `2001:4860:abcd:1234::${i.toString(16)}`; // same /64, one host
      const res = await handleCreate(post(`h${i}.attacker-wildcard.eu`, ip), deps);
      if (res.status === 202) accepted++;
    }
    expect(jobs.length).toBe(accepted);
    expect(accepted, "checks accepted from a single /64 within one minute").toBeLessThanOrEqual(10);
  });

  it("clientKey differs for addresses in the same /64 (root cause)", () => {
    const a = clientKey(clientIp(new Headers({ "x-forwarded-for": "2001:db8:1:2::1" }), 1), "k".repeat(64), NOW);
    const b = clientKey(clientIp(new Headers({ "x-forwarded-for": "2001:db8:1:2::2" }), 1), "k".repeat(64), NOW);
    expect(a).toBe(b);
  });
});

describe("RT-14 per-target cap is per hostname, not per target", () => {
  it("one victim server must not receive more than 12 checks/hour via distinct names", async () => {
    const { deps, jobs } = stack(1);
    // 40 attackers (distinct IPs), each names a different subdomain of a wildcard pointing at one IP.
    for (let i = 1; i <= 40; i++) await handleCreate(post(`n${i}.wildcard-to-victim.eu`, `198.51.100.${i}`), deps);
    expect(jobs.length, "handshakes queued against one target in an hour").toBeLessThanOrEqual(12);
  });
});

describe("RT-15 dedupe hands one visitor's checkId to anyone who names the same host", () => {
  it("a second client must not receive the first client's capability", async () => {
    const { deps } = stack(1);
    const a = (await (await handleCreate(post("jane-doe.de", "192.0.2.1"), deps)).json()) as { checkId: string };
    const b = (await (await handleCreate(post("JANE-DOE.de.", "192.0.2.99"), deps)).json()) as { checkId: string };
    // Oracle: B learns that someone checked jane-doe.de in the last 5 minutes and when.
    const peek = (await (await handleGet(b.checkId, deps)).json()) as { startedAt: string };
    expect(b.checkId, `B got A's checkId (startedAt leaked: ${peek.startedAt})`).not.toBe(a.checkId);
  });
});

describe("RT-16 X-Forwarded-For spoofing with TRUSTED_PROXY_HOPS", () => {
  it("prepending entries does not change the key when a real proxy appends (hops=1)", () => {
    const real = clientIp(new Headers({ "x-forwarded-for": "1.2.3.4, 203.0.113.50" }), 1);
    const spoof2 = clientIp(new Headers({ "x-forwarded-for": "9.9.9.9, 1.2.3.4, 203.0.113.50" }), 1);
    expect(spoof2).toBe(real);
  });
  it("garbage / non-IP entries do not create fresh buckets", () => {
    expect(clientIp(new Headers({ "x-forwarded-for": "<script>, evil" }), 1)).toBeNull();
    expect(clientIp(new Headers({ "x-forwarded-for": "127.0.0.1:1234" }), 1)).toBeNull();
  });
});

describe("RT-17 host encodings and IDN tricks never yield an internal or non-LDH host", () => {
  const corpus = [
    "127.0.0.1", "127.1", "2130706433", "0x7f000001", "0x7f.1", "0x7f.0x0.0x0.0x1", "0177.0.0.1", "017700000001",
    "[::1]", "::1", "[::ffff:127.0.0.1]", "169.254.169.254", "169.254.169.254.", "0251.0376.0251.0376",
    "localhost", "LOCALHOST.", "foo.localhost", "ｌｏｃａｌｈｏｓｔ", "foo.ｌｏｃａｌｈｏｓｔ", "foo.local­host",
    "foo.local​host", "foo.LOCAL‍host", "127。0。0。1", "１２７.０.０.１", "foo．internal", "metadata.google.internal",
    "a.b.c.internal.", "x.xn--lcalhost-4ya", "%31%32%37.0.0.1", "127.0.0.1%2f", "a@127.0.0.1", "127.0.0.1#.eu",
    "127.0.0.1\\.eu", "example.com:8443", "example.com\n", "exa mple.com", "xn--.com", "xn--zz.eu",
    "①②⑦.0.0.1", "1.1.1.1.", "İstanbul.com", "a".repeat(64) + ".com", "ß.de",
  ];
  it.each(corpus)("%j", (input) => {
    const out = normalizeHost(input);
    if (out === null) return;
    expect(out).toMatch(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/);
    const tld = out.split(".").at(-1)!;
    expect(tld).not.toMatch(/^[0-9]+$/);
    expect(["localhost", "local", "internal", "test", "invalid", "example", "onion", "arpa", "lan", "home", "corp", "intranet"]).not.toContain(tld);
  });
});

describe("RT-18 checkId enumeration", () => {
  it("non-UUID or uppercase/variant ids are 404 and never touch storage", async () => {
    const { deps, kv } = stack(1);
    await kv.setEx("tlscheck:result:../../x", "{}", 60);
    for (const id of ["../../x", "*", "tlscheck:result:*", "00000000-0000-0000-0000-000000000000"]) {
      expect((await handleGet(id, deps)).status).toBe(404);
    }
  });
});
