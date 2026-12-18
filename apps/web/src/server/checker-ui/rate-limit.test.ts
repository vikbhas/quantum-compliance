import { describe, expect, it } from "vitest";
import type { LimitResult } from "../tls-check/rate-limit";
import { MemoryKv } from "../tls-check/testing";
import { CHECKER_UI_LIMITS as L, CheckerUiLimiter, canonicalEmail, clientIdFor, ledgerKeys, recipientKey } from "./rate-limit";
import { MemorySendLedger } from "./testing";

const NOW = new Date("2026-12-14T12:00:10Z");
const HMAC = "h".repeat(64);
const client = { key: "a".repeat(64) };

function setup(now = () => NOW) {
  const kv = new MemoryKv();
  const ledger = new MemorySendLedger(kv);
  return { kv, ledger, limiter: new CheckerUiLimiter(kv, ledger, now) };
}

async function drain(fn: () => Promise<LimitResult>, n: number) {
  for (let i = 0; i < n; i++) expect((await fn()).ok, `call ${i + 1}`).toBe(true);
  return fn();
}

describe("checker-ui limits (plan §4)", () => {
  it("the plan's numbers", () => {
    expect(L).toMatchObject({
      sharesPerHour: 20,
      reportsPerDay: 5,
      sendsPerRecipientPer7Days: 2,
      totalSendsPerRecipientPer7Days: 6,
      emailsPerDayGlobal: 300,
      confirmsPerHour: 30,
      viewsPerMinute: 120,
    });
  });

  it("shares: 20/h/client, then 429 with Retry-After; key share:client:* with a TTL <= 1 h", async () => {
    const { kv, limiter } = setup();
    const r = await drain(() => limiter.share(client), 20);
    expect(r).toEqual({ ok: false, retryAfterSeconds: expect.any(Number) });
    if (!r.ok) expect(r.retryAfterSeconds).toBeGreaterThan(0);
    const keys = [...kv.ttls.entries()].filter(([k]) => k.startsWith("share:client:"));
    expect(keys.length).toBeGreaterThan(0);
    for (const [, ttl] of keys) expect(ttl).toBeLessThanOrEqual(3600);
  });

  it("report requests: 5/day/client (24 h key)", async () => {
    const { kv, limiter } = setup();
    expect((await drain(() => limiter.report(client), 5)).ok).toBe(false);
    for (const [k, ttl] of kv.ttls) if (k.startsWith("report:client:")) expect(ttl).toBe(86_400);
  });

  it("confirm: 30/h/client; views: 120/min/client", async () => {
    const { limiter } = setup();
    expect((await drain(() => limiter.confirm(client), 30)).ok).toBe(false);
    expect((await drain(() => limiter.view(client), 120)).ok).toBe(false);
  });

  it("clients are independent", async () => {
    const { limiter } = setup();
    await drain(() => limiter.report(client), 5);
    expect((await limiter.report({ key: "b".repeat(64) })).ok).toBe(true);
  });

  it("unidentified clients share one bucket with a higher ceiling", async () => {
    const { limiter } = setup();
    const r = await drain(() => limiter.report("unidentified"), L.reportsPerDay * L.unidentifiedFactor);
    expect(r.ok).toBe(false);
  });

  it("P-RCPT: reserve/release/confirm go through the ledger with pseudonymous keys", async () => {
    const { kv, ledger, limiter } = setup();
    const rk = recipientKey("victim@example.org", "k".repeat(32));
    expect((await limiter.reserveSend(rk, "r1")).outcome).toBe("reserved");
    const second = await limiter.reserveSend(rk, "r2");
    expect(second.outcome).toBe("reserved");
    expect((await limiter.reserveSend(rk, "r3")).outcome).toBe("recipient_capped");
    await limiter.releaseSend(second.reservation);
    await limiter.sendConfirmed(rk, "r1");
    expect((await limiter.reserveSend(rk, "r4")).outcome).toBe("reserved");
    expect(kv.data.get("report:global:2026-12-14")).toBe("2");
    for (const key of [...ledger.sets.keys(), ...kv.data.keys()]) expect(key).not.toContain("victim");
    expect(ledgerKeys(rk, NOW)).toEqual({ global: "report:global:2026-12-14", unconfirmed: `report:rcpt:u:${rk}`, all: `report:rcpt:a:${rk}` });
  });

  it("P-RCPT step 1: canonical email lowercases and cuts the local part at the first +", () => {
    expect(canonicalEmail("Victim+Tag+x@Example.ORG")).toBe("victim@example.org");
    expect(canonicalEmail("victim@example.org")).toBe("victim@example.org");
    expect(canonicalEmail("+only@example.org")).toBe("@example.org");
    expect(canonicalEmail("a+b@c+d.example")).toBe("a@c+d.example");
    expect(recipientKey("victim+1@example.org", "k".repeat(32))).toBe(recipientKey("VICTIM@example.org", "k".repeat(32)));
    expect(recipientKey("victim.x@example.org", "k".repeat(32))).not.toBe(recipientKey("victimx@example.org", "k".repeat(32)));
  });

  it("recipientKey: HMAC, keyed, no plaintext", () => {
    const a = recipientKey("a@example.com", "k".repeat(32));
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(recipientKey("a@example.com", "k".repeat(32))).toBe(a);
    expect(recipientKey("a@example.com", "j".repeat(32))).not.toBe(a);
    expect(recipientKey("b@example.com", "k".repeat(32))).not.toBe(a);
  });

  it("clientIdFor uses the existing clientKey (never an IP)", () => {
    const h = new Headers({ "x-forwarded-for": "203.0.113.9" });
    const id = clientIdFor(h, 1, HMAC, NOW);
    expect(id).not.toBe("unidentified");
    if (id !== "unidentified") expect(id.key).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(id)).not.toContain("203.0.113.9");
    expect(clientIdFor(h, 0, HMAC, NOW)).toBe("unidentified");
    expect(clientIdFor(new Headers(), 1, HMAC, NOW)).toBe("unidentified");
  });

  it("defaults to the wall clock", async () => {
    const kv = new MemoryKv();
    const limiter = new CheckerUiLimiter(kv, new MemorySendLedger(kv));
    expect((await limiter.share(client)).ok).toBe(true);
  });
});
