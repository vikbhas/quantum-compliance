import { randomUUID } from "node:crypto";
import { Redis } from "ioredis";
import { afterAll, describe, expect, it } from "vitest";
import { loadEnv } from "@/lib/env";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, redisSendLedger, type LedgerKeys } from "@/server/checker-ui/recipient-ledger";

/**
 * Round 2 (test-engineer): attacks on the P-RCPT Lua scripts against a real Redis (moved from
 * tests/adversarial/round-2 in round 3). Keys use the prefix qr_adv2: and are deleted afterwards.
 */
const redis = new Redis(loadEnv().REDIS_URL, { maxRetriesPerRequest: 1 });
const ledger = redisSendLedger(redis);
const T0 = Date.parse("2026-12-16T12:00:00Z");
const DAY = 86_400_000;

function keys(globalId = randomUUID()): LedgerKeys {
  const id = randomUUID();
  return { global: `qr_adv2:g:${globalId}`, unconfirmed: `qr_adv2:u:${id}`, all: `qr_adv2:a:${id}` };
}

afterAll(async () => {
  let cursor = "0";
  do {
    const [next, ks] = await redis.scan(cursor, "MATCH", "qr_adv2:*", "COUNT", 500);
    cursor = next;
    if (ks.length > 0) await redis.del(...ks);
  } while (cursor !== "0");
  redis.disconnect();
});

describe("round 2: global ceiling under concurrency across many recipients", () => {
  it("295 already sent, 40 parallel requests for 40 different mailboxes: exactly 5 reserved, counter ends at 300", async () => {
    const g = randomUUID();
    const k0 = keys(g);
    await redis.set(k0.global, String(GLOBAL_EMAILS_PER_DAY - 5), "EX", 60);
    const out = await Promise.all(Array.from({ length: 40 }, (_, i) => ledger.reserve(keys(g), `m${i}`, T0)));
    expect(out.filter((o) => o === "reserved")).toHaveLength(5);
    expect(out.filter((o) => o === "global_full")).toHaveLength(35);
    expect(Number(await redis.get(k0.global))).toBe(GLOBAL_EMAILS_PER_DAY);
  });

  it("interleaved reserve/release storms on one mailbox never exceed 2 unconfirmed / 6 total, and the counter equals live members", async () => {
    const k = keys();
    const ops: Promise<unknown>[] = [];
    for (let i = 0; i < 60; i++) {
      const m = `s${i}`;
      ops.push(
        ledger.reserve(k, m, T0 + i).then(async (o) => {
          if (o === "reserved" && i % 3 === 0) await ledger.release(k, m);
          if (o === "reserved" && i % 3 === 1) await ledger.confirmed(k.unconfirmed, m);
          return o;
        }),
      );
    }
    await Promise.all(ops);
    const [u, a, g] = await Promise.all([redis.zcard(k.unconfirmed), redis.zcard(k.all), redis.get(k.global)]);
    expect(u).toBeLessThanOrEqual(P_RCPT.unconfirmedCap);
    expect(a).toBeLessThanOrEqual(P_RCPT.totalCap);
    expect(Number(g ?? "0")).toBe(a);
  });
});

describe("round 2: release cannot be abused to drain the global counter", () => {
  it("releasing a member under the wrong recipient keys does not decrement the shared global counter", async () => {
    const g = randomUUID();
    const a = keys(g);
    const b = keys(g);
    expect(await ledger.reserve(a, "r1", T0)).toBe("reserved");
    await ledger.release(b, "r1");
    await ledger.release(b, "never-reserved");
    expect(Number(await redis.get(a.global))).toBe(1);
    expect(await redis.zcard(a.all)).toBe(1);
  });

  it("a release after the 7-day trim (member already gone) does not decrement the global counter", async () => {
    const g = randomUUID();
    const k = keys(g);
    expect(await ledger.reserve(k, "old", T0)).toBe("reserved");
    // A later reservation trims "old" out of both sets.
    expect(await ledger.reserve(k, "new", T0 + 7 * DAY)).toBe("reserved");
    await ledger.release(k, "old");
    expect(Number(await redis.get(k.global))).toBe(2);
  });
});

describe("round 2: TTLs match ADR 0003 §4", () => {
  it("recipient sets live 7 days after the last send", async () => {
    const k = keys();
    await ledger.reserve(k, "t1", T0);
    const pttl = await redis.pttl(k.unconfirmed);
    expect(pttl).toBeGreaterThan(7 * DAY - 5_000);
    expect(pttl).toBeLessThanOrEqual(7 * DAY);
  });

  it("F-10 (TE-checker-ui-r2-6): the global key 'report:global:{utc-day}' lives 1 day, as ADR 0003 §4 and README now say", async () => {
    const k = keys();
    await ledger.reserve(k, "t2", T0);
    const ttl = await redis.ttl(k.global);
    expect(ttl).toBeGreaterThan(DAY / 1000 - 5);
    expect(ttl).toBeLessThanOrEqual(DAY / 1000);
  });
});
