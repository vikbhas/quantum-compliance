import { describe, expect, it } from "vitest";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, RELEASE_SCRIPT, RESERVE_SCRIPT, redisSendLedger, type RedisEvalLike } from "./recipient-ledger";

/** Wiring of the Redis ledger (the scripts themselves run against Redis in ledger.int.test.ts). */
function fakeRedis(reply: unknown) {
  const calls: unknown[][] = [];
  const r: RedisEvalLike = {
    eval: async (...args) => {
      calls.push(args);
      return reply;
    },
    zrem: async (...args) => {
      calls.push(["zrem", ...args]);
      return 1;
    },
  };
  return { r, calls };
}

const keys = { global: "report:global:2026-12-14", unconfirmed: "report:rcpt:u:k", all: "report:rcpt:a:k" };

describe("P-RCPT ledger (Redis wiring)", () => {
  it("the policy numbers", () => {
    expect(P_RCPT).toEqual({ windowMs: 7 * 86_400_000, unconfirmedCap: 2, totalCap: 6 });
    expect(GLOBAL_EMAILS_PER_DAY).toBe(300);
  });

  it("reserve sends one script with 3 keys and the caps; the reply is validated", async () => {
    const { r, calls } = fakeRedis("reserved");
    expect(await redisSendLedger(r).reserve(keys, "id-1", 1000)).toBe("reserved");
    expect(calls[0]).toEqual([RESERVE_SCRIPT, 3, keys.global, keys.unconfirmed, keys.all, 1000, P_RCPT.windowMs, 2, 6, 300, 86_400, "id-1"]);
    for (const bad of [null, 1, "ok", ["reserved"]]) {
      await expect(redisSendLedger(fakeRedis(bad).r).reserve(keys, "id", 1)).rejects.toThrow(/unexpected/);
    }
  });

  it("release and confirmed", async () => {
    const { r, calls } = fakeRedis(1);
    const l = redisSendLedger(r);
    await l.release(keys, "id-2");
    await l.confirmed(keys.unconfirmed, "id-2");
    expect(calls).toEqual([
      [RELEASE_SCRIPT, 3, keys.global, keys.unconfirmed, keys.all, "id-2"],
      ["zrem", keys.unconfirmed, "id-2"],
    ]);
  });

  it("the global ceiling is evaluated before any recipient key is touched", () => {
    expect(RESERVE_SCRIPT.indexOf("ARGV[5]")).toBeLessThan(RESERVE_SCRIPT.indexOf("ZREMRANGEBYSCORE"));
  });
});
