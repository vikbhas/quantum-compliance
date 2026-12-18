import { Redis } from "ioredis";
import { afterAll } from "vitest";
import { loadEnv } from "@/lib/env";
import { ledgerContract } from "./ledger-contract";
import { redisSendLedger } from "./recipient-ledger";

/**
 * P-RCPT send ledger against a real Redis (REDIS_URL, default loopback): the Lua scripts must
 * behave like the memory fake the handler tests use, including under concurrency (M-2).
 * Keys use the `qr_int:` prefix and are deleted afterwards.
 */
const redis = new Redis(loadEnv().REDIS_URL, { maxRetriesPerRequest: 1 });

afterAll(async () => {
  let cursor = "0";
  do {
    const [next, keys] = await redis.scan(cursor, "MATCH", "qr_int:*", "COUNT", 500);
    cursor = next;
    if (keys.length > 0) await redis.del(...keys);
  } while (cursor !== "0");
  redis.disconnect();
});

ledgerContract("redis (Lua)", async () => ({
  ledger: redisSendLedger(redis),
  setGlobal: async (key, value) => void (await redis.set(key, String(value), "EX", 60)),
  getGlobal: async (key) => Number((await redis.get(key)) ?? "0"),
}));
