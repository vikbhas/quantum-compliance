import { Redis } from "ioredis";
import { E2E_REDIS_URL } from "./constants";

/** Clears rate-limit, dedupe and result keys from earlier runs (e2e Redis DB only). */
export default async function globalSetup() {
  const redis = new Redis(E2E_REDIS_URL, { maxRetriesPerRequest: 1 });
  try {
    let cursor = "0";
    do {
      const [next, keys] = await redis.scan(cursor, "MATCH", "tlscheck:*", "COUNT", 500);
      cursor = next;
      if (keys.length > 0) await redis.del(...keys);
    } while (cursor !== "0");
  } finally {
    redis.disconnect();
  }
}
