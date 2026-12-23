import { Queue } from "bullmq";
import { Redis } from "ioredis";
import { randomUUID } from "node:crypto";
import { loadEnv } from "@/lib/env";
import type { TlsCheckDeps } from "./handlers";
import { jsonLog, throttled } from "./log";
import { QUEUE_NAME, bullTlsQueue } from "./queue";
import { RateLimiter } from "./rate-limit";
import { TlsCheckStore, redisKv } from "./store";

/**
 * Wires the API route dependencies from the validated env. API Redis commands time out after
 * 2 s with one retry, so an outage becomes a 503, not a hung request. Commands issued before
 * the first connect wait in the offline queue (bounded by commandTimeout).
 * Covered by the Playwright e2e suite; the logic it wires is unit-tested.
 */
let deps: TlsCheckDeps | undefined;

export function redisClient(url: string, opts: { forWorker?: boolean; socketTimeoutMs?: number } = {}): Redis {
  const client = new Redis(url, {
    connectTimeout: 2_000,
    // BullMQ workers need unlimited retries and no command timeout on their blocking connection.
    maxRetriesPerRequest: opts.forWorker ? null : 1,
    ...(opts.forWorker ? {} : { commandTimeout: 2_000 }),
    // Closes a connection that owes an answer and stays silent for so long; ioredis then connects again.
    ...(opts.socketTimeoutMs ? { socketTimeout: opts.socketTimeoutMs } : {}),
  });
  client.on("error", () => {
    // Connection errors surface as failed commands (-> 503); never log the URL (it may hold a password).
  });
  return client;
}

export function getTlsCheckDeps(): TlsCheckDeps {
  if (deps) return deps;
  const env = loadEnv();
  const kv = redisKv(redisClient(env.REDIS_URL));
  deps = {
    store: new TlsCheckStore(kv),
    limiter: new RateLimiter(kv),
    queue: bullTlsQueue(new Queue(QUEUE_NAME, { connection: redisClient(env.REDIS_URL) })),
    hmacKey: env.RATE_LIMIT_HMAC_KEY,
    trustedProxyHops: env.TRUSTED_PROXY_HOPS,
    appOrigin: env.APP_ORIGIN,
    now: () => new Date(),
    newId: () => randomUUID(),
    log: jsonLog,
    warn: throttled(jsonLog, 60_000),
  };
  return deps;
}
