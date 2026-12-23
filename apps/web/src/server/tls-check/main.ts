/**
 * tls-check consumer entry point (`npm run worker:tls`). Runs as its own Node program,
 * separate from Next.js: takes jobs from the BullMQ `tls-check` queue (concurrency 8),
 * calls the Go worker on loopback with the bearer token and stores graded results.
 */
import { Worker } from "bullmq";
import { loadEnv } from "@/lib/env";
import { onShutdownSignal, setExitCode } from "@/lib/runtime";
import { processTlsCheck, workerClient } from "./consumer";
import { redisClient } from "./deps";
import { jsonLog } from "./log";
import { CONSUMER_CONCURRENCY, QUEUE_NAME } from "./queue";
import { TlsCheckStore, redisKv } from "./store";

function main() {
  const env = loadEnv();
  if (!env.TLS_WORKER_TOKEN) {
    jsonLog("tls_check_consumer_config", { outcome: "missing TLS_WORKER_TOKEN" });
    setExitCode(1);
    return;
  }
  const storeRedis = redisClient(env.REDIS_URL);
  const workerRedis = redisClient(env.REDIS_URL, { forWorker: true });
  const store = new TlsCheckStore(redisKv(storeRedis));
  const callWorker = workerClient({ url: env.TLS_WORKER_URL, token: env.TLS_WORKER_TOKEN });
  const worker = new Worker(
    QUEUE_NAME,
    (job) => processTlsCheck(job.data, { store, callWorker, now: () => new Date(), log: jsonLog }),
    { connection: workerRedis, concurrency: CONSUMER_CONCURRENCY },
  );
  worker.on("error", () => jsonLog("tls_check_consumer_error", { outcome: "redis_error" }));
  worker.on("ready", () => jsonLog("tls-check consumer ready", { concurrency: CONSUMER_CONCURRENCY }));
  onShutdownSignal(async () => {
    // Takes no new check and waits for running ones (at most 12 s each, WORKER_TIMEOUT_MS). If Redis does not answer, close() can
    // wait without a limit; then another signal after 2 s ends the program (lib/runtime.ts).
    await worker.close();
    // BullMQ does not close connections that it was given; open ones keep the program alive.
    storeRedis.disconnect();
    workerRedis.disconnect();
    setExitCode(0);
  });
}

main();
