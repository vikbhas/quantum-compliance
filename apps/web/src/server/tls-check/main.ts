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
  const store = new TlsCheckStore(redisKv(redisClient(env.REDIS_URL)));
  const callWorker = workerClient({ url: env.TLS_WORKER_URL, token: env.TLS_WORKER_TOKEN });
  const worker = new Worker(
    QUEUE_NAME,
    (job) => processTlsCheck(job.data, { store, callWorker, now: () => new Date(), log: jsonLog }),
    { connection: redisClient(env.REDIS_URL, { forWorker: true }), concurrency: CONSUMER_CONCURRENCY },
  );
  worker.on("error", () => jsonLog("tls_check_consumer_error", { outcome: "redis_error" }));
  worker.on("ready", () => jsonLog("tls-check consumer ready", { concurrency: CONSUMER_CONCURRENCY }));
  onShutdownSignal(async () => {
    await worker.close();
    setExitCode(0);
  });
}

main();
