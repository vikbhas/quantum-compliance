/**
 * Maintenance worker (`npm run worker:maintenance`): registers the repeatable BullMQ job
 * `retention-sweep` (every 15 min) and runs it. Connect it with a DATABASE_URL for the
 * qr_maintenance role. Wiring only; sweep() is unit- and integration-tested.
 */
import { Queue, Worker } from "bullmq";
import { loadMaintenanceEnv } from "@/lib/env";
import { onShutdownSignal, setExitCode } from "@/lib/runtime";
import { createDb } from "../db/pool";
import { redisClient } from "../tls-check/deps";
import { jsonLog } from "../tls-check/log";
import { RETENTION_SWEEP_EVERY_MS, sweep } from "./sweep";

const QUEUE = "maintenance";
const JOB = "retention-sweep";

async function main() {
  // L-7: narrow env (DATABASE_URL with the M-3 rule, REDIS_URL with the rediss: rule); no
  // TLS_WORKER_TOKEN or RATE_LIMIT_HMAC_KEY is required.
  let env;
  try {
    env = loadMaintenanceEnv();
  } catch (e) {
    jsonLog("maintenance_config", { outcome: (e as Error).message });
    setExitCode(1);
    return;
  }
  const db = createDb(env.DATABASE_URL, { max: 2 });
  const queue = new Queue(QUEUE, { connection: redisClient(env.REDIS_URL) });
  await queue.upsertJobScheduler(JOB, { every: RETENTION_SWEEP_EVERY_MS }, { name: JOB, opts: { removeOnComplete: true, removeOnFail: 100 } });
  const worker = new Worker(
    QUEUE,
    async () => {
      const counts = await sweep(db, new Date());
      jsonLog("retention_sweep", { outcome: "ok", ...counts });
    },
    { connection: redisClient(env.REDIS_URL, { forWorker: true }), concurrency: 1 },
  );
  worker.on("failed", () => jsonLog("retention_sweep", { outcome: "failed" }));
  worker.on("ready", () => jsonLog("maintenance worker ready", { everyMs: RETENTION_SWEEP_EVERY_MS }));
  onShutdownSignal(async () => {
    await worker.close();
    await queue.close();
    await db.end();
    setExitCode(0);
  });
}

void main();
