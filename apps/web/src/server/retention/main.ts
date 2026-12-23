/**
 * Maintenance worker (`npm run worker:maintenance`): registers the repeatable BullMQ job
 * `retention-sweep` (every 15 min) and runs it. DATABASE_URL needs a login that is a member of qr_maintenance and
 * inherits its rights (README, "Known limits"). Wiring only, tested in main.int.test.ts; sweep() is unit- and integration-tested.
 */
import { setTimeout as sleep } from "node:timers/promises";
import { Queue, Worker } from "bullmq";
import { loadMaintenanceEnv } from "@/lib/env";
import { onShutdownSignal, setExitCode } from "@/lib/runtime";
import { createDb } from "../db/pool";
import { redisClient } from "../tls-check/deps";
import { jsonLog } from "../tls-check/log";
import { RETENTION_SWEEP_EVERY_MS, sweep } from "./sweep";

const QUEUE = "maintenance";
const JOB = "retention-sweep";
/** BullMQ waits at most 10 s for a job in one command, so a connection that owes an answer for 30 s is dead. */
const REDIS_SILENCE_LIMIT_MS = 30_000;
/** After the last sweep, the time to tell Redis about it. Without this limit, a Redis that does not answer would keep the process alive. */
const CLOSE_LIMIT_MS = 5_000;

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
  const queueRedis = redisClient(env.REDIS_URL, { socketTimeoutMs: REDIS_SILENCE_LIMIT_MS });
  const workerRedis = redisClient(env.REDIS_URL, { forWorker: true, socketTimeoutMs: REDIS_SILENCE_LIMIT_MS });
  const queue = new Queue(QUEUE, { connection: queueRedis });
  await queue.upsertJobScheduler(JOB, { every: RETENTION_SWEEP_EVERY_MS }, { name: JOB, opts: { removeOnComplete: true, removeOnFail: 100 } });
  let running: Promise<unknown> | undefined;
  let logged: unknown;
  const worker = new Worker(
    QUEUE,
    async () => {
      const run = sweep(db, new Date());
      running = run.catch(() => {}).finally(() => (running = undefined));
      try {
        jsonLog("retention_sweep", { outcome: "ok", ...(await run) });
      } catch (e) {
        // Here, because the "failed" event comes only after Redis has recorded the failure.
        jsonLog("retention_sweep", { outcome: "failed" });
        logged = e;
        throw e;
      }
    },
    { connection: workerRedis, concurrency: 1 },
  );
  // A job that BullMQ gives up without a sweep: one that was added by hand and lost its worker twice. It never gives up a job of the schedule.
  worker.on("failed", (_job, e) => {
    if (e !== logged) jsonLog("retention_sweep", { outcome: "failed" });
  });
  worker.on("ready", () => jsonLog("maintenance worker ready", { everyMs: RETENTION_SWEEP_EVERY_MS }));
  onShutdownSignal(async () => {
    // close() takes no new job and waits for a running sweep, which ends by itself (limits in db/pool.ts), and then for Redis.
    const limit = (async () => {
      do {
        await running;
        await sleep(CLOSE_LIMIT_MS, undefined, { ref: false });
      } while (running);
    })();
    await Promise.race([worker.close(), limit]);
    // BullMQ does not close connections that it was given; open ones keep the process alive. A close() that still waits goes on then.
    queueRedis.disconnect();
    workerRedis.disconnect();
    await db.end();
    setExitCode(0);
  });
}

void main();
