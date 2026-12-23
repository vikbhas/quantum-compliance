import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { Queue } from "bullmq";
import { Redis } from "ioredis";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { loadEnv } from "@/lib/env";
import { dbProxy } from "../db/testing";
import { npmWorker } from "../worker-run";
import { QUEUE_NAME } from "./queue";
import { TlsCheckStore, redisKv } from "./store";

/** The real `npm run worker:tls` with a slow stand-in for the Go worker. Redis database 14, because the queue name is fixed. */
const redisUrl = new URL(loadEnv().REDIS_URL);
redisUrl.pathname = "/14";
let redis: Redis;
let queue: Queue;
let calls = 0;
const goWorker = http.createServer((_req, res) => {
  calls++;
  setTimeout(() => res.end(JSON.stringify({ error: "timeout" })), 3_000);
});
const cleanups: (() => Promise<unknown>)[] = [];

beforeAll(async () => {
  goWorker.listen(0, "127.0.0.1");
  await once(goWorker, "listening");
  redis = new Redis(redisUrl.toString(), { maxRetriesPerRequest: null });
  queue = new Queue(QUEUE_NAME, { connection: redis });
  await queue.obliterate({ force: true });
});
afterEach(async () => {
  for (const undo of cleanups.splice(0).reverse()) await undo();
  await queue.obliterate({ force: true });
});
afterAll(async () => {
  await queue.close();
  redis.disconnect();
  goWorker.close();
});

function launch(url: string) {
  vi.stubEnv("REDIS_URL", url);
  vi.stubEnv("TLS_WORKER_URL", `http://127.0.0.1:${(goWorker.address() as AddressInfo).port}`);
  vi.stubEnv("TLS_WORKER_TOKEN", randomBytes(32).toString("hex"));
  const w = npmWorker("worker:tls", "src/server/tls-check/main.ts");
  vi.unstubAllEnvs();
  cleanups.push(() => w.kill());
  return w;
}
async function start(url = redisUrl.toString()) {
  const w = launch(url);
  await vi.waitFor(() => expect(w.output()).toContain("tls-check consumer ready"), { timeout: 15_000, interval: 50 });
  await sleep(300);
  return w;
}
/** Requests a check and waits until the Go worker has it. */
async function check() {
  const checkId = randomUUID();
  cleanups.push(async () => {
    for (const key of await redis.keys(`tlscheck:*${checkId}*`)) await redis.del(key);
  });
  const before = calls;
  await queue.add(QUEUE_NAME, { checkId, host: "example.com" }, { jobId: checkId, attempts: 1, removeOnComplete: true, removeOnFail: true });
  await vi.waitFor(() => expect(calls).toBe(before + 1), { timeout: 5_000, interval: 25 });
  return checkId;
}

describe("SEC-checker-ui-p7-1: npm run worker:tls ends after a signal", () => {
  it.each(["TERM", "INT"] as const)("SIG%s to the group while idle: exit code 0", async (signal) => {
    const w = await start();
    w.signalGroup(signal);
    expect(await w.ended(5_000), w.output()).toBe(0);
  });

  it.each([["TERM", false], ["INT", false], ["TERM", true]] as const)("SIG%s to the group during a check (worker busy: %s): the result is stored, then exit code 0", async (signal, busy) => {
    const w = await start();
    const checkId = await check();
    if (busy) w.pause();
    w.signalGroup(signal);
    await sleep(500);
    w.signalGroup(signal); // still the same stop
    await sleep(500);
    expect(await w.ended(0)).toBe("still running");
    expect(await w.ended(8_000), w.output()).toBe(0);
    expect(await new TlsCheckStore(redisKv(redis)).getResult(checkId)).toMatchObject({ status: "failed", error: "timeout" });
    expect(await queue.getActiveCount()).toBe(0);
  });

  it("Redis is silent: the first signal cannot finish, another one after 2 s ends it", async () => {
    const proxy = await dbProxy(redisUrl.toString());
    cleanups.push(() => proxy.close());
    const w = await start(proxy.url);
    await check();
    proxy.silence();
    w.signalGroup("TERM");
    expect(await w.ended(2_500)).toBe("still running");
    w.signalGroup("TERM");
    expect(await w.ended(1_500)).toBe("SIGTERM");
  });

  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p8-1: SIG%s to the group while the program is still loading: ends at once, not with 0", async (signal) => {
    const w = launch(redisUrl.toString());
    await vi.waitFor(() => expect(w.hasStarted()).toBe(true), { timeout: 10_000, interval: 10 });
    w.signalGroup(signal);
    expect(await w.ended(1_500), w.output()).toBe(`SIG${signal}`);
    expect(w.output()).not.toContain("ready");
  });

  it.each(["stop", "silence"] as const)("SEC-checker-ui-p8-1: Redis has never answered (%s): one signal does not end it, another one after 2 s does", async (how) => {
    const proxy = await dbProxy(redisUrl.toString());
    cleanups.push(() => proxy.close());
    proxy[how]();
    const w = launch(proxy.url);
    await sleep(3_000);
    w.signalGroup("INT");
    expect(await w.ended(2_500), w.output()).toBe("still running");
    w.signalGroup("INT");
    expect(await w.ended(1_500)).toBe("SIGINT");
  });
});
