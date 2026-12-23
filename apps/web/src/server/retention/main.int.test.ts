import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { Queue } from "bullmq";
import { Redis } from "ioredis";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { loadEnv } from "@/lib/env";
import { appDir } from "@/lib/runtime";
import { PgSnapshotStore } from "../checker-ui/snapshot-store";
import { loadFixture } from "../checker-ui/store-contract";
import { createTestDb, dbProxy, type TestDb } from "../db/testing";
import { npmWorker } from "../worker-run";

/**
 * The real maintenance worker, with its own login. Uses Redis database 13, because the queue name is fixed and a worker of a
 * developer may run on database 0.
 */
let t: TestDb;
let redis: Redis;
let queue: Queue;
let dbUrl: string;
const redisUrl = new URL(loadEnv().REDIS_URL);
redisUrl.pathname = "/13";
const login = `qr_g15_${randomBytes(4).toString("hex")}`;
const cleanups: (() => Promise<unknown>)[] = [];

beforeAll(async () => {
  t = await createTestDb();
  await t.db.query(`CREATE ROLE ${login} LOGIN NOSUPERUSER NOBYPASSRLS`);
  await t.db.query(`GRANT qr_maintenance TO ${login}`);
  const u = new URL(t.url);
  u.username = login;
  u.password = "";
  dbUrl = u.toString();
  redis = new Redis(redisUrl.toString(), { maxRetriesPerRequest: null });
  queue = new Queue("maintenance", { connection: redis });
  await queue.obliterate({ force: true });
});
afterEach(async () => {
  for (const undo of cleanups.splice(0).reverse()) await undo();
  await queue.obliterate({ force: true });
  await t.db.query("DELETE FROM public.check_snapshots");
});
afterAll(async () => {
  await queue?.close();
  redis?.disconnect();
  await t?.db.query(`DROP OWNED BY ${login}`);
  await t?.db.query(`DROP ROLE ${login}`).catch(() => {});
  await t?.drop();
});

interface WorkerRun {
  child: ChildProcess;
  output(): string;
  sweeps(): Record<string, unknown>[];
  /** The n-th `retention_sweep` line. */
  nth(n: number): Promise<Record<string, unknown>>;
  /** Sends the signal; resolves with how the process ended and after how many ms. */
  end(signal: NodeJS.Signals): Promise<{ code: number | null; signal: string | null; ms: number }>;
}

/** The command of `npm run worker:maintenance`, in one process, so that the exit code is the worker's own. */
function startWorker(urls: { db?: string; redis?: string } = {}): WorkerRun {
  vi.stubEnv("DATABASE_URL", urls.db ?? dbUrl);
  vi.stubEnv("REDIS_URL", urls.redis ?? redisUrl.toString());
  const child = spawn("node", ["--import", "tsx", "src/server/retention/main.ts"], { cwd: appDir(), stdio: ["ignore", "pipe", "pipe"] });
  vi.unstubAllEnvs();
  let output = "";
  for (const stream of [child.stdout!, child.stderr!]) stream.on("data", (b: Buffer) => void (output += b));
  const exited = once(child, "exit") as Promise<[number | null, string | null]>;
  cleanups.push(async () => {
    child.kill("SIGKILL");
    await exited;
  });
  const sweeps = () => output.split("\n").filter((l) => l.includes('"retention_sweep"')).map((l) => JSON.parse(l) as Record<string, unknown>);
  return {
    child,
    output: () => output,
    sweeps,
    nth: (n) => vi.waitFor(() => (expect(sweeps().length, output).toBeGreaterThanOrEqual(n), sweeps()[n - 1]!), { timeout: 15_000, interval: 50 }),
    async end(signal) {
      const started = Date.now();
      child.kill(signal);
      const [code, by] = (await Promise.race([exited, sleep(28_000, ["still running", null])])) as [number | null, string | null];
      return { code, signal: by, ms: Date.now() - started };
    },
  };
}
/**
 * Starts a worker, removes its schedule, so that a full quarter of an hour adds no sweep to a test, and waits until a sweep that
 * the start may have added and a requested one are finished.
 */
async function idleWorker(urls?: Parameters<typeof startWorker>[0]): Promise<WorkerRun & { n: number }> {
  const w = startWorker(urls);
  await vi.waitFor(() => expect(w.output()).toContain("maintenance worker ready"), { timeout: 15_000, interval: 50 });
  expect(await queue.getJobSchedulersCount()).toBe(1);
  await queue.removeJobScheduler("retention-sweep");
  await requestSweep();
  await w.nth(1);
  await vi.waitFor(async () => expect(await queue.getWaitingCount()).toBe(0));
  await vi.waitFor(async () => expect(await queue.getActiveCount()).toBe(0));
  await sleep(300);
  expect(w.sweeps().every((s) => s.outcome === "ok"), w.output()).toBe(true);
  return { ...w, n: w.sweeps().length };
}
async function redisProxy() {
  const p = await dbProxy(redisUrl.toString());
  cleanups.push(() => p.close());
  return p;
}
async function proxiedDb(hooks: Parameters<typeof dbProxy>[1] = {}) {
  const p = await dbProxy(dbUrl, hooks);
  cleanups.push(() => p.close());
  return p;
}
const requestSweep = () => queue.add("retention-sweep", {});
const terminate = (where: string) =>
  t.db.query(`SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = $1 AND ${where}`, [login]);
const expired = () => new PgSnapshotStore(t.db).upsert(loadFixture("grade-a.json", { scanId: randomUUID() }), new Date("2026-01-01T00:00:00Z"));
const expiredRows = async () => (await t.db.query("SELECT 1 FROM public.check_snapshots")).rows.length;
/** Runs fn while a sweep waits for a lock on check_snapshots; `release` lets the sweep go on. */
async function duringSweep(fn: (release: () => void) => Promise<void>) {
  let release = () => {};
  const released = new Promise<void>((r) => (release = r));
  let fnDone: Promise<void> = Promise.resolve();
  await t.db.transaction(async (tx) => {
    await tx.query("LOCK TABLE public.check_snapshots IN ACCESS EXCLUSIVE MODE");
    await requestSweep();
    await vi.waitFor(async () => expect((await t.db.query("SELECT 1 FROM pg_stat_activity WHERE usename = $1 AND wait_event_type = 'Lock'", [login])).rows).toHaveLength(1), { timeout: 4_000, interval: 25 });
    fnDone = fn(release);
    await Promise.race([released, fnDone]);
  });
  await fnDone;
}

describe("npm run worker:maintenance", () => {
  it("SEC-checker-ui-p3-6: a lost connection fails at most one sweep, visibly; the worker goes on", async () => {
    await expired();
    const w = await idleWorker();
    let n = w.n;
    expect(await expiredRows()).toBe(0);

    // Idle in the pool.
    expect((await terminate("state = 'idle'")).rows.length).toBeGreaterThanOrEqual(1);
    await expired();
    await requestSweep();
    expect(await w.nth(++n)).toMatchObject({ outcome: "ok", check_snapshots: 1 });

    // During a DELETE.
    await expired();
    await duringSweep(async () => {
      expect((await terminate("wait_event_type = 'Lock'")).rows).toHaveLength(1);
      expect(await w.nth(++n)).toMatchObject({ outcome: "failed" });
    });
    expect(await expiredRows()).toBe(1);
    await requestSweep();
    expect(await w.nth(++n)).toMatchObject({ outcome: "ok", check_snapshots: 1 });

    expect(w.child.exitCode, w.output()).toBeNull();
    expect(w.output()).not.toMatch(/unhandled|Error/i);
  });

  it.each([
    ["while idle", undefined, false],
    ["during a DELETE that never arrives", "DELETE FROM public.check_snapshots", false],
    ["during a DELETE that the server runs", "DELETE FROM public.check_snapshots", true],
  ])("SEC-checker-ui-p6-1: the database goes silent %s: `failed`, and the next sweep works", async (_name, silentFrom, delivered) => {
    const proxy = await proxiedDb();
    const w = await idleWorker({ db: proxy.url });
    let n = w.n;
    await expired();
    if (silentFrom) proxy.silenceFrom(silentFrom, delivered);
    else proxy.silence();
    await requestSweep();
    expect(await w.nth(++n)).toMatchObject({ outcome: "failed" });
    expect(proxy.isSilent()).toBe(true);
    expect(await expiredRows()).toBe(delivered ? 0 : 1);
    proxy.restore();
    await requestSweep();
    expect(await w.nth(++n)).toMatchObject({ outcome: "ok", check_snapshots: delivered ? 0 : 1 });
    expect(await expiredRows()).toBe(0);
  });

  it.each(["SIGTERM", "SIGINT"] as const)("JUDGE-checker-ui-p6-9: ends after %s while idle", async (signal) => {
    const w = await idleWorker();
    const ended = await w.end(signal);
    expect(ended).toMatchObject({ code: 0, signal: null });
    expect(ended.ms).toBeLessThan(4_000);
    expect(w.output()).not.toMatch(/unhandled|Error/i);
  });

  it("JUDGE-checker-ui-p6-9: SIGTERM during a sweep: the sweep finishes and is logged, no other one starts, nothing runs twice", async () => {
    const w = await idleWorker();
    await expired();
    let ended: Promise<{ code: number | null; signal: string | null; ms: number }> | undefined;
    await duringSweep(async (release) => {
      ended = w.end("SIGTERM");
      await sleep(1_000);
      await requestSweep(); // must stay in the queue for the next worker
      await sleep(500);
      expect(w.child.exitCode).toBeNull();
      expect(w.sweeps()).toHaveLength(w.n);
      release();
    });
    expect(await ended).toMatchObject({ code: 0, signal: null });
    expect(w.sweeps().slice(w.n)).toEqual([expect.objectContaining({ outcome: "ok", check_snapshots: 1 })]);
    expect(await expiredRows()).toBe(0);
    expect(await queue.getActiveCount()).toBe(0);
    expect(await queue.getWaitingCount()).toBe(1);
    expect(await queue.getFailedCount()).toBe(0);
    const next = startWorker();
    expect(await next.nth(1)).toMatchObject({ outcome: "ok", check_snapshots: 0 });
    await next.end("SIGTERM");
    expect(await queue.getJobSchedulersCount()).toBe(1); // the schedule stays for the next start
  });

  it("SEC-checker-ui-p6-1: Redis goes silent: the worker connects again and sweeps, also without a restart", { timeout: 100_000 }, async () => {
    const proxy = await redisProxy();
    const w = await idleWorker({ redis: proxy.url });
    proxy.silence();
    await sleep(22_000); // longer than two waiting commands of BullMQ, so that its other connection also loses an answer every time
    proxy.restore();
    await expired();
    await requestSweep();
    await vi.waitFor(() => expect(w.sweeps().length).toBeGreaterThan(w.n), { timeout: 45_000, interval: 100 });
    expect(w.sweeps()[w.n]).toMatchObject({ outcome: "ok", check_snapshots: 1 });
  });

  it.each(["stop", "silence"] as const)("JUDGE-checker-ui-p6-9: SIGTERM ends it also while PostgreSQL is unreachable (%s)", async (how) => {
    const proxy = await proxiedDb();
    const w = await idleWorker({ db: proxy.url });
    proxy[how]();
    const ended = await w.end("SIGTERM");
    expect(ended).toMatchObject({ code: 0, signal: null });
    expect(ended.ms).toBeLessThan(12_000);
  });

  it.each([false, true])("JUDGE-checker-ui-p6-9: SIGTERM while the database goes silent during a sweep (Redis too: %s): `failed` is logged, then it ends", async (redisToo) => {
    const proxy = await proxiedDb();
    const redisLink = await redisProxy();
    const w = await idleWorker({ db: proxy.url, redis: redisLink.url });
    await expired();
    proxy.silenceFrom("DELETE FROM public.check_snapshots");
    await requestSweep();
    await vi.waitFor(() => expect(proxy.isSilent()).toBe(true), 5_000);
    if (redisToo) redisLink.silence();
    const ended = await w.end("SIGTERM");
    expect(ended).toMatchObject({ code: 0, signal: null });
    expect(ended.ms).toBeLessThan(redisToo ? 18_000 : 12_000);
    expect(w.sweeps().slice(w.n)).toEqual([expect.objectContaining({ outcome: "failed" })]);
  });

  it.each(["stop", "silence"] as const)("JUDGE-checker-ui-p6-9: SIGTERM ends it also while Redis is unreachable (%s)", async (how) => {
    const proxy = await redisProxy();
    const w = await idleWorker({ redis: proxy.url });
    proxy[how]();
    await sleep(500);
    const ended = await w.end("SIGTERM");
    expect(ended).toMatchObject({ code: 0, signal: null });
    expect(ended.ms).toBeLessThan(12_000);
    expect(w.output()).not.toMatch(/unhandled/i);
  });

  it("JUDGE-checker-ui-p6-9: Redis stops during a sweep, then SIGTERM: the sweep finishes, the worker ends", async () => {
    const proxy = await redisProxy();
    const w = await idleWorker({ redis: proxy.url });
    await expired();
    let ended: Promise<{ code: number | null; signal: string | null; ms: number }> | undefined;
    await duringSweep(async (release) => {
      proxy.stop();
      ended = w.end("SIGTERM");
      await sleep(1_000);
      expect(w.child.exitCode).toBeNull();
      release();
    });
    const how = await ended!;
    expect(how).toMatchObject({ code: 0, signal: null });
    expect(how.ms).toBeLessThan(15_000);
    expect(w.sweeps().slice(w.n)).toEqual([expect.objectContaining({ outcome: "ok", check_snapshots: 1 })]);
    expect(await expiredRows()).toBe(0);
  });

  it.each(["stop", "silence"] as const)("JUDGE-checker-ui-p6-9: SIGTERM ends it at once if Redis was never reachable (%s)", async (how) => {
    const proxy = await redisProxy();
    proxy[how]();
    const w = startWorker({ redis: proxy.url });
    await sleep(3_000);
    const ended = await w.end("SIGTERM");
    // No sweep can be running yet, so the signal keeps its default effect.
    expect(ended, w.output()).toMatchObject({ code: null, signal: "SIGTERM" });
    expect(w.sweeps()).toEqual([]);
  });

  function npmStart(redisAt = redisUrl.toString()) {
    vi.stubEnv("DATABASE_URL", dbUrl);
    vi.stubEnv("REDIS_URL", redisAt);
    const w = npmWorker("worker:maintenance", "src/server/retention/main.ts");
    vi.unstubAllEnvs();
    cleanups.push(() => w.kill());
    return w;
  }
  const npmReady = (w: ReturnType<typeof npmWorker>) => vi.waitFor(() => expect(w.output()).toContain("maintenance worker ready"), { timeout: 15_000, interval: 50 });
  /** The real npm command; a sweep waits for a lock while `during` runs. */
  async function npmDuringSweep(during: (w: ReturnType<typeof npmWorker>) => Promise<void>) {
    const w = npmStart();
    await npmReady(w);
    await queue.removeJobScheduler("retention-sweep");
    await sleep(500);
    await expired();
    const before = w.output().length;
    await duringSweep(async (release) => {
      await during(w);
      release();
    });
    return { w, log: () => w.output().slice(before) };
  }

  it.each([
    ["TERM", "group", false],
    ["INT", "group", false],
    ["TERM", "group", true],
    ["INT", "group", true],
    ["TERM", "npm", true],
  ] as const)("SEC-checker-ui-p7-1: npm run, SIG%s to the %s during a sweep (worker busy: %s): the sweep finishes, exit code 0", async (signal, to, busy) => {
    const { w, log } = await npmDuringSweep(async (run) => {
      if (busy) run.pause();
      if (to === "group") run.signalGroup(signal);
      else run.signalNpm(signal);
      await sleep(400);
      run.signalGroup(signal); // still the same stop
      await sleep(1_000);
      expect(await run.ended(0)).toBe("still running");
    });
    expect(await w.ended(10_000), w.output()).toBe(0);
    expect(log()).toMatch(/"outcome":"ok".*"check_snapshots":1/);
    expect(await expiredRows()).toBe(0);
    expect(await queue.getActiveCount()).toBe(0);
  });

  it("SEC-checker-ui-p7-1: the worker is paused for 2.5 s after the first signal: a second one within 2 s still counts as the same stop", async () => {
    const { w, log } = await npmDuringSweep(async (run) => {
      run.signalGroup("INT");
      await sleep(200);
      run.pause(2_500);
      await sleep(1_000);
      run.signalGroup("INT");
      await sleep(2_500);
      expect(await run.ended(0)).toBe("still running");
    });
    expect(await w.ended(10_000), w.output()).toBe(0);
    expect(log()).toMatch(/"outcome":"ok".*"check_snapshots":1/);
  });

  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p7-1: npm run, SIG%s to the group while idle: exit code 0", async (signal) => {
    const w = npmStart();
    await npmReady(w);
    await sleep(500);
    w.signalGroup(signal);
    expect(await w.ended(5_000), w.output()).toBe(0);
  });

  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p7-1, p8-1: npm run, SIG%s to the group before the first contact with Redis: ends at once, not with 0", async (signal) => {
    const proxy = await redisProxy();
    proxy.silence();
    const w = npmStart(proxy.url);
    await sleep(2_500);
    w.signalGroup(signal);
    expect(await w.ended(1_500), w.output()).toBe(`SIG${signal}`);
  });

  it.each(["TERM", "INT"] as const)("SEC-checker-ui-p7-1: a person can end it: another SIG%s after 2 s stops a running sweep at once", async (signal) => {
    const { log } = await npmDuringSweep(async (run) => {
      run.signalGroup(signal);
      await sleep(2_300);
      expect(await run.ended(0)).toBe("still running");
      run.signalGroup(signal);
      expect(await run.ended(1_500)).toBe(`SIG${signal}`);
    });
    expect(log()).not.toContain("retention_sweep");
  });
});
