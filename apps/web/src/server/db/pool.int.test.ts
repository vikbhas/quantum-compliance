import { randomUUID } from "node:crypto";
import net from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createDb, type Db, type Queryable } from "./pool";
import { createTestDb, dbProxy, fatalMessage, testPool, type DbProxy, type TestDb } from "./testing";

let t: TestDb;
const cleanups: (() => Promise<unknown>)[] = [];

beforeAll(async () => {
  t = await createTestDb({ migrate: false });
  await t.db.query("CREATE TABLE public.probe (id uuid PRIMARY KEY)");
});
afterAll(async () => t?.drop());
afterEach(async () => {
  for (const undo of cleanups.splice(0).reverse()) await undo();
});

/** The app's own pool. */
function appPool(url = t.url, max = 1): Db {
  const db = createDb(url, { max });
  cleanups.push(() => db.end());
  return db;
}
async function proxied(hooks: Parameters<typeof dbProxy>[1]) {
  const p = await dbProxy(t.url, hooks);
  cleanups.push(() => p.close());
  return p.url;
}
const pidOf = async (q: Queryable) => (await q.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;
/** Ends the session, waits until the server has closed it and this process has had time to see it. */
async function terminate(pid: number) {
  await t.db.query("SELECT pg_terminate_backend($1, 5000)", [pid]);
  await sleep(100);
}
const insert = (q: Queryable, id: string) => q.query("INSERT INTO public.probe VALUES ($1)", [id]);
const stored = async (id: string) => (await t.db.query("SELECT 1 FROM public.probe WHERE id = $1", [id])).rows.length === 1;

/** An `error` event without a listener is an uncaught exception: Vitest reports it and fails the run, whatever the tests expect. */
describe("SEC-checker-ui-p3-6: the server ends a connection of the pool", () => {
  it("in a transaction, between two queries: the call rejects, nothing is stored, the next query uses a new connection", async () => {
    const db = appPool();
    const id = randomUUID();
    let pid = 0;
    const call = db.transaction(async (tx) => {
      await insert(tx, id);
      pid = await pidOf(tx);
      await terminate(pid);
      return "done"; // fn itself never sees the loss: only COMMIT can report it
    });
    await expect(call).rejects.toThrow();
    expect(await stored(id)).toBe(false);
    expect(await pidOf(db)).not.toBe(pid);
  });

  it("in a transaction, during a query: the call rejects with the server's error", async () => {
    const db = appPool();
    const call = db.transaction(async (tx) => {
      const pid = await pidOf(tx);
      const ended = sleep(100).then(() => terminate(pid));
      try {
        await tx.query("SELECT pg_sleep(4)");
      } finally {
        await ended;
      }
    });
    await expect(call).rejects.toMatchObject({ code: "57P01" });
    expect((await db.query("SELECT 1 AS ok")).rows).toEqual([{ ok: 1 }]);
  });

  it("during a single query, and while idle in the pool", async () => {
    const db = appPool();
    const pid = await pidOf(db);
    const running = expect(db.query("SELECT pg_sleep(4)")).rejects.toMatchObject({ code: "57P01" });
    await sleep(100);
    await terminate(pid);
    await running;
    const idle = await pidOf(db);
    expect(idle).not.toBe(pid);
    await terminate(idle);
    expect(await pidOf(db)).not.toBe(idle);
  });

  it.each([
    ["before the server got it: nothing is stored", false],
    ["after the server ran it: the change is stored, and the call still rejects", true],
  ])("connection lost during COMMIT, %s", async (_name, reachesServer) => {
    let committing = false;
    const url = await proxied({
      toServer: (d, { client, server }) => {
        if (!d.includes("COMMIT\0")) return void server.write(d);
        committing = true;
        if (reachesServer) server.write(d);
        else client.destroy();
      },
      toClient: (d, { client }) => void (committing ? client.destroy() : client.write(d)),
    });
    const db = appPool(url);
    const id = randomUUID();
    await expect(db.transaction((tx) => insert(tx, id))).rejects.toThrow("Connection terminated unexpectedly");
    committing = false;
    expect(await stored(id)).toBe(reachesServer);
    expect((await db.query("SELECT 1 AS ok")).rows).toEqual([{ ok: 1 }]);
  });

  it("ROLLBACK fails while the socket is still open: a waiting caller does not get that connection", async () => {
    let first = true;
    const url = await proxied({
      toServer: (d, { client, server }) => {
        if (!first || !d.includes("ROLLBACK\0")) return void server.write(d);
        first = false;
        client.write(fatalMessage());
        setTimeout(() => client.destroy(), 300);
      },
    });
    const db = appPool(url);
    const failing = expect(db.transaction(() => Promise.reject(new Error("app error")))).rejects.toThrow("app error");
    const waiting = db.query("SELECT 1 AS ok"); // max 1: queued until the first call releases its client
    await failing;
    expect((await waiting).rows).toEqual([{ ok: 1 }]);
    await sleep(400);
  });

  it("the end of the session arrives together with the end of the login: the call rejects", async () => {
    let first = true;
    const url = await proxied({
      toClient: (d, { client }) => {
        // ReadyForQuery ("Z", length 5, "I") ends the login. One TCP segment can hold it and the FATAL message.
        if (!first || !d.subarray(-6).equals(Buffer.from([0x5a, 0, 0, 0, 5, 0x49]))) return void client.write(d);
        first = false;
        client.end(Buffer.concat([d, fatalMessage()]));
      },
    });
    const db = appPool(url);
    await expect(db.transaction((tx) => tx.query("SELECT 1"))).rejects.toThrow();
    await sleep(50);
    expect((await db.query("SELECT 1 AS ok")).rows).toEqual([{ ok: 1 }]);
  });

  it("COMMIT of a transaction that the server had already aborted is not a success", async () => {
    const db = appPool();
    const id = randomUUID();
    const call = db.transaction(async (tx) => {
      await insert(tx, id);
      await tx.query("SELECT 1/0").catch(() => {}); // a caller that ignores an error
    });
    await expect(call).rejects.toThrow("rolled back");
    expect(await stored(id)).toBe(false);
  });
});

/**
 * SEC-checker-ui-p6-1: packets are lost without a message and the sockets stay open, so only the pool's own limit can end the wait.
 * Concurrent, because every case has to wait for the limit; so these cases clean up themselves.
 */
describe.concurrent("SEC-checker-ui-p6-1: a connection goes silent", () => {
  /** Runs fn on the app's own pool (one connection) through a proxy. */
  async function through(hooks: Parameters<typeof dbProxy>[1], fn: (db: Db, proxy: DbProxy) => Promise<void>) {
    const proxy = await dbProxy(t.url, hooks);
    const db = createDb(proxy.url, { max: 1 });
    try {
      await fn(db, proxy);
    } finally {
      await db.end();
      await proxy.close();
    }
  }
  /** The call must reject by itself, not because the proxy closes something. */
  async function rejects(call: Promise<unknown>, limitMs: number, message: string | RegExp = "Query read timeout") {
    const started = Date.now();
    const outcome = await Promise.race([call.then(() => "a success", (e: Error) => e), sleep(18_000, "no answer")]);
    expect(outcome).toBeInstanceOf(Error);
    expect((outcome as Error).message).toMatch(message);
    const waited = Date.now() - started;
    expect(waited).toBeGreaterThan(6_500);
    expect(waited).toBeLessThan(limitMs + 1_500);
  }

  it.each([
    ["a single query that never arrives", "INSERT INTO", false, 7_000],
    ["a single query that the server runs", "INSERT INTO", true, 7_000],
    ["BEGIN", "BEGIN ISOLATION", false, 14_000],
    ["a query in a transaction", "INSERT INTO", true, 14_000],
    ["COMMIT that never arrives", "COMMIT\0", false, 14_000],
    ["COMMIT that the server runs: the change is stored, and the call still rejects", "COMMIT\0", true, 14_000],
  ])("from %s on: the call rejects, and the next one gets a new connection", async (name, silentFrom, delivered, limitMs) => {
    await through({ silentFrom, delivered }, async (db, proxy) => {
      const id = randomUUID();
      const single = name.startsWith("a single");
      const pid = await pidOf(db);
      await rejects(single ? insert(db, id) : db.transaction((tx) => insert(tx, id)), limitMs);
      expect(proxy.isSilent()).toBe(true);
      proxy.restore();
      expect(await pidOf(db)).not.toBe(pid);
      expect(await stored(id)).toBe(delivered && name !== "a query in a transaction");
    });
  });

  it("from ROLLBACK on: the caller gets the first error after 7 s, and the next call gets a new connection", async () => {
    await through({ silentFrom: "ROLLBACK\0" }, async (db, proxy) => {
      await rejects(db.transaction(() => Promise.reject(new Error("app error"))), 7_000, "app error");
      proxy.restore();
      expect((await db.query("SELECT 1 AS ok")).rows).toEqual([{ ok: 1 }]);
    });
  });

  it.each([
    ["a query that the server runs", "SELECT 2", true],
    ["COMMIT that never arrives", "COMMIT\0", false],
    ["ROLLBACK", "ROLLBACK\0", false],
  ])("JUDGE-checker-ui-p7-6: silent from %s on: the server frees the locks after 30 s, although the network stays silent", { timeout: 60_000 }, async (name, silentFrom, delivered) => {
    await through({ silentFrom, delivered }, async (db, proxy) => {
      const id = randomUUID();
      await insert(t.db, id);
      const call = db.transaction(async (tx) => {
        await tx.query("SELECT 1 FROM public.probe WHERE id = $1 FOR UPDATE", [id]);
        if (name === "ROLLBACK") throw new Error("app error");
        await tx.query("SELECT 2");
      });
      await expect(call).rejects.toThrow();
      const locked = "SELECT 1 FROM public.probe WHERE id = $1 FOR UPDATE NOWAIT";
      await expect(t.db.query(locked, [id])).rejects.toMatchObject({ code: "55P03" });
      const started = Date.now();
      await vi.waitFor(() => t.db.query(locked, [id]), { timeout: 32_000, interval: 250 });
      expect(Date.now() - started).toBeGreaterThan(10_000); // the server's limit, not the end of the call
      expect(proxy.isSilent()).toBe(true);
    });
  });

  it("JUDGE-checker-ui-p7-6: a transaction that waits 25 s for something else is not ended", { timeout: 60_000 }, async () => {
    const db = createDb(t.url, { max: 1 });
    try {
      const id = randomUUID();
      await db.transaction(async (tx) => {
        await insert(tx, id);
        await sleep(25_000);
      });
      expect(await stored(id)).toBe(true);
    } finally {
      await db.end();
    }
  });

  it("JUDGE-checker-ui-p7-6: one that waits longer than 30 s: the server ends it, the call rejects, nothing is stored, and the client is not used again", { timeout: 60_000 }, async () => {
    const db = createDb(t.url, { max: 1 });
    try {
      const id = randomUUID();
      let pid = 0;
      const call = db.transaction(async (tx) => {
        await insert(tx, id);
        pid = await pidOf(tx);
        await sleep(31_000); // the server's message arrives while no query runs
      });
      await expect(call).rejects.toThrow();
      expect(await stored(id)).toBe(false);
      expect(await pidOf(db)).not.toBe(pid);
    } finally {
      await db.end();
    }
  });

  it("JUDGE-checker-ui-p7-6: the limit ends with the transaction: a pooled connection does not keep it", async () => {
    const db = createDb(t.url, { max: 1 });
    try {
      const limit = (q: Queryable) => q.query<{ v: string }>("SELECT current_setting('idle_in_transaction_session_timeout') AS v").then((r) => r.rows[0]!.v);
      const before = await limit(db);
      expect(await db.transaction(limit)).toBe("30s");
      expect(await limit(db)).toBe(before);
    } finally {
      await db.end();
    }
  });

  it("while it is idle in the pool: the next call rejects, the one after it works", async () => {
    await through({}, async (db, proxy) => {
      const pid = await pidOf(db);
      proxy.silence();
      await rejects(db.query("SELECT 1"), 7_000);
      proxy.restore();
      expect(await pidOf(db)).not.toBe(pid);
    });
  });

  it("the answer comes after the limit, while ROLLBACK waits: the call still rejects, and the connection is clean for the next one", async () => {
    let held = false;
    let first = true;
    await through(
      {
        toServer: (d, { server }) => {
          if (first && d.includes("COMMIT\0")) [held, first] = [true, false];
          server.write(d);
        },
        toClient: (d, { client }) => {
          setTimeout(() => client.write(d), held ? 9_000 : 0);
          held = false;
        },
      },
      async (db) => {
        const id = randomUUID();
        const pid = await pidOf(db);
        await rejects(db.transaction((tx) => insert(tx, id)), 9_000);
        expect(await stored(id)).toBe(true);
        expect(await pidOf(db)).toBe(pid);
        const next = randomUUID();
        await db.transaction((tx) => insert(tx, next));
        expect(await stored(next)).toBe(true);
      },
    );
  });

  it("a slow query that works is not cut off: 4.5 s in the app; two statements of 4 s each only with the limit of db:migrate", async () => {
    const app = createDb(t.url, { max: 2 });
    const migration = createDb(t.url, { max: 1, queryTimeoutMillis: 60_000 });
    const two = "SELECT pg_sleep(4); SELECT pg_sleep(4)"; // like a migration file; the server counts its 5 s per statement
    try {
      const slow = app.query("SELECT pg_sleep(4.5)::text AS done");
      const cut = expect(app.query(two)).rejects.toThrow("Query read timeout");
      await migration.query(two);
      expect((await slow).rows).toHaveLength(1);
      await cut;
    } finally {
      await app.end();
      await migration.end();
    }
  });
});

it("SEC-checker-ui-p6-1: the operating system probes idle connections after 10 s", async () => {
  const spy = vi.spyOn(net.Socket.prototype, "setKeepAlive");
  try {
    await appPool().query("SELECT 1");
    expect(spy.mock.calls).toContainEqual([true, 10_000]);
  } finally {
    spy.mockRestore();
  }
});

describe("JUDGE-checker-ui-p5-4: new connections that need more than 2 s", () => {
  const eight = (db: Db) => Promise.all(Array.from({ length: 8 }, () => db.transaction((tx) => insert(tx, randomUUID()))));

  it("the tests' own pool waits: 8 concurrent transactions finish", async () => {
    const db = testPool(await proxied({ connectDelayMs: 2_500 }));
    cleanups.push(() => db.end());
    await db.query("SELECT 1"); // one idle client, as in the failed run
    expect(await eight(db)).toHaveLength(8);
  });

  it("the app's pool gives up after 2 s, so that a visitor gets an answer", async () => {
    const db = appPool(await proxied({ connectDelayMs: 6_000 }), 10);
    const started = Date.now();
    await expect(db.query("SELECT 1")).rejects.toThrow(/timeout/);
    const waited = Date.now() - started;
    expect(waited).toBeGreaterThan(1_500);
    expect(waited).toBeLessThan(5_000);
  });

  it("the test database is addressed without a name lookup", () => {
    expect(new URL(t.url).hostname).not.toBe("localhost");
  });
});
