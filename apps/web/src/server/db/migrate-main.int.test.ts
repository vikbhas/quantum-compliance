import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { afterAll, describe, expect, it, vi } from "vitest";
import { migrate } from "./migrate";
import { dbMigrate } from "./migrate-run";
import { createDb } from "./pool";
import { createTestDb, dbProxy, type DbProxy, type TestDb } from "./testing";

afterAll(() => void vi.unstubAllEnvs());

/** Concurrent: a lost answer takes db:migrate two minutes (60 s for the query, 60 s for ROLLBACK). Every case has its own database. */
describe.concurrent("SEC-checker-ui-p6-1: npm run db:migrate and a network that goes silent", () => {
  async function through(hooks: Parameters<typeof dbProxy>[1], fn: (d: TestDb, proxy: DbProxy) => Promise<void>) {
    const d = await createTestDb({ migrate: false });
    const proxy = await dbProxy(d.url, hooks);
    try {
      await fn(d, proxy);
    } finally {
      await proxy.close();
      await d.drop();
    }
  }
  const tables = async (d: TestDb) => (await d.db.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public'")).rows.length;
  const line = (run: { stdout: string }) => JSON.parse(run.stdout.trim()) as Record<string, unknown>;

  it.each([
    ["the migration never arrives", "CREATE TABLE check_snapshots", false, 0],
    ["the server runs the migration, its answer is lost", "CREATE TABLE check_snapshots", true, 0],
    ["COMMIT never arrives", "COMMIT\0", false, 0],
    ["the server runs COMMIT, its answer is lost", "COMMIT\0", true, 4],
  ])("%s: `failed` within 2 minutes; the next run applies what is missing", { timeout: 180_000 }, async (_name, silentFrom, delivered, applied) => {
    await through({ silentFrom, delivered }, async (d, proxy) => {
      const run = await dbMigrate(proxy.url);
      expect(proxy.isSilent()).toBe(true);
      expect(line(run)).toMatchObject({ msg: "db_migrate", outcome: "failed" });
      expect(run).toMatchObject({ status: 1, stderr: "" });
      expect(run.ms).toBeGreaterThan(60_000);
      expect(run.ms).toBeLessThan(128_000);
      expect(await tables(d)).toBe(applied);
      await proxy.close(); // the server notices the loss; until then its session keeps the locks
      expect(line(await dbMigrate(d.url))).toMatchObject({ outcome: "ok", applied: applied ? "none" : "0001_checker_ui" });
    });
  });

  it("JUDGE-checker-ui-p7-6: the network stays silent: the next run fails while the lost session has the lock, and works half a minute later", { timeout: 180_000 }, async () => {
    await through({ silentFrom: "CREATE TABLE check_snapshots", delivered: true }, async (d, proxy) => {
      const lost = dbMigrate(proxy.url);
      await vi.waitFor(() => expect(proxy.isSilent()).toBe(true), { timeout: 15_000, interval: 50 });
      await sleep(1_000);
      expect(line(await dbMigrate(d.url))).toMatchObject({ outcome: "failed" });
      await sleep(33_000);
      expect(line(await dbMigrate(d.url))).toMatchObject({ outcome: "ok", applied: "0001_checker_ui" });
      expect(proxy.isSilent()).toBe(true);
      expect(line(await lost)).toMatchObject({ outcome: "failed" });
    });
  });

  it("JUDGE-checker-ui-p7-6: a migration file that runs for 36 s, longer than the limit for an idle transaction, is applied", { timeout: 90_000 }, async () => {
    const d = await createTestDb({ migrate: false });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-slow-"));
    const db = createDb(d.url, { max: 1, queryTimeoutMillis: 60_000 }); // as in migrate-main.ts
    try {
      fs.writeFileSync(path.join(dir, "0001_slow.sql"), `CREATE TABLE slow (id int);${" SELECT pg_sleep(4);".repeat(9)}`);
      expect(await migrate(db, { migrationsDir: dir })).toEqual(["0001_slow"]);
      expect((await d.db.query("SELECT 1 FROM pg_tables WHERE tablename = 'slow'")).rows).toHaveLength(1);
    } finally {
      await db.end();
      await d.drop();
      fs.rmSync(dir, { recursive: true });
    }
  });

  it("before the login: `failed` after the 2 s for a new connection", async () => {
    await through({}, async (_d, proxy) => {
      proxy.silence();
      const run = await dbMigrate(proxy.url);
      expect(line(run)).toMatchObject({ outcome: "failed" });
      expect(run.status).toBe(1);
      expect(run.ms).toBeLessThan(10_000);
    });
  });

  it("after the answer to COMMIT: `ok`, and the command ends although the server never confirms the end of the connection", async () => {
    await through({ silentFrom: "X\0\0\0\x04" }, async (d, proxy) => {
      const run = await dbMigrate(proxy.url);
      expect(proxy.isSilent()).toBe(true);
      expect(line(run)).toMatchObject({ outcome: "ok", applied: "0001_checker_ui" });
      expect(run.status).toBe(0);
      expect(run.ms).toBeLessThan(10_000);
      expect(await tables(d)).toBe(4);
    });
  });

  it("a migration that needs 9 s is not cut off", async () => {
    let slow = false;
    await through(
      {
        toServer: (b, { server }) => {
          slow ||= b.includes("CREATE TABLE check_snapshots");
          server.write(b);
        },
        toClient: (b, { client }) => {
          setTimeout(() => client.write(b), slow ? 9_000 : 0);
          slow = false;
        },
      },
      async (_d, proxy) => {
        const run = await dbMigrate(proxy.url);
        expect(run.ms).toBeGreaterThan(9_000);
        expect(line(run)).toMatchObject({ outcome: "ok", applied: "0001_checker_ui" });
      },
    );
  });
});
