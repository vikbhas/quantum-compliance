import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDb, type Db } from "@/server/db/pool";
import { checkSessionRole } from "@/server/db/role-guard";
import { createTestDb, type TestDb } from "@/server/db/testing";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { PgSnapshotStore } from "@/server/checker-ui/snapshot-store";

/**
 * Round 3 (test-engineer). PROOFS of TE-checker-ui-r3-1: the guard calls these logins "safe".
 * Each test first shows the escalation works, then asserts the desired refusal (fails today).
 */
let t: TestDb;
const roles: string[] = [];

async function login(): Promise<string> {
  const r = `qr_r3_${randomBytes(5).toString("hex")}`;
  await t.db.query(`CREATE ROLE ${r} LOGIN NOSUPERUSER NOBYPASSRLS`);
  await t.db.query(`GRANT qr_web TO ${r}`);
  roles.push(r);
  return r;
}
function connect(r: string): Db {
  const u = new URL(t.url);
  u.username = r;
  u.password = "";
  return createDb(u.toString(), { max: 1 });
}
async function seed(): Promise<string> {
  return (await new PgSnapshotStore(t.db).upsert(loadFixture("grade-a.json", { scanId: randomUUID() }), new Date())).id;
}

beforeAll(async () => {
  t = await createTestDb();
});
afterAll(async () => {
  await t.db.query("ALTER SCHEMA public OWNER TO pg_database_owner").catch(() => {});
  for (const r of roles) {
    await t.db.query(`DROP OWNED BY ${r}`).catch(() => {});
    await t.db.query(`DROP ROLE IF EXISTS ${r}`).catch(() => {});
  }
  await t.drop();
});

describe("TE-checker-ui-r3-1: role guard blind spots", () => {
  it("control: a plain qr_web member is safe and can neither SET ROLE qr_maintenance nor DROP", async () => {
    const db = connect(await login());
    try {
      await expect(db.query("SET ROLE qr_maintenance")).rejects.toMatchObject({ code: "42501" });
      await expect(db.query("DROP TABLE share_links")).rejects.toMatchObject({ code: "42501" });
      expect(await checkSessionRole(db)).toEqual({ safe: true });
    } finally {
      await db.end();
    }
  });

  it("(a) PROOF: NOINHERIT member of qr_maintenance can SET ROLE and delete rows; must be refused", async () => {
    const r = await login();
    await t.db.query(`GRANT qr_maintenance TO ${r} WITH INHERIT FALSE`);
    const id = await seed();
    const db = connect(r);
    try {
      const deleted = await db.transaction(async (tx) => {
        await tx.query("SET LOCAL ROLE qr_maintenance");
        return (await tx.query("DELETE FROM check_snapshots WHERE id = $1", [id])).rowCount;
      });
      expect(deleted).toBe(1);
      expect((await checkSessionRole(db)).safe).toBe(false);
    } finally {
      await db.end();
    }
  });

  // The default role is simulated with SET ROLE on the same connection, so the test does not depend on
  // the server applying `ALTER ROLE ... SET role` at login (the local PostgreSQL 17.1 does not).
  it("(b) PROOF: a superuser session whose default role is qr_web hides session_user; must be refused", async () => {
    const r = await login();
    await t.db.query(`ALTER ROLE ${r} SUPERUSER`);
    const db = connect(r);
    try {
      await db.query("SET ROLE qr_web");
      const verdict = await checkSessionRole(db);
      const { rows } = await db.query<{ c: string; s: string }>("SELECT current_user::text AS c, session_user::text AS s");
      expect(rows[0]).toEqual({ c: "qr_web", s: r });
      await db.query("SET ROLE NONE");
      expect((await db.query<{ s: string }>("SELECT current_setting('is_superuser') AS s")).rows[0]!.s).toBe("on");
      expect(verdict.safe).toBe(false);
    } finally {
      await db.end();
    }
  });

  it("(c) PROOF: the owner of schema public can DROP a checker-ui table it does not own; must be refused", async () => {
    const r = await login();
    await t.db.query(`ALTER SCHEMA public OWNER TO ${r}`);
    const db = connect(r);
    try {
      await expect(
        db.transaction(async (tx) => {
          await tx.query("DROP TABLE share_links");
          const { rows } = await tx.query<{ x: string | null }>("SELECT to_regclass('public.share_links')::text AS x");
          throw new Error(`dropped=${rows[0]!.x === null}`); // roll back
        }),
      ).rejects.toThrow("dropped=true");
      expect((await checkSessionRole(db)).safe).toBe(false);
    } finally {
      await db.end();
    }
  });
});
