import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadEnv } from "@/lib/env";
import { migrate } from "./migrate";
import { createDb, type Db } from "./pool";
import { DB_DIR, createTestDb, type TestDb } from "./testing";

/**
 * E1: Supabase-style anon/authenticated roles get nothing; qr_web and qr_maintenance get
 * exactly their privileges. Uses SET ROLE inside a rolled-back transaction, so the connecting
 * role must be a superuser (CI service and local dev).
 */
let t: TestDb;
let admin: Db;
const created: string[] = [];

beforeAll(async () => {
  admin = createDb(loadEnv().DATABASE_URL!, { max: 1 });
  for (const role of ["anon", "authenticated"]) {
    const exists = await admin.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [role]);
    if (exists.rows.length === 0) {
      await admin.query(`CREATE ROLE ${role} NOLOGIN`);
      created.push(role);
    }
  }
  t = await createTestDb({ migrate: false });
  // Simulate Supabase default privileges: anon/authenticated get every new table...
  await t.db.query("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated");
  await t.db.query("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated");
  await t.db.query("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated");
  await t.db.query("GRANT USAGE ON SCHEMA public TO anon, authenticated");
  // ...and the migration run (with roles.sql) must take them away again.
  await migrate(t.db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
  await t.db.query(
    `INSERT INTO check_snapshots (check_id, host, result, created_at, expires_at)
     VALUES (gen_random_uuid(), 'example.com', '{}'::jsonb, now(), now() + interval '1 day')`,
  );
});

afterAll(async () => {
  await t?.drop();
  for (const role of created) await admin.query(`DROP ROLE IF EXISTS ${role}`);
  await admin?.end();
});

/** Runs sql as `role` in a transaction that is always rolled back. */
async function runAs(role: string, sql: string): Promise<"ok" | "denied" | number> {
  try {
    return await t.db.transaction(async (tx) => {
      await tx.query(`SET LOCAL ROLE ${role}`);
      const res = await tx.query(sql);
      throw Object.assign(new Error("rollback"), { result: res.rows.length });
    });
  } catch (e) {
    const err = e as { code?: string; result?: number };
    if (err.code === "42501") return "denied";
    if (typeof err.result === "number") return err.result;
    throw e;
  }
}

describe("E1: database roles and RLS", () => {
  it.each(["anon", "authenticated"])("%s can read or write nothing", async (role) => {
    for (const table of ["check_snapshots", "share_links", "report_requests", "schema_migrations"]) {
      expect(await runAs(role, `SELECT * FROM ${table}`), `${role} ${table}`).toBe("denied");
    }
    expect(await runAs(role, "DELETE FROM report_requests")).toBe("denied");
  });

  it("qr_web: SELECT/INSERT/UPDATE (RLS policy lets it see rows); DELETE on no table (M-1(b))", async () => {
    expect(await runAs("qr_web", "SELECT * FROM check_snapshots")).toBe(1);
    expect(await runAs("qr_web", "UPDATE check_snapshots SET host = host RETURNING id")).toBe(1);
    expect(await runAs("qr_web", "DELETE FROM check_snapshots")).toBe("denied");
    expect(await runAs("qr_web", "DELETE FROM report_requests")).toBe("denied");
    expect(await runAs("qr_web", "DELETE FROM share_links")).toBe("denied");
    expect(await runAs("qr_web", "SELECT * FROM schema_migrations")).toBe("denied");
  });

  it("qr_maintenance: SELECT/DELETE only", async () => {
    expect(await runAs("qr_maintenance", "DELETE FROM check_snapshots WHERE expires_at < now() RETURNING id")).toBe(0);
    expect(await runAs("qr_maintenance", "UPDATE check_snapshots SET host = host")).toBe("denied");
    expect(await runAs("qr_maintenance", "INSERT INTO share_links (token_hash) VALUES ('\\x00')")).toBe("denied");
  });

  it("L-8 (SEC-checker-ui-9): a table created after roles.sql is not granted to anon/authenticated", async () => {
    await t.db.query("CREATE TABLE later_scanner_table (id int)");
    try {
      for (const role of ["anon", "authenticated"]) {
        const { rows } = await t.db.query<{ ok: boolean }>("SELECT has_table_privilege($1, 'public.later_scanner_table', 'SELECT') AS ok", [role]);
        expect(rows[0]?.ok, role).toBe(false);
      }
    } finally {
      await t.db.query("DROP TABLE later_scanner_table");
    }
  });

  it("F-6 (SEC-checker-ui-r2-3): a function created after roles.sql is not executable by qr_web, anon, authenticated or PUBLIC", async () => {
    // Created by the role that ran roles.sql (the migration owner), like a later migration.
    await t.db.query("CREATE FUNCTION later_scanner_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'");
    await t.db.query("CREATE SEQUENCE later_scanner_seq");
    try {
      for (const role of ["qr_web", "qr_maintenance", "anon", "authenticated"]) {
        const { rows } = await t.db.query<{ exec: boolean; seq: boolean }>(
          `SELECT has_function_privilege($1, 'public.later_scanner_fn()', 'EXECUTE') AS exec,
                  has_sequence_privilege($1, 'public.later_scanner_seq', 'USAGE') AS seq`,
          [role],
        );
        expect(rows[0], role).toEqual({ exec: false, seq: false });
      }
      expect(await runAs("qr_web", "SELECT later_scanner_fn()")).toBe("denied");
      expect(await runAs("anon", "SELECT later_scanner_fn()")).toBe("denied");
      const acl = await t.db.query<{ acl: string | null }>("SELECT proacl::text AS acl FROM pg_proc WHERE proname = 'later_scanner_fn'");
      // An explicit ACL without a PUBLIC (=X) entry; NULL would mean the built-in default (PUBLIC EXECUTE).
      expect(acl.rows[0]?.acl).not.toBeNull();
      expect(acl.rows[0]?.acl).not.toMatch(/(^|[{,])=X/);
    } finally {
      await t.db.query("DROP FUNCTION later_scanner_fn()");
      await t.db.query("DROP SEQUENCE later_scanner_seq");
    }
  });

  it("roles.sql is idempotent", async () => {
    await migrate(t.db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
    expect(await runAs("anon", "SELECT * FROM check_snapshots")).toBe("denied");
  });
});
