import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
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

/** An empty database with Supabase's default privileges: anon/authenticated get every new object in public. */
async function createSupabaseLikeDb(): Promise<TestDb> {
  const d = await createTestDb({ migrate: false });
  for (const kind of ["TABLES", "FUNCTIONS", "SEQUENCES"]) {
    await d.db.query(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON ${kind} TO anon, authenticated`);
  }
  await d.db.query("GRANT USAGE ON SCHEMA public TO anon, authenticated");
  return d;
}

beforeAll(async () => {
  admin = createDb(loadEnv().DATABASE_URL!, { max: 1 });
  for (const role of ["anon", "authenticated"]) {
    const exists = await admin.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [role]);
    if (exists.rows.length === 0) {
      await admin.query(`CREATE ROLE ${role} NOLOGIN`);
      created.push(role);
    }
  }
  t = await createSupabaseLikeDb();
  // The migration run (with default-privileges.sql and roles.sql) must take the default grants away again.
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

  /**
   * J-2 (SEC-checker-ui-r3-1, DA A-2): objects of a LATER migration are closed on both paths. "fresh"
   * runs 0001 and 0002 in one migrate() call, so the default privileges must be revoked before any
   * migration, not after the last one. roles.sql names only the 0001 tables, so nothing else closes them.
   */
  it.each(["fresh", "incremental"])("J-2: a later table, view and function are closed on the %s path", async (kind) => {
    const LATER = `
      CREATE TABLE later_findings (id int, expires_at timestamptz NOT NULL);
      CREATE VIEW later_overview AS SELECT id, recipient_key, status FROM report_requests;
      CREATE FUNCTION later_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
      CREATE SEQUENCE later_seq;`;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-j2-"));
    const d = await createSupabaseLikeDb();
    try {
      const opts = { migrationsDir: dir, rolesFile: path.join(DB_DIR, "roles.sql") };
      fs.copyFileSync(path.join(DB_DIR, "migrations", "0001_checker_ui.sql"), path.join(dir, "0001_checker_ui.sql"));
      if (kind === "incremental") expect(await migrate(d.db, opts)).toEqual(["0001_checker_ui"]);
      fs.writeFileSync(path.join(dir, "0002_later.sql"), LATER);
      expect(await migrate(d.db, opts)).toEqual(kind === "fresh" ? ["0001_checker_ui", "0002_later"] : ["0002_later"]);

      const { rows } = await d.db.query<{ held: string }>(
        `SELECT r.role || ' ' || p.priv || ' ' || o.obj AS held
           FROM unnest(ARRAY['anon', 'authenticated', 'qr_web', 'qr_maintenance']) AS r(role)
           CROSS JOIN unnest(ARRAY['later_findings', 'later_overview']) AS o(obj)
           CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) AS p(priv)
          WHERE has_table_privilege(r.role, 'public.' || o.obj, p.priv)
         UNION ALL
         SELECT r.role || ' EXECUTE later_fn' FROM unnest(ARRAY['anon', 'authenticated', 'qr_web', 'qr_maintenance']) AS r(role)
          WHERE has_function_privilege(r.role, 'public.later_fn()', 'EXECUTE')
         UNION ALL
         SELECT r.role || ' USAGE later_seq' FROM unnest(ARRAY['anon', 'authenticated', 'qr_web', 'qr_maintenance']) AS r(role)
          WHERE has_sequence_privilege(r.role, 'public.later_seq', 'USAGE')`,
      );
      expect(rows.map((r) => r.held)).toEqual([]);
      // Not only the catalog: the statements themselves are refused.
      for (const [role, sql] of [
        ["anon", "SELECT * FROM later_overview"],
        ["authenticated", "DELETE FROM later_findings"],
        ["anon", "SELECT later_fn()"],
        ["qr_web", "SELECT later_fn()"],
      ] as const) {
        const attempt = d.db.transaction(async (tx) => {
          await tx.query(`SET LOCAL ROLE ${role}`);
          await tx.query(sql);
        });
        await expect(attempt, `${role}: ${sql}`).rejects.toMatchObject({ code: "42501" });
      }
    } finally {
      await d.drop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  /**
   * FU-2 (SEC-checker-ui-fu-2): a login with CREATE on schema public could plant a function that
   * PostgreSQL prefers to the variadic pg_catalog.format; the next migrate() ran it as the owner.
   */
  it.each(["default-privileges.sql and roles.sql", "roles.sql on an already migrated database"])(
    "SEC-checker-ui-fu-2: a planted public.format(text, text) is never called (%s)",
    async (kind) => {
      const d = await createSupabaseLikeDb();
      try {
        const opts = { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") };
        const incremental = kind.startsWith("roles.sql");
        if (incremental) await migrate(d.db, opts);
        await d.db.query(`CREATE FUNCTION public.format(text, text) RETURNS text LANGUAGE plpgsql
                          AS $$ BEGIN RAISE EXCEPTION 'planted format() was called'; END $$`);
        // Control: an unqualified call really resolves to the planted function.
        await expect(d.db.query("SELECT format('%I', 'x'::text)")).rejects.toThrow("planted format() was called");
        expect(await migrate(d.db, opts)).toEqual(incremental ? [] : ["0001_checker_ui"]);
      } finally {
        await d.drop();
      }
    },
  );

  /**
   * FU-3 / J-7 (SEC-checker-ui-fu-3 case 1): keeps the README and ADR 0003 sentence about extensions
   * true. The functions of a trusted extension created by a non-superuser belong to the bootstrap
   * superuser, so the migration owner's default privileges do not close them.
   */
  it("SEC-checker-ui-fu-3: with a non-superuser owner, functions of a trusted extension stay executable; the owner's own do not", async () => {
    const owner = `qr_fu3_${randomBytes(4).toString("hex")}`;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-fu3-"));
    const d = await createTestDb({ migrate: false });
    let ownerDb: Db | undefined;
    try {
      await admin.query(`CREATE ROLE ${owner} LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS`);
      await admin.query(`GRANT qr_web, qr_maintenance TO ${owner} WITH ADMIN OPTION`);
      await admin.query(`ALTER DATABASE ${d.name} OWNER TO ${owner}`);
      fs.copyFileSync(path.join(DB_DIR, "migrations", "0001_checker_ui.sql"), path.join(dir, "0001_checker_ui.sql"));
      fs.writeFileSync(
        path.join(dir, "0002_extension.sql"),
        "CREATE EXTENSION pgcrypto;\nCREATE FUNCTION own_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';",
      );
      const u = new URL(d.url);
      u.username = owner;
      u.password = "";
      ownerDb = createDb(u.toString(), { max: 1 });
      expect(await migrate(ownerDb, { migrationsDir: dir, rolesFile: path.join(DB_DIR, "roles.sql") })).toEqual(["0001_checker_ui", "0002_extension"]);

      const facts = async (fn: string) =>
        (
          await d.db.query<{ mine: boolean; web: boolean; anon: boolean }>(
            `SELECT pg_get_userbyid(proowner) = $2 AS mine, has_function_privilege('qr_web', oid, 'EXECUTE') AS web,
                    has_function_privilege('anon', oid, 'EXECUTE') AS anon FROM pg_proc WHERE oid = $1::regprocedure`,
            [fn, owner],
          )
        ).rows[0];
      expect(await facts("public.gen_random_bytes(integer)")).toEqual({ mine: false, web: true, anon: true });
      expect(await facts("public.own_fn()")).toEqual({ mine: true, web: false, anon: false });
    } finally {
      await ownerDb?.end();
      await d.drop();
      await admin.query(`DROP ROLE IF EXISTS ${owner}`);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("roles.sql is idempotent", async () => {
    await migrate(t.db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
    expect(await runAs("anon", "SELECT * FROM check_snapshots")).toBe("denied");
  });
});
