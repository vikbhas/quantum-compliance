/**
 * Red-team PoC, checker-ui round 3: startup role-guard bypasses on real Postgres (loopback).
 * Each case shows what the login can really do, then asserts the SECURE verdict. A FAILING test = the guard was bypassed.
 */
import path from "node:path";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { databaseUrlProblem } from "@/lib/database-url";
import { migrate } from "@/server/db/migrate";
import { createDb, type Db } from "@/server/db/pool";
import { checkSessionRole } from "@/server/db/role-guard";

const ROOT = path.resolve(process.cwd(), "../..");
const DB = "qr_rt3_int";
const ADMIN = "postgres://127.0.0.1:5432/postgres";
const OWNER_URL = `postgres://127.0.0.1:5432/${DB}`;
const ATTRS = "LOGIN NOSUPERUSER NOBYPASSRLS";
let owner: Db;

async function admin(text: string) {
  const c = new pg.Client({ connectionString: ADMIN });
  await c.connect();
  try { return await c.query(text); } finally { await c.end(); }
}
const url = (role: string) => `postgres://${role}@127.0.0.1:5432/${DB}`;
async function guardFor(role: string) {
  const db = createDb(url(role), { max: 1 });
  try { return await checkSessionRole(db); } finally { await db.end(); }
}
async function as<T>(role: string, fn: (c: pg.Client) => Promise<T>): Promise<T> {
  const c = new pg.Client({ connectionString: url(role) });
  await c.connect();
  try { return await fn(c); } finally { await c.end(); }
}
async function webLogin(name: string, ...grants: string[]) {
  await owner.query(`CREATE ROLE ${name} ${ATTRS}`);
  await owner.query(`GRANT qr_web TO ${name}`);
  for (const g of grants) await owner.query(g);
  return name;
}
const seed = () =>
  owner.query(`INSERT INTO check_snapshots (check_id, host, result, created_at, expires_at)
    VALUES (gen_random_uuid(), 'a.corp-fixture.eu', '{}'::jsonb, now(), now() + interval '1 day')`);
/** Runs sql after SET ROLE in a rolled-back transaction; returns the row count. */
const roleRows = (login: string, target: string, sql: string) =>
  as(login, async (c) => {
    await c.query("BEGIN");
    await c.query(`SET LOCAL ROLE ${target}`);
    const n = (await c.query(sql)).rowCount ?? 0;
    await c.query("ROLLBACK");
    return n;
  });

const dropAll = async () => {
  await admin(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
  for (const { rolname } of (await admin("SELECT rolname FROM pg_roles WHERE rolname LIKE 'rt3\\_%'")).rows) await admin(`DROP ROLE ${rolname}`);
};
beforeAll(async () => {
  await dropAll();
  await admin(`CREATE DATABASE ${DB}`);
  owner = createDb(OWNER_URL, { max: 4 });
  await migrate(owner, { migrationsDir: path.join(ROOT, "db/migrations"), rolesFile: path.join(ROOT, "db/roles.sql") });
  // Tables belong to a non-superuser migration role, as on a managed Postgres.
  await owner.query("CREATE ROLE rt3_owner NOLOGIN NOSUPERUSER NOBYPASSRLS");
  for (const t of ["check_snapshots", "share_links", "report_requests", "schema_migrations"]) await owner.query(`ALTER TABLE ${t} OWNER TO rt3_owner`);
  await seed();
});
afterAll(async () => { await owner?.end(); await dropAll(); });

describe("RT3-5 controls: round-2 bypasses and the intended login", () => {
  it("plain qr_web member is safe", async () => expect(await guardFor(await webLogin("rt3_plain"))).toEqual({ safe: true }));
  it("pg_write_all_data refused", async () => expect((await guardFor(await webLogin("rt3_wad", "GRANT pg_write_all_data TO rt3_wad"))).safe).toBe(false));
  it("inheriting qr_maintenance member refused", async () => expect((await guardFor(await webLogin("rt3_mnt", "GRANT qr_maintenance TO rt3_mnt"))).safe).toBe(false));
  it("NOINHERIT owner member refused", async () => expect((await guardFor(await webLogin("rt3_own", "GRANT rt3_owner TO rt3_own WITH INHERIT FALSE"))).safe).toBe(false));
  it("nested NOINHERIT chain to the owner refused", async () => {
    await owner.query("CREATE ROLE rt3_mid NOLOGIN");
    await owner.query("GRANT rt3_owner TO rt3_mid WITH INHERIT FALSE");
    expect((await guardFor(await webLogin("rt3_nest", "GRANT rt3_mid TO rt3_nest WITH INHERIT FALSE"))).safe).toBe(false);
  });
});

describe("RT3-6 SET ROLE reachability the guard does not evaluate", () => {
  it("NOINHERIT member of qr_maintenance: SET ROLE deletes rows", async () => {
    const r = await webLogin("rt3_mnt_ni", "GRANT qr_maintenance TO rt3_mnt_ni WITH INHERIT FALSE");
    expect(await roleRows(r, "qr_maintenance", "DELETE FROM check_snapshots"), "precondition").toBeGreaterThan(0);
    expect((await guardFor(r)).safe).toBe(false);
  });
  it("member of a BYPASSRLS role with table grants (Supabase service_role shape): SET ROLE deletes rows", async () => {
    await owner.query("CREATE ROLE rt3_service NOLOGIN BYPASSRLS");
    await owner.query("GRANT ALL ON check_snapshots, share_links, report_requests TO rt3_service");
    const r = await webLogin("rt3_authenticator", "GRANT rt3_service TO rt3_authenticator WITH INHERIT FALSE");
    expect(await roleRows(r, "rt3_service", "DELETE FROM check_snapshots"), "precondition").toBeGreaterThan(0);
    expect((await guardFor(r)).safe).toBe(false);
  });
  it("member of a superuser role: SET ROLE becomes superuser", async () => {
    await owner.query("CREATE ROLE rt3_super NOLOGIN SUPERUSER");
    const r = await webLogin("rt3_su", "GRANT rt3_super TO rt3_su WITH INHERIT FALSE");
    expect(await roleRows(r, "rt3_super", "SELECT 1 FROM pg_authid LIMIT 1"), "precondition").toBe(1);
    expect((await guardFor(r)).safe).toBe(false);
  });
  it("control: ALTER ROLE ... SET role does not mask a superuser login (PostgreSQL does not apply it at login)", async () => {
    await owner.query("CREATE ROLE rt3_masked LOGIN SUPERUSER");
    await owner.query("ALTER ROLE rt3_masked SET role = 'qr_web'");
    expect(await as("rt3_masked", async (c) => (await c.query("SELECT current_user::text AS u")).rows[0].u)).toBe("rt3_masked");
    expect(await guardFor("rt3_masked")).toEqual({ safe: false, reason: "superuser" });
  });
});

describe("RT3-7 predefined roles and column/sequence/schema privileges", () => {
  it.each(["pg_execute_server_program", "pg_write_server_files", "pg_read_server_files"])("member of %s is refused", async (p) => {
    const name = `rt3_${p.slice(3, 16)}`;
    expect((await guardFor(await webLogin(name, `GRANT ${p} TO ${name}`))).safe).toBe(false);
  });
  it("column-level REFERENCES grant is refused", async () => {
    const r = await webLogin("rt3_col", "GRANT REFERENCES (id) ON check_snapshots TO rt3_col");
    const has = await owner.query<{ ok: boolean }>("SELECT has_any_column_privilege('rt3_col', 'check_snapshots', 'REFERENCES') AS ok");
    expect(has.rows[0]!.ok, "precondition").toBe(true);
    expect((await guardFor(r)).safe).toBe(false);
  });
  it("no checker-ui table owns a sequence (nothing to abuse)", async () => {
    expect((await owner.query("SELECT 1 FROM pg_class WHERE relkind = 'S' AND relnamespace = 'public'::regnamespace")).rows).toEqual([]);
  });
  it("write access to schema_migrations (INSERT/UPDATE) is refused", async () => {
    expect((await guardFor(await webLogin("rt3_mig", "GRANT INSERT, UPDATE ON schema_migrations TO rt3_mig"))).safe).toBe(false);
  });
  it("DATABASE_URL cannot smuggle a role switch through options=", () => {
    expect(databaseUrlProblem("postgres://u@127.0.0.1:5432/x?options=-c%20role%3Dqr_web")).not.toBeNull();
  });
});
