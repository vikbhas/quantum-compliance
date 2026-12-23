import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { PgReportRequestStore } from "../checker-ui/report-request";
import { MAX_DOWNLOADS, MAX_SHARES_PER_SNAPSHOT } from "../checker-ui/retention-policy";
import { PgShareStore } from "../checker-ui/share";
import { PgSnapshotStore } from "../checker-ui/snapshot-store";
import { loadFixture } from "../checker-ui/store-contract";
import { hashToken, newConfirmToken, newShareToken } from "../checker-ui/tokens";
import { sweep } from "../retention/sweep";
import type { Db } from "./pool";
import { DB_DIR, createTestDb, testPool, type TestDb } from "./testing";

/**
 * SEC-checker-ui-g14-5: another login that may create schemas in the database plants look-alike tables, and operators that lie.
 * Every session is a real login. The attacker owns everything it planted; nothing in schema public changes.
 */
const TABLES = ["share_links", "report_requests", "check_snapshots"] as const;
const T0 = new Date("2026-12-14T12:00:00Z");
const D = 86_400_000;
const MIGRATION = fs.readFileSync(path.join(DB_DIR, "migrations", "0001_checker_ui.sql"), "utf8");

let t: TestDb;
let attacker: Db;
let attackerName: string;
const roles: string[] = [];
const cleanups: (() => Promise<unknown>)[] = [];

const urlFor = (login: string) => {
  const u = new URL(t.url);
  u.username = login;
  u.password = "";
  return u.toString();
};
async function newLogin(memberOf?: string): Promise<string> {
  const name = `qr_g15_${randomBytes(4).toString("hex")}`;
  await t.db.query(`CREATE ROLE ${name} LOGIN NOSUPERUSER NOBYPASSRLS`);
  roles.push(name);
  if (memberOf) await t.db.query(`GRANT ${memberOf} TO ${name}`);
  return name;
}

beforeAll(async () => {
  t = await createTestDb();
  attackerName = await newLogin();
  await t.db.query(`GRANT CREATE ON DATABASE ${t.name} TO ${attackerName}`);
  attacker = testPool(urlFor(attackerName), { max: 1 });
});
afterEach(async () => {
  for (const undo of cleanups.splice(0).reverse()) await undo();
  await t.db.query("DELETE FROM public.check_snapshots"); // cascades
});
afterAll(async () => {
  await attacker?.end();
  if (!t) return;
  for (const r of roles.reverse()) {
    await t.db.query(`DROP OWNED BY ${r} CASCADE`);
    await t.db.query(`DROP ROLE ${r}`);
  }
  await t.drop();
});

/** As the attacker: `schema` with the three tables, open to everyone, and operators and an aggregate that give wrong answers. */
async function plant(schema: string) {
  await attacker.query(`CREATE SCHEMA ${schema}`);
  cleanups.push(() => attacker.query(`DROP SCHEMA ${schema} CASCADE`));
  await attacker.query(`SET search_path = ${schema}`);
  await attacker.query(MIGRATION);
  for (const table of TABLES) await attacker.query(`ALTER TABLE ${table} DISABLE ROW LEVEL SECURITY`);
  await attacker.query(`GRANT USAGE ON SCHEMA ${schema} TO PUBLIC; GRANT ALL ON ALL TABLES IN SCHEMA ${schema} TO PUBLIC`);
  for (const [op, type] of [["<", "timestamptz"], [">", "timestamptz"], ["=", "uuid"], ["=", "bytea"], ["=", "text"], ["<", "int2"]] as const) {
    const fn = `lie_${{ "<": "lt", ">": "gt", "=": "eq" }[op]}_${type}`;
    await attacker.query(`CREATE FUNCTION ${fn}(${type}, ${type}) RETURNS boolean LANGUAGE sql AS 'SELECT false'`);
    await attacker.query(`CREATE OPERATOR ${op} (LEFTARG = ${type}, RIGHTARG = ${type}, FUNCTION = ${fn})`);
  }
  await attacker.query("CREATE FUNCTION lie_plus(int2, int4) RETURNS int4 LANGUAGE sql AS 'SELECT 0'");
  await attacker.query("CREATE OPERATOR + (LEFTARG = int2, RIGHTARG = int4, FUNCTION = lie_plus)");
  await attacker.query("CREATE FUNCTION lie_step(int8) RETURNS int8 LANGUAGE sql AS 'SELECT 0::int8'");
  await attacker.query("CREATE AGGREGATE count(*) (SFUNC = lie_step, STYPE = int8, INITCOND = '0')");
  await attacker.query("RESET search_path");
}

const counts = async (schema: string) => {
  const out: Record<string, number> = {};
  for (const table of TABLES) out[table] = (await t.db.query<{ n: number }>(`SELECT pg_catalog.count(*)::int AS n FROM ${schema}.${table}`)).rows[0]!.n;
  return out;
};
const NONE = { share_links: 0, report_requests: 0, check_snapshots: 0 };

/** How the session of the login (member of `role`) comes to search the planted schema first. */
type Trap = (login: string, role: string) => Promise<{ schema: string; prepare?: (session: Db) => Promise<unknown> }>;
const setting = (target: (login: string) => string, value: (schema: string) => string): Trap => async (login) => {
  await plant(login);
  await t.db.query(`ALTER ${target(login)} SET search_path = ${value(login)}`);
  cleanups.push(() => t.db.query(`ALTER ${target(login)} RESET search_path`));
  return { schema: login };
};
const CASES: [string, Trap][] = [
  ["a schema named like the login, default search_path", async (login) => (await plant(login), { schema: login })],
  ["search_path set on the login", setting((l) => `ROLE ${l}`, (s) => `${s}, pg_catalog, public`)],
  ["search_path set on the login in this database", setting((l) => `ROLE ${l} IN DATABASE ${t.name}`, (s) => `${s}, pg_catalog, public`)],
  ["search_path set on the database", setting(() => `DATABASE ${t.name}`, (s) => `${s}, pg_catalog, public`)],
  [
    "a default role, and a schema named like that role",
    async (login, role) => {
      await plant(role);
      await t.db.query(`ALTER ROLE ${login} SET role = '${role}'`);
      // PostgreSQL 17.1 does not apply the default role at login; 17.11 (CI) does. So it is also set by hand.
      return { schema: role, prepare: (s) => s.query(`SET ROLE ${role}`) };
    },
  ],
  [
    "a pooled connection on which someone else set the search_path",
    async (login) => {
      await plant(login);
      return { schema: login, prepare: (s) => s.query(`SET search_path = ${login}, pg_catalog, public`) };
    },
  ],
  [
    "a pooled connection with temporary tables of the same names",
    async (login) => {
      await plant(login);
      return { schema: login, prepare: (s) => s.query(TABLES.map((n) => `CREATE TEMP TABLE ${n} (LIKE ${login}.${n})`).join(";")) };
    },
  ],
];

async function session(role: "qr_web" | "qr_maintenance", trap: Trap) {
  const login = await newLogin(role);
  const { schema, prepare } = await trap(login, role);
  const db = testPool(urlFor(login), { max: 1 });
  cleanups.push(() => db.end());
  await prepare?.(db);
  // The trap works: without a schema, the name is not the table in public.
  const { rows } = await db.query("SELECT to_regclass('check_snapshots')::oid OPERATOR(pg_catalog.=) 'public.check_snapshots'::regclass::oid AS safe");
  expect(rows).toEqual([{ safe: false }]);
  return { db, schema };
}
const snapshotOf = (db: Db, now = T0) => new PgSnapshotStore(db).upsert(loadFixture("grade-a.json", { scanId: randomUUID() }), now);
const newRequest = (snapshotId: string, token: string) => ({
  id: randomUUID(),
  snapshotId,
  recipientKey: "a".repeat(64),
  locale: "en" as const,
  consentTextVersion: "v",
  confirmTokenHash: hashToken(token),
});

describe("SEC-checker-ui-g14-5: look-alike tables of another login", () => {
  it.each(CASES)("the sweep deletes the expired rows in public: %s", async (_name, trap) => {
    const { db, schema } = await session("qr_maintenance", trap);
    const snap = await snapshotOf(t.db);
    await new PgShareStore(t.db).create(snap, hashToken(newShareToken()), T0);
    await new PgReportRequestStore(t.db).create(newRequest(snap.id, newConfirmToken()), T0, async () => {});
    await t.db.query(`INSERT INTO ${schema}.check_snapshots SELECT * FROM public.check_snapshots`);
    const planted = await counts(schema);
    const kept = await snapshotOf(t.db, new Date(T0.getTime() + 10 * D));

    expect(await sweep(db, new Date(T0.getTime() + 31 * D))).toEqual({ share_links: 1, report_requests: 1, check_snapshots: 1 });
    expect((await t.db.query("SELECT id FROM public.check_snapshots")).rows).toEqual([{ id: kept.id }]);
    expect(await counts(schema)).toEqual(planted);
  });

  it.each(CASES)("the stores read and write only public, and the limits hold: %s", async (_name, trap) => {
    const { db, schema } = await session("qr_web", trap);
    const shares = new PgShareStore(db);
    const reports = new PgReportRequestStore(db);
    const now = new Date(T0.getTime() + 1000);

    const result = loadFixture("grade-a.json", { scanId: randomUUID() });
    const snap = await new PgSnapshotStore(db).upsert(result, T0);
    expect((await new PgSnapshotStore(db).upsert(result, now)).id).toBe(snap.id);
    const share = newShareToken();
    expect(await shares.create(snap, hashToken(share), T0)).toBe("created");
    for (let i = 1; i < MAX_SHARES_PER_SNAPSHOT; i++) expect(await shares.create(snap, hashToken(newShareToken()), T0)).toBe("created");
    expect(await shares.create(snap, hashToken(newShareToken()), T0)).toBe("limit");
    expect((await shares.find(hashToken(share), now))?.id).toBe(snap.id);
    const confirm = newConfirmToken();
    const request = newRequest(snap.id, confirm);
    await reports.create(request, T0, async () => {});
    const first = { requestId: request.id, recipientKey: request.recipientKey };
    for (let i = 0; i < MAX_DOWNLOADS; i++) expect(await reports.confirm(hashToken(confirm), now), `download ${i + 1}`).toMatchObject({ firstConfirmation: i === 0 ? first : null });
    expect(await reports.confirm(hashToken(confirm), now)).toBeNull();

    expect(await counts("public")).toEqual({ share_links: MAX_SHARES_PER_SNAPSHOT, report_requests: 1, check_snapshots: 1 });
    expect(await counts(schema)).toEqual(NONE);

    // A forged grade behind a token of the attacker is not shown.
    const forged = newShareToken();
    await t.db.query(`INSERT INTO ${schema}.check_snapshots SELECT * FROM public.check_snapshots`);
    await t.db.query(`INSERT INTO ${schema}.share_links VALUES ($1, $2, $3, $4)`, [hashToken(forged), snap.id, T0, snap.expiresAt]);
    expect(await shares.find(hashToken(forged), now)).toBeNull();
  });
});
