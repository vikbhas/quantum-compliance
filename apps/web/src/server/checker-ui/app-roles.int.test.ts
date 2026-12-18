import { randomBytes, randomUUID } from "node:crypto";
import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDb, pgDb, type Db } from "../db/pool";
import { checkSessionRole, sessionRoleFacts } from "../db/role-guard";
import { createTestDb, type TestDb } from "../db/testing";
import { sweep } from "../retention/sweep";
import { PgReportRequestStore } from "./report-request";
import { PgShareStore } from "./share";
import { PgSnapshotStore } from "./snapshot-store";
import { loadFixture, storeContract } from "./store-contract";
import { hashToken, newConfirmToken, newShareToken } from "./tokens";

/**
 * TE-checker-ui-9 / SEC-checker-ui-5 (fix L-2, L-5): the store contract and the sweep run through
 * connections whose session role is the app role (RLS on, the grants of db/roles.sql), and the
 * startup role guard is exercised on both branches. Moved from tests/adversarial (round 1).
 */
let t: TestDb;
let web: Db;
let maint: Db;

function asRole(url: string, role: "qr_web" | "qr_maintenance"): Db {
  const pool = new Pool({ connectionString: url, max: 4 });
  // Queued before any app query on this client (pg runs connect-handler queries first).
  pool.on("connect", (c) => void c.query(`SET ROLE ${role}`));
  return pgDb(pool);
}

beforeAll(async () => {
  t = await createTestDb();
  web = asRole(t.url, "qr_web");
  maint = asRole(t.url, "qr_maintenance");
});
afterAll(async () => {
  await web?.end();
  await maint?.end();
  await t?.drop();
});

describe("sanity: the connections really run as the app roles", () => {
  it("current_user is qr_web / qr_maintenance and neither bypasses RLS", async () => {
    const w = await web.query<{ u: string; bypass: boolean; sup: boolean }>(
      "SELECT current_user AS u, r.rolbypassrls AS bypass, r.rolsuper AS sup FROM pg_roles r WHERE r.rolname = current_user",
    );
    expect(w.rows[0]).toEqual({ u: "qr_web", bypass: false, sup: false });
    const m = await maint.query<{ u: string }>("SELECT current_user AS u");
    expect(m.rows[0]?.u).toBe("qr_maintenance");
  });
});

describe("L-5 (SEC-checker-ui-5): startup role guard", () => {
  it("qr_web is safe: no superuser, no BYPASSRLS, owns no checker-ui table", async () => {
    expect(await sessionRoleFacts(web)).toEqual({ superuser: false, bypassRls: false, ownedTables: [], excessPrivileges: [] });
    expect(await checkSessionRole(web)).toEqual({ safe: true });
  });

  it("the migration owner (superuser in this test cluster) is refused", async () => {
    const facts = await sessionRoleFacts(t.db);
    expect(facts.ownedTables).toEqual(expect.arrayContaining(["check_snapshots", "report_requests", "share_links", "schema_migrations"]));
    expect(await checkSessionRole(t.db)).toMatchObject({ safe: false });
  });

  it("a non-superuser role that inherits the table owner is refused as table_owner", async () => {
    const role = `qr_int_owner_${randomUUID().slice(0, 8)}`;
    // role is built from hex only; identifiers cannot be parameters.
    await t.db.query(`CREATE ROLE ${role} NOLOGIN`);
    try {
      await t.db.query(`ALTER TABLE share_links OWNER TO ${role}`);
      const verdict = await t.db.transaction(async (tx) => {
        await tx.query(`SET LOCAL ROLE ${role}`);
        return checkSessionRole(tx);
      });
      expect(verdict).toEqual({ safe: false, reason: "table_owner" });
    } finally {
      await t.db.query("ALTER TABLE share_links OWNER TO CURRENT_USER");
      await t.db.query(`DROP ROLE ${role}`);
    }
  });
});

/**
 * F-2 (R2-ROLE: TE-checker-ui-r2-4, SEC-checker-ui-r2-5a, RED-checker-ui-r2-1): configurations the
 * round-2 guard called safe. Each case logs in as its own throwaway LOGIN role (trust auth on
 * loopback in the test cluster); the roles are dropped afterwards. Role names are hex only.
 */
describe("F-2 (R2-ROLE): role guard blind spots and the policy layer", () => {
  const roles: string[] = [];
  let owner: string;

  async function role(opts: string): Promise<string> {
    const r = `qr_f2_${randomBytes(4).toString("hex")}`;
    await t.db.query(`CREATE ROLE ${r} ${opts}`);
    roles.push(r);
    return r;
  }
  function loginAs(r: string): Db {
    const u = new URL(t.url);
    u.username = r;
    u.password = "";
    return createDb(u.toString(), { max: 1 });
  }
  async function guardFor(r: string) {
    const db = loginAs(r);
    try {
      return await checkSessionRole(db);
    } finally {
      await db.end();
    }
  }
  async function seedRequest(): Promise<string> {
    const snap = await new PgSnapshotStore(t.db).upsert(loadFixture("grade-a.json", { scanId: randomUUID() }), new Date());
    const id = randomUUID();
    await t.db.query(
      `INSERT INTO report_requests (id, snapshot_id, recipient_key, locale, consent_text_version, confirm_token_hash, status, created_at, expires_at)
       VALUES ($1, $2, repeat('a', 64), 'en', $3, $4, 'pending', now(), now() + interval '2 days')`,
      [id, snap.id, CONSENT_TEXT_VERSION, hashToken(newConfirmToken())],
    );
    return id;
  }
  const count = async (id: string) =>
    (await t.db.query<{ n: number }>("SELECT count(*)::int AS n FROM report_requests WHERE id = $1", [id])).rows[0]!.n;

  beforeAll(async () => {
    // A dedicated non-superuser table owner (like a Supabase migration role).
    owner = await role("NOLOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT ${owner} TO CURRENT_USER`);
  });
  afterAll(async () => {
    for (const tbl of ["report_requests", "share_links"]) await t.db.query(`ALTER TABLE ${tbl} OWNER TO CURRENT_USER`).catch(() => {});
    for (const r of roles.reverse()) {
      await t.db.query(`DROP OWNED BY ${r}`).catch(() => {});
      await t.db.query(`DROP ROLE IF EXISTS ${r}`).catch(() => {});
    }
  });

  it("control: a plain LOGIN member of qr_web (like qr_e2e_web) is safe", async () => {
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: true });
  });

  it("RED-checker-ui-r2-1 (a) / TE-checker-ui-r2-4 (b): qr_web member + pg_write_all_data is refused as excess_privilege", async () => {
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app}`);
    await t.db.query(`GRANT pg_write_all_data TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "excess_privilege" });
  });

  it("F-2 policy layer: a qr_web member holding pg_write_all_data still cannot DELETE (no DELETE policy for qr_web)", async () => {
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app}`);
    await t.db.query(`GRANT pg_write_all_data TO ${app}`);
    const id = await seedRequest();
    const db = loginAs(app);
    try {
      // The grant layer allows it (pg_write_all_data); the RLS policies (SELECT/INSERT/UPDATE only) do not.
      expect((await db.query("DELETE FROM report_requests WHERE id = $1", [id])).rowCount).toBe(0);
      expect((await db.query("DELETE FROM report_requests")).rowCount).toBe(0);
      expect((await db.query("DELETE FROM share_links")).rowCount).toBe(0);
      expect((await db.query("DELETE FROM check_snapshots")).rowCount).toBe(0);
    } finally {
      await db.end();
    }
    expect(await count(id)).toBe(1);
  });

  it("RED-checker-ui-r2-1 (b): qr_web member + qr_maintenance member (sweep DELETE) is refused as excess_privilege", async () => {
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web, qr_maintenance TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "excess_privilege" });
  });

  it.each(["TRUNCATE", "REFERENCES", "TRIGGER", "DELETE"])("F-2: a direct %s grant on a checker-ui table is refused as excess_privilege", async (priv) => {
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app}`);
    await t.db.query(`GRANT ${priv} ON share_links TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "excess_privilege" });
  });

  it("RED-checker-ui-r2-1 (c) / TE-checker-ui-r2-4 (a): NOINHERIT membership in the table owner (SET ROLE) is refused as table_owner", async () => {
    await t.db.query(`ALTER TABLE report_requests OWNER TO ${owner}`);
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app}`);
    await t.db.query(`GRANT ${owner} TO ${app} WITH INHERIT FALSE`);
    // What the guard protects against: the login can become the owner (RLS off, DDL).
    const db = loginAs(app);
    try {
      const out = await db.transaction(async (tx) => {
        await tx.query(`SET LOCAL ROLE ${owner}`);
        return tx.query<{ u: string }>("SELECT current_user::text AS u");
      });
      expect(out.rows[0]?.u).toBe(owner);
    } finally {
      await db.end();
    }
    expect(await guardFor(app)).toEqual({ safe: false, reason: "table_owner" });
  });

  it("control (RED-checker-ui-r2-1): a login that inherits the owner role is still refused as table_owner", async () => {
    await t.db.query(`ALTER TABLE share_links OWNER TO ${owner}`);
    const app = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT ${owner} TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "table_owner" });
  });
});

storeContract("postgres as qr_web (RLS on, app grants only)", async () => ({
  snapshots: new PgSnapshotStore(web),
  shares: new PgShareStore(web),
  reports: new PgReportRequestStore(web),
  // Inspection via the owner connection.
  requestCount: async (id: string) =>
    (await t.db.query<{ n: number }>("SELECT count(*)::int AS n FROM report_requests WHERE id = $1", [id])).rows[0]?.n ?? 0,
}));

describe("app roles under concurrency and retention", () => {
  const T0 = new Date("2026-12-14T12:00:00Z");

  it("qr_web: concurrent snapshot upserts for one checkId yield one row (ON CONFLICT under RLS)", async () => {
    const r = loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000ccc1" });
    const s = new PgSnapshotStore(web);
    const out = await Promise.all(Array.from({ length: 6 }, () => s.upsert(r, T0)));
    expect(new Set(out.map((x) => x.id)).size).toBe(1);
  });

  it("qr_web: concurrent share creates hold the cap of 3 (SELECT ... FOR UPDATE needs UPDATE grant + policy)", async () => {
    const snap = await new PgSnapshotStore(web).upsert(loadFixture("grade-b.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000ccc2" }), T0);
    const shares = new PgShareStore(web);
    const out = await Promise.all(Array.from({ length: 8 }, () => shares.create(snap, hashToken(newShareToken()), T0)));
    expect(out.filter((x) => x === "created")).toHaveLength(3);
  });

  it("qr_web: a failed send rolls the insert back without any DELETE privilege (TE-3)", async () => {
    const snap = await new PgSnapshotStore(web).upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000ccc5" }), T0);
    const id = randomUUID();
    const req = { id, snapshotId: snap.id, recipientKey: "e".repeat(64), locale: "en" as const, consentTextVersion: CONSENT_TEXT_VERSION, confirmTokenHash: hashToken(newConfirmToken()) };
    await expect(new PgReportRequestStore(web).create(req, T0, () => Promise.reject(new Error("smtp")))).rejects.toThrow("smtp");
    expect((await t.db.query("SELECT 1 FROM report_requests WHERE id = $1", [id])).rows).toEqual([]);
  });

  it("qr_maintenance: the sweep deletes every expired row incl. FK children, and nothing live", async () => {
    const snaps = new PgSnapshotStore(web);
    const reports = new PgReportRequestStore(web);
    const old = await snaps.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000ccc3" }), T0);
    const live = await snaps.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000ccc4" }), new Date(T0.getTime() + 20 * 86_400_000));
    await new PgShareStore(web).create(old, hashToken(newShareToken()), T0);
    const id = randomUUID();
    await reports.create(
      { id, snapshotId: old.id, recipientKey: "f".repeat(64), locale: "en", consentTextVersion: CONSENT_TEXT_VERSION, confirmTokenHash: hashToken(newConfirmToken()) },
      T0,
      async () => {},
    );
    const at = new Date(T0.getTime() + 31 * 86_400_000);
    const counts = await sweep(maint, at);
    expect(counts.check_snapshots).toBeGreaterThanOrEqual(1);
    const left = await t.db.query<{ id: string }>("SELECT id FROM check_snapshots WHERE id = ANY($1::uuid[])", [[old.id, live.id]]);
    expect(left.rows.map((r) => r.id)).toEqual([live.id]);
    expect((await t.db.query("SELECT 1 FROM report_requests WHERE id = $1", [id])).rows).toEqual([]);
  });

  it("M-1(b): qr_web cannot run the sweep (DELETE denied on every table)", async () => {
    await expect(sweep(web, new Date())).rejects.toMatchObject({ code: "42501" });
    for (const table of ["check_snapshots", "share_links", "report_requests", "schema_migrations"]) {
      const { rows } = await t.db.query<{ ok: boolean }>("SELECT has_table_privilege('qr_web', $1, 'DELETE') AS ok", [`public.${table}`]);
      expect(rows[0]?.ok, table).toBe(false);
    }
  });
});
