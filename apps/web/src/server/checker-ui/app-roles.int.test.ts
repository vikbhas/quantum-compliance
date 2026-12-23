import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate } from "../db/migrate";
import { pgDb, type Db } from "../db/pool";
import { checkSessionRole, sessionRoleFacts } from "../db/role-guard";
import { DB_DIR, createTestDb, testPool, type TestDb } from "../db/testing";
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

/**
 * Throwaway roles for the guard tests. Every case connects as its own LOGIN role (trust auth on
 * loopback in the test cluster), because the guard judges session_user (J-1). Names are hex only:
 * identifiers cannot be parameters. Roles are cluster-wide, so all of them are dropped afterwards.
 */
const roles: string[] = [];

async function role(opts: string): Promise<string> {
  const r = `qr_f2_${randomBytes(4).toString("hex")}`;
  await t.db.query(`CREATE ROLE ${r} ${opts}`);
  roles.push(r);
  return r;
}
/** A LOGIN role with no attributes that is a member of qr_web only: the intended production login. */
async function webLogin(): Promise<string> {
  const r = await role("LOGIN NOSUPERUSER NOBYPASSRLS");
  await t.db.query(`GRANT qr_web TO ${r}`);
  return r;
}
function loginAs(r: string, url = t.url): Db {
  const u = new URL(url);
  u.username = r;
  u.password = "";
  return testPool(u.toString(), { max: 1 });
}
async function guardFor(r: string, url?: string) {
  const db = loginAs(r, url);
  try {
    return await checkSessionRole(db);
  } finally {
    await db.end();
  }
}

beforeAll(async () => {
  t = await createTestDb();
  web = asRole(t.url, "qr_web");
  maint = asRole(t.url, "qr_maintenance");
});
afterAll(async () => {
  await web?.end();
  await maint?.end();
  if (t) {
    for (const tbl of ["report_requests", "share_links"]) await t.db.query(`ALTER TABLE ${tbl} OWNER TO CURRENT_USER`).catch(() => {});
    for (const r of roles.reverse()) {
      await t.db.query(`DROP OWNED BY ${r}`).catch(() => {});
      await t.db.query(`DROP ROLE IF EXISTS ${r}`).catch(() => {});
    }
    await t.drop();
  }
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
  // J-1: a real login. A superuser session after SET ROLE qr_web is refused (it can RESET ROLE).
  it("a qr_web member login is safe: no superuser, no BYPASSRLS, owns no checker-ui table", async () => {
    const db = loginAs(await webLogin());
    try {
      expect(await sessionRoleFacts(db)).toEqual({
        superuser: false,
        bypassRls: false,
        ownedTables: [],
        excessPrivileges: [],
        ownsPublicSchema: false,
        extraMemberships: [],
        replication: false,
        createRole: false,
        createOnPublicSchema: false,
        createOnDatabase: false,
      });
      expect(await checkSessionRole(db)).toEqual({ safe: true });
    } finally {
      await db.end();
    }
  });

  it("the migration owner (superuser in this test cluster) is refused", async () => {
    const facts = await sessionRoleFacts(t.db);
    expect(facts.ownedTables).toEqual(expect.arrayContaining(["check_snapshots", "report_requests", "share_links", "schema_migrations"]));
    expect(await checkSessionRole(t.db)).toMatchObject({ safe: false });
  });

  it("a non-superuser login that owns a table is refused as table_owner", async () => {
    const app = await webLogin();
    try {
      await t.db.query(`ALTER TABLE share_links OWNER TO ${app}`);
      expect(await guardFor(app)).toEqual({ safe: false, reason: "table_owner" });
    } finally {
      await t.db.query("ALTER TABLE share_links OWNER TO CURRENT_USER");
    }
  });
});

/**
 * F-2 (R2-ROLE: TE-checker-ui-r2-4, SEC-checker-ui-r2-5a, RED-checker-ui-r2-1): configurations the
 * round-2 guard called safe. Each case logs in as its own throwaway LOGIN role.
 */
describe("F-2 (R2-ROLE): role guard blind spots and the policy layer", () => {
  let owner: string;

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

  it("control: a plain LOGIN member of qr_web (like qr_e2e_web) is safe", async () => {
    const app = await webLogin();
    expect(await guardFor(app)).toEqual({ safe: true });
  });

  it("RED-checker-ui-r2-1 (a) / TE-checker-ui-r2-4 (b): qr_web member + pg_write_all_data is refused as excess_privilege", async () => {
    const app = await webLogin();
    await t.db.query(`GRANT pg_write_all_data TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "excess_privilege" });
  });

  it("F-2 policy layer: a qr_web member holding pg_write_all_data still cannot DELETE (no DELETE policy for qr_web)", async () => {
    const app = await webLogin();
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
    const app = await webLogin();
    await t.db.query(`GRANT ${priv} ON share_links TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "excess_privilege" });
  });

  it("RED-checker-ui-r2-1 (c) / TE-checker-ui-r2-4 (a): NOINHERIT membership in the table owner (SET ROLE) is refused as table_owner", async () => {
    await t.db.query(`ALTER TABLE report_requests OWNER TO ${owner}`);
    const app = await webLogin();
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

/**
 * J-1 (TE-checker-ui-r3-1, SEC-checker-ui-r3-2, RED-checker-ui-r3-1, DA-checker-ui-r3-1): the guard
 * judges the LOGIN (session_user) and every role it can become, with a membership allowlist.
 */
describe("J-1: the guard judges session_user with a membership allowlist", () => {
  const superuserSetting = async (db: Db) => (await db.query<{ s: string }>("SELECT current_setting('is_superuser') AS s")).rows[0]!.s;

  it("control: a plain member whose default role is qr_web is safe (with and without the default applied at login)", async () => {
    const app = await webLogin();
    await t.db.query(`ALTER ROLE ${app} SET role = 'qr_web'`);
    expect(await guardFor(app)).toEqual({ safe: true });
    // PostgreSQL 17.1 does not apply the default role at login; 17.11 (CI) does. Same verdict either way.
    const db = loginAs(app);
    try {
      await db.query("SET ROLE qr_web");
      expect(await checkSessionRole(db)).toEqual({ safe: true });
    } finally {
      await db.end();
    }
  });

  it("NOINHERIT member of qr_maintenance (can SET ROLE and delete rows) is refused as extra_membership", async () => {
    const app = await webLogin();
    await t.db.query(`GRANT qr_maintenance TO ${app} WITH INHERIT FALSE`);
    const db = loginAs(app);
    try {
      // What the guard protects against: the DELETE privilege is one SET ROLE away.
      const can = await db.transaction(async (tx) => {
        await tx.query("SET LOCAL ROLE qr_maintenance");
        return tx.query<{ ok: boolean }>("SELECT has_table_privilege('public.check_snapshots', 'DELETE') AS ok");
      });
      expect(can.rows[0]?.ok).toBe(true);
      expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "extra_membership" });
    } finally {
      await db.end();
    }
  });

  it("NOINHERIT member of a BYPASSRLS role is refused as bypassrls", async () => {
    const bypass = await role("NOLOGIN NOSUPERUSER BYPASSRLS");
    const app = await webLogin();
    await t.db.query(`GRANT ${bypass} TO ${app} WITH INHERIT FALSE`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "bypassrls" });
  });

  it("NOINHERIT member of a superuser role is refused as superuser", async () => {
    const sup = await role("NOLOGIN SUPERUSER");
    const app = await webLogin();
    await t.db.query(`GRANT ${sup} TO ${app} WITH INHERIT FALSE`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "superuser" });
  });

  it.each(["pg_execute_server_program", "pg_write_server_files", "pg_read_server_files"])("member of %s is refused as extra_membership", async (p) => {
    const app = await webLogin();
    await t.db.query(`GRANT ${p} TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "extra_membership" });
  });

  it("indirect memberships are found too (a NOINHERIT chain)", async () => {
    const other = await role("NOLOGIN NOSUPERUSER NOBYPASSRLS");
    const mid = await role("NOLOGIN NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT ${other} TO ${mid} WITH INHERIT FALSE`);
    const app = await webLogin();
    await t.db.query(`GRANT ${mid} TO ${app} WITH INHERIT FALSE`);
    const db = loginAs(app);
    try {
      expect((await sessionRoleFacts(db)).extraMemberships).toEqual([mid, other].sort());
    } finally {
      await db.end();
    }
  });

  it("the database owner (so pg_database_owner, the owner of schema public) is refused as schema_owner", async () => {
    const app = await webLogin();
    await t.db.query(`ALTER DATABASE ${t.name} OWNER TO ${app}`);
    try {
      expect(await guardFor(app)).toEqual({ safe: false, reason: "schema_owner" });
    } finally {
      await t.db.query(`ALTER DATABASE ${t.name} OWNER TO CURRENT_USER`);
    }
  });

  it("the direct owner of schema public (can DROP tables it does not own) is refused as schema_owner", async () => {
    const app = await webLogin();
    await t.db.query(`ALTER SCHEMA public OWNER TO ${app}`);
    const db = loginAs(app);
    try {
      await expect(
        db.transaction(async (tx) => {
          await tx.query("DROP TABLE share_links");
          const { rows } = await tx.query<{ x: string | null }>("SELECT to_regclass('public.share_links')::text AS x");
          throw new Error(`dropped=${rows[0]!.x === null}`); // roll back
        }),
      ).rejects.toThrow("dropped=true");
      expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "schema_owner" });
    } finally {
      await db.end();
      await t.db.query("ALTER SCHEMA public OWNER TO pg_database_owner");
    }
  });

  // Fails without the fix only where the server applies the setting at login: PostgreSQL 17.11 (CI), not 17.1.
  it("a superuser login with ALTER ROLE ... SET role = 'qr_web' is refused as superuser", async () => {
    const app = await webLogin();
    await t.db.query(`ALTER ROLE ${app} SUPERUSER`);
    await t.db.query(`ALTER ROLE ${app} SET role = 'qr_web'`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "superuser" });
  });

  it("the same case on any server version, with an explicit SET ROLE, is refused as superuser", async () => {
    const app = await webLogin();
    await t.db.query(`ALTER ROLE ${app} SUPERUSER`);
    const db = loginAs(app);
    try {
      await db.query("SET ROLE qr_web");
      expect(await superuserSetting(db)).toBe("off");
      expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "superuser" });
      await db.query("SET ROLE NONE");
      expect(await superuserSetting(db)).toBe("on");
    } finally {
      await db.end();
    }
  });

  it("a member of qr_web is refused as bypassrls while qr_web itself has BYPASSRLS", async () => {
    const app = await webLogin();
    await t.db.query("ALTER ROLE qr_web BYPASSRLS");
    try {
      expect(await guardFor(app)).toEqual({ safe: false, reason: "bypassrls" });
    } finally {
      await t.db.query("ALTER ROLE qr_web NOBYPASSRLS"); // cluster-wide role
    }
    expect(await guardFor(app)).toEqual({ safe: true });
  });

  it("a role the session switched to is judged too (table privileges of current_user)", async () => {
    const app = await webLogin();
    await t.db.query(`GRANT qr_maintenance TO ${app} WITH INHERIT FALSE`);
    const db = loginAs(app);
    try {
      await db.query("SET ROLE qr_maintenance");
      expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "excess_privilege" });
    } finally {
      await db.end();
    }
  });
});

/**
 * FU-1 / FU-2 (SEC-checker-ui-fu-1, SEC-checker-ui-fu-2): rights that bypass the grants without any
 * extra membership. Logical decoding ignores RLS; an object planted in schema public can be run by
 * the migration owner.
 */
describe("FU-1 / FU-2: replication, createrole and schema_create", () => {
  it.each([
    ["REPLICATION", "replication"],
    ["CREATEROLE", "createrole"],
  ])("SEC-checker-ui-fu-1 / fu-2: a qr_web member with %s is refused as %s", async (attribute, reason) => {
    const app = await webLogin();
    expect(await guardFor(app)).toEqual({ safe: true }); // control: the same login without the attribute
    await t.db.query(`ALTER ROLE ${app} ${attribute}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason });
  });

  it.each([
    ["REPLICATION", "replication"],
    ["CREATEROLE", "createrole"],
  ])("SEC-checker-ui-fu-1 / fu-2: %s on qr_web itself counts too (one SET ROLE away)", async (attribute, reason) => {
    const app = await webLogin();
    await t.db.query(`ALTER ROLE qr_web ${attribute}`);
    try {
      expect(await guardFor(app)).toEqual({ safe: false, reason });
    } finally {
      await t.db.query(`ALTER ROLE qr_web NO${attribute}`); // cluster-wide role
    }
    expect(await guardFor(app)).toEqual({ safe: true });
  });

  it("SEC-checker-ui-fu-2: CREATE on schema public granted to the login is refused as schema_create", async () => {
    const app = await webLogin();
    await t.db.query(`GRANT CREATE ON SCHEMA public TO ${app}`);
    expect(await guardFor(app)).toEqual({ safe: false, reason: "schema_create" });
  });

  it("SEC-checker-ui-fu-2: CREATE on schema public held only by the current role is refused as schema_create", async () => {
    const app = await role("LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app} WITH INHERIT FALSE`);
    await t.db.query("GRANT CREATE ON SCHEMA public TO qr_web");
    const db = loginAs(app);
    try {
      await db.query("SET ROLE qr_web");
      expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "schema_create" });
    } finally {
      await db.end();
      await t.db.query("REVOKE CREATE ON SCHEMA public FROM qr_web");
    }
  });

  // The state of a database upgraded from PostgreSQL 14 or earlier: PUBLIC keeps CREATE on schema public.
  it("SEC-checker-ui-fu-2: CREATE granted to PUBLIC is refused as schema_create until the documented REVOKE", async () => {
    const app = await webLogin();
    await t.db.query("GRANT CREATE ON SCHEMA public TO PUBLIC");
    try {
      expect(await guardFor(app)).toEqual({ safe: false, reason: "schema_create" });
    } finally {
      await t.db.query("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
    }
    expect(await guardFor(app)).toEqual({ safe: true });
  });
});

/**
 * G-14 (SEC-checker-ui-p2-3, p2-4, p2-6): CREATE on the database, objects planted by the login while it
 * had CREATE on schema public, and rights that only qr_web holds.
 */
describe("G-14: database_create, planted objects and rights of qr_web", () => {
  /** A migrated database of its own, so planted objects never reach the other tests. */
  async function withDb(fn: (d: TestDb) => Promise<void>) {
    const d = await createTestDb();
    try {
      await fn(d);
    } finally {
      await d.drop();
    }
  }
  /** Runs `sql` as the login `app`, which holds CREATE on schema public only for that long. */
  async function plant(d: TestDb, app: string, sql: string[]) {
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${app}`);
    const db = loginAs(app, d.url);
    try {
      for (const s of sql) await db.query(s);
    } finally {
      await db.end();
    }
    await d.db.query(`REVOKE CREATE ON SCHEMA public FROM ${app}`);
  }
  /** A login that must SET ROLE to use the rights of qr_web. */
  async function noinheritLogin(): Promise<string> {
    const app = await role("LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS");
    await t.db.query(`GRANT qr_web TO ${app} WITH INHERIT FALSE`);
    return app;
  }

  it("SEC-checker-ui-p2-3: GRANT ALL PRIVILEGES ON DATABASE is refused as database_create", () =>
    withDb(async (d) => {
      const app = await webLogin();
      expect(await guardFor(app, d.url)).toEqual({ safe: true });
      await d.db.query(`GRANT ALL PRIVILEGES ON DATABASE ${d.name} TO ${app}`);
      expect(await guardFor(app, d.url)).toEqual({ safe: false, reason: "database_create" });
      await d.db.query(`REVOKE CREATE ON DATABASE ${d.name} FROM ${app}`);
      expect(await guardFor(app, d.url)).toEqual({ safe: true });
    }));

  it("SEC-checker-ui-p2-4: a planted unnest(text[]) does not hide a DELETE grant after the REVOKE", () =>
    withDb(async (d) => {
      const app = await webLogin();
      await plant(d, app, ["CREATE FUNCTION public.unnest(text[]) RETURNS SETOF text LANGUAGE sql AS 'SELECT NULL::text WHERE false'"]);
      expect(await guardFor(app, d.url)).toEqual({ safe: true }); // a leftover object alone gives no right
      await d.db.query(`GRANT DELETE ON share_links TO ${app}`);
      expect(await guardFor(app, d.url)).toEqual({ safe: false, reason: "excess_privilege" });
    }));

  it("SEC-checker-ui-p2-4: a planted pg_roles and the login's own search_path do not hide its attributes", () =>
    withDb(async (d) => {
      const app = await webLogin();
      await plant(d, app, [
        `CREATE VIEW public.pg_roles AS SELECT oid, rolname, false AS rolsuper, false AS rolbypassrls,
                false AS rolreplication, false AS rolcreaterole FROM pg_catalog.pg_roles`,
        `ALTER ROLE ${app} SET search_path = public, pg_catalog`,
      ]);
      await d.db.query(`ALTER ROLE ${app} BYPASSRLS REPLICATION CREATEROLE`);
      const db = loginAs(app, d.url);
      try {
        // Control: in this session the unqualified name is the planted view.
        const { rows } = await db.query<{ b: boolean }>("SELECT rolbypassrls AS b FROM pg_roles WHERE rolname = session_user");
        expect(rows[0]?.b).toBe(false);
        expect(await checkSessionRole(db)).toEqual({ safe: false, reason: "bypassrls" });
        // The pinned path ends with the check.
        expect((await db.query<{ search_path: string }>("SHOW search_path")).rows[0]?.search_path).toBe("public, pg_catalog");
      } finally {
        await db.end();
      }
    }));

  it.each([
    ["DELETE on a table", "excess_privilege", () => "DELETE ON share_links"],
    ["CREATE on schema public", "schema_create", () => "CREATE ON SCHEMA public"],
    ["CREATE on the database", "database_create", (d: TestDb) => `CREATE ON DATABASE ${d.name}`],
  ] as const)("SEC-checker-ui-p2-6: %s granted to qr_web is refused for a NOINHERIT login as %s", (_name, reason, grant) =>
    withDb(async (d) => {
      const app = await noinheritLogin();
      expect(await guardFor(app, d.url)).toEqual({ safe: true });
      await d.db.query(`GRANT ${grant(d)} TO qr_web`);
      expect(await guardFor(app, d.url)).toEqual({ safe: false, reason });
      // Judged only if the login can reach qr_web.
      expect(await guardFor(await role("LOGIN NOSUPERUSER NOBYPASSRLS"), d.url)).toEqual({ safe: true });
    }),
  );

  /** The documented steps for a database upgraded from PostgreSQL 14 (README), with the README's own query. */
  it("G-14: the PostgreSQL 14 upgrade steps still lead to a working migration owner and app login", async () => {
    const d = await createTestDb({ migrate: false });
    try {
      const owner = await role("LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS");
      const app = await webLogin();
      await t.db.query(`GRANT qr_web, qr_maintenance TO ${owner} WITH ADMIN OPTION`);
      const opts = { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") };
      const run = async () => {
        const db = loginAs(owner, d.url);
        try {
          return await migrate(db, opts);
        } finally {
          await db.end();
        }
      };
      // The upgraded state: public belongs to a superuser and PUBLIC may create in it.
      await d.db.query("ALTER SCHEMA public OWNER TO CURRENT_USER");
      await d.db.query("GRANT CREATE ON SCHEMA public TO PUBLIC");
      const other = await webLogin();
      const planter = loginAs(other, d.url);
      await planter.query("CREATE TABLE public.schema_migrations (version text PRIMARY KEY)");
      await planter.end();
      expect(await guardFor(app, d.url)).toEqual({ safe: false, reason: "schema_create" });
      await expect(run()).rejects.toMatchObject({ reason: "schema_migrations_foreign_owner" });

      await d.db.query("REVOKE CREATE ON SCHEMA public FROM PUBLIC"); // step 1
      await d.db.query(`GRANT CREATE ON SCHEMA public TO ${owner}`); // step 2
      const readme = fs.readFileSync(path.resolve(DB_DIR, "../README.md"), "utf8");
      const query = [...readme.matchAll(/```sql\n([\s\S]*?)```/g)].map((m) => m[1]!).find((s) => s.includes("pg_describe_object"))!;
      const [pin, list] = query.split(";");
      const objects = await d.db.transaction(async (tx) => {
        await tx.query(pin!.replace("SET", "SET LOCAL"));
        return (await tx.query<{ object: string; owner: string }>(list!)).rows;
      });
      expect(objects).toContainEqual({ object: "table public.schema_migrations", owner: other }); // step 4
      // Test shortcut, not a documented step: with an unknown object, the README says to replace the database.
      await d.db.query("DROP TABLE public.schema_migrations");

      expect(await run()).toEqual(["0001_checker_ui"]);
      expect(await run()).toEqual([]);
      const db = loginAs(app, d.url);
      try {
        expect(await checkSessionRole(db)).toEqual({ safe: true });
        expect((await db.query("SELECT * FROM share_links")).rows).toEqual([]);
      } finally {
        await db.end();
      }
    } finally {
      await d.drop();
    }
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
