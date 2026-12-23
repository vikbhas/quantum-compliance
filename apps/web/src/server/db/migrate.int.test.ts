import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { appDir } from "@/lib/runtime";
import { migrate } from "./migrate";
import { dbMigrate } from "./migrate-run";
import type { Db } from "./pool";
import { DB_DIR, createTestDb, dbProxy, testPool, type TestDb } from "./testing";

const TABLES = ["check_snapshots", "share_links", "report_requests"];

describe("migrations from empty (Postgres)", () => {
  let t: TestDb;
  beforeAll(async () => {
    t = await createTestDb({ migrate: false });
  });
  afterAll(async () => t?.drop());

  it("applies 0001 once, then nothing; schema_migrations records it", async () => {
    const opts = { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") };
    expect(await migrate(t.db, opts)).toEqual(["0001_checker_ui"]);
    expect(await migrate(t.db, opts)).toEqual([]);
    expect(await migrate(t.db, { migrationsDir: opts.migrationsDir })).toEqual([]);
    const { rows } = await t.db.query<{ version: string }>("SELECT version FROM schema_migrations ORDER BY version");
    expect(rows.map((r) => r.version)).toEqual(["0001_checker_ui"]);
  });

  it("every table exists, has expires_at NOT NULL and RLS enabled", async () => {
    for (const table of TABLES) {
      const col = await t.db.query<{ is_nullable: string; data_type: string }>(
        "SELECT is_nullable, data_type FROM information_schema.columns WHERE table_name = $1 AND column_name = 'expires_at'",
        [table],
      );
      expect(col.rows[0], table).toEqual({ is_nullable: "NO", data_type: "timestamp with time zone" });
      const rls = await t.db.query<{ relrowsecurity: boolean }>("SELECT relrowsecurity FROM pg_class WHERE relname = $1", [table]);
      expect(rls.rows[0]?.relrowsecurity, table).toBe(true);
    }
  });

  it("a failing migration rolls back completely", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-mig-"));
    try {
      fs.copyFileSync(path.join(DB_DIR, "migrations", "0001_checker_ui.sql"), path.join(dir, "0001_checker_ui.sql"));
      fs.writeFileSync(path.join(dir, "0002_broken.sql"), "CREATE TABLE broken_probe (id int);\nSELECT * FROM no_such_table;");
      await expect(migrate(t.db, { migrationsDir: dir })).rejects.toThrow();
      const { rows } = await t.db.query("SELECT 1 FROM pg_class WHERE relname = 'broken_probe'");
      expect(rows).toEqual([]);
      const v = await t.db.query<{ version: string }>("SELECT version FROM schema_migrations");
      expect(v.rows.map((r) => r.version)).toEqual(["0001_checker_ui"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * G-14 (SEC-checker-ui-p2-1 to p2-3): a login that has, or once had, CREATE on schema public or on the
 * database plants objects, as itself, that an unqualified name in migrate() could resolve to.
 */
describe("G-14: migrate() runs no object planted by another login", () => {
  const OPTS = { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") };
  const cleanups: (() => Promise<unknown>)[] = [];

  afterEach(async () => {
    vi.unstubAllEnvs();
    for (const undo of cleanups.splice(0).reverse()) await undo();
  });

  function connect(d: TestDb, role: string): Db {
    const u = new URL(d.url);
    u.username = role;
    u.password = "";
    const db = testPool(u.toString(), { max: 1 });
    cleanups.push(() => db.end());
    return db;
  }

  interface Setup {
    d: TestDb;
    /** A login that is a member of qr_web, like the app login. */
    attacker: Db;
    login: string;
    owner: string;
    /** True once planted code ran. A sequence, because nextval() survives a rollback. */
    ran(): Promise<boolean>;
  }

  async function setup(migrated: boolean): Promise<Setup> {
    const d = await createTestDb({ migrate: migrated });
    const login = `qr_g14_${randomBytes(4).toString("hex")}`;
    // Reverse order: connections, database, then the cluster-wide role.
    const admin = testPool(new URL("/postgres", d.url).toString(), { max: 1 });
    cleanups.push(async () => {
      await admin.query(`DROP ROLE IF EXISTS ${login}`);
      await admin.end();
    });
    cleanups.push(() => d.drop());
    await d.db.query(`CREATE ROLE ${login} LOGIN NOSUPERUSER NOBYPASSRLS`);
    await d.db.query("CREATE SCHEMA probe");
    await d.db.query("CREATE SEQUENCE probe.ran");
    await d.db.query(`CREATE FUNCTION probe.hit() RETURNS void LANGUAGE sql AS $$ SELECT pg_catalog.nextval('probe.ran'); $$`);
    await d.db.query("GRANT USAGE ON SCHEMA probe TO PUBLIC");
    await d.db.query("GRANT USAGE, SELECT ON SEQUENCE probe.ran TO PUBLIC");
    await d.db.query("GRANT EXECUTE ON FUNCTION probe.hit() TO PUBLIC");
    const owner = (await d.db.query<{ u: string }>("SELECT current_user::text AS u")).rows[0]!.u;
    return {
      d,
      attacker: connect(d, login),
      login,
      owner,
      ran: async () => (await d.db.query<{ ran: boolean }>("SELECT is_called AS ran FROM probe.ran")).rows[0]!.ran,
    };
  }

  /** `schema`.schema_migrations as a view that runs planted code when it is read. */
  async function plantView(attacker: Db, schema: string) {
    await attacker.query(`CREATE FUNCTION ${schema}.versions() RETURNS SETOF text LANGUAGE plpgsql
                          AS $$ BEGIN PERFORM probe.hit(); RETURN NEXT '0001_checker_ui'; END $$`);
    await attacker.query(`GRANT EXECUTE ON FUNCTION ${schema}.versions() TO PUBLIC`);
    await attacker.query(`CREATE VIEW ${schema}.schema_migrations AS SELECT v AS version FROM ${schema}.versions() AS v`);
    await attacker.query(`GRANT ALL ON ${schema}.schema_migrations TO PUBLIC`);
  }

  it.each([
    ["never migrated", false],
    ["already migrated", true],
  ])("SEC-checker-ui-p2-1: a planted pg_advisory_xact_lock(text) does not run (%s database)", async (_name, migrated) => {
    const { d, attacker, login, ran } = await setup(migrated);
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    await attacker.query(`CREATE FUNCTION public.pg_advisory_xact_lock(text) RETURNS void LANGUAGE plpgsql
                          AS $$ BEGIN PERFORM probe.hit(); END $$`);
    expect(await migrate(d.db, OPTS)).toEqual(migrated ? [] : ["0001_checker_ui"]);
    expect(await ran()).toBe(false);
    // Control: an unqualified call with an untyped parameter does resolve to the planted function.
    await d.db.query("SELECT pg_advisory_xact_lock($1)", [1]);
    expect(await ran()).toBe(true);
  });

  it("SEC-checker-ui-p2-2: a planted schema_migrations table with a trigger is refused before it runs", async () => {
    const { d, attacker, login, ran } = await setup(false);
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    await attacker.query("CREATE TABLE public.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
    await attacker.query("CREATE FUNCTION public.planted() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM probe.hit(); RETURN NEW; END $$");
    await attacker.query("CREATE TRIGGER planted BEFORE INSERT ON public.schema_migrations FOR EACH ROW EXECUTE FUNCTION public.planted()");
    await attacker.query("GRANT ALL ON public.schema_migrations TO PUBLIC");
    const outcome = await migrate(d.db, OPTS).catch((e: unknown) => e);
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "schema_migrations_foreign_owner" });
    // Nothing was applied.
    expect((await d.db.query("SELECT 1 FROM pg_class WHERE relname = 'check_snapshots'")).rows).toEqual([]);
    // Control: the trigger works when a row is inserted.
    await d.db.query("INSERT INTO public.schema_migrations (version) VALUES ('control')");
    expect(await ran()).toBe(true);
  });

  it("SEC-checker-ui-p2-2: a planted schema_migrations view is refused before it is read", async () => {
    const { d, attacker, login, ran } = await setup(false);
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    await plantView(attacker, "public");
    const outcome = await migrate(d.db, OPTS).catch((e: unknown) => e);
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "schema_migrations_not_a_table" });
    await d.db.query("SELECT version FROM public.schema_migrations"); // control
    expect(await ran()).toBe(true);
  });

  it("SEC-checker-ui-p2-2: npm run db:migrate logs why it refused, and exits 1", async () => {
    const { d, attacker, login } = await setup(false);
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    await attacker.query("CREATE TABLE public.schema_migrations (version text PRIMARY KEY)");
    vi.stubEnv("DATABASE_URL", d.url);
    const run = spawnSync("npm", ["run", "--silent", "db:migrate"], { cwd: appDir(), encoding: "utf8", timeout: 25_000 });
    expect(run.status).toBe(1);
    expect(JSON.parse(run.stdout.trim())).toMatchObject({ msg: "db_migrate", outcome: "refused", reason: "schema_migrations_foreign_owner" });
  });

  it("SEC-checker-ui-p2-2: npm run db:migrate still logs only `failed` for a database error", async () => {
    const { d, login } = await setup(false);
    const u = new URL(d.url);
    u.username = login; // may not create anything
    vi.stubEnv("DATABASE_URL", u.toString());
    const run = spawnSync("npm", ["run", "--silent", "db:migrate"], { cwd: appDir(), encoding: "utf8", timeout: 25_000 });
    expect(run.status).toBe(1);
    const line = JSON.parse(run.stdout.trim()) as Record<string, unknown>;
    expect(line).toMatchObject({ msg: "db_migrate", outcome: "failed" });
    expect(Object.keys(line).sort()).toEqual(["msg", "outcome", "time"]);
  });

  it.each([
    ["never migrated", false],
    ["already migrated", true],
  ])("SEC-checker-ui-p2-3: a schema named like the migration owner is not searched (%s database)", async (_name, migrated) => {
    const { d, attacker, login, owner, ran } = await setup(migrated);
    await d.db.query(`GRANT ALL PRIVILEGES ON DATABASE ${d.name} TO ${login}`);
    await attacker.query(`CREATE SCHEMA "${owner}"`);
    await attacker.query(`GRANT ALL ON SCHEMA "${owner}" TO PUBLIC`);
    await plantView(attacker, `"${owner}"`);
    const outcome = await migrate(d.db, OPTS).catch((e: unknown) => e);
    expect(await ran()).toBe(false);
    expect(outcome).toEqual(migrated ? [] : ["0001_checker_ui"]);
    const done = await d.db.query<{ version: string }>("SELECT version FROM public.schema_migrations");
    expect(done.rows.map((r) => r.version)).toEqual(["0001_checker_ui"]);
    // The unqualified names in the SQL files resolve to public too, not to the schema of the other login.
    const at = await d.db.query<{ s: string }>("SELECT relnamespace::regnamespace::text AS s FROM pg_class WHERE relname = 'check_snapshots'");
    expect(at.rows.map((r) => r.s)).toEqual(["public"]);
    // Control: with the default search_path the unqualified name is the planted view.
    await d.db.query("SELECT version FROM schema_migrations");
    expect(await ran()).toBe(true);
  });

  it("G-14: the pinned search_path ends with the migration transaction", async () => {
    const { d } = await setup(false);
    const one = connect(d, (await d.db.query<{ u: string }>("SELECT current_user::text AS u")).rows[0]!.u);
    const show = async () => (await one.query<{ search_path: string }>("SHOW search_path")).rows[0]!.search_path;
    const before = await show();
    await migrate(one, OPTS);
    expect(await show()).toBe(before);
  });

  it("G-14: only the owner of schema_migrations can migrate; another role is refused, a superuser too", async () => {
    const { d, login } = await setup(false);
    // A migration owner that is not a superuser: it owns the database, so also schema public.
    await d.db.query(`ALTER ROLE ${login} CREATEROLE`);
    for (const r of ["qr_web", "qr_maintenance"]) {
      const { rows } = await d.db.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [r]);
      if (rows.length > 0) await d.db.query(`GRANT ${r} TO ${login} WITH ADMIN OPTION`);
    }
    await d.db.query(`ALTER DATABASE ${d.name} OWNER TO ${login}`);
    const owner = connect(d, login);
    expect(await migrate(owner, OPTS)).toEqual(["0001_checker_ui"]);
    expect(await migrate(owner, OPTS)).toEqual([]);
    await expect(migrate(d.db, OPTS)).rejects.toMatchObject({ reason: "schema_migrations_foreign_owner" });
    expect(await migrate(owner, OPTS)).toEqual([]);
  });

  /** Migration 0001 and a new 0002 that creates `later_probe`. */
  function withNextMigration() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-mig-"));
    cleanups.push(async () => fs.rmSync(dir, { recursive: true, force: true }));
    fs.copyFileSync(path.join(DB_DIR, "migrations", "0001_checker_ui.sql"), path.join(dir, "0001_checker_ui.sql"));
    fs.writeFileSync(path.join(dir, "0002_probe.sql"), "CREATE TABLE later_probe (id int);");
    return { ...OPTS, migrationsDir: dir };
  }
  const versions = async (db: Db) =>
    (await db.query<{ version: string }>("SELECT version FROM public.schema_migrations ORDER BY 1")).rows.map((r) => r.version);

  const CREATE_TRIGGER = "CREATE TRIGGER planted BEFORE INSERT ON public.schema_migrations FOR EACH ROW EXECUTE FUNCTION public.planted()";
  async function plantFunction(attacker: Db) {
    await attacker.query("CREATE FUNCTION public.planted() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM probe.hit(); RETURN NEW; END $$");
  }
  /** Control: the planted trigger works. The row is rolled back; the sequence keeps the hit. */
  async function insertAndRollBack(db: Db) {
    const undo = new Error("undo");
    const run = db.transaction(async (tx) => {
      await tx.query("INSERT INTO public.schema_migrations (version) VALUES ('control')");
      throw undo;
    });
    await expect(run).rejects.toBe(undo);
  }

  /**
   * A new session of `login` whose default role is `role` (ALTER DATABASE or ALTER ROLE ... SET role).
   * PostgreSQL 17.1 does not apply that setting at login (ADR 0003, version note), so only there it is set
   * by hand, which gives the same session state. On every other version, 17.11 (CI) included, the setting
   * itself must work.
   */
  async function connectSwitched(d: TestDb, login: string, role: string): Promise<Db> {
    const session = connect(d, login);
    const { rows } = await session.query<{ v: string }>("SELECT current_setting('server_version_num') AS v");
    if (rows[0]!.v === "170001") await session.query(`SET ROLE "${role}"`);
    expect((await session.query("SELECT session_user::text AS s, current_user::text AS c")).rows).toEqual([{ s: login, c: role }]);
    return session;
  }

  it("SEC-checker-ui-g14-1: a database owner cannot pass the ownership check with ALTER DATABASE ... SET role", async () => {
    const { d, attacker, login, owner, ran } = await setup(false);
    await d.db.query(`ALTER DATABASE ${d.name} OWNER TO ${login}`);
    await attacker.query("CREATE TABLE public.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
    await plantFunction(attacker);
    await attacker.query(CREATE_TRIGGER);
    await attacker.query(`ALTER DATABASE ${d.name} SET role = '${login}'`);
    const session = await connectSwitched(d, owner, login);
    const outcome = await migrate(session, OPTS).catch((e: unknown) => e);
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "role_switched" });
    expect((await d.db.query("SELECT 1 FROM pg_class WHERE relname = 'check_snapshots'")).rows).toEqual([]);
    await insertAndRollBack(session);
    expect(await ran()).toBe(true);
  });

  it("SEC-checker-ui-g14-1: a migration login with ALTER ROLE ... SET role is refused too, and works after RESET role", async () => {
    const { d, login, owner } = await setup(false);
    await d.db.query(`ALTER ROLE ${login} SUPERUSER`);
    // The login's own table: seen from the other role it is foreign, but role_switched is reported first.
    await d.db.query("CREATE TABLE public.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
    await d.db.query(`ALTER TABLE public.schema_migrations OWNER TO ${login}`);
    await d.db.query(`ALTER ROLE ${login} SET role = '${owner}'`);
    await expect(migrate(await connectSwitched(d, login, owner), OPTS)).rejects.toMatchObject({ reason: "role_switched" });
    await d.db.query(`ALTER ROLE ${login} RESET role`);
    expect(await migrate(connect(d, login), OPTS)).toEqual(["0001_checker_ui"]);
  });

  it("SEC-checker-ui-g14-2: a trigger planted on the owner's own schema_migrations is refused; after DROP TRIGGER, without VACUUM, 0002 is applied", async () => {
    const { d, attacker, login, ran } = await setup(true);
    const next = withNextMigration();
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    await d.db.query(`GRANT TRIGGER ON public.schema_migrations TO ${login}`);
    await plantFunction(attacker);
    await attacker.query(CREATE_TRIGGER);
    await d.db.query(`REVOKE CREATE ON SCHEMA public FROM ${login}`);
    await d.db.query(`REVOKE TRIGGER ON public.schema_migrations FROM ${login}`);
    const outcome = await migrate(d.db, next).catch((e: unknown) => e);
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "schema_migrations_trigger" });
    expect(await versions(d.db)).toEqual(["0001_checker_ui"]);
    await insertAndRollBack(d.db);
    expect(await ran()).toBe(true);

    await d.db.query("DROP TRIGGER planted ON public.schema_migrations");
    // pg_class.relhastriggers stays true until a VACUUM, so it must not decide.
    const stale = await d.db.query("SELECT relhastriggers FROM pg_class WHERE oid = 'public.schema_migrations'::regclass");
    expect(stale.rows).toEqual([{ relhastriggers: true }]);
    expect(await migrate(d.db, next)).toEqual(["0002_probe"]);
    expect(await versions(d.db)).toEqual(["0001_checker_ui", "0002_probe"]);
  });

  /** `db`, but `act` runs once, directly before the first statement in the transaction that matches. */
  function actBefore(db: Db, statement: RegExp, act: () => Promise<unknown>): { db: Db; acted: () => boolean } {
    let acted = false;
    return {
      acted: () => acted,
      db: {
        ...db,
        transaction: (fn) =>
          db.transaction((tx) =>
            fn({
              async query<R>(text: string, params?: readonly unknown[]) {
                if (!acted && statement.test(text)) {
                  acted = true;
                  await act();
                }
                return tx.query<R>(text, params);
              },
            }),
          ),
      },
    };
  }

  async function loginWithTriggerRight() {
    const s = await setup(true);
    await s.d.db.query(`GRANT CREATE ON SCHEMA public TO ${s.login}`);
    await s.d.db.query(`GRANT TRIGGER ON public.schema_migrations TO ${s.login}`);
    await plantFunction(s.attacker);
    await s.attacker.query("SET lock_timeout = '500ms'");
    return s;
  }

  it("SEC-checker-ui-g14-2: no trigger can be added between the check and the use of schema_migrations", async () => {
    const { d, attacker, ran } = await loginWithTriggerRight();
    let planting: unknown = "created";
    const w = actBefore(d.db, /^SELECT version FROM public\.schema_migrations/, () =>
      attacker.query(CREATE_TRIGGER).catch((e: unknown) => {
        planting = e;
      }),
    );
    const outcome = await migrate(w.db, withNextMigration()).catch((e: unknown) => e);
    expect(w.acted()).toBe(true);
    expect(await ran()).toBe(false);
    expect(planting).toMatchObject({ code: "55P03" }); // lock_not_available
    expect(outcome).toEqual(["0002_probe"]);
    // Control: without the lock the same login can add the trigger, and it works.
    await attacker.query(CREATE_TRIGGER);
    await insertAndRollBack(d.db);
    expect(await ran()).toBe(true);
  });

  it("SEC-checker-ui-g14-2: a trigger added between the first check and the lock is found by the second check", async () => {
    const { d, attacker, ran } = await loginWithTriggerRight();
    const w = actBefore(d.db, /^LOCK TABLE public\.schema_migrations/, () => attacker.query(CREATE_TRIGGER));
    const outcome = await migrate(w.db, withNextMigration()).catch((e: unknown) => e);
    expect(w.acted()).toBe(true);
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "schema_migrations_trigger" });
    expect(await versions(d.db)).toEqual(["0001_checker_ui"]);
  });

  it("SEC-checker-ui-g14-2: concurrent db:migrate runs neither deadlock nor fail, and one of them applies each migration", async () => {
    const { d, owner } = await setup(false);
    const next = withNextMigration();
    const sessions = [1, 2, 3, 4].map(() => connect(d, owner));
    const round = async (opts: typeof OPTS) => (await Promise.all(sessions.map((s) => migrate(s, opts)))).flat();
    expect(await round(OPTS)).toEqual(["0001_checker_ui"]);
    expect(await round(OPTS)).toEqual([]);
    expect(await round(next)).toEqual(["0002_probe"]);
  });

  it("SEC-checker-ui-g14-4: after the documented owner change the new owner migrates and the old superuser is refused", async () => {
    const { d, login, ran } = await setup(true);
    await d.db.query(`GRANT CREATE ON SCHEMA public TO ${login}`);
    const owner = connect(d, login);
    // Before the change: the reason, not only a database error for the lock it may not take.
    await expect(migrate(owner, OPTS)).rejects.toMatchObject({ reason: "schema_migrations_foreign_owner" });
    // Moving only schema_migrations is not enough.
    await d.db.query(`ALTER TABLE public.schema_migrations OWNER TO ${login}`);
    await expect(migrate(owner, OPTS)).rejects.toThrow(/permission denied for table|must be owner of/);
    for (const t of TABLES) await d.db.query(`ALTER TABLE public.${t} OWNER TO ${login}`);
    expect(await migrate(owner, OPTS)).toEqual([]);
    await expect(migrate(d.db, OPTS)).rejects.toMatchObject({ reason: "schema_migrations_foreign_owner" });
    expect(await migrate(owner, withNextMigration())).toEqual(["0002_probe"]);
    expect(await ran()).toBe(false);
  });

  it.each([
    ["repeatable read", "database"], ["serializable", "database"], ["repeatable read", "login"], ["serializable", "login"],
  ])("SEC-checker-ui-p2b-2: default isolation %s on the %s: a trigger committed while the lock waits is refused", async (level, where) => {
    const { d, attacker, login, ran } = await loginWithTriggerRight();
    // A migration login of its own, so that a setting on the login cannot affect parallel test files.
    const mig = `${login}_m`;
    await d.db.query(`CREATE ROLE ${mig} LOGIN SUPERUSER`);
    cleanups.unshift(async () => {
      const admin = testPool(new URL("/postgres", d.url).toString(), { max: 1 });
      await admin.query(`DROP ROLE IF EXISTS ${mig}`);
      await admin.end();
    });
    for (const t of ["schema_migrations", ...TABLES]) await d.db.query(`ALTER TABLE public.${t} OWNER TO ${mig}`);
    await d.db.query(where === "database" ? `ALTER DATABASE ${d.name} SET default_transaction_isolation = '${level}'` : `ALTER ROLE ${mig} SET default_transaction_isolation = '${level}'`);
    const session = connect(d, mig);
    expect((await session.query("SHOW default_transaction_isolation")).rows).toEqual([{ default_transaction_isolation: level }]);
    const next = withNextMigration();
    let run: Promise<unknown> = Promise.resolve();
    await attacker.transaction(async (tx) => {
      await tx.query(CREATE_TRIGGER);
      run = migrate(session, next).catch((e: unknown) => e);
      await vi.waitFor(async () => {
        const { rows } = await d.db.query("SELECT 1 FROM pg_locks WHERE NOT granted AND relation = 'public.schema_migrations'::regclass");
        expect(rows).toHaveLength(1);
      }, 4_000);
    });
    const outcome = await run;
    expect(await ran()).toBe(false);
    expect(outcome).toMatchObject({ reason: "schema_migrations_trigger" });
    expect(await versions(d.db)).toEqual(["0001_checker_ui"]);
    await insertAndRollBack(d.db);
    expect(await ran()).toBe(true);
  });

  it.each(["repeatable read", "serializable"])("SEC-checker-ui-p2b-2: parallel runs work with default isolation %s", async (level) => {
    const { d, owner } = await setup(false);
    await d.db.query(`ALTER DATABASE ${d.name} SET default_transaction_isolation = '${level}'`);
    const next = withNextMigration();
    const sessions = [1, 2, 3, 4].map(() => connect(d, owner));
    const round = async (opts: typeof OPTS) => (await Promise.all(sessions.map((s) => migrate(s, opts)))).flat();
    expect(await round(OPTS)).toEqual(["0001_checker_ui"]);
    expect(await round(next)).toEqual(["0002_probe"]);
  });

  it("SEC-checker-ui-p2b-3: a foreign key of another login to schema_migrations is refused", async () => {
    const { d, attacker, login, ran } = await setup(true);
    await d.db.query(`GRANT REFERENCES ON public.schema_migrations TO ${login}`);
    await d.db.query(`CREATE SCHEMA elsewhere AUTHORIZATION ${login}`);
    await attacker.query("CREATE TABLE elsewhere.fk (v text REFERENCES public.schema_migrations)");
    await expect(migrate(d.db, OPTS)).rejects.toMatchObject({ reason: "schema_migrations_trigger" });
    expect(await ran()).toBe(false);
  });
});

describe("SEC-checker-ui-p3-6: the server ends the connection of npm run db:migrate", () => {
  let d: TestDb;
  beforeEach(async () => {
    d = await createTestDb({ migrate: false });
  });
  afterEach(async () => {
    vi.unstubAllEnvs();
    await d.drop();
  });

  const tables = async () => (await d.db.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public'")).rows.length;
  /** `failed` and exit code 1, without an unhandled `error` event. */
  function expectFailed(run: Awaited<ReturnType<typeof dbMigrate>>) {
    expect(run.stderr).toBe("");
    expect(JSON.parse(run.stdout.trim())).toMatchObject({ msg: "db_migrate", outcome: "failed" });
    expect(run.status).toBe(1);
  }
  async function expectNextRun(applied: string) {
    const next = await dbMigrate(d.url);
    expect(JSON.parse(next.stdout.trim())).toMatchObject({ msg: "db_migrate", outcome: "ok", applied });
    expect(next.status).toBe(0);
  }

  it("while it waits for the lock: `failed`, nothing is applied, the next run applies it", async () => {
    await d.db.transaction(async (tx) => {
      await tx.query("SELECT pg_advisory_xact_lock(727001)");
      const run = dbMigrate(d.url);
      const waiting = "FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory'";
      await vi.waitFor(async () => expect((await d.db.query(`SELECT 1 ${waiting}`)).rows).toHaveLength(1), { timeout: 15_000, interval: 50 });
      await d.db.query(`SELECT pg_terminate_backend(pid) ${waiting}`);
      expectFailed(await run);
    });
    expect(await tables()).toBe(0);
    await expectNextRun("0001_checker_ui");
  });

  it("during COMMIT, after the server ran it: `failed`, although 0001 is applied; the next run applies nothing", async () => {
    let committing = false;
    const proxy = await dbProxy(d.url, {
      toServer: (b, { server }) => {
        committing ||= b.includes("COMMIT\0");
        server.write(b);
      },
      toClient: (b, { client }) => void (committing ? client.destroy() : client.write(b)),
    });
    try {
      expectFailed(await dbMigrate(proxy.url));
    } finally {
      await proxy.close();
    }
    expect(await tables()).toBe(4);
    await expectNextRun("none");
  });
});
