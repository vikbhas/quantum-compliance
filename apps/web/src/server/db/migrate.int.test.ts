import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate } from "./migrate";
import { DB_DIR, createTestDb, type TestDb } from "./testing";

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
    const fs = await import("node:fs");
    const os = await import("node:os");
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
