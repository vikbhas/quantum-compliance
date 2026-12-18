import fs from "node:fs";
import path from "node:path";
import type { Db } from "./pool";

/**
 * Minimal forward-only migration runner (ADR 0003). Inside one transaction guarded by an advisory
 * lock: the idempotent db/default-privileges.sql, then db/migrations/NNNN_name.sql in order, each
 * once, then the idempotent db/roles.sql (grants, roles, RLS policies).
 */
export const MIGRATION_FILE = /^\d{4}_[a-z0-9_]+\.sql$/;
/**
 * J-2: not an option of migrate(), so no caller can forget it. Without it, the objects of a later
 * migration on a fresh database would keep Supabase's default grants and PUBLIC EXECUTE.
 */
const DEFAULT_PRIVILEGES_FILE = path.resolve(__dirname, "../../../../../db/default-privileges.sql");
const LOCK_ID = 727_001; // arbitrary constant for pg_advisory_xact_lock

// retention: permanent. Holds only migration versions and timestamps (no personal data).
const CREATE_SCHEMA_MIGRATIONS = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
)`;

export function listMigrations(dir: string): string[] {
  return fs
    .readdirSync(dir)
    .filter((f) => MIGRATION_FILE.test(f))
    .sort();
}

export async function migrate(db: Db, opts: { migrationsDir: string; rolesFile?: string }): Promise<string[]> {
  const files = listMigrations(opts.migrationsDir);
  return db.transaction(async (tx) => {
    await tx.query("SELECT pg_advisory_xact_lock($1)", [LOCK_ID]);
    // Before schema_migrations and every migration: default privileges bind only later objects.
    await tx.query(fs.readFileSync(DEFAULT_PRIVILEGES_FILE, "utf8"));
    await tx.query(CREATE_SCHEMA_MIGRATIONS);
    const done = new Set((await tx.query<{ version: string }>("SELECT version FROM schema_migrations")).rows.map((r) => r.version));
    const applied: string[] = [];
    for (const file of files) {
      const version = file.slice(0, -".sql".length);
      if (done.has(version)) continue;
      await tx.query(fs.readFileSync(path.join(opts.migrationsDir, file), "utf8"));
      await tx.query("INSERT INTO schema_migrations (version) VALUES ($1)", [version]);
      applied.push(version);
    }
    if (opts.rolesFile) await tx.query(fs.readFileSync(opts.rolesFile, "utf8"));
    return applied;
  });
}
