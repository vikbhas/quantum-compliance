import fs from "node:fs";
import path from "node:path";
import type { Db, Queryable } from "./pool";

/**
 * Minimal forward-only migration runner (ADR 0003). Inside one transaction guarded by an advisory
 * lock: the idempotent db/default-privileges.sql, then db/migrations/NNNN_name.sql in order, each
 * once, then the idempotent db/roles.sql (grants, roles, RLS policies).
 *
 * G-14: a login that has, or once had, CREATE on schema public or on the database may have planted
 * objects there. So the transaction pins the isolation level and search_path (no "$user" schema), the lock call is fully
 * qualified, and schema_migrations is used only if it is a table of the migration owner without a
 * trigger. `public` stays in the path, because the SQL files use unqualified names: objects of other
 * roles in it are not checked in general, and the owner of schema public can still swap the
 * schema during the run (gate G-13).
 */
export const MIGRATION_FILE = /^\d{4}_[a-z0-9_]+\.sql$/;
/**
 * J-2: not an option of migrate(), so no caller can forget it. Without it, the objects of a later
 * migration on a fresh database would keep Supabase's default grants and PUBLIC EXECUTE.
 */
const DEFAULT_PRIVILEGES_FILE = path.resolve(__dirname, "../../../../../db/default-privileges.sql");
const LOCK_ID = 727_001; // arbitrary constant for pg_advisory_xact_lock

// retention: permanent. Holds only migration versions and timestamps (no personal data).
const CREATE_SCHEMA_MIGRATIONS = `CREATE TABLE IF NOT EXISTS public.schema_migrations (
  version text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
)`;

export type RefusalReason =
  | "role_switched"
  | "schema_migrations_not_a_table"
  | "schema_migrations_foreign_owner"
  | "schema_migrations_trigger";

/** migrate() refused before it applied anything. `reason` is a constant, safe to log. */
export class MigrationRefused extends Error {
  constructor(readonly reason: RefusalReason) {
    super(`migration refused: ${reason}`);
  }
}

/**
 * SEC-checker-ui-p2-2: CREATE TABLE IF NOT EXISTS accepts any existing relation, also a view, or a
 * table with a trigger, that another role planted. Reading or writing it would run code of that role as
 * the migration owner, so this looks only at the catalog.
 *
 * SEC-checker-ui-g14-1: a database owner can set a role for every new session (ALTER DATABASE ... SET
 * role). Then current_user is that role and its table looks like our own, but its trigger can switch
 * back to the login. So the session must run as the login itself.
 *
 * SEC-checker-ui-g14-2: a trigger needs only the TRIGGER privilege, not ownership. Looked up in pg_trigger,
 * because pg_class.relhastriggers stays true after DROP TRIGGER until a VACUUM.
 */
async function assertOwnSchemaMigrations(tx: Queryable): Promise<void> {
  const { rows } = await tx.query<{ as_login: boolean; ordinary: boolean; own: boolean; has_trigger: boolean }>(
    `SELECT session_user OPERATOR(pg_catalog.=) current_user AS as_login,
            c.relkind OPERATOR(pg_catalog.=) 'r'::"char" AS ordinary,
            pg_catalog.pg_get_userbyid(c.relowner) OPERATOR(pg_catalog.=) current_user AS own,
            EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid OPERATOR(pg_catalog.=) c.oid) AS has_trigger
       FROM pg_catalog.pg_class c
      WHERE c.oid OPERATOR(pg_catalog.=) 'public.schema_migrations'::pg_catalog.regclass`,
  );
  // CREATE TABLE IF NOT EXISTS ran just before: always exactly one row.
  const found = rows[0]!;
  if (!found.as_login) throw new MigrationRefused("role_switched");
  if (!found.ordinary) throw new MigrationRefused("schema_migrations_not_a_table");
  if (!found.own) throw new MigrationRefused("schema_migrations_foreign_owner");
  if (found.has_trigger) throw new MigrationRefused("schema_migrations_trigger");
}

export function listMigrations(dir: string): string[] {
  return fs
    .readdirSync(dir)
    .filter((f) => MIGRATION_FILE.test(f))
    .sort();
}

export async function migrate(db: Db, opts: { migrationsDir: string; rolesFile?: string }): Promise<string[]> {
  const files = listMigrations(opts.migrationsDir);
  return db.transaction(async (tx) => {
    // SEC-checker-ui-p2b-2: must come first. With a higher default_transaction_isolation (a database owner can set
    // it), the second check below would read an old snapshot and miss a trigger committed while the lock waits.
    await tx.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
    // SEC-checker-ui-p2-3: without "$user", a schema named like the migration owner is not searched.
    await tx.query("SET LOCAL search_path = public, pg_temp");
    // SEC-checker-ui-p2-1: unqualified and untyped, a planted public.pg_advisory_xact_lock(text) would win.
    await tx.query("SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)", [LOCK_ID]);
    // Before schema_migrations and every migration: default privileges bind only later objects.
    await tx.query(fs.readFileSync(DEFAULT_PRIVILEGES_FILE, "utf8"));
    await tx.query(CREATE_SCHEMA_MIGRATIONS);
    await assertOwnSchemaMigrations(tx);
    // SEC-checker-ui-g14-2: a login with TRIGGER could add one between the check and the use. The lock
    // blocks that until the transaction ends; the second check finds one added before the lock. Checked
    // first as well, so that a refusal keeps its reason. Readers are not blocked.
    await tx.query("LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE");
    await assertOwnSchemaMigrations(tx);
    const done = new Set((await tx.query<{ version: string }>("SELECT version FROM public.schema_migrations")).rows.map((r) => r.version));
    const applied: string[] = [];
    for (const file of files) {
      const version = file.slice(0, -".sql".length);
      if (done.has(version)) continue;
      await tx.query(fs.readFileSync(path.join(opts.migrationsDir, file), "utf8"));
      await tx.query("INSERT INTO public.schema_migrations (version) VALUES ($1)", [version]);
      applied.push(version);
    }
    if (opts.rolesFile) await tx.query(fs.readFileSync(opts.rolesFile, "utf8"));
    return applied;
  });
}
