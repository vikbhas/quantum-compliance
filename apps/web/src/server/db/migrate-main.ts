/**
 * `npm run db:migrate`: applies db/default-privileges.sql, db/migrations and db/roles.sql to DATABASE_URL.
 * Wiring only; the runner is tested in migrate.int.test.ts, this program there and in migrate-main.int.test.ts.
 */
import path from "node:path";
import { loadMaintenanceEnv } from "@/lib/env";
import { setExitCode } from "@/lib/runtime";
import { jsonLog } from "../tls-check/log";
import { MigrationRefused, migrate } from "./migrate";
import { createDb } from "./pool";

export const DB_DIR = path.resolve(__dirname, "../../../../../db");

async function main() {
  // L-7: narrow env (DATABASE_URL with the M-3 TLS rule in every NODE_ENV); no web secrets needed.
  let env;
  try {
    env = loadMaintenanceEnv();
  } catch (e) {
    jsonLog("db_migrate", { outcome: (e as Error).message });
    setExitCode(1);
    return;
  }
  // One migration file is one query, and the server counts its 5 s per statement, so the limit for an answer is longer here (p6-1).
  const db = createDb(env.DATABASE_URL, { max: 1, queryTimeoutMillis: 60_000 });
  try {
    const applied = await migrate(db, {
      migrationsDir: path.join(DB_DIR, "migrations"),
      rolesFile: path.join(DB_DIR, "roles.sql"),
    });
    jsonLog("db_migrate", { outcome: "ok", applied: applied.join(",") || "none" });
  } catch (e) {
    // G-14: a refusal has a constant reason. Database errors are not logged, they may quote values.
    if (e instanceof MigrationRefused) jsonLog("db_migrate", { outcome: "refused", reason: e.reason });
    else jsonLog("db_migrate", { outcome: "failed" });
    setExitCode(1);
  } finally {
    await db.end();
  }
}

void main();
