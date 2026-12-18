import fs from "node:fs";
import path from "node:path";
import { Redis } from "ioredis";
import { migrate } from "../src/server/db/migrate";
import { createDb } from "../src/server/db/pool";
import { E2E_APP_DB_ROLE, E2E_DATABASE_URL, E2E_OUTBOX_DIR, E2E_REDIS_URL, REDIS_PREFIXES } from "./constants";

const DB_DIR = path.resolve(__dirname, "../../../db");

/**
 * Before the run: clears this suite's Redis keys (e2e DB 15 only), migrates the e2e database
 * from its current state (CI starts it empty) and empties its tables, makes sure the app's
 * least-privilege login role exists (L-5), and empties the outbox.
 */
export default async function globalSetup() {
  const redis = new Redis(E2E_REDIS_URL, { maxRetriesPerRequest: 1 });
  try {
    for (const prefix of REDIS_PREFIXES) {
      let cursor = "0";
      do {
        const [next, keys] = await redis.scan(cursor, "MATCH", `${prefix}*`, "COUNT", 500);
        cursor = next;
        if (keys.length > 0) await redis.del(...keys);
      } while (cursor !== "0");
    }
  } finally {
    redis.disconnect();
  }

  const db = createDb(E2E_DATABASE_URL, { max: 1 });
  try {
    await migrate(db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
    await db.query("TRUNCATE report_requests, share_links, check_snapshots");
    // L-5: the production build refuses to serve as a table owner; it logs in as a qr_web member.
    const member = await db.query("SELECT 1 FROM pg_roles WHERE rolname = $1 AND pg_has_role($1, 'qr_web', 'MEMBER')", [E2E_APP_DB_ROLE]);
    if (member.rows.length === 0) {
      // Constant identifier (E2E_APP_DB_ROLE); roles cannot be parameters.
      const exists = await db.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [E2E_APP_DB_ROLE]);
      if (exists.rows.length === 0) await db.query(`CREATE ROLE ${E2E_APP_DB_ROLE} LOGIN NOSUPERUSER NOBYPASSRLS`);
      await db.query(`GRANT qr_web TO ${E2E_APP_DB_ROLE}`);
    }
  } finally {
    await db.end();
  }

  fs.rmSync(E2E_OUTBOX_DIR, { recursive: true, force: true });
}
