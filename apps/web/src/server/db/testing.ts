import { randomBytes } from "node:crypto";
import path from "node:path";
import { loadEnv } from "@/lib/env";
import { migrate } from "./migrate";
import { createDb, type Db } from "./pool";

/**
 * Integration-test helper: creates a fresh, uniquely named database on the server in
 * DATABASE_URL, migrates it from empty and drops it afterwards. Requires DATABASE_URL (a role
 * that may CREATE DATABASE and CREATE ROLE); `npm run test:int` fails without it.
 */
export const DB_DIR = path.resolve(__dirname, "../../../../../db");

export interface TestDb {
  db: Db;
  url: string;
  name: string;
  drop(): Promise<void>;
}

export async function createTestDb(opts: { migrate?: boolean } = {}): Promise<TestDb> {
  const base = loadEnv().DATABASE_URL;
  if (!base) throw new Error("integration tests need DATABASE_URL (see README: npm run test:int)");
  const admin = createDb(base, { max: 1 });
  const name = `qr_int_${randomBytes(6).toString("hex")}`;
  // Identifier is generated above from hex only; CREATE DATABASE cannot take a parameter.
  await admin.query(`CREATE DATABASE ${name}`);
  const u = new URL(base);
  u.pathname = `/${name}`;
  const db = createDb(u.toString());
  const drop = async () => {
    await db.end();
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.end();
  };
  if (opts.migrate !== false) {
    try {
      await migrate(db, { migrationsDir: path.join(DB_DIR, "migrations"), rolesFile: path.join(DB_DIR, "roles.sql") });
    } catch (e) {
      await drop();
      throw e;
    }
  }
  return {
    db,
    url: u.toString(),
    name,
    drop,
  };
}
