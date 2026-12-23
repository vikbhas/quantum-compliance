import { loadEnv } from "@/lib/env";
import { testPool, withoutLookup } from "./testing";

/**
 * SEC-checker-ui-p6-6: roles belong to the whole server. If one test file creates or drops `anon` and `authenticated` while
 * another one runs migrate(), its SQL can fail with `role "anon" does not exist`. So they exist for the whole run.
 */
export default async function setup() {
  const configured = loadEnv().DATABASE_URL;
  if (!configured) throw new Error("integration tests need DATABASE_URL (see README: npm run test:int)");
  const admin = testPool(await withoutLookup(configured), { max: 1 });
  const created: string[] = [];
  for (const role of ["anon", "authenticated"]) {
    if ((await admin.query("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) $1", [role])).rows.length > 0) continue;
    await admin.query(`CREATE ROLE ${role} NOLOGIN`);
    created.push(role);
  }
  return async () => {
    for (const role of created) await admin.query(`DROP ROLE ${role}`);
    await admin.end();
  };
}
