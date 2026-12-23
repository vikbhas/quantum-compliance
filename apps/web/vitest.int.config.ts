import { defineConfig } from "vitest/config";
import path from "node:path";

/**
 * Postgres integration tests (`npm run test:int`): `*.int.test.ts` against a real Postgres 17.
 * Needs DATABASE_URL for a superuser (the tests create and drop their own databases and roles) and a
 * Redis at REDIS_URL (default loopback) for the P-RCPT ledger script (keys prefixed qr_int:)
 * and the real workers (databases 13 and 14). Takes about 3 minutes: the tests wait for the real limits.
 * Covers the SQL stores, the migration runner and the retention sweep, held to 90% like the
 * unit-tested logic.
 */
export default defineConfig({
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  test: {
    include: ["src/**/*.int.test.ts"],
    globalSetup: ["src/server/db/int-global-setup.ts"],
    environment: "node",
    testTimeout: 30_000,
    hookTimeout: 60_000,
    coverage: {
      provider: "v8",
      reportsDirectory: "coverage-int",
      include: [
        "src/server/db/pool.ts",
        "src/server/db/migrate.ts",
        "src/server/checker-ui/snapshot-store.ts",
        "src/server/checker-ui/share.ts",
        "src/server/checker-ui/report-request.ts",
        "src/server/checker-ui/recipient-ledger.ts",
        "src/server/db/role-guard.ts",
        "src/server/db/catalog-lint.ts",
        "src/server/retention/sweep.ts",
      ],
      thresholds: { lines: 90, functions: 90, branches: 90, statements: 90 },
    },
  },
});
