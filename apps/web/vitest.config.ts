import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  // tsconfig keeps jsx "preserve" for Next.js; tests compile JSX with the React 17+ runtime.
  oxc: { jsx: { runtime: "automatic" } },
  test: {
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    // Postgres integration tests run with `npm run test:int` (vitest.int.config.ts).
    exclude: ["src/**/*.int.test.ts", "**/node_modules/**"],
    environment: "node",
    coverage: {
      provider: "v8",
      // Scanner-facing logic (API handlers, rate limiting, consumer) is held to 90% like lib/.
      include: ["src/lib/**/*.ts", "src/server/**/*.ts"],
      exclude: [
        "src/**/*.test.ts",
        // Wiring only (Redis/BullMQ construction, entry point, signals, test fake); exercised by e2e.
        "src/server/tls-check/deps.ts",
        "src/server/tls-check/main.ts",
        "src/server/tls-check/testing.ts",
        "src/lib/runtime.ts",
        // checker-ui wiring, entry points and test helpers (exercised by e2e / used by tests).
        "src/server/checker-ui/deps.ts",
        "src/server/checker-ui/testing.ts",
        "src/server/checker-ui/store-contract.ts",
        "src/server/checker-ui/ledger-contract.ts",
        "src/server/report-pdf/testing.ts",
        "src/server/db/migrate-main.ts",
        "src/server/db/testing.ts",
        // Test helpers that only `npm run test:int` runs; int-roles.test.ts checks that no product file imports them.
        "src/server/db/int-global-setup.ts",
        "src/server/db/migrate-run.ts",
        "src/server/worker-run.ts",
        "src/server/retention/main.ts",
        // SQL stores, the migration runner and the pool: covered by `npm run test:int`
        // (vitest.int.config.ts, real Postgres, same 90% threshold).
        "src/server/db/pool.ts",
        "src/server/db/migrate.ts",
        "src/server/db/catalog-lint.ts",
        "src/server/checker-ui/snapshot-store.ts",
        "src/server/checker-ui/share.ts",
        "src/server/checker-ui/report-request.ts",
      ],
      thresholds: { lines: 90, functions: 90, branches: 90, statements: 90 },
    },
  },
});
