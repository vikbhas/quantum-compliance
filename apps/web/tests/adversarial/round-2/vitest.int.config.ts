import path from "node:path";
import { defineConfig } from "vitest/config";

/**
 * Round-2 adversarial integration tests (test-engineer, checker-ui). Not part of `npm run test:int`.
 *   DATABASE_URL=postgres://localhost:5432/postgres \
 *     npx vitest run --config tests/adversarial/round-2/vitest.int.config.ts
 * Needs a superuser DATABASE_URL (one throwaway database per file) and Redis at REDIS_URL (loopback).
 */
export default defineConfig({
  root: path.resolve(__dirname, "../../.."),
  resolve: { alias: { "@": path.resolve(__dirname, "../../../src") } },
  test: {
    include: ["tests/adversarial/round-2/**/*.int.test.ts"],
    environment: "node",
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
