import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  test: {
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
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
      ],
      thresholds: { lines: 90, functions: 90, branches: 90, statements: 90 },
    },
  },
});
