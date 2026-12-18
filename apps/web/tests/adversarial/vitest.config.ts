import path from "node:path";
import { defineConfig } from "vitest/config";

/**
 * Adversarial tests from the test-engineer review (checker-ui round 1). Run with:
 *   npx vitest run --config tests/adversarial/vitest.config.ts
 * Several tests are PROOFS of findings and fail on purpose until the finding is fixed
 * (see .reviews/checker-ui/round-1/test-engineer.md). They are not part of `npm test`.
 */
export default defineConfig({
  root: path.resolve(__dirname, "../.."),
  resolve: { alias: { "@": path.resolve(__dirname, "../../src") } },
  oxc: { jsx: { runtime: "automatic" } },
  test: {
    include: ["tests/adversarial/**/*.test.ts", "tests/adversarial/**/*.test.tsx"],
    exclude: ["tests/adversarial/**/*.int.test.ts", "**/node_modules/**"],
    environment: "node",
  },
});
