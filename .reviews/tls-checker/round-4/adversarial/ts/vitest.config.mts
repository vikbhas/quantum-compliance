// Adversarial test-engineer suite (round 4). Not part of the build or coverage gates.
// Run from the repo root:
//   node_modules/.bin/vitest run --config .reviews/tls-checker/round-4/adversarial/ts/vitest.config.mts
import { defineConfig } from "vitest/config";

export default defineConfig({
  root: import.meta.dirname,
  test: { include: ["*.test.ts"], environment: "node" },
});
