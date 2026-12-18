import { defineConfig } from "vitest/config";
import path from "node:path";

const web = path.resolve(__dirname, "../../../../../apps/web");

export default defineConfig({
  resolve: { alias: { "@": path.join(web, "src") } },
  test: { root: __dirname, include: ["*.int.test.ts"], environment: "node", fileParallelism: false, testTimeout: 60_000, hookTimeout: 60_000 },
});
