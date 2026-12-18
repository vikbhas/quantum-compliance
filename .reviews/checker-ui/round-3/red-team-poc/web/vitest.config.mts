import { defineConfig } from "vitest/config";
import path from "node:path";

const web = path.resolve(__dirname, "../../../../../apps/web");

export default defineConfig({
  resolve: { alias: { "@": path.join(web, "src") } },
  oxc: { jsx: { runtime: "automatic" } },
  test: { root: __dirname, include: ["*.test.ts"], environment: "node" },
});
