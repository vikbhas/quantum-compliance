import path from "node:path";
import { defineConfig } from "@playwright/test";
import base from "../../playwright.config";

/**
 * Adversarial e2e (test-engineer review, checker-ui round 1): the same stack as `npm run e2e`,
 * only the spec directory differs. Run from apps/web:
 *   npx playwright test -c tests/adversarial/playwright.config.ts
 */
const WEB = path.resolve(__dirname, "../..");
const servers = Array.isArray(base.webServer) ? base.webServer : base.webServer ? [base.webServer] : [];

export default defineConfig({
  ...base,
  testDir: path.join(__dirname, "e2e"),
  globalSetup: path.join(WEB, "e2e", "global-setup.ts"),
  outputDir: path.join(WEB, "test-results", "adversarial"),
  webServer: servers.map((s) => ({ ...s, cwd: s.cwd ? path.resolve(WEB, s.cwd) : WEB })),
});
