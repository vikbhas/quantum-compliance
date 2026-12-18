import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";
import {
  APP_ORIGIN,
  APP_PORT,
  E2E_APP_DATABASE_URL,
  E2E_OUTBOX_DIR,
  E2E_PRIVACY_CONTACT,
  E2E_REDIS_URL,
  MAIL_DISABLED_ORIGIN,
  MAIL_DISABLED_PORT,
  WORKER_PORT,
} from "./e2e/constants";

// Secrets for the e2e stack are generated per run, never committed (CLAUDE.md).
const workerToken = randomBytes(32).toString("hex");

// Production build + consumer share this env. Loopback http is allowed only through the
// explicit test flag (SEC-scaffold-r2-2). One trusted proxy hop lets tests pick a client IP.
const appEnv = {
  NODE_ENV: "production",
  NEXT_PUBLIC_APP_URL: APP_ORIGIN,
  QR_E2E_ALLOW_HTTP_LOOPBACK: "1",
  REDIS_URL: E2E_REDIS_URL,
  TLS_WORKER_URL: `http://127.0.0.1:${WORKER_PORT}`,
  TLS_WORKER_TOKEN: workerToken,
  RATE_LIMIT_HMAC_KEY: randomBytes(32).toString("hex"),
  TRUSTED_PROXY_HOPS: "1",
  // checker-ui: loopback Postgres as the least-privilege qr_e2e_web login (L-5); the outbox transport is allowed in this production build only
  // because the origin is loopback AND QR_E2E_ALLOW_HTTP_LOOPBACK=1 (env.ts, I3).
  DATABASE_URL: E2E_APP_DATABASE_URL,
  MAIL_TRANSPORT: "outbox",
  MAIL_OUTBOX_DIR: E2E_OUTBOX_DIR,
  EMAIL_HMAC_KEY: randomBytes(32).toString("hex"),
  // F-1: share links default to disabled in production; the main e2e stack enables them explicitly.
  SHARE_LINKS: "enabled",
  // F-1(b): required in production; the reserved e2e fixture domain (never a real mailbox).
  PRIVACY_CONTACT_EMAIL: E2E_PRIVACY_CONTACT,
};

// Second server: production defaults for both launch gates (mail disabled, SHARE_LINKS unset -> disabled).
const defaultsEnv: Record<string, string> = { ...appEnv };
delete defaultsEnv.SHARE_LINKS;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  globalSetup: "./e2e/global-setup.ts",
  use: { baseURL: APP_ORIGIN, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      // qr_e2e build: real worker + netguard, with only *.e2e-fixture.eu mapped to local TLS servers.
      command: "go run -tags qr_e2e ./cmd/tlse2e",
      cwd: "../../workers/tls",
      url: `http://127.0.0.1:${WORKER_PORT}/healthz`,
      env: { TLS_WORKER_TOKEN: workerToken, TLS_WORKER_ADDR: `127.0.0.1:${WORKER_PORT}` },
      reuseExistingServer: false,
      timeout: 180_000,
    },
    {
      command: "npm run worker:tls",
      wait: { stdout: /tls-check consumer ready/ },
      stdout: "pipe",
      env: appEnv,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `npm run build && npm run start -- -H 127.0.0.1 -p ${APP_PORT}`,
      url: `${APP_ORIGIN}/api/health`,
      env: appEnv,
      reuseExistingServer: false,
      timeout: 240_000,
    },
    {
      // Same build, second server with the production defaults MAIL_TRANSPORT=disabled (flow 7) and
      // SHARE_LINKS unset, i.e. disabled (F-1). Web servers start in order, so the build above has finished.
      command: `npm run start -- -H 127.0.0.1 -p ${MAIL_DISABLED_PORT}`,
      url: `${MAIL_DISABLED_ORIGIN}/api/health`,
      env: { ...defaultsEnv, NEXT_PUBLIC_APP_URL: MAIL_DISABLED_ORIGIN, MAIL_TRANSPORT: "disabled" },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
