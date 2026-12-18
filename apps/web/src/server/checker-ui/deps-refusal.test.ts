import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * F-7 (TE-checker-ui-r2-5), moved from tests/adversarial/round-2: the L-5 refusal WIRING in
 * deps.ts (coverage-excluded wiring) is driven here with mocks, in the DoD unit suite. The e2e
 * suite exercises only the safe branch; the int tests call checkSessionRole directly.
 */
const h = vi.hoisted(() => ({
  verdict: { safe: true } as { safe: boolean; reason?: string },
  checkCalls: 0,
  checkThrows: false,
  ended: 0,
  logs: [] as string[],
  nodeEnv: "production",
}));

vi.mock("@/lib/env", () => ({
  loadEnv: () => ({
    NODE_ENV: h.nodeEnv,
    DATABASE_URL: "postgres://localhost/x",
    REDIS_URL: "redis://127.0.0.1:6379",
    RATE_LIMIT_HMAC_KEY: "k".repeat(64),
    EMAIL_HMAC_KEY: "e".repeat(64),
    TRUSTED_PROXY_HOPS: 1,
    APP_ORIGIN: "https://q.example.eu",
    MAIL_TRANSPORT: "disabled",
    SHARE_LINKS: "enabled",
  }),
}));
vi.mock("@/server/db/pool", () => ({
  createDb: () => ({ query: vi.fn(), transaction: vi.fn(), end: async () => void h.ended++ }),
}));
vi.mock("@/server/db/role-guard", () => ({
  checkSessionRole: async () => {
    h.checkCalls++;
    if (h.checkThrows) throw new Error("db down");
    return h.verdict;
  },
}));
vi.mock("@/server/tls-check/deps", () => ({ redisClient: () => ({}) }));
vi.mock("@/server/tls-check/log", async (orig) => ({
  ...(await orig<object>()),
  jsonLog: (event: string, fields: object) => h.logs.push(JSON.stringify({ event, ...fields })),
}));

beforeEach(() => {
  vi.resetModules();
  Object.assign(h, { verdict: { safe: true }, checkCalls: 0, checkThrows: false, ended: 0, logs: [], nodeEnv: "production" });
});

async function load() {
  return import("@/server/checker-ui/deps");
}

describe("F-7 / L-5: getCheckerUiDeps() refusal wiring", () => {
  it("an unsafe role: 503 busy on every request, checked once, pool closed, one log line", async () => {
    h.verdict = { safe: false, reason: "superuser" };
    const { withCheckerUi } = await load();
    const handler = vi.fn(async () => new Response("served"));
    const r1 = await withCheckerUi(handler);
    const r2 = await withCheckerUi(handler);
    expect([r1.status, r2.status]).toEqual([503, 503]);
    expect(handler).not.toHaveBeenCalled();
    expect(h.checkCalls).toBe(1);
    expect(h.ended).toBe(1);
    expect(h.logs.filter((l) => l.includes("checker_ui_refused"))).toHaveLength(1);
    expect(h.logs[0]).toContain('"reason":"superuser"');
  });

  it("a failed check (DB down) is retried on the next request, then serves", async () => {
    h.checkThrows = true;
    const { withCheckerUi } = await load();
    const handler = vi.fn(async () => new Response("served"));
    expect((await withCheckerUi(handler)).status).toBe(503);
    h.checkThrows = false;
    expect((await withCheckerUi(handler)).status).toBe(200);
    expect(h.checkCalls).toBe(2);
  });

  it("F-7 (TE-checker-ui-r2-5): a failed check (DB down) does not leak the pool it created (each retry creates a new one)", async () => {
    h.checkThrows = true;
    const { withCheckerUi } = await load();
    for (let i = 0; i < 3; i++) await withCheckerUi(async () => new Response("x"));
    // Desired: every pool created for a failed attempt is ended.
    expect(h.ended).toBe(3);
  });

  it("outside production the guard is not run", async () => {
    h.nodeEnv = "development";
    h.verdict = { safe: false, reason: "superuser" };
    const { withCheckerUi } = await load();
    expect((await withCheckerUi(async () => new Response("served"))).status).toBe(200);
    expect(h.checkCalls).toBe(0);
  });
});
