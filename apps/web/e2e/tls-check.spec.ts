import { expect, test, type APIRequestContext } from "@playwright/test";
import { Queue } from "bullmq";
import { Redis } from "ioredis";
import { QUEUE_NAME } from "../src/server/tls-check/queue";
import { APP_ORIGIN, CLASSICAL_HOST, E2E_REDIS_URL, PQ_HOST } from "./constants";

// Tests in this file run one at a time so the SSRF test can assert that the queue does not
// change while it runs (TE-tls-checker-6). Other spec files do not enqueue checks.
test.describe.configure({ mode: "default" });

// Each test uses its own client IP (via the one trusted proxy hop) so rate limits do not interfere.
function clientIp() {
  const b = () => Math.floor(Math.random() * 250) + 1;
  return `100.${b()}.${b()}.${b()}`;
}

async function createCheck(request: APIRequestContext, host: string, ip = clientIp()) {
  return request.post("/api/v1/tls-check", {
    headers: { Origin: APP_ORIGIN, "x-forwarded-for": ip },
    data: { host },
  });
}

test("PQ host: grade A and post-quantum key exchange: yes", async ({ page }) => {
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  // D-7: count result polls; backoff (0.5, 1, 2, 4 s ...) needs far fewer than the old 1 s x 20.
  const polls: string[] = [];
  page.on("request", (r) => {
    if (/\/api\/v1\/tls-check\/[0-9a-f-]{36}$/.test(r.url())) polls.push(r.url());
  });
  await page.goto("/check");
  await page.getByLabel("Domain").fill(PQ_HOST);
  await page.getByRole("button", { name: "Check TLS" }).click();
  await expect(page).toHaveURL(/\/check\/[0-9a-f-]{36}$/);
  await expect(page.getByTestId("grade")).toHaveText("A", { timeout: 25_000 });
  await expect(page.getByTestId("pq-status")).toHaveText("Post-quantum key exchange: yes (X25519MLKEM768)");
  await expect(page.getByTestId("tls-version")).toHaveText("1.3");
  // DA-tls-checker-4/8: the letter is labelled as a connection grade and the scope is stated.
  await expect(page.getByTestId("grade-label")).toHaveText("Grade of the connection we negotiated");
  await expect(page.getByTestId("scope-note")).toContainText("one connection to one IPv4 address");
  await expect(page.getByTestId("scope-note")).toContainText(
    "does not test whether older TLS versions or weaker cipher suites are also enabled",
  );
  await expect(page.getByTestId("scope-note")).toContainText("does not mean the certificate is quantum-safe");
  expect(polls.length).toBeGreaterThan(0);
  expect(polls.length).toBeLessThanOrEqual(9);
  // checker-ui: a graded result offers the share link and the PDF gate.
  await expect(page.getByRole("button", { name: "Create share link" })).toBeVisible();
  await expect(page.getByTestId("report-gate")).toBeVisible();
});

test("classical host: grade B and post-quantum key exchange: no", async ({ page }) => {
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto("/");
  await page.getByLabel("Domain").fill(CLASSICAL_HOST);
  await page.getByRole("button", { name: "Check TLS" }).click();
  await expect(page.getByTestId("grade")).toHaveText("B", { timeout: 25_000 });
  await expect(page.getByTestId("pq-status")).toHaveText("Post-quantum key exchange: no (X25519)");
  await expect(page.getByTestId("scope-note")).toBeVisible();
  await expect(page.getByTestId("kex-group")).toHaveText("X25519");
  await expect(page.getByTestId("grade-reasons")).toContainText("not quantum-safe");
});

const SSRF_HOSTS = ["localhost", "127.0.0.1", "169.254.169.254", "[::1]", "example.internal"];

test("SSRF targets are rejected with 400 and nothing is enqueued", async ({ request }) => {
  // TE-tls-checker-6: assert on the BullMQ queue itself, not on dedupe keys for raw strings.
  // Jobs are removed on completion, so wait until earlier jobs have drained, then check that
  // the counts stay unchanged AND that no "added" event appears in the queue's event stream.
  const queueConn = new Redis(E2E_REDIS_URL, { maxRetriesPerRequest: null });
  const queue = new Queue(QUEUE_NAME, { connection: queueConn });
  const redis = new Redis(E2E_REDIS_URL);
  const eventsKey = `bull:${QUEUE_NAME}:events`;
  try {
    const counts = async () => queue.getJobCounts("waiting", "active", "completed", "failed", "delayed", "prioritized");
    const total = async () => Object.values(await counts()).reduce((a, b) => a + b, 0);
    await expect.poll(total, { timeout: 20_000 }).toBe(0);
    const before = await counts();
    const last = (await redis.xrevrange(eventsKey, "+", "-", "COUNT", 1))[0]?.[0] ?? "0-0";
    const ip = clientIp();
    for (const host of SSRF_HOSTS) {
      const res = await createCheck(request, host, ip);
      expect(res.status(), host).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid_host" });
    }
    expect(await counts()).toEqual(before);
    const added = (await redis.xrange(eventsKey, `(${last}`, "+")).filter(([, fields]) => fields[1] === "added");
    expect(added).toEqual([]);
  } finally {
    await queue.close();
    queueConn.disconnect();
    redis.disconnect();
  }
});

test("SSRF target in the UI shows an error and stays on the page", async ({ page }) => {
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto("/check");
  await page.getByLabel("Domain").fill("169.254.169.254");
  await page.getByRole("button", { name: "Check TLS" }).click();
  await expect(page.getByTestId("check-error")).toContainText("public domain name");
  await expect(page).toHaveURL(/\/check$/);
});

test("11th request in a minute from one client gets 429", async ({ request }) => {
  const ip = clientIp();
  for (let i = 0; i < 10; i++) expect((await createCheck(request, "localhost", ip)).status()).toBe(400);
  const res = await createCheck(request, "localhost", ip);
  expect(res.status()).toBe(429);
  const body = await res.json();
  expect(body.error).toBe("rate_limited");
  expect(body.retryAfterSeconds).toBeGreaterThan(0);
});

test("cross-origin POST is refused", async ({ request }) => {
  const res = await request.post("/api/v1/tls-check", {
    headers: { Origin: "https://evil.example", "x-forwarded-for": clientIp() },
    data: { host: PQ_HOST },
  });
  expect(res.status()).toBe(403);
});

test("result page and API send noindex and no-store; no IPs in the result", async ({ request }) => {
  const res = await createCheck(request, PQ_HOST);
  expect(res.status()).toBe(202);
  const { checkId } = await res.json();
  const page = await request.get(`/check/${checkId}`);
  expect(page.headers()["x-robots-tag"]).toBe("noindex");
  expect(page.headers()["cache-control"]).toContain("no-store");
  await expect
    .poll(async () => (await (await request.get(`/api/v1/tls-check/${checkId}`)).json()).status, { timeout: 20_000 })
    .toBe("completed");
  const api = await request.get(`/api/v1/tls-check/${checkId}`);
  expect(api.headers()["x-robots-tag"]).toBe("noindex");
  expect(api.headers()["cache-control"]).toBe("no-store");
  const text = await api.text();
  expect(text).not.toMatch(/127\.0\.0\.1|::1|e2e CA/);
  expect((await request.get("/api/v1/tls-check/not-a-uuid")).status()).toBe(404);
});

test("SEC-scaffold-3: production CSP uses a fresh nonce and strict-dynamic, no unsafe-inline scripts", async ({ request }) => {
  const a = (await request.get("/")).headers()["content-security-policy"] ?? "";
  const b = (await request.get("/check")).headers()["content-security-policy"] ?? "";
  const script = a.split(";").map((d) => d.trim()).find((d) => d.startsWith("script-src")) ?? "";
  expect(script).toMatch(/'nonce-[A-Za-z0-9+/=]+'/);
  expect(script).toContain("'strict-dynamic'");
  expect(script).not.toContain("unsafe-inline");
  expect(script).not.toContain("unsafe-eval");
  expect(a).not.toBe(b);
});
