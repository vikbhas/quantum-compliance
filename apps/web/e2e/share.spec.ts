import { expect, test } from "@playwright/test";
import { APP_ORIGIN, MAIL_DISABLED_ORIGIN } from "./constants";
import { clientIp, seedResult, sql } from "./helpers";

test("flow 2: share -> open in a fresh context -> host and grade, noindex, og:image is a PNG", async ({ page, browser, request }) => {
  const checkId = await seedResult("grade-b.json");
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`/check/${checkId}`);
  await expect(page.getByTestId("grade")).toHaveText("B");
  await page.getByRole("button", { name: "Create share link" }).click();
  const shareUrl = await page.getByTestId("share-url").inputValue();
  expect(shareUrl).toMatch(new RegExp(`^${APP_ORIGIN.replace(/\./g, "\\.")}/g/[A-Za-z0-9_-]{22}$`));
  const token = shareUrl.split("/g/")[1]!;

  // S1: only the hash is stored.
  const rows = await sql<{ token_hash: Buffer }>(
    "SELECT l.token_hash FROM share_links l JOIN check_snapshots s ON s.id = l.snapshot_id WHERE s.check_id = $1",
    [checkId],
  );
  expect(rows).toHaveLength(1);
  expect(rows[0]!.token_hash).toHaveLength(32);
  expect(rows[0]!.token_hash.toString("latin1")).not.toContain(token);

  const fresh = await browser.newContext({ extraHTTPHeaders: { "x-forwarded-for": clientIp() } });
  try {
    const viewer = await fresh.newPage();
    const res = await viewer.goto(shareUrl);
    expect(res?.status()).toBe(200);
    expect(res?.headers()["x-robots-tag"]).toBe("noindex");
    expect(res?.headers()["cache-control"]).toContain("no-store");
    expect(res?.headers()["referrer-policy"]).toBe("no-referrer");
    await expect(viewer.getByTestId("shared-host")).toHaveText("classical.example.com");
    await expect(viewer.getByTestId("shared-grade")).toHaveText("B");
    await expect(viewer.getByTestId("shared-pq")).toHaveText("no");
    await expect(viewer.getByTestId("scope-note")).toContainText("one connection");
    await expect(viewer.locator('meta[name="robots"]')).toHaveAttribute("content", /noindex/);
    const og = await viewer.locator('meta[property="og:image"]').getAttribute("content");
    expect(og).toMatch(new RegExp(`^${APP_ORIGIN.replace(/\./g, "\\.")}/g/${token}/opengraph-image`));
    const img = await request.get(og!, { headers: { "x-forwarded-for": clientIp() } });
    expect(img.status()).toBe(200);
    expect(img.headers()["content-type"]).toBe("image/png");
    expect((await img.body()).subarray(0, 4).toString("hex")).toBe("89504e47");
  } finally {
    await fresh.close();
  }
});

test("flow 2: random and malformed share tokens are 404 (page and OG image)", async ({ request }) => {
  const headers = { "x-forwarded-for": clientIp() };
  for (const token of ["AAAAAAAAAAAAAAAAAAAAAA", "short", "x".repeat(23), "%2e%2e%2fetc"]) {
    expect((await request.get(`/g/${token}`, { headers })).status(), token).toBe(404);
  }
  expect((await request.get("/g/AAAAAAAAAAAAAAAAAAAAAA/opengraph-image", { headers })).status()).toBe(404);
});

test("flow 2: share API refuses cross-origin and ungraded checks", async ({ request }) => {
  const graded = await seedResult("grade-a.json");
  const ungraded = await seedResult("failed-ungraded.json");
  const ip = clientIp();
  const cross = await request.post("/api/v1/shares", { headers: { Origin: "https://evil.example", "x-forwarded-for": ip }, data: { checkId: graded } });
  expect(cross.status()).toBe(403);
  const notReady = await request.post("/api/v1/shares", { headers: { Origin: APP_ORIGIN, "x-forwarded-for": ip }, data: { checkId: ungraded } });
  expect(notReady.status()).toBe(409);
  // T6: a spoofed Host never reaches the URL.
  const ok = await request.post("/api/v1/shares", {
    headers: { Origin: APP_ORIGIN, "x-forwarded-for": ip, "x-forwarded-host": "evil.example" },
    data: { checkId: graded },
  });
  expect(ok.status()).toBe(201);
  expect((await ok.json()).shareUrl).toMatch(new RegExp(`^${APP_ORIGIN.replace(/\./g, "\\.")}/g/`));
  expect(ok.headers()["cache-control"]).toBe("no-store");
});

test("M-4 (DA-1): the share page of an A with an ECDSA certificate shows the certificate caveat", async ({ page, browser }) => {
  const checkId = await seedResult("grade-a.json");
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`/check/${checkId}`);
  await expect(page.getByTestId("grade")).toHaveText("A");
  await page.getByRole("button", { name: "Create share link" }).click();
  const shareUrl = await page.getByTestId("share-url").inputValue();
  const fresh = await browser.newContext({ extraHTTPHeaders: { "x-forwarded-for": clientIp() } });
  try {
    const viewer = await fresh.newPage();
    await viewer.goto(shareUrl);
    await expect(viewer.getByTestId("shared-grade")).toHaveText("A");
    await expect(viewer.getByTestId("shared-pq")).toHaveText("yes");
    await expect(viewer.getByTestId("shared-cert-caveat")).toContainText("Certificate: not quantum-safe (ECDSA)");
    await expect(viewer.getByTestId("shared-cert-caveat")).toContainText("ML-DSA");
  } finally {
    await fresh.close();
  }
});

test("F-1 (DA-checker-ui-r2-1): SHARE_LINKS unset in production = disabled: no button, POST 503, /g and OG 404", async ({ page, request }) => {
  const checkId = await seedResult("grade-a.json");
  // A real share link, created on the main stack (SHARE_LINKS=enabled), in the shared database.
  const created = await request.post(`${APP_ORIGIN}/api/v1/shares`, {
    headers: { Origin: APP_ORIGIN, "x-forwarded-for": clientIp() },
    data: { checkId },
  });
  expect(created.status()).toBe(201);
  const token = String((await created.json()).shareUrl).split("/g/")[1]!;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  expect((await page.goto(`${APP_ORIGIN}/g/${token}`))?.status()).toBe(200);
  const ogUrl = (await page.locator('meta[property="og:image"]').getAttribute("content"))!;
  expect((await request.get(ogUrl, { headers: { "x-forwarded-for": clientIp() } })).status()).toBe(200);

  // The second server runs the same build with the production default (SHARE_LINKS unset).
  await page.goto(`${MAIL_DISABLED_ORIGIN}/check/${checkId}`);
  await expect(page.getByTestId("grade")).toHaveText("A");
  await expect(page.getByTestId("share")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Create share link" })).toHaveCount(0);

  const post = await request.post(`${MAIL_DISABLED_ORIGIN}/api/v1/shares`, {
    headers: { Origin: MAIL_DISABLED_ORIGIN, "x-forwarded-for": clientIp() },
    data: { checkId },
  });
  expect(post.status()).toBe(503);
  expect(await post.json()).toEqual({ error: "share_disabled" });

  const view = await request.get(`${MAIL_DISABLED_ORIGIN}/g/${token}`, { headers: { "x-forwarded-for": clientIp() } });
  expect(view.status()).toBe(404);
  expect(await view.text()).not.toContain("pq.example.com");
  // The same OG image URL that answered 200 on the enabled stack.
  const og = await request.get(ogUrl.replace(APP_ORIGIN, MAIL_DISABLED_ORIGIN), { headers: { "x-forwarded-for": clientIp() } });
  expect(og.status()).toBe(404);
});
