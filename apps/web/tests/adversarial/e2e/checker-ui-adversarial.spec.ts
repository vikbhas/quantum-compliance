import { expect, test } from "@playwright/test";
import { APP_ORIGIN } from "../../../e2e/constants";
import { clientIp, seedResult } from "../../../e2e/helpers";

/**
 * Adversarial e2e for checker-ui (test-engineer review, round 1). Tests named PROOF demonstrate
 * a finding in .reviews/checker-ui/round-1/test-engineer.md. TE-checker-ui-7 is INFO/deferred
 * (ADR 0003 §6). The non-ASCII, JS-confirm, D-7 and flow-1-from-/ tests moved to apps/web/e2e in round 2.
 */

test("PROOF (TE-checker-ui-7): a rate-limited /g/{token} view answers 429, not 200", async ({ request }) => {
  const ip = clientIp();
  const headers = { "x-forwarded-for": ip };
  const statuses: number[] = [];
  let lastBody = "";
  for (let i = 0; i < 125; i++) {
    const r = await request.get("/g/AAAAAAAAAAAAAAAAAAAAAA", { headers });
    statuses.push(r.status());
    lastBody = await r.text();
  }
  expect(statuses[0]).toBe(404); // unknown token while under the limit
  expect(lastBody).toContain("Too many requests"); // the limiter did trip...
  // ...but 120/min/client (plan §4) is reported with HTTP 200 instead of 429.
  expect(statuses.at(-1)).toBe(429);
});

test("share: the 4th link for one result is refused (D2) and the UI says so", async ({ page }) => {
  const checkId = await seedResult("grade-b.json");
  for (let i = 0; i < 3; i++) {
    const r = await page.request.post("/api/v1/shares", { headers: { Origin: APP_ORIGIN, "x-forwarded-for": clientIp() }, data: { checkId } });
    expect(r.status()).toBe(201);
  }
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`/check/${checkId}`);
  await page.getByRole("button", { name: "Create share link" }).click();
  await expect(page.getByTestId("share-error")).toContainText("maximum number of share links");
});

