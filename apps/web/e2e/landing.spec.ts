import { expect, test } from "@playwright/test";
import { APP_ORIGIN, E2E_PRIVACY_CONTACT, MAIL_DISABLED_ORIGIN } from "./constants";
import { clientIp, seedResult } from "./helpers";

test("landing: hero, check form, what we check / do not do, FAQ, privacy link", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "QuantumReady" })).toBeVisible();
  await expect(page.getByLabel("Domain")).toBeVisible();
  await expect(page.getByTestId("scope")).toContainText("one normal TLS handshake on port 443");
  await expect(page.getByTestId("faq")).toContainText("post-quantum key exchange");
  await page.getByRole("link", { name: "Privacy notice" }).click();
  await expect(page).toHaveURL(/\/privacy$/);
  await expect(page.getByTestId("retention-table")).toContainText("48 hours if not confirmed; 7 days after confirmation");
  await expect(page.getByTestId("retention-table")).toContainText("not stored");
  // J-3: 24 h to confirm + 7 days after confirmation.
  await expect(page.getByRole("main")).toContainText("for up to 8 days");
  await expect(page.getByTestId("retention-table")).not.toContainText("12 months");
  // L-4 (DA-checker-ui-9): a contact for Art. 17 and domain-owner takedown requests.
  await expect(page.getByTestId("privacy-contact")).toContainText("domain owners to remove a shared grade");
  // F-1(b): the contact is the validated PRIVACY_CONTACT_EMAIL, not the .invalid placeholder.
  await expect(page.getByTestId("privacy-contact-email")).toHaveText(E2E_PRIVACY_CONTACT);
  await expect(page.getByTestId("privacy-contact")).not.toContainText(".invalid");
});

test("J-5 (TE-checker-ui-r3-4): the FAQ names share links and the PDF only where they are enabled", async ({ page }) => {
  // Production defaults: SHARE_LINKS unset, MAIL_TRANSPORT=disabled.
  await page.goto(`${MAIL_DISABLED_ORIGIN}/`);
  await expect(page.getByTestId("faq")).toContainText("Results are kept for 24 hours.");
  await expect(page.getByTestId("faq")).not.toContainText(/share link|PDF/i);
  // The same build with both enabled: the flags are read per request, not at build time.
  await page.goto(`${APP_ORIGIN}/`);
  await expect(page.getByTestId("faq")).toContainText("create a share link");
  await expect(page.getByTestId("faq")).toContainText("ask for the PDF report");
});

test("D-24: a failed, ungraded check shows 'No grade' and offers no share or PDF", async ({ page }) => {
  const checkId = await seedResult("failed-ungraded.json");
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`/check/${checkId}`);
  await expect(page.getByTestId("no-grade")).toHaveText("No grade");
  await expect(page.getByTestId("grade")).toHaveCount(0);
  await expect(page.getByTestId("check-error-code")).toContainText("If this happens again");
  await expect(page.getByTestId("compat-hint")).toContainText("Brainpool");
  await expect(page.getByTestId("share")).toHaveCount(0);
  await expect(page.getByTestId("report-gate")).toHaveCount(0);
});

test("D-18: an unknown checkId is retried briefly before 'not found'", async ({ page }) => {
  const calls: number[] = [];
  page.on("request", (r) => {
    if (r.url().includes("/api/v1/tls-check/")) calls.push(Date.now());
  });
  await page.goto("/check/0b8f4f3e-1c2d-4e5f-9a0b-0000000dead1");
  await expect(page.getByTestId("check-status")).toContainText("not found", { timeout: 10_000 });
  expect(calls.length).toBe(4);
  expect(calls[3]! - calls[0]!).toBeGreaterThanOrEqual(2500);
});

test("flow 7: MAIL_TRANSPORT=disabled hides the PDF gate and the API answers 503", async ({ page, request }) => {
  const checkId = await seedResult("grade-a.json");
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`${MAIL_DISABLED_ORIGIN}/check/${checkId}`);
  await expect(page.getByTestId("grade")).toHaveText("A");
  await expect(page.getByTestId("report-gate")).toHaveCount(0);
  const res = await request.post(`${MAIL_DISABLED_ORIGIN}/api/v1/report-requests`, {
    headers: { Origin: MAIL_DISABLED_ORIGIN, "x-forwarded-for": clientIp() },
    data: { checkId, email: "x@e2e-fixture.eu", locale: "en", consentTextVersion: "2026-12-v3" },
  });
  expect(res.status()).toBe(503);
  expect(await res.json()).toEqual({ error: "email_disabled" });
  // The main stack (outbox transport) does show the gate for the same result.
  await page.goto(`${APP_ORIGIN}/check/${checkId}`);
  await expect(page.getByTestId("report-gate")).toBeVisible();
});

test("L-2 (TE-checker-ui-10) flow 1 from the landing page itself: / -> domain -> result A", async ({ page }) => {
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto("/");
  await page.getByLabel("Domain").fill("pq.e2e-fixture.eu");
  await page.getByRole("button", { name: "Check TLS" }).click();
  await expect(page).toHaveURL(/\/check\/[0-9a-f-]{36}$/);
  await expect(page.getByTestId("grade")).toHaveText("A", { timeout: 25_000 });
  await expect(page.getByRole("button", { name: "Create share link" })).toBeVisible();
});

test("L-2 (TE-checker-ui-8) D-7 non-vacuous: a check that stays running is polled with growing gaps and given up after ~30 s", async ({ page }) => {
  test.setTimeout(60_000);
  const checkId = await seedResult("grade-a.json", {
    status: "running",
    grade: undefined,
    finishedAt: undefined,
    tls: undefined,
    gradeReasons: [],
    findings: [],
  });
  const polls: number[] = [];
  page.on("request", (r) => {
    if (r.url().endsWith(`/api/v1/tls-check/${checkId}`)) polls.push(Date.now());
  });
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(`/check/${checkId}`);
  await expect(page.getByTestId("check-status")).toContainText("still running", { timeout: 40_000 });
  // 1 initial request + 9 scheduled polls (0.5, 1, 2, then 4 s x6 = 27.5 s): 10 requests.
  expect(polls.length).toBe(10);
  const gaps = polls.slice(1).map((t, i) => t - polls[i]!);
  expect(gaps[0]!).toBeLessThan(900);
  expect(gaps[3]!).toBeGreaterThan(3500);
  expect(polls.at(-1)! - polls[0]!).toBeLessThanOrEqual(30_000);
  await page.waitForTimeout(5000);
  expect(polls.length).toBe(10); // nothing after giving up
});
