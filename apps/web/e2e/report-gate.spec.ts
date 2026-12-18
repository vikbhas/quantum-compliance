import fs from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { extractPdfText } from "../src/server/report-pdf/testing";
import { APP_ORIGIN } from "./constants";
import { clientIp, confirmLinkFor, dumpAllTables, e2eEmail, outboxFor, outboxRaw, requestRow, seedResult } from "./helpers";

const VERSION = "2026-12-v3";

async function requestReport(page: Page, checkId: string, email: string, opts: { locale?: "en" | "de" } = {}) {
  await page.goto(`/check/${checkId}`);
  await expect(page.getByTestId("grade")).toBeVisible();
  // M-1: there is no marketing checkbox.
  await expect(page.getByTestId("marketing-consent")).toHaveCount(0);
  await expect(page.getByTestId("consent-notice")).toContainText("do not store it");
  if (opts.locale) await page.getByLabel("Report language").selectOption(opts.locale);
  await page.locator("#report-email").fill(email);
  await page.getByRole("button", { name: /PDF/ }).click();
  await expect(page.getByTestId("report-sent")).toBeVisible();
}

async function downloadPdf(page: Page, link: string): Promise<Buffer> {
  await page.goto(link);
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download PDF" }).click()]);
  expect(download.suggestedFilename()).toBe("quantumready-tls-report.pdf");
  return fs.readFileSync((await download.path())!);
}

test("flow 3: fixed-text email with a fragment link -> download -> PDF with the certificate caveat", async ({ page }) => {
  const checkId = await seedResult("grade-b.json");
  const email = e2eEmail("pdf");
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await requestReport(page, checkId, email);

  const [mail] = outboxFor(email);
  expect(mail?.subject).toBe("Your QuantumReady TLS report: please confirm your email address");
  expect(mail?.text).not.toContain("classical.example.com");
  expect(mail?.text).not.toMatch(/marketing|newsletter/i);
  const link = await confirmLinkFor(email);
  expect(link.startsWith(`${APP_ORIGIN}/report/confirm#t=`)).toBe(true);
  const token = link.split("#t=")[1]!;

  // D3: a GET (mail scanner prefetch) never confirms.
  const prefetch = await page.request.get(link);
  expect(prefetch.status()).toBe(200);
  expect((await requestRow(token))?.status).toBe("pending");

  const pdf = await downloadPdf(page, link);
  expect(pdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");
  const text = extractPdfText(pdf);
  expect(text).toContain("Domain: classical.example.com");
  expect(text).toContain("Grade of the connection we negotiated: B");
  expect(text).toContain("Certificate: not quantum-safe (RSA)");
  expect((await requestRow(token))?.status).toBe("confirmed");
});

test("flow 4 (plan change request 9): no marketing consent; no table stores the address; marketingConsent is 400", async ({ page, request }) => {
  const checkId = await seedResult("grade-a.json");
  const local = `rowcheck${Date.now()}`;
  const email = `${local}+tag@e2e-fixture.eu`;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await requestReport(page, checkId, email, { locale: "de" });
  expect(outboxFor(email)[0]?.locale).toBe("de");
  const link = await confirmLinkFor(email);
  const pdf = await downloadPdf(page, link);
  const text = extractPdfText(pdf);
  expect(text).toContain("Note der ausgehandelten Verbindung: A");
  expect(text).toContain("Zertifikat: nicht quantensicher (ECDSA)");
  expect((await requestRow(link.split("#t=")[1]!))?.recipient_key).toMatch(/^[0-9a-f]{64}$/);
  // M-1(e) / DA-5: after request and confirm, no table holds any part of the address.
  const dump = (await dumpAllTables()).toLowerCase();
  expect(dump).not.toContain(local);

  for (const marketingConsent of [true, false]) {
    const res = await request.post("/api/v1/report-requests", {
      headers: { Origin: APP_ORIGIN, "x-forwarded-for": clientIp() },
      data: { checkId, email: e2eEmail("mkt"), locale: "en", marketingConsent, consentTextVersion: VERSION },
    });
    expect(res.status()).toBe(400);
  }
  // The old leads API and unsubscribe page are gone.
  expect((await request.post("/api/v1/leads/unsubscribe", { headers: { Origin: APP_ORIGIN }, data: { token: "a".repeat(43) } })).status()).toBe(404);
  expect((await request.get("/unsubscribe")).status()).toBe(404);
});

test("flow 5: abuse cases", async ({ request }) => {
  const checkId = await seedResult("grade-a.json");
  const post = (path: string, data: unknown, ip = clientIp(), origin = APP_ORIGIN) =>
    request.post(path, { headers: { Origin: origin, "x-forwarded-for": ip }, data });
  const body = (email: string) => ({ checkId, email, locale: "en", consentTextVersion: VERSION });

  // T1: CRLF / encoded CRLF -> 400 and nothing written to the outbox.
  const marker = `crlf${Date.now()}`;
  for (const email of [`${marker}@e2e-fixture.eu\r\nBcc: victim@e2e-fixture.eu`, `${marker}@e2e-fixture.eu%0d%0aBcc:victim@e2e-fixture.eu`]) {
    const res = await post("/api/v1/report-requests", body(email));
    expect(res.status()).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
  }
  expect(outboxRaw()).not.toContain(marker);

  // D1 / P-RCPT: requests to one mailbox (also via +tags, from different clients) are all 202,
  // but only 2 unconfirmed emails exist. Sliding window: independent of the wall clock.
  const victim = e2eEmail("victim");
  const tagged = victim.replace("@", "+x@");
  for (const to of [victim, tagged, victim]) {
    const res = await post("/api/v1/report-requests", body(to));
    expect(res.status()).toBe(202);
    expect(await res.json()).toEqual({ status: "confirmation_sent" });
  }
  await expect.poll(() => outboxFor(victim).length + outboxFor(tagged).length).toBe(2);

  // T5: cross-origin POSTs are refused.
  expect((await post("/api/v1/report-requests", body(e2eEmail("x")), clientIp(), "https://evil.example")).status()).toBe(403);
  expect((await post("/api/v1/report-requests/confirm", { token: "a".repeat(43) }, clientIp(), "https://evil.example")).status()).toBe(403);

  // D2/S2: 5 downloads, then the 6th is 404 (same code as an unknown token).
  const token = (await confirmLinkFor(victim)).split("#t=")[1]!;
  const ip = clientIp();
  for (let i = 0; i < 5; i++) {
    const res = await post("/api/v1/report-requests/confirm", { token }, ip);
    expect(res.status(), `download ${i + 1}`).toBe(200);
    expect(res.headers()["content-type"]).toBe("application/pdf");
    expect(res.headers()["content-disposition"]).toBe('attachment; filename="quantumready-tls-report.pdf"');
    expect(res.headers()["x-qr-unsubscribe-url"]).toBeUndefined();
  }
  const sixth = await post("/api/v1/report-requests/confirm", { token }, ip);
  expect(sixth.status()).toBe(404);
  expect(await sixth.json()).toEqual({ error: "not_found" });
  expect((await post("/api/v1/report-requests/confirm", { token: "b".repeat(43) }, ip)).status()).toBe(404);

  // P-RCPT: the confirmation freed one slot, so the owner's next request sends again.
  expect((await post("/api/v1/report-requests", body(victim))).status()).toBe(202);
  await expect.poll(() => outboxFor(victim).length + outboxFor(tagged).length).toBe(3);
});

test("L-2 (TE-checker-ui-10): non-ASCII / IDN / IP-literal emails are 400 end to end and nothing reaches the outbox", async ({ request }) => {
  const checkId = await seedResult("grade-a.json");
  const marker = `nonascii${Date.now()}`;
  for (const email of [`${marker}ü@e2e-fixture.eu`, `${marker}@bücher-e2e-fixture.eu`, `${marker}@[127.0.0.1]`, `${marker} @e2e-fixture.eu`]) {
    const res = await request.post("/api/v1/report-requests", {
      headers: { Origin: APP_ORIGIN, "x-forwarded-for": clientIp() },
      data: { checkId, email, locale: "en", consentTextVersion: VERSION },
    });
    expect(res.status(), JSON.stringify(email)).toBe(400);
  }
  expect(outboxRaw()).not.toContain(marker);
});

test("L-2 (TE-checker-ui-10) D3: opening the confirm link in a JS-executing browser changes nothing until a click", async ({ page }) => {
  const checkId = await seedResult("grade-a.json");
  const email = e2eEmail("scanner");
  const res = await page.request.post("/api/v1/report-requests", {
    headers: { Origin: APP_ORIGIN, "x-forwarded-for": clientIp() },
    data: { checkId, email, locale: "en", consentTextVersion: VERSION },
  });
  expect(res.status()).toBe(202);
  const link = await confirmLinkFor(email);
  await page.setExtraHTTPHeaders({ "x-forwarded-for": clientIp() });
  await page.goto(link);
  await expect(page.getByRole("button", { name: "Download PDF" })).toBeVisible();
  await page.waitForLoadState("networkidle");
  const row = await requestRow(link.split("#t=")[1]!);
  expect(row).toMatchObject({ status: "pending", downloads: 0 });
});
