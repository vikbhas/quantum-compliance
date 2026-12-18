import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import PrivacyPage from "@/app/privacy/page";
import { consentCopy } from "@/lib/consent-copy";
import { REPORT_CONFIRM } from "../mail/templates";
import { RETENTION } from "./retention-policy";

/**
 * J-3 (SEC-checker-ui-r3-3): recipient_key lives until a request is confirmed at the last moment
 * plus the confirmed-row retention. Every text that promises a maximum must state that number.
 */
const DAY_MS = 24 * 3_600_000;
const MAX_DAYS = (RETENTION.confirmLinkValidMs + RETENTION.confirmedRequestMs) / DAY_MS;

const privacyParagraph = () =>
  renderToStaticMarkup(PrivacyPage())
    .split("</p>")
    .filter((p) => p.includes("pseudonymous code derived from the address with a secret key"))
    .join("");

describe("J-3: the stated maximum for the pseudonymous code equals the real one", () => {
  it("the maximum is a whole number of days and covers an unconfirmed request", () => {
    expect(Number.isInteger(MAX_DAYS)).toBe(true);
    expect(RETENTION.pendingRequestMs).toBeLessThanOrEqual(MAX_DAYS * DAY_MS);
  });

  it.each([
    ["EN email", () => REPORT_CONFIRM.en.body, /up to (\d+) days/g],
    ["DE email", () => REPORT_CONFIRM.de.body, /bis zu (\d+) Tage/g],
    ["EN notice", () => consentCopy("en").notice, /up to (\d+) days/g],
    ["DE notice", () => consentCopy("de").notice, /bis zu (\d+) Tage/g],
    ["/privacy paragraph", privacyParagraph, /up to (\d+) days/g],
  ])("%s", (_name, text, promise) => {
    expect([...text().matchAll(promise)].map((m) => Number(m[1]))).toEqual([MAX_DAYS]);
  });

  it("the changed notice has a new version", () => {
    expect(CONSENT_TEXT_VERSION).toBe("2026-12-v3");
  });
});
