import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { CONSENT_COPY, consentCopy } from "./consent-copy";

describe("report-gate notice v2026-12-v3 (plan §3, plan change request 9)", () => {
  it("is versioned with the shared consent version", () => {
    expect(CONSENT_COPY.version).toBe(CONSENT_TEXT_VERSION);
    expect(CONSENT_TEXT_VERSION).toBe("2026-12-v3");
  });

  it("M-1(a): no marketing consent text exists in either language", () => {
    for (const locale of ["en", "de"] as const) {
      const c = consentCopy(locale) as unknown as Record<string, string>;
      expect(Object.keys(c)).not.toContain("marketing");
      expect(Object.values(c).join(" ")).not.toMatch(/marketing|newsletter|monthly|monatlich|withdraw|widerruf/i);
    }
  });

  it("M-1(e): EN notice says the address is not stored and names the 8-day maximum of the pseudonymous code (J-3)", () => {
    const en = consentCopy("en");
    expect(en.notice).toBe(
      "We will email you a link to download this report. We use your address only to send this one email and do not store it. " +
        "To limit how often one address can be emailed, we keep a pseudonymous code derived from it for up to 8 days.",
    );
    expect(en.privacyLink).toBe("Privacy notice");
  });

  it("DE notice states the same facts", () => {
    const de = consentCopy("de");
    expect(de.notice).toMatch(/nicht gespeichert|speichern sie nicht/i);
    expect(de.notice).toMatch(/8 Tage/);
    for (const v of Object.values(de)) expect(v).toMatch(/\S/);
  });

  it("M-2 step 5: the 'sent' copy says a recent email is not repeated and to check the earlier one (EN/DE)", () => {
    expect(consentCopy("en").sent).toMatch(/recently/);
    expect(consentCopy("en").sent).toMatch(/earlier email/);
    expect(consentCopy("de").sent).toMatch(/kürzlich/);
    expect(consentCopy("de").sent).toMatch(/frühere/);
  });
});
