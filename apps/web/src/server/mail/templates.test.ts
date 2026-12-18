import { describe, expect, it } from "vitest";
import { REPORT_CONFIRM, buildEmail, type MailMessage } from "./templates";

const ORIGIN = "https://quantumready.example";
const TOKEN = "Q".repeat(43);
const url = (t = TOKEN) => `${ORIGIN}/report/confirm#t=${t}`;
const cfg = { appOrigin: ORIGIN, from: "noreply@quantumready.example" };
const msg = (over: Partial<MailMessage> = {}): MailMessage => ({
  to: "alice@example.com",
  template: "report_confirm",
  locale: "en",
  confirmUrl: url(),
  ...over,
});

/** Deterministic PRNG so the property test is reproducible. */
function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

describe("report_confirm template (D1/T1: fixed text, no user content)", () => {
  it("EN and DE: constant subject; the body is the template with only the confirm URL substituted", () => {
    for (const locale of ["en", "de"] as const) {
      const e = buildEmail(msg({ locale }), cfg);
      expect(e.subject).toBe(REPORT_CONFIRM[locale].subject);
      expect(e.text).toBe(REPORT_CONFIRM[locale].body.replace("{confirmUrl}", url()));
      expect(e.from).toBe(cfg.from);
      expect(e.to).toBe("alice@example.com");
    }
  });

  it("the template text names no host, check or grade", () => {
    for (const t of Object.values(REPORT_CONFIRM)) {
      expect(`${t.subject}\n${t.body}`).not.toMatch(/\{host\}|\{grade\}|\{checkId\}/);
      expect(t.body.match(/\{[a-zA-Z]+\}/g)).toEqual(["{confirmUrl}"]);
      expect(t.subject).not.toMatch(/[\r\n]/);
    }
  });

  it("property: for any valid token and recipient, subject and body differ from the template only in the token", () => {
    const rand = rng(42);
    for (let i = 0; i < 500; i++) {
      const token = Array.from({ length: 43 }, () => ALPHABET[Math.floor(rand() * ALPHABET.length)]).join("");
      const local = Array.from({ length: 1 + Math.floor(rand() * 20) }, () => "abcxyz019._+-"[Math.floor(rand() * 13)]).join("");
      const to = `${local.replace(/^[._+-]+|[._+-]+$/g, "") || "a"}@example.com`.replace(/\.\.+/g, ".");
      const locale = rand() < 0.5 ? "en" : "de";
      let e;
      try {
        e = buildEmail(msg({ to, locale, confirmUrl: url(token) }), cfg);
      } catch {
        continue; // an address the schema refuses never produces an email
      }
      expect(e.subject).toBe(REPORT_CONFIRM[locale].subject);
      expect(e.text.replace(token, "{token}")).toBe(REPORT_CONFIRM[locale].body.replace("{confirmUrl}", url("{token}")));
    }
  });

  it.each([
    ["foreign origin", "https://evil.example/report/confirm#t=" + TOKEN],
    ["query token", `${ORIGIN}/report/confirm?t=${TOKEN}`],
    ["other path", `${ORIGIN}/g/${TOKEN}`],
    ["short token", `${ORIGIN}/report/confirm#t=abc`],
    ["appended text", `${url()}\r\nBcc: v@example.org`],
    ["user text", `${url()} Click here: http://evil.example`],
    ["redirect param", `${ORIGIN}/report/confirm?next=https://evil.example#t=${TOKEN}`],
  ])("rejects a confirmUrl with %s", (_n, confirmUrl) => {
    expect(() => buildEmail(msg({ confirmUrl }), cfg)).toThrow();
  });

  it.each(["a@example.com\r\nBcc: v@example.org", "a@example.com\nX: y", "jürgen@example.com", "a@[127.0.0.1]", "A <a@example.com>"])(
    "T1: rejects recipient %j",
    (to) => {
      expect(() => buildEmail(msg({ to }), cfg)).toThrow();
    },
  );

  it.each(["en", "de"] as const)("M-1(c): the %s confirmation email has no marketing wording", (locale) => {
    const m = buildEmail(msg({ locale }), cfg);
    const all = `${m.subject}\n${m.text}`;
    expect(all).not.toMatch(/marketing|newsletter|unsubscribe|abmelden|abbestellen|werbung|angebot/i);
  });

  // F-3 (SEC-checker-ui-r2-1, DA-checker-ui-r2-3): the only text a third party receives must be true.
  // The address is never stored (M-1(e)), and P-RCPT allows a second unconfirmed email, so neither
  // "deleted after 48 hours" nor "we will not email you again" may appear, nor any numeric promise.
  it.each(["en", "de"] as const)("F-3: the %s email makes no false retention or no-further-email promise", (locale) => {
    const m = buildEmail(msg({ locale }), cfg);
    const all = `${m.subject}\n${m.text}`;
    expect(all).not.toMatch(/48 hours|48 Stunden|48 h\b/i);
    expect(all).not.toMatch(/not email you again|never email|no further email|nicht erneut|keine weitere/i);
    expect(all).not.toMatch(/at most|only once|höchstens|nur einmal|\b(two|zwei|one more|noch eine)\b/i);
    expect(all).toContain(locale === "en" ? "If you did not ask for this, ignore this email." : "Wenn Sie dies nicht angefordert haben, ignorieren Sie diese E-Mail.");
  });

  it("F-3: EN states the CONSENT_COPY facts: address not stored, pseudonymous code kept up to 8 days (J-3)", () => {
    const t = buildEmail(msg({ locale: "en" }), cfg).text;
    expect(t).toMatch(/we do not store (it|your address|this address)/i);
    expect(t).toMatch(/pseudonymous code/i);
    expect(t).toMatch(/up to 8 days/i);
  });

  it("F-3: DE states the CONSENT_COPY facts: Adresse nicht gespeichert, pseudonymer Code bis zu 8 Tage (J-3)", () => {
    const t = buildEmail(msg({ locale: "de" }), cfg).text;
    expect(t).toMatch(/nicht gespeichert/);
    expect(t).toMatch(/pseudonymen Code/);
    expect(t).toMatch(/bis zu 8 Tage/);
  });

  it("rejects an unknown template or locale", () => {
    expect(() => buildEmail(msg({ template: "marketing" as never }), cfg)).toThrow();
    expect(() => buildEmail(msg({ locale: "fr" as never }), cfg)).toThrow();
  });
});
