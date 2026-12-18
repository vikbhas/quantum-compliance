/**
 * Red-team PoC, checker-ui round 1. NOT part of the application suite.
 * Run: ./run-web-poc.sh  (vitest with the app's alias; imports application code read-only)
 * Convention: each test asserts the SECURE behaviour; a FAILING test = the attack worked.
 */
import { CONSENT_TEXT_VERSION, EmailSchema, toSharedGrade, type TlsCheckResponse } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { MemoryMailer } from "@/server/mail/memory";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { extractPdfText } from "@/server/report-pdf/testing";
import { renderShareOgImage } from "@/server/og/share-image";
import { TlsCheckStore } from "@/server/tls-check/store";
import { MemoryKv } from "@/server/tls-check/testing";
import {
  handleConfirm,
  handleCreateShare,
  handleReportRequest,
  handleUnsubscribe,
  loadSharedGrade,
  type CheckerUiDeps,
} from "@/server/checker-ui/handlers";
import { CHECKER_UI_LIMITS, CheckerUiLimiter } from "@/server/checker-ui/rate-limit";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { memoryStores } from "@/server/checker-ui/testing";
import { newConfirmToken, newShareToken } from "@/server/checker-ui/tokens";
import { confirmUrl, shareUrl } from "@/server/checker-ui/urls";

const ORIGIN = "https://quantumready.example.eu";
const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";
const T0 = new Date("2026-12-16T12:00:00Z");
const DAY = 86_400_000;

async function stack(opts: { hops?: number } = {}) {
  const kv = new MemoryKv();
  const results = new TlsCheckStore(kv);
  await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }));
  const stores = memoryStores();
  const mail = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example.eu" });
  let clock = T0;
  const deps: CheckerUiDeps = {
    results,
    snapshots: stores.snapshots,
    shares: stores.shares,
    reports: stores.reports,
    leads: stores.leads,
    limiter: new CheckerUiLimiter(kv, () => clock),
    mailer: mail,
    hmacKey: "h".repeat(64),
    emailHmacKey: "e".repeat(64),
    trustedProxyHops: opts.hops ?? 1,
    appOrigin: ORIGIN,
    now: () => clock,
    newShareToken,
    newConfirmToken,
    renderPdf: renderTlsReportPdf,
    log: () => {},
  };
  return { deps, stores, mail, setClock: (d: Date) => (clock = d) };
}

function post(path: string, body: unknown, ip: string | null = "198.51.100.7", extra: Record<string, string> = {}) {
  const headers: Record<string, string> = { origin: ORIGIN, "content-type": "application/json", ...extra };
  if (ip) headers["x-forwarded-for"] = ip;
  return new Request(`${ORIGIN}${path}`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
}

const report = (email: string, over: Record<string, unknown> = {}) => ({
  checkId: CHECK,
  email,
  locale: "en",
  marketingConsent: false,
  consentTextVersion: CONSENT_TEXT_VERSION,
  ...over,
});

/** The mailbox a provider actually delivers to (sub-addressing: `local+tag@domain` -> `local@domain`). */
const mailbox = (to: string) => to.replace(/\+[^@]*@/, "@");

describe("RT-1 D1: per-recipient cap (2 sends / 7 days) vs sub-addressing", () => {
  it("one mailbox must not receive more than 2 confirmation emails in 7 days", async () => {
    const { deps, mail } = await stack();
    // 3 attacker IPs x 5 requests/day (per-client cap) = 15 requests, each to a distinct +tag.
    let n = 0;
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) {
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        const res = await handleReportRequest(post("/api/v1/report-requests", report(`victim+${++n}@corp-fixture.eu`), ip), deps);
        expect(res.status).toBe(202);
      }
    }
    const toVictim = mail.sent.filter((m) => mailbox(m.to) === "victim@corp-fixture.eu");
    expect(toVictim.length, "emails delivered to victim@corp-fixture.eu").toBeLessThanOrEqual(CHECKER_UI_LIMITS.sendsPerRecipientPer7Days);
  });
});

describe("RT-2 D1: the 7-day recipient window is a fixed calendar bucket", () => {
  it("one address must not receive more than 2 emails within any 7-day span", async () => {
    const { deps, mail, setClock } = await stack();
    // Bucket boundary = floor(t / 7d). Send 2 one minute before it and 2 one minute after.
    const WEEK = 7 * DAY;
    const boundary = (Math.floor(T0.getTime() / WEEK) + 1) * WEEK;
    setClock(new Date(boundary - 60_000));
    await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu"), "198.51.100.1"), deps);
    await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu"), "198.51.100.1"), deps);
    setClock(new Date(boundary + 60_000));
    await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu"), "198.51.100.2"), deps);
    await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu"), "198.51.100.2"), deps);
    expect(mail.sent.filter((m) => m.to === "victim@corp-fixture.eu").length, "emails within 2 minutes").toBeLessThanOrEqual(2);
  });
});

describe("RT-3 D1: recipient-cap griefing (third party silently blocks a victim for 7 days)", () => {
  it("the real owner must still get an email after a stranger spent the recipient cap", async () => {
    const { deps, mail } = await stack();
    for (let i = 0; i < 2; i++) {
      await handleReportRequest(post("/api/v1/report-requests", report("ciso@corp-fixture.eu"), "198.51.100.66"), deps);
    }
    const before = mail.sent.length;
    const res = await handleReportRequest(post("/api/v1/report-requests", report("ciso@corp-fixture.eu"), "203.0.113.10"), deps);
    expect(res.status).toBe(202); // the UI says "Check your inbox"
    expect(mail.sent.length - before, "emails to the real owner").toBe(1);
  });
});

describe("RT-4 DOI: marketing consent can be set by a third party and 'confirmed' by a PDF click", () => {
  it("a lead must not be created unless the confirmation step showed the marketing consent", async () => {
    const { deps, mail, stores } = await stack();
    // Attacker (any IP) signs the victim up for marketing.
    await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu", { marketingConsent: true }), "198.51.100.66"), deps);
    const email = mail.sent[0]!;
    const token = /#t=([A-Za-z0-9_-]{43})$/m.exec(email.text)![1]!;
    // The email the victim receives does not mention marketing at all (fixed text).
    const mentionsMarketing = /market|newsletter|post-quantum readiness \(about monthly\)|emails about/i.test(email.text);
    // The victim does what the email says: open the link, click "Download PDF".
    const res = await handleConfirm(post("/api/v1/report-requests/confirm", { token }, "203.0.113.10"), deps);
    expect(res.status).toBe(200);
    const leadCreated = stores.state.leads.has("victim@corp-fixture.eu");
    // Secure: either the DOI email/confirm step names the marketing consent, or no lead is stored.
    expect(leadCreated && !mentionsMarketing, "lead stored with DOI 'proof' for a consent the victim never saw").toBe(false);
  });
});

describe("RT-5 D2: global 300/day email ceiling is exhaustible by one actor", () => {
  it("one IPv6 /56 (256 /64 client identities) must not be able to switch the gate off for everyone", async () => {
    const { deps } = await stack();
    let n = 0;
    outer: for (let net = 0; net < 256; net++) {
      const ip = `2001:db8:0:${net.toString(16)}::1`; // all inside 2001:db8:0::/56
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        const r = await handleReportRequest(post("/api/v1/report-requests", report(`a${++n}@attacker-fixture.eu`), ip), deps);
        if (r.status === 503) break outer;
      }
    }
    const victim = await handleReportRequest(post("/api/v1/report-requests", report("real.user@corp-fixture.eu"), "203.0.113.10"), deps);
    expect(victim.status, "legitimate user after one actor's flood").toBe(202);
  });
});

describe("RT-6 D1 'no oracle' claim: once the global cap is reached, 202 vs 503 reveals capped recipients", () => {
  it("a capped and an uncapped recipient must get the same answer", async () => {
    const { deps } = await stack();
    // Someone at target@ requested the report twice this week.
    await handleReportRequest(post("/api/v1/report-requests", report("target@corp-fixture.eu"), "203.0.113.20"), deps);
    await handleReportRequest(post("/api/v1/report-requests", report("target@corp-fixture.eu"), "203.0.113.20"), deps);
    // Attacker drains the global ceiling (RT-5).
    let n = 0;
    for (let net = 0; net < 70; net++) {
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        await handleReportRequest(post("/api/v1/report-requests", report(`b${++n}@attacker-fixture.eu`), `2001:db8:1:${net.toString(16)}::1`), deps);
      }
    }
    const probeCapped = await handleReportRequest(post("/api/v1/report-requests", report("target@corp-fixture.eu"), "198.51.100.200"), deps);
    const probeFresh = await handleReportRequest(post("/api/v1/report-requests", report("nobody@corp-fixture.eu"), "198.51.100.200"), deps);
    expect(probeCapped.status, "capped recipient").toBe(probeFresh.status);
  });
});

describe("RT-7 GDPR Art. 7(3): unsubscribe shares the confirm bucket", () => {
  it("a user must still be able to unsubscribe after 30 confirm attempts from the same network", async () => {
    const { deps } = await stack();
    for (let i = 0; i < CHECKER_UI_LIMITS.confirmsPerHour; i++) {
      await handleConfirm(post("/api/v1/report-requests/confirm", { token: "A".repeat(43) }, "203.0.113.50"), deps);
    }
    const res = await handleUnsubscribe(post("/api/v1/leads/unsubscribe", { token: "B".repeat(43) }, "203.0.113.50"), deps);
    expect(res.status, "unsubscribe after confirm traffic from the same client").toBe(204);
  });
});

// ---------------------------------------------------------------------------------------------
// Attacks expected to FAIL (controls hold). These pass today and guard against regressions.
// ---------------------------------------------------------------------------------------------

describe("RT-8 T1: header injection in the email address", () => {
  const corpus = [
    "a@corp-fixture.eu\r\nBcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\nBcc: v@corp-fixture.eu",
    "a@corp-fixture.eu%0d%0aBcc:v@corp-fixture.eu",
    "a@corp-fixture.eu Bcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\u0085Bcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\u0000",
    "\"a\r\nb\"@corp-fixture.eu",
    "A <a@corp-fixture.eu>",
    "a@corp-fixture.eu, v@corp-fixture.eu",
    "a@corp-fixture.eu;v@corp-fixture.eu",
    "a@[127.0.0.1]",
    "a@localhost",
    "a@metadata.google.internal",
    "a@10.0.0.1",
    "a@corp-fixture.eu\tBcc:x",
    "=?utf-8?b?QmNjOg==?=@corp-fixture.eu",
  ];
  it.each(corpus)("400 and no email for %j", async (email) => {
    const { deps, mail } = await stack();
    const res = await handleReportRequest(post("/api/v1/report-requests", report(email)), deps);
    expect(res.status).toBe(400);
    expect(mail.sent).toEqual([]);
    expect(EmailSchema.safeParse(email).success).toBe(false);
  });
});

describe("RT-9 T5: CSRF / Origin bypass", () => {
  const origins: (string | null)[] = [
    null,
    "null",
    "https://quantumready.example.eu.evil-fixture.eu",
    "https://quantumready.example.eu:443",
    "HTTPS://QUANTUMREADY.EXAMPLE.EU",
    "https://quantumready.example.eu/",
    "http://quantumready.example.eu",
    "https://evil-fixture.eu",
  ];
  it.each(origins)("Origin %j is refused on every POST", async (origin) => {
    const { deps, mail } = await stack();
    const h: Record<string, string> = { "content-type": "application/json", "x-forwarded-for": "198.51.100.7" };
    if (origin !== null) h.origin = origin;
    const mk = (p: string, b: unknown) => new Request(`${ORIGIN}${p}`, { method: "POST", headers: h, body: JSON.stringify(b) });
    expect((await handleCreateShare(mk("/api/v1/shares", { checkId: CHECK }), deps)).status).toBe(403);
    expect((await handleReportRequest(mk("/api/v1/report-requests", report("a@corp-fixture.eu")), deps)).status).toBe(403);
    expect((await handleConfirm(mk("/api/v1/report-requests/confirm", { token: "A".repeat(43) }), deps)).status).toBe(403);
    expect((await handleUnsubscribe(mk("/api/v1/leads/unsubscribe", { token: "A".repeat(43) }), deps)).status).toBe(403);
    expect(mail.sent).toEqual([]);
  });
  it.each(["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/json-patch+json"])(
    "simple-request content type %s is refused",
    async (ct) => {
      const { deps, mail } = await stack();
      const res = await handleReportRequest(post("/api/v1/report-requests", report("a@corp-fixture.eu"), "198.51.100.7", { "content-type": ct }), deps);
      expect(res.status).toBe(400);
      expect(mail.sent).toEqual([]);
    },
  );
});

describe("RT-10 T6: link poisoning via Host / X-Forwarded-Host", () => {
  it("share and confirm URLs ignore every request header", async () => {
    const { deps, mail } = await stack();
    const evil = { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-proto": "http", forwarded: "host=evil-fixture.eu" };
    const s = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }, "198.51.100.7", evil), deps);
    expect(((await s.json()) as { shareUrl: string }).shareUrl.startsWith(`${ORIGIN}/g/`)).toBe(true);
    await handleReportRequest(post("/api/v1/report-requests", report("a@corp-fixture.eu"), "198.51.100.7", evil), deps);
    expect(mail.sent[0]!.text).toContain(`${ORIGIN}/report/confirm#t=`);
    expect(mail.sent[0]!.text).not.toContain("evil-fixture");
  });
  it("URL builders refuse a poisoned APP_ORIGIN and non-token input", () => {
    expect(() => shareUrl("https://a.example/@evil", "A".repeat(22))).toThrow();
    expect(() => confirmUrl(ORIGIN, "../../x#".padEnd(43, "a"))).toThrow();
  });
});

describe("RT-11 T2/T3: XSS / PDF / OG injection through snapshot fields", () => {
  const evilHosts = ["<script>alert(1)</script>.eu", "a.eu) Tj /URI (javascript:x", "a.eu\n(BT)", "xn--80ak6aa92e.com/<img>", "a.eu‮"];
  it.each(evilHosts)("a snapshot with host %j never reaches a renderer", async (host) => {
    const base = loadFixture("grade-a.json", { scanId: CHECK });
    const forged = { ...base, target: host } as TlsCheckResponse;
    await expect(renderTlsReportPdf({ host, grade: "A", pq: true, tlsVersion: null, kexGroup: null, certKeyAlgorithm: null, gradeReasons: [], checkedAt: base.startedAt } as never, "en")).rejects.toThrow();
    expect(() => renderShareOgImage({ host, grade: "A", pq: true } as never, new ArrayBuffer(0))).toThrow();
    // Even if Redis held a forged result, share creation fails closed (no snapshot, no link).
    const { deps, stores } = await stack();
    await (deps.results as TlsCheckStore).saveResult(forged).catch(() => undefined);
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    expect([201, 400, 404, 503]).toContain(res.status);
    for (const snap of stores.state.snapshots.values()) expect(snap.result.target).not.toBe(host);
  });
  it("the PDF has no active content and only enum text plus the host", async () => {
    const g = toSharedGrade(loadFixture("grade-f.json", { scanId: CHECK, target: "a.corp-fixture.eu" }))!;
    const pdf = await renderTlsReportPdf(g, "de");
    const raw = Buffer.from(pdf).toString("latin1");
    for (const k of ["/JavaScript", "/JS", "/URI", "/Launch", "/OpenAction", "/AA", "/EmbeddedFile", "/SubmitForm", "/GoToR", "/XFA", "/AcroForm"]) {
      expect(raw.includes(k), k).toBe(false);
    }
    expect(extractPdfText(pdf)).toContain("a.corp-fixture.eu");
  });
});

describe("RT-12 S1: share-token enumeration", () => {
  it("lookups are capped at 120/min/client and every miss looks the same", async () => {
    const { deps } = await stack();
    const h = new Headers({ "x-forwarded-for": "198.51.100.9" });
    const kinds = new Set<string>();
    for (let i = 0; i < 120; i++) kinds.add((await loadSharedGrade(newShareToken(), h, deps)).kind);
    expect([...kinds]).toEqual(["not_found"]);
    expect((await loadSharedGrade(newShareToken(), h, deps)).kind).toBe("rate_limited");
    // malformed tokens are counted too (no free probing)
    const h2 = new Headers({ "x-forwarded-for": "198.51.100.10" });
    for (let i = 0; i < 120; i++) await loadSharedGrade("../../etc/passwd", h2, deps);
    expect((await loadSharedGrade("x", h2, deps)).kind).toBe("rate_limited");
  });
  it("128-bit tokens: expected guesses to hit one of 1e6 live links at 120/min exceed 1e19 years", () => {
    const perYear = 120 * 60 * 24 * 365;
    expect(2 ** 128 / 1e6 / perYear).toBeGreaterThan(1e19);
  });
});

describe("RT-13 S2: confirm token guessing / replay", () => {
  it("unknown, malformed and exhausted tokens answer the same 404; no 6th download", async () => {
    const { deps, mail } = await stack();
    await handleReportRequest(post("/api/v1/report-requests", report("me@corp-fixture.eu")), deps);
    const token = /#t=([A-Za-z0-9_-]{43})$/m.exec(mail.sent[0]!.text)![1]!;
    const bodies: string[] = [];
    for (const t of ["A".repeat(43), "short", { $ne: null }, "A".repeat(43) + "=", token.toLowerCase()]) {
      const r = await handleConfirm(post("/api/v1/report-requests/confirm", { token: t }, "203.0.113.70"), deps);
      expect(r.status).toBe(404);
      bodies.push(await r.text());
    }
    expect(new Set(bodies).size).toBe(1);
    for (let i = 0; i < 5; i++) expect((await handleConfirm(post("/api/v1/report-requests/confirm", { token }, "203.0.113.71"), deps)).status).toBe(200);
    const sixth = await handleConfirm(post("/api/v1/report-requests/confirm", { token }, "203.0.113.71"), deps);
    expect(sixth.status).toBe(404);
    expect(await sixth.text()).toBe(bodies[0]);
  });
});
