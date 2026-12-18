/**
 * Red-team PoC, checker-ui round 3: the round-2 suite re-run (only change: shareLinks dep). NOT part of the application suite; imports application code read-only.
 * Run: ./run-web-poc.sh
 * Convention: each test asserts the SECURE behaviour, so a FAILING test = the attack worked.
 * Tests whose name starts with "[residual]" document an attack the judge already accepted or deferred
 * (round-1 verdict); they are expected to fail and are not new findings.
 */
import { writeFileSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  CONSENT_TEXT_VERSION,
  EmailSchema,
  ReportRequestSchema,
  SharedGradeSchema,
  toSharedGrade,
  type TlsCheckResponse,
} from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { databaseUrlProblem } from "@/lib/database-url";
import type { Mailer } from "@/server/mail/mailer";
import { MemoryMailer } from "@/server/mail/memory";
import { OgPngCache, ogTextLines, renderShareOgImage } from "@/server/og/share-image";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { extractPdfText } from "@/server/report-pdf/testing";
import { TlsCheckStore } from "@/server/tls-check/store";
import { MemoryKv } from "@/server/tls-check/testing";
import { handleConfirm, handleCreateShare, handleReportRequest, loadSharedGrade, type CheckerUiDeps } from "@/server/checker-ui/handlers";
import { CHECKER_UI_LIMITS, CheckerUiLimiter, canonicalEmail, ledgerKeys, recipientKey } from "@/server/checker-ui/rate-limit";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT } from "@/server/checker-ui/recipient-ledger";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { MemorySendLedger, memoryStores } from "@/server/checker-ui/testing";
import { newConfirmToken, newShareToken } from "@/server/checker-ui/tokens";
import { confirmUrl, shareUrl } from "@/server/checker-ui/urls";

const ORIGIN = "https://quantumready.example.eu";
const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";
const T0 = new Date("2026-12-16T12:00:00Z");
const MIN = 60_000;
const DAY = 86_400_000;

async function stack(opts: { mailer?: Mailer; now?: Date } = {}) {
  const kv = new MemoryKv();
  const results = new TlsCheckStore(kv);
  await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }));
  const stores = memoryStores();
  const mail = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example.eu" });
  let clock = opts.now ?? T0;
  const ledger = new MemorySendLedger(kv);
  const deps: CheckerUiDeps = {
    results,
    snapshots: stores.snapshots,
    shares: stores.shares,
    reports: stores.reports,
    limiter: new CheckerUiLimiter(kv, ledger, () => clock),
    mailer: opts.mailer ?? mail,
    hmacKey: "h".repeat(64),
    emailHmacKey: "e".repeat(64),
    trustedProxyHops: 1,
    appOrigin: ORIGIN,
    shareLinks: "enabled",
    now: () => clock,
    newShareToken,
    newConfirmToken,
    renderPdf: renderTlsReportPdf,
    log: () => {},
  };
  return { kv, ledger, deps, stores, mail, setClock: (d: Date) => (clock = d) };
}

let ipN = 0;
/** A fresh client identity per call (distinct /64s and IPv4s). */
const freshIp = () => `198.51.${(++ipN >> 8) & 255}.${ipN & 255}`;

function post(p: string, body: unknown, ip: string | null = freshIp(), extra: Record<string, string> = {}) {
  const headers: Record<string, string> = { origin: ORIGIN, "content-type": "application/json", ...extra };
  if (ip) headers["x-forwarded-for"] = ip;
  return new Request(`${ORIGIN}${p}`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
}
const report = (email: string, over: Record<string, unknown> = {}) => ({ checkId: CHECK, email, locale: "en", consentTextVersion: CONSENT_TEXT_VERSION, ...over });
const ask = (deps: CheckerUiDeps, email: string, ip = freshIp()) => handleReportRequest(post("/api/v1/report-requests", report(email), ip), deps);
const confirm = (deps: CheckerUiDeps, token: unknown, ip = freshIp()) => handleConfirm(post("/api/v1/report-requests/confirm", { token }, ip), deps);
const tokenOf = (text: string) => /#t=([A-Za-z0-9_-]{43})/.exec(text)![1]!;
/** The mailbox a typical provider delivers to (case-insensitive, `+tag` sub-addressing). */
const mailbox = (to: string) => to.toLowerCase().replace(/\+[^@]*@/, "@");

// =============================================================================================
// Part A: round-1 attacks re-run against the round-2 code
// =============================================================================================

describe("RT-1 (re-run) +tag sub-addressing vs the recipient cap", () => {
  it("one mailbox gets at most 2 unconfirmed emails from 15 +tag requests by 3 clients", async () => {
    const { deps, mail } = await stack();
    let n = 0;
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) {
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) expect((await ask(deps, `victim+${++n}@corp-fixture.eu`, ip)).status).toBe(202);
    }
    expect(mail.sent.filter((m) => mailbox(m.to) === "victim@corp-fixture.eu").length).toBeLessThanOrEqual(2);
  });
});

describe("RT-2 (re-run) calendar-bucket boundary", () => {
  it("at most 2 emails within any 7-day span, across the old Thursday 00:00 UTC bucket boundary", async () => {
    const { deps, mail, setClock } = await stack();
    const WEEK = 7 * DAY;
    const boundary = (Math.floor(T0.getTime() / WEEK) + 1) * WEEK;
    setClock(new Date(boundary - MIN));
    await ask(deps, "victim@corp-fixture.eu");
    await ask(deps, "victim@corp-fixture.eu");
    setClock(new Date(boundary + MIN));
    await ask(deps, "victim@corp-fixture.eu");
    await ask(deps, "victim@corp-fixture.eu");
    expect(mail.sent.filter((m) => m.to === "victim@corp-fixture.eu").length).toBeLessThanOrEqual(2);
  });
});

describe("RT-3 (re-run) recipient-cap griefing", () => {
  it("[residual RED-checker-ui-5, accepted] the owner's own request after a stranger's 2 sends is silently dropped", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "ciso@corp-fixture.eu", "198.51.100.66");
    await ask(deps, "ciso@corp-fixture.eu", "198.51.100.66");
    const before = mail.sent.length;
    expect((await ask(deps, "ciso@corp-fixture.eu", "203.0.113.10")).status).toBe(202);
    expect(mail.sent.length - before, "emails to the real owner").toBe(1);
  });
  it("control: the owner can recover by confirming one of the stranger's links (P-RCPT)", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "ciso@corp-fixture.eu", "198.51.100.66");
    await ask(deps, "ciso@corp-fixture.eu", "198.51.100.66");
    expect((await confirm(deps, tokenOf(mail.sent[0]!.text))).status).toBe(200);
    const before = mail.sent.length;
    await ask(deps, "ciso@corp-fixture.eu", "203.0.113.10");
    expect(mail.sent.length - before).toBe(1);
  });
});

describe("RT-4 (re-run) forged marketing consent", () => {
  it("a body carrying marketingConsent is 400 and no email goes out", async () => {
    const { deps, mail, stores } = await stack();
    const res = await handleReportRequest(post("/api/v1/report-requests", report("victim@corp-fixture.eu", { marketingConsent: true })), deps);
    expect(res.status).toBe(400);
    expect(mail.sent).toEqual([]);
    expect(stores.state.requests).toEqual([]);
    expect("leads" in stores).toBe(false);
  });
});

describe("RT-5 (re-run) global ceiling exhausted by one actor", () => {
  it("[residual RED-checker-ui-3, DEFERRED to launch gate G-2] one IPv6 /56 still switches the gate off for everyone", async () => {
    const { deps } = await stack();
    let n = 0;
    outer: for (let net = 0; net < 256; net++) {
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        if ((await ask(deps, `a${++n}@attacker-fixture.eu`, `2001:db8:0:${net.toString(16)}::1`)).status === 503) break outer;
      }
    }
    expect((await ask(deps, "real.user@corp-fixture.eu", "203.0.113.10")).status).toBe(202);
  });
});

describe("RT-6 (re-run) 202 vs 503 under a spent global cap", () => {
  it("a capped and an uncapped recipient get the same status once the global cap is spent", async () => {
    const { deps, kv } = await stack();
    await ask(deps, "target@corp-fixture.eu");
    await ask(deps, "target@corp-fixture.eu");
    kv.data.set(ledgerKeys("x", T0).global, String(GLOBAL_EMAILS_PER_DAY));
    const capped = await ask(deps, "target@corp-fixture.eu");
    const fresh = await ask(deps, "nobody@corp-fixture.eu");
    expect(capped.status).toBe(fresh.status);
  });
});

describe("RT-7 (re-run) unsubscribe shares the confirm bucket", () => {
  it("N/A: the unsubscribe handler no longer exists (M-1(b))", async () => {
    const mod = await import("@/server/checker-ui/handlers");
    expect("handleUnsubscribe" in mod).toBe(false);
  });
});

describe("RT-8 (re-run) header injection in the address", () => {
  const corpus = [
    "a@corp-fixture.eu\r\nBcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\nBcc: v@corp-fixture.eu",
    "a@corp-fixture.eu%0d%0aBcc:v@corp-fixture.eu",
    "a@corp-fixture.eu Bcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\u0085Bcc: v@corp-fixture.eu",
    "a@corp-fixture.eu\u0000",
    '"a\r\nb"@corp-fixture.eu',
    "A <a@corp-fixture.eu>",
    "a@corp-fixture.eu, v@corp-fixture.eu",
    "a@corp-fixture.eu;v@corp-fixture.eu",
    "a@[127.0.0.1]",
    "a@localhost",
    "a@10.0.0.1",
    "a@corp-fixture.eu\tBcc:x",
    "=?utf-8?b?QmNjOg==?=@corp-fixture.eu",
  ];
  it.each(corpus)("400 and no email for %j", async (email) => {
    const { deps, mail } = await stack();
    expect((await ask(deps, email)).status).toBe(400);
    expect(mail.sent).toEqual([]);
  });
});

describe("RT-9 (re-run) CSRF / Origin", () => {
  const origins: (string | null)[] = [
    null,
    "null",
    `${ORIGIN}.evil-fixture.eu`,
    `${ORIGIN}:443`,
    ORIGIN.toUpperCase(),
    `${ORIGIN}/`,
    ORIGIN.replace("https:", "http:"),
    "https://evil-fixture.eu",
    `${ORIGIN}, https://evil-fixture.eu`,
  ];
  it.each(origins)("Origin %j is refused on every POST", async (origin) => {
    const { deps, mail } = await stack();
    const h: Record<string, string> = { "content-type": "application/json", "x-forwarded-for": freshIp() };
    if (origin !== null) h.origin = origin;
    const mk = (p: string, b: unknown) => new Request(`${ORIGIN}${p}`, { method: "POST", headers: h, body: JSON.stringify(b) });
    expect((await handleCreateShare(mk("/api/v1/shares", { checkId: CHECK }), deps)).status).toBe(403);
    expect((await handleReportRequest(mk("/api/v1/report-requests", report("a@corp-fixture.eu")), deps)).status).toBe(403);
    expect((await handleConfirm(mk("/api/v1/report-requests/confirm", { token: "A".repeat(43) }), deps)).status).toBe(403);
    expect(mail.sent).toEqual([]);
  });
  it.each(["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/json-patch+json", "application/jsonx"])(
    "simple-request content type %s is refused",
    async (ct) => {
      const { deps, mail } = await stack();
      const res = await handleReportRequest(post("/api/v1/report-requests", report("a@corp-fixture.eu"), freshIp(), { "content-type": ct }), deps);
      expect(res.status).toBe(400);
      expect(mail.sent).toEqual([]);
    },
  );
});

describe("RT-10 (re-run) Host / X-Forwarded-Host link poisoning", () => {
  it("share and confirm URLs ignore every request header", async () => {
    const { deps, mail } = await stack();
    const evil = { host: "evil-fixture.eu", "x-forwarded-host": "evil-fixture.eu", "x-forwarded-proto": "http", forwarded: "host=evil-fixture.eu" };
    const s = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }, freshIp(), evil), deps);
    expect(((await s.json()) as { shareUrl: string }).shareUrl.startsWith(`${ORIGIN}/g/`)).toBe(true);
    await handleReportRequest(post("/api/v1/report-requests", report("a@corp-fixture.eu"), freshIp(), evil), deps);
    expect(mail.sent[0]!.text).toContain(`${ORIGIN}/report/confirm#t=`);
    expect(mail.sent[0]!.text).not.toContain("evil-fixture");
  });
  it("URL builders refuse a poisoned APP_ORIGIN and non-token input", () => {
    expect(() => shareUrl("https://a.example/@evil", "A".repeat(22))).toThrow();
    expect(() => confirmUrl(ORIGIN, "../../x#".padEnd(43, "a"))).toThrow();
  });
});

describe("RT-11 (re-run) XSS / PDF / OG injection through snapshot fields", () => {
  const evilHosts = ["<script>alert(1)</script>.eu", "a.eu) Tj /URI (javascript:x", "a.eu\n(BT)", "xn--80ak6aa92e.com/<img>", "a.eu‮"];
  it.each(evilHosts)("host %j never reaches a renderer", async (host) => {
    const base = loadFixture("grade-a.json", { scanId: CHECK });
    const g = { ...toSharedGrade(base)!, host };
    await expect(renderTlsReportPdf(g as never, "en")).rejects.toThrow();
    expect(() => renderShareOgImage(g as never, new ArrayBuffer(0))).toThrow();
    const { deps, stores } = await stack();
    await (deps.results as TlsCheckStore).saveResult({ ...base, target: host } as TlsCheckResponse).catch(() => undefined);
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    expect([201, 400, 404, 503]).toContain(res.status);
    for (const snap of stores.state.snapshots.values()) expect(snap.result.target).not.toBe(host);
  });
});

describe("RT-12 (re-run) share-token enumeration", () => {
  it("lookups are capped at 120/min/client and every miss looks the same", async () => {
    const { deps } = await stack();
    const h = new Headers({ "x-forwarded-for": "198.51.100.9" });
    const kinds = new Set<string>();
    for (let i = 0; i < 120; i++) kinds.add((await loadSharedGrade(newShareToken(), h, deps)).kind);
    expect([...kinds]).toEqual(["not_found"]);
    expect((await loadSharedGrade(newShareToken(), h, deps)).kind).toBe("rate_limited");
  });
});

describe("RT-13 (re-run) confirm-token guessing / replay", () => {
  it("unknown, malformed and exhausted tokens answer the same 404; no 6th download", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "me@corp-fixture.eu");
    const token = tokenOf(mail.sent[0]!.text);
    const bodies: string[] = [];
    for (const t of ["A".repeat(43), "short", { $ne: null }, `${token}=`, token.toLowerCase(), `${token.slice(0, 42)}\u0000`]) {
      const r = await confirm(deps, t, "203.0.113.70");
      expect(r.status).toBe(404);
      bodies.push(await r.text());
    }
    expect(new Set(bodies).size).toBe(1);
    for (let i = 0; i < 5; i++) expect((await confirm(deps, token, "203.0.113.71")).status).toBe(200);
    const sixth = await confirm(deps, token, "203.0.113.71");
    expect(sixth.status).toBe(404);
    expect(await sixth.text()).toBe(bodies[0]);
  });
});

// =============================================================================================
// Part B: new attacks on round-2 code
// =============================================================================================

describe("RT2-1 recipient-key canonicalisation bypass (case, unicode, quoted local parts, IDN, whitespace)", () => {
  const victim = "victim@corp-fixture.eu";
  const accepted = [
    "VICTIM@CORP-FIXTURE.EU",
    "Victim+x@Corp-Fixture.EU",
    "  victim+x@corp-fixture.eu  ",
    "victim+@corp-fixture.eu",
    "victim++a+b@corp-fixture.eu",
    "victim+a@corp-fixture.eu",
  ];
  /** Every syntactic trick that, if accepted, could reach the same mailbox under a new key. */
  const mustBeRejected = [
    '"victim"@corp-fixture.eu', // quoted local part (RFC 5321 equivalent to victim@)
    '"victim+x"@corp-fixture.eu',
    "victim@corp-fixture.eu.", // trailing root dot
    "victim@[192.0.2.1]", // domain literal
    "vıctim@corp-fixture.eu", // U+0131 dotless i
    "VİCTIM@corp-fixture.eu", // U+0130 lowercases to i + U+0307
    "victim@corp-fixture.eu​", // zero-width space
    "Kictim@corp-fixture.eu", // KELVIN SIGN lowercases to k (sanity: non-ASCII at all)
    "victim@corp-fıxture.eu", // unicode domain (IDN in U-label form)
    "victim@ＣＯＲＰ-fixture.eu", // full-width
    "victim\\+x@corp-fixture.eu", // backslash-escaped plus
    "victim(comment)@corp-fixture.eu", // RFC 5322 comment
    "victim@(comment)corp-fixture.eu",
    "victim%corp-fixture.eu@corp-fixture.eu", // percent hack routing
    "corp-fixture.eu!victim@corp-fixture.eu", // bang path
    "victim@corp-fixture.eu\t",
    "victim@CORP-FIXTURE.EU\r",
  ];
  it.each(accepted)("%j maps to the victim's key", (e) => {
    const parsed = EmailSchema.safeParse(e);
    expect(parsed.success).toBe(true);
    expect(recipientKey(parsed.data!, "k".repeat(64))).toBe(recipientKey(victim, "k".repeat(64)));
  });
  it.each(mustBeRejected)("%j is rejected at the boundary (never reaches canonicalEmail)", (e) => {
    expect(ReportRequestSchema.safeParse(report(e)).success).toBe(false);
  });
  it("canonicalEmail on raw (unvalidated) input with a quoted '@' does not cut the domain wrongly", () => {
    // Defence in depth: canonicalEmail uses lastIndexOf('@'); a quoted '@' never passes EmailSchema anyway.
    expect(canonicalEmail('"a@b"@corp-fixture.eu')).toBe('"a@b"@corp-fixture.eu');
  });
  it("end to end: all accepted spellings together deliver at most 2 emails to the mailbox", async () => {
    const { deps, mail } = await stack();
    for (const e of accepted) await ask(deps, e);
    expect(mail.sent.filter((m) => mailbox(m.to) === victim).length).toBeLessThanOrEqual(P_RCPT.unconfirmedCap);
  });
});

describe("RT2-2 global-ceiling oracle (residual of RT-6 after the reorder)", () => {
  /**
   * The Lua script checks the global ceiling first, so RT-6's "202 vs 503 once the cap is spent" is gone.
   * But a capped recipient does NOT increment the global counter, a fresh one does. Right after 00:00 UTC
   * the counter starts at 0, so an attacker who sends 1 probe for the target and then counts how many of
   * its own fresh requests succeed before the first 503 learns whether the target was capped
   * (= someone requested >= 2 unconfirmed reports for that mailbox in the last 7 days).
   */
  async function successesBeforeFull(targetWasCapped: boolean) {
    const { deps, setClock } = await stack();
    if (targetWasCapped) {
      setClock(new Date("2026-12-15T10:00:00Z")); // yesterday: someone asks twice for target@
      await ask(deps, "target@corp-fixture.eu");
      await ask(deps, "target@corp-fixture.eu");
    }
    setClock(new Date("2026-12-16T00:00:05Z")); // attacker starts right after the UTC day rollover
    expect((await ask(deps, "target@corp-fixture.eu")).status).toBe(202); // the probe: always 202
    let ok = 0;
    for (let net = 0; ; net++) {
      let full = false;
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        const s = (await ask(deps, `p${net}-${i}@attacker-fixture.eu`, `2001:db8:9:${net.toString(16)}::1`)).status;
        if (s === 503) {
          full = true;
          break;
        }
        ok++;
      }
      if (full) break;
    }
    return ok;
  }
  it("the number of attacker sends before 503 must not depend on whether the target was capped", async () => {
    const capped = await successesBeforeFull(true);
    const fresh = await successesBeforeFull(false);
    expect({ capped, fresh }).toEqual({ capped: GLOBAL_EMAILS_PER_DAY, fresh: GLOBAL_EMAILS_PER_DAY - 1 }); // what happens today
    expect(capped, "attacker learns the target's cap state").toBe(fresh);
  });
});

describe("RT2-3 confirm flow freeing slots", () => {
  it("control: confirming your OWN request does not free a slot for a different mailbox", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "victim@corp-fixture.eu");
    await ask(deps, "victim@corp-fixture.eu");
    await ask(deps, "attacker@attacker-fixture.eu");
    const t = tokenOf(mail.sent.find((m) => m.to === "attacker@attacker-fixture.eu")!.text);
    expect((await confirm(deps, t)).status).toBe(200);
    const before = mail.sent.length;
    await ask(deps, "victim+z@corp-fixture.eu");
    expect(mail.sent.length - before).toBe(0);
  });
  it("control: a mailbox owner who confirms every email gets at most 6 sends in 7 days (backstop)", async () => {
    const { deps, mail, setClock } = await stack();
    for (let i = 0; i < 20; i++) {
      setClock(new Date(T0.getTime() + i * 60 * MIN));
      const before = mail.sent.length;
      await ask(deps, `me+${i}@corp-fixture.eu`);
      if (mail.sent.length > before) expect((await confirm(deps, tokenOf(mail.sent.at(-1)!.text))).status).toBe(200);
    }
    expect(mail.sent.length).toBe(P_RCPT.totalCap);
  });
  it("control: re-confirming (downloads 2..5) never frees more than the first confirmation did", async () => {
    const { deps, mail, ledger } = await stack();
    await ask(deps, "me@corp-fixture.eu");
    const t = tokenOf(mail.sent[0]!.text);
    for (let i = 0; i < 5; i++) await confirm(deps, t);
    const k = ledgerKeys(recipientKey("me@corp-fixture.eu", "e".repeat(64)), T0);
    expect(ledger.sets.get(k.unconfirmed)?.size ?? 0).toBe(0);
    expect(ledger.sets.get(k.all)?.size).toBe(1);
  });
  it("control: a confirm after the 24 h link validity is 404 and frees nothing", async () => {
    const { deps, mail, setClock, ledger } = await stack();
    await ask(deps, "me@corp-fixture.eu");
    setClock(new Date(T0.getTime() + DAY + MIN));
    expect((await confirm(deps, tokenOf(mail.sent[0]!.text))).status).toBe(404);
    const k = ledgerKeys(recipientKey("me@corp-fixture.eu", "e".repeat(64)), T0);
    expect(ledger.sets.get(k.unconfirmed)?.size).toBe(1);
  });
  it("[INFO, by spec] a send that is delivered but then reported as failed is released, so the cap does not count it", async () => {
    // Models a provider that accepts the message and then times out / errors (common with HTTP mail APIs).
    const delivered: string[] = [];
    const flaky: Mailer = {
      enabled: true,
      async send(m) {
        delivered.push(m.to);
        throw new Error("provider timeout after accept");
      },
    } as Mailer;
    const { deps } = await stack({ mailer: flaky });
    for (let i = 0; i < 10; i++) expect((await ask(deps, "victim@corp-fixture.eu")).status).toBe(503);
    expect(delivered.length, "emails that reached the provider for one mailbox").toBeLessThanOrEqual(P_RCPT.unconfirmedCap);
  });
});

describe("RT2-4 DATABASE_URL validation bypass (what pg actually connects to)", () => {
  const req = createRequire(path.resolve(process.cwd(), "package.json"));
  // pg's own ConnectionParameters: the exact host/ssl that Pool({ connectionString }) uses.
  const ConnectionParameters = req("pg/lib/connection-parameters") as new (c: unknown) => { host: string; ssl: unknown };
  const ca = path.join(mkdtempSync(path.join(tmpdir(), "rt2-ca-")), "ca.pem");
  writeFileSync(ca, "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n");
  const R = "db.remote-fixture.eu";
  const corpus = [
    `postgres://u@${R}/db`,
    `postgres://u@${R}/db?sslmode=require`,
    `postgres://u@${R}/db?sslmode=verify-ca`,
    `postgres://u@${R}/db?sslmode=verify-full&sslmode=disable`,
    `postgres://u@${R}/db?sslmode=verify-full&ssl%6dode=disable`,
    `postgres://u@${R}/db?SSLMODE=disable&sslmode=verify-full`,
    `postgres://u@localhost/db?host=${R}`,
    `postgres://u@localhost/db?hostaddr=192.0.2.1`,
    `postgres://u@${R}/db?sslmode=verify-full&uselibpqcompat=true`,
    `postgres://u@${R}/db?ssl=no-verify`,
    `postgres://u@${R}/db?sslmode=verify-full&ssl=0`,
    `postgres://u@${R}/db?sslmode=verify-full&sslnegotiation=direct`,
    `postgres://u@${R}/db?sslmode=verify-full&options=-c%20row_security%3Doff`,
    `postgres://u@${R}/db?sslmode=verify-full#&sslmode=disable`,
    `postgres://u@${R}/db?sslmode=verify-full&sslrootcert=${ca}`,
    `postgres://u@${R}/db?sslmode=verify%2Dfull`,
    `postgres://u@${R}/db?sslmode=verify-full `,
    `postgres://u@${R}/db?sslmode=verify-full%`,
    `postgres://u@localhost%2E${R}/db`,
    `postgres://u@127.0.0.1@${R}/db`,
    `postgres://u@localhost:5432,${R}:5432/db`,
    `postgres://u@${R}:5432/db?port=5433`,
    `postgres://u@/db?host=${R}`,
    `postgres://u@%2Ftmp/db`,
    `postgres://u@%6c%6f%63%61%6c%68%6f%73%74/db`,
    `postgres://u@LOCALHOST/db`,
    `postgres://u@[::1]/db`,
    `postgres://u@[0:0:0:0:0:0:0:1]/db`,
    `postgres://u@[::ffff:127.0.0.1]/db`,
    `postgres://u@127.1/db`,
    `postgres://u@2130706433/db`,
    `postgres://u@0x7f000001/db`,
    `postgres://u@localhost./db`,
    `postgresql://u@127.0.0.1/db`,
    `socket://u@/tmp?db=x`,
    `postgres:${R}/db`,
    `postgres:/${R}/db`,
    `postgres:\\\\${R}/db`,
  ];
  const LOOP = new Set(["localhost", "127.0.0.1", "::1"]);
  it.each(corpus)("%j: if accepted, pg talks to loopback or verifies the certificate", (url) => {
    const problem = databaseUrlProblem(url);
    if (problem !== null) return; // rejected: nothing to prove
    // Adversarial env, as an operator box might have it.
    const saved = { ...process.env };
    process.env.PGHOST = R;
    process.env.PGSSLMODE = "no-verify";
    try {
      const cp = new ConnectionParameters({ connectionString: url });
      const ssl = cp.ssl as { rejectUnauthorized?: boolean; checkServerIdentity?: unknown } | boolean | undefined;
      const verifies = typeof ssl === "object" && ssl !== null && ssl.rejectUnauthorized !== false && ssl.checkServerIdentity === undefined;
      expect(LOOP.has(cp.host) || verifies, `accepted url -> host ${cp.host}, ssl ${JSON.stringify(ssl)}`).toBe(true);
    } finally {
      process.env = saved;
    }
  });
  it("the validator returns a reason, never echoing the URL (no credential in logs)", () => {
    const p = databaseUrlProblem(`postgres://u:SuperSecretPw@${R}/db?sslmode=disable`);
    expect(p).not.toBeNull();
    expect(p).not.toContain("SuperSecretPw");
  });
});

describe("RT2-5 PDF / OG / share-page injection via the new certificate caveat", () => {
  const grade = () => toSharedGrade(loadFixture("grade-a.json", { scanId: CHECK }))!;
  it.each(["RSA) Tj ET BT (pwned", "RSA\n/URI (javascript:x)", "<img src=x onerror=alert(1)>", "ECDSA‮", "rsa"])(
    "certKeyAlgorithm %j is rejected by SharedGradeSchema before any renderer",
    async (alg) => {
      const g = { ...grade(), certKeyAlgorithm: alg, certQuantumVulnerable: true };
      expect(SharedGradeSchema.safeParse(g).success).toBe(false);
      await expect(renderTlsReportPdf(g as never, "de")).rejects.toThrow();
      expect(() => renderShareOgImage(g as never, new ArrayBuffer(0))).toThrow();
    },
  );
  it("a forged snapshot cannot suppress the caveat (certQuantumVulnerable=false with an RSA key)", async () => {
    const g = { ...grade(), certKeyAlgorithm: "RSA", certQuantumVulnerable: false };
    expect(SharedGradeSchema.safeParse(g).success).toBe(false);
    await expect(renderTlsReportPdf(g as never, "en")).rejects.toThrow();
  });
  it("the caveat is present for grade A in OG text, EN and DE PDF", async () => {
    const g = grade();
    expect(g.certQuantumVulnerable).toBe(true);
    expect(ogTextLines(g).cert).toMatch(/^Certificate: not quantum-safe \((RSA|ECDSA|Ed25519)\)$/);
    expect(extractPdfText(await renderTlsReportPdf(g, "en"))).toContain("Certificate: not quantum-safe");
    expect(extractPdfText(await renderTlsReportPdf(g, "de"))).toContain("Zertifikat: nicht quantensicher");
  });
  it("the PDF still carries no active content", async () => {
    const raw = Buffer.from(await renderTlsReportPdf(grade(), "de")).toString("latin1");
    for (const k of ["/JavaScript", "/JS", "/URI", "/Launch", "/OpenAction", "/AA", "/EmbeddedFile", "/SubmitForm", "/GoToR", "/XFA", "/AcroForm"]) {
      expect(raw.includes(k), k).toBe(false);
    }
  });
});

describe("RT2-6 OG PNG cache: poisoning and serving past expiry", () => {
  const png = (b: number) => new Uint8Array([b]);
  it("never serves a cached PNG at or after the snapshot's expires_at", async () => {
    const c = new OgPngCache(5);
    const exp = new Date(T0.getTime() + MIN);
    let renders = 0;
    await c.get("s1", exp, T0, async () => png(++renders));
    expect(await c.get("s1", exp, new Date(T0.getTime() + 1), async () => png(++renders))).toEqual(png(1));
    expect(await c.get("s1", exp, exp, async () => png(++renders))).toEqual(png(2));
    expect(c.size).toBe(0);
  });
  it("a caller-supplied later expiry for the same id cannot extend a cached entry", async () => {
    const c = new OgPngCache(5);
    const exp = new Date(T0.getTime() + MIN);
    await c.get("s1", exp, T0, async () => png(1));
    const out = await c.get("s1", new Date(T0.getTime() + DAY), exp, async () => png(2));
    expect(out).toEqual(png(2));
  });
  it("a render failure is not cached (no poisoned empty entry)", async () => {
    const c = new OgPngCache(5);
    await expect(c.get("s1", new Date(T0.getTime() + DAY), T0, async () => Promise.reject(new Error("boom")))).rejects.toThrow();
    expect(c.size).toBe(0);
  });
  it("LRU flooding with 1000 distinct snapshots keeps the cache bounded", async () => {
    const c = new OgPngCache(100);
    for (let i = 0; i < 1000; i++) await c.get(`s${i}`, new Date(T0.getTime() + DAY), T0, async () => png(i & 255));
    expect(c.size).toBe(100);
  });
  it("the page/OG path looks up the share (and its expiry) BEFORE the cache: an expired share is not_found", async () => {
    const { deps, setClock } = await stack();
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    const token = ((await res.json()) as { shareUrl: string }).shareUrl.split("/g/")[1]!;
    expect((await loadSharedGrade(token, new Headers({ "x-forwarded-for": freshIp() }), deps)).kind).toBe("ok");
    setClock(new Date(T0.getTime() + 30 * DAY));
    expect((await loadSharedGrade(token, new Headers({ "x-forwarded-for": freshIp() }), deps)).kind).toBe("not_found");
  });
});

describe("RT2-7 share-token and confirm-token attacks", () => {
  it("share tokens: no case-folding, padding or prefix match", async () => {
    const { deps } = await stack();
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    const token = ((await res.json()) as { shareUrl: string }).shareUrl.split("/g/")[1]!;
    const h = () => new Headers({ "x-forwarded-for": freshIp() });
    for (const t of [token.toUpperCase(), token.toLowerCase(), `${token}=`, token.slice(0, 21), `${token}A`, encodeURIComponent(token) + "%00"]) {
      if (t === token) continue;
      expect((await loadSharedGrade(t, h(), deps)).kind).toBe("not_found");
    }
  });
  it("a confirm token cannot be used as a share token and vice versa", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "me@corp-fixture.eu");
    const ct = tokenOf(mail.sent[0]!.text);
    expect((await loadSharedGrade(ct.slice(0, 22), new Headers({ "x-forwarded-for": freshIp() }), deps)).kind).toBe("not_found");
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    const st = ((await res.json()) as { shareUrl: string }).shareUrl.split("/g/")[1]!;
    expect((await confirm(deps, st.padEnd(43, "A"))).status).toBe(404);
  });
  it("confirm is rate-limited per client (30/h) and the 31st is 429 even with a valid token", async () => {
    const { deps, mail } = await stack();
    await ask(deps, "me@corp-fixture.eu");
    const t = tokenOf(mail.sent[0]!.text);
    for (let i = 0; i < CHECKER_UI_LIMITS.confirmsPerHour; i++) await confirm(deps, "B".repeat(43), "203.0.113.99");
    expect((await confirm(deps, t, "203.0.113.99")).status).toBe(429);
  });
});
