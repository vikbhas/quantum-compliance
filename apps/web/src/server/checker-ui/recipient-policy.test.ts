import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import type { Mailer } from "../mail/mailer";
import { MemoryMailer } from "../mail/memory";
import { renderTlsReportPdf } from "../report-pdf/render";
import { TlsCheckStore } from "../tls-check/store";
import { MemoryKv } from "../tls-check/testing";
import { handleConfirm, handleReportRequest, type CheckerUiDeps } from "./handlers";
import { CHECKER_UI_LIMITS, CheckerUiLimiter } from "./rate-limit";
import { loadFixture } from "./store-contract";
import { MemorySendLedger, memoryStores } from "./testing";
import { newConfirmToken, newShareToken } from "./tokens";

/**
 * Recipient policy P-RCPT (verdict round 1, fix M-2; ADR 0003 §4). Regression tests for the proofs
 * RT-1..RT-6 (red-team PoC) and TE-checker-ui-1/2/3 (tests/adversarial), DA-checker-ui-2 and the
 * RED-checker-ui-5 residual. Each test is named after its finding id.
 */
const ORIGIN = "https://quantumready.example.eu";
const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";
const MIN = 60_000;
const DAY = 24 * 60 * MIN;

async function stack(opts: { now?: Date; mailer?: Mailer } = {}) {
  const kv = new MemoryKv();
  const results = new TlsCheckStore(kv);
  await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }));
  const stores = memoryStores();
  const mem = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example.eu" });
  let clock = opts.now ?? new Date("2026-12-14T12:00:00Z");
  const ledger = new MemorySendLedger(kv);
  const logs: string[] = [];
  const deps: CheckerUiDeps = {
    results,
    snapshots: stores.snapshots,
    shares: stores.shares,
    reports: stores.reports,
    limiter: new CheckerUiLimiter(kv, ledger, () => clock),
    mailer: opts.mailer ?? mem,
    hmacKey: "h".repeat(64),
    emailHmacKey: "e".repeat(64),
    trustedProxyHops: 1,
    appOrigin: ORIGIN,
    shareLinks: "enabled",
    now: () => clock,
    newShareToken,
    newConfirmToken,
    renderPdf: renderTlsReportPdf,
    log: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
  };
  return { kv, ledger, deps, stores, mem, logs, setClock: (d: Date) => (clock = d), clock: () => clock };
}

let ipN = 0;
const freshIp = () => `198.51.${(++ipN >> 8) & 255}.${ipN & 255}`;

function request(deps: CheckerUiDeps, email: string, ip = freshIp()) {
  const req = new Request(`${ORIGIN}/api/v1/report-requests`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": ip },
    body: JSON.stringify({ checkId: CHECK, email, locale: "en", consentTextVersion: CONSENT_TEXT_VERSION }),
  });
  return handleReportRequest(req, deps);
}

async function confirm(deps: CheckerUiDeps, token: string) {
  const req = new Request(`${ORIGIN}/api/v1/report-requests/confirm`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": freshIp() },
    body: JSON.stringify({ token }),
  });
  return handleConfirm(req, deps);
}

const tokenOf = (text: string) => /#t=([A-Za-z0-9_-]{43})/.exec(text)![1]!;
const mailbox = (to: string) => to.replace(/\+[^@]*@/, "@");

describe("P-RCPT key: one budget per mailbox", () => {
  it("RT-1 (RED-checker-ui-2): 15 +tag requests from 3 clients reach the mailbox at most twice", async () => {
    const { deps, mem } = await stack();
    let n = 0;
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) {
      for (let i = 0; i < CHECKER_UI_LIMITS.reportsPerDay; i++) {
        expect((await request(deps, `victim+${++n}@corp-fixture.eu`, ip)).status).toBe(202);
      }
    }
    expect(mem.sent.filter((m) => mailbox(m.to) === "victim@corp-fixture.eu")).toHaveLength(2);
  });

  it("TE-checker-ui-2: sub-addressing does not multiply the per-mailbox budget; the email goes to the address as entered", async () => {
    const { deps, mem } = await stack();
    for (const to of ["victim@example.org", "victim+1@example.org", "victim+2@example.org", "Victim+3@Example.org", "victim+4@example.org"]) {
      expect((await request(deps, to)).status).toBe(202);
    }
    expect(mem.sent.map((m) => m.to)).toEqual(["victim@example.org", "victim+1@example.org"]);
  });

  it("TE-checker-ui-2 control: case and surrounding spaces share one key", async () => {
    const { deps, mem } = await stack();
    for (const to of ["victim@example.org", "VICTIM@EXAMPLE.ORG", "  Victim@Example.org ", "victim@EXAMPLE.org"]) await request(deps, to);
    expect(mem.sent).toHaveLength(2);
  });
});

describe("P-RCPT window: sliding 7 days, no calendar buckets", () => {
  it("TE-checker-ui-1: 2 sends before and 2 after Thursday 00:00 UTC still give 2 emails", async () => {
    const h = await stack({ now: new Date("2026-12-16T23:59:00Z") });
    for (let i = 0; i < 2; i++) expect((await request(h.deps, "victim@example.org")).status).toBe(202);
    h.setClock(new Date("2026-12-17T00:01:00Z"));
    for (let i = 0; i < 2; i++) expect((await request(h.deps, "victim@example.org")).status).toBe(202);
    expect(h.mem.sent.filter((m) => m.to === "victim@example.org")).toHaveLength(2);
  });

  it("RT-2 (RED-checker-ui-4): around any former bucket boundary at most 2 emails; the slot frees 7 days after the first send", async () => {
    const WEEK = 7 * DAY;
    const boundary = (Math.floor(Date.parse("2026-12-16T12:00:00Z") / WEEK) + 1) * WEEK;
    const h = await stack({ now: new Date(boundary - MIN) });
    await request(h.deps, "victim@corp-fixture.eu");
    await request(h.deps, "victim@corp-fixture.eu");
    h.setClock(new Date(boundary + MIN));
    await request(h.deps, "victim@corp-fixture.eu");
    await request(h.deps, "victim@corp-fixture.eu");
    expect(h.mem.sent).toHaveLength(2);
    h.setClock(new Date(boundary - MIN + WEEK - 1));
    await request(h.deps, "victim@corp-fixture.eu");
    expect(h.mem.sent).toHaveLength(2);
    h.setClock(new Date(boundary - MIN + WEEK));
    await request(h.deps, "victim@corp-fixture.eu");
    expect(h.mem.sent).toHaveLength(3);
  });
});

describe("P-RCPT order: global ceiling first, counters committed only after a successful send", () => {
  it("TE-checker-ui-3 (global cap): two 503 busy, then a retry next day still sends the email", async () => {
    const h = await stack({ now: new Date("2026-12-14T12:00:00Z") });
    h.kv.data.set("report:global:2026-12-14", "300");
    for (let i = 0; i < 2; i++) expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    expect([...h.ledger.sets.values()].every((s) => s.size === 0)).toBe(true);
    h.setClock(new Date("2026-12-15T09:00:00Z"));
    expect((await request(h.deps, "ciso@example.com")).status).toBe(202);
    expect(h.mem.sent.map((m) => m.to)).toEqual(["ciso@example.com"]);
  });

  it("TE-checker-ui-3 (transport failure): two failed sends, then a working send still delivers; counters unchanged by failures", async () => {
    let fail = true;
    const sent: string[] = [];
    const flaky: Mailer = {
      transport: "memory",
      enabled: true,
      send: async (m) => {
        if (fail) throw new Error("smtp 421");
        sent.push(m.to);
      },
    };
    const h = await stack({ mailer: flaky });
    for (let i = 0; i < 2; i++) expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    expect(h.kv.data.get("report:global:2026-12-14") ?? "0").toBe("0");
    fail = false;
    expect((await request(h.deps, "ciso@example.com")).status).toBe(202);
    expect((await request(h.deps, "ciso@example.com")).status).toBe(202);
    expect(sent).toEqual(["ciso@example.com", "ciso@example.com"]);
    expect(h.kv.data.get("report:global:2026-12-14")).toBe("2");
  });

  it("TE-checker-ui-3 (orphan row): a transport failure leaves no report_requests row", async () => {
    const failing: Mailer = { transport: "memory", enabled: true, send: async () => Promise.reject(new Error("smtp down")) };
    const h = await stack({ mailer: failing });
    expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    expect(h.stores.state.requests).toEqual([]);
  });

  it("TE-checker-ui-3: a DB failure before the send releases the reservation", async () => {
    const h = await stack();
    h.stores.state.failing = true;
    expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    h.stores.state.failing = false;
    expect((await request(h.deps, "ciso@example.com")).status).toBe(202);
    expect(h.mem.sent).toHaveLength(1);
  });

  it("TE-checker-ui-3: a failed release is logged and the request still answers 503", async () => {
    const h = await stack();
    h.stores.state.failing = true;
    const release = h.ledger.release.bind(h.ledger);
    h.ledger.release = async () => Promise.reject(new Error("redis down"));
    expect((await request(h.deps, "ciso@example.com")).status).toBe(503);
    expect(h.logs.join("\n")).toContain("report_request_release_error");
    h.ledger.release = release;
  });

  it("RT-6 (RED-checker-ui-6): with the global ceiling spent, a capped and a fresh recipient get the same status", async () => {
    const h = await stack();
    await request(h.deps, "target@corp-fixture.eu");
    await request(h.deps, "target@corp-fixture.eu");
    h.kv.data.set("report:global:2026-12-14", "300");
    const capped = await request(h.deps, "target@corp-fixture.eu");
    const fresh = await request(h.deps, "nobody@corp-fixture.eu");
    expect(capped.status).toBe(fresh.status);
    expect(capped.status).toBe(503);
  });

  it("M-2 concurrency: 10 parallel requests for one mailbox send exactly 2 emails", async () => {
    const h = await stack();
    const out = await Promise.all(Array.from({ length: 10 }, (_, i) => request(h.deps, `victim+${i}@example.org`)));
    expect(out.every((r) => r.status === 202)).toBe(true);
    expect(h.mem.sent).toHaveLength(2);
    expect(h.stores.state.requests).toHaveLength(2);
  });
});

describe("P-RCPT confirmed sends: real users are not locked out", () => {
  it("DA-checker-ui-2: three requests in a row, each confirmed, all send", async () => {
    const h = await stack();
    for (let i = 0; i < 3; i++) {
      expect((await request(h.deps, "owner@example.com")).status).toBe(202);
      expect(h.mem.sent, `request ${i + 1}`).toHaveLength(i + 1);
      expect((await confirm(h.deps, tokenOf(h.mem.sent[i]!.text))).status).toBe(200);
    }
  });

  it("M-2 backstop: the 7th send in 7 days is dropped even if all 6 were confirmed", async () => {
    const h = await stack();
    for (let i = 0; i < 6; i++) {
      await request(h.deps, "owner@example.com");
      expect((await confirm(h.deps, tokenOf(h.mem.sent[i]!.text))).status).toBe(200);
    }
    expect((await request(h.deps, "owner@example.com")).status).toBe(202);
    expect(h.mem.sent).toHaveLength(6);
  });

  it("RED-checker-ui-5 residual: after a stranger's 2 unconfirmed sends, the owner confirms one received link and their own request sends", async () => {
    const h = await stack();
    await request(h.deps, "ciso@corp-fixture.eu", "198.51.100.66");
    await request(h.deps, "ciso@corp-fixture.eu", "198.51.100.66");
    expect((await request(h.deps, "ciso@corp-fixture.eu", "203.0.113.10")).status).toBe(202);
    expect(h.mem.sent).toHaveLength(2);
    expect((await confirm(h.deps, tokenOf(h.mem.sent[0]!.text))).status).toBe(200);
    expect((await request(h.deps, "ciso@corp-fixture.eu", "203.0.113.10")).status).toBe(202);
    expect(h.mem.sent).toHaveLength(3);
  });

  it("only the first confirmation frees a slot; further downloads do not", async () => {
    const h = await stack();
    await request(h.deps, "a@example.com");
    const t = tokenOf(h.mem.sent[0]!.text);
    for (let i = 0; i < 3; i++) expect((await confirm(h.deps, t)).status).toBe(200);
    await request(h.deps, "a@example.com");
    await request(h.deps, "a@example.com");
    await request(h.deps, "a@example.com");
    expect(h.mem.sent).toHaveLength(3);
  });

  it("a ledger failure at confirmation is logged; the PDF is still served", async () => {
    const h = await stack();
    await request(h.deps, "a@example.com");
    h.ledger.confirmed = async () => Promise.reject(new Error("redis down"));
    const res = await confirm(h.deps, tokenOf(h.mem.sent[0]!.text));
    expect(res.status).toBe(200);
    expect(h.logs.join("\n")).toContain("report_confirm_ledger_error");
    expect(h.logs.join("\n")).not.toMatch(/a@example\.com/);
  });
});
