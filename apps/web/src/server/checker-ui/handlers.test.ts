import { CONSENT_TEXT_VERSION, type TlsCheckResponse } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { MemoryMailer } from "../mail/memory";
import { DisabledMailer, type Mailer } from "../mail/mailer";
import { extractPdfText } from "../report-pdf/testing";
import { renderTlsReportPdf } from "../report-pdf/render";
import { TlsCheckStore } from "../tls-check/store";
import { MemoryKv } from "../tls-check/testing";
import {
  MAX_BODY_BYTES,
  handleConfirm,
  handleCreateShare,
  handleReportRequest,
  loadSharedGrade,
  type CheckerUiDeps,
} from "./handlers";
import { CheckerUiLimiter } from "./rate-limit";
import { loadFixture } from "./store-contract";
import { MemorySendLedger, memoryStores } from "./testing";
import { hashToken } from "./tokens";

const ORIGIN = "http://127.0.0.1:3100";
const NOW = new Date("2026-12-14T12:00:10Z");
const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";
const UNGRADED = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000e1";
const RUNNING = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000c1";
const MISSING = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000d1";

async function setup(opts: { mailer?: "memory" | "disabled" | Mailer; hops?: number; shareLinks?: "enabled" | "disabled" } = {}) {
  const kv = new MemoryKv();
  const results = new TlsCheckStore(kv);
  await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }));
  await results.saveResult(loadFixture("failed-ungraded.json", { scanId: UNGRADED }));
  const queued: TlsCheckResponse = { ...loadFixture("grade-a.json", { scanId: RUNNING }), status: "running", gradeReasons: [], findings: [] };
  delete queued.grade;
  delete queued.finishedAt;
  delete queued.tls;
  await results.saveResult(queued);
  const stores = memoryStores();
  const mem = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example" });
  const mailer =
    opts.mailer === "disabled" ? new DisabledMailer() : typeof opts.mailer === "object" ? opts.mailer : mem;
  const logs: string[] = [];
  let shareN = 0;
  let confirmN = 0;
  let clock = NOW;
  const deps: CheckerUiDeps = {
    results,
    snapshots: stores.snapshots,
    shares: stores.shares,
    reports: stores.reports,
    limiter: new CheckerUiLimiter(kv, new MemorySendLedger(kv), () => clock),
    mailer,
    hmacKey: "h".repeat(64),
    emailHmacKey: "e".repeat(64),
    trustedProxyHops: opts.hops ?? 1,
    appOrigin: ORIGIN,
    shareLinks: opts.shareLinks ?? "enabled",
    now: () => clock,
    newShareToken: () => `share${String(++shareN).padStart(17, "0")}`,
    newConfirmToken: () => `conf${String(++confirmN).padStart(39, "0")}`,
    renderPdf: renderTlsReportPdf,
    log: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
  };
  return { kv, deps, stores, mem, logs, setClock: (d: Date) => (clock = d) };
}

function post(pathname: string, body: unknown, headers: Record<string, string> = {}) {
  return new Request(`${ORIGIN}${pathname}`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": "203.0.113.9", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

const json = async (r: Response) => (await r.json()) as Record<string, unknown>;

const reportBody = (over: Record<string, unknown> = {}) => ({
  checkId: CHECK,
  email: "alice@example.com",
  locale: "en",
  consentTextVersion: CONSENT_TEXT_VERSION,
  ...over,
});

function expectBaseHeaders(res: Response) {
  expect(res.headers.get("cache-control")).toBe("no-store");
  expect(res.headers.get("x-robots-tag")).toBe("noindex");
}

/** The confirm token from the last email sent by the memory mailer. */
function lastConfirmToken(mem: MemoryMailer): string {
  const m = /#t=([A-Za-z0-9_-]{43})/.exec(mem.sent.at(-1)?.text ?? "");
  if (!m) throw new Error("no confirm link");
  return m[1]!;
}

describe("T5: Origin and content type on every POST", () => {
  const handlers = [
    ["shares", (r: Request, d: CheckerUiDeps) => handleCreateShare(r, d), { checkId: CHECK }],
    ["report-requests", (r: Request, d: CheckerUiDeps) => handleReportRequest(r, d), reportBody()],
    ["confirm", (r: Request, d: CheckerUiDeps) => handleConfirm(r, d), { token: "x".repeat(43) }],
  ] as const;

  it.each(handlers)("%s: 403 for a missing, foreign, null or port-mismatched Origin", async (_n, handler, body) => {
    const { deps, mem } = await setup();
    for (const origin of [undefined, "https://evil.example", "null", "http://127.0.0.1:3101", "https://127.0.0.1:3100"]) {
      const r = post("/x", body);
      if (origin === undefined) r.headers.delete("origin");
      else r.headers.set("origin", origin);
      const res = await handler(r, deps);
      expect(res.status, String(origin)).toBe(403);
      expect(await json(res)).toEqual({ error: "forbidden_origin" });
      expectBaseHeaders(res);
    }
    expect(mem.sent).toEqual([]);
  });
});

describe("POST /api/v1/shares", () => {
  it("201: creates an APP_ORIGIN share URL; only the token hash is stored", async () => {
    const { deps, stores } = await setup();
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    expect(res.status).toBe(201);
    expectBaseHeaders(res);
    const body = await json(res);
    expect(body.shareUrl).toBe(`${ORIGIN}/g/share00000000000000001`);
    expect(body.expiresAt).toBe("2027-01-13T12:00:10.000Z");
    const stored = [...stores.state.shares.keys()];
    expect(stored).toEqual([hashToken("share00000000000000001").toString("hex")]);
    expect(JSON.stringify([...stores.state.shares.entries()])).not.toContain("share00000000000000001");
  });

  it("T6: a spoofed Host / X-Forwarded-Host never reaches the URL", async () => {
    const { deps } = await setup();
    const res = await handleCreateShare(
      post("/api/v1/shares", { checkId: CHECK }, { host: "evil.example", "x-forwarded-host": "evil.example", forwarded: "host=evil.example" }),
      deps,
    );
    expect((await json(res)).shareUrl).toMatch(new RegExp(`^${ORIGIN}/g/`));
  });

  it("404 unknown or malformed checkId target; 409 for running or ungraded checks", async () => {
    const { deps } = await setup();
    expect((await handleCreateShare(post("/x", { checkId: MISSING }), deps)).status).toBe(404);
    const running = await handleCreateShare(post("/x", { checkId: RUNNING }), deps);
    expect(running.status).toBe(409);
    expect(await json(running)).toEqual({ error: "not_ready" });
    expect((await handleCreateShare(post("/x", { checkId: UNGRADED }), deps)).status).toBe(409);
  });

  it.each([
    ["not JSON", "{"],
    ["extra key", { checkId: CHECK, host: "x.example" }],
    ["bad uuid", { checkId: "../../etc" }],
    ["array", [CHECK]],
  ])("400 for %s", async (_n, body) => {
    const { deps } = await setup();
    const res = await handleCreateShare(post("/x", body), deps);
    expect(res.status).toBe(400);
    expect(await json(res)).toEqual({ error: "invalid_request" });
  });

  it("400 for a non-JSON content type and for a body over 2 KiB", async () => {
    const { deps } = await setup();
    expect((await handleCreateShare(post("/x", { checkId: CHECK }, { "content-type": "text/plain" }), deps)).status).toBe(400);
    const big = JSON.stringify({ checkId: CHECK, pad: "x".repeat(MAX_BODY_BYTES) });
    expect((await handleCreateShare(post("/x", big), deps)).status).toBe(400);
    expect(MAX_BODY_BYTES).toBe(2048);
  });

  it("D2: max 3 share links per snapshot, then 429", async () => {
    const { deps } = await setup();
    for (let i = 0; i < 3; i++) expect((await handleCreateShare(post("/x", { checkId: CHECK }), deps)).status).toBe(201);
    const res = await handleCreateShare(post("/x", { checkId: CHECK }), deps);
    expect(res.status).toBe(429);
    expect((await json(res)).error).toBe("share_limit");
  });

  it("20/h per client, then 429 with Retry-After", async () => {
    const { deps } = await setup();
    for (let i = 0; i < 20; i++) await handleCreateShare(post("/x", { checkId: MISSING }), deps);
    const res = await handleCreateShare(post("/x", { checkId: MISSING }), deps);
    expect(res.status).toBe(429);
    expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
    // Another client is unaffected.
    expect((await handleCreateShare(post("/x", { checkId: MISSING }, { "x-forwarded-for": "198.51.100.1" }), deps)).status).toBe(404);
  });

  it("503 busy when Redis or the DB fails (no details)", async () => {
    const a = await setup();
    a.kv.failing = true;
    const r1 = await handleCreateShare(post("/x", { checkId: CHECK }), a.deps);
    expect(r1.status).toBe(503);
    expect(await json(r1)).toEqual({ error: "busy" });
    const b = await setup();
    b.stores.state.failing = true;
    expect((await handleCreateShare(post("/x", { checkId: CHECK }), b.deps)).status).toBe(503);
  });
});

describe("GET /g/{token} data (loadSharedGrade)", () => {
  it("returns the snapshot's public facts for a valid token; uniform not_found otherwise", async () => {
    const { deps } = await setup();
    const created = await json(await handleCreateShare(post("/x", { checkId: CHECK }), deps));
    const token = String(created.shareUrl).split("/g/")[1]!;
    const h = new Headers({ "x-forwarded-for": "203.0.113.50" });
    const ok = await loadSharedGrade(token, h, deps);
    expect(ok).toEqual({
      kind: "ok",
      grade: expect.objectContaining({ host: "pq.example.com", grade: "A", pq: true, certQuantumVulnerable: true }),
      snapshotId: expect.any(String),
      expiresAt: new Date("2027-01-13T12:00:10.000Z"),
    });
    for (const t of ["A".repeat(22), "short", "../../etc/passwd", `${token}x`, ""]) {
      expect(await loadSharedGrade(t, h, deps), t).toEqual({ kind: "not_found" });
    }
  });

  it("S1: 120 views/min per client, then rate_limited", async () => {
    const { deps } = await setup();
    const h = new Headers({ "x-forwarded-for": "203.0.113.51" });
    for (let i = 0; i < 120; i++) await loadSharedGrade("A".repeat(22), h, deps);
    expect(await loadSharedGrade("A".repeat(22), h, deps)).toEqual({ kind: "rate_limited" });
  });

  it("expired snapshot -> not_found; store failure -> unavailable", async () => {
    const { deps, setClock, stores } = await setup();
    const created = await json(await handleCreateShare(post("/x", { checkId: CHECK }), deps));
    const token = String(created.shareUrl).split("/g/")[1]!;
    setClock(new Date(NOW.getTime() + 30 * 86_400_000));
    expect(await loadSharedGrade(token, new Headers(), deps)).toEqual({ kind: "not_found" });
    stores.state.failing = true;
    expect(await loadSharedGrade(token, new Headers(), deps)).toEqual({ kind: "unavailable" });
  });
});

describe("F-1 (DA-checker-ui-r2-1): SHARE_LINKS=disabled", () => {
  it("POST /api/v1/shares answers 503 share_disabled before any limit, body or store work", async () => {
    const { deps, stores, kv, logs } = await setup({ shareLinks: "disabled" });
    const res = await handleCreateShare(post("/api/v1/shares", { checkId: CHECK }), deps);
    expect(res.status).toBe(503);
    expectBaseHeaders(res);
    expect(await json(res)).toEqual({ error: "share_disabled" });
    expect(stores.state.shares.size).toBe(0);
    expect([...kv.data.keys()].filter((k) => k.startsWith("share:"))).toEqual([]);
    expect(logs).toEqual([]);
    // Even a cross-origin or malformed request gets the same answer: nothing is reachable.
    expect((await handleCreateShare(post("/x", "{", { origin: "https://evil.example" }), deps)).status).toBe(503);
  });

  it("loadSharedGrade answers the uniform not_found for a token that exists, without a store or limiter call", async () => {
    const on = await setup();
    const created = await json(await handleCreateShare(post("/x", { checkId: CHECK }), on.deps));
    const token = String(created.shareUrl).split("/g/")[1]!;
    const off = { ...on.deps, shareLinks: "disabled" as const };
    on.stores.state.failing = true; // a store call would turn into "unavailable"
    on.kv.failing = true; // so would a limiter call
    expect(await loadSharedGrade(token, new Headers({ "x-forwarded-for": "203.0.113.60" }), off)).toEqual({ kind: "not_found" });
  });
});

describe("POST /api/v1/report-requests", () => {
  it("202 confirmation_sent; one fixed-text email with an APP_ORIGIN fragment link; no address stored", async () => {
    const { deps, mem, stores, logs } = await setup();
    const res = await handleReportRequest(post("/x", reportBody({ email: " Alice@Example.com " })), deps);
    expect(res.status).toBe(202);
    expectBaseHeaders(res);
    expect(await json(res)).toEqual({ status: "confirmation_sent" });
    expect(mem.sent).toHaveLength(1);
    expect(mem.sent[0]?.to).toBe("alice@example.com");
    expect(mem.sent[0]?.text).toContain(`${ORIGIN}/report/confirm#t=`);
    expect(mem.sent[0]?.text).not.toContain("pq.example.com");
    expect(stores.state.requests).toHaveLength(1);
    expect(stores.state.requests[0]).toMatchObject({ status: "pending", recipientKey: expect.stringMatching(/^[0-9a-f]{64}$/) });
    // M-1(e) / DA-5: the address is not persisted anywhere.
    expect(JSON.stringify(stores.state.requests)).not.toMatch(/alice/i);
    // I3: logs carry a truncated recipient HMAC, never the address or token.
    expect(logs.join("\n")).not.toMatch(/alice|conf0000/);
    expect(logs.join("\n")).toMatch(/"rcptRef":"[0-9a-f]{16}"/);
  });

  it("D1: the 3rd request to one recipient within 7 days is silently dropped (still 202, no email, no row)", async () => {
    const { deps, mem, stores } = await setup();
    for (let i = 0; i < 3; i++) {
      const ip = `198.51.100.${i + 1}`;
      const res = await handleReportRequest(post("/x", reportBody({ email: "victim@example.org" }), { "x-forwarded-for": ip }), deps);
      expect(res.status).toBe(202);
      expect(await json(res)).toEqual({ status: "confirmation_sent" });
    }
    expect(mem.sent).toHaveLength(2);
    expect(stores.state.requests).toHaveLength(2);
  });

  it("T1: CRLF / non-ASCII / IP-literal emails are 400 and nothing is sent", async () => {
    const { deps, mem } = await setup();
    for (const email of ["a@example.com\r\nBcc: v@example.org", "a@example.com%0d%0aBcc:v@example.org", "jürgen@example.com", "a@[127.0.0.1]"]) {
      const res = await handleReportRequest(post("/x", reportBody({ email }), { "x-forwarded-for": "198.51.100.77" }), deps);
      expect(res.status, email).toBe(400);
      expect(await json(res)).toEqual({ error: "invalid_request" });
    }
    expect(mem.sent).toEqual([]);
  });

  it("400 for a wrong consent version, unknown locale or extra field; M-1(a): a body with marketingConsent is 400", async () => {
    const { deps, mem } = await setup();
    const bodies = [
      reportBody({ consentTextVersion: "old" }),
      reportBody({ consentTextVersion: "2026-12-v1" }),
      reportBody({ locale: "fr" }),
      reportBody({ host: "x.example" }),
      reportBody({ marketingConsent: false }),
      reportBody({ marketingConsent: true }),
    ];
    for (const [i, body] of bodies.entries()) {
      const res = await handleReportRequest(post("/x", body, { "x-forwarded-for": `198.51.100.${i + 1}` }), deps);
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    expect(mem.sent).toEqual([]);
  });

  it("404 / 409 like shares", async () => {
    const { deps, mem } = await setup();
    expect((await handleReportRequest(post("/x", reportBody({ checkId: MISSING })), deps)).status).toBe(404);
    expect((await handleReportRequest(post("/x", reportBody({ checkId: UNGRADED })), deps)).status).toBe(409);
    expect((await handleReportRequest(post("/x", reportBody({ checkId: RUNNING })), deps)).status).toBe(409);
    expect(mem.sent).toEqual([]);
  });

  it("5 requests/day per client, then 429", async () => {
    const { deps } = await setup();
    for (let i = 0; i < 5; i++) await handleReportRequest(post("/x", reportBody({ email: `u${i}@example.com` })), deps);
    expect((await handleReportRequest(post("/x", reportBody({ email: "u9@example.com" })), deps)).status).toBe(429);
  });

  it("D1: 300 emails/day globally, then 503 busy", async () => {
    const { deps, kv } = await setup();
    kv.data.set("report:global:2026-12-14", "300");
    const res = await handleReportRequest(post("/x", reportBody()), deps);
    expect(res.status).toBe(503);
    expect(await json(res)).toEqual({ error: "busy" });
  });

  it("MAIL_TRANSPORT=disabled: 503 email_disabled, nothing stored", async () => {
    const { deps, stores } = await setup({ mailer: "disabled" });
    const res = await handleReportRequest(post("/x", reportBody()), deps);
    expect(res.status).toBe(503);
    expect(await json(res)).toEqual({ error: "email_disabled" });
    expect(stores.state.requests).toEqual([]);
  });

  it("503 busy when sending fails", async () => {
    const failing: Mailer = { transport: "memory", enabled: true, send: async () => Promise.reject(new Error("smtp down")) };
    const { deps } = await setup({ mailer: failing });
    expect((await handleReportRequest(post("/x", reportBody()), deps)).status).toBe(503);
  });

  it("T6: the confirm link ignores spoofed Host headers", async () => {
    const { deps, mem } = await setup();
    await handleReportRequest(post("/x", reportBody(), { host: "evil.example", "x-forwarded-host": "evil.example" }), deps);
    expect(mem.sent[0]?.text).toMatch(new RegExp(`${ORIGIN.replace(/\./g, "\\.")}/report/confirm#t=`));
    expect(mem.sent[0]?.text).not.toContain("evil.example");
  });
});

describe("POST /api/v1/report-requests/confirm", () => {
  async function requested(locale: "en" | "de" = "en") {
    const s = await setup();
    await handleReportRequest(post("/x", reportBody({ locale })), s.deps);
    return { ...s, token: lastConfirmToken(s.mem) };
  }

  it("200 application/pdf with a fixed filename; text has host and grade", async () => {
    const { deps, token, stores } = await requested("de");
    const res = await handleConfirm(post("/x", { token }), deps);
    expect(res.status).toBe(200);
    expectBaseHeaders(res);
    expect(res.headers.get("content-type")).toBe("application/pdf");
    expect(res.headers.get("content-disposition")).toBe('attachment; filename="quantumready-tls-report.pdf"');
    const pdf = new Uint8Array(await res.arrayBuffer());
    expect(Buffer.from(pdf.subarray(0, 5)).toString("latin1")).toBe("%PDF-");
    const text = extractPdfText(pdf);
    expect(text).toContain("Domain: pq.example.com");
    expect(text).toContain("Note der ausgehandelten Verbindung: A");
    expect(stores.state.requests[0]).toMatchObject({ status: "confirmed", downloads: 1 });
  });

  it("the 6th download is 404 not_found (same code as unknown and malformed tokens)", async () => {
    const { deps, token } = await requested();
    for (let i = 0; i < 5; i++) expect((await handleConfirm(post("/x", { token }), deps)).status).toBe(200);
    const sixth = await handleConfirm(post("/x", { token }), deps);
    expect(sixth.status).toBe(404);
    expect(await json(sixth)).toEqual({ error: "not_found" });
    for (const body of [{ token: "y".repeat(43) }, { token: "short" }, { token }, "{", { token, extra: 1 }]) {
      const res = await handleConfirm(post("/x", body), deps);
      expect(res.status).toBe(404);
      expect(await json(res)).toEqual({ error: "not_found" });
    }
  });

  it("a pending link older than 24 h is 404", async () => {
    const { deps, token, setClock } = await requested();
    setClock(new Date(NOW.getTime() + 24 * 3_600_000 + 1));
    expect((await handleConfirm(post("/x", { token }), deps)).status).toBe(404);
  });

  it("30/h per client, then 429", async () => {
    const { deps } = await setup();
    for (let i = 0; i < 30; i++) await handleConfirm(post("/x", { token: "y".repeat(43) }), deps);
    expect((await handleConfirm(post("/x", { token: "y".repeat(43) }), deps)).status).toBe(429);
  });

  it("503 when the store fails", async () => {
    const { deps, token, stores } = await requested();
    stores.state.failing = true;
    expect((await handleConfirm(post("/x", { token }), deps)).status).toBe(503);
  });
});

describe("unidentified clients (no trusted proxy)", () => {
  it("share a high ceiling instead of one per-client bucket", async () => {
    const { deps } = await setup({ hops: 0 });
    for (let i = 0; i < 25; i++) expect((await handleCreateShare(post("/x", { checkId: MISSING }), deps)).status).toBe(404);
  });
});
