import { type TlsCheckResponse } from "@quantumready/shared";
import type { CheckerUiDeps } from "@/server/checker-ui/handlers";
import { CheckerUiLimiter } from "@/server/checker-ui/rate-limit";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { MemorySendLedger, memoryStores } from "@/server/checker-ui/testing";
import { MemoryMailer } from "@/server/mail/memory";
import type { Mailer } from "@/server/mail/mailer";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { TlsCheckStore } from "@/server/tls-check/store";
import { MemoryKv } from "@/server/tls-check/testing";

/** Adversarial test harness: the real handlers with memory fakes and an injectable clock. */
export const ORIGIN = "http://127.0.0.1:3100";
export const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1";

export async function harness(opts: { now?: Date; mailer?: Mailer } = {}) {
  const kv = new MemoryKv();
  const results = new TlsCheckStore(kv);
  await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }) as TlsCheckResponse);
  const stores = memoryStores();
  const mem = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example" });
  let clock = opts.now ?? new Date("2026-12-14T12:00:10Z");
  let n = 0;
  const logs: string[] = [];
  const deps: CheckerUiDeps = {
    results,
    snapshots: stores.snapshots,
    shares: stores.shares,
    reports: stores.reports,
    limiter: new CheckerUiLimiter(kv, new MemorySendLedger(kv), () => clock),
    mailer: opts.mailer ?? mem,
    hmacKey: "h".repeat(64),
    emailHmacKey: "e".repeat(64),
    trustedProxyHops: 1,
    appOrigin: ORIGIN,
    shareLinks: "enabled",
    now: () => clock,
    newShareToken: () => `s${String(++n).padStart(21, "0")}`,
    newConfirmToken: () => `c${String(++n).padStart(42, "0")}`,
    renderPdf: renderTlsReportPdf,
    log: (event, fields) => logs.push(JSON.stringify({ event, ...fields })),
  };
  return { kv, deps, stores, mem, logs, setClock: (d: Date) => (clock = d) };
}

let ipN = 0;
/** A distinct client per call (different X-Forwarded-For through the one trusted hop). */
export function freshIp(): string {
  ipN += 1;
  return `198.51.${(ipN >> 8) & 255}.${ipN & 255}`;
}

export function post(pathname: string, body: unknown, headers: Record<string, string> = {}) {
  return new Request(`${ORIGIN}${pathname}`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": freshIp(), ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

export const reportBody = (email: string, over: Record<string, unknown> = {}) => ({
  checkId: CHECK,
  email,
  locale: "en",
  consentTextVersion: "2026-12-v3",
  ...over,
});
