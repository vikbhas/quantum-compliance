import { randomUUID } from "node:crypto";
import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDb } from "../db/pool";
import { createTestDb, type TestDb } from "../db/testing";
import { MemoryKv } from "../tls-check/testing";
import { handleConfirm, handleCreateShare, handleReportRequest, type CheckerUiDeps } from "./handlers";
import { MemoryMailer } from "../mail/memory";
import { renderTlsReportPdf } from "../report-pdf/render";
import { TlsCheckStore } from "../tls-check/store";
import { CheckerUiLimiter } from "./rate-limit";
import { MemorySendLedger } from "./testing";
import { PgReportRequestStore } from "./report-request";
import { PgShareStore } from "./share";
import { PgSnapshotStore } from "./snapshot-store";
import { loadFixture, storeContract } from "./store-contract";
import { hashToken, newConfirmToken, newShareToken } from "./tokens";

let t: TestDb;
beforeAll(async () => {
  t = await createTestDb();
});
afterAll(async () => t?.drop());

function pgStores() {
  return {
    snapshots: new PgSnapshotStore(t.db),
    shares: new PgShareStore(t.db),
    reports: new PgReportRequestStore(t.db),
    requestCount: async (id: string) =>
      (await t.db.query<{ n: number }>("SELECT count(*)::int AS n FROM report_requests WHERE id = $1", [id])).rows[0]?.n ?? 0,
  };
}

storeContract("postgres", async () => pgStores());

const T0 = new Date("2026-12-14T12:00:00Z");
const newRequest = (snapshotId: string, confirmTokenHash: Buffer) => ({
  id: randomUUID(),
  snapshotId,
  recipientKey: "b".repeat(64),
  locale: "en" as const,
  consentTextVersion: CONSENT_TEXT_VERSION,
  confirmTokenHash,
});
const noop = async () => {};

const ORIGIN = "http://127.0.0.1:3100";
/** The handlers' dependencies as in production, except Redis (memory) and the mailer. */
const realDeps = (kv: MemoryKv, mailer: CheckerUiDeps["mailer"], stores: Pick<CheckerUiDeps, "snapshots" | "shares" | "reports">, log: CheckerUiDeps["log"] = () => {}): CheckerUiDeps => ({
  results: new TlsCheckStore(kv),
  snapshots: stores.snapshots,
  shares: stores.shares,
  reports: stores.reports,
  limiter: new CheckerUiLimiter(kv, new MemorySendLedger(kv)),
  mailer,
  hmacKey: "h".repeat(64),
  emailHmacKey: "e".repeat(64),
  trustedProxyHops: 1,
  appOrigin: ORIGIN,
  shareLinks: "enabled",
  now: () => new Date(),
  newShareToken,
  newConfirmToken,
  renderPdf: renderTlsReportPdf,
  log,
});
const post = (path: string, body: unknown) =>
  new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": "203.0.113.77" },
    body: JSON.stringify(body),
  });

describe("postgres specifics", () => {
  it("S1/S2: tokens are stored only as 32-byte SHA-256 hashes (DB rows inspected)", async () => {
    const s = pgStores();
    const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa1" }), T0);
    const share = newShareToken();
    await s.shares.create(snap, hashToken(share), T0);
    const confirm = newConfirmToken();
    await s.reports.create(newRequest(snap.id, hashToken(confirm)), T0, noop);
    await s.reports.confirm(hashToken(confirm), new Date(T0.getTime() + 1000));

    const shareRow = (await t.db.query<{ token_hash: Buffer }>("SELECT token_hash FROM share_links WHERE snapshot_id = $1", [snap.id])).rows[0]!;
    expect(shareRow.token_hash).toHaveLength(32);
    expect(shareRow.token_hash.equals(hashToken(share))).toBe(true);
    const req = (await t.db.query<{ confirm_token_hash: Buffer }>("SELECT confirm_token_hash FROM report_requests WHERE snapshot_id = $1", [snap.id])).rows[0]!;
    expect(req.confirm_token_hash.equals(hashToken(confirm))).toBe(true);

    const dump = JSON.stringify((await t.db.query("SELECT * FROM share_links, report_requests")).rows);
    for (const raw of [share, confirm]) expect(dump).not.toContain(raw);
  });

  it("FK cascade: deleting a snapshot removes its share links and report requests", async () => {
    const s = pgStores();
    const snap = await s.snapshots.upsert(loadFixture("grade-b.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa2" }), T0);
    await s.shares.create(snap, hashToken(newShareToken()), T0);
    await s.reports.create(newRequest(snap.id, hashToken(newConfirmToken())), T0, noop);
    await t.db.query("DELETE FROM check_snapshots WHERE id = $1", [snap.id]);
    expect((await t.db.query("SELECT 1 FROM share_links WHERE snapshot_id = $1", [snap.id])).rows).toEqual([]);
    expect((await t.db.query("SELECT 1 FROM report_requests WHERE snapshot_id = $1", [snap.id])).rows).toEqual([]);
  });

  it("T7: a tampered snapshot row is refused on read", async () => {
    const s = pgStores();
    const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa3" }), T0);
    const token = newShareToken();
    await s.shares.create(snap, hashToken(token), T0);
    await t.db.query(`UPDATE check_snapshots SET result = jsonb_set(result, '{grade}', '"Z"') WHERE id = $1`, [snap.id]);
    await expect(s.shares.find(hashToken(token), new Date(T0.getTime() + 1000))).rejects.toThrow();
  });

  it("D2: concurrent share creates never exceed 3 per snapshot", async () => {
    const s = pgStores();
    const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa4" }), T0);
    const results = await Promise.all(Array.from({ length: 8 }, () => s.shares.create(snap, hashToken(newShareToken()), T0)));
    expect(results.filter((r) => r === "created")).toHaveLength(3);
    const { rows } = await t.db.query<{ n: number }>("SELECT count(*)::int AS n FROM share_links WHERE snapshot_id = $1", [snap.id]);
    expect(rows[0]?.n).toBe(3);
  });

  it("SEC-checker-ui-p6-2: the limit of 3 holds at every default isolation level", async () => {
    const levels = ["read committed", "repeatable read", "serializable"];
    try {
      for (const [n, level] of levels.entries()) {
        await t.db.query(`ALTER DATABASE ${t.name} SET default_transaction_isolation = '${level}'`);
        const db = createDb(t.url); // new sessions: the setting applies at login
        try {
          expect((await db.query("SHOW default_transaction_isolation")).rows).toEqual([{ default_transaction_isolation: level }]);
          const snap = await new PgSnapshotStore(db).upsert(loadFixture("grade-a.json", { scanId: `0b8f4f3e-1c2d-4e5f-9a0b-0000000bb00${n}` }), T0);
          const results = await Promise.all(Array.from({ length: 10 }, () => new PgShareStore(db).create(snap, hashToken(newShareToken()), T0).catch((e: Error) => e.message)));
          expect(results.sort(), level).toEqual([...Array(3).fill("created"), ...Array(7).fill("limit")]);
          expect((await db.query("SELECT 1 FROM public.share_links WHERE snapshot_id = $1", [snap.id])).rows, level).toHaveLength(3);
        } finally {
          await db.end();
        }
      }
    } finally {
      await t.db.query(`ALTER DATABASE ${t.name} RESET default_transaction_isolation`);
    }
  });

  it("downloads are capped at 5 under concurrency", async () => {
    const s = pgStores();
    const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa5" }), T0);
    const token = newConfirmToken();
    await s.reports.create(newRequest(snap.id, hashToken(token)), T0, noop);
    const later = new Date(T0.getTime() + 60_000);
    const out = await Promise.all(Array.from({ length: 10 }, () => s.reports.confirm(hashToken(token), later)));
    expect(out.filter(Boolean)).toHaveLength(5);
    // Exactly one of them is the first confirmation (P-RCPT frees one unconfirmed slot once).
    expect(out.filter((d) => d?.firstConfirmation)).toHaveLength(1);
  });

  it("M-1(e) / DA-5: after request and confirm through the real handlers, no table holds the address", async () => {
    const kv = new MemoryKv();
    const results = new TlsCheckStore(kv);
    const checkId = "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa6";
    await results.saveResult(loadFixture("grade-a.json", { scanId: checkId }));
    const mem = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example" });
    const stores = pgStores();
    const deps = realDeps(kv, mem, stores);
    const email = "Row.Inspection+tag@Example-Corp.eu";
    const res = await handleReportRequest(
      post("/api/v1/report-requests", { checkId, email, locale: "de", consentTextVersion: CONSENT_TEXT_VERSION }),
      deps,
    );
    expect(res.status).toBe(202);
    const token = /#t=([A-Za-z0-9_-]{43})/.exec(mem.sent[0]!.text)![1]!;
    expect((await handleConfirm(post("/api/v1/report-requests/confirm", { token }), deps)).status).toBe(200);

    const tables = await t.db.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    );
    expect(tables.rows.length).toBeGreaterThanOrEqual(4);
    for (const { table_name } of tables.rows) {
      // Constant table names from information_schema; quote_ident via format() on the server side.
      const { rows } = await t.db.query<{ dump: string }>(
        "SELECT coalesce(string_agg(x::text, ' '), '') AS dump FROM (SELECT * FROM public.report_requests) x WHERE $1 = 'report_requests' " +
          "UNION ALL SELECT coalesce(string_agg(y::text, ' '), '') FROM (SELECT * FROM public.check_snapshots) y WHERE $1 = 'check_snapshots' " +
          "UNION ALL SELECT coalesce(string_agg(z::text, ' '), '') FROM (SELECT * FROM public.share_links) z WHERE $1 = 'share_links' " +
          "UNION ALL SELECT coalesce(string_agg(w::text, ' '), '') FROM (SELECT * FROM public.schema_migrations) w WHERE $1 = 'schema_migrations'",
        [table_name],
      );
      const dump = rows.map((r) => r.dump).join(" ").toLowerCase();
      expect(["report_requests", "check_snapshots", "share_links", "schema_migrations"], table_name).toContain(table_name);
      expect(dump, table_name).not.toContain("row.inspection");
      expect(dump, table_name).not.toContain("example-corp");
    }
    const row = (await t.db.query<{ status: string; recipient_key: string }>("SELECT status, recipient_key FROM report_requests WHERE locale = 'de'")).rows;
    expect(row.some((r) => r.status === "confirmed" && /^[0-9a-f]{64}$/.test(r.recipient_key))).toBe(true);
  });
});

// An unhandled `error` event would fail the whole run (see db/pool.int.test.ts).
describe("SEC-checker-ui-p3-6: the server ends a connection of the web app", () => {
  it("while the email is sent: 503 and no row; while idle: not noticed; the next requests are served", async () => {
    const db = createDb(t.url, { max: 1 }); // the app's own pool
    try {
      const kv = new MemoryKv();
      const checkId = "0b8f4f3e-1c2d-4e5f-9a0b-00000000aaa7";
      await new TlsCheckStore(kv).saveResult(loadFixture("grade-a.json", { scanId: checkId }));
      const terminate = async (state: string) => {
        const { rows } = await t.db.query(
          "SELECT pg_terminate_backend(pid, 5000) AS ended FROM pg_stat_activity WHERE datname = current_database() AND state = $1 AND pid <> pg_backend_pid() AND query NOT LIKE '%pg_terminate%'",
          [state],
        );
        expect(rows).toEqual([{ ended: true }]);
        await new Promise((r) => setTimeout(r, 100));
      };
      const outbox = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example" });
      let lose = true;
      const mailer: CheckerUiDeps["mailer"] = {
        transport: "memory",
        enabled: true,
        async send(m) {
          await outbox.send(m);
          if (lose) await terminate("idle in transaction");
        },
      };
      const lines: string[] = [];
      const stores = { snapshots: new PgSnapshotStore(db), shares: new PgShareStore(db), reports: new PgReportRequestStore(db) };
      const deps = realDeps(kv, mailer, stores, (msg, f) => void lines.push(`${msg}:${f?.outcome}`));
      const report = () => handleReportRequest(post("/api/v1/report-requests", { checkId, email: "a@example-corp.eu", locale: "en", consentTextVersion: CONSENT_TEXT_VERSION }), deps);
      const rowsOfCheck = async () =>
        (await t.db.query("SELECT 1 FROM public.report_requests r JOIN public.check_snapshots s ON s.id = r.snapshot_id WHERE s.check_id = $1", [checkId])).rows.length;

      expect((await report()).status).toBe(503);
      expect(lines).toEqual(["report_request_error:busy"]);
      expect(await rowsOfCheck()).toBe(0);
      lose = false;
      expect((await report()).status).toBe(202);
      expect(await rowsOfCheck()).toBe(1);

      await db.query("SELECT 'the app is idle'");
      const { rows } = await t.db.query<{ pid: number }>("SELECT pid FROM pg_stat_activity WHERE query = $1", ["SELECT 'the app is idle'"]);
      expect(rows).toHaveLength(1);
      await t.db.query("SELECT pg_terminate_backend($1, 5000)", [rows[0]!.pid]);
      await new Promise((r) => setTimeout(r, 100));
      expect((await handleCreateShare(post("/api/v1/shares", { checkId }), deps)).status).toBe(201);
    } finally {
      await db.end();
    }
  });
});
