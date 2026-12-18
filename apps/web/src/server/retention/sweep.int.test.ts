import { randomUUID } from "node:crypto";
import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestDb, type TestDb } from "../db/testing";
import { PgReportRequestStore } from "../checker-ui/report-request";
import { PgShareStore } from "../checker-ui/share";
import { PgSnapshotStore } from "../checker-ui/snapshot-store";
import { loadFixture } from "../checker-ui/store-contract";
import { hashToken, newConfirmToken, newShareToken } from "../checker-ui/tokens";
import { sweep } from "./sweep";

const H = 3_600_000;
const D = 24 * H;
const T0 = new Date("2026-12-14T12:00:00Z");
const at = (ms: number) => new Date(T0.getTime() + ms);

let t: TestDb;
beforeAll(async () => {
  t = await createTestDb();
});
afterAll(async () => t?.drop());

const count = async (table: "check_snapshots" | "share_links" | "report_requests") =>
  (await t.db.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${table}`)).rows[0]?.n ?? 0;

describe("retention sweep with an injected clock (Postgres)", () => {
  it("deletes each table's rows exactly when expires_at passes", async () => {
    const snapshots = new PgSnapshotStore(t.db);
    const shares = new PgShareStore(t.db);
    const reports = new PgReportRequestStore(t.db);
    const snap = await snapshots.upsert(loadFixture("grade-a.json", { scanId: "0b8f4f3e-1c2d-4e5f-9a0b-00000000bbb1" }), T0);
    await shares.create(snap, hashToken(newShareToken()), T0);
    const pending = newConfirmToken();
    const confirmed = newConfirmToken();
    const base = { snapshotId: snap.id, locale: "en" as const, consentTextVersion: CONSENT_TEXT_VERSION, recipientKey: "a".repeat(64) };
    const pendingId = randomUUID();
    await reports.create({ ...base, id: pendingId, confirmTokenHash: hashToken(pending) }, T0, async () => {});
    await reports.create({ ...base, id: randomUUID(), confirmTokenHash: hashToken(confirmed) }, T0, async () => {});
    // Confirmed at T0 + 1 h: kept 7 days from then.
    expect(await reports.confirm(hashToken(confirmed), at(H))).not.toBeNull();

    // Nothing has expired yet.
    expect(await sweep(t.db, at(47 * H))).toEqual({ share_links: 0, report_requests: 0, check_snapshots: 0 });
    // Pending request: 48 h after creation, the row is gone.
    expect(await sweep(t.db, at(48 * H + 1))).toMatchObject({ report_requests: 1 });
    expect((await t.db.query("SELECT 1 FROM report_requests WHERE id = $1", [pendingId])).rows).toEqual([]);
    // Confirmed request: 7 days after confirmation.
    expect(await sweep(t.db, at(H + 7 * D - 1))).toMatchObject({ report_requests: 0 });
    expect(await sweep(t.db, at(H + 7 * D + 1))).toMatchObject({ report_requests: 1 });
    // Snapshot + share link: 30 days.
    expect(await sweep(t.db, at(30 * D + 1))).toMatchObject({ share_links: 1, check_snapshots: 1 });
    for (const table of ["check_snapshots", "share_links", "report_requests"] as const) {
      expect(await count(table), table).toBe(0);
    }
  });
});
