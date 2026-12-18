import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PgReportRequestStore } from "@/server/checker-ui/report-request";
import { PgSnapshotStore } from "@/server/checker-ui/snapshot-store";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { hashToken, newConfirmToken } from "@/server/checker-ui/tokens";
import { createDb } from "@/server/db/pool";
import { createTestDb, type TestDb } from "@/server/db/testing";

/**
 * Round 2 (test-engineer), moved from tests/adversarial/round-2 in round 3: concurrent first
 * confirmations of one pending request (P-RCPT "first confirmation frees the slot" + 5-download cap).
 */
let t: TestDb;
let snapshotId: string;
const T0 = new Date("2026-12-14T12:00:00Z");
const H = 3_600_000;

beforeAll(async () => {
  t = await createTestDb();
  const snap = await new PgSnapshotStore(t.db).upsert(loadFixture("grade-a.json", { scanId: randomUUID() }), T0);
  snapshotId = snap.id;
});
afterAll(async () => {
  await t?.drop();
});

function newRequest(token: string) {
  return {
    id: randomUUID(),
    snapshotId,
    recipientKey: "a".repeat(64),
    locale: "en" as const,
    consentTextVersion: "2026-12-v2",
    confirmTokenHash: hashToken(token),
  };
}

describe("concurrent first confirmations (round-2 TE)", () => {
  it("N parallel confirms of one pending request: exactly one reports firstConfirmation, downloads counted once each, cap 5 holds", async () => {
    const store = new PgReportRequestStore(t.db);
    const token = newConfirmToken();
    await store.create(newRequest(token), T0, async () => {});
    const db = createDb(t.url, { max: 8 });
    try {
      const s2 = new PgReportRequestStore(db);
      const out = await Promise.all(Array.from({ length: 8 }, () => s2.confirm(hashToken(token), new Date(T0.getTime() + H))));
      const ok = out.filter((o) => o !== null);
      expect(ok).toHaveLength(5);
      expect(ok.filter((o) => o!.firstConfirmation !== null)).toHaveLength(1);
    } finally {
      await db.end();
    }
  });
});
