import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PgReportRequestStore } from "@/server/checker-ui/report-request";
import { PgSnapshotStore } from "@/server/checker-ui/snapshot-store";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { hashToken, newConfirmToken } from "@/server/checker-ui/tokens";
import { createDb, type Db } from "@/server/db/pool";
import { createTestDb, type TestDb } from "@/server/db/testing";

/**
 * Round 2 (test-engineer): PgReportRequestStore.create() runs `mailer.send` INSIDE the DB
 * transaction (M-2 / TE-3 fix). PROOF of TE-checker-ui-r2-1 (pool starvation), DEFERRED to mail
 * launch gate G-8 (ADR 0003 §7): it fails by design until G-8 is implemented, then becomes the
 * regression test. Unreachable while MAIL_TRANSPORT=disabled. The confirm-race test moved to
 * src/server/checker-ui/report-confirm-race.int.test.ts (round 3).
 */
let t: TestDb;
let snapshotId: string;
const T0 = new Date("2026-12-14T12:00:00Z");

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
    consentTextVersion: "2026-12-v3",
    confirmTokenHash: hashToken(token),
  };
}

describe("round 2: a slow email send holds a pooled DB connection for its whole duration", () => {
  it("PROOF: with every pooled connection inside an in-flight send, an unrelated query (share view, confirm) cannot get a connection", async () => {
    // Same pool settings as the app (createDb: 2 s connect timeout), max reduced from 10 to 2 to keep the test small.
    const db: Db = createDb(t.url, { max: 2 });
    const store = new PgReportRequestStore(db);
    let releaseSends!: () => void;
    const gate = new Promise<void>((r) => (releaseSends = r));
    let started = 0;
    const inflight = [0, 1].map(() =>
      store.create(newRequest(newConfirmToken()), T0, async () => {
        started++;
        await gate; // a provider that takes long (or hangs: Mailer.send has no timeout)
      }),
    );
    while (started < 2) await new Promise((r) => setTimeout(r, 10));
    try {
      // The desired property: a share-page lookup is still served while emails are being sent.
      await expect(db.query("SELECT 1 AS ok")).resolves.toMatchObject({ rows: [{ ok: 1 }] });
    } finally {
      releaseSends();
      await Promise.allSettled(inflight);
      await db.end();
    }
  });
});
