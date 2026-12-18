import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { CONSENT_TEXT_VERSION, TlsCheckResponseSchema, type TlsCheckResponse } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import type { ReportRequestStore } from "./report-request";
import type { ShareStore } from "./share";
import type { SnapshotStore } from "./snapshot-store";
import { hashToken, newConfirmToken, newShareToken } from "./tokens";

/**
 * One behavioural contract for the stores, run against the memory fakes (unit) and Postgres
 * (integration), so the fakes used by handler tests cannot drift from the real SQL.
 * Test helper; excluded from coverage.
 */
export interface ContractStores {
  snapshots: SnapshotStore;
  shares: ShareStore;
  reports: ReportRequestStore;
  /** Test inspection: number of report_requests rows with this id. */
  requestCount(id: string): Promise<number>;
}

const FIXTURES = path.resolve(__dirname, "../../../test-fixtures/checker-ui");
export function loadFixture(name: string, overrides: Partial<TlsCheckResponse> = {}): TlsCheckResponse {
  return TlsCheckResponseSchema.parse({ ...JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf8")), ...overrides });
}

const T0 = new Date("2026-12-14T12:00:00Z");
const at = (ms: number) => new Date(T0.getTime() + ms);
const H = 3_600_000;
const D = 24 * H;
let seq = 0;
const uuid = () => `0b8f4f3e-1c2d-4e5f-9a0b-${String(++seq + Math.floor(Math.random() * 1e9)).padStart(12, "0").slice(-12)}`;

export function storeContract(name: string, make: () => Promise<ContractStores>) {
  describe(`store contract: ${name}`, () => {
    it("snapshot upsert is one row per checkId and round-trips the result", async () => {
      const s = await make();
      const r = loadFixture("grade-a.json", { scanId: uuid() });
      const a = await s.snapshots.upsert(r, T0);
      const b = await s.snapshots.upsert(r, at(H));
      expect(b.id).toBe(a.id);
      expect(a.result).toEqual(r);
      expect(a.expiresAt.getTime() - a.createdAt.getTime()).toBe(30 * D);
    });

    it("snapshot upsert refuses a result that fails the schema (T7)", async () => {
      const s = await make();
      const bad = { ...loadFixture("grade-a.json", { scanId: uuid() }), target: "<script>" } as TlsCheckResponse;
      await expect(s.snapshots.upsert({ ...bad, grade: "Z" as never }, T0)).rejects.toThrow();
    });

    it("share links: at most 3 per snapshot; lookup by hash; expiry", async () => {
      const s = await make();
      const snap = await s.snapshots.upsert(loadFixture("grade-b.json", { scanId: uuid() }), T0);
      const tokens = [newShareToken(), newShareToken(), newShareToken(), newShareToken()];
      expect(await s.shares.create(snap, hashToken(tokens[0]!), T0)).toBe("created");
      expect(await s.shares.create(snap, hashToken(tokens[1]!), T0)).toBe("created");
      expect(await s.shares.create(snap, hashToken(tokens[2]!), T0)).toBe("created");
      expect(await s.shares.create(snap, hashToken(tokens[3]!), T0)).toBe("limit");
      expect((await s.shares.find(hashToken(tokens[0]!), at(H)))?.id).toBe(snap.id);
      expect(await s.shares.find(hashToken(tokens[3]!), at(H))).toBeNull();
      expect(await s.shares.find(hashToken(newShareToken()), at(H))).toBeNull();
      expect(await s.shares.find(hashToken(tokens[0]!), at(30 * D))).toBeNull();
    });

    async function request(s: ContractStores) {
      const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: uuid() }), T0);
      const token = newConfirmToken();
      const id = randomUUID();
      const recipientKey = "c".repeat(64);
      await s.reports.create(
        { id, snapshotId: snap.id, recipientKey, locale: "de", consentTextVersion: CONSENT_TEXT_VERSION, confirmTokenHash: hashToken(token) },
        T0,
        async () => {},
      );
      return { token, id, recipientKey, snap };
    }

    it("confirm: 5 downloads, then null; only the first one reports the P-RCPT entry", async () => {
      const s = await make();
      const { token, id, recipientKey, snap } = await request(s);
      for (let i = 0; i < 5; i++) {
        const d = await s.reports.confirm(hashToken(token), at(H + i));
        expect(d, `download ${i + 1}`).toMatchObject({ locale: "de", firstConfirmation: i === 0 ? { requestId: id, recipientKey } : null });
        expect(d?.result).toEqual(snap.result);
      }
      expect(await s.reports.confirm(hashToken(token), at(2 * H))).toBeNull();
    });

    it("create: the row is committed only if the send succeeds (TE-3: no orphan row)", async () => {
      const s = await make();
      const snap = await s.snapshots.upsert(loadFixture("grade-a.json", { scanId: uuid() }), T0);
      const token = newConfirmToken();
      const id = randomUUID();
      const r = { id, snapshotId: snap.id, recipientKey: "d".repeat(64), locale: "en" as const, consentTextVersion: CONSENT_TEXT_VERSION, confirmTokenHash: hashToken(token) };
      await expect(s.reports.create(r, T0, () => Promise.reject(new Error("smtp 421")))).rejects.toThrow("smtp 421");
      expect(await s.requestCount(id)).toBe(0);
      expect(await s.reports.confirm(hashToken(token), at(H))).toBeNull();
      await s.reports.create(r, T0, async () => {});
      expect(await s.requestCount(id)).toBe(1);
    });

    it("confirm: a pending link expires after 24 h; unknown tokens are null", async () => {
      const s = await make();
      const { token } = await request(s);
      expect(await s.reports.confirm(hashToken(token), at(24 * H + 1))).toBeNull();
      expect(await s.reports.confirm(hashToken(newConfirmToken()), at(H))).toBeNull();
    });

    it("confirm: after confirmation the link works for 7 days", async () => {
      const s = await make();
      const { token } = await request(s);
      expect(await s.reports.confirm(hashToken(token), at(23 * H))).not.toBeNull();
      expect(await s.reports.confirm(hashToken(token), at(23 * H + 6 * D))).not.toBeNull();
      expect(await s.reports.confirm(hashToken(token), at(23 * H + 7 * D + 1))).toBeNull();
    });
  });
}
