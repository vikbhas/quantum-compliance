import { randomUUID } from "node:crypto";
import { TlsCheckResponseSchema, type TlsCheckResponse } from "@quantumready/shared";
import type { MemoryKv } from "../tls-check/testing";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, type LedgerKeys, type ReserveOutcome, type SendLedger } from "./recipient-ledger";
import type { ConfirmedDownload, NewReportRequest, ReportRequestStore } from "./report-request";
import { MAX_DOWNLOADS, MAX_SHARES_PER_SNAPSHOT, RETENTION, addMs } from "./retention-policy";
import type { ShareStore } from "./share";
import type { Snapshot, SnapshotStore } from "./snapshot-store";

/**
 * In-memory stores and send ledger with the same semantics as the pg stores and the Redis
 * script, for unit tests only (the shared contracts in store-contract.ts and
 * ledger-contract.ts run against both). Excluded from coverage.
 */
export interface MemoryRequest extends NewReportRequest {
  status: "pending" | "confirmed";
  downloads: number;
  createdAt: Date;
  confirmedAt: Date | null;
  expiresAt: Date;
}

export class MemoryState {
  snapshots = new Map<string, Snapshot>();
  shares = new Map<string, { snapshotId: string; createdAt: Date; expiresAt: Date }>();
  requests: MemoryRequest[] = [];
  failing = false;

  guard() {
    if (this.failing) throw new Error("db down");
  }
}

export class MemorySnapshotStore implements SnapshotStore {
  constructor(readonly s: MemoryState) {}
  async upsert(result: TlsCheckResponse, now: Date): Promise<Snapshot> {
    this.s.guard();
    const valid = TlsCheckResponseSchema.parse(result);
    for (const snap of this.s.snapshots.values()) if (snap.checkId === valid.scanId) return snap;
    const snap: Snapshot = { id: randomUUID(), checkId: valid.scanId, result: valid, createdAt: now, expiresAt: addMs(now, RETENTION.snapshotMs) };
    this.s.snapshots.set(snap.id, snap);
    return snap;
  }
}

export class MemoryShareStore implements ShareStore {
  constructor(readonly s: MemoryState) {}
  async create(snapshot: Pick<Snapshot, "id" | "expiresAt">, tokenHash: Buffer, now: Date): Promise<"created" | "limit"> {
    this.s.guard();
    const n = [...this.s.shares.values()].filter((x) => x.snapshotId === snapshot.id).length;
    if (n >= MAX_SHARES_PER_SNAPSHOT) return "limit";
    this.s.shares.set(tokenHash.toString("hex"), { snapshotId: snapshot.id, createdAt: now, expiresAt: snapshot.expiresAt });
    return "created";
  }
  async find(tokenHash: Buffer, now: Date): Promise<Snapshot | null> {
    this.s.guard();
    const link = this.s.shares.get(tokenHash.toString("hex"));
    if (!link || link.expiresAt <= now) return null;
    const snap = this.s.snapshots.get(link.snapshotId);
    return snap && snap.expiresAt > now ? snap : null;
  }
}

export class MemoryReportRequestStore implements ReportRequestStore {
  constructor(readonly s: MemoryState) {}
  async create(r: NewReportRequest, now: Date, send: () => Promise<void>): Promise<void> {
    this.s.guard();
    if (this.s.requests.some((x) => x.confirmTokenHash.equals(r.confirmTokenHash) || x.id === r.id)) throw new Error("duplicate key");
    const row: MemoryRequest = { ...r, status: "pending", downloads: 0, createdAt: now, confirmedAt: null, expiresAt: addMs(now, RETENTION.pendingRequestMs) };
    // Like the pg transaction: the row exists only if send() succeeds.
    await send();
    this.s.guard();
    this.s.requests.push(row);
  }
  async confirm(tokenHash: Buffer, now: Date): Promise<ConfirmedDownload | null> {
    this.s.guard();
    const r = this.s.requests.find((x) => x.confirmTokenHash.equals(tokenHash));
    if (!r || r.downloads >= MAX_DOWNLOADS) return null;
    const pendingOk = r.status === "pending" && r.createdAt > addMs(now, -RETENTION.confirmLinkValidMs);
    const confirmedOk = r.status === "confirmed" && r.confirmedAt !== null && r.confirmedAt > addMs(now, -RETENTION.confirmedRequestMs);
    const snap = this.s.snapshots.get(r.snapshotId);
    if (!(pendingOk || confirmedOk) || !snap || snap.expiresAt <= now) return null;
    const wasPending = r.status === "pending";
    r.downloads += 1;
    if (wasPending) {
      r.status = "confirmed";
      r.confirmedAt = now;
      r.expiresAt = addMs(now, RETENTION.confirmedRequestMs);
    }
    return { result: snap.result, locale: r.locale, firstConfirmation: wasPending ? { requestId: r.id, recipientKey: r.recipientKey } : null };
  }
}

/**
 * The Redis send-ledger script (recipient-ledger.ts) in memory. The global counter lives in
 * the MemoryKv's data map, so tests can preset `report:global:{day}`.
 */
export class MemorySendLedger implements SendLedger {
  readonly sets = new Map<string, Map<string, number>>();
  failing = false;

  constructor(private readonly kv: MemoryKv) {}

  private set(key: string): Map<string, number> {
    let s = this.sets.get(key);
    if (!s) this.sets.set(key, (s = new Map()));
    return s;
  }
  private guard() {
    if (this.failing || this.kv.failing) throw new Error("redis down");
  }

  async reserve(keys: LedgerKeys, member: string, nowMs: number): Promise<ReserveOutcome> {
    this.guard();
    if (Number(this.kv.data.get(keys.global) ?? "0") >= GLOBAL_EMAILS_PER_DAY) return "global_full";
    const cutoff = nowMs - P_RCPT.windowMs;
    const u = this.set(keys.unconfirmed);
    const a = this.set(keys.all);
    for (const s of [u, a]) for (const [m, score] of s) if (score <= cutoff) s.delete(m);
    if (u.size >= P_RCPT.unconfirmedCap || a.size >= P_RCPT.totalCap) return "recipient_capped";
    u.set(member, nowMs);
    a.set(member, nowMs);
    this.kv.data.set(keys.global, String(Number(this.kv.data.get(keys.global) ?? "0") + 1));
    if (!this.kv.ttls.has(keys.global)) this.kv.ttls.set(keys.global, 86_400);
    return "reserved";
  }

  async release(keys: LedgerKeys, member: string): Promise<void> {
    this.guard();
    const removed = this.set(keys.all).delete(member);
    this.set(keys.unconfirmed).delete(member);
    const g = Number(this.kv.data.get(keys.global) ?? "0");
    if (removed && g > 0) this.kv.data.set(keys.global, String(g - 1));
  }

  async confirmed(unconfirmedKey: string, member: string): Promise<void> {
    this.guard();
    this.set(unconfirmedKey).delete(member);
  }
}

export function memoryStores() {
  const state = new MemoryState();
  return {
    state,
    snapshots: new MemorySnapshotStore(state),
    shares: new MemoryShareStore(state),
    reports: new MemoryReportRequestStore(state),
  };
}
