import { TlsCheckResponseSchema, type TlsCheckResponse } from "@quantumready/shared";
import type { Queryable } from "../db/pool";
import { RETENTION, addMs } from "./retention-policy";

/** check_snapshots (plan §3): a frozen copy of one graded result, kept 30 days. */
export interface Snapshot {
  id: string;
  checkId: string;
  result: TlsCheckResponse;
  createdAt: Date;
  expiresAt: Date;
}

export interface SnapshotStore {
  /** Creates the snapshot of this check, or returns the existing one (one per checkId). */
  upsert(result: TlsCheckResponse, now: Date): Promise<Snapshot>;
}

interface SnapshotRow {
  id: string;
  check_id: string;
  result: unknown;
  created_at: Date;
  expires_at: Date;
}

/** T7: snapshots are schema-checked on read as well as on write. */
export function snapshotFromRow(row: SnapshotRow): Snapshot {
  return {
    id: row.id,
    checkId: row.check_id,
    result: TlsCheckResponseSchema.parse(row.result),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export const SNAPSHOT_COLUMNS = "s.id, s.check_id, s.result, s.created_at, s.expires_at";

export class PgSnapshotStore implements SnapshotStore {
  constructor(private readonly db: Queryable) {}

  async upsert(result: TlsCheckResponse, now: Date): Promise<Snapshot> {
    const valid = TlsCheckResponseSchema.parse(result);
    // One atomic statement. On conflict the no-op update keeps the existing row (and its
    // created_at/expires_at) and makes RETURNING yield it, so exactly one row comes back.
    const { rows } = await this.db.query<SnapshotRow>(
      `INSERT INTO public.check_snapshots AS s (check_id, host, result, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (check_id) DO UPDATE SET check_id = s.check_id
       RETURNING ${SNAPSHOT_COLUMNS}`,
      [valid.scanId, valid.target, JSON.stringify(valid), now, addMs(now, RETENTION.snapshotMs)],
    );
    return snapshotFromRow(rows[0]!);
  }
}
