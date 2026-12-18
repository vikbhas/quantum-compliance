import type { Queryable } from "../db/pool";

/**
 * Retention sweep (checker-ui plan §3, ADR 0001 §6): deletes every row whose expires_at has
 * passed. Runs as the BullMQ repeatable job `retention-sweep` every 15 minutes
 * (`npm run worker:maintenance`) with the qr_maintenance role (SELECT/DELETE only).
 * Constant SQL, one parameter. Children before parents (the FK also cascades).
 */
export const RETENTION_SWEEP_EVERY_MS = 15 * 60 * 1000;

export const SWEEP_STATEMENTS = {
  share_links: "DELETE FROM share_links WHERE expires_at < $1",
  report_requests: "DELETE FROM report_requests WHERE expires_at < $1",
  check_snapshots: "DELETE FROM check_snapshots WHERE expires_at < $1",
} as const;

export type SweepCounts = Record<keyof typeof SWEEP_STATEMENTS, number>;

export async function sweep(db: Queryable, now: Date): Promise<SweepCounts> {
  const out = {} as SweepCounts;
  for (const [table, sql] of Object.entries(SWEEP_STATEMENTS) as [keyof SweepCounts, string][]) {
    // pg reports the number of deleted rows for DELETE (Number(null) would be 0).
    out[table] = Number((await db.query(sql, [now])).rowCount);
  }
  return out;
}
