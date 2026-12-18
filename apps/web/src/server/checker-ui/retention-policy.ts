/** Retention and capability lifetimes for checker-ui (plan §3; ADR 0003). */
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

export const RETENTION = {
  /** check_snapshots and their share_links. */
  snapshotMs: 30 * DAY_MS,
  /** A pending confirm link can be used for 24 h... */
  confirmLinkValidMs: 24 * HOUR_MS,
  /** ...and the pending row is deleted 48 h after creation. */
  pendingRequestMs: 48 * HOUR_MS,
  /** Confirmed rows: 7 days after confirmation. */
  confirmedRequestMs: 7 * DAY_MS,
} as const;

export const MAX_SHARES_PER_SNAPSHOT = 3;
export const MAX_DOWNLOADS = 5;

export const addMs = (d: Date, ms: number) => new Date(d.getTime() + ms);
