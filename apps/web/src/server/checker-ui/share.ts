import type { Db } from "../db/pool";
import { SNAPSHOT_COLUMNS, snapshotFromRow, type Snapshot } from "./snapshot-store";
import { MAX_SHARES_PER_SNAPSHOT } from "./retention-policy";

/** share_links (plan §3, S1): only the SHA-256 of a 128-bit token is stored. */
export interface ShareStore {
  /** "limit" when the snapshot already has 3 share links. */
  create(snapshot: Pick<Snapshot, "id" | "expiresAt">, tokenHash: Buffer, now: Date): Promise<"created" | "limit">;
  /** The live snapshot behind a share token hash, or null (unknown or expired: one answer). */
  find(tokenHash: Buffer, now: Date): Promise<Snapshot | null>;
}

export class PgShareStore implements ShareStore {
  constructor(private readonly db: Db) {}

  create(snapshot: Pick<Snapshot, "id" | "expiresAt">, tokenHash: Buffer, now: Date): Promise<"created" | "limit"> {
    return this.db.transaction(async (tx) => {
      // Serialises concurrent creates for one snapshot, so the cap of 3 holds.
      await tx.query("SELECT id FROM check_snapshots WHERE id = $1 FOR UPDATE", [snapshot.id]);
      const { rows } = await tx.query<{ n: number }>("SELECT count(*)::int AS n FROM share_links WHERE snapshot_id = $1", [snapshot.id]);
      // count(*) always returns exactly one row.
      if (rows[0]!.n >= MAX_SHARES_PER_SNAPSHOT) return "limit";
      await tx.query("INSERT INTO share_links (token_hash, snapshot_id, created_at, expires_at) VALUES ($1, $2, $3, $4)", [
        tokenHash,
        snapshot.id,
        now,
        snapshot.expiresAt,
      ]);
      return "created";
    });
  }

  async find(tokenHash: Buffer, now: Date): Promise<Snapshot | null> {
    const { rows } = await this.db.query<Parameters<typeof snapshotFromRow>[0]>(
      `SELECT ${SNAPSHOT_COLUMNS} FROM share_links l JOIN check_snapshots s ON s.id = l.snapshot_id
       WHERE l.token_hash = $1 AND l.expires_at > $2 AND s.expires_at > $2`,
      [tokenHash, now],
    );
    return rows[0] ? snapshotFromRow(rows[0]) : null;
  }
}
