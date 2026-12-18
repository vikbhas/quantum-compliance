import { Pool, type PoolClient } from "pg";

/**
 * Postgres access for checker-ui (ADR 0003). Driver `pg`; every query in the app is
 * parameterised ($1, $2, ...): SQL text is always a constant, values travel separately.
 * TLS off-loopback is enforced by lib/database-url.ts (sslmode=verify-full for any non-loopback host,
 * in every NODE_ENV; M-3).
 */
export interface QueryResultLike<R> {
  rows: R[];
  rowCount: number | null;
}

export interface Queryable {
  query<R = Record<string, unknown>>(text: string, params?: readonly unknown[]): Promise<QueryResultLike<R>>;
}

export interface Db extends Queryable {
  /** Runs fn in one transaction on one connection; rolls back if it throws. */
  transaction<T>(fn: (tx: Queryable) => Promise<T>): Promise<T>;
  end(): Promise<void>;
}

function wrap(c: Pool | PoolClient): Queryable {
  return {
    async query<R>(text: string, params?: readonly unknown[]) {
      const res = await c.query(text, params ? [...params] : undefined);
      return { rows: res.rows as R[], rowCount: res.rowCount };
    },
  };
}

export function pgDb(pool: Pool): Db {
  const q = wrap(pool);
  return {
    query: q.query,
    async transaction(fn) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const out = await fn(wrap(client));
        await client.query("COMMIT");
        return out;
      } catch (e) {
        await client.query("ROLLBACK").catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    },
    end: () => pool.end(),
  };
}

export function createDb(connectionString: string, opts: { max?: number } = {}): Db {
  const pool = new Pool({
    connectionString,
    max: opts.max ?? 10,
    connectionTimeoutMillis: 2_000,
    idleTimeoutMillis: 30_000,
    statement_timeout: 5_000,
    application_name: "quantumready-web",
  });
  pool.on("error", () => {
    // An idle client failed; the next query reconnects. Never log the connection string.
  });
  return pgDb(pool);
}
