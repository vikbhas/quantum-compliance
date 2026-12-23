import { Pool, type PoolClient } from "pg";

/**
 * Postgres access for checker-ui (ADR 0003). Driver `pg`; every query in the app is
 * parameterised ($1, $2, ...): SQL text is always a constant, values travel separately. A query must work with any
 * search_path (g14-5), so it names tables with `public.` and operators and functions with `pg_catalog`. The pool does not set a
 * search_path itself: behind a pooler, a setting of the session can be lost or reach another client.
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
  /**
   * Runs fn in one transaction on one connection, at READ COMMITTED; rolls back if it throws. If the connection
   * is lost during COMMIT, or no answer comes in time, it rejects, although the server may have stored the changes.
   * If fn does something else for 30 s between two queries, the server ends the session, and it rejects (p7-6).
   */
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
  // SEC-checker-ui-p3-6: while a client is in use, the pool does not listen for its `error` event, and an `error` event without
  // a listener ends the process. The listener hides nothing: the running query, or the next one on this client, rejects.
  // Added at "connect", because the loss can follow the login in the same read, before a caller has the client.
  pool.on("connect", (client) => client.on("error", () => {}));
  const open = new Set<PoolClient>();
  pool.on("connect", (client) => {
    open.add(client);
    client.once("end", () => open.delete(client));
  });
  const q = wrap(pool);
  return {
    query: q.query,
    async transaction(fn) {
      const client = await pool.connect();
      let broken: Error | undefined;
      try {
        // p6-2: at a higher default level, a count after a row lock would not see what the previous holder of the lock stored.
        // p7-6: if the connection is lost silently, the server would keep the transaction and its locks for up to two hours. 30 s is longer than
        // every wait of the app for one answer. SET LOCAL needs no session setting, so it also works behind a pooler.
        await client.query("BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL idle_in_transaction_session_timeout = '30s'");
        const out = await fn(wrap(client));
        // PostgreSQL answers COMMIT with ROLLBACK, not with an error, if a query failed and fn ignored it.
        if ((await client.query("COMMIT")).command !== "COMMIT") throw new Error("transaction was rolled back");
        return out;
      } catch (e) {
        await client.query("ROLLBACK").catch((r: Error) => {
          broken = r;
        });
        throw e;
      } finally {
        // With an error, the pool closes the client instead of giving it to the next caller.
        client.release(broken);
      }
    },
    async end() {
      await pool.end();
      // SEC-checker-ui-p6-1: pg has said goodbye and now waits for the server to close, without a limit. If the network is silent, that
      // must not keep db:migrate or the worker alive. unref() exists in pg 8, but not in its types.
      for (const client of open) (client as PoolClient & { unref(): void }).unref();
    },
  };
}

/**
 * `connectionTimeoutMillis` is for the integration tests only (p5-4); every process of the product keeps the 2 s.
 * `queryTimeoutMillis` (p6-1) ends the wait for an answer when the connection has died without a message. It must be longer than the
 * server's own limit, which gives a better error; db:migrate needs more.
 */
export function createDb(connectionString: string, opts: { max?: number; connectionTimeoutMillis?: number; queryTimeoutMillis?: number } = {}): Db {
  const pool = new Pool({
    connectionString,
    max: opts.max ?? 10,
    connectionTimeoutMillis: opts.connectionTimeoutMillis ?? 2_000,
    idleTimeoutMillis: 30_000,
    statement_timeout: 5_000,
    query_timeout: opts.queryTimeoutMillis ?? 7_000,
    keepAlive: true,
    keepAliveInitialDelayMillis: 10_000,
    application_name: "quantumready-web",
  });
  pool.on("error", () => {
    // An idle client failed; the next query reconnects. Never log the connection string.
  });
  return pgDb(pool);
}
