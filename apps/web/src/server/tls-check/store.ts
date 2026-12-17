import { TlsCheckResponseSchema, type TlsCheckResponse } from "@quantumready/shared";

/** Plan §6: results live only in Redis for 24 h; host dedupe for 5 min. */
export const RESULT_TTL_SECONDS = 24 * 60 * 60;
export const DEDUPE_TTL_SECONDS = 5 * 60;

/** The few Redis operations the feature needs (fake in tests, ioredis in production). */
export interface Kv {
  get(key: string): Promise<string | null>;
  setEx(key: string, value: string, ttlSeconds: number): Promise<void>;
  /** SET NX EX; true if the key was set. */
  setNxEx(key: string, value: string, ttlSeconds: number): Promise<boolean>;
  /** INCR, and set the TTL only when the key is new (EXPIRE NX), atomically. */
  incrEx(key: string, ttlSeconds: number): Promise<number>;
  del(key: string): Promise<void>;
}

interface RedisMulti {
  incr(key: string): RedisMulti;
  expire(key: string, seconds: number, mode: "NX"): RedisMulti;
  exec(): Promise<[Error | null, unknown][] | null>;
}

/** Structural subset of ioredis used by redisKv. */
export interface RedisLike {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ex: "EX", ttl: number, nx?: "NX"): Promise<string | null>;
  del(key: string): Promise<number>;
  multi(): RedisMulti;
}

export function redisKv(r: RedisLike): Kv {
  return {
    get: (key) => r.get(key),
    async setEx(key, value, ttl) {
      await r.set(key, value, "EX", ttl);
    },
    async setNxEx(key, value, ttl) {
      return (await r.set(key, value, "EX", ttl, "NX")) === "OK";
    },
    async incrEx(key, ttl) {
      const res = await r.multi().incr(key).expire(key, ttl, "NX").exec();
      const first = res?.[0];
      if (!first || first[0]) throw new Error("redis: INCR failed");
      return Number(first[1]);
    },
    async del(key) {
      await r.del(key);
    },
  };
}

const resultKey = (checkId: string) => `tlscheck:result:${checkId}`;
const hostKey = (host: string) => `tlscheck:host:${host}`;

export class TlsCheckStore {
  constructor(private readonly kv: Kv) {}

  /** Validates before writing so only schema-conformant data is ever served. */
  async saveResult(result: TlsCheckResponse): Promise<void> {
    const valid = TlsCheckResponseSchema.parse(result);
    await this.kv.setEx(resultKey(valid.scanId), JSON.stringify(valid), RESULT_TTL_SECONDS);
  }

  async getResult(checkId: string): Promise<TlsCheckResponse | null> {
    const raw = await this.kv.get(resultKey(checkId));
    if (raw === null) return null;
    try {
      const parsed = TlsCheckResponseSchema.safeParse(JSON.parse(raw));
      return parsed.success ? parsed.data : null;
    } catch {
      return null;
    }
  }

  async deleteResult(checkId: string): Promise<void> {
    await this.kv.del(resultKey(checkId));
  }

  /** checkId of a check of this host in the last 5 minutes, if any. */
  findRecent(host: string): Promise<string | null> {
    return this.kv.get(hostKey(host));
  }

  /** Atomically claims the host for checkId. Returns the existing checkId if someone else won. */
  async claimHost(host: string, checkId: string): Promise<string | null> {
    if (await this.kv.setNxEx(hostKey(host), checkId, DEDUPE_TTL_SECONDS)) return null;
    return (await this.kv.get(hostKey(host))) ?? checkId;
  }

  async releaseHost(host: string): Promise<void> {
    await this.kv.del(hostKey(host));
  }
}
