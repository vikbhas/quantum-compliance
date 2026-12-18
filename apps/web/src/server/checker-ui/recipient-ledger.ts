/**
 * Send ledger for recipient policy P-RCPT (ADR 0003 §4, docs/decisions/checker-ui.md) and the
 * global daily email ceiling. One atomic Redis script decides and reserves, so concurrent
 * requests can never exceed a cap:
 *
 *   1. global ceiling reached?                -> "global_full" (nothing is touched)
 *   2. trim both recipient sets to 7 days; 2 unconfirmed or 6 total sends?
 *                                             -> "recipient_capped" (nothing is touched)
 *   3. otherwise add the request id to both sets and count one global send -> "reserved"
 *
 * A reservation is released (both sets and the global count restored) when anything after it
 * fails, so only successful sends stay counted. The first confirmation of a request removes it
 * from the unconfirmed set, so confirmed sends count only toward the 6-per-7-days backstop.
 * Members are report-request ids (random UUIDs), scores are send times. Keys hold no address:
 * the recipient key is HMAC(EMAIL_HMAC_KEY, canonical email).
 */

const DAY_MS = 24 * 3_600_000;

export const P_RCPT = {
  windowMs: 7 * DAY_MS,
  /** At most 2 unconfirmed sends per canonical recipient in any 7 days. */
  unconfirmedCap: 2,
  /** Backstop: at most 6 sends (confirmed or not) per canonical recipient in any 7 days. */
  totalCap: 6,
} as const;

export const GLOBAL_EMAILS_PER_DAY = 300;
const GLOBAL_TTL_SECONDS = DAY_MS / 1000;

export type ReserveOutcome = "reserved" | "global_full" | "recipient_capped";

export interface LedgerKeys {
  /** Global send counter of one UTC day. */
  global: string;
  /** Sorted set of unconfirmed sends of one recipient key. */
  unconfirmed: string;
  /** Sorted set of all sends of one recipient key (backstop). */
  all: string;
}

export interface SendLedger {
  reserve(keys: LedgerKeys, member: string, nowMs: number): Promise<ReserveOutcome>;
  /** Undoes a reservation whose email was not sent. */
  release(keys: LedgerKeys, member: string): Promise<void>;
  /** The request was confirmed for the first time: it no longer counts as unconfirmed. */
  confirmed(unconfirmedKey: string, member: string): Promise<void>;
}

export const RESERVE_SCRIPT = `
local g = tonumber(redis.call('GET', KEYS[1]) or '0')
if g >= tonumber(ARGV[5]) then return 'global_full' end
local cutoff = tonumber(ARGV[1]) - tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', cutoff)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', cutoff)
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[3]) or redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[4]) then
  return 'recipient_capped'
end
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[7])
redis.call('ZADD', KEYS[3], ARGV[1], ARGV[7])
redis.call('PEXPIRE', KEYS[2], ARGV[2])
redis.call('PEXPIRE', KEYS[3], ARGV[2])
redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[6], 'NX')
return 'reserved'
`;

export const RELEASE_SCRIPT = `
local removed = redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
if removed == 1 and tonumber(redis.call('GET', KEYS[1]) or '0') > 0 then
  redis.call('DECR', KEYS[1])
end
return removed
`;

/** Structural subset of ioredis used here. */
export interface RedisEvalLike {
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
  zrem(key: string, member: string): Promise<number>;
}

const OUTCOMES = new Set<ReserveOutcome>(["reserved", "global_full", "recipient_capped"]);

export function redisSendLedger(r: RedisEvalLike): SendLedger {
  return {
    async reserve(keys, member, nowMs) {
      const out = await r.eval(
        RESERVE_SCRIPT,
        3,
        keys.global,
        keys.unconfirmed,
        keys.all,
        nowMs,
        P_RCPT.windowMs,
        P_RCPT.unconfirmedCap,
        P_RCPT.totalCap,
        GLOBAL_EMAILS_PER_DAY,
        GLOBAL_TTL_SECONDS,
        member,
      );
      if (typeof out !== "string" || !OUTCOMES.has(out as ReserveOutcome)) throw new Error("redis: unexpected ledger reply");
      return out as ReserveOutcome;
    },
    async release(keys, member) {
      await r.eval(RELEASE_SCRIPT, 3, keys.global, keys.unconfirmed, keys.all, member);
    },
    async confirmed(unconfirmedKey, member) {
      await r.zrem(unconfirmedKey, member);
    },
  };
}
