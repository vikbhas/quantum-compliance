import { createHmac } from "node:crypto";
import { clientIdentity } from "./client-ip";
import type { Kv } from "./store";

/**
 * Plan §5.7. `unidentified*` is ONE shared ceiling for all requests whose client IP cannot be
 * derived (no trusted proxy, or a malformed X-Forwarded-For). It is deliberately much higher
 * than the per-client limits so one abuser cannot lock every visitor out (SEC-tls-checker-1);
 * the per-host cap, dedupe, queue depth and worker concurrency still bound the outbound load.
 */
export const LIMITS = {
  clientPerMinute: 10,
  clientPerDay: 50,
  hostPerHour: 12,
  unidentifiedPerMinute: 120,
  unidentifiedPerDay: 5000,
} as const;

export type LimitResult = { ok: true } | { ok: false; retryAfterSeconds: number };

const MINUTE = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;

function utcDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}

/**
 * Rate-limit identity for a client: HMAC(HMAC(secret, utc-day), clientIdentity(ip)). The
 * identity is normalised first (IPv4 /32, mapped IPv6 unmapped, other IPv6 masked to /64).
 * The derived key rotates daily, so keys cannot be linked across days, and no raw IP
 * reaches Redis or logs.
 */
export function clientKey(ip: string, secret: string, now: Date): string {
  const dayKey = createHmac("sha256", secret).update(utcDay(now)).digest();
  return createHmac("sha256", dayKey).update(clientIdentity(ip)).digest("hex");
}

/** First 16 hex characters of a client key: enough to correlate abuse in logs for one day (R1). */
export function logClientKey(key: string): string {
  return key.slice(0, 16);
}

export class RateLimiter {
  constructor(
    private readonly kv: Kv,
    private readonly now: () => Date = () => new Date(),
  ) {}

  private async window(key: string, windowMs: number, limit: number): Promise<LimitResult> {
    const t = this.now().getTime();
    const bucket = Math.floor(t / windowMs);
    const count = await this.kv.incrEx(`${key}:${bucket}`, Math.ceil(windowMs / 1000));
    if (count <= limit) return { ok: true };
    return { ok: false, retryAfterSeconds: Math.ceil(((bucket + 1) * windowMs - t) / 1000) };
  }

  /** 10 per minute and 50 per UTC day per client key. */
  async checkClient(key: string): Promise<LimitResult> {
    const minute = await this.window(`tlscheck:rl:cm:${key}`, MINUTE, LIMITS.clientPerMinute);
    if (!minute.ok) return minute;
    return this.window(`tlscheck:rl:cd:${key}`, DAY, LIMITS.clientPerDay);
  }

  /** One shared ceiling for every request without a derivable client IP (SEC-tls-checker-1). */
  async checkUnidentified(): Promise<LimitResult> {
    const minute = await this.window("tlscheck:rl:um", MINUTE, LIMITS.unidentifiedPerMinute);
    if (!minute.ok) return minute;
    return this.window("tlscheck:rl:ud", DAY, LIMITS.unidentifiedPerDay);
  }

  /** 12 checks per hour per target host across all users (anti-amplification). */
  async checkHost(host: string): Promise<LimitResult> {
    return this.window(`tlscheck:rl:h:${host}`, HOUR, LIMITS.hostPerHour);
  }
}
