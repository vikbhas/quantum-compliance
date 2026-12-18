import { createHmac } from "node:crypto";
import { clientIp } from "../tls-check/client-ip";
import { clientKey, type LimitResult } from "../tls-check/rate-limit";
import type { Kv } from "../tls-check/store";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, type LedgerKeys, type ReserveOutcome, type SendLedger } from "./recipient-ledger";

/**
 * checker-ui rate limits (plan §4, D1/D2). Client identity is the existing daily-rotating
 * HMAC `clientKey()` (never an IP). Requests without a derivable client IP share one bucket
 * per action whose ceiling is `unidentifiedFactor` times higher (as in SEC-tls-checker-1).
 */
export const CHECKER_UI_LIMITS = {
  sharesPerHour: 20,
  reportsPerDay: 5,
  /** P-RCPT: unconfirmed sends per canonical recipient in any 7 days (sliding window). */
  sendsPerRecipientPer7Days: P_RCPT.unconfirmedCap,
  /** P-RCPT backstop: all sends per canonical recipient in any 7 days. */
  totalSendsPerRecipientPer7Days: P_RCPT.totalCap,
  emailsPerDayGlobal: GLOBAL_EMAILS_PER_DAY,
  confirmsPerHour: 30,
  viewsPerMinute: 120,
  unidentifiedFactor: 20,
} as const;

export type ClientId = { key: string } | "unidentified";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export function clientIdFor(headers: Headers, trustedProxyHops: number, hmacKey: string, now: Date): ClientId {
  const ip = clientIp(headers, trustedProxyHops);
  return ip === null ? "unidentified" : { key: clientKey(ip, hmacKey, now) };
}

/**
 * P-RCPT step 1: one budget per mailbox. Lowercases and cuts the local part at the first `+`
 * (sub-addressing). Provider-specific rules (Gmail dots, `-` tags) are launch gate G-1.
 * The email is still sent to the address as entered.
 */
export function canonicalEmail(email: string): string {
  const lower = email.toLowerCase();
  const at = lower.lastIndexOf("@");
  const local = lower.slice(0, at);
  const plus = local.indexOf("+");
  return `${plus === -1 ? local : local.slice(0, plus)}${lower.slice(at)}`;
}

/**
 * Pseudonymous recipient key: hex HMAC-SHA256(EMAIL_HMAC_KEY, canonical email) (standard
 * library). Used as the Redis ledger key (7 days) and stored on report_requests instead of the
 * address (ADR 0003).
 */
export function recipientKey(email: string, emailHmacKey: string): string {
  return createHmac("sha256", emailHmacKey).update(canonicalEmail(email)).digest("hex");
}

/** Redis keys of the send ledger for one recipient key and the current UTC day. */
export function ledgerKeys(rcptKey: string, now: Date): LedgerKeys {
  return {
    global: `report:global:${now.toISOString().slice(0, 10)}`,
    unconfirmed: `report:rcpt:u:${rcptKey}`,
    all: `report:rcpt:a:${rcptKey}`,
  };
}

/** A reserved send: pass it back to release it if the email is not sent. */
export interface SendReservation {
  keys: LedgerKeys;
  member: string;
}

export class CheckerUiLimiter {
  constructor(
    private readonly kv: Kv,
    private readonly ledger: SendLedger,
    private readonly now: () => Date = () => new Date(),
  ) {}

  private async window(key: string, windowMs: number, limit: number): Promise<LimitResult> {
    const t = this.now().getTime();
    const bucket = Math.floor(t / windowMs);
    const count = await this.kv.incrEx(`${key}:${bucket}`, Math.ceil(windowMs / 1000));
    if (count <= limit) return { ok: true };
    return { ok: false, retryAfterSeconds: Math.ceil(((bucket + 1) * windowMs - t) / 1000) };
  }

  private perClient(prefix: string, client: ClientId, windowMs: number, limit: number): Promise<LimitResult> {
    if (client === "unidentified") {
      return this.window(`${prefix}:unidentified`, windowMs, limit * CHECKER_UI_LIMITS.unidentifiedFactor);
    }
    return this.window(`${prefix}:${client.key}`, windowMs, limit);
  }

  share(client: ClientId) {
    return this.perClient("share:client", client, HOUR, CHECKER_UI_LIMITS.sharesPerHour);
  }

  report(client: ClientId) {
    return this.perClient("report:client", client, DAY, CHECKER_UI_LIMITS.reportsPerDay);
  }

  confirm(client: ClientId) {
    return this.perClient("confirm:client", client, HOUR, CHECKER_UI_LIMITS.confirmsPerHour);
  }

  view(client: ClientId) {
    return this.perClient("share:view", client, MINUTE, CHECKER_UI_LIMITS.viewsPerMinute);
  }

  /**
   * P-RCPT steps 2-4: checks the global ceiling (without counting), then the recipient caps, and
   * reserves one send in a single atomic step. `member` is the report request id.
   */
  async reserveSend(rcptKey: string, member: string): Promise<{ outcome: ReserveOutcome; reservation: SendReservation }> {
    const now = this.now();
    const keys = ledgerKeys(rcptKey, now);
    return { outcome: await this.ledger.reserve(keys, member, now.getTime()), reservation: { keys, member } };
  }

  /** Restores both recipient sets and the global count (the email was not sent). */
  releaseSend(r: SendReservation): Promise<void> {
    return this.ledger.release(r.keys, r.member);
  }

  /** First confirmation of a request: it stops counting toward the unconfirmed cap. */
  sendConfirmed(rcptKey: string, member: string): Promise<void> {
    return this.ledger.confirmed(ledgerKeys(rcptKey, this.now()).unconfirmed, member);
  }
}
